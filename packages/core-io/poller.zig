//! poller: Cross-platform non-blocking socket readiness poller and socket I/O
//! primitives (`Poller(max_fds)`) backed by POSIX `poll()` on Linux/macOS/BSD
//! and Winsock2 `WSAPoll()` on Windows. Zero heap allocation, zero C deps, and
//! zero libc requirement in `-Dprofile=core`.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;

const is_windows = builtin.os.tag == .windows;
const has_bsd_sockaddr_len = !is_windows and @hasField(std.posix.sockaddr, "len");

pub const SocketHandle = std.Io.net.Socket.Handle;

const WsaPollFd = extern struct {
    fd: SocketHandle,
    events: i16,
    revents: i16,
};

const win_af_inet: i32 = 2;
const win_af_inet6: i32 = 23;
const win_sock_stream: i32 = 1;
const win_ipproto_tcp: i32 = 6;
const win_ipproto_ipv6: i32 = 41;
const win_poll_rdnorm: i16 = 0x0100;
const win_poll_wrnorm: i16 = 0x0010;
const win_poll_err: i16 = 0x0001;
const win_poll_hup: i16 = 0x0002;
const win_poll_nval: i16 = 0x0004;
const win_fionbio: i32 = @bitCast(@as(u32, 0x8004667E));
const win_wsaeintr: i32 = 10004;
const win_wsaebadf: i32 = 10009;
const win_wsaeacces: i32 = 10013;
const win_wsaefault: i32 = 10014;
const win_wsaeinval: i32 = 10022;
const win_wsaemfile: i32 = 10024;
const win_wsaewouldblock: i32 = 10035;
const win_wsaenotsock: i32 = 10038;
const win_wsaeopnotsupp: i32 = 10045;
const win_wsaeinprogress: i32 = 10036;
const win_wsaeafnosupport: i32 = 10047;
const win_wsaeaddrinuse: i32 = 10048;
const win_wsaeaddrnotavail: i32 = 10049;
const win_wsaenetdown: i32 = 10050;
const win_wsaenetunreach: i32 = 10051;
const win_wsaeconnreset: i32 = 10054;
const win_wsaenobufs: i32 = 10055;
const win_wsaetimedout: i32 = 10060;
const win_wsaeconnrefused: i32 = 10061;
const win_wsaehostunreach: i32 = 10065;
const win_wsanotinitialised: i32 = 10093;
const win_wsatry_again: i32 = 11002;
const win_sol_socket: i32 = 0xffff;
const win_so_reuseaddr: i32 = 0x0004;
const win_so_linger: i32 = 0x0080;
const win_so_exclusiveaddruse: i32 = ~@as(i32, 0x0004);

const WsaLinger = extern struct {
    l_onoff: u16,
    l_linger: u16,
};
const native_endian = builtin.cpu.arch.endian();
const native_af_inet: u16 = if (is_windows) @intCast(win_af_inet) else @intCast(std.posix.AF.INET);
const native_af_inet6: u16 = if (is_windows) @intCast(win_af_inet6) else @intCast(std.posix.AF.INET6);
const win_so_sndtimeo: i32 = 0x1005;
const win_so_rcvtimeo: i32 = 0x1006;
const win_so_error: i32 = 0x1007;
const win_tcp_nodelay: i32 = 1;
const win_ipv6_v6only: i32 = 27;
const win_wsa_flag_overlapped: u32 = 0x01;
const win_wsa_flag_no_handle_inherit: u32 = 0x80;
const win_handle_flag_inherit: u32 = 0x00000001;

const ws2 = if (is_windows) struct {
    extern "ws2_32" fn WSAStartup(wVersionRequested: u16, lpWSAData: *[512]u8) callconv(.winapi) i32;
    extern "ws2_32" fn WSACleanup() callconv(.winapi) i32;
    extern "ws2_32" fn WSASocketW(
        af: i32,
        sock_type: i32,
        protocol: i32,
        lpProtocolInfo: ?*anyopaque,
        g: u32,
        dwFlags: u32,
    ) callconv(.winapi) SocketHandle;
    extern "ws2_32" fn socket(af: i32, sock_type: i32, protocol: i32) callconv(.winapi) SocketHandle;
    extern "ws2_32" fn bind(s: SocketHandle, name: *const anyopaque, namelen: i32) callconv(.winapi) i32;
    extern "ws2_32" fn listen(s: SocketHandle, backlog: i32) callconv(.winapi) i32;
    extern "ws2_32" fn connect(s: SocketHandle, name: *const anyopaque, namelen: i32) callconv(.winapi) i32;
    extern "ws2_32" fn getsockname(s: SocketHandle, name: *anyopaque, namelen: *i32) callconv(.winapi) i32;
    extern "ws2_32" fn WSAPoll(fdArray: [*]WsaPollFd, fds: u32, timeout: i32) callconv(.winapi) i32;
    extern "ws2_32" fn ioctlsocket(s: SocketHandle, cmd: i32, argp: *u32) callconv(.winapi) i32;
    extern "ws2_32" fn setsockopt(s: SocketHandle, level: i32, optname: i32, optval: [*]const u8, optlen: i32) callconv(.winapi) i32;
    extern "ws2_32" fn getsockopt(s: SocketHandle, level: i32, optname: i32, optval: [*]u8, optlen: *i32) callconv(.winapi) i32;
    extern "ws2_32" fn closesocket(s: SocketHandle) callconv(.winapi) i32;
    extern "ws2_32" fn accept(s: SocketHandle, addr: ?*anyopaque, addrlen: ?*i32) callconv(.winapi) SocketHandle;
    extern "ws2_32" fn recv(s: SocketHandle, buf: [*]u8, len: i32, flags: i32) callconv(.winapi) i32;
    extern "ws2_32" fn send(s: SocketHandle, buf: [*]const u8, len: i32, flags: i32) callconv(.winapi) i32;
    extern "ws2_32" fn WSAGetLastError() callconv(.winapi) i32;
    extern "kernel32" fn SetHandleInformation(hObject: SocketHandle, dwMask: u32, dwFlags: u32) callconv(.winapi) i32;
} else struct {};

pub const invalid_socket: SocketHandle = if (is_windows)
    @ptrFromInt(~@as(usize, 0))
else
    -1;

pub fn isValid(sock: SocketHandle) bool {
    if (comptime is_windows) {
        return sock != invalid_socket;
    } else {
        return sock >= 0;
    }
}

// Atomic latch for a pinned process-lifetime Winsock 2.2 reference:
// 0 = uninitialized, 1 = initializing, 2 = initialized.
// Holding one process-lifetime reference ensures closing the last TcpListener or
// TcpStream never drops the Winsock refcount to zero while raw Poller sockets
// (from acceptPeerNonBlocking or fromInheritedFd) remain open.
var win_wsa_process_state = std.atomic.Value(u8).init(0);

pub fn wsaEnsureInitialized() error{SystemResources}!void {
    if (comptime !is_windows) return;
    while (true) {
        const state = win_wsa_process_state.load(.acquire);
        if (state == 2) return;
        if (state == 0) {
            if (win_wsa_process_state.cmpxchgStrong(0, 1, .acq_rel, .acquire) == null) {
                var wsa_data: [512]u8 align(8) = @splat(0);
                if (ws2.WSAStartup(0x0202, &wsa_data) != 0) {
                    win_wsa_process_state.store(0, .release);
                    return error.SystemResources;
                }
                win_wsa_process_state.store(2, .release);
                return;
            }
        }
        std.atomic.spinLoopHint();
    }
}

/// Acquires one Winsock 2.2 reference (`WSAStartup(2.2)`) on top of the pinned
/// process-lifetime reference. Every successful call must be paired with
/// `wsaRelease()` after the owned socket has been closed. No-op on POSIX.
pub fn wsaAcquire() error{SystemResources}!void {
    if (comptime !is_windows) return;
    try wsaEnsureInitialized();
    var wsa_data: [512]u8 align(8) = @splat(0);
    if (ws2.WSAStartup(0x0202, &wsa_data) != 0) return error.SystemResources;
}

/// Releases one Winsock 2.2 reference (`WSACleanup()`) acquired by `wsaAcquire()`.
/// Because `wsaEnsureInitialized()` pins a process-lifetime reference, releasing
/// an owned listener or stream never tears down active raw poller sockets.
pub fn wsaRelease() void {
    if (comptime !is_windows) return;
    _ = ws2.WSACleanup();
}

pub fn setTcpNoDelay(sock: SocketHandle) void {
    if (!isValid(sock)) return;
    if (comptime is_windows) {
        const one: i32 = 1;
        const val = std.mem.toBytes(one);
        _ = ws2.setsockopt(sock, win_ipproto_tcp, win_tcp_nodelay, &val, @intCast(val.len));
        return;
    }
    const one: c_int = 1;
    std.posix.setsockopt(sock, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, &std.mem.toBytes(one)) catch {};
}

/// Marks `sock` non-inheritable across child process creation (`FD_CLOEXEC` on
/// POSIX, clearing `HANDLE_FLAG_INHERIT` on Windows).
pub fn setCloseOnExec(sock: SocketHandle) void {
    _ = setCloseOnExecChecked(sock);
}

fn setCloseOnExecChecked(sock: SocketHandle) bool {
    if (!isValid(sock)) return false;
    if (comptime is_windows) {
        return ws2.SetHandleInformation(sock, win_handle_flag_inherit, 0) != 0;
    }
    const fd_flags = std.posix.system.fcntl(sock, std.posix.F.GETFD, @as(usize, 0));
    if (std.posix.errno(fd_flags) != .SUCCESS) return false;
    const cur_fd: usize = if (@typeInfo(@TypeOf(fd_flags)).int.signedness == .signed)
        @intCast(fd_flags)
    else
        fd_flags;
    const set_rc = std.posix.system.fcntl(sock, std.posix.F.SETFD, cur_fd | @as(usize, std.posix.FD_CLOEXEC));
    return std.posix.errno(set_rc) == .SUCCESS;
}

fn openWindowsTcpSocket(af: i32) SocketHandle {
    if (comptime !is_windows) unreachable;
    var sock = ws2.WSASocketW(
        af,
        win_sock_stream,
        win_ipproto_tcp,
        null,
        0,
        win_wsa_flag_overlapped | win_wsa_flag_no_handle_inherit,
    );
    if (!isValid(sock)) {
        const werr = ws2.WSAGetLastError();
        if (werr != win_wsaeafnosupport and werr != win_wsaenobufs) {
            sock = ws2.socket(af, win_sock_stream, win_ipproto_tcp);
        }
    }
    if (isValid(sock)) {
        setCloseOnExec(sock);
    }
    return sock;
}

pub fn setWindowsTimeouts(sock: SocketHandle, recv_ms: u32, send_ms: u32) void {
    if (!isValid(sock)) return;
    if (comptime !is_windows) return;
    wsaEnsureInitialized() catch return;
    if (recv_ms > 0) {
        const val = std.mem.toBytes(recv_ms);
        _ = ws2.setsockopt(sock, win_sol_socket, win_so_rcvtimeo, &val, @intCast(val.len));
    }
    if (send_ms > 0) {
        const val = std.mem.toBytes(send_ms);
        _ = ws2.setsockopt(sock, win_sol_socket, win_so_sndtimeo, &val, @intCast(val.len));
    }
}

fn getWindowsSocketU32Option(sock: SocketHandle, optname: i32) u32 {
    if (comptime !is_windows) return 0;
    var val: u32 = 0;
    var len: i32 = @sizeOf(u32);
    if (ws2.getsockopt(sock, win_sol_socket, optname, @ptrCast(&val), &len) == 0 and len == @sizeOf(u32)) {
        return val;
    }
    return 0;
}

pub fn setNonBlocking(sock: SocketHandle) bool {
    if (!isValid(sock)) return false;
    if (comptime is_windows) {
        wsaEnsureInitialized() catch return false;
        var mode: u32 = 1;
        return ws2.ioctlsocket(sock, win_fionbio, &mode) == 0;
    }
    const flags_rc = std.posix.system.fcntl(sock, std.posix.F.GETFL, @as(usize, 0));
    if (std.posix.errno(flags_rc) != .SUCCESS) return false;
    const OInt = @typeInfo(std.posix.O).@"struct".backing_integer.?;
    const raw_flags: usize = if (@typeInfo(@TypeOf(flags_rc)).int.signedness == .signed)
        @intCast(flags_rc)
    else
        flags_rc;
    var o_flags: std.posix.O = @bitCast(@as(OInt, @truncate(raw_flags)));
    o_flags.NONBLOCK = true;
    const set_rc = std.posix.system.fcntl(sock, std.posix.F.SETFL, @as(usize, @as(OInt, @bitCast(o_flags))));
    return std.posix.errno(set_rc) == .SUCCESS;
}

pub fn setBlocking(sock: SocketHandle) bool {
    if (!isValid(sock)) return false;
    if (comptime is_windows) {
        wsaEnsureInitialized() catch return false;
        var mode: u32 = 0;
        return ws2.ioctlsocket(sock, win_fionbio, &mode) == 0;
    }
    const flags_rc = std.posix.system.fcntl(sock, std.posix.F.GETFL, @as(usize, 0));
    if (std.posix.errno(flags_rc) != .SUCCESS) return false;
    const OInt = @typeInfo(std.posix.O).@"struct".backing_integer.?;
    const raw_flags: usize = if (@typeInfo(@TypeOf(flags_rc)).int.signedness == .signed)
        @intCast(flags_rc)
    else
        flags_rc;
    var o_flags: std.posix.O = @bitCast(@as(OInt, @truncate(raw_flags)));
    o_flags.NONBLOCK = false;
    const set_rc = std.posix.system.fcntl(sock, std.posix.F.SETFL, @as(usize, @as(OInt, @bitCast(o_flags))));
    return std.posix.errno(set_rc) == .SUCCESS;
}

/// Unwraps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to `.ip4` while leaving
/// all other IPv4 and IPv6 addresses unchanged.
pub fn unwrapIpv4MappedIpAddress(ip: std.Io.net.IpAddress) std.Io.net.IpAddress {
    return switch (ip) {
        .ip4 => ip,
        .ip6 => |v6| blk: {
            const is_v4_mapped = std.mem.allEqual(u8, v6.bytes[0..10], 0) and
                v6.bytes[10] == 0xff and v6.bytes[11] == 0xff;
            if (is_v4_mapped) {
                break :blk .{ .ip4 = .{
                    .bytes = .{ v6.bytes[12], v6.bytes[13], v6.bytes[14], v6.bytes[15] },
                    .port = v6.port,
                } };
            }
            break :blk ip;
        },
    };
}

/// Encodes an IPv4 or IPv6 address into a Windows `SOCKADDR_IN` (16 bytes) or
/// `SOCKADDR_IN6` (28 bytes) layout.
pub fn encodeSockaddrWindows(ip: std.Io.net.IpAddress, out: *[128]u8) i32 {
    out.* = @splat(0);
    switch (ip) {
        .ip4 => |v4| {
            std.mem.writeInt(u16, out[0..2], @intCast(win_af_inet), .little);
            std.mem.writeInt(u16, out[2..4], v4.port, .big);
            @memcpy(out[4..8], &v4.bytes);
            return 16;
        },
        .ip6 => |v6| {
            std.mem.writeInt(u16, out[0..2], @intCast(win_af_inet6), .little);
            std.mem.writeInt(u16, out[2..4], v6.port, .big);
            std.mem.writeInt(u32, out[4..8], v6.flow, native_endian);
            @memcpy(out[8..24], &v6.bytes);
            std.mem.writeInt(u32, out[24..28], v6.interface.index, .little);
            return 28;
        },
    }
}

fn readSockaddrFamily(storage: *const [128]u8) u16 {
    if (comptime has_bsd_sockaddr_len) {
        return storage[1];
    }
    return std.mem.readInt(u16, storage[0..2], native_endian);
}

fn isInet6Family(family: u16) bool {
    return family == native_af_inet6;
}

/// Decodes a target-native `sockaddr_in` (16+ bytes) or `sockaddr_in6` (28+ bytes) into `std.Io.net.IpAddress`.
pub fn decodeIpAddressSockaddr(storage: *const [128]u8, len: usize) ?std.Io.net.IpAddress {
    if (len < 16) return null;
    const family = readSockaddrFamily(storage);
    if (family == native_af_inet) {
        const port = std.mem.readInt(u16, storage[2..4], .big);
        return .{ .ip4 = .{
            .bytes = .{ storage[4], storage[5], storage[6], storage[7] },
            .port = port,
        } };
    }
    if (isInet6Family(family) and len >= 28) {
        const port = std.mem.readInt(u16, storage[2..4], .big);
        const flow = std.mem.readInt(u32, storage[4..8], native_endian);
        const scope_id = std.mem.readInt(u32, storage[24..28], native_endian);
        return .{ .ip6 = .{
            .bytes = storage[8..24].*,
            .port = port,
            .flow = flow,
            .interface = .{ .index = scope_id },
        } };
    }
    return null;
}

pub const WindowsBindError = error{
    AddressInUse,
    AddressNotAvailable,
    AddressFamilyUnsupported,
    AccessDenied,
    SystemResources,
    Unexpected,
};

pub const WindowsBoundListener = struct {
    handle: SocketHandle,
    bound_ip: std.Io.net.IpAddress,
};

fn mapWsaBindError(werr: i32) WindowsBindError {
    return switch (werr) {
        win_wsaeaddrinuse => error.AddressInUse,
        win_wsaeacces => error.AccessDenied,
        win_wsaeaddrnotavail => error.AddressNotAvailable,
        win_wsaeafnosupport => error.AddressFamilyUnsupported,
        win_wsaenobufs => error.SystemResources,
        else => error.Unexpected,
    };
}

pub const WindowsBindOptions = struct {
    /// When true (the default), sets `SO_EXCLUSIVEADDRUSE` on Windows so another
    /// process cannot hijack the bound port. Set to `false` to use `SO_REUSEADDR`
    /// when a service needs immediate fixed-port restart while prior accepted
    /// connections are still draining or in `TIME_WAIT`.
    exclusive_address_use: bool = true,
};

/// Opens a non-inheritable, permanently non-blocking Winsock2 TCP listening
/// socket on Windows with `SO_EXCLUSIVEADDRUSE` by default (or `SO_REUSEADDR`
/// when `opts.exclusive_address_use == false`, plus `IPV6_V6ONLY` for IPv6) so
/// the returned handle is directly usable with `Poller`, `acceptPeerNonBlocking`,
/// `recvNonBlocking`, and `sendNonBlocking`. Acquires one Winsock2 reference on
/// success; caller must close the socket with `closeSocket` and call `wsaRelease`.
pub fn windowsBindTcpListener(ip: std.Io.net.IpAddress, backlog: u31) WindowsBindError!WindowsBoundListener {
    return windowsBindTcpListenerWithOptions(ip, backlog, .{});
}

pub fn windowsBindTcpListenerWithOptions(
    ip: std.Io.net.IpAddress,
    backlog: u31,
    opts: WindowsBindOptions,
) WindowsBindError!WindowsBoundListener {
    if (comptime !is_windows) unreachable;
    try wsaAcquire();
    errdefer wsaRelease();

    const af: i32 = switch (ip) {
        .ip4 => win_af_inet,
        .ip6 => win_af_inet6,
    };
    const sock = openWindowsTcpSocket(af);
    if (!isValid(sock)) return mapWsaBindError(ws2.WSAGetLastError());
    errdefer closeSocket(sock);

    const one: i32 = 1;
    const one_bytes = std.mem.toBytes(one);
    const reuse_opt = if (opts.exclusive_address_use) win_so_exclusiveaddruse else win_so_reuseaddr;
    if (ws2.setsockopt(sock, win_sol_socket, reuse_opt, &one_bytes, @intCast(one_bytes.len)) != 0) {
        return mapWsaBindError(ws2.WSAGetLastError());
    }
    if (ip == .ip6) {
        if (ws2.setsockopt(sock, win_ipproto_ipv6, win_ipv6_v6only, &one_bytes, @intCast(one_bytes.len)) != 0) {
            return mapWsaBindError(ws2.WSAGetLastError());
        }
    }

    var addr_buf: [128]u8 align(8) = undefined;
    const addr_len = encodeSockaddrWindows(ip, &addr_buf);
    if (ws2.bind(sock, @ptrCast(&addr_buf), addr_len) != 0) {
        return mapWsaBindError(ws2.WSAGetLastError());
    }
    if (ws2.listen(sock, @intCast(backlog)) != 0) {
        return mapWsaBindError(ws2.WSAGetLastError());
    }
    if (!setNonBlocking(sock)) return error.Unexpected;

    var bound_buf: [128]u8 align(8) = @splat(0);
    var bound_len: i32 = @intCast(bound_buf.len);
    if (ws2.getsockname(sock, @ptrCast(&bound_buf), &bound_len) != 0) {
        return mapWsaBindError(ws2.WSAGetLastError());
    }
    const decoded = decodeIpAddressSockaddr(&bound_buf, if (bound_len > 0) @intCast(bound_len) else 0) orelse
        return error.Unexpected;

    return .{
        .handle = sock,
        .bound_ip = decoded,
    };
}

pub const WindowsAcceptError = error{
    Canceled,
    AcceptFailed,
    SystemResources,
};

pub const WindowsAcceptedPeer = struct {
    handle: SocketHandle,
    peer_ip: std.Io.net.IpAddress,
};

/// Cancellable Winsock2 accept that keeps the listener and accepted client
/// sockets permanently non-blocking (`FIONBIO = 1`) and waits via 50 ms
/// `WSAPoll` slices so concurrent operations never clobber `FIONBIO` or stall
/// `std.Io` task cancellation. Retries transient `WSAECONNRESET` / `WSAEINTR`
/// and acquires an independent Winsock2 reference for the accepted stream.
pub fn windowsAcceptTcpBlocking(
    listen_sock: SocketHandle,
    io: std.Io,
) WindowsAcceptError!WindowsAcceptedPeer {
    if (comptime !is_windows) unreachable;
    if (!isValid(listen_sock)) return error.AcceptFailed;
    try io.checkCancel();

    try wsaAcquire();
    errdefer wsaRelease();

    if (!setNonBlocking(listen_sock)) return error.AcceptFailed;

    while (true) {
        try io.checkCancel();
        var addr_storage: [128]u8 align(8) = @splat(0);
        var addr_len: i32 = @intCast(addr_storage.len);
        const client = ws2.accept(listen_sock, @ptrCast(&addr_storage), &addr_len);
        if (isValid(client)) {
            errdefer closeSocket(client);
            setCloseOnExec(client);
            if (!setNonBlocking(client)) return error.AcceptFailed;
            setTcpNoDelay(client);
            const peer_ip = decodeIpAddressSockaddr(&addr_storage, if (addr_len > 0) @intCast(addr_len) else 0) orelse
                std.Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 0, 0, 0, 0 }, .port = 0 } };
            return .{
                .handle = client,
                .peer_ip = peer_ip,
            };
        }
        const werr = ws2.WSAGetLastError();
        if (classifyWindowsAcceptError(werr)) |kind| {
            return switch (kind) {
                .resource_exhausted => error.SystemResources,
                .listener_invalid => error.AcceptFailed,
            };
        }
        if (werr == win_wsaeconnreset or werr == win_wsaeintr) continue;

        var pfd = [1]WsaPollFd{.{
            .fd = listen_sock,
            .events = win_poll_rdnorm,
            .revents = 0,
        }};
        if (ws2.WSAPoll(&pfd, 1, 50) < 0) return error.AcceptFailed;
    }
}

pub const WindowsConnectError = error{
    Canceled,
    AccessDenied,
    PermissionDenied,
    ConnectionRefused,
    ConnectionResetByPeer,
    ConnectionTimedOut,
    Timeout,
    AddressNotAvailable,
    AddressUnavailable,
    AddressFamilyUnsupported,
    HostUnreachable,
    NetworkUnreachable,
    NetworkDown,
    ProcessFdQuotaExceeded,
    SystemFdQuotaExceeded,
    SystemResources,
    Unexpected,
};

pub const WindowsConnectedStream = struct {
    handle: SocketHandle,
    local_ip: std.Io.net.IpAddress,
};

/// Lock-free cooperative cancellation token for outbound dials and transfers.
pub const CancelToken = struct {
    canceled: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    pub fn cancel(self: *CancelToken) void {
        self.canceled.store(true, .release);
    }

    pub fn reset(self: *CancelToken) void {
        self.canceled.store(false, .release);
    }

    pub fn isCanceled(self: *const CancelToken) bool {
        return self.canceled.load(.acquire);
    }

    pub fn check(self: *const CancelToken) error{Canceled}!void {
        if (self.isCanceled()) return error.Canceled;
    }
};

/// Checks both `std.Io` task cancellation and an optional `CancelToken`.
pub fn checkCanceled(io: std.Io, token: ?*const CancelToken) error{Canceled}!void {
    try io.checkCancel();
    if (token) |tok| try tok.check();
}

fn mapWsaConnectError(werr: i32) WindowsConnectError {
    return switch (werr) {
        win_wsaeconnrefused => error.ConnectionRefused,
        win_wsaetimedout => error.ConnectionTimedOut,
        win_wsaeaddrnotavail => error.AddressNotAvailable,
        win_wsaeafnosupport => error.AddressFamilyUnsupported,
        win_wsaehostunreach => error.HostUnreachable,
        win_wsaenetunreach => error.NetworkUnreachable,
        win_wsaenetdown => error.NetworkDown,
        win_wsaenobufs => error.SystemResources,
        else => error.Unexpected,
    };
}

/// Connects a non-inheritable, permanently non-blocking Winsock2 TCP client
/// socket on Windows with cancellable 50 ms `WSAPoll` waits, IPv4-mapped IPv6
/// unwrapping, and local `getsockname` resolution. Acquires one Winsock2
/// reference on success.
pub fn windowsConnectTcp(io: std.Io, raw_ip: std.Io.net.IpAddress) WindowsConnectError!WindowsConnectedStream {
    return windowsConnectTcpBounded(io, raw_ip, null, null);
}

pub fn windowsConnectTcpBounded(
    io: std.Io,
    raw_ip: std.Io.net.IpAddress,
    deadline_ns: ?i96,
    cancel: ?*const CancelToken,
) WindowsConnectError!WindowsConnectedStream {
    if (comptime !is_windows) unreachable;
    try checkCanceled(io, cancel);
    if (deadline_ns) |dl| {
        if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.ConnectionTimedOut;
    }
    try wsaAcquire();
    errdefer wsaRelease();

    const ip = unwrapIpv4MappedIpAddress(raw_ip);
    const af: i32 = switch (ip) {
        .ip4 => win_af_inet,
        .ip6 => win_af_inet6,
    };
    const sock = openWindowsTcpSocket(af);
    if (!isValid(sock)) return mapWsaConnectError(ws2.WSAGetLastError());
    errdefer closeSocket(sock);

    if (ip == .ip6) {
        const zero: i32 = 0;
        const zero_bytes = std.mem.toBytes(zero);
        _ = ws2.setsockopt(sock, win_ipproto_ipv6, win_ipv6_v6only, &zero_bytes, @intCast(zero_bytes.len));
    }

    if (!setNonBlocking(sock)) return error.Unexpected;

    var addr_buf: [128]u8 align(8) = undefined;
    const addr_len = encodeSockaddrWindows(ip, &addr_buf);
    if (ws2.connect(sock, @ptrCast(&addr_buf), addr_len) != 0) {
        const werr = ws2.WSAGetLastError();
        if (werr != win_wsaewouldblock and werr != win_wsaeinprogress) {
            return mapWsaConnectError(werr);
        }
        while (true) {
            try checkCanceled(io, cancel);
            const wait_ms = computeSliceWaitMs(io, deadline_ns) catch return error.ConnectionTimedOut;
            var pfd = [1]WsaPollFd{.{
                .fd = sock,
                .events = win_poll_wrnorm,
                .revents = 0,
            }};
            const prc = ws2.WSAPoll(&pfd, 1, @min(wait_ms, 25));
            if (prc < 0) return mapWsaConnectError(ws2.WSAGetLastError());
            const so_err: i32 = @bitCast(getWindowsSocketU32Option(sock, win_so_error));
            if (so_err != 0) return mapWsaConnectError(so_err);
            if (prc == 0) {
                if (deadline_ns) |dl| {
                    if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.ConnectionTimedOut;
                }
                continue;
            }
            if ((pfd[0].revents & (win_poll_err | win_poll_nval)) != 0) {
                return error.ConnectionRefused;
            }
            if ((pfd[0].revents & win_poll_wrnorm) != 0) break;
            if ((pfd[0].revents & win_poll_hup) != 0) {
                return error.ConnectionRefused;
            }
        }
    }

    try checkCanceled(io, cancel);
    if (deadline_ns) |dl| {
        if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.ConnectionTimedOut;
    }

    setTcpNoDelay(sock);

    var local_buf: [128]u8 align(8) = @splat(0);
    var local_len: i32 = @intCast(local_buf.len);
    const local_ip: std.Io.net.IpAddress = if (ws2.getsockname(sock, @ptrCast(&local_buf), &local_len) == 0)
        decodeIpAddressSockaddr(&local_buf, if (local_len > 0) @intCast(local_len) else 0) orelse
            defaultUnspecifiedIp(ip)
    else
        defaultUnspecifiedIp(ip);

    return .{
        .handle = sock,
        .local_ip = local_ip,
    };
}

fn mapPosixConnectErrno(err: std.posix.E) WindowsConnectError {
    return switch (err) {
        .ACCES => error.AccessDenied,
        .PERM => error.PermissionDenied,
        .CONNREFUSED => error.ConnectionRefused,
        .CONNRESET => error.ConnectionResetByPeer,
        .TIMEDOUT => error.Timeout,
        .ADDRNOTAVAIL => error.AddressUnavailable,
        .AFNOSUPPORT => error.AddressFamilyUnsupported,
        .HOSTUNREACH => error.HostUnreachable,
        .NETUNREACH => error.NetworkUnreachable,
        .NETDOWN => error.NetworkDown,
        .MFILE => error.ProcessFdQuotaExceeded,
        .NFILE => error.SystemFdQuotaExceeded,
        .NOBUFS, .NOMEM => error.SystemResources,
        else => error.Unexpected,
    };
}

pub fn posixConnectTcpBounded(
    io: std.Io,
    raw_ip: std.Io.net.IpAddress,
    deadline_ns: ?i96,
    cancel: ?*const CancelToken,
) WindowsConnectError!WindowsConnectedStream {
    if (comptime is_windows) unreachable;
    try checkCanceled(io, cancel);
    if (deadline_ns) |dl| {
        if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.ConnectionTimedOut;
    }

    const af: u32 = switch (raw_ip) {
        .ip4 => std.posix.AF.INET,
        .ip6 => std.posix.AF.INET6,
    };
    // Zig's Darwin std.c.SOCK defines shim CLOEXEC/NONBLOCK bits (1<<15, 1<<16)
    // that the Darwin kernel socket(2) syscall rejects with EINVAL.
    const kernel_has_socket_flags = comptime (!builtin.os.tag.isDarwin() and
        builtin.os.tag != .haiku and
        @hasDecl(std.posix.SOCK, "CLOEXEC") and
        @hasDecl(std.posix.SOCK, "NONBLOCK"));
    const sock_type: u32 = if (kernel_has_socket_flags)
        std.posix.SOCK.STREAM | std.posix.SOCK.CLOEXEC | std.posix.SOCK.NONBLOCK
    else
        std.posix.SOCK.STREAM;
    const sock_rc = std.posix.system.socket(af, sock_type, std.posix.IPPROTO.TCP);
    const sock_err = std.posix.errno(sock_rc);
    if (sock_err != .SUCCESS) return mapPosixConnectErrno(sock_err);
    const fd: SocketHandle = @intCast(sock_rc);
    errdefer closeSocket(fd);

    if (!kernel_has_socket_flags) {
        if (!setCloseOnExecChecked(fd)) return error.Unexpected;
        if (!setNonBlocking(fd)) return error.Unexpected;
    }

    var sa_in: std.posix.sockaddr.in = undefined;
    var sa_in6: std.posix.sockaddr.in6 = undefined;
    const rc = switch (raw_ip) {
        .ip4 => |v4| blk: {
            sa_in = .{
                .family = std.posix.AF.INET,
                .port = std.mem.nativeToBig(u16, v4.port),
                .addr = @bitCast(v4.bytes),
            };
            break :blk std.posix.system.connect(fd, @ptrCast(&sa_in), @sizeOf(std.posix.sockaddr.in));
        },
        .ip6 => |v6| blk: {
            sa_in6 = .{
                .family = std.posix.AF.INET6,
                .port = std.mem.nativeToBig(u16, v6.port),
                .flowinfo = v6.flow,
                .addr = v6.bytes,
                .scope_id = v6.interface.index,
            };
            break :blk std.posix.system.connect(fd, @ptrCast(&sa_in6), @sizeOf(std.posix.sockaddr.in6));
        },
    };
    const conn_err = std.posix.errno(rc);
    if (conn_err != .SUCCESS) {
        if (conn_err != .INPROGRESS and conn_err != .AGAIN and conn_err != .INTR) {
            return mapPosixConnectErrno(conn_err);
        }
        var p = Poller(1){};
        if (!p.add(fd, 0, false, true)) return error.Unexpected;
        while (true) {
            try checkCanceled(io, cancel);
            const wait_ms = computeSliceWaitMs(io, deadline_ns) catch return error.ConnectionTimedOut;
            const ready = p.wait(@min(wait_ms, 25));
            if (ready == 0) {
                if (deadline_ns) |dl| {
                    if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.ConnectionTimedOut;
                }
                continue;
            }
            var so_err_code: c_int = 0;
            var so_err_len: std.posix.socklen_t = @sizeOf(c_int);
            const gso_rc = std.posix.system.getsockopt(
                fd,
                std.posix.SOL.SOCKET,
                std.posix.SO.ERROR,
                std.mem.asBytes(&so_err_code),
                &so_err_len,
            );
            if (std.posix.errno(gso_rc) != .SUCCESS) return error.Unexpected;
            if (so_err_code != 0) {
                const e: std.posix.E = @fromBackingInt(@intCast(@as(u16, @intCast(so_err_code))));
                return mapPosixConnectErrno(e);
            }
            break;
        }
    }

    try checkCanceled(io, cancel);
    if (deadline_ns) |dl| {
        if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.ConnectionTimedOut;
    }

    if (!setBlocking(fd)) return error.Unexpected;
    setTcpNoDelay(fd);

    var local_buf: [128]u8 align(8) = @splat(0);
    var local_len: std.posix.socklen_t = @intCast(local_buf.len);
    const local_ip: std.Io.net.IpAddress = if (std.posix.errno(std.posix.system.getsockname(fd, @ptrCast(&local_buf), &local_len)) == .SUCCESS)
        decodeIpAddressSockaddr(&local_buf, @intCast(local_len)) orelse defaultUnspecifiedIp(raw_ip)
    else
        defaultUnspecifiedIp(raw_ip);

    return .{
        .handle = fd,
        .local_ip = local_ip,
    };
}

fn defaultUnspecifiedIp(ip: std.Io.net.IpAddress) std.Io.net.IpAddress {
    return switch (ip) {
        .ip4 => .{ .ip4 = .{ .bytes = .{ 0, 0, 0, 0 }, .port = 0 } },
        .ip6 => .{ .ip6 = std.Io.net.Ip6Address.unspecified(0) },
    };
}

fn computeSliceWaitMs(io: std.Io, deadline_ns: ?i96) error{WouldBlock}!i32 {
    if (deadline_ns) |dl| {
        const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
        if (now_ns >= dl) return error.WouldBlock;
        const rem_ns = @min(dl - now_ns, @as(i96, 50) * std.time.ns_per_ms);
        const rem_ms: i96 = @divTrunc(rem_ns + (std.time.ns_per_ms - 1), std.time.ns_per_ms);
        return @intCast(@max(@as(i96, 1), rem_ms));
    }
    return 50;
}

pub fn windowsRecvBlocking(sock: SocketHandle, io: std.Io, buf: []u8) error{ Canceled, WouldBlock, ReadFailed }!usize {
    if (comptime !is_windows) unreachable;
    if (buf.len == 0) return 0;
    if (!isValid(sock)) return error.ReadFailed;
    try io.checkCancel();

    const timeout_ms = getWindowsSocketU32Option(sock, win_so_rcvtimeo);
    const deadline_ns: ?i96 = if (timeout_ms > 0)
        std.Io.Clock.awake.now(io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms
    else
        null;

    const len_i32: i32 = @intCast(@min(buf.len, std.math.maxInt(i32)));
    while (true) {
        try io.checkCancel();
        const n = ws2.recv(sock, buf.ptr, len_i32, 0);
        if (n >= 0) return @intCast(n);
        const werr = ws2.WSAGetLastError();
        if (werr == win_wsaeintr) continue;
        if (werr != win_wsaewouldblock and werr != win_wsaetimedout) return error.ReadFailed;

        const wait_ms = try computeSliceWaitMs(io, deadline_ns);
        var pfd = [1]WsaPollFd{.{
            .fd = sock,
            .events = win_poll_rdnorm,
            .revents = 0,
        }};
        if (ws2.WSAPoll(&pfd, 1, wait_ms) < 0) return error.ReadFailed;
    }
}

pub fn windowsSendAllBlocking(sock: SocketHandle, io: std.Io, data: []const u8) error{ Canceled, WouldBlock, WriteFailed }!void {
    if (comptime !is_windows) unreachable;
    if (data.len == 0) return;
    if (!isValid(sock)) return error.WriteFailed;
    try io.checkCancel();

    const timeout_ms = getWindowsSocketU32Option(sock, win_so_sndtimeo);
    var deadline_ns: ?i96 = if (timeout_ms > 0)
        std.Io.Clock.awake.now(io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms
    else
        null;

    var off: usize = 0;
    while (off < data.len) {
        try io.checkCancel();
        const chunk_i32: i32 = @intCast(@min(data.len - off, std.math.maxInt(i32)));
        const n = ws2.send(sock, data[off..].ptr, chunk_i32, 0);
        if (n > 0) {
            off += @intCast(n);
            if (timeout_ms > 0) {
                deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
            }
            continue;
        }
        const werr = ws2.WSAGetLastError();
        if (werr == win_wsaeintr) continue;
        if (werr != win_wsaewouldblock and werr != win_wsaetimedout) return error.WriteFailed;

        const wait_ms = try computeSliceWaitMs(io, deadline_ns);
        var pfd = [1]WsaPollFd{.{
            .fd = sock,
            .events = win_poll_wrnorm,
            .revents = 0,
        }};
        const prc = ws2.WSAPoll(&pfd, 1, wait_ms);
        if (prc < 0) return error.WriteFailed;
        if (prc > 0) {
            if ((pfd[0].revents & (win_poll_err | win_poll_nval)) != 0) {
                return error.WriteFailed;
            }
            if ((pfd[0].revents & win_poll_wrnorm) == 0) {
                const backoff_ms = @min(wait_ms, 5);
                try io.sleep(std.Io.Duration.fromMilliseconds(@intCast(backoff_ms)), .awake);
            }
        }
    }
}

/// Classification of a non-blocking `accept` failure on a listening socket:
///
/// - `.resource_exhausted`: Temporary descriptor or kernel buffer exhaustion
///   (POSIX `EMFILE`, `ENFILE`, `ENOBUFS`, `ENOMEM`, `ENOSR`; Windows
///   `WSAEMFILE`, `WSAENOBUFS`, `WSATRY_AGAIN`). The listening socket itself
///   remains open and healthy. Callers should pause accepting briefly while
///   continuing to service established connections, then retry `accept` on the
///   same listener without reopening it.
/// - `.listener_invalid`: The listening socket handle is invalid, closed, not
///   a listening stream socket, or encountered an unrecoverable stack/address
///   fault (POSIX `EBADF`, `EINVAL`, `ENOTSOCK`, `EOPNOTSUPP`, `EFAULT`;
///   Windows `WSAEBADF`, `WSAEINVAL`, `WSAENOTSOCK`, `WSAEOPNOTSUPP`,
///   `WSAEFAULT`, `WSANOTINITIALISED`, `WSAENETDOWN`). Callers must close and
///   reopen (or retire) the listener rather than retrying on the same handle.
pub const AcceptError = enum {
    resource_exhausted,
    listener_invalid,

    /// Returns `true` when the failure reflects temporary descriptor or buffer
    /// pressure and the existing listener can be retried after a brief pause.
    pub fn isRecoverable(self: AcceptError) bool {
        return self == .resource_exhausted;
    }
};

fn isPosixErrnoNamed(comptime EType: type, err: EType, comptime name: []const u8) bool {
    if (comptime @hasField(EType, name)) {
        return err == @field(EType, name);
    }
    return false;
}

fn isPosixStreamSocket(sock: SocketHandle) bool {
    if (comptime is_windows) return false;
    if (!isValid(sock)) return false;
    var sock_type: c_int = 0;
    var opt_len: std.posix.socklen_t = @sizeOf(c_int);
    const rc = std.posix.system.getsockopt(
        sock,
        std.posix.SOL.SOCKET,
        std.posix.SO.TYPE,
        @ptrCast(&sock_type),
        &opt_len,
    );
    if (std.posix.errno(rc) != .SUCCESS or opt_len != @sizeOf(c_int)) return false;
    return sock_type == std.posix.SOCK.STREAM;
}

/// Classifies a POSIX `accept` `errno` value with explicit knowledge of whether
/// the listening descriptor is a valid `SOCK_STREAM` socket on Linux (where
/// `accept(2)` can surface an already-pending `EOPNOTSUPP` from a queued TCP
/// connection while the listener itself remains valid).
pub fn classifyPosixAcceptErrorWithSocketType(err: anytype, is_linux_stream_listener: bool) ?AcceptError {
    const EType = @TypeOf(err);
    if (isPosixErrnoNamed(EType, err, "OPNOTSUPP")) {
        return if (is_linux_stream_listener) null else .listener_invalid;
    }
    if (isPosixErrnoNamed(EType, err, "SUCCESS") or
        isPosixErrnoNamed(EType, err, "AGAIN") or
        isPosixErrnoNamed(EType, err, "WOULDBLOCK") or
        isPosixErrnoNamed(EType, err, "INTR") or
        isPosixErrnoNamed(EType, err, "CONNABORTED") or
        isPosixErrnoNamed(EType, err, "PROTO") or
        isPosixErrnoNamed(EType, err, "TIMEDOUT") or
        isPosixErrnoNamed(EType, err, "NETDOWN") or
        isPosixErrnoNamed(EType, err, "NOPROTOOPT") or
        isPosixErrnoNamed(EType, err, "HOSTDOWN") or
        isPosixErrnoNamed(EType, err, "NONET") or
        isPosixErrnoNamed(EType, err, "HOSTUNREACH") or
        isPosixErrnoNamed(EType, err, "NETUNREACH"))
    {
        return null;
    }
    if (isPosixErrnoNamed(EType, err, "MFILE") or
        isPosixErrnoNamed(EType, err, "NFILE") or
        isPosixErrnoNamed(EType, err, "NOBUFS") or
        isPosixErrnoNamed(EType, err, "NOMEM") or
        isPosixErrnoNamed(EType, err, "NOSR") or
        isPosixErrnoNamed(EType, err, "PERM"))
    {
        return .resource_exhausted;
    }
    return .listener_invalid;
}

/// Classifies a POSIX `accept` `errno` value without inspecting a live socket
/// descriptor (treating `EOPNOTSUPP` as `.listener_invalid`; use
/// `classifyPosixAcceptErrorForSocket` or `classifyPosixAcceptErrorWithSocketType`
/// when `SO_TYPE` is available).
pub fn classifyPosixAcceptError(err: anytype) ?AcceptError {
    return classifyPosixAcceptErrorWithSocketType(err, false);
}

/// Classifies a POSIX `accept` `errno` for `listen_sock`, querying `SO_TYPE`
/// on Linux when `EOPNOTSUPP` occurs so a pending per-connection error on a
/// `SOCK_STREAM` listener maps to `null` (`.would_block`) while a non-stream
/// descriptor (such as `SOCK_DGRAM`) maps to `.listener_invalid`.
pub fn classifyPosixAcceptErrorForSocket(listen_sock: SocketHandle, err: anytype) ?AcceptError {
    const EType = @TypeOf(err);
    const is_linux_stream = (comptime builtin.os.tag == .linux) and
        isPosixErrnoNamed(EType, err, "OPNOTSUPP") and
        isPosixStreamSocket(listen_sock);
    return classifyPosixAcceptErrorWithSocketType(err, is_linux_stream);
}

/// Classifies a Windows Winsock2 `WSAGetLastError()` code from `accept`:
/// - Returns `null` for empty-queue or per-connection transient conditions
///   (`WSAEWOULDBLOCK`, `WSAECONNRESET`, `WSAEINTR`, `WSAEINPROGRESS`,
///   `WSAETIMEDOUT`) that map to `.would_block`.
/// - Returns `.resource_exhausted` for temporary descriptor or buffer
///   exhaustion (`WSAEMFILE`, `WSAENOBUFS`, `WSATRY_AGAIN`) where the
///   listener stays open and usable after a brief pause.
/// - Returns `.listener_invalid` for broken, uninitialized, or non-listening
///   handles (`WSAEBADF`, `WSAEINVAL`, `WSAENOTSOCK`, `WSAEOPNOTSUPP`,
///   `WSAEFAULT`, `WSANOTINITIALISED`, `WSAENETDOWN`, etc.) that require
///   reopening the listener.
pub fn classifyWindowsAcceptError(werr: i32) ?AcceptError {
    return switch (werr) {
        0,
        win_wsaewouldblock,
        win_wsaeconnreset,
        win_wsaeintr,
        win_wsaeinprogress,
        win_wsaetimedout,
        => null,
        win_wsaemfile,
        win_wsaenobufs,
        win_wsatry_again,
        => .resource_exhausted,
        else => .listener_invalid,
    };
}

pub const AcceptOutcome = union(enum) {
    accepted: SocketHandle,
    would_block,
    err: AcceptError,

    /// Returns `true` when `.err` indicates temporary descriptor or buffer
    /// exhaustion (`.resource_exhausted`) and the listener remains usable.
    pub fn isRecoverableError(self: AcceptOutcome) bool {
        return switch (self) {
            .err => |kind| kind.isRecoverable(),
            else => false,
        };
    }

    /// Returns `true` when `.err` indicates an unusable listener handle
    /// (`.listener_invalid`) that must be reopened.
    pub fn isFatalListenerError(self: AcceptOutcome) bool {
        return switch (self) {
            .err => |kind| !kind.isRecoverable(),
            else => false,
        };
    }

    pub fn errorKind(self: AcceptOutcome) ?AcceptError {
        return switch (self) {
            .err => |kind| kind,
            else => null,
        };
    }
};

pub const AcceptedPeer = struct {
    handle: SocketHandle,
    ip_v4: [4]u8 = .{ 0, 0, 0, 0 },
    port: u16 = 0,
    peer_ip: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 0, 0, 0, 0 }, .port = 0 } },
};

pub const AcceptPeerOutcome = union(enum) {
    accepted: AcceptedPeer,
    would_block,
    err: AcceptError,

    /// Returns `true` when `.err` indicates temporary descriptor or buffer
    /// exhaustion (`.resource_exhausted`) and the listener remains usable.
    pub fn isRecoverableError(self: AcceptPeerOutcome) bool {
        return switch (self) {
            .err => |kind| kind.isRecoverable(),
            else => false,
        };
    }

    /// Returns `true` when `.err` indicates an unusable listener handle
    /// (`.listener_invalid`) that must be reopened.
    pub fn isFatalListenerError(self: AcceptPeerOutcome) bool {
        return switch (self) {
            .err => |kind| !kind.isRecoverable(),
            else => false,
        };
    }

    pub fn errorKind(self: AcceptPeerOutcome) ?AcceptError {
        return switch (self) {
            .err => |kind| kind,
            else => null,
        };
    }
};

pub fn decodeIpv4Sockaddr(storage: *const [128]u8, len: usize) struct { ip_v4: [4]u8, port: u16 } {
    if (len >= 16) {
        const family = readSockaddrFamily(storage);
        if (family == native_af_inet) {
            const port = std.mem.readInt(u16, storage[2..4], .big);
            return .{
                .ip_v4 = .{ storage[4], storage[5], storage[6], storage[7] },
                .port = port,
            };
        }
        if (isInet6Family(family) and len >= 28) {
            const port = std.mem.readInt(u16, storage[2..4], .big);
            const addr6 = storage[8..24];
            const is_v6_loopback = std.mem.allEqual(u8, addr6[0..15], 0) and addr6[15] == 1;
            if (is_v6_loopback) {
                return .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port };
            }
            const is_v4_mapped = std.mem.allEqual(u8, addr6[0..10], 0) and addr6[10] == 0xff and addr6[11] == 0xff;
            if (is_v4_mapped) {
                return .{
                    .ip_v4 = .{ addr6[12], addr6[13], addr6[14], addr6[15] },
                    .port = port,
                };
            }
            return .{ .ip_v4 = .{ 0, 0, 0, 0 }, .port = port };
        }
    }
    return .{ .ip_v4 = .{ 0, 0, 0, 0 }, .port = 0 };
}

/// Non-blocking accept on a listener socket returning a non-blocking client
/// socket with both the legacy IPv4 projection and the full `std.Io.net.IpAddress`.
///
/// Retry semantics:
/// - `.would_block`: No pending connection is ready (or a queued peer aborted
///   before `accept`); continue normal readiness polling.
/// - `.err => .resource_exhausted`: Temporary descriptor or kernel buffer
///   exhaustion (`EMFILE`, `ENFILE`, `ENOBUFS`, `ENOMEM`, `WSAEMFILE`,
///   `WSAENOBUFS`). The listener socket remains valid; pause accepting briefly
///   while servicing existing connections and retry on the same listener.
/// - `.err => .listener_invalid`: The listener handle is closed, invalid, or
///   not listening (`EBADF`, `EINVAL`, `ENOTSOCK`, `EOPNOTSUPP`, `WSAEBADF`,
///   `WSAEINVAL`, `WSAENOTSOCK`, `WSAEOPNOTSUPP`) and must be reopened.
pub fn acceptPeerNonBlocking(listen_sock: SocketHandle) AcceptPeerOutcome {
    if (!isValid(listen_sock)) return .{ .err = .listener_invalid };
    wsaEnsureInitialized() catch return .{ .err = .resource_exhausted };
    if (!setNonBlocking(listen_sock)) {
        if (comptime is_windows) {
            const kind = classifyWindowsAcceptError(ws2.WSAGetLastError()) orelse return .would_block;
            return .{ .err = kind };
        }
        return .{ .err = .listener_invalid };
    }
    var addr_storage: [128]u8 align(8) = @splat(0);
    if (comptime is_windows) {
        var addr_len: i32 = @intCast(addr_storage.len);
        const client = ws2.accept(listen_sock, @ptrCast(&addr_storage), &addr_len);
        if (isValid(client)) {
            setCloseOnExec(client);
            setTcpNoDelay(client);
            if (!setNonBlocking(client)) {
                closeSocket(client);
                return .{ .err = .resource_exhausted };
            }
            const len_usize: usize = if (addr_len > 0) @intCast(addr_len) else 0;
            const peer = decodeIpv4Sockaddr(&addr_storage, len_usize);
            const peer_ip = decodeIpAddressSockaddr(&addr_storage, len_usize) orelse
                std.Io.net.IpAddress{ .ip4 = .{ .bytes = peer.ip_v4, .port = peer.port } };
            return .{ .accepted = .{
                .handle = client,
                .ip_v4 = peer.ip_v4,
                .port = peer.port,
                .peer_ip = peer_ip,
            } };
        }
        const kind = classifyWindowsAcceptError(ws2.WSAGetLastError()) orelse return .would_block;
        return .{ .err = kind };
    } else {
        var addr_len: std.posix.socklen_t = @intCast(addr_storage.len);
        const rc = std.posix.system.accept(listen_sock, @ptrCast(&addr_storage), &addr_len);
        const err = std.posix.errno(rc);
        if (err == .SUCCESS) {
            const client: SocketHandle = @intCast(rc);
            setCloseOnExec(client);
            setTcpNoDelay(client);
            if (!setNonBlocking(client)) {
                closeSocket(client);
                return .{ .err = .resource_exhausted };
            }
            const len_usize: usize = @intCast(addr_len);
            const peer = decodeIpv4Sockaddr(&addr_storage, len_usize);
            const peer_ip = decodeIpAddressSockaddr(&addr_storage, len_usize) orelse
                std.Io.net.IpAddress{ .ip4 = .{ .bytes = peer.ip_v4, .port = peer.port } };
            return .{ .accepted = .{
                .handle = client,
                .ip_v4 = peer.ip_v4,
                .port = peer.port,
                .peer_ip = peer_ip,
            } };
        }
        const kind = classifyPosixAcceptErrorForSocket(listen_sock, err) orelse return .would_block;
        return .{ .err = kind };
    }
}

/// Non-blocking accept on a listener socket returning a non-blocking client socket.
/// Preserves the `AcceptError` payload on `.err` so callers can distinguish
/// recoverable descriptor/buffer pressure (`.resource_exhausted`, retry after
/// a brief pause) from a broken listener (`.listener_invalid`, reopen listener).
pub fn acceptNonBlocking(listen_sock: SocketHandle) AcceptOutcome {
    return switch (acceptPeerNonBlocking(listen_sock)) {
        .accepted => |peer| .{ .accepted = peer.handle },
        .would_block => .would_block,
        .err => |kind| .{ .err = kind },
    };
}

/// Non-blocking accept on a listener socket for `TcpListener.acceptIfReady`.
/// On POSIX, places the accepted client socket in blocking mode (`O_NONBLOCK`
/// cleared, non-inheritable) and restores the listener socket's original
/// blocking flags. On Windows, keeps both the listener and accepted client
/// sockets permanently non-blocking (`FIONBIO = 1`) because `TcpStream.read`
/// and `TcpStream.writeAll` wait via `WSAPoll`.
pub fn acceptBlockingClientNonBlocking(listen_sock: SocketHandle) AcceptPeerOutcome {
    if (!isValid(listen_sock)) return .{ .err = .listener_invalid };
    wsaEnsureInitialized() catch return .{ .err = .resource_exhausted };
    const orig_flags = if (comptime !is_windows) blk: {
        const fl = std.posix.system.fcntl(listen_sock, std.posix.F.GETFL, @as(usize, 0));
        const fl_err = std.posix.errno(fl);
        if (fl_err != .SUCCESS) {
            const kind = classifyPosixAcceptError(fl_err) orelse return .would_block;
            return .{ .err = kind };
        }
        break :blk fl;
    } else 0;
    if (!setNonBlocking(listen_sock)) {
        if (comptime is_windows) {
            const kind = classifyWindowsAcceptError(ws2.WSAGetLastError()) orelse return .would_block;
            return .{ .err = kind };
        }
        return .{ .err = .listener_invalid };
    }
    defer {
        if (comptime !is_windows) {
            if (std.posix.errno(orig_flags) == .SUCCESS) {
                const raw_orig: usize = if (@typeInfo(@TypeOf(orig_flags)).int.signedness == .signed)
                    @intCast(orig_flags)
                else
                    orig_flags;
                _ = std.posix.system.fcntl(listen_sock, std.posix.F.SETFL, raw_orig);
            }
        }
    }
    var addr_storage: [128]u8 align(8) = @splat(0);
    if (comptime is_windows) {
        var addr_len: i32 = @intCast(addr_storage.len);
        const client = ws2.accept(listen_sock, @ptrCast(&addr_storage), &addr_len);
        if (isValid(client)) {
            setCloseOnExec(client);
            setTcpNoDelay(client);
            if (!setNonBlocking(client)) {
                closeSocket(client);
                return .{ .err = .resource_exhausted };
            }
            const len_usize: usize = if (addr_len > 0) @intCast(addr_len) else 0;
            const peer = decodeIpv4Sockaddr(&addr_storage, len_usize);
            const peer_ip = decodeIpAddressSockaddr(&addr_storage, len_usize) orelse
                std.Io.net.IpAddress{ .ip4 = .{ .bytes = peer.ip_v4, .port = peer.port } };
            return .{ .accepted = .{
                .handle = client,
                .ip_v4 = peer.ip_v4,
                .port = peer.port,
                .peer_ip = peer_ip,
            } };
        }
        const kind = classifyWindowsAcceptError(ws2.WSAGetLastError()) orelse return .would_block;
        return .{ .err = kind };
    } else {
        var addr_len: std.posix.socklen_t = @intCast(addr_storage.len);
        const rc = std.posix.system.accept(listen_sock, @ptrCast(&addr_storage), &addr_len);
        const err = std.posix.errno(rc);
        if (err == .SUCCESS) {
            const client: SocketHandle = @intCast(rc);
            setCloseOnExec(client);
            setTcpNoDelay(client);
            if (!setBlocking(client)) {
                closeSocket(client);
                return .{ .err = .resource_exhausted };
            }
            const len_usize: usize = @intCast(addr_len);
            const peer = decodeIpv4Sockaddr(&addr_storage, len_usize);
            const peer_ip = decodeIpAddressSockaddr(&addr_storage, len_usize) orelse
                std.Io.net.IpAddress{ .ip4 = .{ .bytes = peer.ip_v4, .port = peer.port } };
            return .{ .accepted = .{
                .handle = client,
                .ip_v4 = peer.ip_v4,
                .port = peer.port,
                .peer_ip = peer_ip,
            } };
        }
        const kind = classifyPosixAcceptErrorForSocket(listen_sock, err) orelse return .would_block;
        return .{ .err = kind };
    }
}

pub fn closeSocket(sock: SocketHandle) void {
    if (!isValid(sock)) return;
    if (comptime is_windows) {
        if (ws2.closesocket(sock) != 0 and ws2.WSAGetLastError() == win_wsaewouldblock) {
            const no_linger = WsaLinger{ .l_onoff = 0, .l_linger = 0 };
            const linger_bytes = std.mem.toBytes(no_linger);
            _ = ws2.setsockopt(sock, win_sol_socket, win_so_linger, &linger_bytes, @intCast(linger_bytes.len));
            _ = ws2.closesocket(sock);
        }
    } else {
        _ = std.posix.system.close(sock);
    }
}

pub const ReadOutcome = union(enum) {
    bytes: usize,
    would_block,
    eof,
    err,
};

pub fn recvNonBlocking(sock: SocketHandle, buf: []u8) ReadOutcome {
    if (!isValid(sock) or buf.len == 0) return .err;
    if (comptime is_windows) {
        const len_i32: i32 = @intCast(@min(buf.len, std.math.maxInt(i32)));
        const n = ws2.recv(sock, buf.ptr, len_i32, 0);
        if (n > 0) return .{ .bytes = @intCast(n) };
        if (n == 0) return .eof;
        if (ws2.WSAGetLastError() == win_wsaewouldblock) return .would_block;
        return .err;
    } else {
        const rc = std.posix.system.recvfrom(sock, buf.ptr, buf.len, std.posix.MSG.DONTWAIT, null, null);
        const n: isize = @bitCast(rc);
        if (n > 0) return .{ .bytes = @intCast(n) };
        if (n == 0) return .eof;
        const e = std.posix.errno(rc);
        if (e == .AGAIN or e == .INTR) return .would_block;
        return .err;
    }
}

pub const WriteOutcome = union(enum) {
    bytes: usize,
    would_block,
    err,
};

pub fn sendNonBlocking(sock: SocketHandle, data: []const u8) WriteOutcome {
    if (!isValid(sock) or data.len == 0) return .err;
    if (comptime is_windows) {
        const len_i32: i32 = @intCast(@min(data.len, std.math.maxInt(i32)));
        const n = ws2.send(sock, data.ptr, len_i32, 0);
        if (n > 0) return .{ .bytes = @intCast(n) };
        if (ws2.WSAGetLastError() == win_wsaewouldblock) return .would_block;
        return .err;
    } else {
        const send_flags: u32 = std.posix.MSG.DONTWAIT | (if (@hasDecl(std.posix.MSG, "NOSIGNAL")) std.posix.MSG.NOSIGNAL else 0);
        const rc = std.posix.system.sendto(sock, data.ptr, data.len, send_flags, null, 0);
        const n: isize = @bitCast(rc);
        if (n > 0) return .{ .bytes = @intCast(n) };
        const e = std.posix.errno(rc);
        if (e == .AGAIN or e == .INTR) return .would_block;
        return .err;
    }
}

pub const ReadyEntry = struct {
    sock: SocketHandle,
    token: usize,
    readable: bool,
    writable: bool,
    err: bool,
};

/// Fixed-capacity cross-platform readiness poller (`poll` on POSIX, `WSAPoll` on Windows).
pub fn Poller(comptime max_fds: usize) type {
    comptime {
        assert(max_fds > 0 and max_fds <= 1024);
    }

    const NativePollFd = if (is_windows) WsaPollFd else std.posix.pollfd;

    return struct {
        const Self = @This();

        fds: [max_fds]NativePollFd = undefined,
        tokens: [max_fds]usize = undefined,
        len: usize = 0,

        pub fn clear(self: *Self) void {
            self.len = 0;
        }

        pub fn add(self: *Self, sock: SocketHandle, token: usize, want_read: bool, want_write: bool) bool {
            if (!isValid(sock) or self.len >= max_fds) return false;
            if (comptime is_windows) {
                var ev: i16 = 0;
                if (want_read) ev |= win_poll_rdnorm;
                if (want_write) ev |= win_poll_wrnorm;
                self.fds[self.len] = .{ .fd = sock, .events = ev, .revents = 0 };
            } else {
                var ev: i16 = 0;
                if (want_read) ev |= std.posix.POLL.IN;
                if (want_write) ev |= std.posix.POLL.OUT;
                self.fds[self.len] = .{ .fd = sock, .events = ev, .revents = 0 };
            }
            self.tokens[self.len] = token;
            self.len += 1;
            return true;
        }

        /// Blocks up to `timeout_ms` waiting for socket readiness. Returns number of ready entries
        /// (or 0 on timeout / `EINTR` so caller deadline loops recompute remaining wall-clock budget).
        pub fn wait(self: *Self, timeout_ms: i32) usize {
            if (self.len == 0) return 0;
            if (comptime is_windows) {
                wsaEnsureInitialized() catch return 0;
                const rc = ws2.WSAPoll(&self.fds, @intCast(self.len), timeout_ms);
                return if (rc > 0) @intCast(rc) else 0;
            } else {
                const rc = std.posix.system.poll(&self.fds, @intCast(self.len), timeout_ms);
                return if (std.posix.errno(rc) == .SUCCESS and rc > 0) @intCast(rc) else 0;
            }
        }

        pub fn entry(self: *const Self, idx: usize) ReadyEntry {
            assert(idx < self.len);
            const pfd = self.fds[idx];
            if (comptime is_windows) {
                return .{
                    .sock = pfd.fd,
                    .token = self.tokens[idx],
                    .readable = (pfd.revents & win_poll_rdnorm) != 0 or ((pfd.events & win_poll_rdnorm) != 0 and (pfd.revents & win_poll_hup) != 0),
                    .writable = (pfd.revents & win_poll_wrnorm) != 0,
                    .err = (pfd.revents & (win_poll_err | win_poll_nval)) != 0,
                };
            } else {
                return .{
                    .sock = pfd.fd,
                    .token = self.tokens[idx],
                    .readable = (pfd.revents & (std.posix.POLL.IN | std.posix.POLL.HUP)) != 0,
                    .writable = (pfd.revents & std.posix.POLL.OUT) != 0,
                    .err = (pfd.revents & (std.posix.POLL.ERR | std.posix.POLL.NVAL)) != 0,
                };
            }
        }
    };
}

test "Poller detects live loopback TCP readiness and non-blocking recv/send" {
    const os_driver = @import("os_driver.zig");
    const io = std.testing.io;

    var listener = try os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    var cli = try os_driver.TcpStream.connect(io, listener.bound_addr);
    defer cli.close(io);

    var p = Poller(4){};
    try std.testing.expect(p.add(listener.handle(), 0, true, false));
    try std.testing.expect(p.wait(1000) >= 1);
    const e0 = p.entry(0);
    try std.testing.expect(e0.readable);
    try std.testing.expect(!e0.err);

    var srv = try listener.accept(io);
    defer srv.close(io);
    try std.testing.expect(setNonBlocking(srv.handle()));

    try cli.writeAll(io, "poller-ok");

    var rx: [32]u8 = undefined;
    var total_rx: usize = 0;
    for (0..8) |_| {
        p.clear();
        try std.testing.expect(p.add(srv.handle(), 42, true, false));
        try std.testing.expect(p.wait(1000) >= 1);
        const e1 = p.entry(0);
        try std.testing.expectEqual(@as(usize, 42), e1.token);
        try std.testing.expect(e1.readable);
        switch (recvNonBlocking(srv.handle(), rx[total_rx..])) {
            .bytes => |n| {
                total_rx += n;
                if (total_rx >= "poller-ok".len) break;
            },
            .would_block => continue,
            else => return error.UnexpectedRecvOutcome,
        }
    }
    try std.testing.expectEqualStrings("poller-ok", rx[0..total_rx]);
}

fn writeNativeTestFamily(storage: *[128]u8, total_len: u8, family: u16) void {
    if (comptime has_bsd_sockaddr_len) {
        storage[0] = total_len;
        storage[1] = @intCast(family);
    } else {
        std.mem.writeInt(u16, storage[0..2], family, native_endian);
    }
}

test "decodeIpv4Sockaddr maps AF_INET6 loopback, v4-mapped, and rejects remote IPv6 as 0.0.0.0" {
    var storage: [128]u8 align(8) = @splat(0);
    // 1. AF_INET6 ::1 (loopback) -> 127.0.0.1:8443
    writeNativeTestFamily(&storage, 28, native_af_inet6);
    std.mem.writeInt(u16, storage[2..4], 8443, .big);
    storage[23] = 1;
    const lo = decodeIpv4Sockaddr(&storage, 28);
    try std.testing.expectEqual([4]u8{ 127, 0, 0, 1 }, lo.ip_v4);
    try std.testing.expectEqual(@as(u16, 8443), lo.port);

    // 2. AF_INET6 ::ffff:203.0.113.9 (v4-mapped) -> 203.0.113.9
    storage = @splat(0);
    writeNativeTestFamily(&storage, 28, native_af_inet6);
    std.mem.writeInt(u16, storage[2..4], 9000, .big);
    storage[18] = 0xff;
    storage[19] = 0xff;
    storage[20] = 203;
    storage[21] = 0;
    storage[22] = 113;
    storage[23] = 9;
    const mapped = decodeIpv4Sockaddr(&storage, 28);
    try std.testing.expectEqual([4]u8{ 203, 0, 113, 9 }, mapped.ip_v4);

    // 3. Remote IPv6 2001:db8::1 -> 0.0.0.0 (never 127.0.0.1)
    storage = @splat(0);
    writeNativeTestFamily(&storage, 28, native_af_inet6);
    std.mem.writeInt(u16, storage[2..4], 9001, .big);
    storage[8] = 0x20;
    storage[9] = 0x01;
    storage[23] = 1;
    const remote6 = decodeIpv4Sockaddr(&storage, 28);
    try std.testing.expectEqual([4]u8{ 0, 0, 0, 0 }, remote6.ip_v4);
}

test "encodeSockaddrWindows, decodeIpAddressSockaddr, and unwrapIpv4MappedIpAddress validate layouts" {
    var storage: [128]u8 align(8) = undefined;

    const v4_in = std.Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 8080 } };
    const v4_len = encodeSockaddrWindows(v4_in, &storage);
    try std.testing.expectEqual(@as(i32, 16), v4_len);
    try std.testing.expectEqual(@as(u16, @intCast(win_af_inet)), std.mem.readInt(u16, storage[0..2], .little));
    try std.testing.expectEqual(@as(u16, 8080), std.mem.readInt(u16, storage[2..4], .big));
    writeNativeTestFamily(&storage, 16, native_af_inet);
    const v4_out = decodeIpAddressSockaddr(&storage, @intCast(v4_len)) orelse return error.DecodeFailed;
    try std.testing.expectEqual([4]u8{ 127, 0, 0, 1 }, v4_out.ip4.bytes);
    try std.testing.expectEqual(@as(u16, 8080), v4_out.ip4.port);

    // Truncated IPv4 (< 16 bytes) and bogus family 512 (0x0200) must be rejected.
    try std.testing.expect(decodeIpAddressSockaddr(&storage, 8) == null);
    writeNativeTestFamily(&storage, 16, 255);
    if (comptime !has_bsd_sockaddr_len) {
        std.mem.writeInt(u16, storage[0..2], 512, native_endian);
    }
    try std.testing.expect(decodeIpAddressSockaddr(&storage, 16) == null);

    const v6_in = std.Io.net.IpAddress{ .ip6 = .{
        .bytes = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        .port = 9443,
        .flow = 0x01020304,
        .interface = .{ .index = 3 },
    } };
    const v6_len = encodeSockaddrWindows(v6_in, &storage);
    try std.testing.expectEqual(@as(i32, 28), v6_len);
    try std.testing.expectEqual(@as(u16, @intCast(win_af_inet6)), std.mem.readInt(u16, storage[0..2], .little));
    try std.testing.expectEqual(@as(u32, 0x01020304), std.mem.readInt(u32, storage[4..8], native_endian));
    try std.testing.expectEqual(@as(u32, 3), std.mem.readInt(u32, storage[24..28], .little));
    writeNativeTestFamily(&storage, 28, native_af_inet6);
    std.mem.writeInt(u32, storage[24..28], 3, native_endian);
    const v6_out = decodeIpAddressSockaddr(&storage, @intCast(v6_len)) orelse return error.DecodeFailed;
    try std.testing.expectEqual(v6_in.ip6.bytes, v6_out.ip6.bytes);
    try std.testing.expectEqual(@as(u16, 9443), v6_out.ip6.port);
    try std.testing.expectEqual(@as(u32, 0x01020304), v6_out.ip6.flow);
    try std.testing.expectEqual(@as(u32, 3), v6_out.ip6.interface.index);

    if (comptime !is_windows) {
        var native_in6: std.posix.sockaddr.in6 = std.mem.zeroes(std.posix.sockaddr.in6);
        native_in6.family = std.posix.AF.INET6;
        native_in6.port = std.mem.nativeToBig(u16, 9443);
        native_in6.flowinfo = 0x12345678;
        native_in6.addr = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
        native_in6.scope_id = 3;
        storage = @splat(0);
        @memcpy(storage[0..@sizeOf(std.posix.sockaddr.in6)], std.mem.asBytes(&native_in6));
        const native_v6 = decodeIpAddressSockaddr(&storage, @sizeOf(std.posix.sockaddr.in6)) orelse return error.DecodeFailed;
        try std.testing.expectEqual(@as(u16, 9443), native_v6.ip6.port);
        try std.testing.expectEqual(@as(u32, 0x12345678), native_v6.ip6.flow);
        try std.testing.expectEqual(@as(u32, 3), native_v6.ip6.interface.index);
    }

    // Foreign-OS AF_INET6 values must be rejected on the current target.
    const foreign_af6: u16 = if (native_af_inet6 == 10) 28 else 10;
    writeNativeTestFamily(&storage, 28, foreign_af6);
    try std.testing.expect(decodeIpAddressSockaddr(&storage, 28) == null);

    // IPv4-mapped IPv6 unwraps to IPv4 while pure IPv6 remains IPv6.
    const mapped_v6 = std.Io.net.IpAddress{ .ip6 = .{
        .bytes = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 42 },
        .port = 443,
    } };
    const unwrapped = unwrapIpv4MappedIpAddress(mapped_v6);
    try std.testing.expectEqual([4]u8{ 192, 0, 2, 42 }, unwrapped.ip4.bytes);
    try std.testing.expectEqual(@as(u16, 443), unwrapped.ip4.port);
    try std.testing.expect(unwrapIpv4MappedIpAddress(v6_in) == .ip6);
}

test "classifyPosixAcceptError and classifyWindowsAcceptError distinguish transient, resource, and fatal listener errors" {
    const SyntheticPosixErrno = enum {
        SUCCESS,
        AGAIN,
        WOULDBLOCK,
        INTR,
        CONNABORTED,
        PROTO,
        PERM,
        TIMEDOUT,
        NETDOWN,
        NOPROTOOPT,
        HOSTDOWN,
        NONET,
        HOSTUNREACH,
        NETUNREACH,
        MFILE,
        NFILE,
        NOBUFS,
        NOMEM,
        NOSR,
        BADF,
        INVAL,
        NOTSOCK,
        OPNOTSUPP,
        FAULT,
        ACCES,
    };

    const transient_posix = [_]SyntheticPosixErrno{
        .SUCCESS,
        .AGAIN,
        .WOULDBLOCK,
        .INTR,
        .CONNABORTED,
        .PROTO,
        .TIMEDOUT,
        .NETDOWN,
        .NOPROTOOPT,
        .HOSTDOWN,
        .NONET,
        .HOSTUNREACH,
        .NETUNREACH,
    };
    for (transient_posix) |e| {
        try std.testing.expect(classifyPosixAcceptError(e) == null);
    }

    const recoverable_posix = [_]SyntheticPosixErrno{
        .MFILE,
        .NFILE,
        .NOBUFS,
        .NOMEM,
        .NOSR,
        .PERM,
    };
    for (recoverable_posix) |e| {
        const kind = classifyPosixAcceptError(e) orelse return error.ExpectedAcceptError;
        try std.testing.expectEqual(AcceptError.resource_exhausted, kind);
        try std.testing.expect(kind.isRecoverable());
        const out = AcceptOutcome{ .err = kind };
        try std.testing.expect(out.isRecoverableError());
        try std.testing.expect(!out.isFatalListenerError());
        try std.testing.expectEqual(@as(?AcceptError, .resource_exhausted), out.errorKind());
    }

    try std.testing.expect(classifyPosixAcceptErrorWithSocketType(SyntheticPosixErrno.OPNOTSUPP, true) == null);
    try std.testing.expectEqual(
        @as(?AcceptError, .listener_invalid),
        classifyPosixAcceptErrorWithSocketType(SyntheticPosixErrno.OPNOTSUPP, false),
    );

    const fatal_posix = [_]SyntheticPosixErrno{
        .BADF,
        .INVAL,
        .NOTSOCK,
        .FAULT,
        .ACCES,
    };
    for (fatal_posix) |e| {
        const kind = classifyPosixAcceptError(e) orelse return error.ExpectedAcceptError;
        try std.testing.expectEqual(AcceptError.listener_invalid, kind);
        try std.testing.expect(!kind.isRecoverable());
        const out = AcceptOutcome{ .err = kind };
        try std.testing.expect(!out.isRecoverableError());
        try std.testing.expect(out.isFatalListenerError());
        try std.testing.expectEqual(@as(?AcceptError, .listener_invalid), out.errorKind());
    }

    if (comptime !is_windows) {
        try std.testing.expect(classifyPosixAcceptError(std.posix.E.AGAIN) == null);
        try std.testing.expect(classifyPosixAcceptError(std.posix.E.INTR) == null);
        try std.testing.expect(classifyPosixAcceptError(std.posix.E.CONNABORTED) == null);
        try std.testing.expectEqual(@as(?AcceptError, .resource_exhausted), classifyPosixAcceptError(std.posix.E.MFILE));
        try std.testing.expectEqual(@as(?AcceptError, .resource_exhausted), classifyPosixAcceptError(std.posix.E.NFILE));
        try std.testing.expectEqual(@as(?AcceptError, .resource_exhausted), classifyPosixAcceptError(std.posix.E.NOBUFS));
        try std.testing.expectEqual(@as(?AcceptError, .resource_exhausted), classifyPosixAcceptError(std.posix.E.NOMEM));
        try std.testing.expectEqual(@as(?AcceptError, .listener_invalid), classifyPosixAcceptError(std.posix.E.BADF));
        try std.testing.expectEqual(@as(?AcceptError, .listener_invalid), classifyPosixAcceptError(std.posix.E.INVAL));
        try std.testing.expectEqual(@as(?AcceptError, .listener_invalid), classifyPosixAcceptError(std.posix.E.NOTSOCK));
        try std.testing.expectEqual(@as(?AcceptError, .listener_invalid), classifyPosixAcceptError(std.posix.E.OPNOTSUPP));
    }

    // Windows Winsock2 error table verification (runs on all targets).
    const transient_win = [_]i32{
        0,
        win_wsaewouldblock,
        win_wsaeconnreset,
        win_wsaeintr,
        win_wsaeinprogress,
        win_wsaetimedout,
    };
    for (transient_win) |werr| {
        try std.testing.expect(classifyWindowsAcceptError(werr) == null);
    }

    const recoverable_win = [_]i32{
        win_wsaemfile,
        win_wsaenobufs,
        win_wsatry_again,
    };
    for (recoverable_win) |werr| {
        const kind = classifyWindowsAcceptError(werr) orelse return error.ExpectedAcceptError;
        try std.testing.expectEqual(AcceptError.resource_exhausted, kind);
        try std.testing.expect(kind.isRecoverable());
        const peer_out = AcceptPeerOutcome{ .err = kind };
        try std.testing.expect(peer_out.isRecoverableError());
        try std.testing.expect(!peer_out.isFatalListenerError());
        try std.testing.expectEqual(@as(?AcceptError, .resource_exhausted), peer_out.errorKind());
    }

    const fatal_win = [_]i32{
        win_wsaebadf,
        win_wsaefault,
        win_wsaeinval,
        win_wsaenotsock,
        win_wsaeopnotsupp,
        win_wsaenetdown,
        win_wsanotinitialised,
    };
    for (fatal_win) |werr| {
        const kind = classifyWindowsAcceptError(werr) orelse return error.ExpectedAcceptError;
        try std.testing.expectEqual(AcceptError.listener_invalid, kind);
        try std.testing.expect(!kind.isRecoverable());
        const peer_out = AcceptPeerOutcome{ .err = kind };
        try std.testing.expect(!peer_out.isRecoverableError());
        try std.testing.expect(peer_out.isFatalListenerError());
        try std.testing.expectEqual(@as(?AcceptError, .listener_invalid), peer_out.errorKind());
    }
}

test "acceptNonBlocking reports listener_invalid on invalid, non-listening, and non-stream sockets" {
    const inv_out = acceptNonBlocking(invalid_socket);
    try std.testing.expect(inv_out.isFatalListenerError());
    try std.testing.expect(!inv_out.isRecoverableError());
    try std.testing.expectEqual(@as(?AcceptError, .listener_invalid), inv_out.errorKind());

    const inv_peer_out = acceptPeerNonBlocking(invalid_socket);
    try std.testing.expect(inv_peer_out.isFatalListenerError());
    try std.testing.expectEqual(@as(?AcceptError, .listener_invalid), inv_peer_out.errorKind());

    const inv_blk_out = acceptBlockingClientNonBlocking(invalid_socket);
    try std.testing.expect(inv_blk_out.isFatalListenerError());
    try std.testing.expectEqual(@as(?AcceptError, .listener_invalid), inv_blk_out.errorKind());

    if (comptime !is_windows) {
        // Unbound / non-listening TCP socket returns EINVAL -> .listener_invalid.
        const raw_rc = std.posix.system.socket(std.posix.AF.INET, std.posix.SOCK.STREAM, 0);
        if (std.posix.errno(raw_rc) == .SUCCESS) {
            const non_listening_fd: SocketHandle = @intCast(raw_rc);
            defer closeSocket(non_listening_fd);
            const nl_out = acceptNonBlocking(non_listening_fd);
            try std.testing.expect(nl_out.isFatalListenerError());
            try std.testing.expectEqual(@as(?AcceptError, .listener_invalid), nl_out.errorKind());
        }
        // Non-stream UDP socket returns EOPNOTSUPP with SO_TYPE != SOCK_STREAM -> .listener_invalid.
        const udp_rc = std.posix.system.socket(std.posix.AF.INET, std.posix.SOCK.DGRAM, 0);
        if (std.posix.errno(udp_rc) == .SUCCESS) {
            const udp_fd: SocketHandle = @intCast(udp_rc);
            defer closeSocket(udp_fd);
            const udp_out = acceptNonBlocking(udp_fd);
            try std.testing.expect(udp_out.isFatalListenerError());
            try std.testing.expectEqual(@as(?AcceptError, .listener_invalid), udp_out.errorKind());
        }
    }
}
