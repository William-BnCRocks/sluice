//! nb_connect: Cross-platform non-blocking TCP client connect and socket
//! readiness helpers built on `core_io.poller`. Supports Linux, macOS/BSD,
//! and Windows with balanced Winsock2 refcounting and zero heap allocation.

const std = @import("std");
const builtin = @import("builtin");
const poller = @import("poller.zig");
const os_driver = @import("os_driver.zig");

const is_windows = builtin.os.tag == .windows;
const win_af_inet: i32 = 2;
const win_af_inet6: i32 = 23;
const win_sock_stream: i32 = 1;
const win_ipproto_tcp: i32 = 6;
const win_ipproto_ipv6: i32 = 41;
const win_ipv6_v6only: i32 = 27;
const win_sol_socket: i32 = 0xffff;
const win_so_error: i32 = 0x1007;
const win_wsa_flag_overlapped: u32 = 0x01;
const win_wsa_flag_no_handle_inherit: u32 = 0x80;
const win_wsaewouldblock: i32 = 10035;
const win_wsaeinprogress: i32 = 10036;
const win_wsaeafnosupport: i32 = 10047;
const win_wsaenobufs: i32 = 10055;

const ws2 = if (is_windows) struct {
    extern "ws2_32" fn WSASocketW(
        af: i32,
        sock_type: i32,
        protocol: i32,
        lpProtocolInfo: ?*anyopaque,
        g: u32,
        dwFlags: u32,
    ) callconv(.winapi) poller.SocketHandle;
    extern "ws2_32" fn socket(af: i32, sock_type: i32, protocol: i32) callconv(.winapi) poller.SocketHandle;
    extern "ws2_32" fn connect(s: poller.SocketHandle, name: *const anyopaque, namelen: i32) callconv(.winapi) i32;
    extern "ws2_32" fn setsockopt(s: poller.SocketHandle, level: i32, optname: i32, optval: [*]const u8, optlen: i32) callconv(.winapi) i32;
    extern "ws2_32" fn getsockopt(s: poller.SocketHandle, level: i32, optname: i32, optval: [*]u8, optlen: *i32) callconv(.winapi) i32;
    extern "ws2_32" fn WSAGetLastError() callconv(.winapi) i32;
} else struct {};

pub const ConnectStartOutcome = union(enum) {
    connected: poller.SocketHandle,
    in_progress: poller.SocketHandle,
    err,
};

pub const ConnectPollOutcome = enum {
    connected,
    in_progress,
    err,
};

/// Initiates a non-blocking, close-on-exec TCP connection to `raw_ip`.
/// On Windows, acquires one Winsock2 reference on `.connected` or `.in_progress`;
/// callers must release the returned handle via `closeNonBlockingSocket`.
pub fn startConnectNonBlocking(raw_ip: std.Io.net.IpAddress) ConnectStartOutcome {
    if (comptime is_windows) {
        poller.wsaAcquire() catch return .err;
        const ip = poller.unwrapIpv4MappedIpAddress(raw_ip);
        const af: i32 = switch (ip) {
            .ip4 => win_af_inet,
            .ip6 => win_af_inet6,
        };
        var sock = ws2.WSASocketW(
            af,
            win_sock_stream,
            win_ipproto_tcp,
            null,
            0,
            win_wsa_flag_overlapped | win_wsa_flag_no_handle_inherit,
        );
        if (!poller.isValid(sock)) {
            const werr = ws2.WSAGetLastError();
            if (werr != win_wsaeafnosupport and werr != win_wsaenobufs) {
                sock = ws2.socket(af, win_sock_stream, win_ipproto_tcp);
            }
        }
        if (!poller.isValid(sock)) {
            poller.wsaRelease();
            return .err;
        }
        poller.setCloseOnExec(sock);
        if (ip == .ip6) {
            const zero: i32 = 0;
            const zero_bytes = std.mem.toBytes(zero);
            _ = ws2.setsockopt(sock, win_ipproto_ipv6, win_ipv6_v6only, &zero_bytes, @intCast(zero_bytes.len));
        }
        if (!poller.setNonBlocking(sock)) {
            poller.closeSocket(sock);
            poller.wsaRelease();
            return .err;
        }
        var addr_buf: [128]u8 align(8) = undefined;
        const addr_len = poller.encodeSockaddrWindows(ip, &addr_buf);
        if (ws2.connect(sock, @ptrCast(&addr_buf), addr_len) == 0) {
            poller.setTcpNoDelay(sock);
            return .{ .connected = sock };
        }
        const werr = ws2.WSAGetLastError();
        if (werr == win_wsaewouldblock or werr == win_wsaeinprogress) {
            return .{ .in_progress = sock };
        }
        poller.closeSocket(sock);
        poller.wsaRelease();
        return .err;
    } else {
        const af: u32 = switch (raw_ip) {
            .ip4 => std.posix.AF.INET,
            .ip6 => std.posix.AF.INET6,
        };
        const kernel_has_socket_flags = comptime (!builtin.os.tag.isDarwin() and
            builtin.os.tag != .haiku and
            @hasDecl(std.posix.SOCK, "CLOEXEC") and
            @hasDecl(std.posix.SOCK, "NONBLOCK"));
        const sock_type: u32 = if (kernel_has_socket_flags)
            std.posix.SOCK.STREAM | std.posix.SOCK.CLOEXEC | std.posix.SOCK.NONBLOCK
        else
            std.posix.SOCK.STREAM;
        const sock_rc = std.posix.system.socket(af, sock_type, std.posix.IPPROTO.TCP);
        if (std.posix.errno(sock_rc) != .SUCCESS) return .err;
        const fd: poller.SocketHandle = @intCast(sock_rc);
        if (!kernel_has_socket_flags) {
            poller.setCloseOnExec(fd);
            if (!poller.setNonBlocking(fd)) {
                poller.closeSocket(fd);
                return .err;
            }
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
        const err = std.posix.errno(rc);
        if (err == .SUCCESS) {
            poller.setTcpNoDelay(fd);
            return .{ .connected = fd };
        }
        if (err == .INPROGRESS or err == .AGAIN or err == .INTR) {
            return .{ .in_progress = fd };
        }
        poller.closeSocket(fd);
        return .err;
    }
}

/// Non-blocking poll for completion of an in-progress `startConnectNonBlocking` socket.
pub fn pollConnectNonBlocking(sock: poller.SocketHandle) ConnectPollOutcome {
    if (!poller.isValid(sock)) return .err;
    var p = poller.Poller(1){};
    if (!p.add(sock, 0, false, true)) return .err;
    if (p.wait(0) == 0) return .in_progress;
    const ev = p.entry(0);
    if (comptime is_windows) {
        var so_err: i32 = 0;
        var len: i32 = @sizeOf(i32);
        if (ws2.getsockopt(sock, win_sol_socket, win_so_error, @ptrCast(&so_err), &len) != 0) return .err;
        if (so_err != 0 or ev.err) return .err;
        if (ev.writable) {
            poller.setTcpNoDelay(sock);
            return .connected;
        }
        return .in_progress;
    } else {
        var so_err: c_int = 0;
        var len: std.posix.socklen_t = @sizeOf(c_int);
        const rc = std.posix.system.getsockopt(
            sock,
            std.posix.SOL.SOCKET,
            std.posix.SO.ERROR,
            std.mem.asBytes(&so_err),
            &len,
        );
        if (std.posix.errno(rc) != .SUCCESS or so_err != 0 or ev.err) return .err;
        if (ev.writable) {
            poller.setTcpNoDelay(sock);
            return .connected;
        }
        return .in_progress;
    }
}

/// Returns `true` if `sock` has unread bytes, EOF/HUP, or an error condition pending.
pub fn isSocketReadableOrClosed(sock: poller.SocketHandle) bool {
    if (!poller.isValid(sock)) return true;
    var p = poller.Poller(1){};
    if (!p.add(sock, 0, true, false)) return true;
    return p.wait(0) != 0;
}

/// Closes a socket opened by `startConnectNonBlocking` and balances Winsock2 refcounting.
pub fn closeNonBlockingSocket(sock: poller.SocketHandle) void {
    if (!poller.isValid(sock)) return;
    poller.closeSocket(sock);
    if (comptime is_windows) {
        poller.wsaRelease();
    }
}

test "nb_connect connects non-blocking to loopback listener and detects idle readability" {
    var listener = try os_driver.TcpListener.bind(std.testing.io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(std.testing.io);
    try checkLoopback(&listener);
}

test "nonblocking IPv6 connect preserves the listener family and detects readability" {
    var listener = os_driver.TcpListener.bindIp(std.testing.io, .{ .ip6 = std.Io.net.Ip6Address.loopback(0) }, 8) catch |err| switch (@as(anyerror, err)) {
        error.AddressUnavailable, error.AddressNotAvailable, error.NetworkUnreachable, error.AddressFamilyUnsupported => return error.SkipZigTest,
        else => return err,
    };
    defer listener.close(std.testing.io);
    try checkLoopback(&listener);
}

fn checkLoopback(listener: *os_driver.TcpListener) !void {
    const io = std.testing.io;
    const start_out = startConnectNonBlocking(listener.boundIp());
    const sock = switch (start_out) {
        .connected => |s| s,
        .in_progress => |s| blk: {
            var connected = false;
            for (0..200) |_| {
                switch (pollConnectNonBlocking(s)) {
                    .connected => {
                        connected = true;
                        break;
                    },
                    .in_progress => io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {},
                    .err => {
                        closeNonBlockingSocket(s);
                        return error.UnexpectedConnectError;
                    },
                }
            }
            if (!connected) {
                closeNonBlockingSocket(s);
                return error.ConnectTimedOut;
            }
            break :blk s;
        },
        .err => return error.UnexpectedConnectError,
    };
    defer closeNonBlockingSocket(sock);

    var srv = try listener.accept(io);
    defer srv.close(io);
    try std.testing.expectEqual(std.meta.activeTag(listener.boundIp()), std.meta.activeTag(srv.stream.socket.address));

    // Idle connected socket must not report readable/closed.
    try std.testing.expect(!isSocketReadableOrClosed(sock));

    // Once server sends bytes, isSocketReadableOrClosed reports true.
    try srv.writeAll(io, "hi");
    var saw_ready = false;
    for (0..100) |_| {
        if (isSocketReadableOrClosed(sock)) {
            saw_ready = true;
            break;
        }
        io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    try std.testing.expect(saw_ready);
}
