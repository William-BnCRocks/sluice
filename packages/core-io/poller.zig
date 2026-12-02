//! poller: Cross-platform non-blocking socket readiness poller and socket I/O
//! primitives (`Poller(max_fds)`) backed by POSIX `poll()` on Linux/macOS/BSD
//! and Winsock2 `WSAPoll()` on Windows. Zero heap allocation, zero C deps, and
//! zero libc requirement in `-Dprofile=core`.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;

const is_windows = builtin.os.tag == .windows;

pub const SocketHandle = std.Io.net.Socket.Handle;

const WsaPollFd = extern struct {
    fd: SocketHandle,
    events: i16,
    revents: i16,
};

const win_poll_rdnorm: i16 = 0x0100;
const win_poll_wrnorm: i16 = 0x0010;
const win_poll_err: i16 = 0x0001;
const win_poll_hup: i16 = 0x0002;
const win_poll_nval: i16 = 0x0004;
const win_fionbio: i32 = @bitCast(@as(u32, 0x8004667E));
const win_wsaewouldblock: i32 = 10035;
const win_wsaeconnreset: i32 = 10054;
const win_sol_socket: i32 = 0xffff;
const win_so_sndtimeo: i32 = 0x1005;
const win_so_rcvtimeo: i32 = 0x1006;

const ws2 = if (is_windows) struct {
    extern "ws2_32" fn WSAPoll(fdArray: [*]WsaPollFd, fds: u32, timeout: i32) callconv(.winapi) i32;
    extern "ws2_32" fn ioctlsocket(s: SocketHandle, cmd: i32, argp: *u32) callconv(.winapi) i32;
    extern "ws2_32" fn setsockopt(s: SocketHandle, level: i32, optname: i32, optval: [*]const u8, optlen: i32) callconv(.winapi) i32;
    extern "ws2_32" fn closesocket(s: SocketHandle) callconv(.winapi) i32;
    extern "ws2_32" fn accept(s: SocketHandle, addr: ?*anyopaque, addrlen: ?*i32) callconv(.winapi) SocketHandle;
    extern "ws2_32" fn recv(s: SocketHandle, buf: [*]u8, len: i32, flags: i32) callconv(.winapi) i32;
    extern "ws2_32" fn send(s: SocketHandle, buf: [*]const u8, len: i32, flags: i32) callconv(.winapi) i32;
    extern "ws2_32" fn WSAGetLastError() callconv(.winapi) i32;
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

pub fn setCloseOnExec(sock: SocketHandle) void {
    if (!isValid(sock)) return;
    if (comptime is_windows) return;
    const fd_flags = std.posix.system.fcntl(sock, std.posix.F.GETFD, @as(usize, 0));
    if (std.posix.errno(fd_flags) != .SUCCESS) return;
    const cur_fd: usize = if (@typeInfo(@TypeOf(fd_flags)).int.signedness == .signed)
        @intCast(fd_flags)
    else
        fd_flags;
    _ = std.posix.system.fcntl(sock, std.posix.F.SETFD, cur_fd | @as(usize, std.posix.FD_CLOEXEC));
}

pub fn setWindowsTimeouts(sock: SocketHandle, recv_ms: u32, send_ms: u32) void {
    if (!isValid(sock)) return;
    if (comptime !is_windows) return;
    if (recv_ms > 0) {
        const val = std.mem.toBytes(recv_ms);
        _ = ws2.setsockopt(sock, win_sol_socket, win_so_rcvtimeo, &val, @intCast(val.len));
    }
    if (send_ms > 0) {
        const val = std.mem.toBytes(send_ms);
        _ = ws2.setsockopt(sock, win_sol_socket, win_so_sndtimeo, &val, @intCast(val.len));
    }
}

pub fn setNonBlocking(sock: SocketHandle) bool {
    if (!isValid(sock)) return false;
    if (comptime is_windows) {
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

pub const AcceptOutcome = union(enum) {
    accepted: SocketHandle,
    would_block,
    err,
};

pub const AcceptedPeer = struct {
    handle: SocketHandle,
    ip_v4: [4]u8 = .{ 0, 0, 0, 0 },
    port: u16 = 0,
};

pub const AcceptPeerOutcome = union(enum) {
    accepted: AcceptedPeer,
    would_block,
    err,
};

pub fn decodeIpv4Sockaddr(storage: *const [128]u8, len: usize) struct { ip_v4: [4]u8, port: u16 } {
    if (len >= 8) {
        const family = std.mem.readInt(u16, storage[0..2], .little);
        // AF_INET is 2 on Linux, macOS, and Windows (on BSD/macOS byte 1 is family when len is byte 0).
        const is_inet = (family == 2) or (storage[1] == 2);
        if (is_inet) {
            const port = std.mem.readInt(u16, storage[2..4], .big);
            return .{
                .ip_v4 = .{ storage[4], storage[5], storage[6], storage[7] },
                .port = port,
            };
        }
        // AF_INET6 is 10 on Linux, 23 on Windows, 30 on macOS/BSD.
        const is_inet6 = (family == 10 or family == 23 or family == 30) or
            (storage[1] == 10 or storage[1] == 23 or storage[1] == 30);
        if (is_inet6 and len >= 24) {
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

/// Non-blocking accept on a listener socket returning a non-blocking client socket with peer IPv4 address.
pub fn acceptPeerNonBlocking(listen_sock: SocketHandle) AcceptPeerOutcome {
    if (!isValid(listen_sock)) return .err;
    if (!setNonBlocking(listen_sock)) return .err;
    var addr_storage: [128]u8 align(8) = @splat(0);
    if (comptime is_windows) {
        var addr_len: i32 = @intCast(addr_storage.len);
        const client = ws2.accept(listen_sock, @ptrCast(&addr_storage), &addr_len);
        if (isValid(client)) {
            if (!setNonBlocking(client)) {
                closeSocket(client);
                return .err;
            }
            const peer = decodeIpv4Sockaddr(&addr_storage, if (addr_len > 0) @intCast(addr_len) else 0);
            return .{ .accepted = .{
                .handle = client,
                .ip_v4 = peer.ip_v4,
                .port = peer.port,
            } };
        }
        const werr = ws2.WSAGetLastError();
        if (werr == win_wsaewouldblock or werr == win_wsaeconnreset) return .would_block;
        return .err;
    } else {
        var addr_len: std.posix.socklen_t = @intCast(addr_storage.len);
        const rc = std.posix.system.accept(listen_sock, @ptrCast(&addr_storage), &addr_len);
        const err = std.posix.errno(rc);
        if (err == .SUCCESS) {
            const client: SocketHandle = @intCast(rc);
            setCloseOnExec(client);
            const one: c_int = 1;
            std.posix.setsockopt(client, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, &std.mem.toBytes(one)) catch {};
            if (!setNonBlocking(client)) {
                closeSocket(client);
                return .err;
            }
            const peer = decodeIpv4Sockaddr(&addr_storage, @intCast(addr_len));
            return .{ .accepted = .{
                .handle = client,
                .ip_v4 = peer.ip_v4,
                .port = peer.port,
            } };
        }
        if (err == .AGAIN or err == .INTR or err == .CONNABORTED) return .would_block;
        return .err;
    }
}

/// Non-blocking accept on a listener socket returning a non-blocking client socket.
/// Ensures the listener is in non-blocking mode and never panics on `EAGAIN`/`WSAEWOULDBLOCK`
/// when a queued client resets before `accept` runs.
pub fn acceptNonBlocking(listen_sock: SocketHandle) AcceptOutcome {
    return switch (acceptPeerNonBlocking(listen_sock)) {
        .accepted => |peer| .{ .accepted = peer.handle },
        .would_block => .would_block,
        .err => .err,
    };
}

/// Non-blocking accept on a listener socket that ensures the accepted client socket
/// is placed in blocking mode (`O_NONBLOCK` cleared, `FD_CLOEXEC` set) and restores the
/// listener socket's original blocking flags before returning.
/// Requires `listen_sock` to be in blocking mode on entry (on Windows `ioctlsocket(FIONBIO)`
/// is write-only, so blocking mode is unconditionally restored on exit; on POSIX `F.GETFL`
/// must succeed before flags are mutated).
pub fn acceptBlockingClientNonBlocking(listen_sock: SocketHandle) AcceptPeerOutcome {
    if (!isValid(listen_sock)) return .err;
    const orig_flags = if (comptime !is_windows) blk: {
        const fl = std.posix.system.fcntl(listen_sock, std.posix.F.GETFL, @as(usize, 0));
        if (std.posix.errno(fl) != .SUCCESS) return .err;
        break :blk fl;
    } else 0;
    if (!setNonBlocking(listen_sock)) return .err;
    defer {
        if (comptime is_windows) {
            _ = setBlocking(listen_sock);
        } else if (std.posix.errno(orig_flags) == .SUCCESS) {
            const raw_orig: usize = if (@typeInfo(@TypeOf(orig_flags)).int.signedness == .signed)
                @intCast(orig_flags)
            else
                orig_flags;
            _ = std.posix.system.fcntl(listen_sock, std.posix.F.SETFL, raw_orig);
        }
    }
    var addr_storage: [128]u8 align(8) = @splat(0);
    if (comptime is_windows) {
        var addr_len: i32 = @intCast(addr_storage.len);
        const client = ws2.accept(listen_sock, @ptrCast(&addr_storage), &addr_len);
        if (isValid(client)) {
            if (!setBlocking(client)) {
                closeSocket(client);
                return .err;
            }
            const peer = decodeIpv4Sockaddr(&addr_storage, if (addr_len > 0) @intCast(addr_len) else 0);
            return .{ .accepted = .{
                .handle = client,
                .ip_v4 = peer.ip_v4,
                .port = peer.port,
            } };
        }
        const werr = ws2.WSAGetLastError();
        if (werr == win_wsaewouldblock or werr == win_wsaeconnreset) return .would_block;
        return .err;
    } else {
        var addr_len: std.posix.socklen_t = @intCast(addr_storage.len);
        const rc = std.posix.system.accept(listen_sock, @ptrCast(&addr_storage), &addr_len);
        const err = std.posix.errno(rc);
        if (err == .SUCCESS) {
            const client: SocketHandle = @intCast(rc);
            setCloseOnExec(client);
            const one: c_int = 1;
            std.posix.setsockopt(client, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, &std.mem.toBytes(one)) catch {};
            if (!setBlocking(client)) {
                closeSocket(client);
                return .err;
            }
            const peer = decodeIpv4Sockaddr(&addr_storage, @intCast(addr_len));
            return .{ .accepted = .{
                .handle = client,
                .ip_v4 = peer.ip_v4,
                .port = peer.port,
            } };
        }
        if (err == .AGAIN or err == .INTR or err == .CONNABORTED) return .would_block;
        return .err;
    }
}

pub fn closeSocket(sock: SocketHandle) void {
    if (!isValid(sock)) return;
    if (comptime is_windows) {
        _ = ws2.closesocket(sock);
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

test "decodeIpv4Sockaddr maps AF_INET6 loopback, v4-mapped, and rejects remote IPv6 as 0.0.0.0" {
    var storage: [128]u8 align(8) = @splat(0);
    // 1. AF_INET6 ::1 (loopback) -> 127.0.0.1:8443
    std.mem.writeInt(u16, storage[0..2], 10, .little);
    std.mem.writeInt(u16, storage[2..4], 8443, .big);
    storage[23] = 1;
    const lo = decodeIpv4Sockaddr(&storage, 28);
    try std.testing.expectEqual([4]u8{ 127, 0, 0, 1 }, lo.ip_v4);
    try std.testing.expectEqual(@as(u16, 8443), lo.port);

    // 2. AF_INET6 ::ffff:203.0.113.9 (v4-mapped) -> 203.0.113.9
    storage = @splat(0);
    std.mem.writeInt(u16, storage[0..2], 10, .little);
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
    std.mem.writeInt(u16, storage[0..2], 10, .little);
    std.mem.writeInt(u16, storage[2..4], 9001, .big);
    storage[8] = 0x20;
    storage[9] = 0x01;
    storage[23] = 1;
    const remote6 = decodeIpv4Sockaddr(&storage, 28);
    try std.testing.expectEqual([4]u8{ 0, 0, 0, 0 }, remote6.ip_v4);
}
