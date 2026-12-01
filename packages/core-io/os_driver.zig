//! os_driver: Cross-platform Zig 0.17 `std.Io.net` TCP & UDP socket driver
//! wrapping `IpAddress.listen`, `connect`, `bind`, `fromInheritedFd`
//! (`LISTEN_FDS` socket activation), `TCP_NODELAY`, batched UDP `sendMany`,
//! and live kernel loopback tests. Zero heap allocation on the hot path.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const net = Io.net;
const assert = std.debug.assert;
const core_io = @import("root.zig");

fn setTcpNoDelay(fd: net.Socket.Handle) void {
    if (builtin.os.tag == .windows) return;
    const one: c_int = 1;
    std.posix.setsockopt(fd, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, &std.mem.toBytes(one)) catch {};
}

pub fn toIpAddress(addr: core_io.Address) net.IpAddress {
    return .{ .ip4 = .{ .bytes = addr.ip_v4, .port = addr.port } };
}

pub fn fromIpAddress(ip: net.IpAddress) core_io.Address {
    return switch (ip) {
        .ip4 => |v4| .{ .ip_v4 = v4.bytes, .port = v4.port },
        .ip6 => |v6| .{ .ip_v4 = .{ 0, 0, 0, 0 }, .port = v6.port },
    };
}

pub const TcpListener = struct {
    server: net.Server,
    bound_addr: core_io.Address,
    non_blocking: bool = false,

    pub fn bind(io: Io, addr: core_io.Address, backlog: u31) !TcpListener {
        const ip = toIpAddress(addr);
        const srv = try ip.listen(io, .{
            .kernel_backlog = backlog,
            .reuse_address = true,
        });
        return .{
            .server = srv,
            .bound_addr = fromIpAddress(srv.socket.address),
            .non_blocking = false,
        };
    }

    /// Adopts an already-bound listening socket FD (e.g. systemd `LISTEN_FDS`).
    pub fn fromInheritedFd(fd: net.Socket.Handle, addr: core_io.Address) TcpListener {
        const Opts = @TypeOf(@as(net.Server, undefined).options);
        const default_opts: Opts = if (Opts == void) {} else .{};
        return .{
            .server = .{
                .socket = .{
                    .handle = fd,
                    .address = toIpAddress(addr),
                },
                .options = default_opts,
            },
            .bound_addr = addr,
            .non_blocking = false,
        };
    }

    pub fn setListenerNonBlocking(self: *TcpListener) bool {
        if (core_io.poller.setNonBlocking(self.handle())) {
            self.non_blocking = true;
            return true;
        }
        return false;
    }

    pub fn setListenerBlocking(self: *TcpListener) bool {
        if (core_io.poller.setBlocking(self.handle())) {
            self.non_blocking = false;
            return true;
        }
        return false;
    }

    pub fn accept(self: *TcpListener, io: Io) !TcpStream {
        const stream = try self.server.accept(io);
        setTcpNoDelay(stream.socket.handle);
        core_io.poller.setCloseOnExec(stream.socket.handle);
        return .{
            .stream = stream,
            .peer_addr = fromIpAddress(stream.socket.address),
        };
    }

    /// Non-blocking accept on the listener socket that returns a blocking `TcpStream`,
    /// or `null` on `EAGAIN`/`WSAEWOULDBLOCK` if a queued connection disappeared between
    /// `poll` readiness and `accept`. Restores the listener's tracked blocking mode on exit.
    pub fn acceptIfReady(self: *TcpListener) error{AcceptFailed}!?TcpStream {
        defer if (self.non_blocking) {
            _ = core_io.poller.setNonBlocking(self.handle());
        };
        switch (core_io.poller.acceptBlockingClientNonBlocking(self.handle())) {
            .accepted => |peer| {
                const peer_addr = core_io.Address{
                    .ip_v4 = peer.ip_v4,
                    .port = peer.port,
                };
                return .{
                    .stream = .{
                        .socket = .{
                            .handle = peer.handle,
                            .address = toIpAddress(peer_addr),
                        },
                    },
                    .peer_addr = peer_addr,
                };
            },
            .would_block => return null,
            .err => return error.AcceptFailed,
        }
    }

    pub fn handle(self: *const TcpListener) net.Socket.Handle {
        return self.server.socket.handle;
    }

    pub fn close(self: *TcpListener, io: Io) void {
        self.server.deinit(io);
    }
};

pub const TcpStream = struct {
    stream: net.Stream,
    peer_addr: core_io.Address,

    pub fn connect(io: Io, addr: core_io.Address) !TcpStream {
        const ip = toIpAddress(addr);
        const stream = try ip.connect(io, .{ .mode = .stream });
        setTcpNoDelay(stream.socket.handle);
        core_io.poller.setCloseOnExec(stream.socket.handle);
        return .{
            .stream = stream,
            .peer_addr = addr,
        };
    }

    /// Applies OS socket `SO_RCVTIMEO` and `SO_SNDTIMEO` deadlines (POSIX `timeval`, Windows `DWORD` ms)
    /// to defeat slowloris and idle stalls.
    pub fn setTimeouts(self: *const TcpStream, recv_ms: u32, send_ms: u32) void {
        const fd = self.stream.socket.handle;
        if (comptime builtin.os.tag == .windows) {
            core_io.poller.setWindowsTimeouts(fd, recv_ms, send_ms);
            return;
        }
        if (recv_ms > 0) {
            const tv = std.posix.timeval{
                .sec = @intCast(recv_ms / 1000),
                .usec = @intCast((recv_ms % 1000) * 1000),
            };
            std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, &std.mem.toBytes(tv)) catch {};
        }
        if (send_ms > 0) {
            const tv = std.posix.timeval{
                .sec = @intCast(send_ms / 1000),
                .usec = @intCast((send_ms % 1000) * 1000),
            };
            std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, &std.mem.toBytes(tv)) catch {};
        }
    }

    pub fn handle(self: *const TcpStream) net.Socket.Handle {
        return self.stream.socket.handle;
    }

    /// Reads up to `buf.len` bytes from the socket, retrying `EINTR` and returning
    /// `error.WouldBlock` on `EAGAIN`/`SO_RCVTIMEO` expiry without panicking in Debug builds.
    pub fn read(self: *const TcpStream, io: Io, buf: []u8) !usize {
        if (buf.len == 0) return 0;
        if (comptime builtin.os.tag == .windows) {
            var iov = [_][]u8{buf};
            return self.stream.read(io, &iov);
        } else {
            const fd = self.stream.socket.handle;
            while (true) {
                const rc = std.posix.system.read(fd, buf.ptr, buf.len);
                const n: isize = @bitCast(rc);
                if (n >= 0) return @intCast(n);
                const err = std.posix.errno(rc);
                if (err == .INTR) {
                    try io.checkCancel();
                    continue;
                }
                if (err == .AGAIN) return error.WouldBlock;
                return error.ReadFailed;
            }
        }
    }

    /// Writes all `data` bytes to the socket, retrying `EINTR` and returning
    /// `error.WouldBlock` on `EAGAIN`/`SO_SNDTIMEO` expiry without panicking in Debug builds.
    pub fn writeAll(self: *const TcpStream, io: Io, data: []const u8) !void {
        if (data.len == 0) return;
        if (comptime builtin.os.tag == .windows) {
            var write_buf: [512]u8 = undefined;
            var w = self.stream.writer(io, &write_buf);
            try w.interface.writeAll(data);
            try w.interface.flush();
        } else {
            const fd = self.stream.socket.handle;
            const send_flags: u32 = if (@hasDecl(std.posix.MSG, "NOSIGNAL")) std.posix.MSG.NOSIGNAL else 0;
            var off: usize = 0;
            while (off < data.len) {
                const rc = std.posix.system.sendto(fd, data[off..].ptr, data.len - off, send_flags, null, 0);
                const n: isize = @bitCast(rc);
                if (n > 0) {
                    off += @intCast(n);
                    continue;
                }
                const err = std.posix.errno(rc);
                if (err == .INTR) {
                    try io.checkCancel();
                    continue;
                }
                if (err == .AGAIN) return error.WouldBlock;
                return error.WriteFailed;
            }
        }
    }

    pub fn close(self: *TcpStream, io: Io) void {
        self.stream.close(io);
    }
};

pub const UdpSocket = struct {
    socket: net.Socket,
    bound_addr: core_io.Address,

    pub fn bind(io: Io, addr: core_io.Address) !UdpSocket {
        const ip = toIpAddress(addr);
        const sock = try ip.bind(io, .{ .mode = .dgram });
        return .{
            .socket = sock,
            .bound_addr = fromIpAddress(sock.address),
        };
    }

    pub const RecvPacket = struct {
        peer: core_io.Address,
        len: usize,
    };

    /// Sends a bounded batch of datagrams via Zig 0.17 `Socket.sendMany` (`sendmmsg` on Linux).
    pub fn sendBatch(self: *const UdpSocket, io: Io, batch: []const core_io.Datagram) !u32 {
        assert(batch.len <= core_io.datagram_batch_max);
        var addrs: [core_io.datagram_batch_max]net.IpAddress = undefined;
        var msgs: [core_io.datagram_batch_max]net.OutgoingMessage = undefined;
        for (batch, 0..) |dg, i| {
            addrs[i] = toIpAddress(dg.peer);
            msgs[i] = .{
                .address = &addrs[i],
                .data_ptr = dg.data.ptr,
                .data_len = dg.data.len,
            };
        }
        try self.socket.sendMany(io, msgs[0..batch.len], .{});
        return @intCast(batch.len);
    }

    pub fn receiveOne(self: *const UdpSocket, io: Io, out: []u8) !RecvPacket {
        const msg = try self.socket.receive(io, out);
        return .{
            .peer = fromIpAddress(msg.from),
            .len = msg.data.len,
        };
    }

    pub fn close(self: *UdpSocket, io: Io) void {
        self.socket.close(io);
    }
};

test "os_driver live TCP loopback accept, connect, echo, and read timeout without Debug panic" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;

    var listener = try TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
    defer listener.close(io);
    try std.testing.expect(listener.bound_addr.port > 0);

    // When no client has connected yet, acceptIfReady returns null without blocking
    // and restores the listener's original blocking flags.
    try std.testing.expect((try listener.acceptIfReady()) == null);

    var client = try TcpStream.connect(io, listener.bound_addr);
    defer client.close(io);

    var server = try listener.accept(io);
    defer server.close(io);

    try client.writeAll(io, "ping-sluice-tcp");
    var rx: [64]u8 = undefined;
    const n = try server.read(io, &rx);
    try std.testing.expectEqualStrings("ping-sluice-tcp", rx[0..n]);

    try server.writeAll(io, "pong-sluice-tcp");
    const m = try client.read(io, &rx);
    try std.testing.expectEqualStrings("pong-sluice-tcp", rx[0..m]);

    // Idle peer timeout returns error.WouldBlock instead of panicking in Debug builds.
    server.setTimeouts(20, 20);
    try std.testing.expectError(error.WouldBlock, server.read(io, &rx));
}

test "os_driver live UDP loopback batched sendBatch and receiveOne" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;

    var srv = try UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer srv.close(io);
    var cli = try UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer cli.close(io);

    const batch = [_]core_io.Datagram{
        .{ .peer = srv.bound_addr, .data = "quic-pkt-1" },
        .{ .peer = srv.bound_addr, .data = "quic-pkt-2" },
    };
    const sent = try cli.sendBatch(io, &batch);
    try std.testing.expectEqual(@as(u32, 2), sent);

    var rx1: [core_io.datagram_bytes_max]u8 = undefined;
    var rx2: [core_io.datagram_bytes_max]u8 = undefined;
    const p1 = try srv.receiveOne(io, &rx1);
    const p2 = try srv.receiveOne(io, &rx2);
    try std.testing.expectEqualStrings("quic-pkt-1", rx1[0..p1.len]);
    try std.testing.expectEqualStrings("quic-pkt-2", rx2[0..p2.len]);
}

test "acceptIfReady captures client peer_addr and ephemeral port" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;
    var listener = try TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    try std.testing.expect((try listener.acceptIfReady()) == null);

    var client = try TcpStream.connect(io, listener.bound_addr);
    defer client.close(io);

    var accepted: ?TcpStream = null;
    var tries: u32 = 0;
    while (accepted == null and tries < 200) : (tries += 1) {
        accepted = try listener.acceptIfReady();
        if (accepted == null) std.atomic.spinLoopHint();
    }
    try std.testing.expect(accepted != null);
    var srv_stream = accepted.?;
    defer srv_stream.close(io);

    try std.testing.expectEqual([4]u8{ 127, 0, 0, 1 }, srv_stream.peer_addr.ip_v4);
    try std.testing.expect(srv_stream.peer_addr.port != 0);
    try std.testing.expect(srv_stream.peer_addr.port != listener.bound_addr.port);
}
