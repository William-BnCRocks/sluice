//! Policy, framing, deadline, and live-loopback HTTP/1.1 tests for the outbound client.

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const windows_socket = @import("windows_socket.zig");
const budget_mod = @import("budget.zig");
const root = @import("root.zig");

const IpAddr = root.IpAddr;
const Endpoint = root.Endpoint;
const SsrfPolicy = root.SsrfPolicy;
const isSsrfBlocked = root.isSsrfBlocked;
const isSsrfBlockedWithPolicy = root.isSsrfBlockedWithPolicy;
const interleaveHappyEyeballs = root.interleaveHappyEyeballs;
const interleaveHappyEyeballsWithPolicy = root.interleaveHappyEyeballsWithPolicy;
const ClientTlsConfig = root.ClientTlsConfig;
const CircuitState = root.CircuitState;
const CircuitBreaker = root.CircuitBreaker;
const ConnectionPool = root.ConnectionPool;
const Transport = root.Transport;
const Upload = root.Upload;
const ResponseProbe = root.ResponseProbe;
const CancelToken = root.CancelToken;
const ResponseSink = root.ResponseSink;
const RequestOptions = root.RequestOptions;
const ResponseHead = root.ResponseHead;
const readResponseHeadOnTransport = root.readResponseHeadOnTransport;
const executeOnTransport = root.executeOnTransport;
const readResponseHead = root.readResponseHead;
const requestHttp1 = root.requestHttp1;
const requestTls13 = root.requestTls13;
const TcpTransportCtx = root.TcpTransport;
const TransferBudget = budget_mod.TransferBudget;
const computeDeadlineFromTimeoutMs = budget_mod.computeDeadlineFromTimeoutMs;

test "SSRF filter blocks private, metadata, IPv6 transition ranges, and fd00:ec2::254" {
    try std.testing.expect(isSsrfBlocked(.{ .v4 = .{ 127, 0, 0, 1 } }));
    try std.testing.expect(isSsrfBlocked(.{ .v4 = .{ 10, 0, 0, 5 } }));
    try std.testing.expect(isSsrfBlocked(.{ .v4 = .{ 169, 254, 169, 254 } }));
    try std.testing.expect(isSsrfBlocked(.{ .v4 = .{ 172, 16, 0, 1 } }));
    try std.testing.expect(isSsrfBlocked(.{ .v4 = .{ 192, 168, 1, 1 } }));
    try std.testing.expect(!isSsrfBlocked(.{ .v4 = .{ 1, 1, 1, 1 } }));
    try std.testing.expect(!isSsrfBlocked(.{ .v4 = .{ 93, 184, 216, 34 } }));

    // IPv4-mapped IPv6 ::ffff:169.254.169.254 must be blocked.
    try std.testing.expect(isSsrfBlocked(.{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 169, 254, 169, 254 } }));
    // NAT64 64:ff9b::169.254.169.254, SIIT ::ffff:0:169.254.169.254, 6to4 2002:a9fe:a9fe::1, Teredo, and site-local fec0::1 must be blocked.
    try std.testing.expect(isSsrfBlocked(.{ .v6 = .{ 0x00, 0x64, 0xFF, 0x9B, 0, 0, 0, 0, 0, 0, 0, 0, 169, 254, 169, 254 } }));
    try std.testing.expect(isSsrfBlocked(.{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0, 0, 169, 254, 169, 254 } }));
    try std.testing.expect(isSsrfBlocked(.{ .v6 = .{ 0x20, 0x02, 169, 254, 169, 254, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } }));
    try std.testing.expect(isSsrfBlocked(.{ .v6 = .{ 0x20, 0x01, 0x00, 0x00, 8, 8, 8, 8, 0, 0, 0, 0, 169 ^ 0xFF, 254 ^ 0xFF, 169 ^ 0xFF, 254 ^ 0xFF } }));
    try std.testing.expect(isSsrfBlocked(.{ .v6 = .{ 0xFE, 0xC0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } }));
    // IPv6 loopback ::1 and ULA fd00::1 must be blocked.
    try std.testing.expect(isSsrfBlocked(.{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } }));
    try std.testing.expect(isSsrfBlocked(.{ .v6 = .{ 0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } }));
    // Public IPv6 2606:2800:220:1::1 is allowed.
    try std.testing.expect(!isSsrfBlocked(.{ .v6 = .{ 0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 1 } }));
}

test "Happy Eyeballs interleaves IPv6 and IPv4 while stripping SSRF targets" {
    const candidates = [_]Endpoint{
        .{ .ip = .{ .v4 = .{ 169, 254, 169, 254 } }, .port = 80 }, // blocked
        .{ .ip = .{ .v4 = .{ 1, 1, 1, 1 } }, .port = 443 },
        .{ .ip = .{ .v6 = .{ 0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11 } }, .port = 443 },
        .{ .ip = .{ .v4 = .{ 1, 0, 0, 1 } }, .port = 443 },
    };
    var out: [4]Endpoint = undefined;
    const ordered = interleaveHappyEyeballs(&candidates, true, &out);
    try std.testing.expectEqual(@as(usize, 3), ordered.len);
    try std.testing.expect(ordered[0].ip == .v6);
    try std.testing.expect(ordered[1].ip == .v4);
    try std.testing.expect(ordered[2].ip == .v4);
}

test "CircuitBreaker and ConnectionPool enforce bounds and transitions" {
    var cb = CircuitBreaker{ .failure_threshold = 2, .cooldown_ns = 100 };
    try std.testing.expect(cb.allowRequest(0));
    cb.recordFailure(10);
    try std.testing.expectEqual(CircuitState.closed, cb.state);
    cb.recordFailure(20);
    try std.testing.expectEqual(CircuitState.open, cb.state);
    try std.testing.expect(!cb.allowRequest(50));
    try std.testing.expect(cb.allowRequest(120));
    try std.testing.expectEqual(CircuitState.half_open, cb.state);
    cb.recordSuccess();
    try std.testing.expectEqual(CircuitState.closed, cb.state);

    var pool = ConnectionPool(2).init(500);
    try pool.release(99, 1, 100);
    try std.testing.expectEqual(@as(?u64, 1), pool.acquire(99, 200));
    try std.testing.expectEqual(@as(?u64, null), pool.acquire(99, 200));
    try pool.release(99, 1, 250);
    // Expired after idle_ttl_ns (500).
    try std.testing.expectEqual(@as(?u64, null), pool.acquire(99, 800));
}

test "SsrfPolicy allows opt-in loopback or RFC 1918 while keeping metadata blocked" {
    const loopback_only = SsrfPolicy{ .allow_loopback = true };
    try std.testing.expect(!isSsrfBlockedWithPolicy(.{ .v4 = .{ 127, 0, 0, 1 } }, loopback_only));
    try std.testing.expect(!isSsrfBlockedWithPolicy(.{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } }, loopback_only));
    try std.testing.expect(!isSsrfBlockedWithPolicy(.{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 127, 0, 0, 1 } }, loopback_only));
    try std.testing.expect(isSsrfBlockedWithPolicy(.{ .v4 = .{ 169, 254, 169, 254 } }, loopback_only));
    try std.testing.expect(isSsrfBlockedWithPolicy(.{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 169, 254, 169, 254 } }, loopback_only));
    try std.testing.expect(isSsrfBlockedWithPolicy(.{ .v4 = .{ 192, 168, 1, 1 } }, loopback_only));
    try std.testing.expect(isSsrfBlockedWithPolicy(.{ .v4 = .{ 0, 0, 0, 0 } }, loopback_only));

    const rfc1918_only = SsrfPolicy{ .allow_rfc1918 = true };
    try std.testing.expect(!isSsrfBlockedWithPolicy(.{ .v4 = .{ 10, 0, 0, 5 } }, rfc1918_only));
    try std.testing.expect(!isSsrfBlockedWithPolicy(.{ .v4 = .{ 172, 16, 0, 1 } }, rfc1918_only));
    try std.testing.expect(!isSsrfBlockedWithPolicy(.{ .v4 = .{ 192, 168, 1, 1 } }, rfc1918_only));
    try std.testing.expect(isSsrfBlockedWithPolicy(.{ .v4 = .{ 127, 0, 0, 1 } }, rfc1918_only));
    try std.testing.expect(isSsrfBlockedWithPolicy(.{ .v4 = .{ 169, 254, 169, 254 } }, rfc1918_only));
    // IPv6 cloud metadata fd00:ec2::254 remains blocked even when allow_rfc1918 is true!
    try std.testing.expect(isSsrfBlockedWithPolicy(.{ .v6 = .{ 0xFD, 0x00, 0x0E, 0xC2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54 } }, rfc1918_only));
}

test "executeOnTransport skips 1xx interim responses, decodes chunked/exact-fit bodies, and wipes wire_scratch" {
    const MockTransport = struct {
        tx_captured: [512]u8 = @splat(0),
        tx_len: usize = 0,
        rx_data: []const u8,
        rx_off: usize = 0,

        fn writeAll(ctx_raw: *anyopaque, data: []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx_raw));
            @memcpy(self.tx_captured[0..data.len], data);
            self.tx_len = data.len;
        }

        fn read(ctx_raw: *anyopaque, buf: []u8) anyerror!usize {
            const self: *@This() = @ptrCast(@alignCast(ctx_raw));
            if (self.rx_off >= self.rx_data.len) return 0;
            const n = @min(@min(buf.len, 7), self.rx_data.len - self.rx_off);
            @memcpy(buf[0..n], self.rx_data[self.rx_off .. self.rx_off + n]);
            self.rx_off += n;
            return n;
        }
    };

    var mock = MockTransport{
        .rx_data = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
    };
    var wire_scratch: [512]u8 = @splat(0);
    var resp_buf: [512]u8 = undefined;

    const resp = try executeOnTransport(.{
        .ctx = &mock,
        .writeAllFn = MockTransport.writeAll,
        .readFn = MockTransport.read,
    }, .{
        .method = .POST,
        .path = "/v1/jobs",
        .host = "api.example.com",
        .headers = &.{.{ .name = "Authorization", .value = "Bearer super-secret-token" }},
        .body = "ping",
    }, &wire_scratch, &resp_buf);

    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqualStrings("hello world", resp.body);
    try std.testing.expect(std.mem.indexOf(u8, mock.tx_captured[0..mock.tx_len], "Bearer super-secret-token") != null);
    try std.testing.expect(std.mem.allEqual(u8, &wire_scratch, 0));

    // Close-delimited body exceeding max_body_bytes in the initial read must fail with PayloadTooLarge.
    var mock_oversized = MockTransport{
        .rx_data = "HTTP/1.1 200 OK\r\n\r\n0123456789abcdef",
    };
    try std.testing.expectError(error.PayloadTooLarge, executeOnTransport(.{
        .ctx = &mock_oversized,
        .writeAllFn = MockTransport.writeAll,
        .readFn = MockTransport.read,
    }, .{
        .max_body_bytes = 5,
    }, &wire_scratch, &resp_buf));
}

test "TCP upload checks the exchange deadline before sending the next block" {
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 1);
    defer listener.close(io);
    var stream = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    var peer = try listener.accept(io);
    defer peer.close(io);
    {
        defer stream.close(io);
        var ctx: TcpTransportCtx = .{ .io = io, .stream = &stream, .deadline_ns = null };
        try TcpTransportCtx.writeAll(&ctx, "head");
        ctx.deadline_ns = std.Io.Clock.awake.now(io).nanoseconds;
        try std.testing.expectError(error.ReadTimeout, TcpTransportCtx.writeAll(&ctx, "late body"));
    }
    var received: [16]u8 = undefined;
    var n: usize = 0;
    while (n < received.len) {
        const count = try peer.read(io, received[n..]);
        if (count == 0) break;
        n += count;
    }
    try std.testing.expectEqualStrings("head", received[0..n]);
}

test "TCP upload enforces its deadline while a socket write is backpressured" {
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 1);
    defer listener.close(io);
    var stream = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    defer stream.close(io);
    var peer = try listener.accept(io);
    defer peer.close(io);
    const size: c_int = 4096;
    try std.posix.setsockopt(stream.handle(), std.posix.SOL.SOCKET, std.posix.SO.SNDBUF, &std.mem.toBytes(size));
    try std.posix.setsockopt(peer.handle(), std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, &std.mem.toBytes(size));
    stream.setTimeouts(0, 5000);

    const started = std.Io.Clock.awake.now(io);
    var ctx: TcpTransportCtx = .{ .io = io, .stream = &stream, .deadline_ns = computeDeadlineFromTimeoutMs(io, 50) };
    const block: [256 * 1024]u8 = @splat('u');
    try std.testing.expectError(error.ReadTimeout, TcpTransportCtx.writeAll(&ctx, &block));
    try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds - started.nanoseconds < 3 * std.time.ns_per_s);
}

test "canceling a POSIX socket wait returns before its deadline" {
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 1);
    defer listener.close(io);
    var stream = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    defer stream.close(io);
    var peer = try listener.accept(io);
    defer peer.close(io);
    var started: std.Io.Event = .unset;
    var task = try io.concurrent(struct {
        fn wait(task_io: std.Io, s: *const core_io.os_driver.TcpStream, ready: *std.Io.Event) !void {
            ready.set(task_io);
            try s.waitReady(task_io, true, false, computeDeadlineFromTimeoutMs(task_io, 5000), null);
        }
    }.wait, .{ io, &stream, &started });
    defer _ = task.cancel(io) catch {};
    try started.wait(io);
    try io.sleep(.fromMilliseconds(25), .awake);
    try std.testing.expectError(error.Canceled, task.cancel(io));
}

test "TCP progress renews the write timeout and preserves caller socket flags" {
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 1);
    defer listener.close(io);
    const size: c_int = 32 * 1024;
    try std.posix.setsockopt(listener.handle(), std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, &std.mem.toBytes(size));
    var stream = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    defer stream.close(io);
    try std.posix.setsockopt(stream.handle(), std.posix.SOL.SOCKET, std.posix.SO.SNDBUF, &std.mem.toBytes(size));
    var peer = try listener.accept(io);
    defer peer.close(io);
    const Drain = struct {
        fn run(p: *core_io.os_driver.TcpStream, thread_io: std.Io) void {
            var buf: [8192]u8 = undefined;
            var total: usize = 0;
            while (total < 512 * 1024) {
                thread_io.sleep(.fromMilliseconds(8), .awake) catch return;
                const n = p.read(thread_io, &buf) catch return;
                if (n == 0) return;
                total += n;
            }
        }
    };
    peer.setTimeouts(2000, 0);
    const thread = try std.Thread.spawn(.{}, Drain.run, .{ &peer, io });
    defer thread.join();
    const block: [512 * 1024]u8 = @splat(1);
    const flags = std.posix.system.fcntl(stream.handle(), std.posix.F.GETFL, @as(usize, 0));
    var ctx: TcpTransportCtx = .{ .io = io, .stream = &stream, .per_write_ms = 250, .deadline_ns = null };
    try TcpTransportCtx.writeAll(&ctx, &block);
    try std.testing.expectEqual(flags, std.posix.system.fcntl(stream.handle(), std.posix.F.GETFL, @as(usize, 0)));
}

test "TCP writer selection exhausts the deadline before delivering prefetched body bytes" {
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 1);
    defer listener.close(io);
    var stream = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    defer stream.close(io);
    var peer = try listener.accept(io);
    defer peer.close(io);
    const reply = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx";
    try peer.writeAll(io, reply);

    var tcp: TcpTransportCtx = .{ .io = io, .stream = &stream, .deadline_ns = null };
    const Sink = struct {
        tcp: *TcpTransportCtx,
        writer: std.Io.Writer,
        selected: bool = false,
        fn select(ctx: *anyopaque, head: *const ResponseHead) !*std.Io.Writer {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            try std.testing.expectEqual(200, head.status);
            try std.testing.expectEqualStrings("x", head.initial_body);
            self.selected = true;
            self.tcp.deadline_ns = std.Io.Clock.awake.now(self.tcp.io).nanoseconds;
            return &self.writer;
        }
    };
    var out: [1]u8 = undefined;
    var sink: Sink = .{ .tcp = &tcp, .writer = .fixed(&out) };
    var wire: [128]u8 = undefined;
    var head: [128]u8 = undefined;
    var transport = tcp.transport();
    transport.readFn = struct {
        fn readReply(ctx: *anyopaque, dest: []u8) !usize {
            var n: usize = 0;
            while (n < reply.len) {
                const count = try TcpTransportCtx.read(ctx, dest[n..reply.len]);
                if (count == 0) return error.Incomplete;
                n += count;
            }
            return n;
        }
    }.readReply;
    try std.testing.expectError(error.ReadTimeout, executeOnTransport(transport, .{
        .response_sink = .{ .ctx = &sink, .selectWriter = Sink.select },
    }, &wire, &head));
    try std.testing.expect(sink.selected);
    try std.testing.expectEqual(0, sink.writer.buffered().len);
}

test "requestHttp1 enforces SsrfPolicy before connect and completes live loopback exchange" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;

    var wire_scratch: [512]u8 = undefined;
    var resp_buf: [512]u8 = undefined;

    // Default SsrfPolicy blocks 127.0.0.1 before opening a socket.
    try std.testing.expectError(error.SsrfBlocked, requestHttp1(
        io,
        .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 80 },
        .{},
        &wire_scratch,
        &resp_buf,
    ));

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    var listener_closed = false;
    defer if (!listener_closed) listener.close(io);

    var stop = std.atomic.Value(bool).init(false);
    const srv_thread = try std.Thread.spawn(.{}, struct {
        fn run(l: *core_io.os_driver.TcpListener, thread_io: std.Io, done: *std.atomic.Value(bool)) void {
            _ = l.setListenerNonBlocking();
            var accepted_peer: ?core_io.os_driver.TcpStream = null;
            while (!done.load(.acquire)) {
                accepted_peer = l.acceptIfReady() catch return;
                if (accepted_peer != null) break;
                thread_io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch return;
            }
            var peer = accepted_peer orelse return;
            defer peer.close(thread_io);
            _ = peer.setNonBlocking();
            var rx: [512]u8 = undefined;
            while (!done.load(.acquire)) {
                switch (peer.recvNonBlocking(&rx)) {
                    .bytes => |n| if (n > 0) break,
                    .would_block => thread_io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch return,
                    .eof, .err => return,
                }
            }
            const reply = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nclient-ok";
            var written: usize = 0;
            while (written < reply.len and !done.load(.acquire)) {
                switch (peer.sendNonBlocking(reply[written..])) {
                    .bytes => |n| written += n,
                    .would_block => thread_io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch return,
                    .err => return,
                }
            }
        }
    }.run, .{ &listener, io, &stop });
    defer {
        stop.store(true, .release);
        srv_thread.join();
        if (!listener_closed) {
            listener.close(io);
            listener_closed = true;
        }
    }

    const resp = try requestHttp1(
        io,
        listener.bound_addr,
        .{
            .path = "/status",
            .ssrf_policy = .{ .allow_loopback = true },
        },
        &wire_scratch,
        &resp_buf,
    );
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqualStrings("client-ok", resp.body);

    if (comptime build_options.enable_tls) {
        try std.testing.expectError(error.SslSetHostFailed, requestTls13(
            io,
            listener.bound_addr,
            .{
                .server_name = "",
                .request = .{ .ssrf_policy = .{ .allow_loopback = true } },
            },
            &wire_scratch,
            &resp_buf,
        ));
    }
}

test "client readResponseHeadOnTransport and requestHttp1 enforce overall read deadline against single-byte drip peers" {
    const DripCtx = struct {
        pos: usize = 0,
        payload: []const u8 = "HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n0123456789abcdef",
        fn writeAll(_: *anyopaque, _: []const u8) anyerror!void {}
        fn readOneByte(ctx_raw: *anyopaque, out: []u8) anyerror!usize {
            const self: *@This() = @ptrCast(@alignCast(ctx_raw));
            if (self.pos >= self.payload.len) return 0;
            out[0] = self.payload[self.pos];
            self.pos += 1;
            return 1;
        }
    };

    var drip = DripCtx{};
    var wire_scratch: [512]u8 = undefined;
    var resp_buf: [512]u8 = undefined;

    // 1. In-memory drip peer exceeding max_read_calls during header read fails with error.ReadTimeout.
    try std.testing.expectError(
        error.ReadTimeout,
        executeOnTransport(
            .{ .ctx = &drip, .writeAllFn = DripCtx.writeAll, .readFn = DripCtx.readOneByte },
            .{ .max_read_calls = 10 },
            &wire_scratch,
            &resp_buf,
        ),
    );

    // 2. In-memory drip peer succeeding on header (1 call) but exceeding max_read_calls = 4 during body read fails with error.ReadTimeout.
    const BodyDripCtx = struct {
        calls: u32 = 0,
        fn writeAll(_: *anyopaque, _: []const u8) anyerror!void {}
        fn read(ctx_raw: *anyopaque, out: []u8) anyerror!usize {
            const self: *@This() = @ptrCast(@alignCast(ctx_raw));
            self.calls += 1;
            if (self.calls == 1) {
                const head = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";
                @memcpy(out[0..head.len], head);
                return head.len;
            }
            out[0] = 'x';
            return 1;
        }
    };
    var body_drip = BodyDripCtx{};
    try std.testing.expectError(
        error.ReadTimeout,
        executeOnTransport(
            .{ .ctx = &body_drip, .writeAllFn = BodyDripCtx.writeAll, .readFn = BodyDripCtx.read },
            .{ .max_read_calls = 4 },
            &wire_scratch,
            &resp_buf,
        ),
    );

    // 3. Live loopback socket: peer drips chunks spaced 30 ms apart with per-read timeout 120 ms
    // and overall total_timeout_ms = 55 ms; requestHttp1 must abort with error.ReadTimeout
    // rather than hanging across arbitrary reads.
    if (comptime builtin.os.tag != .windows) {
        const io = std.testing.io;
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
        defer listener.close(io);

        const ServerArgs = struct {
            io: std.Io,
            listener: *core_io.os_driver.TcpListener,
        };
        const srv = try std.Thread.spawn(.{}, struct {
            fn run(args: ServerArgs) void {
                var peer = args.listener.accept(args.io) catch return;
                defer peer.close(args.io);
                var req_tmp: [256]u8 = undefined;
                _ = peer.read(args.io, &req_tmp) catch return;
                peer.writeAll(args.io, "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n") catch return;
                for (0..4) |_| {
                    args.io.sleep(std.Io.Duration.fromMilliseconds(30), .awake) catch return;
                    peer.writeAll(args.io, "a") catch return;
                }
            }
        }.run, .{ServerArgs{ .io = io, .listener = &listener }});
        defer srv.join();

        const res = requestHttp1(
            io,
            listener.bound_addr,
            .{
                .read_timeout_ms = 120,
                .total_timeout_ms = 55,
                .enforce_ssrf = false,
            },
            &wire_scratch,
            &resp_buf,
        );
        try std.testing.expectError(error.ReadTimeout, res);
    }

    // 4. Default max_read_calls = 0 allows > 4096 single-byte reads when within max_body_bytes.
    const LargeSingleByteCtx = struct {
        pos: usize = 0,
        head: []const u8 = "HTTP/1.1 200 OK\r\nContent-Length: 4200\r\n\r\n",
        body_len: usize = 4200,
        fn writeAll(_: *anyopaque, _: []const u8) anyerror!void {}
        fn readOneByte(ctx_raw: *anyopaque, out: []u8) anyerror!usize {
            const self: *@This() = @ptrCast(@alignCast(ctx_raw));
            const total_len = self.head.len + self.body_len;
            if (self.pos >= total_len) return 0;
            out[0] = if (self.pos < self.head.len) self.head[self.pos] else 'z';
            self.pos += 1;
            return 1;
        }
    };
    var large_drip = LargeSingleByteCtx{};
    var large_resp_buf: [4600]u8 = undefined;
    const large_resp = try executeOnTransport(
        .{ .ctx = &large_drip, .writeAllFn = LargeSingleByteCtx.writeAll, .readFn = LargeSingleByteCtx.readOneByte },
        .{},
        &wire_scratch,
        &large_resp_buf,
    );
    try std.testing.expectEqual(@as(u16, 200), large_resp.status);
    try std.testing.expectEqual(@as(usize, 4200), large_resp.body.len);

    // 5. Steady peer sending chunks every 30 ms over ~90 ms succeeds when read_timeout_ms = 80
    // and total_timeout_ms = 0 (disabling the overall deadline while keeping per-read timeout),
    // and stalled TLS 1.3 handshake times out promptly when read_timeout_ms = 0, total_timeout_ms = 55.
    if (comptime builtin.os.tag != .windows) {
        const io = std.testing.io;
        var steady_listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
        defer steady_listener.close(io);

        const SteadyArgs = struct {
            io: std.Io,
            listener: *core_io.os_driver.TcpListener,
        };
        const steady_srv = try std.Thread.spawn(.{}, struct {
            fn run(args: SteadyArgs) void {
                var peer = args.listener.accept(args.io) catch return;
                defer peer.close(args.io);
                var req_tmp: [256]u8 = undefined;
                _ = peer.read(args.io, &req_tmp) catch return;
                peer.writeAll(args.io, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n") catch return;
                for (0..3) |_| {
                    args.io.sleep(std.Io.Duration.fromMilliseconds(30), .awake) catch return;
                    peer.writeAll(args.io, "k") catch return;
                }
            }
        }.run, .{SteadyArgs{ .io = io, .listener = &steady_listener }});
        defer steady_srv.join();

        const steady_resp = try requestHttp1(
            io,
            steady_listener.bound_addr,
            .{
                .read_timeout_ms = 80,
                .total_timeout_ms = 0,
                .enforce_ssrf = false,
            },
            &wire_scratch,
            &resp_buf,
        );
        try std.testing.expectEqual(@as(u16, 200), steady_resp.status);
        try std.testing.expectEqualStrings("kkk", steady_resp.body);

        if (comptime build_options.enable_tls) {
            var stall_listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
            defer stall_listener.close(io);

            const stall_srv = try std.Thread.spawn(.{}, struct {
                fn run(args: SteadyArgs) void {
                    var peer = args.listener.accept(args.io) catch return;
                    defer peer.close(args.io);
                    args.io.sleep(std.Io.Duration.fromMilliseconds(140), .awake) catch return;
                }
            }.run, .{SteadyArgs{ .io = io, .listener = &stall_listener }});
            defer stall_srv.join();

            try std.testing.expectError(
                error.ReadTimeout,
                requestTls13(
                    io,
                    stall_listener.bound_addr,
                    .{
                        .verify_peer = false,
                        .request = .{
                            .read_timeout_ms = 0,
                            .total_timeout_ms = 55,
                            .enforce_ssrf = false,
                        },
                    },
                    &wire_scratch,
                    &resp_buf,
                ),
            );
        }
    }
}

test "requestHttp1 progressing transfer exceeds idle_timeout_ms when bytes keep flowing" {
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
    defer listener.close(io);

    const gap_ms = 80;
    const chunks = 12;
    const idle_ms = 600;
    comptime std.debug.assert(chunks * gap_ms > idle_ms);
    const Server = struct {
        fn run(srv_io: std.Io, l: *core_io.os_driver.TcpListener) void {
            var conn = l.accept(srv_io) catch return;
            defer conn.close(srv_io);
            var req_buf: [512]u8 = undefined;
            _ = conn.read(srv_io, &req_buf) catch return;
            conn.writeAll(srv_io, "HTTP/1.1 200 OK\r\nContent-Length: 24\r\nConnection: close\r\n\r\n") catch return;
            for (0..chunks) |_| {
                srv_io.sleep(std.Io.Duration.fromMilliseconds(gap_ms), .awake) catch return;
                conn.writeAll(srv_io, "ab") catch return;
            }
        }
    };
    const thr = try std.Thread.spawn(.{}, Server.run, .{ io, &listener });
    defer thr.join();

    var wire: [512]u8 = undefined;
    var resp: [512]u8 = undefined;
    const started = std.Io.Clock.awake.now(io);
    const r = try requestHttp1(io, listener.bound_addr, .{
        .method = .GET,
        .path = "/progress",
        .host = "127.0.0.1",
        .enforce_ssrf = false,
        .read_timeout_ms = 0,
        .write_timeout_ms = 0,
        .total_timeout_ms = 0,
        .idle_timeout_ms = idle_ms,
    }, &wire, &resp);
    try std.testing.expect(started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() >= idle_ms);
    try std.testing.expectEqual(@as(u16, 200), r.status);
    try std.testing.expectEqual(2 * chunks, r.body.len);
    for (0..chunks) |i| try std.testing.expectEqualStrings("ab", r.body[2 * i ..][0..2]);
}

test "requestHttp1 exits with IdleTimeout when peer never replies" {
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
    defer listener.close(io);

    var stop = std.atomic.Value(bool).init(false);
    const Server = struct {
        fn run(srv_io: std.Io, l: *core_io.os_driver.TcpListener, done: *std.atomic.Value(bool)) void {
            var conn = l.accept(srv_io) catch return;
            defer conn.close(srv_io);
            while (!done.load(.acquire)) {
                srv_io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch break;
            }
        }
    };
    const thr = try std.Thread.spawn(.{}, Server.run, .{ io, &listener, &stop });
    defer {
        stop.store(true, .release);
        thr.join();
    }

    var wire: [512]u8 = undefined;
    var resp: [512]u8 = undefined;
    const start_ns = std.Io.Clock.awake.now(io).nanoseconds;
    try std.testing.expectError(error.IdleTimeout, requestHttp1(io, listener.bound_addr, .{
        .method = .GET,
        .path = "/silent",
        .host = "127.0.0.1",
        .enforce_ssrf = false,
        .read_timeout_ms = 5_000,
        .write_timeout_ms = 5_000,
        .total_timeout_ms = 5_000,
        .idle_timeout_ms = 100,
    }, &wire, &resp));
    const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - start_ns, std.time.ns_per_ms);
    try std.testing.expect(elapsed_ms < 1_500);
}

test "requestHttp1 exits with IdleTimeout when upload peer stops reading" {
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
    defer listener.close(io);

    var stop = std.atomic.Value(bool).init(false);
    const Server = struct {
        fn run(srv_io: std.Io, l: *core_io.os_driver.TcpListener, done: *std.atomic.Value(bool)) void {
            var conn = l.accept(srv_io) catch return;
            defer conn.close(srv_io);
            while (!done.load(.acquire)) {
                srv_io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch break;
            }
        }
    };
    const thr = try std.Thread.spawn(.{}, Server.run, .{ io, &listener, &stop });
    defer {
        stop.store(true, .release);
        thr.join();
    }

    const BigUpload = struct {
        remaining: u64 = 16 * 1024 * 1024,
        reader: std.Io.Reader,

        fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
            const self: *@This() = @fieldParentPtr("reader", r);
            if (self.remaining == 0) return error.EndOfStream;
            const chunk = limit.minInt(@intCast(@min(self.remaining, 16 * 1024)));
            var zeros: [16 * 1024]u8 = @splat('Z');
            const n = try w.write(zeros[0..chunk]);
            self.remaining -= n;
            return n;
        }
    };
    var reader_buf: [1024]u8 = undefined;
    var up = BigUpload{
        .reader = .{
            .vtable = &.{ .stream = BigUpload.stream },
            .buffer = &reader_buf,
            .seek = 0,
            .end = 0,
        },
    };
    var wire: [16 * 1024]u8 = undefined;
    var resp: [1024]u8 = undefined;
    const start_ns = std.Io.Clock.awake.now(io).nanoseconds;
    try std.testing.expectError(error.IdleTimeout, requestHttp1(io, listener.bound_addr, .{
        .method = .POST,
        .path = "/upload",
        .host = "127.0.0.1",
        .enforce_ssrf = false,
        .upload = .{ .reader = &up.reader, .length = up.remaining },
        .read_timeout_ms = 5_000,
        .write_timeout_ms = 5_000,
        .total_timeout_ms = 5_000,
        .idle_timeout_ms = 120,
    }, &wire, &resp));
    const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - start_ns, std.time.ns_per_ms);
    try std.testing.expect(elapsed_ms < 2_000);
}

test "CancelToken aborts stalled requestHttp1 promptly and releases the socket" {
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
    var listener_closed = false;
    defer if (!listener_closed) listener.close(io);

    var stop = std.atomic.Value(bool).init(false);
    var accepted = std.atomic.Value(bool).init(false);
    var peer_saw_eof = std.atomic.Value(bool).init(false);
    const Server = struct {
        fn run(
            srv_io: std.Io,
            l: *core_io.os_driver.TcpListener,
            done: *std.atomic.Value(bool),
            got_conn: *std.atomic.Value(bool),
            saw_eof: *std.atomic.Value(bool),
        ) void {
            _ = l.setListenerNonBlocking();
            var accepted_peer: ?core_io.os_driver.TcpStream = null;
            while (!done.load(.acquire)) {
                accepted_peer = l.acceptIfReady() catch return;
                if (accepted_peer != null) break;
                srv_io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch return;
            }
            var peer = accepted_peer orelse return;
            defer peer.close(srv_io);
            _ = peer.setNonBlocking();
            got_conn.store(true, .release);
            // Poll for request bytes and then EOF after the canceled client closes its socket.
            var eof_buf: [512]u8 = undefined;
            while (!done.load(.acquire)) {
                switch (peer.recvNonBlocking(&eof_buf)) {
                    .eof => {
                        saw_eof.store(true, .release);
                        return;
                    },
                    .err => return,
                    else => {},
                }
                srv_io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch return;
            }
        }
    };
    const srv_thr = try std.Thread.spawn(.{}, Server.run, .{ io, &listener, &stop, &accepted, &peer_saw_eof });
    defer {
        stop.store(true, .release);
        srv_thr.join();
        if (!listener_closed) {
            listener.close(io);
            listener_closed = true;
        }
    }

    var token = CancelToken{};
    const Canceler = struct {
        fn run(c_io: std.Io, tok: *CancelToken, got_conn: *std.atomic.Value(bool), done: *std.atomic.Value(bool)) void {
            while (!got_conn.load(.acquire) and !done.load(.acquire)) {
                c_io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch return;
            }
            if (done.load(.acquire)) return;
            c_io.sleep(std.Io.Duration.fromMilliseconds(25), .awake) catch {};
            tok.cancel();
        }
    };
    const cancel_thr = try std.Thread.spawn(.{}, Canceler.run, .{ io, &token, &accepted, &stop });
    defer {
        stop.store(true, .release);
        cancel_thr.join();
    }

    var wire: [512]u8 = undefined;
    var resp: [512]u8 = undefined;
    const start_ns = std.Io.Clock.awake.now(io).nanoseconds;
    try std.testing.expectError(error.Canceled, requestHttp1(io, listener.bound_addr, .{
        .method = .GET,
        .path = "/cancel-me",
        .host = "127.0.0.1",
        .enforce_ssrf = false,
        .read_timeout_ms = 5_000,
        .write_timeout_ms = 5_000,
        .total_timeout_ms = 5_000,
        .cancel_token = &token,
    }, &wire, &resp));
    const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - start_ns, std.time.ns_per_ms);
    try std.testing.expect(elapsed_ms < 1_000);

    // Pre-canceled token aborts dial immediately without connecting.
    try std.testing.expectError(error.Canceled, core_io.os_driver.TcpStream.connectBounded(io, listener.bound_addr, null, &token));
    try std.testing.expectError(error.Canceled, requestHttp1(io, listener.bound_addr, .{
        .method = .GET,
        .path = "/pre-canceled",
        .host = "127.0.0.1",
        .enforce_ssrf = false,
        .cancel_token = &token,
    }, &wire, &resp));

    // Extreme maxInt(i96) deadline never panics on millisecond rounding.
    var live_conn = try core_io.os_driver.TcpStream.connectBounded(io, listener.bound_addr, std.math.maxInt(i96), null);
    live_conn.close(io);

    for (0..40) |_| {
        if (peer_saw_eof.load(.acquire)) break;
        try io.sleep(std.Io.Duration.fromMilliseconds(10), .awake);
    }
    try std.testing.expect(peer_saw_eof.load(.acquire));
}

test "executeOnTransport and readResponseHeadOnTransport enforce cancel_token and idle_timeout_ms" {
    const DummyTransport = struct {
        writes: usize = 0,
        reads: usize = 0,
        cancel_after_write: ?*CancelToken = null,
        sleep_ms_on_read: u32 = 0,
        io: std.Io,

        fn writeAll(ctx_raw: *anyopaque, _: []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx_raw));
            self.writes += 1;
            if (self.cancel_after_write) |tok| tok.cancel();
        }

        fn read(ctx_raw: *anyopaque, buf: []u8) anyerror!usize {
            const self: *@This() = @ptrCast(@alignCast(ctx_raw));
            self.reads += 1;
            if (self.sleep_ms_on_read > 0) {
                self.io.sleep(std.Io.Duration.fromMilliseconds(self.sleep_ms_on_read), .awake) catch {};
            }
            const msg = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
            const n = @min(buf.len, msg.len);
            @memcpy(buf[0..n], msg[0..n]);
            return n;
        }

        fn transport(self: *@This()) Transport {
            return .{ .ctx = self, .writeAllFn = writeAll, .readFn = read };
        }
    };

    const io = std.testing.io;
    var wire: [256]u8 = undefined;
    var resp: [256]u8 = undefined;

    // 1. Pre-canceled token aborts before the first transport callback.
    var pre_canceled = CancelToken{};
    pre_canceled.cancel();
    var d1 = DummyTransport{ .io = io };
    try std.testing.expectError(error.Canceled, readResponseHeadOnTransport(d1.transport(), .{
        .method = .GET,
        .path = "/",
        .host = "example.com",
        .cancel_token = &pre_canceled,
    }, &wire, &resp));
    try std.testing.expectEqual(@as(usize, 0), d1.writes);
    try std.testing.expectEqual(@as(usize, 0), d1.reads);

    // 2. Cancellation triggered during write aborts before read.
    var mid_cancel = CancelToken{};
    var d2 = DummyTransport{ .io = io, .cancel_after_write = &mid_cancel };
    try std.testing.expectError(error.Canceled, executeOnTransport(d2.transport(), .{
        .method = .GET,
        .path = "/",
        .host = "example.com",
        .cancel_token = &mid_cancel,
    }, &wire, &resp));
    try std.testing.expectEqual(@as(usize, 1), d2.writes);
    try std.testing.expectEqual(@as(usize, 0), d2.reads);

    // 3. Stalled custom transport read callback triggers error.IdleTimeout.
    var d3 = DummyTransport{ .io = io, .sleep_ms_on_read = 120 };
    try std.testing.expectError(error.IdleTimeout, executeOnTransport(d3.transport(), .{
        .method = .GET,
        .path = "/",
        .host = "example.com",
        .idle_timeout_ms = 40,
    }, &wire, &resp));
}

test "AbortReach distinguishes pre-write cancellation from post-write cancellation" {
    const DummyTransport = struct {
        writes: usize = 0,
        cancel_after_write: ?*CancelToken = null,

        fn writeAll(ctx_raw: *anyopaque, _: []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx_raw));
            self.writes += 1;
            if (self.cancel_after_write) |tok| tok.cancel();
        }

        fn read(_: *anyopaque, _: []u8) anyerror!usize {
            return 0;
        }

        fn transport(self: *@This()) Transport {
            return .{ .ctx = self, .writeAllFn = writeAll, .readFn = read };
        }
    };

    var wire: [256]u8 = undefined;
    var resp: [256]u8 = undefined;

    // 1. Pre-write cancellation keeps abort_reach at .before_request_write and writes zero bytes.
    var pre_cancel = CancelToken{};
    pre_cancel.cancel();
    var reach1: root.AbortReach = .after_request_write;
    var d1 = DummyTransport{};
    try std.testing.expectError(error.Canceled, executeOnTransport(d1.transport(), .{
        .method = .POST,
        .path = "/submit",
        .host = "example.com",
        .body = "payload",
        .cancel_token = &pre_cancel,
        .abort_reach = &reach1,
    }, &wire, &resp));
    try std.testing.expectEqual(root.AbortReach.before_request_write, reach1);
    try std.testing.expectEqual(@as(usize, 0), d1.writes);

    // 2. Post-write cancellation flips abort_reach to .after_request_write.
    var mid_cancel = CancelToken{};
    var reach2: root.AbortReach = .before_request_write;
    var d2 = DummyTransport{ .cancel_after_write = &mid_cancel };
    try std.testing.expectError(error.Canceled, executeOnTransport(d2.transport(), .{
        .method = .POST,
        .path = "/submit",
        .host = "example.com",
        .body = "payload",
        .cancel_token = &mid_cancel,
        .abort_reach = &reach2,
    }, &wire, &resp));
    try std.testing.expectEqual(root.AbortReach.after_request_write, reach2);
    try std.testing.expectEqual(@as(usize, 1), d2.writes);
}
