const std = @import("std");
const t = std.testing;
const core_io = @import("core_io");
const client = @import("client");
const ingress = @import("root.zig");
const TcpStream = core_io.os_driver.TcpStream;
const Connection = client.TlsClientConnection;

pub const TlsRw = struct {
    fn flushTxUntil(c: *client.TlsClientConnection, io_val: std.Io, deadline_ns: i64) !void {
        var wire: [4096]u8 = undefined;
        while (c.pipe.pendingCiphertext() > 0) {
            const n = c.pipe.drainCiphertext(&wire);
            if (n == 0) break;
            var off: usize = 0;
            while (off < n) {
                const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io_val).nanoseconds));
                if (now_ns >= deadline_ns) return error.TlsWriteTimeout;
                switch (c.stream.sendNonBlocking(wire[off..n])) {
                    .bytes => |w| off += w,
                    .would_block => io_val.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {},
                    .err => return error.TlsWriteFailed,
                }
            }
        }
    }

    fn flushTx(c: *client.TlsClientConnection, io_val: std.Io) !void {
        const deadline_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io_val).nanoseconds) + 3 * std.time.ns_per_s);
        try flushTxUntil(c, io_val, deadline_ns);
    }

    pub fn writeAll(c: *client.TlsClientConnection, io_val: std.Io, data: []const u8) !void {
        const deadline_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io_val).nanoseconds) + 3 * std.time.ns_per_s);
        var off: usize = 0;
        while (off < data.len) {
            const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io_val).nanoseconds));
            if (now_ns >= deadline_ns) return error.TlsWriteTimeout;
            switch (c.pipe.writePlain(data[off..])) {
                .wrote => |w| {
                    off += w;
                    try flushTxUntil(c, io_val, deadline_ns);
                },
                .want_write => try flushTxUntil(c, io_val, deadline_ns),
                else => return error.TlsWriteFailed,
            }
        }
    }

    pub fn readSome(c: *client.TlsClientConnection, io_val: std.Io, out: []u8) !usize {
        var raw: [4096]u8 = undefined;
        var attempts: usize = 0;
        while (attempts < 4000) : (attempts += 1) {
            switch (c.pipe.readPlain(out)) {
                .bytes => |n| return n,
                .eof => return 0,
                .want_write => try flushTx(c, io_val),
                .want_read => {
                    switch (c.stream.recvNonBlocking(&raw)) {
                        .bytes => |got| _ = try c.pipe.feedCiphertext(raw[0..got]),
                        .would_block => io_val.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {},
                        .eof => {
                            c.pipe.eofCiphertext();
                            return 0;
                        },
                        .err => return error.TlsReadFailed,
                    }
                },
                .failed => return error.TlsReadFailed,
            }
        }
        return error.TimedOut;
    }
};

const ServerThread = struct {
    server: *ingress.Server,
    upstream: []const u8,
    config_path: []const u8,
    port: std.atomic.Value(u16) = .init(0),
    stop: std.atomic.Value(bool) = .init(false),
    result: anyerror!void = undefined,

    fn run(self: *@This()) void {
        self.result = self.server.run(t.allocator, t.io, .{
            .port = 0,
            .bound_port = &self.port,
            .stop_requested = &self.stop,
            .cli_upstream = self.upstream,
            .config_path = self.config_path,
            .io_timeout_ms = 1500,
        });
    }
};

const request = "GET /v3?db=test HTTP/1.1\r\n" ++ headers;
const headers =
    "Host: db.example:443\r\n" ++
    "Connection: keep-alive, UpGrAdE\r\n" ++
    "Upgrade: WebSocket\r\n" ++
    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" ++
    "Sec-WebSocket-Version: 13\r\n" ++
    "Sec-WebSocket-Protocol: hrana3, hrana2\r\n" ++
    "X-Upgrade-Test: hrana-check\r\n\r\n";
const switching = "HTTP/1.1 101 Switching Protocols\r\n" ++
    "Connection: Upgrade\r\nUpgrade: websocket\r\n" ++
    "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n" ++
    "Sec-WebSocket-Protocol: hrana3\r\n\r\n";

fn expectClient(c: *Connection, expected: []const u8) !void {
    var buf: [16384]u8 = undefined;
    var off: usize = 0;
    while (off < expected.len) {
        const n = try TlsRw.readSome(c, t.io, buf[0..@min(buf.len, expected.len - off)]);
        if (n == 0) return error.UnexpectedClientEof;
        try t.expectEqualSlices(u8, expected[off..][0..n], buf[0..n]);
        off += n;
    }
}

fn readOrigin(origin: *TcpStream, dst: []u8) !void {
    var off: usize = 0;
    while (off < dst.len) {
        const n = try origin.read(t.io, dst[off..]);
        if (n == 0) return error.UnexpectedOriginEof;
        off += n;
    }
}

fn acceptRequest(listener: *core_io.os_driver.TcpListener) !TcpStream {
    return acceptRoute(listener, "db.example:443");
}

fn acceptRoute(listener: *core_io.os_driver.TcpListener, host: []const u8) !TcpStream {
    var buf: [1024]u8 = undefined;
    var origin = try acceptHead(listener, &buf);
    errdefer origin.close(t.io);
    var prefix: [128]u8 = undefined;
    const expected = try std.fmt.bufPrint(&prefix, "GET /v3?db=test HTTP/1.1\r\nHost: {s}\r\n", .{host});
    try t.expect(std.mem.startsWith(u8, &buf, expected));
    try t.expect(std.mem.indexOf(u8, &buf, "\r\nSec-WebSocket-Protocol: hrana3, hrana2\r\n") != null);
    try t.expect(std.mem.indexOf(u8, &buf, "\r\nX-Upgrade-Test: hrana-check\r\n") != null);
    return origin;
}

fn acceptHead(listener: *core_io.os_driver.TcpListener, buf: []u8) !TcpStream {
    if (!listener.waitReadable(3000)) return error.OriginAcceptTimeout;
    var origin = try listener.accept(t.io);
    errdefer origin.close(t.io);
    origin.setTimeouts(3000, 3000);
    @memset(buf, 0);
    for (0..buf.len) |i| {
        try readOrigin(&origin, buf[i..][0..1]);
        const head = buf[0 .. i + 1];
        if (!std.mem.endsWith(u8, head, "\r\n\r\n")) continue;
        break;
    } else return error.OriginHeadTooLarge;
    return origin;
}

test "TLS proxy bypasses the HTTP queue for hrana3, streams a multi-MiB frame and relays rejected upgrades" {
    try runTunnelTest(.websocket);
}

test "TLS proxy relays opaque GET and POST upgrades only for the route's configured protocol" {
    try runTunnelTest(.raw_protocol);
}

fn runTunnelTest(scenario: enum { websocket, raw_protocol }) !void {
    if (!@import("build_options").enable_tls) return;
    const io = t.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    var listening = true;
    defer if (listening) listener.close(io);

    const server = try t.allocator.create(ingress.Server);
    defer t.allocator.destroy(server);
    server.init();
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var json: [512]u8 = undefined;
    const port = listener.bound_addr.port;
    const config = if (scenario == .raw_protocol) try std.fmt.bufPrint(&json,
        \\{{"routes":[
        \\{{"host":"*","path_prefix":"/ts2021","upstream_host":"127.0.0.1","upstream_port":{d},"upgrade_protocol":"tailscale-control-protocol"}},
        \\{{"host":"*","path_prefix":"/derp","upstream_host":"127.0.0.1","upstream_port":{d},"upgrade_protocol":"DERP"}}]}}
    , .{ port, port }) else try std.fmt.bufPrint(&json,
        \\{{"routes":[{{"host":"*","path_prefix":"/socket","upstream_host":"127.0.0.1","upstream_port":{d},"strip_prefix":true,"preserve_host":false,"allow_websocket":true}}]}}
    , .{port});
    try tmp.dir.writeFile(io, .{ .sub_path = "proxy.json", .data = config });
    var path: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const path_len = try tmp.dir.realPathFile(io, "proxy.json", &path);
    var spec: [32]u8 = undefined;
    var runner = ServerThread{
        .server = server,
        .config_path = path[0..path_len],
        .upstream = try std.fmt.bufPrint(&spec, "127.0.0.1:{d}", .{listener.bound_addr.port}),
    };
    const thread = try std.Thread.spawn(.{}, ServerThread.run, .{&runner});
    defer {
        runner.stop.store(true, .release);
        thread.join();
        runner.result catch |err| @panic(@errorName(err));
    }
    for (0..600) |_| {
        if (runner.port.load(.acquire) != 0) break;
        try io.sleep(.fromMilliseconds(5), .awake);
    } else return error.IngressStartTimeout;
    const addr = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = runner.port.load(.acquire) };
    var ctx = try client.TlsClientContext.init(io, .{ .verify_peer = false });
    defer ctx.deinit();
    if (scenario == .raw_protocol) return checkOpaqueUpgrades(&listener, &ctx, addr);
    var probe: [1]u8 = undefined;

    // Both payloads fit in the request buffer, so the streaming-body flag
    // alone cannot distinguish these requests from a valid early frame.
    for ([_][]const u8{
        "Content-Length: 1\r\n\r\nx",
        "Transfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n",
    }) |body| {
        var invalid = try Connection.connect(io, &ctx, addr, .{ .enforce_ssrf = false });
        defer invalid.deinit();
        var buf: [512]u8 = undefined;
        try TlsRw.writeAll(&invalid, io, try std.fmt.bufPrint(&buf, "{s}{s}", .{ request[0 .. request.len - 2], body }));
        try expectClient(&invalid, "HTTP/1.1 400 ");
        try t.expect(!listener.waitReadable(0));
    }

    // Leave one handshake unanswered while another connection upgrades.
    var rejected = try Connection.connect(io, &ctx, addr, .{ .enforce_ssrf = false });
    defer rejected.deinit();
    try TlsRw.writeAll(&rejected, io, request);
    var denied = try acceptRequest(&listener);
    defer denied.close(io);

    var c = try Connection.connect(io, &ctx, addr, .{ .enforce_ssrf = false });
    defer c.deinit();
    const ping = "\x89\x81\x01\x02\x03\x04y";
    try TlsRw.writeAll(&c, io, "GET /socket/v3?db=test HTTP/1.1\r\n" ++ headers ++ ping);
    var origin = try acceptRoute(&listener, runner.upstream);
    defer origin.close(io);
    // Split the head and coalesce the first server frame with the end.
    try origin.writeAll(io, switching[0..12]);
    try origin.writeAll(io, switching[12..] ++ "\x81\x02hi");
    try expectClient(&c, switching ++ "\x81\x02hi");
    var early: [ping.len]u8 = undefined;
    try readOrigin(&origin, &early);
    try t.expectEqualStrings(ping, &early);

    const unauthorized = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nContent-Length: 6\r\n\r\n";
    try denied.writeAll(io, "HTTP/1.1 401 Unauthorized\r\nX-Hop: discard\r\nConnection: X-Hop\r\nKeep-Alive: timeout=2\r\nWWW-Authenticate: Bearer\r\nContent-Length: 6\r\n\r\nden");
    try expectClient(&rejected, unauthorized ++ "den");
    try denied.writeAll(io, "ied");
    try expectClient(&rejected, "ied");
    try t.expectEqual(0, try TlsRw.readSome(&rejected, io, &probe));
    try t.expectEqual(0, try denied.read(io, &probe));

    // One masked binary frame, echoed unmasked. Neither endpoint needs
    // the entire payload in memory at once.
    const size = 2 * 1024 * 1024 + 37;
    const mask = [4]u8{ 0x11, 0x22, 0x33, 0x44 };
    var header: [14]u8 = undefined;
    header[0] = 0x82;
    header[1] = 0xff;
    std.mem.writeInt(u64, header[2..10], size, .big);
    header[10..].* = mask;
    try TlsRw.writeAll(&c, io, &header);
    var received: [14]u8 = undefined;
    try readOrigin(&origin, &received);
    try t.expectEqualSlices(u8, &header, &received);
    received[1] = 127;
    try origin.writeAll(io, received[0..10]);
    try expectClient(&c, received[0..10]);
    var sent: [128 * 1024]u8 = undefined;
    var echoed: [sent.len]u8 = undefined;
    var pos: usize = 0;
    while (pos < size) {
        const n = @min(sent.len, size - pos);
        for (sent[0..n], 0..) |*b, i| b.* = @as(u8, @truncate((pos + i) % 251)) ^ mask[i % 4];
        try TlsRw.writeAll(&c, io, sent[0..n]);
        try readOrigin(&origin, echoed[0..n]);
        try t.expectEqualSlices(u8, sent[0..n], echoed[0..n]);
        for (echoed[0..n], 0..) |*b, i| b.* ^= mask[i % 4];
        try origin.writeAll(io, echoed[0..n]);
        try expectClient(&c, echoed[0..n]);
        pos += n;
    }
    const close = "\x88\x80\x11\x22\x33\x44";
    try TlsRw.writeAll(&c, io, close);
    try readOrigin(&origin, received[0..close.len]);
    try t.expectEqualStrings(close, received[0..close.len]);
    try origin.writeAll(io, "\x88\x00");
    core_io.poller.shutdownWrite(origin.handle());
    try expectClient(&c, "\x88\x00");
    try t.expectEqual(0, try TlsRw.readSome(&c, io, &probe));
    try t.expectEqual(0, try origin.read(io, &probe));

    var broken = try Connection.connect(io, &ctx, addr, .{ .enforce_ssrf = false });
    defer broken.deinit();
    try TlsRw.writeAll(&broken, io, request);
    var truncated = try acceptRequest(&listener);
    defer truncated.close(io);
    try truncated.writeAll(io, "HTTP/1.1 101");
    core_io.poller.shutdownWrite(truncated.handle());
    const bad_gateway = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad gateway";
    try expectClient(&broken, bad_gateway);
    try t.expectEqual(0, try TlsRw.readSome(&broken, io, &probe));
    try t.expectEqual(0, try truncated.read(io, &probe));

    // A syntactically complete 101 must also acknowledge this client's key.
    for ([_][]const u8{
        "HTTP/1.1 101 Switching Protocols\r\n\r\n",
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: A3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
    }) |response| {
        var invalid = try Connection.connect(io, &ctx, addr, .{ .enforce_ssrf = false });
        defer invalid.deinit();
        try TlsRw.writeAll(&invalid, io, request);
        var peer = try acceptRequest(&listener);
        defer peer.close(io);
        try peer.writeAll(io, response);
        try expectClient(&invalid, bad_gateway);
        try t.expectEqual(0, try TlsRw.readSome(&invalid, io, &probe));
        try t.expectEqual(0, try peer.read(io, &probe));
    }

    // Client disconnects must release both pending and established sockets.
    for ([_]bool{ false, true }) |upgraded| {
        var departing = try Connection.connect(io, &ctx, addr, .{ .enforce_ssrf = false });
        defer departing.deinit();
        try TlsRw.writeAll(&departing, io, request);
        var peer = try acceptRequest(&listener);
        defer peer.close(io);
        if (upgraded) {
            try peer.writeAll(io, switching);
            try expectClient(&departing, switching);
        }
        departing.deinit();
        try t.expectEqual(0, try peer.read(io, &probe));
    }

    // Keep an established connection open through server shutdown.
    var held = try Connection.connect(io, &ctx, addr, .{ .enforce_ssrf = false });
    defer held.deinit();
    try TlsRw.writeAll(&held, io, request);
    var held_peer = try acceptRequest(&listener);
    defer held_peer.close(io);
    try held_peer.writeAll(io, switching);
    try expectClient(&held, switching);

    // Keep a second handshake pending through shutdown. Its 1.5 s timeout
    // must outlive the 500 ms drain grace and still yield an HTTP response.
    var pending = try Connection.connect(io, &ctx, addr, .{ .enforce_ssrf = false });
    defer pending.deinit();
    try TlsRw.writeAll(&pending, io, request);
    var waiting = try acceptRequest(&listener);
    defer waiting.close(io);

    listener.close(io);
    listening = false;
    var refused = try Connection.connect(io, &ctx, addr, .{ .enforce_ssrf = false });
    defer refused.deinit();
    try TlsRw.writeAll(&refused, io, request);
    try expectClient(&refused, "HTTP/1.1 502 Bad Gateway\r\n");

    runner.stop.store(true, .release);
    try expectClient(&pending, "HTTP/1.1 504 ");
    try t.expectEqual(0, try waiting.read(io, &probe));
    try t.expectEqual(0, try held_peer.read(io, &probe));
}

fn checkOpaqueUpgrades(listener: *core_io.os_driver.TcpListener, ctx: *client.TlsClientContext, addr: core_io.Address) !void {
    const io = t.io;
    const control = "tailscale-control-protocol";
    const common = " HTTP/1.1\r\nHost: db.example\r\nConnection: upgrade\r\nUpgrade: ";
    const handshake = "X-Tailscale-Handshake: AQIDBA==\r\n";
    const reply = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: ";
    const early = "\x00\xff\x80\r\n\r\n\x01";
    const greeting = "\x03\x00\x00\x00\x02\xfe\xff";
    var head: [1024]u8 = undefined;
    var buf: [early.len]u8 = undefined;
    inline for (.{
        .{ "GET /ts2021", control },
        .{ "POST /ts2021", control },
        .{ "GET /derp", "DERP" },
    }, 0..) |case, i| {
        var c = try Connection.connect(io, ctx, addr, .{ .enforce_ssrf = false });
        defer c.deinit();
        const extra = if (i == 1) "Content-Length: 0\r\n" ++ handshake else "";
        try TlsRw.writeAll(&c, io, case[0] ++ common ++ case[1] ++ "\r\n" ++ extra ++ "\r\n" ++ early);
        var origin = try acceptHead(listener, &head);
        defer origin.close(io);
        try t.expect(std.mem.startsWith(u8, &head, case[0] ++ " HTTP/1.1\r\n"));
        if (i == 1) try t.expect(std.mem.indexOf(u8, &head, handshake) != null);
        try t.expect(std.mem.indexOf(u8, &head, "\r\nUpgrade: " ++ case[1] ++ "\r\n") != null);
        try t.expect(std.ascii.findIgnoreCase(&head, "\r\nConnection: Upgrade\r\n") != null);
        const response = reply ++ case[1] ++ "\r\n\r\n";
        try origin.writeAll(io, "HTTP/1.1 101 Switching Protocols\r\nX-Hop: discard\r\nConnection: Upgrade, X-Hop\r\nKeep-Alive: timeout=2\r\nUpgrade: " ++ case[1] ++ "\r\n\r\n" ++ greeting);
        try expectClient(&c, response ++ greeting);
        try readOrigin(&origin, &buf);
        try t.expectEqualSlices(u8, early, &buf);

        // Cross the server's 1.5 s HTTP deadline once with an idle tunnel.
        if (i == 1) try io.sleep(.fromMilliseconds(2000), .awake);
        try TlsRw.writeAll(&c, io, greeting);
        try readOrigin(&origin, buf[0..greeting.len]);
        try t.expectEqualSlices(u8, greeting, buf[0..greeting.len]);
        try origin.writeAll(io, early);
        try expectClient(&c, early);
    }

    {
        var c = try Connection.connect(io, ctx, addr, .{ .enforce_ssrf = false });
        defer c.deinit();
        try TlsRw.writeAll(&c, io, "GET /derp" ++ common ++ "DERP\r\n\r\n");
        var origin = try acceptHead(listener, &head);
        defer origin.close(io);
        const required = "HTTP/1.1 426 Upgrade Required\r\n";
        const fields = "Upgrade: DERP\r\nContent-Length: 0\r\n\r\n";
        try origin.writeAll(io, required ++ "Connection: Upgrade, X-Hop\r\nX-Hop: discard\r\n" ++ fields ++ greeting);
        try expectClient(&c, required ++ "Connection: Upgrade\r\n" ++ fields);
        try t.expectEqual(0, try TlsRw.readSome(&c, io, &buf));
        try t.expectEqual(0, try origin.read(io, &buf));
    }

    // DERP is valid on /derp only. Reject a switched protocol both when
    // the origin changes the requested token and when the client asks
    // for DERP on the control route and the proxy strips the upgrade.
    inline for (.{ control, "DERP" }, 0..) |token, i| {
        var c = try Connection.connect(io, ctx, addr, .{ .enforce_ssrf = false });
        defer c.deinit();
        try TlsRw.writeAll(&c, io, "GET /ts2021" ++ common ++ token ++ "\r\n\r\n");
        var origin = try acceptHead(listener, &head);
        defer origin.close(io);
        if (i == 0) {
            try t.expect(std.mem.indexOf(u8, &head, "\r\nUpgrade: " ++ control ++ "\r\n") != null);
        } else {
            try t.expect(std.ascii.findIgnoreCase(&head, "\r\nUpgrade:") == null);
            try t.expect(std.ascii.findIgnoreCase(&head, "\r\nConnection: Upgrade") == null);
        }
        try origin.writeAll(io, reply ++ "DERP\r\n\r\n" ++ greeting);
        try expectClient(&c, "HTTP/1.1 502 ");
        try t.expectEqual(0, try origin.read(io, &buf));
    }
}
