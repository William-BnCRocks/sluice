//! stream_pump_test: Unit tests for `StreamPump` and `HttpPump`.

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const realtime = @import("realtime");
const http_server = @import("root.zig");
const stream_pump = @import("stream_pump.zig");

const ConnId = stream_pump.ConnId;
const HttpPump = stream_pump.HttpPump;
const StreamPump = stream_pump.StreamPump;
const PassThroughFilter = stream_pump.PassThroughFilter;
const ConnMode = stream_pump.ConnMode;
const CloseReason = stream_pump.CloseReason;
const HandshakeResult = stream_pump.HandshakeResult;
const ReadResult = stream_pump.ReadResult;
const req_buf_bytes = stream_pump.req_buf_bytes;
const tx_buf_bytes = stream_pump.tx_buf_bytes;
const ws_payload_bytes_max = stream_pump.ws_payload_bytes_max;
const H2StreamSlot = stream_pump.H2StreamSlot;
const readH2Body = stream_pump.readH2Body;
const TestClient = http_wire.h2_test_peer.TestClient;
const normalizeDechunkedRequest = stream_pump.normalizeDechunkedRequest;

/// Plaintext filter that selects HTTP/2 for prior-knowledge connections.
pub const H2PlainFilter = struct {
    pub const Config = PassThroughFilter.Config;
    pub const Context = PassThroughFilter.Context;
    pub const ConnState = struct {
        inner: PassThroughFilter.ConnState = .{},
        pub fn init(ctx: *Context) !@This() {
            return .{ .inner = try PassThroughFilter.ConnState.init(ctx) };
        }
        pub fn deinit(self: *@This()) void {
            self.inner.deinit();
        }
        pub fn feedRaw(self: *@This(), raw: []const u8) usize {
            return self.inner.feedRaw(raw);
        }
        pub fn stepHandshake(_: *@This()) HandshakeResult {
            return .ready;
        }
        pub fn selectedAlpn(_: *const @This()) []const u8 {
            return "h2";
        }
        pub fn shutdown(self: *@This()) void {
            self.inner.shutdown();
        }
        pub fn readPlain(self: *@This(), out: []u8) ReadResult {
            return self.inner.readPlain(out);
        }
        pub fn writePlain(self: *@This(), plain: []const u8) void {
            self.inner.writePlain(plain);
        }
        pub fn writePlainPartial(self: *@This(), plain: []const u8) !usize {
            return self.inner.writePlainPartial(plain);
        }
        pub fn drainRaw(self: *@This(), out: []u8) usize {
            return self.inner.drainRaw(out);
        }
        pub fn pendingRawBytes(self: *const @This()) usize {
            return self.inner.pendingRawBytes();
        }
    };
};

test "respondRaw rejects oversized replies before consuming the request and copies exactly the limit" {
    var pump = try HttpPump(1, 8).init(std.testing.io, .{});
    defer pump.deinit();
    const conn = try pump.openConn(0);
    _ = pump.pollEvent();
    const request = "GET / HTTP/1.1\r\nHost: local\r\n\r\n";
    _ = try pump.feedRaw(conn, request, 1);
    const ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(ev == .http_request);
    var reply: [40_042]u8 = undefined;
    for (&reply, 0..) |*byte, i| byte.* = @truncate(i);
    var scratch: [513]u8 = undefined;
    for ([_]usize{ tx_buf_bytes + 1, reply.len }) |len| {
        try std.testing.expectError(error.BufferTooSmall, pump.respondRaw(conn, reply[0..len]));
        try std.testing.expectEqual(@as(usize, 0), pump.drainRaw(conn, &scratch));
        try std.testing.expectEqualStrings(request, pump.requestBytes(ev.http_request) orelse return error.TestUnexpectedResult);
    }
    try pump.respondRaw(conn, reply[0..tx_buf_bytes]);
    var offset: usize = 0;
    while (offset < tx_buf_bytes) {
        const n = pump.drainRaw(conn, &scratch);
        try std.testing.expect(n > 0 and offset + n <= tx_buf_bytes);
        try std.testing.expectEqualSlices(u8, reply[offset..][0..n], scratch[0..n]);
        offset += n;
    }
    const closed = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(closed == .closed and closed.closed.reason == .response_sent);
}

test "respondRaw closes a stalled filter without publishing the accepted prefix" {
    var pump = try HttpPump(1, 8).init(std.testing.io, .{});
    defer pump.deinit();
    const conn = try pump.openConn(0);
    _ = pump.pollEvent();
    _ = try pump.feedRaw(conn, "GET / HTTP/1.1\r\nHost: local\r\n\r\n", 1);
    const req = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(req == .http_request);
    // Leave exactly one byte of capacity across the pump and filter.
    const slot = &pump.slots[0];
    slot.tx_len = tx_buf_bytes;
    slot.filter.tx_len = tx_buf_bytes - 1;
    try std.testing.expectError(error.WriteStalled, pump.respondRaw(conn, "ab"));
    const closed = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(closed == .closed and closed.closed.reason == .body_stream_error);
    var out: [8]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), pump.drainRaw(conn, &out));
}

test "HTTP/1 response handoff reports its formatted status and releases the replaced stream" {
    var pump = try HttpPump(2, 8).init(std.testing.io, .{});
    defer pump.deinit();

    const request = "GET / HTTP/1.1\r\nHost: local\r\n\r\n";
    const conn = try pump.openConn(0);
    _ = try pump.feedRaw(conn, request, 0);
    while (pump.pollEvent()) |_| {}
    const Producer = struct {
        fn next(_: *anyopaque, _: []u8) anyerror!?u32 {
            unreachable; // The fallback has its own fixed body.
        }

        fn release(ctx: *anyopaque) void {
            const releases: *usize = @ptrCast(@alignCast(ctx));
            releases.* += 1;
        }
    };
    var releases: usize = 0;
    var resp = http_server.Response{
        .status = 201,
        .body = .{ .stream = .{ .ctx = &releases, .nextFn = Producer.next, .releaseFn = Producer.release } },
    };
    const notes: [12 * 1024]u8 = @splat('a');
    try std.testing.expect(resp.addHeader("Example-Notes", &notes));
    try std.testing.expectEqual(@as(u16, 500), try pump.respondStreamWithStatus(conn, 0, &resp));
    var wire: [256]u8 = undefined;
    const n = pump.drainRaw(conn, &wire);
    try std.testing.expect(std.mem.startsWith(u8, wire[0..n], "HTTP/1.1 500 Internal Server Error\r\n"));
    try std.testing.expectEqual(@as(usize, 1), releases);

    const next = try pump.openConn(1);
    _ = try pump.feedRaw(next, request, 1);
    while (pump.pollEvent()) |_| {}
    var created = http_server.Response{ .status = 201 };
    created.body = .{ .stream = .{ .ctx = &created.status, .nextFn = struct {
        fn end(ctx: *anyopaque, _: []u8) anyerror!?u32 {
            const next_status: *u16 = @ptrCast(@alignCast(ctx));
            next_status.* = 204;
            return null;
        }
    }.end } };
    try std.testing.expectEqual(@as(u16, 201), try pump.respondStreamWithStatus(next, 0, &created));
    try std.testing.expectEqual(@as(u16, 204), created.status);
    try std.testing.expect(std.mem.startsWith(u8, wire[0..pump.drainRaw(next, &wire)], "HTTP/1.1 201 "));
}

test "HttpPump (StreamPump(PassThroughFilter)) serves HTTP/1.1, chunked requests, PROXY v2, ws:// echo, and SSE with zero C deps" {
    const io = std.testing.io;

    const PlainApp = http_server.Server(.{
        .routes = &.{
            .{
                .method = .GET,
                .path = "/hi",
                .handler = struct {
                    fn handle(_: *const http_server.RequestContext) http_server.Response {
                        return .{ .status = 200, .content_type = "text/plain", .body = .{ .slice = "plain-ok" } };
                    }
                }.handle,
            },
            .{
                .method = .POST,
                .path = "/echo",
                .handler = struct {
                    fn handle(ctx: *const http_server.RequestContext) http_server.Response {
                        return .{ .status = 200, .content_type = "text/plain", .body = .{ .slice = ctx.body } };
                    }
                }.handle,
            },
        },
    });

    var app: PlainApp = .{};
    var pump = try HttpPump(4, 32).init(io, .{ .idle_timeout_ns = 10_000_000_000 });
    defer pump.deinit();

    // 1. Plain HTTP/1.1 dispatch
    const c1 = try pump.openConn(0);
    _ = try pump.feedRaw(c1, "GET /hi HTTP/1.1\r\nHost: local\r\n\r\n", 10);
    var scratch: [256]u8 = undefined;
    while (pump.pollEvent()) |ev| {
        switch (ev) {
            .http_request => |r| try pump.dispatchApp(PlainApp, &app, null, r, &scratch),
            else => {},
        }
    }
    var out: [512]u8 = undefined;
    const n1 = pump.drainRaw(c1, &out);
    try std.testing.expect(std.mem.endsWith(u8, out[0..n1], "\r\n\r\nplain-ok"));

    // 2. Plain ws:// upgrade + masked frame echo (0 C deps!)
    const c2 = try pump.openConn(20);
    _ = try pump.feedRaw(c2, "GET /ws HTTP/1.1\r\nHost: local\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n", 25);
    while (pump.pollEvent()) |ev| {
        switch (ev) {
            .http_request => |r| try pump.upgradeWebSocket(r.conn_id, "dGhlIHNhbXBsZSBub25jZQ=="),
            else => {},
        }
    }
    const n2 = pump.drainRaw(c2, &out);
    try std.testing.expect(std.mem.indexOf(u8, out[0..n2], "101 Switching Protocols") != null);

    const masked_hi = [_]u8{ 0x81, 0x82, 0x37, 0xFA, 0x21, 0x3D, 'H' ^ 0x37, 'i' ^ 0xFA };
    _ = try pump.feedRaw(c2, &masked_hi, 30);
    while (pump.pollEvent()) |ev| {
        switch (ev) {
            .ws_frame => |wf| {
                try std.testing.expectEqualStrings("Hi", wf.slice());
                try pump.sendWsFrame(wf.conn_id, .text, "ws-plain-ok");
            },
            else => {},
        }
    }
    const n3 = pump.drainRaw(c2, &out);
    try std.testing.expect(std.mem.indexOf(u8, out[0..n3], "ws-plain-ok") != null);

    // 3. Immediate 413 error releases slot as soon as output drains and ignores trailing bytes.
    const c3 = try pump.openConn(40);
    _ = try pump.feedRaw(c3, "POST /hi HTTP/1.1\r\nHost: local\r\nContent-Length: 99999999\r\n\r\n", 45);
    const n4 = pump.drainRaw(c3, &out);
    try std.testing.expect(std.mem.indexOf(u8, out[0..n4], "413 Payload Too Large") != null);
    var saw_413_close = false;
    while (pump.pollEvent()) |ev| {
        if (ev == .closed and ev.closed.conn_id == c3 and ev.closed.reason == .payload_too_large) {
            saw_413_close = true;
        }
    }
    try std.testing.expect(saw_413_close);

    // 4. Trailing bytes arriving after respond() before drainRaw() do not re-dispatch the completed request.
    const c4 = try pump.openConn(50);
    try std.testing.expect(pump.isLocalControlPeer(c4));
    _ = try pump.feedRaw(c4, "GET /hi HTTP/1.1\r\nHost: local\r\n\r\n", 55);
    var dispatch_count: usize = 0;
    while (pump.pollEvent()) |ev| {
        if (ev == .http_request and ev.http_request.conn_id == c4) {
            dispatch_count += 1;
            try pump.dispatchApp(PlainApp, &app, null, ev.http_request, &scratch);
        }
    }
    try std.testing.expectEqual(@as(usize, 1), dispatch_count);
    _ = try pump.feedRaw(c4, "GET /hi HTTP/1.1\r\nHost: local\r\n\r\n", 60);
    while (pump.pollEvent()) |ev| {
        if (ev == .http_request and ev.http_request.conn_id == c4) {
            dispatch_count += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 1), dispatch_count);
    _ = pump.drainRaw(c4, &out);

    // 5. Chunked HTTP/1.1 request body + pre-TLS PROXY v2 header extraction gated by trusted proxy allowlist.
    pump.setProxyV2Mode(.required);
    try pump.allowTrustedProxyIpv4(.{ 127, 0, 0, 1 }, 32);
    const c5 = try pump.openConn(70);
    try std.testing.expect(!pump.isLocalControlPeer(c5));
    var pv2_buf: [core_io.proxy_v2.inet4_header_bytes]u8 = undefined;
    const pv2_hdr = try core_io.proxy_v2.encode(.proxy, .stream, .{
        .inet4 = .{ .src_ip = .{ 203, 0, 113, 99 }, .dst_ip = .{ 10, 0, 0, 1 }, .src_port = 44444, .dst_port = 443 },
    }, &pv2_buf);
    _ = try pump.feedRaw(c5, pv2_hdr, 71);
    _ = try pump.feedRaw(c5, "POST /echo HTTP/1.1\r\nHost: local\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n-world\r\n0\r\n\r\n", 75);
    var saw_chunked = false;
    while (pump.pollEvent()) |ev| {
        if (ev == .http_request and ev.http_request.conn_id == c5) {
            saw_chunked = true;
            try std.testing.expect(!pump.isLocalControlPeer(c5));
            try std.testing.expectEqual([4]u8{ 203, 0, 113, 99 }, ev.http_request.peer_addr.ip_v4);
            try std.testing.expectEqual(@as(u16, 44444), ev.http_request.peer_addr.port);
            try pump.dispatchApp(PlainApp, &app, null, ev.http_request, &scratch);
        }
    }
    try std.testing.expect(saw_chunked);
    const n5 = pump.drainRaw(c5, &out);
    try std.testing.expect(std.mem.endsWith(u8, out[0..n5], "\r\n\r\nhello-world"));

    // Untrusted peer in .required mode is rejected immediately at accept/open without allocating a slot.
    try std.testing.expectError(
        error.UntrustedProxyPeer,
        pump.openConnWithPeer(.{ .ip_v4 = .{ 198, 51, 100, 77 }, .port = 51000 }, 80),
    );
}

test "HttpPump aborts HTTP/1.1 chunked response without 0-chunk terminator when stream producer fails" {
    const io = std.testing.io;
    var pump = try HttpPump(4, 16).init(io, .{});
    defer pump.deinit();

    const ProducerCtx = struct {
        step: u32 = 0,
        fail_on_second: bool = true,
        released_count: u32 = 0,

        fn next(ctx_ptr: *anyopaque, out: []u8) anyerror!?u32 {
            const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
            self.step += 1;
            if (self.step == 1) {
                @memcpy(out[0..4], "abcd");
                return 4;
            }
            if (self.fail_on_second) {
                return error.UpstreamReadFailed;
            }
            return null;
        }

        fn release(ctx_ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
            self.released_count += 1;
        }
    };

    // 1. Failing producer: emits "4\r\nabcd\r\n" on call 1, fails on call 2.
    // Must NOT emit "0\r\n\r\n", must call releaseFn exactly once, increment body_stream_errors,
    // and close the connection with CloseReason.body_stream_error.
    var failing_ctx = ProducerCtx{ .fail_on_second = true };
    const cid1 = try pump.openConn(100);
    _ = pump.pollEvent(); // .connected
    const raw_req = "GET /stream HTTP/1.1\r\nHost: localhost\r\n\r\n";
    _ = try pump.feedRaw(cid1, raw_req, 110);
    const req_ev1 = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(req_ev1 == .http_request);

    var resp1 = http_server.Response{
        .status = 200,
        .content_type = "text/plain",
        .body = .{ .stream = .{
            .ctx = &failing_ctx,
            .nextFn = ProducerCtx.next,
            .releaseFn = ProducerCtx.release,
        } },
    };
    try pump.respond(cid1, &resp1);

    var wire_buf1: [2048]u8 = undefined;
    var total1: usize = 0;
    while (true) {
        const n = pump.drainRaw(cid1, wire_buf1[total1..]);
        if (n == 0) break;
        total1 += n;
    }
    const wire1 = wire_buf1[0..total1];
    try std.testing.expect(std.mem.indexOf(u8, wire1, "4\r\nabcd\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire1, "0\r\n\r\n") == null);
    try std.testing.expectEqual(@as(u32, 1), failing_ctx.released_count);
    try std.testing.expectEqual(@as(u64, 1), pump.body_stream_errors);

    const close_ev1 = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(close_ev1 == .closed);
    try std.testing.expectEqual(CloseReason.body_stream_error, close_ev1.closed.reason);

    // 2. Normal EOF producer: emits "4\r\nabcd\r\n" on call 1, returns null on call 2.
    // Must emit "0\r\n\r\n" and close with CloseReason.response_sent.
    var ok_ctx = ProducerCtx{ .fail_on_second = false };
    const cid2 = try pump.openConn(200);
    _ = pump.pollEvent(); // .connected
    _ = try pump.feedRaw(cid2, raw_req, 210);
    _ = pump.pollEvent(); // .http_request

    var resp2 = http_server.Response{
        .status = 200,
        .content_type = "text/plain",
        .body = .{ .stream = .{
            .ctx = &ok_ctx,
            .nextFn = ProducerCtx.next,
            .releaseFn = ProducerCtx.release,
        } },
    };
    try pump.respond(cid2, &resp2);

    var wire_buf2: [2048]u8 = undefined;
    var total2: usize = 0;
    while (true) {
        const n = pump.drainRaw(cid2, wire_buf2[total2..]);
        if (n == 0) break;
        total2 += n;
    }
    const wire2 = wire_buf2[0..total2];
    try std.testing.expect(std.mem.indexOf(u8, wire2, "4\r\nabcd\r\n0\r\n\r\n") != null);
    try std.testing.expectEqual(@as(u32, 1), ok_ctx.released_count);
    try std.testing.expectEqual(@as(u64, 1), pump.body_stream_errors);

    const close_ev2 = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(close_ev2 == .closed);
    try std.testing.expectEqual(CloseReason.response_sent, close_ev2.closed.reason);
}

test "HttpPump handles first-call producer failure and reentrant releaseFn calling closeConn" {
    const Pump = HttpPump(4, 16);
    var pump = try Pump.init(std.testing.io, .{});
    defer pump.deinit();

    const FirstFailCtx = struct {
        released_count: u32 = 0,
        fn next(_: *anyopaque, _: []u8) anyerror!?u32 {
            return error.StreamBroken;
        }
        fn release(ctx_ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
            self.released_count += 1;
        }
    };

    const raw_req = "GET /fail-first HTTP/1.1\r\nHost: localhost\r\n\r\n";

    // 1. Producer fails on first call before emitting any body chunk.
    var first_fail = FirstFailCtx{};
    const cid1 = try pump.openConn(100);
    _ = pump.pollEvent();
    _ = try pump.feedRaw(cid1, raw_req, 110);
    _ = pump.pollEvent();

    var resp1 = http_server.Response{
        .status = 200,
        .content_type = "text/plain",
        .body = .{ .stream = .{
            .ctx = &first_fail,
            .nextFn = FirstFailCtx.next,
            .releaseFn = FirstFailCtx.release,
        } },
    };
    try pump.respond(cid1, &resp1);

    var wire_buf1: [2048]u8 = undefined;
    var total1: usize = 0;
    while (true) {
        const n = pump.drainRaw(cid1, wire_buf1[total1..]);
        if (n == 0) break;
        total1 += n;
    }
    const wire1 = wire_buf1[0..total1];
    try std.testing.expect(std.mem.indexOf(u8, wire1, "Transfer-Encoding: chunked") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire1, "0\r\n\r\n") == null);
    try std.testing.expectEqual(@as(u32, 1), first_fail.released_count);
    try std.testing.expectEqual(@as(u64, 1), pump.body_stream_errors);
    const close_ev1 = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(close_ev1 == .closed);
    try std.testing.expectEqual(CloseReason.body_stream_error, close_ev1.closed.reason);

    // 2. Reentrant releaseFn calling pump.closeConn(conn_id) must not double-release or underflow active_conns.
    const ReentrantCtx = struct {
        pump_ptr: *Pump,
        conn_id: ConnId,
        released_count: u32 = 0,
        fn next(_: *anyopaque, _: []u8) anyerror!?u32 {
            return error.StreamBroken;
        }
        fn release(ctx_ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
            self.released_count += 1;
            self.pump_ptr.closeConn(self.conn_id);
        }
    };

    const cid2 = try pump.openConn(200);
    _ = pump.pollEvent();
    _ = try pump.feedRaw(cid2, raw_req, 210);
    _ = pump.pollEvent();

    var reentrant_ctx = ReentrantCtx{ .pump_ptr = &pump, .conn_id = cid2 };
    var resp2 = http_server.Response{
        .status = 200,
        .content_type = "text/plain",
        .body = .{ .stream = .{
            .ctx = &reentrant_ctx,
            .nextFn = ReentrantCtx.next,
            .releaseFn = ReentrantCtx.release,
        } },
    };
    try pump.respond(cid2, &resp2);

    try std.testing.expectEqual(@as(u32, 1), reentrant_ctx.released_count);
    try std.testing.expectEqual(@as(u32, 0), pump.active_conns);
    try std.testing.expectEqual(@as(u64, 2), pump.body_stream_errors);
    const close_ev2 = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(close_ev2 == .closed);
    try std.testing.expectEqual(CloseReason.app_closed, close_ev2.closed.reason);
    try std.testing.expect(pump.pollEvent() == null);
}

test "HttpPump aborts short file_region read without hanging" {
    if (comptime builtin.os.tag == .windows) return;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    try tmp.dir.writeFile(io, .{ .sub_path = "short.bin", .data = "abcd" });
    var file = try tmp.dir.openFile(io, "short.bin", .{});
    defer file.close(io);

    const Pump = HttpPump(4, 16);
    var pump = try Pump.init(std.testing.io, .{});
    defer pump.deinit();

    const cid = try pump.openConn(100);
    _ = pump.pollEvent();
    _ = try pump.feedRaw(cid, "GET /file HTTP/1.1\r\nHost: localhost\r\n\r\n", 110);
    _ = pump.pollEvent();

    var resp = http_server.Response{
        .status = 200,
        .content_type = "application/octet-stream",
        .body = .{ .file_region = .{ .fd = file.handle, .offset = 0, .len = 16 } },
    };
    try pump.respond(cid, &resp);

    var wire_buf: [2048]u8 = undefined;
    var total: usize = 0;
    while (true) {
        const n = pump.drainRaw(cid, wire_buf[total..]);
        if (n == 0) break;
        total += n;
    }
    const wire = wire_buf[0..total];
    try std.testing.expect(std.mem.indexOf(u8, wire, "Content-Length: 16\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, wire, "\r\n\r\nabcd"));
    try std.testing.expectEqual(@as(u64, 1), pump.body_stream_errors);
    const close_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(close_ev == .closed);
    try std.testing.expectEqual(CloseReason.body_stream_error, close_ev.closed.reason);
}

fn sendLiveRequest(addr: core_io.Address, request: []const u8) !core_io.os_driver.TcpStream {
    const io = std.testing.io;
    const deadline = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    var client = try core_io.os_driver.TcpStream.connectBounded(io, addr, deadline, null);
    errdefer client.close(io);
    // Winsock recv relies on the socket mode, unlike POSIX MSG_DONTWAIT.
    try std.testing.expect(client.setNonBlocking());
    var sent: usize = 0;
    while (sent < request.len) {
        switch (client.sendNonBlocking(request[sent..])) {
            .bytes => |n| sent += n,
            .would_block => try client.waitReady(io, false, true, deadline, null),
            .err => return error.WriteFailed,
        }
    }
    return client;
}

// These responses fit in a single socket buffer. Require a clean EOF after
// the pump releases its slot, even if the last bytes arrive in a later packet.
fn readClosedResponse(client: *const core_io.os_driver.TcpStream, buf: []u8) ![]const u8 {
    const io = std.testing.io;
    const deadline = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    var len: usize = 0;
    while (len < buf.len) {
        switch (client.recvNonBlocking(buf[len..])) {
            .bytes => |n| len += n,
            .would_block => try client.waitReady(io, true, false, deadline, null),
            .eof => return buf[0..len],
            .err => return error.ReadFailed,
        }
    }
    return error.ResponseTooLarge;
}

fn streamUploads(method: []const u8, _: []const u8) bool {
    return std.mem.eql(u8, method, "PUT");
}

test "HttpPump accepts one client without an application policy and up to sixteen with one" {
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 32);
    defer listener.close(io);
    const pump = try std.testing.allocator.create(HttpPump(19, 20));
    defer std.testing.allocator.destroy(pump);
    try pump.initInPlace(io, .{});
    defer pump.deinit();

    var clients: [20]core_io.os_driver.TcpStream = undefined;
    var count: usize = 0;
    defer for (clients[0..count]) |*client| client.close(io);
    for (&clients) |*client| {
        client.* = try sendLiveRequest(listener.bound_addr, if (count == 0) "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n" else "");
        count += 1;
    }

    pump.stepPoll(io, &listener, 1000, 0);
    try std.testing.expectEqual(1, pump.activeCount());
    try std.testing.expect(pump.pollEvent().? == .connected);
    pump.setApplicationBodyPolicy(streamUploads);
    _ = pump.stepPollWithWake(io, &listener, 1000, 1, 0, &.{});
    try std.testing.expectEqual(17, pump.activeCount());
    try std.testing.expect(pump.pollEvent().? == .http_request);
    for (0..16) |_| try std.testing.expect(pump.pollEvent().? == .connected);

    pump.stepPoll(io, &listener, 1000, 2);
    try std.testing.expectEqual(19, pump.activeCount());
    switch (core_io.poller.acceptPeerNonBlocking(listener.handle())) {
        .accepted => |peer| core_io.poller.closeSocket(peer.handle),
        else => return error.PendingConnectionLost,
    }
}

test "HttpPump stops an accept batch on rejected peers and a full event queue" {
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);
    var pump = try HttpPump(3, 1).init(io, .{});
    defer pump.deinit();
    pump.setApplicationBodyPolicy(streamUploads);
    pump.setProxyV2Mode(.required);
    var first = try sendLiveRequest(listener.bound_addr, "");
    defer first.close(io);
    var second = try sendLiveRequest(listener.bound_addr, "");
    defer second.close(io);
    var third = try sendLiveRequest(listener.bound_addr, "");
    defer third.close(io);

    pump.stepPoll(io, &listener, 1000, 0);
    try std.testing.expectEqual(0, pump.activeCount());
    pump.setProxyV2Mode(.off);
    pump.stepPoll(io, &listener, 1000, 1);
    try std.testing.expectEqual(1, pump.activeCount());
    try std.testing.expect(pump.pollEvent().? == .connected);
    pump.stepPoll(io, &listener, 1000, 2);
    try std.testing.expectEqual(2, pump.activeCount());
}

test "HttpPump wakes on an external listener without accepting its client" {
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);
    try std.testing.expect(listener.setListenerNonBlocking());
    var external = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer external.close(io);
    try std.testing.expect(external.setListenerNonBlocking());
    var pump = try HttpPump(1, 4).init(io, .{});
    defer pump.deinit();
    const wakes = [_]stream_pump.WakeInterest{.{ .fd = external.handle(), .read = true }};
    try std.testing.expect(!pump.stepPollWithWake(io, &listener, 0, 0, wakes.len, &wakes));
    var client = try sendLiveRequest(external.bound_addr, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    defer client.close(io);
    try std.testing.expect(pump.stepPollWithWake(io, &listener, 1000, 1, wakes.len, &wakes));
    try std.testing.expectEqual(0, pump.activeCount());
    switch (core_io.poller.acceptPeerNonBlocking(external.handle())) {
        .accepted => |peer| core_io.poller.closeSocket(peer.handle),
        else => return error.ExternalConnectionLost,
    }
}

test "HttpPump stepPoll aborts failing stream over live socket and preserves response across peer write half-close" {
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
    defer listener.close(io);
    try std.testing.expect(listener.setListenerNonBlocking());

    const Pump = HttpPump(4, 32);
    var pump = try Pump.init(std.testing.io, .{});
    defer pump.deinit();

    // Part A: Live-socket failing streaming producer omits "0\r\n\r\n" and closes cleanly with body_stream_error.
    const FailProducer = struct {
        calls: u32 = 0,
        released: u32 = 0,
        fn next(ctx_ptr: *anyopaque, out: []u8) anyerror!?u32 {
            const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
            self.calls += 1;
            if (self.calls == 1) {
                @memcpy(out[0..4], "abcd");
                return 4;
            }
            return error.StreamBroken;
        }
        fn release(ctx_ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
            self.released += 1;
        }
    };

    var client_a = try sendLiveRequest(listener.bound_addr, "GET /fail HTTP/1.1\r\nHost: localhost\r\n\r\n");
    defer client_a.close(io);

    var producer_a = FailProducer{};
    var responded_a = false;
    var closed_a: ?CloseReason = null;

    var step_i: u32 = 0;
    while (step_i < 200 and closed_a == null) : (step_i += 1) {
        pump.stepPoll(io, &listener, 5, @as(i64, step_i) * 1_000_000);
        while (pump.pollEvent()) |ev| {
            switch (ev) {
                .http_request => |req_ev| {
                    if (!responded_a) {
                        var resp = http_server.Response{
                            .status = 200,
                            .content_type = "text/plain",
                            .body = .{ .stream = .{
                                .ctx = &producer_a,
                                .nextFn = FailProducer.next,
                                .releaseFn = FailProducer.release,
                            } },
                        };
                        try pump.respond(req_ev.conn_id, &resp);
                        responded_a = true;
                    }
                },
                .closed => |ce| closed_a = ce.reason,
                else => {},
            }
        }
    }
    try std.testing.expectEqual(@as(?CloseReason, .body_stream_error), closed_a);
    var client_buf_a: [2048]u8 = undefined;
    const wire_a = try readClosedResponse(&client_a, &client_buf_a);
    try std.testing.expectEqual(@as(u32, 2), producer_a.calls);
    try std.testing.expectEqual(@as(u32, 1), producer_a.released);
    try std.testing.expect(std.mem.indexOf(u8, wire_a, "4\r\nabcd\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire_a, "0\r\n\r\n") == null);

    // Part B: Peer sends a complete HTTP/1.1 request and immediately shuts down its write half (FIN).
    // Server must still flush the full queued response before closing.
    var client_b = try sendLiveRequest(listener.bound_addr, "GET /halfclose HTTP/1.1\r\nHost: localhost\r\n\r\n");
    defer client_b.close(io);
    core_io.poller.shutdownWrite(client_b.handle());

    var responded_b = false;
    var closed_b: ?CloseReason = null;

    step_i = 0;
    while (step_i < 200 and closed_b == null) : (step_i += 1) {
        pump.stepPoll(io, &listener, 5, 1_000_000_000 + @as(i64, step_i) * 1_000_000);
        while (pump.pollEvent()) |ev| {
            switch (ev) {
                .http_request => |req_ev| {
                    if (!responded_b) {
                        var resp = http_server.Response{
                            .status = 200,
                            .content_type = "text/plain",
                            .body = .{ .slice = "half-close-ok" },
                        };
                        try pump.respond(req_ev.conn_id, &resp);
                        responded_b = true;
                    }
                },
                .closed => |ce| closed_b = ce.reason,
                else => {},
            }
        }
    }
    try std.testing.expect(responded_b);
    try std.testing.expectEqual(@as(?CloseReason, .response_sent), closed_b);
    var client_buf_b: [2048]u8 = undefined;
    const wire_b = try readClosedResponse(&client_b, &client_buf_b);
    try std.testing.expect(std.mem.indexOf(u8, wire_b, "200 OK") != null);
    try std.testing.expect(std.mem.endsWith(u8, wire_b, "\r\n\r\nhalf-close-ok"));

    // Part C: SSE client disconnects after beginSse; slot must release immediately on peer EOF.
    var client_c = try sendLiveRequest(listener.bound_addr, "GET /events HTTP/1.1\r\nHost: localhost\r\n\r\n");
    var disconnected = false;
    defer if (!disconnected) client_c.close(io);
    var sse_rx: [512]u8 = undefined;
    var sse_len: usize = 0;
    var sse_started = false;
    var closed_c: ?CloseReason = null;
    step_i = 0;
    while (step_i < 200 and closed_c == null) : (step_i += 1) {
        pump.stepPoll(io, &listener, 5, 2_000_000_000 + @as(i64, step_i) * 1_000_000);
        while (pump.pollEvent()) |ev| {
            switch (ev) {
                .http_request => |req_ev| {
                    try pump.beginSse(req_ev.conn_id);
                    sse_started = true;
                },
                .closed => |ce| closed_c = ce.reason,
                else => {},
            }
        }
        if (sse_started and !disconnected) {
            switch (client_c.recvNonBlocking(sse_rx[sse_len..])) {
                .bytes => |n| sse_len += n,
                .would_block => continue,
                .eof, .err => return error.UnexpectedDisconnect,
            }
            if (std.mem.indexOf(u8, sse_rx[0..sse_len], "\r\n\r\n") != null) {
                try std.testing.expect(std.mem.indexOf(u8, sse_rx[0..sse_len], "text/event-stream") != null);
                client_c.close(io);
                disconnected = true;
            }
        }
    }
    try std.testing.expect(disconnected);
    try std.testing.expectEqual(@as(?CloseReason, .peer_eof), closed_c);
    try std.testing.expectEqual(@as(u32, 0), pump.activeCount());
}

test "an HTTP/2 body fails its stream on producer error and short file_region" {
    if (comptime !build_options.enable_h2) return;

    const FailCtx = struct {
        released: u32 = 0,
        fn next(_: *anyopaque, _: []u8) anyerror!?u32 {
            return error.StreamBroken;
        }
        fn release(ctx_ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
            self.released += 1;
        }
    };

    var ctx = FailCtx{};
    var st = H2StreamSlot{
        .active = true,
        .stream_id = 1,
        .body_stream = .{ .stream = .{
            .ctx = &ctx,
            .nextFn = FailCtx.next,
            .releaseFn = FailCtx.release,
        } },
    };
    var out_buf: [64]u8 = undefined;
    try std.testing.expect(readH2Body(&st, null, 1, &out_buf) == .failed);
    try std.testing.expectEqual(@as(u32, 1), ctx.released);
    try std.testing.expect(st.body_stream == .none);

    if (comptime builtin.os.tag != .windows) {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const io = std.testing.io;
        try tmp.dir.writeFile(io, .{ .sub_path = "short_h2.bin", .data = "xy" });
        var file = try tmp.dir.openFile(io, "short_h2.bin", .{});
        defer file.close(io);

        var st_file = H2StreamSlot{
            .active = true,
            .stream_id = 3,
            .body_stream = .{ .file_region = .{ .fd = file.handle, .offset = 0, .remaining = 10 } },
        };
        const first = readH2Body(&st_file, null, 3, &out_buf);
        try std.testing.expectEqual(2, first.data.len);
        try std.testing.expectEqual(.more, first.data.end);
        try std.testing.expect(readH2Body(&st_file, null, 3, &out_buf) == .failed);
        try std.testing.expect(st_file.body_stream == .none);
    }
}

test "HttpPump suppresses response bodies on HEAD, 204, 304, and coerces 1xx terminal responses to 500 while releasing streams" {
    const io = std.testing.io;
    var pump = try HttpPump(4, 16).init(io, .{});
    defer pump.deinit();

    const StreamCtx = struct {
        released: u32 = 0,
        fn next(_: *anyopaque, out: []u8) anyerror!?u32 {
            @memcpy(out[0..5], "chunk");
            return 5;
        }
        fn release(ctx_ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
            self.released += 1;
        }
    };

    var out: [512]u8 = undefined;

    // 1. HEAD request with nonempty slice preserves Content-Length and suppresses body bytes.
    {
        const c1 = try pump.openConn(10);
        _ = pump.pollEvent();
        _ = try pump.feedRaw(c1, "HEAD /doc HTTP/1.1\r\nHost: local\r\n\r\n", 15);
        _ = pump.pollEvent();
        const r200 = http_server.Response{ .status = 200, .body = .{ .slice = "hello-world" } };
        try pump.respond(c1, &r200);
        const n = pump.drainRaw(c1, &out);
        const wire = out[0..n];
        try std.testing.expect(std.mem.indexOf(u8, wire, "Content-Length: 11\r\n") != null);
        try std.testing.expect(std.mem.endsWith(u8, wire, "\r\n\r\n"));
        _ = pump.pollEvent();
    }

    // 2. 204 with streaming body omits Transfer-Encoding and Content-Length, suppresses body, and releases stream once.
    {
        var sctx = StreamCtx{};
        const c2 = try pump.openConn(20);
        _ = pump.pollEvent();
        _ = try pump.feedRaw(c2, "GET /nocontent HTTP/1.1\r\nHost: local\r\n\r\n", 25);
        _ = pump.pollEvent();
        const r204 = http_server.Response{
            .status = 204,
            .body = .{ .stream = .{ .ctx = &sctx, .nextFn = StreamCtx.next, .releaseFn = StreamCtx.release } },
        };
        try pump.respond(c2, &r204);
        try std.testing.expectEqual(@as(u32, 1), sctx.released);
        const n = pump.drainRaw(c2, &out);
        const wire = out[0..n];
        try std.testing.expect(std.mem.startsWith(u8, wire, "HTTP/1.1 204 No Content\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, wire, "Content-Length:") == null);
        try std.testing.expect(std.mem.indexOf(u8, wire, "Transfer-Encoding:") == null);
        try std.testing.expect(std.mem.endsWith(u8, wire, "\r\n\r\n"));
        _ = pump.pollEvent();
    }

    // 3. 1xx status passed to terminal respond() coerces to 500 Internal Server Error and releases stream once.
    {
        var sctx = StreamCtx{};
        const c3 = try pump.openConn(30);
        _ = pump.pollEvent();
        _ = try pump.feedRaw(c3, "GET /early HTTP/1.1\r\nHost: local\r\n\r\n", 35);
        _ = pump.pollEvent();
        const r103 = http_server.Response{
            .status = 103,
            .body = .{ .stream = .{ .ctx = &sctx, .nextFn = StreamCtx.next, .releaseFn = StreamCtx.release } },
        };
        try pump.respond(c3, &r103);
        try std.testing.expectEqual(@as(u32, 1), sctx.released);
        const n = pump.drainRaw(c3, &out);
        const wire = out[0..n];
        try std.testing.expect(std.mem.startsWith(u8, wire, "HTTP/1.1 500 Internal Server Error\r\n"));
        _ = pump.pollEvent();
    }
}

test "StreamPump accepts PROXY v2 headers carrying TLVs up to 1040 bytes across single and split reads" {
    const io = std.testing.io;

    const EchoApp = http_server.Server(.{
        .routes = &.{
            .{
                .method = .GET,
                .path = "/whoami",
                .handler = struct {
                    fn handle(_: *const http_server.RequestContext) http_server.Response {
                        return .{ .status = 200, .body = .{ .slice = "ok" } };
                    }
                }.handle,
            },
        },
    });
    var app = EchoApp{};
    var scratch: [1024]u8 = undefined;
    var out: [2048]u8 = undefined;

    var pump = try HttpPump(8, 16).init(io, .{});
    defer pump.deinit();
    pump.setProxyV2Mode(.required);
    try pump.allowTrustedProxyIpv4(.{ 127, 0, 0, 1 }, 32);

    // 1. IPv4 PROXY v2 header + 1012 bytes of TLVs (total payload = 1024, total frame = 1040 bytes)
    //    fed in a single buffer together with the HTTP/1.1 request.
    {
        var frame: [core_io.proxy_v2.header_bytes_max + 64]u8 = @splat(0);
        var base_hdr: [core_io.proxy_v2.inet4_header_bytes]u8 = undefined;
        const encoded = try core_io.proxy_v2.encode(.proxy, .stream, .{
            .inet4 = .{
                .src_ip = .{ 198, 51, 100, 42 },
                .dst_ip = .{ 10, 0, 0, 1 },
                .src_port = 51515,
                .dst_port = 443,
            },
        }, &base_hdr);
        @memcpy(frame[0..encoded.len], encoded);
        // Set declared payload length to max 1024 bytes (12-byte IPv4 addresses + 1012-byte TLV pad).
        std.mem.writeInt(u16, frame[14..16], @intCast(core_io.proxy_v2.payload_bytes_max), .big);
        const req = "GET /whoami HTTP/1.1\r\nHost: local\r\n\r\n";
        @memcpy(frame[core_io.proxy_v2.header_bytes_max .. core_io.proxy_v2.header_bytes_max + req.len], req);

        const c1 = try pump.openConn(100);
        const total_in = core_io.proxy_v2.header_bytes_max + req.len;
        const consumed = try pump.feedRaw(c1, frame[0..total_in], 101);
        try std.testing.expectEqual(total_in, consumed);

        var matched = false;
        while (pump.pollEvent()) |ev| {
            if (ev == .http_request and ev.http_request.conn_id == c1) {
                matched = true;
                try std.testing.expectEqual([4]u8{ 198, 51, 100, 42 }, ev.http_request.peer_addr.ip_v4);
                try std.testing.expectEqual(@as(u16, 51515), ev.http_request.peer_addr.port);
                try pump.dispatchApp(EchoApp, &app, null, ev.http_request, &scratch);
            }
        }
        try std.testing.expect(matched);
        const n_out = pump.drainRaw(c1, &out);
        try std.testing.expect(std.mem.endsWith(u8, out[0..n_out], "\r\n\r\nok"));
    }

    // 2. IPv6 PROXY v2 header + 64 bytes of TLVs (total payload = 100, total frame = 116 bytes > 52)
    //    fed 1 byte at a time, verifying the native IPv6 peer survives fragmentation.
    {
        var frame6: [core_io.proxy_v2.inet6_header_bytes + 64]u8 = @splat(0xAA);
        var base6: [core_io.proxy_v2.inet6_header_bytes]u8 = undefined;
        const src6 = [16]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9 };
        const dst6 = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
        const encoded6 = try core_io.proxy_v2.encode(.proxy, .stream, .{
            .inet6 = .{ .src_ip = src6, .dst_ip = dst6, .src_port = 60001, .dst_port = 8443 },
        }, &base6);
        @memcpy(frame6[0..encoded6.len], encoded6);
        std.mem.writeInt(u16, frame6[14..16], 36 + 64, .big);

        const c2 = try pump.openConn(200);
        for (frame6) |b| {
            const one = [1]u8{b};
            try std.testing.expectEqual(@as(usize, 1), try pump.feedRaw(c2, &one, 201));
        }
        const req = "GET /whoami HTTP/1.1\r\nHost: local\r\n\r\n";
        _ = try pump.feedRaw(c2, req, 202);

        var matched = false;
        while (pump.pollEvent()) |ev| {
            if (ev == .http_request and ev.http_request.conn_id == c2) {
                matched = true;
                try std.testing.expectEqual([4]u8{ 0, 0, 0, 0 }, ev.http_request.peer_addr.ip_v4);
                try std.testing.expectEqual(src6, ev.http_request.peer_addr.ip_v6.?);
                try std.testing.expectEqual(@as(u16, 60001), ev.http_request.peer_addr.port);
                try pump.dispatchApp(EchoApp, &app, null, ev.http_request, &scratch);
            }
        }
        try std.testing.expect(matched);
        _ = pump.drainRaw(c2, &out);
    }

    // 3. AF_UNIX PROXY v2 header (family = 0x3, stream = 0x1, payload = 216 bytes, total = 232 bytes > 52).
    {
        var unix_frame: [core_io.proxy_v2.header_fixed_bytes + 216]u8 = @splat(0);
        @memcpy(unix_frame[0..12], &core_io.proxy_v2.signature);
        unix_frame[12] = 0x21; // v2, PROXY
        unix_frame[13] = 0x31; // AF_UNIX, STREAM
        std.mem.writeInt(u16, unix_frame[14..16], 216, .big);

        const c3 = try pump.openConn(300);
        _ = try pump.feedRaw(c3, &unix_frame, 301);
        _ = try pump.feedRaw(c3, "GET /whoami HTTP/1.1\r\nHost: local\r\n\r\n", 302);

        var matched = false;
        while (pump.pollEvent()) |ev| {
            if (ev == .http_request and ev.http_request.conn_id == c3) {
                matched = true;
                try std.testing.expectEqual([4]u8{ 127, 0, 0, 1 }, ev.http_request.peer_addr.ip_v4);
                try std.testing.expectEqual(@as(u16, 0), ev.http_request.peer_addr.port);
                try pump.dispatchApp(EchoApp, &app, null, ev.http_request, &scratch);
            }
        }
        try std.testing.expect(matched);
        _ = pump.drainRaw(c3, &out);
    }
}

test "StreamPump PROXY v2 rejects oversized payloads, short AF_UNIX payloads, handles optional split-read fallback, and closes mid-header EOF" {
    const io = std.testing.io;

    const EchoApp = http_server.Server(.{
        .routes = &.{
            .{
                .method = .GET,
                .path = "/whoami",
                .handler = struct {
                    fn handle(_: *const http_server.RequestContext) http_server.Response {
                        return .{ .status = 200, .body = .{ .slice = "ok" } };
                    }
                }.handle,
            },
        },
    });
    var app = EchoApp{};
    var scratch: [1024]u8 = undefined;
    var out: [2048]u8 = undefined;

    var pump = try HttpPump(8, 16).init(io, .{});
    defer pump.deinit();
    pump.setProxyV2Mode(.required);
    try pump.allowTrustedProxyIpv4(.{ 127, 0, 0, 1 }, 32);

    // 1. Declared payload length > 1024 bytes (1025) closes immediately with .bad_request.
    {
        var oversized: [core_io.proxy_v2.header_fixed_bytes]u8 = @splat(0);
        @memcpy(oversized[0..12], &core_io.proxy_v2.signature);
        oversized[12] = 0x21; // v2, PROXY
        oversized[13] = 0x11; // AF_INET, STREAM
        std.mem.writeInt(u16, oversized[14..16], 1025, .big);

        const c_over = try pump.openConn(10);
        _ = try pump.feedRaw(c_over, &oversized, 11);
        var saw_bad = false;
        while (pump.pollEvent()) |ev| {
            if (ev == .closed and ev.closed.conn_id == c_over and ev.closed.reason == .bad_request) {
                saw_bad = true;
            }
        }
        try std.testing.expect(saw_bad);
    }

    // 2. AF_UNIX PROXY frame with < 216 payload bytes (10 bytes) closes with .bad_request.
    {
        var short_unix: [core_io.proxy_v2.header_fixed_bytes + 10]u8 = @splat(0);
        @memcpy(short_unix[0..12], &core_io.proxy_v2.signature);
        short_unix[12] = 0x21; // v2, PROXY
        short_unix[13] = 0x31; // AF_UNIX, STREAM
        std.mem.writeInt(u16, short_unix[14..16], 10, .big);

        const c_unix = try pump.openConn(20);
        _ = try pump.feedRaw(c_unix, &short_unix, 21);
        var saw_bad = false;
        while (pump.pollEvent()) |ev| {
            if (ev == .closed and ev.closed.conn_id == c_unix and ev.closed.reason == .bad_request) {
                saw_bad = true;
            }
        }
        try std.testing.expect(saw_bad);
    }

    // 3. .optional mode non-PROXY plaintext HTTP/1.1 fallback fed 1 byte at a time.
    {
        pump.setProxyV2Mode(.optional);
        const c_opt = try pump.openConn(30);
        const req = "GET /whoami HTTP/1.1\r\nHost: local\r\n\r\n";
        for (req) |b| {
            const one = [1]u8{b};
            try std.testing.expectEqual(@as(usize, 1), try pump.feedRaw(c_opt, &one, 31));
        }
        var matched = false;
        while (pump.pollEvent()) |ev| {
            if (ev == .http_request and ev.http_request.conn_id == c_opt) {
                matched = true;
                try pump.dispatchApp(EchoApp, &app, null, ev.http_request, &scratch);
            }
        }
        try std.testing.expect(matched);
        const n_out = pump.drainRaw(c_opt, &out);
        try std.testing.expect(std.mem.endsWith(u8, out[0..n_out], "\r\n\r\nok"));
    }

    // 4. Mid-header EOF in stepPoll over a live loopback socket closes as .bad_request.
    if (builtin.os.tag != .windows) {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);

        pump.setProxyV2Mode(.optional);
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        try cli.writeAll(io, core_io.proxy_v2.signature[0..6]);
        cli.close(io);

        var saw_bad_eof = false;
        for (0..30) |i| {
            pump.stepPoll(io, &listener, 5, 100 + @as(i64, @intCast(i)));
            while (pump.pollEvent()) |ev| {
                if (ev == .closed and ev.closed.reason == .bad_request) {
                    saw_bad_eof = true;
                }
            }
            if (saw_bad_eof) break;
        }
        try std.testing.expect(saw_bad_eof);
    }
}

test "StreamPump wakes a quiet ring for deferred requests and again for deferred closes" {
    var pump = try HttpPump(3, 2).init(std.testing.io, .{});
    defer pump.deinit();
    var ids: [3]ConnId = undefined;
    for (&ids) |*id| {
        id.* = try pump.openConn(1);
        try std.testing.expectEqual(id.*, pump.pollEvent().?.connected.conn_id);
    }
    try std.testing.expect(!pump.pending_work);
    for (ids) |id| {
        _ = try pump.feedRaw(id, "GET / HTTP/1.1\r\nHost: local\r\n\r\n", 2);
    }
    try std.testing.expect(pump.pending_work);
    for (ids) |id| try std.testing.expectEqual(id, pump.pollEvent().?.http_request.conn_id);
    try std.testing.expect(!pump.pending_work);
    for (ids) |id| pump.closeConn(id);
    try std.testing.expect(pump.pending_work);
    for (ids) |id| try std.testing.expectEqual(id, pump.pollEvent().?.closed.conn_id);
    try std.testing.expect(!pump.pending_work);
    try std.testing.expect(pump.pollEvent() == null);
    try std.testing.expectEqual(0, pump.events_dropped);
}

test "StreamPump delivers HTTP/1.1 requests and deferred closes without loss when bounded event ring saturates" {
    const io = std.testing.io;

    const EchoApp = http_server.Server(.{
        .routes = &.{
            .{
                .method = .POST,
                .path = "/item",
                .handler = struct {
                    fn handle(ctx: *const http_server.RequestContext) http_server.Response {
                        return .{ .status = 200, .body = .{ .slice = ctx.body } };
                    }
                }.handle,
            },
        },
    });
    var app = EchoApp{};
    var scratch: [512]u8 = undefined;
    var out: [1024]u8 = undefined;

    // 4 connection slots, but only 1 event slot in the bounded ring (max_events = 1).
    var pump = try HttpPump(4, 1).init(io, .{});
    defer pump.deinit();

    // Open 3 connections and feed complete requests (Content-Length and chunked) to all 3
    // BEFORE draining any event from the 1-slot event ring.
    const c1 = try pump.openConn(10);
    const c2 = try pump.openConn(20);
    const c3 = try pump.openConn(30);
    try std.testing.expect(!pump.hasEventCapacity(1));
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);

    _ = try pump.feedRaw(c1, "POST /item HTTP/1.1\r\nHost: local\r\nContent-Length: 5\r\n\r\nalpha", 40);
    _ = try pump.feedRaw(c2, "POST /item HTTP/1.1\r\nHost: local\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbeta\r\n0\r\n\r\n", 50);
    _ = try pump.feedRaw(c3, "POST /item HTTP/1.1\r\nHost: local\r\nContent-Length: 5\r\n\r\ngamma", 60);
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);

    var connected_count: u32 = 0;
    var req_count: u32 = 0;
    var saw_alpha = false;
    var saw_beta = false;
    var saw_gamma = false;

    while (pump.pollEvent()) |ev| {
        switch (ev) {
            .connected => connected_count += 1,
            .http_request => |req_ev| {
                req_count += 1;
                const raw = pump.requestBytes(req_ev) orelse return error.TestUnexpectedResult;
                if (std.mem.endsWith(u8, raw, "alpha")) saw_alpha = true;
                if (std.mem.endsWith(u8, raw, "beta")) saw_beta = true;
                if (std.mem.endsWith(u8, raw, "gamma")) saw_gamma = true;
                try pump.dispatchApp(EchoApp, &app, null, req_ev, &scratch);
            },
            else => return error.TestUnexpectedResult,
        }
    }

    try std.testing.expectEqual(@as(u32, 3), connected_count);
    try std.testing.expectEqual(@as(u32, 3), req_count);
    try std.testing.expect(saw_alpha and saw_beta and saw_gamma);
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);

    // Drain all 3 responses while the 1-slot event ring is saturated by closing all 3 connections.
    const n1 = pump.drainRaw(c1, &out);
    try std.testing.expect(std.mem.endsWith(u8, out[0..n1], "\r\n\r\nalpha"));
    const n2 = pump.drainRaw(c2, &out);
    try std.testing.expect(std.mem.endsWith(u8, out[0..n2], "\r\n\r\nbeta"));
    const n3 = pump.drainRaw(c3, &out);
    try std.testing.expect(std.mem.endsWith(u8, out[0..n3], "\r\n\r\ngamma"));

    var closed_count: u32 = 0;
    while (pump.pollEvent()) |ev| {
        if (ev == .closed and ev.closed.reason == .response_sent) {
            closed_count += 1;
        }
    }
    try std.testing.expectEqual(@as(u32, 3), closed_count);
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);
}

test "StreamPump skips pending_close slots, suppresses unpaired closed events, and alternates paused WebSocket slots" {
    const io = std.testing.io;
    var pump = try HttpPump(4, 1).init(io, .{});
    defer pump.deinit();

    // 1. Opening against a full ring and closing before .connected flushes must suppress unpaired .closed.
    const c1 = try pump.openConn(10); // fills 1-slot ring with .connected(c1)
    const c2 = try pump.openConn(20); // stages pending_connected on slot 1
    pump.closeConn(c2); // must suppress .closed(c2)
    const ev1 = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(ev1 == .connected and ev1.connected.conn_id == c1);
    try std.testing.expect(pump.pollEvent() == null);
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);

    // 2. Closing a connection while the ring is full must prevent slot reuse until pending_close flushes.
    const c3 = try pump.openConn(30); // fills 1-slot ring with .connected(c3)
    pump.closeConn(c1); // stages pending_close on slot 0
    const c4 = try pump.openConn(40); // must skip slot 0 and allocate another slot
    // Drain .connected(c3), then .closed(c1), then .connected(c4).
    var saw_c1_closed = false;
    var saw_c4_connected = false;
    while (pump.pollEvent()) |ev| {
        if (ev == .closed and ev.closed.conn_id == c1) saw_c1_closed = true;
        if (ev == .connected and ev.connected.conn_id == c4) saw_c4_connected = true;
    }
    try std.testing.expect(saw_c1_closed);
    try std.testing.expect(saw_c4_connected);
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);

    // 3. Two WebSocket slots paused by a 1-slot ring must alternate fairly on pollEvent without starving.
    _ = try pump.feedRaw(c3, "GET /ws HTTP/1.1\r\nHost: local\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n", 50);
    _ = try pump.feedRaw(c4, "GET /ws HTTP/1.1\r\nHost: local\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n", 51);
    while (pump.pollEvent()) |ev| {
        if (ev == .http_request) {
            try pump.upgradeWebSocket(ev.http_request.conn_id, "dGhlIHNhbXBsZSBub25jZQ==");
        }
    }
    const frame_a = [_]u8{ 0x81, 0x81, 0x11, 0x22, 0x33, 0x44, 'A' ^ 0x11 };
    const frame_b = [_]u8{ 0x81, 0x81, 0x11, 0x22, 0x33, 0x44, 'B' ^ 0x11 };
    const three_a = frame_a ++ frame_a ++ frame_a;
    const three_b = frame_b ++ frame_b ++ frame_b;
    _ = try pump.feedRaw(c3, &three_a, 60);
    _ = try pump.feedRaw(c4, &three_b, 61);

    var order: [6]ConnId = .{ 0, 0, 0, 0, 0, 0 };
    var count: usize = 0;
    while (pump.pollEvent()) |ev| {
        if (ev == .ws_frame and count < order.len) {
            order[count] = ev.ws_frame.conn_id;
            count += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 6), count);
    // Frame 0 was already in the 1-slot ring from feedRaw(c3); the remaining paused frames alternate strictly.
    try std.testing.expectEqual(c3, order[0]);
    try std.testing.expect(order[1] != order[2]);
    try std.testing.expect(order[2] != order[3]);
    try std.testing.expect(order[3] != order[4]);
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);
}

test "StreamPump pollEvent does not invoke readPlain on idle non-paused slots" {
    const CountingFilter = struct {
        pub const Config = PassThroughFilter.Config;
        pub const Context = PassThroughFilter.Context;
        pub const ConnState = struct {
            inner: PassThroughFilter.ConnState = .{},
            read_calls: u32 = 0,
            pub fn init(ctx: *Context) !@This() {
                return .{ .inner = try PassThroughFilter.ConnState.init(ctx) };
            }
            pub fn deinit(self: *@This()) void {
                self.inner.deinit();
            }
            pub fn feedRaw(self: *@This(), raw: []const u8) usize {
                return self.inner.feedRaw(raw);
            }
            pub fn stepHandshake(self: *@This()) HandshakeResult {
                return self.inner.stepHandshake();
            }
            pub fn selectedAlpn(self: *const @This()) []const u8 {
                return self.inner.selectedAlpn();
            }
            pub fn readPlain(self: *@This(), out: []u8) ReadResult {
                self.read_calls += 1;
                return self.inner.readPlain(out);
            }
            pub fn writePlain(self: *@This(), plain: []const u8) void {
                self.inner.writePlain(plain);
            }
            pub fn writePlainPartial(self: *@This(), plain: []const u8) error{TlsWriteFailed}!usize {
                return self.inner.writePlainPartial(plain);
            }
            pub fn shutdown(self: *@This()) void {
                self.inner.shutdown();
            }
            pub fn drainRaw(self: *@This(), out: []u8) usize {
                return self.inner.drainRaw(out);
            }
            pub fn pendingRawBytes(self: *const @This()) usize {
                return self.inner.pendingRawBytes();
            }
        };
    };

    var pump = try StreamPump(CountingFilter, 8, 8).init(std.testing.io, .{});
    defer pump.deinit();
    for (0..4) |i| {
        _ = try pump.openConn(@intCast(i * 10));
    }
    while (pump.pollEvent()) |_| {}
    for (&pump.slots) |*slot| slot.filter.read_calls = 0;

    // Polling an empty ring with idle connections must not call readPlain on any slot.
    for (0..5) |_| {
        try std.testing.expect(pump.pollEvent() == null);
    }
    for (&pump.slots) |*slot| {
        try std.testing.expectEqual(@as(u32, 0), slot.filter.read_calls);
    }
}

test "HttpPump drains more than 16 batched WebSocket frames and 48 control frames from a single burst without stalling" {
    const Pump = HttpPump(4, 32);
    var pump = try Pump.init(std.testing.io, .{});
    defer pump.deinit();

    const cid = try pump.openConn(0);
    try std.testing.expect(pump.pollEvent().? == .connected);

    pump.slots[0].mode = .websocket;

    // 1. 20 masked 1-byte text frames (7 bytes each = 140 bytes total) delivered in one burst.
    const mask = [4]u8{ 0x12, 0x34, 0x56, 0x78 };
    var burst: [20 * 7]u8 = undefined;
    for (0..20) |i| {
        const ch: u8 = @intCast('A' + i);
        const frame = [7]u8{ 0x81, 0x81, mask[0], mask[1], mask[2], mask[3], ch ^ mask[0] };
        @memcpy(burst[i * 7 .. (i + 1) * 7], &frame);
    }
    _ = try pump.feedCiphertext(cid, &burst, 200);

    for (0..20) |i| {
        const ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
        try std.testing.expect(ev == .ws_frame);
        const expected = [1]u8{@intCast('A' + i)};
        try std.testing.expectEqualStrings(&expected, ev.ws_frame.slice());
    }
    try std.testing.expect(pump.pollEvent() == null);
    try std.testing.expectEqual(@as(u32, 0), pump.slots[0].req_len);
    try std.testing.expect(!pump.slots[0].backpressure_paused);

    // 2. 48 masked 1-byte ping frames followed by 1 masked text frame in one burst.
    var ping_burst: [49 * 7]u8 = undefined;
    for (0..48) |i| {
        const ping_frame = [7]u8{ 0x89, 0x81, mask[0], mask[1], mask[2], mask[3], 'p' ^ mask[0] };
        @memcpy(ping_burst[i * 7 .. (i + 1) * 7], &ping_frame);
    }
    const trailing_text = [7]u8{ 0x81, 0x81, mask[0], mask[1], mask[2], mask[3], 'Z' ^ mask[0] };
    @memcpy(ping_burst[48 * 7 .. 49 * 7], &trailing_text);
    _ = try pump.feedCiphertext(cid, &ping_burst, 300);

    const text_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(text_ev == .ws_frame);
    try std.testing.expectEqualStrings("Z", text_ev.ws_frame.slice());
    try std.testing.expect(pump.pollEvent() == null);
    try std.testing.expectEqual(@as(u32, 0), pump.slots[0].req_len);
    try std.testing.expect(!pump.slots[0].backpressure_paused);

    // 3. tick() evicts expired idle connections even when the 1-slot event ring is full.
    var small_pump = try HttpPump(4, 1).init(std.testing.io, .{ .idle_timeout_ns = 1_000 });
    defer small_pump.deinit();
    _ = try small_pump.openConn(10); // fills 1-slot ring with .connected(sc1)
    _ = try small_pump.openConn(20); // stages pending_connected on sc2
    _ = small_pump.pollEvent(); // drains .connected(sc1), flushes .connected(sc2) into 1-slot ring
    try std.testing.expectEqual(@as(u32, 1), small_pump.ev_count);
    try std.testing.expectEqual(@as(u32, 2), small_pump.tick(5_000));
    try std.testing.expectEqual(@as(u32, 0), small_pump.activeCount());
    try std.testing.expectEqual(@as(u64, 0), small_pump.events_dropped);
}

fn encodeMaskedClientFrameForTest(
    opcode: realtime.WsOpcode,
    fin: bool,
    mask: [4]u8,
    payload: []const u8,
    out: []u8,
) []const u8 {
    var hdr_len: usize = 6;
    out[0] = (if (fin) @as(u8, 0x80) else 0) | @as(u8, @backingInt(opcode));
    if (payload.len < 126) {
        out[1] = 0x80 | @as(u8, @intCast(payload.len));
        @memcpy(out[2..6], &mask);
    } else {
        hdr_len = 8;
        out[1] = 0x80 | 126;
        std.mem.writeInt(u16, out[2..4], @intCast(payload.len), .big);
        @memcpy(out[4..8], &mask);
    }
    @memcpy(out[hdr_len .. hdr_len + payload.len], payload);
    realtime.applyMask(out[hdr_len .. hdr_len + payload.len], mask);
    return out[0 .. hdr_len + payload.len];
}

test "HttpPump reassembles fragmented WebSocket text and binary messages across continuation frames and interleaved pings" {
    const Pump = HttpPump(4, 2);
    var pump = try Pump.init(std.testing.io, .{});
    defer pump.deinit();

    const cid = try pump.openConn(10);
    try std.testing.expect(pump.pollEvent().? == .connected);

    _ = try pump.feedRaw(
        cid,
        "GET /ws HTTP/1.1\r\nHost: local\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        20,
    );
    const req_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(req_ev == .http_request);
    try pump.upgradeWebSocket(cid, "dGhlIHNhbXBsZSBub25jZQ==");

    var wire_out: [1024]u8 = undefined;
    const hs_len = pump.drainRaw(cid, &wire_out);
    try std.testing.expect(std.mem.indexOf(u8, wire_out[0..hs_len], "101 Switching Protocols") != null);

    // 1. Two-fragment text message ("hello " + "world") with an interleaved ping ("hb").
    const mask = [4]u8{ 0x37, 0xFA, 0x21, 0x3D };
    var f1_buf: [64]u8 = undefined;
    var ping_buf: [64]u8 = undefined;
    var f2_buf: [64]u8 = undefined;
    const f1 = encodeMaskedClientFrameForTest(.text, false, mask, "hello ", &f1_buf);
    const ping = encodeMaskedClientFrameForTest(.ping, true, mask, "hb", &ping_buf);
    const f2 = encodeMaskedClientFrameForTest(.continuation, true, mask, "world", &f2_buf);

    _ = try pump.feedRaw(cid, f1, 30);
    // Initial fragment must not emit a prematurely truncated .ws_frame event.
    try std.testing.expect(pump.pollEvent() == null);

    _ = try pump.feedRaw(cid, ping, 35);
    try std.testing.expect(pump.pollEvent() == null);
    const pong_n = pump.drainRaw(cid, &wire_out);
    const pong_hdr = try realtime.parseFrameHeader(wire_out[0..pong_n], false);
    try std.testing.expect(pong_hdr.fin);
    try std.testing.expectEqual(realtime.WsOpcode.pong, pong_hdr.opcode);
    try std.testing.expectEqualStrings("hb", wire_out[pong_hdr.header_len..pong_n]);

    _ = try pump.feedRaw(cid, f2, 40);
    const ws_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(ws_ev == .ws_frame);
    try std.testing.expect(ws_ev.ws_frame.fin);
    try std.testing.expectEqual(realtime.WsOpcode.text, ws_ev.ws_frame.opcode);
    try std.testing.expectEqualStrings("hello world", ws_ev.ws_frame.slice());

    // Echoing the reassembled message returns the full "hello world" payload.
    try pump.sendWsFrame(ws_ev.ws_frame.conn_id, ws_ev.ws_frame.opcode, ws_ev.ws_frame.slice());
    const echo_n = pump.drainRaw(cid, &wire_out);
    const echo_hdr = try realtime.parseFrameHeader(wire_out[0..echo_n], false);
    try std.testing.expect(echo_hdr.fin);
    try std.testing.expectEqual(realtime.WsOpcode.text, echo_hdr.opcode);
    try std.testing.expectEqualStrings("hello world", wire_out[echo_hdr.header_len..echo_n]);

    // 2. Three-fragment binary message paused by a full 2-slot event ring on the final fragment
    // must not double-unmask when resumed after polling.
    var u1_buf: [64]u8 = undefined;
    var u2_buf: [64]u8 = undefined;
    var b1_buf: [64]u8 = undefined;
    var b2_buf: [64]u8 = undefined;
    var b3_buf: [64]u8 = undefined;
    const fill1 = encodeMaskedClientFrameForTest(.text, true, mask, "fill-1", &u1_buf);
    const fill2 = encodeMaskedClientFrameForTest(.text, true, mask, "fill-2", &u2_buf);
    const bin1 = encodeMaskedClientFrameForTest(.binary, false, mask, &[_]u8{ 0x01, 0x02 }, &b1_buf);
    const bin2 = encodeMaskedClientFrameForTest(.continuation, false, mask, &[_]u8{}, &b2_buf);
    const bin3 = encodeMaskedClientFrameForTest(.continuation, true, mask, &[_]u8{ 0x03, 0x04 }, &b3_buf);

    _ = try pump.feedRaw(cid, fill1, 50);
    _ = try pump.feedRaw(cid, fill2, 51);
    try std.testing.expectEqual(@as(u32, 2), pump.ev_count);
    _ = try pump.feedRaw(cid, bin1, 52);
    _ = try pump.feedRaw(cid, bin2, 53);
    _ = try pump.feedRaw(cid, bin3, 54);

    try std.testing.expectEqualStrings("fill-1", pump.pollEvent().?.ws_frame.slice());
    try std.testing.expectEqualStrings("fill-2", pump.pollEvent().?.ws_frame.slice());
    const bin_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(bin_ev == .ws_frame);
    try std.testing.expectEqual(realtime.WsOpcode.binary, bin_ev.ws_frame.opcode);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x01, 0x02, 0x03, 0x04 }, bin_ev.ws_frame.slice());

    // 3. sendWsFrameFin supports explicit non-final outbound fragments and rejects fragmented control frames.
    try std.testing.expectError(error.FragmentedControlFrame, pump.sendWsFrameFin(cid, .ping, false, "x"));
    try pump.sendWsFrameFin(cid, .text, false, "part1-");
    try pump.sendWsFrameFin(cid, .continuation, true, "part2");
    const frag_out_n = pump.drainRaw(cid, &wire_out);
    const out_h1 = try realtime.parseFrameHeader(wire_out[0..frag_out_n], false);
    try std.testing.expect(!out_h1.fin);
    try std.testing.expectEqual(realtime.WsOpcode.text, out_h1.opcode);
    const out1_end = @as(usize, out_h1.header_len) + @as(usize, @intCast(out_h1.payload_len));
    try std.testing.expectEqualStrings("part1-", wire_out[out_h1.header_len..out1_end]);
    const out_h2 = try realtime.parseFrameHeader(wire_out[out1_end..frag_out_n], false);
    try std.testing.expect(out_h2.fin);
    try std.testing.expectEqual(realtime.WsOpcode.continuation, out_h2.opcode);
    try std.testing.expectEqualStrings("part2", wire_out[out1_end + out_h2.header_len .. frag_out_n]);
}

test "HttpPump rejects orphan continuation frames, interleaved data opcodes, and oversized fragmented WebSocket payloads" {
    const Pump = HttpPump(4, 8);
    var pump = try Pump.init(std.testing.io, .{});
    defer pump.deinit();
    const mask = [4]u8{ 0xAA, 0xBB, 0xCC, 0xDD };

    // 1. Orphan continuation frame with no active fragmented message closes with .ws_closed.
    const conn1 = try pump.openConn(10);
    _ = pump.pollEvent();
    pump.slots[0].mode = .websocket;
    var f_buf: [64]u8 = undefined;
    const orphan_cont = encodeMaskedClientFrameForTest(.continuation, true, mask, "bad", &f_buf);
    _ = try pump.feedRaw(conn1, orphan_cont, 20);
    const ev1 = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(ev1 == .closed);
    try std.testing.expectEqual(CloseReason.ws_closed, ev1.closed.reason);

    // 2. Starting a new .text frame before finishing an open fragmented message closes with .ws_closed.
    const conn2 = try pump.openConn(30);
    _ = pump.pollEvent();
    pump.slots[0].mode = .websocket;
    const start_frag = encodeMaskedClientFrameForTest(.text, false, mask, "first", &f_buf);
    _ = try pump.feedRaw(conn2, start_frag, 40);
    const bad_second = encodeMaskedClientFrameForTest(.text, true, mask, "second", &f_buf);
    _ = try pump.feedRaw(conn2, bad_second, 45);
    const ev2 = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(ev2 == .closed);
    try std.testing.expectEqual(CloseReason.ws_closed, ev2.closed.reason);

    // 3. Two legal fragments whose combined length exceeds ws_payload_bytes_max (4096) close with .payload_too_large.
    const conn3 = try pump.openConn(50);
    _ = pump.pollEvent();
    pump.slots[0].mode = .websocket;
    const chunk_a: [3000]u8 = @splat('a');
    const chunk_b: [1097]u8 = @splat('b');
    var big_a: [3016]u8 = undefined;
    var big_b: [1116]u8 = undefined;
    const fa = encodeMaskedClientFrameForTest(.binary, false, mask, &chunk_a, &big_a);
    const fb = encodeMaskedClientFrameForTest(.continuation, true, mask, &chunk_b, &big_b);
    _ = try pump.feedRaw(conn3, fa, 60);
    _ = try pump.feedRaw(conn3, fb, 65);
    const ev3 = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(ev3 == .closed);
    try std.testing.expectEqual(CloseReason.payload_too_large, ev3.closed.reason);
}

test "WebSocket ignores frames after Close and drops open fragments" {
    var pump = try HttpPump(2, 8).init(std.testing.io, .{});
    defer pump.deinit();

    const conn = try pump.openConn(0);
    _ = try pump.feedRaw(conn, "GET /ws HTTP/1.1\r\nHost: local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", 0);
    while (pump.pollEvent()) |_| {}
    try pump.upgradeWebSocket(conn, "dGhlIHNhbXBsZSBub25jZQ==");
    var drain_buf: [512]u8 = undefined;
    _ = pump.drainRaw(conn, &drain_buf);

    var wire_buf: [512]u8 = undefined;
    var off: usize = 0;
    const f1 = encodeMaskedClientFrameForTest(.text, false, .{ 1, 2, 3, 4 }, "hel", wire_buf[off..]);
    off += f1.len;
    const f_close = encodeMaskedClientFrameForTest(.close, true, .{ 5, 6, 7, 8 }, "", wire_buf[off..]);
    off += f_close.len;
    const f2 = encodeMaskedClientFrameForTest(.continuation, true, .{ 9, 10, 11, 12 }, "lo", wire_buf[off..]);
    off += f2.len;
    const f_ping = encodeMaskedClientFrameForTest(.ping, true, .{ 13, 14, 15, 16 }, "hi", wire_buf[off..]);
    off += f_ping.len;

    _ = try pump.feedRaw(conn, wire_buf[0..off], 10);

    var saw_ws_frame = false;
    while (pump.pollEvent()) |ev| {
        if (ev == .ws_frame) saw_ws_frame = true;
    }
    try std.testing.expect(!saw_ws_frame);

    const out_n = pump.drainRaw(conn, &drain_buf);
    try std.testing.expectEqual(@as(usize, 2), out_n);
    try std.testing.expectEqual(@as(u8, 0x88), drain_buf[0]);
    try std.testing.expectEqual(@as(u8, 0x00), drain_buf[1]);
}

test "WebSocket rejects invalid UTF-8 in single and fragmented text messages" {
    var pump = try HttpPump(4, 16).init(std.testing.io, .{});
    defer pump.deinit();

    // Case 1: Single-frame invalid UTF-8 .text closes the connection without delivering ws_frame.
    const c1 = try pump.openConn(0);
    _ = try pump.feedRaw(c1, "GET /ws HTTP/1.1\r\nHost: local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", 0);
    while (pump.pollEvent()) |_| {}
    try pump.upgradeWebSocket(c1, "dGhlIHNhbXBsZSBub25jZQ==");

    var fbuf: [128]u8 = undefined;
    const bad_single = encodeMaskedClientFrameForTest(.text, true, .{ 1, 2, 3, 4 }, &.{ 0xff, 0xfe }, &fbuf);
    _ = try pump.feedRaw(c1, bad_single, 10);
    var c1_ws = false;
    var c1_closed = false;
    while (pump.pollEvent()) |ev| {
        switch (ev) {
            .ws_frame => c1_ws = true,
            .closed => |cl| if (cl.conn_id == c1) {
                c1_closed = true;
            },
            else => {},
        }
    }
    try std.testing.expect(!c1_ws);
    try std.testing.expect(c1_closed);

    // Case 2: Fragmented invalid UTF-8 .text + .continuation closes on final continuation.
    const c2 = try pump.openConn(0);
    _ = try pump.feedRaw(c2, "GET /ws HTTP/1.1\r\nHost: local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", 0);
    while (pump.pollEvent()) |_| {}
    try pump.upgradeWebSocket(c2, "dGhlIHNhbXBsZSBub25jZQ==");

    const p1 = encodeMaskedClientFrameForTest(.text, false, .{ 1, 2, 3, 4 }, &.{0xe2}, &fbuf);
    _ = try pump.feedRaw(c2, p1, 20);
    const p2 = encodeMaskedClientFrameForTest(.continuation, true, .{ 5, 6, 7, 8 }, &.{ 0x28, 0xa1 }, &fbuf);
    _ = try pump.feedRaw(c2, p2, 30);
    var c2_ws = false;
    var c2_closed = false;
    while (pump.pollEvent()) |ev| {
        switch (ev) {
            .ws_frame => c2_ws = true,
            .closed => |cl| if (cl.conn_id == c2) {
                c2_closed = true;
            },
            else => {},
        }
    }
    try std.testing.expect(!c2_ws);
    try std.testing.expect(c2_closed);

    // Case 3: Valid multibyte UTF-8 character split across fragments succeeds.
    const c3 = try pump.openConn(0);
    _ = try pump.feedRaw(c3, "GET /ws HTTP/1.1\r\nHost: local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", 0);
    while (pump.pollEvent()) |_| {}
    try pump.upgradeWebSocket(c3, "dGhlIHNhbXBsZSBub25jZQ==");

    const ok1 = encodeMaskedClientFrameForTest(.text, false, .{ 1, 2, 3, 4 }, &.{ 0xf0, 0x9f }, &fbuf);
    _ = try pump.feedRaw(c3, ok1, 40);
    const ok2 = encodeMaskedClientFrameForTest(.continuation, true, .{ 5, 6, 7, 8 }, &.{ 0x9a, 0x80 }, &fbuf);
    _ = try pump.feedRaw(c3, ok2, 50);
    var c3_payload: [8]u8 = undefined;
    var c3_len: usize = 0;
    while (pump.pollEvent()) |ev| {
        if (ev == .ws_frame) {
            c3_len = ev.ws_frame.len;
            @memcpy(c3_payload[0..c3_len], ev.ws_frame.data[0..ev.ws_frame.len]);
        }
    }
    try std.testing.expectEqualSlices(u8, &.{ 0xf0, 0x9f, 0x9a, 0x80 }, c3_payload[0..c3_len]);
}

test "WebSocket outbound sendWsFrameFin rejects reserved opcodes and invalid fragment sequences" {
    var pump = try HttpPump(2, 8).init(std.testing.io, .{});
    defer pump.deinit();

    const c1 = try pump.openConn(0);
    const c2 = try pump.openConn(0);
    const req = "GET /ws HTTP/1.1\r\nHost: local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    _ = try pump.feedRaw(c1, req, 0);
    _ = try pump.feedRaw(c2, req, 0);
    while (pump.pollEvent()) |_| {}
    try pump.upgradeWebSocket(c1, "dGhlIHNhbXBsZSBub25jZQ==");
    try pump.upgradeWebSocket(c2, "dGhlIHNhbXBsZSBub25jZQ==");

    // Reserved opcode rejected.
    try std.testing.expectError(error.InvalidOpcode, pump.sendWsFrameFin(c1, @fromBackingInt(@intCast(0x3)), true, "x"));
    // Orphan continuation rejected.
    try std.testing.expectError(error.UnexpectedContinuation, pump.sendWsFrameFin(c1, .continuation, true, "x"));
    // Start fragmented message on c1.
    try pump.sendWsFrameFin(c1, .text, false, "part1");
    // Interleaved data frame rejected on c1.
    try std.testing.expectError(error.FragmentedMessageInProgress, pump.sendWsFrameFin(c1, .text, true, "bad"));
    try std.testing.expectError(error.FragmentedMessageInProgress, pump.sendWsFrameFin(c1, .binary, true, "bad"));
    // Control frame interleaved mid-fragment is allowed.
    try pump.sendWsFrameFin(c1, .ping, true, "p");
    // broadcastWs skips c1 (open fragment) and sends only to c2.
    try std.testing.expectEqual(@as(u32, 1), pump.broadcastWs(.text, "hello", null));
    // Final continuation closes the fragment state so subsequent data frames succeed.
    try pump.sendWsFrameFin(c1, .continuation, true, "part2");
    try pump.sendWsFrameFin(c1, .text, true, "next");
    try std.testing.expectEqual(@as(u32, 2), pump.broadcastWs(.text, "all", null));
}

test "WebSocket sendWsFrameFin rejects frames after Close and marks outbound Close as closing" {
    var pump = try HttpPump(2, 8).init(std.testing.io, .{});
    defer pump.deinit();

    const req = "GET /ws HTTP/1.1\r\nHost: local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";

    // Case 1: Client sends a text frame followed immediately by a Close frame in one read.
    // The pump queues the ws_frame event AND queues its Close reply with close_after_flush = true.
    // A subsequent direct sendWsFrame (e.g. from an echo loop) must fail with error.ConnectionClosing
    // and must not append a data frame after the Close frame.
    const c1 = try pump.openConn(0);
    _ = try pump.feedRaw(c1, req, 0);
    while (pump.pollEvent()) |_| {}
    try pump.upgradeWebSocket(c1, "dGhlIHNhbXBsZSBub25jZQ==");
    var sink: [512]u8 = undefined;
    _ = pump.drainRaw(c1, &sink);

    var combined: [64]u8 = undefined;
    var combined_len: usize = 0;
    const text_f = encodeMaskedClientFrameForTest(.text, true, .{ 1, 2, 3, 4 }, "hi", combined[combined_len..]);
    combined_len += text_f.len;
    const close_f = encodeMaskedClientFrameForTest(.close, true, .{ 5, 6, 7, 8 }, &.{ 0x03, 0xe8 }, combined[combined_len..]);
    combined_len += close_f.len;

    _ = try pump.feedRaw(c1, combined[0..combined_len], 1);
    const ev = pump.pollEvent() orelse return error.ExpectedEvent;
    try std.testing.expect(ev == .ws_frame);
    try std.testing.expectEqualSlices(u8, "hi", ev.ws_frame.slice());
    try std.testing.expectError(error.ConnectionClosing, pump.sendWsFrame(c1, .text, "hi"));

    const tx_n = pump.drainRaw(c1, &sink);
    const parsed_close = try realtime.parseFrameHeader(sink[0..tx_n], false);
    try std.testing.expectEqual(realtime.WsOpcode.close, parsed_close.opcode);
    try std.testing.expectEqual(tx_n, parsed_close.header_len + @as(usize, @intCast(parsed_close.payload_len)));

    // Case 2: Server initiates Close via sendWsFrameFin -> marks slot closing and rejects further sends.
    const c2 = try pump.openConn(0);
    _ = try pump.feedRaw(c2, req, 0);
    while (pump.pollEvent()) |_| {}
    try pump.upgradeWebSocket(c2, "dGhlIHNhbXBsZSBub25jZQ==");
    _ = pump.drainRaw(c2, &sink);

    try pump.sendWsFrameFin(c2, .close, true, &.{ 0x03, 0xe8 });
    try std.testing.expectError(error.ConnectionClosing, pump.sendWsFrame(c2, .text, "after-close"));
    try std.testing.expectError(error.ConnectionClosing, pump.sendWsFrame(c2, .ping, "p"));
    try std.testing.expectEqual(@as(u32, 0), pump.broadcastWs(.text, "all", null));

    const c2_tx_n = pump.drainRaw(c2, &sink);
    const parsed_c2_close = try realtime.parseFrameHeader(sink[0..c2_tx_n], false);
    try std.testing.expectEqual(realtime.WsOpcode.close, parsed_c2_close.opcode);
    try std.testing.expectEqual(c2_tx_n, parsed_c2_close.header_len + @as(usize, @intCast(parsed_c2_close.payload_len)));
}

test "broadcastSse propagates formatting errors instead of reporting zero recipients" {
    var pump = try HttpPump(2, 8).init(std.testing.io, .{ .idle_timeout_ns = 10_000_000_000 });
    defer pump.deinit();

    const conn = try pump.openConn(0);
    _ = try pump.feedRaw(conn, "GET /events HTTP/1.1\r\nHost: local\r\n\r\n", 1);
    var saw_request = false;
    while (pump.pollEvent()) |ev| {
        if (ev == .http_request and ev.http_request.conn_id == conn) {
            try pump.beginSse(conn);
            saw_request = true;
        }
    }
    try std.testing.expect(saw_request);
    var out: [4096]u8 = undefined;
    const head_len = pump.drainRaw(conn, &out);
    try std.testing.expect(std.mem.indexOf(u8, out[0..head_len], "text/event-stream") != null);

    try std.testing.expectEqual(@as(u32, 1), try pump.broadcastSse("1", "tick", "ok", null));
    const ok_len = pump.drainRaw(conn, &out);
    try std.testing.expectEqualStrings("id: 1\nevent: tick\ndata: ok\n\n", out[0..ok_len]);

    // Each lone CR becomes its own `data: \n` line, so 1024 bytes expand past the 4096-byte event buffer.
    const crs: [1024]u8 = @splat('\r');
    try std.testing.expectError(error.NoSpaceLeft, pump.broadcastSse(null, null, &crs, null));
    try std.testing.expectEqual(@as(usize, 0), pump.drainRaw(conn, &out));
}

test "broadcastSse validates the event before looking for subscribers" {
    var pump = try HttpPump(2, 8).init(std.testing.io, .{ .idle_timeout_ns = 10_000_000_000 });
    defer pump.deinit();

    // No SSE connection exists, yet invalid or oversized events still fail.
    try std.testing.expectError(error.InvalidHeader, pump.broadcastSse("a\x00b", null, "ok", null));
    try std.testing.expectError(error.InvalidHeader, pump.broadcastSse("a\nb", null, "ok", null));
    const long_id: [stream_pump.sse_event_bytes_max]u8 = @splat('7');
    try std.testing.expectError(error.NoSpaceLeft, pump.broadcastSse(&long_id, null, "ok", null));
    try std.testing.expectEqual(@as(u32, 0), try pump.broadcastSse("1", "tick", "ok", null));

    // A plain HTTP connection is not a subscriber.
    const conn = try pump.openConn(0);
    _ = try pump.feedRaw(conn, "GET /events HTTP/1.1\r\nHost: local\r\n\r\n", 1);
    while (pump.pollEvent()) |_| {}
    try std.testing.expectError(error.InvalidHeader, pump.broadcastSse("a\x00b", null, "ok", null));
    try std.testing.expectEqual(@as(u32, 0), try pump.broadcastSse("1", "tick", "ok", null));
    var out: [64]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), pump.drainRaw(conn, &out));
}

test "HttpPump enforces absolute request deadline against slow-drip client while healthy keep-alive peer continues" {
    const io = std.testing.io;
    var pump = try HttpPump(2, 16).init(io, .{
        .idle_timeout_ns = 100,
        .request_timeout_ns = 250,
    });
    defer pump.deinit();

    // Open slow-drip connection at t = 0 and send first request bytes at t = 10.
    const slow_id = try pump.openConn(0);
    _ = pump.pollEvent(); // .connected
    _ = try pump.feedRaw(slow_id, "GET /slow ", 10);

    // Keep dripping bytes every 50ns (< idle_timeout_ns = 100) so idle timeout never triggers.
    for ([_]struct { t: i64, chunk: []const u8 }{
        .{ .t = 60, .chunk = "HTTP/1.1\r\n" },
        .{ .t = 110, .chunk = "Host: slow.local\r\n" },
        .{ .t = 160, .chunk = "X-Pad-1: a\r\n" },
        .{ .t = 210, .chunk = "X-Pad-2: b\r\n" },
    }) |step| {
        _ = try pump.feedRaw(slow_id, step.chunk, step.t);
        try std.testing.expectEqual(@as(u32, 0), pump.tick(step.t));
    }

    // Open a healthy keep-alive peer at t = 100 and complete Request 1 well within deadline.
    const ok_id = try pump.openConn(100);
    _ = pump.pollEvent(); // .connected
    try std.testing.expectEqual(@as(u32, 2), pump.activeCount());

    _ = try pump.feedRaw(ok_id, "GET /ok1 HTTP/1.1\r\nHost: ok.local\r\n\r\n", 120);
    const req1 = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(req1 == .http_request);
    try std.testing.expectEqual(ok_id, req1.http_request.conn_id);
    const r1 = http_server.Response{ .status = 200, .body = .{ .slice = "one" } };
    try pump.respond(ok_id, &r1);
    var out1: [512]u8 = undefined;
    const n1 = pump.drainRaw(ok_id, &out1);
    try std.testing.expect(std.mem.indexOf(u8, out1[0..n1], "one") != null);

    // Drain ok_id's clean close after response_sent, then open a second healthy peer at t = 200.
    while (pump.pollEvent()) |_| {}
    const ok_id2 = try pump.openConn(200);
    _ = pump.pollEvent(); // .connected
    _ = try pump.feedRaw(ok_id2, "GET /ok2 HTTP/1.1\r\nHost: ok.local\r\n\r\n", 200);
    const req2 = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(req2 == .http_request);
    try std.testing.expectEqual(ok_id2, req2.http_request.conn_id);

    // At t = 260 (260 - 10 = 250 >= request_timeout_ns), slow_id is evicted with .request_timeout.
    try std.testing.expectEqual(@as(u32, 1), pump.tick(260));
    try std.testing.expectEqual(@as(u32, 1), pump.activeCount());

    const close_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(close_ev == .closed);
    try std.testing.expectEqual(slow_id, close_ev.closed.conn_id);
    try std.testing.expectEqual(stream_pump.CloseReason.request_timeout, close_ev.closed.reason);

    // The freed slot can immediately accept a new connection while ok_id2 finishes Request 2.
    const new_id = try pump.openConn(260);
    try std.testing.expectEqual(@as(u32, 2), pump.activeCount());
    const r2 = http_server.Response{ .status = 200, .body = .{ .slice = "two" } };
    try pump.respond(ok_id2, &r2);
    var out2: [512]u8 = undefined;
    const n2 = pump.drainRaw(ok_id2, &out2);
    try std.testing.expect(std.mem.indexOf(u8, out2[0..n2], "two") != null);

    pump.closeConn(new_id);
}

test "HttpPump times incomplete HTTP/1 streams from the first read despite body progress" {
    const t = std.testing;
    inline for (.{ false, true }) |chunked| {
        var pump = try HttpPump(1, 1).init(t.io, .{
            .idle_timeout_ns = 60,
            .request_timeout_ns = 150,
            .max_body_bytes = if (chunked) 1 else 8,
        });
        defer pump.deinit();
        pump.setStreamRequestBodies(true);
        const cid = try pump.openConn(0);
        _ = try pump.feedRaw(cid, "PUT / HTTP/1.1\r\nHost: x\r\n", 10);
        if (chunked) {
            _ = try pump.feedRaw(cid, "Transfer-Encoding: chunked\r\n\r\n5\r\na", 30);
            _ = try pump.feedRaw(cid, "b", 50);
        } else {
            _ = try pump.feedRaw(cid, "Content-Length: 5\r\nExpect: 100-continue\r\n\r\n", 50);
        }
        try t.expect(pump.pollEvent().? == .connected);
        const ev = pump.pollEvent().?.http_request;
        try t.expect(ev.body_streaming);
        var buf: [64]u8 = undefined;
        if (chunked) {
            const n = pump.readRequestBody(cid, 0, &buf).bytes;
            try t.expectEqualStrings("ab", buf[0..n]);
        } else {
            pump.sendInterimContinue(cid, 0);
            try t.expectEqualStrings("HTTP/1.1 100 Continue\r\n\r\n", buf[0..pump.drainRaw(cid, &buf)]);
        }
        for ([_]i64{ 90, 130 }) |now| {
            _ = try pump.feedRaw(cid, "c", now);
            try t.expectEqual(1, pump.readRequestBody(cid, 0, &buf).bytes);
            try t.expectEqual(0, pump.tick(now));
        }
        try t.expectEqual(0, pump.tick(159));
        try t.expectEqual(1, pump.tick(160));
        const closed = pump.pollEvent().?.closed;
        try t.expectEqual(cid, closed.conn_id);
        try t.expectEqual(CloseReason.request_timeout, closed.reason);
        try t.expect(!pump.isRequestLive(ev));
    }
}

test "HttpPump keeps the HTTP/1 upload deadline across event queue backpressure" {
    const t = std.testing;
    const head = "PUT / HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\n";
    inline for (.{ "Content-Length: 2\r\n\r\n", "Transfer-Encoding: chunked\r\n\r\n" }) |framing| {
        for ([_]bool{ false, true }) |dispatch| {
            var pump = try HttpPump(1, 1).init(t.io, .{ .idle_timeout_ns = 1_000, .request_timeout_ns = 100 });
            defer pump.deinit();
            pump.setStreamRequestBodies(true);
            const cid = try pump.openConn(0);
            const request = head ++ framing;
            try t.expectEqual(request.len, try pump.feedRaw(cid, request, 10));
            try t.expect(!pump.hasEventCapacity(1));
            try t.expectEqual(0, pump.tick(109));
            if (dispatch) {
                try t.expectEqual(cid, pump.pollEvent().?.connected.conn_id);
                try t.expect(pump.pollEvent().?.http_request.body_streaming);
            }
            try t.expectEqual(1, pump.tick(110));
            if (!dispatch) try t.expectEqual(cid, pump.pollEvent().?.connected.conn_id);
            const closed = pump.pollEvent().?.closed;
            try t.expectEqual(cid, closed.conn_id);
            try t.expectEqual(CloseReason.request_timeout, closed.reason);
            try t.expect(pump.pollEvent() == null);
        }
    }
}

test "HttpPump delegates the HTTP/1 body deadline when it queues the request event" {
    const t = std.testing;
    for ([_]bool{ false, true }) |application_policy| {
        for ([_]enum { blocked, published, disabled }{ .blocked, .published, .disabled }) |case| {
            var pump = try HttpPump(1, 1).init(t.io, .{ .request_timeout_ns = if (case == .disabled) 0 else 100 });
            defer pump.deinit();
            if (application_policy) {
                pump.setApplicationBodyPolicy(streamUploads);
            } else {
                pump.setStreamRequestBodies(true);
                pump.delegateHttp1StreamedBodyDeadline();
            }
            const cid = try pump.openConn(0);
            _ = try pump.feedRaw(cid, "PUT / HTTP/1.1\r\nHost: x\r\n", 10);
            _ = try pump.feedRaw(cid, "Expect: 100-continue\r\nContent-Length: 2\r\n\r\n", 50);
            try t.expect(!pump.hasEventCapacity(1));
            try t.expectEqual(0, pump.tick(109));
            if (case == .published) {
                try t.expectEqual(cid, pump.pollEvent().?.connected.conn_id);
                try t.expect(!pump.hasEventCapacity(1));
            }
            try t.expectEqual(@intFromBool(case == .blocked), pump.tick(110));
            try t.expectEqual(0, pump.tick(200));
            if (case != .published) try t.expectEqual(cid, pump.pollEvent().?.connected.conn_id);
            if (case == .blocked) {
                try t.expectEqual(CloseReason.request_timeout, pump.pollEvent().?.closed.reason);
                try t.expect(pump.pollEvent() == null);
                continue;
            }
            const ev = pump.pollEvent().?.http_request;
            try t.expect(ev.body_streaming and pump.isRequestLive(ev));
            try t.expectEqual(10, pump.applicationRequestStartedNs(ev));
        }
    }
}

test "HttpPump preserves a buffered HTTP/1 request behind a full event queue" {
    const t = std.testing;
    var pump = try HttpPump(1, 1).init(t.io, .{ .idle_timeout_ns = 1_000, .request_timeout_ns = 100 });
    defer pump.deinit();
    pump.setStreamRequestBodies(true);
    const cid = try pump.openConn(0);
    _ = try pump.feedRaw(cid, "PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nab", 10);
    try t.expect(!pump.hasEventCapacity(1));
    try t.expectEqual(0, pump.tick(110));
    try t.expectEqual(cid, pump.pollEvent().?.connected.conn_id);
    const ev = pump.pollEvent().?.http_request;
    try t.expect(!ev.body_streaming and pump.isRequestLive(ev));
}

test "HttpPump keeps the original deadline when a direct or delegated stream returns to buffering" {
    const t = std.testing;
    inline for (.{ false, true }) |chunked| {
        const framing = if (chunked) "Transfer-Encoding: chunked\r\n\r\n" else "Content-Length: 2\r\n\r\n";
        const partial = if (chunked) "2\r\na" else "a";
        for ([_]bool{ false, true }) |delegated| {
            var pump = try HttpPump(1, 2).init(t.io, .{ .request_timeout_ns = 100 });
            defer pump.deinit();
            pump.setStreamRequestBodies(true);
            if (delegated) pump.delegateHttp1StreamedBodyDeadline();
            const cid = try pump.openConn(0);
            _ = pump.pollEvent();
            _ = try pump.feedRaw(cid, "PUT / HTTP/1.1\r\nHost: x\r\n", 10);
            _ = try pump.feedRaw(cid, "Expect: 100-continue\r\n" ++ framing, 50);
            try t.expect(pump.pollEvent().?.http_request.body_streaming);
            try pump.continueAndBufferRequest(cid, 0);
            try t.expectEqual(partial.len, try pump.feedRaw(cid, partial, 90));
            try t.expectEqual(0, pump.tick(109));
            try t.expectEqual(1, pump.tick(110));
            try t.expectEqual(CloseReason.request_timeout, pump.pollEvent().?.closed.reason);
        }
    }
}

test "HttpPump keeps chunked framing after EOF verification and clears it on slot reuse" {
    const t = std.testing;
    var pump = try HttpPump(1, 2).init(t.io, .{});
    defer pump.deinit();
    pump.setStreamRequestBodies(true);
    const slot = &pump.slots[0];
    const head = "PUT / HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\n";
    const cid = try pump.openConn(0);
    _ = pump.pollEvent();
    _ = try pump.feedRaw(cid, head ++ "Transfer-Encoding: chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n", 1);
    const ev = pump.pollEvent().?.http_request;
    try t.expect(slot.req_body_chunked);
    try t.expect(!slot.req_body_chunks_verified);
    slot.peer_read_eof = true;
    try t.expect(pump.advanceRequestFraming(ev) == null);
    try t.expect(slot.req_body_chunked and slot.req_body_chunks_verified);
    var buf: [2]u8 = undefined;
    try t.expectEqual(2, pump.readRequestBody(cid, 0, &buf).bytes);
    try t.expectEqualStrings("ab", &buf);
    try t.expect(pump.readRequestBody(cid, 0, &buf) == .eof);
    pump.closeConn(cid);
    _ = pump.pollEvent();

    const next = try pump.openConn(2);
    _ = pump.pollEvent();
    try t.expect(!slot.req_body_chunked and !slot.req_body_chunks_verified);
    _ = try pump.feedRaw(next, head ++ "Content-Length: 2\r\n\r\na", 3);
    const fixed = pump.pollEvent().?.http_request;
    try t.expect(!slot.req_body_chunked);
    slot.peer_read_eof = true;
    try t.expect(pump.advanceRequestFraming(fixed).? == .err);
}

test "HttpPump stops the HTTP/1 read deadline at body EOF and starts afresh on reuse" {
    const t = std.testing;
    const head = "PUT / HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\n";
    inline for (.{ "Content-Length: 2\r\n\r\nab", "Transfer-Encoding: chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n" }) |body| {
        var pump = try HttpPump(1, 2).init(t.io, .{ .request_timeout_ns = 100 });
        defer pump.deinit();
        pump.setStreamRequestBodies(true);
        const cid = try pump.openConn(0);
        _ = pump.pollEvent();
        _ = try pump.feedRaw(cid, head ++ body, 10);
        const first = pump.pollEvent().?.http_request;
        try t.expect(first.body_streaming);
        try t.expectEqual(first.content_length == null, pump.slots[0].req_body_chunked);
        var buf: [64]u8 = undefined;
        try t.expectEqual(2, pump.readRequestBody(cid, 0, &buf).bytes);
        try t.expect(pump.readRequestBody(cid, 0, &buf) == .eof);
        try t.expectEqual(0, pump.tick(120));
        try t.expect(pump.isRequestLive(first));
        try pump.beginReusablePushResponseHead(cid, "HTTP/1.1 204 No Content\r\n\r\n", false, true);
        try pump.finishPushResponse(cid, 0);
        _ = pump.drainRaw(cid, &buf);
        _ = try pump.feedRaw(cid, head ++ "Content-Length: 2\r\n\r\n", 150);
        const next = pump.pollEvent().?.http_request;
        try t.expect(!pump.slots[0].req_body_chunked);
        try t.expect(!pump.isRequestLive(first));
        try t.expectEqual(0, pump.tick(249));
        try t.expect(pump.isRequestLive(next));
        try t.expectEqual(1, pump.tick(250));
    }
}

test "HttpPump leaves delegated and disabled HTTP/1 streams live past the read deadline" {
    const t = std.testing;
    for ([_]enum { delegated, application, disabled }{ .delegated, .application, .disabled }) |mode| {
        var pump = try HttpPump(1, 2).init(t.io, .{ .request_timeout_ns = if (mode == .disabled) 0 else 100 });
        defer pump.deinit();
        pump.setStreamRequestBodies(true);
        switch (mode) {
            .delegated => pump.delegateHttp1StreamedBodyDeadline(),
            .application => pump.setApplicationBodyPolicy(streamUploads),
            .disabled => {},
        }
        const cid = try pump.openConn(0);
        _ = pump.pollEvent();
        _ = try pump.feedRaw(cid, "PUT / HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\na", 10);
        const ev = pump.pollEvent().?.http_request;
        try t.expect(ev.body_streaming);
        try t.expectEqual(0, pump.tick(200));
        try t.expect(pump.isRequestLive(ev));
        _ = try pump.feedRaw(cid, "b", 210);
        var buf: [2]u8 = undefined;
        try t.expectEqual(2, pump.readRequestBody(cid, 0, &buf).bytes);
        try t.expectEqualStrings("ab", &buf);
    }
}

test "HttpPump clears request read deadline once complete request arrives so streaming response is not truncated" {
    const io = std.testing.io;
    var pump = try HttpPump(2, 16).init(io, .{
        .idle_timeout_ns = 100,
        .request_timeout_ns = 250,
    });
    defer pump.deinit();

    const cid = try pump.openConn(0);
    _ = pump.pollEvent(); // .connected

    // Complete request arrives at t = 10 -> request_started_ns must be cleared once ready.
    _ = try pump.feedRaw(cid, "GET /stream HTTP/1.1\r\nHost: ok.local\r\n\r\n", 10);
    const req_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(req_ev == .http_request);

    const StreamCtx = struct {
        step: u32 = 0,
        fn next(ctx_ptr: *anyopaque, buf: []u8) anyerror!?u32 {
            const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
            self.step += 1;
            if (self.step <= 2) {
                const msg = "chunk";
                @memcpy(buf[0..msg.len], msg);
                return @intCast(msg.len);
            }
            return null;
        }
    };
    var sctx = StreamCtx{};
    const resp = http_server.Response{
        .status = 200,
        .body = .{ .stream = .{ .ctx = &sctx, .nextFn = StreamCtx.next } },
    };
    try pump.respond(cid, &resp);

    // Advance past t = 260 (260 - 10 >= request_timeout_ns = 250) while refreshing activity via feedRaw
    // or within idle_timeout_ns: tick must NOT evict the active streaming response with .request_timeout.
    pump.slots[0].last_activity_ns = 220;
    try std.testing.expectEqual(@as(u32, 0), pump.tick(270));
    try std.testing.expectEqual(@as(u32, 1), pump.activeCount());

    var out: [512]u8 = undefined;
    var total: usize = 0;
    while (true) {
        const n = pump.drainRaw(cid, out[total..]);
        if (n == 0) break;
        total += n;
    }
    try std.testing.expect(std.mem.indexOf(u8, out[0..total], "chunk") != null);
}

test "HTTP/2 timeout reset under backpressure leaves a sibling live" {
    if (comptime build_options.enable_h2) try checkResetDeadline(.recover);
}

test "HTTP/2 stalled reset expires one interval after a delayed END_STREAM" {
    if (comptime build_options.enable_h2) try checkResetDeadline(.delayed);
}

test "HTTP/2 abort after END_STREAM bounds a stalled reset from the abort" {
    if (comptime build_options.enable_h2) try checkResetDeadline(.abort_last);
}

fn checkResetDeadline(case: enum { recover, delayed, abort_last }) !void {
    const t = std.testing;
    const Filter = struct {
        pub const Config = PassThroughFilter.Config;
        pub const Context = PassThroughFilter.Context;
        pub const ConnState = PassThroughFilter.ConnState;
    };
    const Pump = StreamPump(Filter, 1, 8);
    var pump = try Pump.init(t.io, .{ .enable_h2 = true, .request_timeout_ns = 100 });
    defer pump.deinit();
    pump.setApplicationBodyPolicy(streamUploads);
    const cid = try pump.openConn(0);
    _ = pump.pollEvent();
    const slot = &pump.slots[0];
    slot.handshake_done = true;
    try t.expect(Pump.h2_ops.initSlotH2(&pump, 0, 1));
    const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    const ack = "\x00\x00\x00\x04\x01\x00\x00\x00\x00";
    const target = "\x87\x84\x01\x01x";
    const put = "\x00\x00\x0a\x01\x04\x00\x00\x00\x01\x02\x03PUT" ++ target;
    const sibling = "\x00\x00\x06\x01\x05\x00\x00\x00\x03\x82" ++ target;
    const filler = "\x00\x00\x06\x01\x05\x00\x00\x00\x05\x82" ++ target;
    _ = try pump.feedRaw(cid, preface ++ ack ++ put ++ sibling ++ filler, 2);
    const upload = pump.pollEvent().?.http_request;
    try t.expect(upload.body_streaming and upload.stream_id == 1);
    const other = pump.pollEvent().?.http_request;
    try t.expectEqual(3, other.stream_id);
    try t.expectEqual(5, pump.pollEvent().?.http_request.stream_id);
    const watermark = tx_buf_bytes / 2;
    const payload: [watermark]u8 = @splat('a');
    try pump.respondStream(cid, 5, &.{ .status = 200, .body = .{ .slice = &payload } });
    try t.expect(slot.tx_len > watermark);
    const deadline = pump.applicationRequestStartedNs(upload) + 100;
    try t.expectEqual(0, pump.tick(deadline));
    if (case != .abort_last) pump.abortRequestBody(cid, 1);
    try pump.respondStream(cid, 1, &.{ .status = 408 });
    const st = slot.findH2Stream(1).?;
    try t.expect(!st.resp_end_stream_sent and !st.rst_submitted);

    // Let HEADERS and then the empty END_STREAM DATA frame each cross the watermark.
    var buf: [tx_buf_bytes]u8 = undefined;
    const queued = if (case == .recover) deadline else deadline + 500;
    if (case == .delayed) try t.expectEqual(0, pump.tick(queued));
    for (0..2) |_| {
        const excess = slot.tx_len - slot.tx_off - watermark;
        try t.expectEqual(excess, pump.drainRaw(cid, buf[0..excess]));
        _ = pump.drainRaw(cid, buf[0..0]);
        if (st.resp_end_stream_sent) break;
    }
    try t.expect(st.resp_end_stream_sent);
    if (case == .abort_last) {
        try t.expect(!st.rst_submitted);
        try t.expectEqual(0, pump.tick(queued));
        pump.abortRequestBody(cid, 1);
    }
    try t.expect(st.active and st.rst_submitted and slot.tx_len - slot.tx_off > watermark);
    try t.expectEqual(0, pump.tick(queued + 1));
    try t.expect(pump.isRequestLive(other));
    if (case != .recover) {
        try t.expectEqual(0, pump.tick(queued + 99));
        try t.expectEqual(1, pump.tick(queued + 100));
        try t.expectEqual(CloseReason.request_timeout, pump.pollEvent().?.closed.reason);
    } else {
        _ = pump.drainRaw(cid, &buf);
        const reset = "\x00\x00\x04\x03\x00\x00\x00\x00\x01\x00\x00\x00\x00";
        try t.expectEqualSlices(u8, reset, buf[0..pump.drainRaw(cid, &buf)]);
        try pump.respondStream(cid, other.stream_id, &.{ .status = 204 });
        try t.expect(pump.drainRaw(cid, &buf) > 0);
    }
}

test "StreamPump HTTP/2 handles exact-fit 8 KiB separate END_STREAM, >8 KiB upload without Content-Length, and ignores late DATA after abort" {
    if (comptime !build_options.enable_h2) return;

    const pump = try std.testing.allocator.create(StreamPump(H2PlainFilter, 4, 32));
    defer std.testing.allocator.destroy(pump);
    try pump.initInPlace(std.testing.io, .{ .enable_h2 = true });
    pump.setStreamRequestBodies(true);
    defer pump.deinit();

    const cid = try pump.openConn(10);
    _ = pump.pollEvent(); // connected

    const client: *TestClient = try .create(std.testing.allocator, .{});
    defer client.destroy();

    const WireBridge = struct {
        // Hold back the server's SETTINGS so the client can legally spend
        // all 65535 bytes of its initial window before it acknowledges them.
        fn sendOnly(p: *StreamPump(H2PlainFilter, 4, 32), id: ConnId, cli: *TestClient) !void {
            for (0..32) |_| {
                const bytes = try cli.output();
                if (bytes.len == 0) return;
                var off: usize = 0;
                while (off < bytes.len) {
                    const chunk = bytes[off..@min(off + 3001, bytes.len)];
                    try std.testing.expectEqual(chunk.len, try p.feedRaw(id, chunk, 70));
                    off += chunk.len;
                }
                try cli.sent(bytes.len);
            }
            return error.TooManyEarlyFrames;
        }

        fn step(p: *StreamPump(H2PlainFilter, 4, 32), id: ConnId, cli: *TestClient, now: i64) !void {
            var tmp: [4096]u8 = undefined;
            for (0..16) |_| {
                const got = p.drainRaw(id, &tmp);
                try cli.receive(tmp[0..got]);
                const fed = try p.feedRaw(id, try cli.output(), now);
                try cli.sent(fed);
                if (got == 0 and fed == 0) break;
            }
        }
    };

    try WireBridge.step(pump, cid, client, 20);

    try std.testing.expectEqual(stream_pump.h2_list_bytes, client.session.peer.header_list_max.?);
    const target: TestClient.RequestOptions = .{ .authority = "test.local" };

    // Case 1: Exact-fit 8 KiB body with separate 0-length END_STREAM frame -> buffered (non-streaming).
    var exact_body: [8192]u8 = undefined;
    for (&exact_body, 0..) |*b, i| b.* = @truncate(i *% 13 +% 5);
    const sid1 = try client.request("POST", "/upload", .{ .authority = target.authority, .upload = &exact_body, .separate_end = true });
    var ev1_opt: ?stream_pump.HttpRequestEvent = null;
    for (0..32) |_| {
        try WireBridge.step(pump, cid, client, 30);
        if (pump.pollEvent()) |ev| {
            if (ev == .http_request) {
                ev1_opt = ev.http_request;
                break;
            }
        }
    }
    const ev1 = ev1_opt orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(sid1, ev1.stream_id);
    try std.testing.expect(!ev1.body_streaming);
    const original = pump.requestView(ev1) orelse return error.MissingView;
    try std.testing.expectEqualStrings("/upload", original.head.path);
    try std.testing.expectEqualSlices(u8, &exact_body, original.body);
    try std.testing.expect(!pump.slots[ev1.slot_idx].findH2Stream(sid1).?.rendered);
    const adapted = pump.requestBytes(ev1) orelse return error.MissingBytes;
    try std.testing.expectEqualSlices(u8, &exact_body, adapted[original.head.body_offset..]);
    const r200 = http_server.Response{ .status = 200, .body = .{ .slice = "ok" } };
    try pump.respondStream(cid, sid1, &r200);
    try WireBridge.step(pump, cid, client, 35);

    // Case 2: 20 KiB upload without Content-Length -> promotes cleanly and streams all bytes.
    var big_body: [20 * 1024]u8 = undefined;
    for (&big_body, 0..) |*b, i| b.* = @truncate(i *% 29 +% 11);
    const want_hash = std.hash.Wyhash.hash(0, &big_body);
    const sid2 = try client.request("POST", "/upload", .{ .authority = target.authority, .upload = &big_body });
    var ev2_opt: ?stream_pump.HttpRequestEvent = null;
    var got_hasher = std.hash.Wyhash.init(0);
    var got_len: usize = 0;
    var rx_buf: [2048]u8 = undefined;
    var eof_seen = false;
    for (0..256) |_| {
        try WireBridge.step(pump, cid, client, 40);
        if (ev2_opt == null) {
            if (pump.pollEvent()) |ev| {
                if (ev == .http_request) {
                    ev2_opt = ev.http_request;
                    try std.testing.expectEqual(sid2, ev.http_request.stream_id);
                    try std.testing.expect(pump.requestView(ev1) == null);
                    try std.testing.expect(pump.requestBytes(ev1) == null);
                    try std.testing.expect(pump.requestView(ev.http_request) != null);
                    // Leave the upload full. A second stream must still be
                    // dispatched and answered without releasing upload credit.
                    try WireBridge.step(pump, cid, client, 40);
                    try std.testing.expectEqual(0, client.session.streamSendWindow(@intCast(sid2)).?);
                    const blocked_at = client.exchange(sid2).uploaded;
                    try std.testing.expect(blocked_at < big_body.len);
                    const sibling = try client.request("POST", "/upload", target);
                    try std.testing.expect(sibling > sid2);
                    try WireBridge.step(pump, cid, client, 40);
                    const next = pump.pollEvent() orelse return error.SiblingBlocked;
                    try std.testing.expect(next == .http_request);
                    try std.testing.expectEqual(sibling, next.http_request.stream_id);
                    try pump.respondStream(cid, sibling, &r200);
                    try WireBridge.step(pump, cid, client, 40);
                    try std.testing.expectEqual(blocked_at, client.exchange(sid2).uploaded);
                }
            }
        }
        if (ev2_opt) |ev2| {
            try std.testing.expect(ev2.body_streaming);
            try std.testing.expectEqual(@as(?u64, null), ev2.content_length);
            switch (pump.readRequestBody(cid, sid2, &rx_buf)) {
                .bytes => |n| {
                    try std.testing.expect(pump.requestView(ev2) == null);
                    got_hasher.update(rx_buf[0..n]);
                    got_len += n;
                },
                .eof => {
                    eof_seen = true;
                    break;
                },
                .would_block => {},
                .err => return error.TestUnexpectedResult,
            }
        }
    }
    try std.testing.expect(eof_seen);
    try std.testing.expectEqual(big_body.len, got_len);
    try std.testing.expectEqual(want_hash, got_hasher.final());
    try pump.respondStream(cid, sid2, &r200);
    try WireBridge.step(pump, cid, client, 45);

    // Case 3: Aborted/413-rejected H2 upload without Content-Length ignores late DATA + END_STREAM and never re-dispatches.
    const sid3 = try client.request("POST", "/upload", .{ .authority = target.authority, .upload = &big_body });
    var ev3_opt: ?stream_pump.HttpRequestEvent = null;
    for (0..64) |_| {
        try WireBridge.step(pump, cid, client, 50);
        if (pump.pollEvent()) |ev| {
            if (ev == .http_request) {
                ev3_opt = ev.http_request;
                break;
            }
        }
    }
    const ev3 = ev3_opt orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(sid3, ev3.stream_id);
    try std.testing.expect(ev3.body_streaming);
    pump.abortRequestBody(cid, sid3);
    const r413 = http_server.Response{ .status = 413, .body = .{ .slice = "payload too large" } };
    try pump.respondStream(cid, sid3, &r413);
    // Drain all remaining client DATA + END_STREAM frames and ensure NO second http_request event is emitted.
    for (0..64) |_| {
        try WireBridge.step(pump, cid, client, 60);
        while (pump.pollEvent()) |ev| {
            if (ev == .http_request and ev.http_request.stream_id == sid3) {
                return error.DuplicateDispatchAfterAbort;
            }
        }
    }

    // Case 4: an unacknowledged, full default window cannot block a sibling
    // or a WINDOW_UPDATE. The prefix remains leased after ACK until drained.
    const early_cid = try pump.openConn(70);
    _ = pump.pollEvent();
    const early_client: *TestClient = try .create(std.testing.allocator, .{});
    defer early_client.destroy();
    var payload: [65535 + 8192]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate(i ^ (i >> 8));
    const upload = try early_client.request("POST", "/upload", .{ .authority = target.authority, .upload = &payload });
    try WireBridge.sendOnly(pump, early_cid, early_client);
    try std.testing.expectEqual(65535, early_client.exchange(upload).uploaded);
    const upload_event = pump.pollEvent() orelse return error.EarlyUploadBlocked;
    try std.testing.expect(upload_event == .http_request and upload_event.http_request.body_streaming);
    const slot = &pump.slots[upload_event.http_request.slot_idx];
    const window = &pump.h2_early_windows[slot.h2_state.early_index.?];
    try std.testing.expectEqual(65535, slot.h2_state.early_withheld);
    try std.testing.expectEqual(window.pages.len, window.used);
    try std.testing.expectEqual(0, slot.h2_sess.?.connectionReceiveWindow());
    const other = try early_client.request("POST", "/upload", target);
    try std.testing.expect(other > upload);
    try early_client.session.enlargeWindow(@intCast(upload), 4096);
    try WireBridge.sendOnly(pump, early_cid, early_client);
    try std.testing.expectEqual(65535 + 4096, slot.h2_sess.?.streamSendWindow(@intCast(upload)).?);
    const other_event = pump.pollEvent() orelse return error.EarlySiblingBlocked;
    try std.testing.expect(other_event == .http_request and other_event.http_request.stream_id == other);
    try pump.respondStream(early_cid, other, &r200);
    try WireBridge.step(pump, early_cid, early_client, 71);
    try std.testing.expect(slot.h2_state.window_acknowledged and window.claimed);
    try std.testing.expectEqual(0, slot.h2_state.early_withheld);
    var received: usize = 0;
    for (0..128) |_| {
        try WireBridge.step(pump, early_cid, early_client, 72);
        switch (pump.readRequestBody(early_cid, upload, rx_buf[0..1729])) {
            .bytes => |n| {
                try std.testing.expectEqualSlices(u8, payload[received..][0..n], rx_buf[0..n]);
                received += n;
                if (received < 7 * 8192) try std.testing.expect(window.claimed);
            },
            .would_block => {},
            .eof => break,
            .err => return error.EarlyUploadLost,
        }
    } else return error.EarlyUploadStalled;
    try std.testing.expectEqual(payload.len, received);
    try std.testing.expect(!window.claimed and slot.h2_state.early_index == null);
    try pump.respondStream(early_cid, upload, &r200);
}

const H2Rig = struct {
    const Pump = StreamPump(H2PlainFilter, 2, 32);
    pump: *Pump,
    client: *TestClient,
    conn_id: ConnId,

    fn init(cfg: H2PlainFilter.Config, options: http_wire.h2_session.Options, stream_bodies: bool) !H2Rig {
        const pump = try std.testing.allocator.create(Pump);
        errdefer std.testing.allocator.destroy(pump);
        try pump.initInPlace(std.testing.io, cfg);
        errdefer pump.deinit();
        pump.setStreamRequestBodies(stream_bodies);
        const client: *TestClient = try .create(std.testing.allocator, options);
        errdefer client.destroy();
        const conn_id = try pump.openConn(10);
        _ = pump.pollEvent();
        var rig: H2Rig = .{ .pump = pump, .client = client, .conn_id = conn_id };
        try rig.exchange(20);
        return rig;
    }

    fn deinit(rig: *H2Rig) void {
        rig.client.destroy();
        rig.pump.deinit();
        std.testing.allocator.destroy(rig.pump);
    }

    fn exchange(rig: *H2Rig, now_ns: i64) !void {
        var buf: [4096]u8 = undefined;
        for (0..64) |_| {
            const got = rig.pump.drainRaw(rig.conn_id, &buf);
            try rig.client.receive(buf[0..got]);
            const request = try rig.client.output();
            const fed = if (rig.pump.activeCount() == 0) request.len else try rig.pump.feedRaw(rig.conn_id, request, now_ns);
            try rig.client.sent(fed);
            if (got == 0 and fed == 0) return;
        }
    }

    /// Sends a request whose fields the client itself would refuse. They are
    /// written with `x` in place of the bad octet and patched on the wire.
    fn sendPatched(rig: *H2Rig, fields: []const http_wire.h2_session.Field, from: []const u8, to: []const u8) !i32 {
        const id = try rig.client.request("GET", "/", .{ .fields = fields });
        const bytes = try rig.client.output();
        var patched: [4096]u8 = undefined;
        @memcpy(patched[0..bytes.len], bytes);
        @memcpy(patched[std.mem.indexOf(u8, bytes, from).?..][0..to.len], to);
        try std.testing.expectEqual(bytes.len, try rig.pump.feedRaw(rig.conn_id, patched[0..bytes.len], 30));
        try rig.client.sent(bytes.len);
        return id;
    }
};

test "an HTTP/2 request with an invalid field costs its stream and the connection goes on" {
    if (comptime !build_options.enable_h2) return;
    var rig: H2Rig = try .init(.{ .enable_h2 = true }, .{}, false);
    defer rig.deinit();
    // Octets that Huffman coding would lengthen, so they appear on the wire.
    for ([_][2][]const u8{ .{ "~|~|~|", "~|~\n~|" }, .{ "~|~|~|", " |~|~|" }, .{ "^^^^", "^^^\xff" } }, 0..) |case, i| {
        const later: http_wire.h2_session.Field = .{ .name = "x-later", .value = "kept" };
        const field: http_wire.h2_session.Field = if (i < 2) .{ .name = "x", .value = case[0], .never_index = true } else .{ .name = case[0], .value = "", .never_index = true };
        const id = try rig.sendPatched(&.{ field, later }, case[0], case[1]);
        try rig.exchange(31);
        try std.testing.expect(rig.pump.pollEvent() == null);
        try std.testing.expectEqual(.protocol_error, rig.client.exchange(id).closed.?);

        // The refused section's insertions are in the table, so this one can
        // refer to them.
        const next = try rig.client.request("GET", "/next", .{ .fields = &.{later} });
        try rig.exchange(32);
        const event = rig.pump.pollEvent().?.http_request;
        try std.testing.expectEqualStrings("kept", rig.pump.requestView(event).?.head.getHeader("x-later").?);
        try rig.pump.respondStream(rig.conn_id, event.stream_id, &.{ .status = 200, .body = .{ .slice = "ok" } });
        try rig.exchange(33);
        try std.testing.expectEqualStrings("ok", rig.client.exchange(next).body.items);
    }
}

test "HTTP/2 fields over a limit are answered with 431 or 414 and leave the tables in step" {
    if (comptime !build_options.enable_h2) return;
    var rig: H2Rig = try .init(.{ .enable_h2 = true }, .{}, false);
    defer rig.deinit();
    const long: [http_wire.header_bytes_max + 5000]u8 = @splat('v');
    const later: http_wire.h2_session.Field = .{ .name = "x-later", .value = "kept" };
    var expected: usize = 0;
    for ([_][]const u8{ "/", &("/".* ++ long) }, [_]u16{ 431, 414 }) |path, status| {
        const id = try rig.client.request("GET", path, .{ .fields = &.{ .{ .name = "x-long", .value = &long }, later } });
        try rig.exchange(31);
        try std.testing.expect(rig.pump.pollEvent() == null);
        try std.testing.expectEqual(status, rig.client.exchange(id).status);
        expected += 1;
        _ = try rig.client.request("GET", "/next", .{ .fields = &.{later} });
        try rig.exchange(32);
        const event = rig.pump.pollEvent().?.http_request;
        try std.testing.expectEqualStrings("kept", rig.pump.requestView(event).?.head.getHeader("x-later").?);
        try rig.pump.respondStream(rig.conn_id, event.stream_id, &.{ .status = 204 });
        try rig.exchange(33);
        expected += 1;
        try std.testing.expectEqual(expected, rig.client.closed);
    }
}

test "HTTP/2 request trailers over the limit reset the stream and dispatch nothing" {
    if (comptime !build_options.enable_h2) return;
    const reset = "\x00\x00\x04\x03\x00\x00\x00\x00\x01";
    for ([_]bool{ false, true }) |stream_bodies| for ([_]usize{ 1, 300 }) |fillers| {
        var rig: H2Rig = try .init(.{ .enable_h2 = true }, .{}, stream_bodies);
        defer rig.deinit();
        const trailers: [300][4]u8 = @splat("\x00\x01x\x00".*);
        _ = try rig.pump.feedRaw(rig.conn_id, "\x00\x00\x06\x01\x04\x00\x00\x00\x01\x83\x87\x84\x41\x01a", 30);
        // A streamed body is handed over once it exceeds the buffer.
        const data = "\x00\x0b\xb8\x00\x00\x00\x00\x00\x01".* ++ @as([3000]u8, @splat('d'));
        for (0..if (stream_bodies) 3 else 1) |_| try std.testing.expectEqual(data.len, try rig.pump.feedRaw(rig.conn_id, &data, 30));
        if (stream_bodies) try std.testing.expect(rig.pump.pollEvent().?.http_request.body_streaming);
        const len: u16 = @intCast(fillers * 4);
        _ = try rig.pump.feedRaw(rig.conn_id, &.{ 0, @intCast(len >> 8), @truncate(len), 1, 5, 0, 0, 0, 1 }, 31);
        _ = try rig.pump.feedRaw(rig.conn_id, @as([]const u8, @ptrCast(&trailers))[0..len], 31);
        var out: [512]u8 = undefined;
        const sent = out[0..rig.pump.drainRaw(rig.conn_id, &out)];
        const refused = fillers > 1;
        try std.testing.expectEqual(refused, std.mem.indexOf(u8, sent, reset) != null);
        if (stream_bodies) {
            // The upload never looks complete.
            var body: [2000]u8 = undefined;
            const end = for (0..20) |_| {
                const got = rig.pump.readRequestBody(rig.conn_id, 1, &body);
                if (got != .bytes) break got;
            } else return error.BodyTooLong;
            try std.testing.expect(if (refused) end == .err else end == .eof);
        } else {
            const event = rig.pump.pollEvent();
            try std.testing.expectEqual(!refused, event != null and event.? == .http_request);
        }
    };
}

test "an HTTP/2 connection error is answered with GOAWAY and closes the connection" {
    if (comptime !build_options.enable_h2) return;
    var rig: H2Rig = try .init(.{ .enable_h2 = true }, .{}, false);
    defer rig.deinit();
    _ = try rig.client.request("GET", "/", .{});
    try rig.exchange(30);
    try std.testing.expect(rig.pump.pollEvent().? == .http_request);
    // PING on a stream, while the request waits for its answer.
    _ = try rig.pump.feedRaw(rig.conn_id, "\x00\x00\x08\x06\x00\x00\x00\x00\x0112345678", 31);
    var out: [64]u8 = undefined;
    const goaway = "\x00\x00\x08\x07\x00\x00\x00\x00\x00" ++ "\x00\x00\x00\x01" ++ "\x00\x00\x00\x01";
    try std.testing.expectEqualStrings(goaway, out[0..rig.pump.drainRaw(rig.conn_id, &out)]);
    try std.testing.expect(!rig.pump.slots[0].hasAnyActiveH2Stream());
    // Closing now could lose the GOAWAY. More input does not extend the wait.
    _ = try rig.pump.feedRaw(rig.conn_id, "\x00\x00\x00\x04\x01\x00\x00\x00\x00", 500);
    try std.testing.expectEqual(0, rig.pump.tick(31));
    try std.testing.expectEqual(0, rig.pump.tick(30 + H2Rig.Pump.h2_linger_ns));
    try std.testing.expectEqual(1, rig.pump.tick(31 + H2Rig.Pump.h2_linger_ns));
    try std.testing.expectEqual(0, rig.pump.activeCount());
    try std.testing.expect(rig.pump.pollEvent().? == .closed);
}

test "a finished HTTP/2 connection keeps output that its peer has not read" {
    if (comptime !build_options.enable_h2) return;
    const linger = H2Rig.Pump.h2_linger_ns;
    const idle = 60 * linger;
    const body: [15_000]u8 = @splat('b');
    const Case = enum { graceful, too_many_cancels, connection_error };
    for (std.enums.values(Case)) |case| for ([_]bool{ true, false }) |reads| {
        errdefer std.debug.print("case: {t}, reads: {}\n", .{ case, reads });
        // Input without an open stream also starts the timeout for a request.
        var rig: H2Rig = try .init(.{ .enable_h2 = true, .idle_timeout_ns = idle, .request_timeout_ns = 0 }, .{}, false);
        defer rig.deinit();
        const slot = &rig.pump.slots[0];
        const id = try rig.client.request("GET", "/", .{});
        try rig.exchange(30);
        const event = rig.pump.pollEvent().?.http_request;
        if (case == .too_many_cancels) for (0..60) |_| {
            const cancelled = rig.client.request("GET", "/", .{}) catch break;
            try rig.client.session.reset(@intCast(cancelled), .cancel);
            try rig.exchange(30);
            while (rig.pump.pollEvent()) |_| {}
        } else return error.NoGoaway;
        try rig.pump.respondStream(rig.conn_id, event.stream_id, &.{ .status = 200, .body = .{ .slice = &body } });
        switch (case) {
            .graceful => {
                try slot.h2_sess.?.goAway(@intCast(id), .no_error);
                H2Rig.Pump.h2_ops.flushH2Tx(rig.pump, slot);
            },
            .too_many_cancels => {},
            .connection_error => _ = try rig.pump.feedRaw(rig.conn_id, "\x00\x00\x08\x06\x00\x00\x00\x00\x0112345678", 30),
        }
        const response_len = if (case == .connection_error) 1 else body.len;
        try std.testing.expect(slot.tx_len - slot.tx_off + slot.filter.pendingRawBytes() >= response_len);

        // The wait begins when the transport has taken everything.
        for ([_]i64{ 31, 31 + linger, 29 + idle }) |now| try std.testing.expectEqual(0, rig.pump.tick(now));
        var closed_ns = 30 + idle;
        if (reads) {
            const read_ns = 31 + 2 * linger;
            try rig.exchange(read_ns);
            try std.testing.expectEqual(0, rig.pump.tick(read_ns));
            if (case != .connection_error) try std.testing.expectEqualSlices(u8, &body, rig.client.exchange(id).body.items);
            closed_ns = read_ns + linger;
        }
        try std.testing.expectEqual(0, rig.pump.tick(closed_ns - 1));
        if (reads) {
            // Output can also wait in the filter alone.
            var octet: [1]u8 = undefined;
            try std.testing.expectEqual(1, slot.filter.writePlainPartial("x"));
            try std.testing.expectEqual(0, rig.pump.tick(closed_ns));
            try std.testing.expectEqual(1, slot.filter.drainRaw(&octet));
        }
        try std.testing.expectEqual(1, rig.pump.tick(closed_ns));
        const reason: CloseReason = if (!reads) .idle_timeout else if (case == .connection_error) .bad_request else .app_closed;
        const closed = while (rig.pump.pollEvent()) |next| {
            if (next == .closed) break next.closed;
        } else return error.NotClosed;
        try std.testing.expectEqual(reason, closed.reason);
    };
}

test "input after an HTTP/2 connection error does not keep a peer that never reads" {
    if (comptime !build_options.enable_h2) return;
    var rig: H2Rig = try .init(.{ .enable_h2 = true, .idle_timeout_ns = 1000 }, .{}, false);
    defer rig.deinit();
    const ping = "\x00\x00\x08\x06\x00\x00\x00\x00\x0112345678";
    _ = try rig.pump.feedRaw(rig.conn_id, ping, 100);
    try std.testing.expect(rig.pump.slots[0].tx_len > 0);
    _ = try rig.pump.feedRaw(rig.conn_id, ping, 900);
    try std.testing.expectEqual(1, rig.pump.tick(1100));
    try std.testing.expectEqual(0, rig.pump.activeCount());
}

test "uploads on one HTTP/2 connection can exceed its window many times" {
    if (comptime !build_options.enable_h2) return;
    var rig: H2Rig = try .init(.{ .enable_h2 = true }, .{}, true);
    defer rig.deinit();
    var body: [150_000]u8 = undefined;
    for (&body, 0..) |*octet, i| octet.* = @truncate(i ^ (i >> 8));
    for (0..3) |_| {
        const id = try rig.client.request("POST", "/upload", .{ .upload = &body });
        try rig.exchange(30);
        try std.testing.expect(rig.pump.pollEvent().?.http_request.body_streaming);
        var received: usize = 0;
        var buf: [5000]u8 = undefined;
        for (0..200) |_| {
            switch (rig.pump.readRequestBody(rig.conn_id, id, &buf)) {
                .bytes => |n| {
                    try std.testing.expectEqualSlices(u8, body[received..][0..n], buf[0..n]);
                    received += n;
                },
                .would_block => try rig.exchange(31),
                .eof => break,
                .err => return error.UploadLost,
            }
        }
        try std.testing.expectEqual(body.len, received);
        try rig.pump.respondStream(rig.conn_id, id, &.{ .status = 204 });
        try rig.exchange(32);
        try std.testing.expectEqual(204, rig.client.exchange(id).status);
    }
}

test "an HTTP/2 body source may close its connection" {
    if (comptime !build_options.enable_h2) return;
    const Closer = struct {
        rig: *H2Rig,
        released: u32 = 0,
        fn next(raw: *anyopaque, _: []u8) anyerror!?u32 {
            const self: *@This() = @ptrCast(@alignCast(raw));
            self.rig.pump.closeConn(self.rig.conn_id);
            return 1;
        }
        fn release(raw: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            self.released += 1;
        }
    };
    var rig: H2Rig = try .init(.{ .enable_h2 = true }, .{}, false);
    defer rig.deinit();
    _ = try rig.client.request("GET", "/", .{});
    try rig.exchange(30);
    const event = rig.pump.pollEvent().?.http_request;
    var closer: Closer = .{ .rig = &rig };
    rig.pump.respondStream(rig.conn_id, event.stream_id, &.{
        .status = 200,
        .body = .{ .stream = .{ .ctx = &closer, .nextFn = Closer.next, .releaseFn = Closer.release } },
    }) catch {};
    try std.testing.expectEqual(0, rig.pump.activeCount());
    try std.testing.expectEqual(1, closer.released);
}

test "an HTTP/2 client that opens no window holds a bounded response until the idle timeout" {
    if (comptime !build_options.enable_h2) return;
    var rig: H2Rig = try .init(
        .{ .enable_h2 = true, .idle_timeout_ns = 1000 },
        .{ .settings = &.{.{ .id = .initial_window_size, .value = 0 }} },
        false,
    );
    defer rig.deinit();
    const body: [100_000]u8 = @splat('b');
    for (0..8) |_| _ = try rig.client.request("GET", "/", .{});
    try rig.exchange(30);
    while (rig.pump.pollEvent()) |event| {
        try rig.pump.respondStream(rig.conn_id, event.http_request.stream_id, &.{ .status = 200, .body = .{ .slice = &body } });
    }
    try rig.exchange(31);
    const slot = &rig.pump.slots[0];
    for (0..8) |i| {
        try std.testing.expectEqual(200, rig.client.exchanges[i].status);
        try std.testing.expectEqual(0, rig.client.exchanges[i].body.items.len);
    }
    try std.testing.expectEqual(0, slot.tx_len);
    try std.testing.expectEqual(0, slot.h2_sess.?.queue_end);
    try std.testing.expect(!slot.wantsSocketWrite());
    try std.testing.expectEqual(0, rig.pump.tick(1000));
    try std.testing.expectEqual(1, rig.pump.tick(1031));
    try std.testing.expectEqual(0, rig.pump.activeCount());
}

test "Http1HeadScanner scans each byte once across tricky CRLF boundaries and size limits" {
    const Scanner = stream_pump.Http1HeadScanner;

    // Tricky overlapping CR/LF sequences fed 1 byte at a time.
    const cases = [_][]const u8{
        "GET / HTTP/1.1\r\nHost: a\r\n\r\n",
        "GET / HTTP/1.1\r\nX-A: v\r\r\n\r\n",
        "GET / HTTP/1.1\r\nX-B: v\r\n\r\r\n\r\n",
        "GET / HTTP/1.1\r\nX-C: v\r\n\nHost: a\r\n\r\n",
        "GET / HTTP/1.1\r\nX-D: v\r\n\rxHost: a\r\n\r\n",
    };
    for (cases) |raw| {
        var sc: Scanner = .{};
        for (1..raw.len) |n| {
            try std.testing.expectEqual(Scanner.Status.incomplete, sc.advance(raw[0..n]));
            try std.testing.expectEqual(@as(u64, n), sc.bytes_scanned);
        }
        try std.testing.expectEqual(Scanner.Status.ready, sc.advance(raw));
        try std.testing.expectEqual(@as(u64, raw.len), sc.bytes_scanned);
        // Subsequent advance calls after ready perform zero additional scans.
        try std.testing.expectEqual(Scanner.Status.ready, sc.advance(raw));
        try std.testing.expectEqual(@as(u64, raw.len), sc.bytes_scanned);
    }

    // Exact header_bytes_max boundary: terminator ending at byte header_bytes_max succeeds.
    var exact_ok: [http_wire.header_bytes_max]u8 = @splat('a');
    @memcpy(exact_ok[0..16], "GET / HTTP/1.1\r\n");
    @memcpy(exact_ok[exact_ok.len - 4 ..], "\r\n\r\n");
    {
        var sc: Scanner = .{};
        try std.testing.expectEqual(Scanner.Status.incomplete, sc.advance(exact_ok[0 .. exact_ok.len - 1]));
        try std.testing.expectEqual(@as(u64, exact_ok.len - 1), sc.bytes_scanned);
        try std.testing.expectEqual(Scanner.Status.ready, sc.advance(&exact_ok));
        try std.testing.expectEqual(@as(u64, exact_ok.len), sc.bytes_scanned);
    }

    // Missing terminator at header_bytes_max (even with trailing \r\n\r) returns too_large.
    var exact_bad: [http_wire.header_bytes_max]u8 = @splat('b');
    @memcpy(exact_bad[0..16], "GET / HTTP/1.1\r\n");
    @memcpy(exact_bad[exact_bad.len - 3 ..], "\r\n\r");
    {
        var sc: Scanner = .{};
        try std.testing.expectEqual(Scanner.Status.incomplete, sc.advance(exact_bad[0 .. exact_bad.len - 1]));
        try std.testing.expectEqual(Scanner.Status.too_large, sc.advance(&exact_bad));
        try std.testing.expectEqual(@as(u64, http_wire.header_bytes_max), sc.bytes_scanned);
    }

    // Short header followed by body extending past header_bytes_max succeeds without scanning body.
    var with_body: [http_wire.header_bytes_max + 64]u8 = @splat('x');
    const short_head = "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 16448\r\n\r\n";
    @memcpy(with_body[0..short_head.len], short_head);
    {
        var sc: Scanner = .{};
        try std.testing.expectEqual(Scanner.Status.ready, sc.advance(&with_body));
        try std.testing.expectEqual(@as(u64, short_head.len), sc.bytes_scanned);
    }
}

test "StreamPump HTTP/1 header scanning is linear under 1-byte drips and preserves framing/limits" {
    var pump = try HttpPump(4, 16).init(std.testing.io, .{
        .idle_timeout_ns = 10_000_000_000,
        .request_timeout_ns = 30_000_000_000,
    });
    defer pump.deinit();

    // Case 1: Large valid header dripped 1 byte at a time scans each byte exactly once.
    const c1 = try pump.openConn(0);
    while (pump.pollEvent()) |_| {}

    var large_req: [8192]u8 = undefined;
    const prefix = "GET /inc HTTP/1.1\r\nHost: local\r\nX-Pad: ";
    const suffix = "\r\n\r\n";
    @memcpy(large_req[0..prefix.len], prefix);
    @memset(large_req[prefix.len .. large_req.len - suffix.len], 'z');
    @memcpy(large_req[large_req.len - suffix.len ..], suffix);

    for (0..large_req.len) |i| {
        _ = try pump.feedRaw(c1, large_req[i .. i + 1], @intCast(i));
    }

    var got_req = false;
    while (pump.pollEvent()) |ev| {
        if (ev == .http_request and ev.http_request.conn_id == c1) {
            got_req = true;
            try std.testing.expectEqual(@as(u32, large_req.len), ev.http_request.raw_len);
        }
    }
    try std.testing.expect(got_req);
    const idx1 = pump.findSlotIndex(c1) orelse return error.ExpectedSlot;
    try std.testing.expectEqual(@as(u64, large_req.len), pump.slots[idx1].head_scanner.bytes_scanned);

    // Respond and verify the scanner resets immediately and on slot reuse.
    const resp = http_server.Response{
        .status = 200,
        .body = .{ .slice = "ok" },
    };
    _ = try pump.respond(c1, &resp);
    try std.testing.expectEqual(@as(u64, 0), pump.slots[idx1].head_scanner.bytes_scanned);
    try std.testing.expectEqual(@as(u32, 0), pump.slots[idx1].head_scanner.scan_off);
    try std.testing.expect(!pump.slots[idx1].head_scanner.found);

    var sink: [512]u8 = undefined;
    _ = pump.drainRaw(c1, &sink);
    while (pump.pollEvent()) |_| {}

    const c1_reused = try pump.openConn(10_000);
    while (pump.pollEvent()) |_| {}
    const idx1_reused = pump.findSlotIndex(c1_reused) orelse return error.ExpectedSlot;
    try std.testing.expectEqual(idx1, idx1_reused);

    const req2 = "GET /second HTTP/1.1\r\nHost: local\r\n\r\n";
    for (0..req2.len) |i| {
        _ = try pump.feedRaw(c1_reused, req2[i .. i + 1], @intCast(10_000 + i));
    }
    var got_req2 = false;
    while (pump.pollEvent()) |ev| {
        if (ev == .http_request and ev.http_request.conn_id == c1_reused) {
            got_req2 = true;
            try std.testing.expectEqual(@as(u32, req2.len), ev.http_request.raw_len);
        }
    }
    try std.testing.expect(got_req2);
    try std.testing.expectEqual(@as(u64, req2.len), pump.slots[idx1_reused].head_scanner.bytes_scanned);

    // Case 2: Unterminated header dripped up to header_bytes_max returns 431 with linear scan count.
    const c2 = try pump.openConn(0);
    while (pump.pollEvent()) |_| {}
    const idx2 = pump.findSlotIndex(c2) orelse return error.ExpectedSlot;

    const hdr_start = "GET /big HTTP/1.1\r\nHost: local\r\nX-Fill: ";
    _ = try pump.feedRaw(c2, hdr_start, 0);
    var sent: usize = hdr_start.len;
    const chunk: [64]u8 = @splat('a');
    while (sent + chunk.len < http_wire.header_bytes_max) {
        _ = try pump.feedRaw(c2, &chunk, @intCast(sent));
        sent += chunk.len;
    }
    // Drip final bytes 1 at a time up to header_bytes_max - 1.
    while (sent + 1 < http_wire.header_bytes_max) : (sent += 1) {
        _ = try pump.feedRaw(c2, "a", @intCast(sent));
    }
    try std.testing.expectEqual(@as(u64, http_wire.header_bytes_max - 1), pump.slots[idx2].head_scanner.bytes_scanned);
    // Final byte crosses header_bytes_max -> immediate 431.
    _ = try pump.feedRaw(c2, "a", @intCast(sent));
    const n431 = pump.drainRaw(c2, &sink);
    try std.testing.expect(std.mem.startsWith(u8, sink[0..n431], "HTTP/1.1 431 "));

    // Case 3: Conflicting CL + TE framing still returns 400 after incremental scan completes.
    const c3 = try pump.openConn(0);
    while (pump.pollEvent()) |_| {}
    const bad_req = "POST /smuggle HTTP/1.1\r\nHost: local\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    for (0..bad_req.len) |i| {
        _ = try pump.feedRaw(c3, bad_req[i .. i + 1], @intCast(i));
    }
    const n400 = pump.drainRaw(c3, &sink);
    try std.testing.expect(std.mem.startsWith(u8, sink[0..n400], "HTTP/1.1 400 "));

    // Case 4: Request timeout still fires during a slow header drip before terminator.
    const c4 = try pump.openConn(0);
    while (pump.pollEvent()) |_| {}
    _ = try pump.feedRaw(c4, "GET /slow ", 1_000_000_000);
    _ = try pump.feedRaw(c4, "HTTP/1.1\r\n", 9_000_000_000);
    _ = try pump.feedRaw(c4, "Host: a\r\n", 17_000_000_000);
    _ = try pump.feedRaw(c4, "X-Drip: 1", 25_000_000_000);
    _ = pump.tick(32_000_000_000);
    var timed_out = false;
    while (pump.pollEvent()) |ev| {
        if (ev == .closed and ev.closed.conn_id == c4 and ev.closed.reason == .request_timeout) {
            timed_out = true;
        }
    }
    try std.testing.expect(timed_out);
}

test "StreamPump raw tunnel mode preserves pipelined client bytes, relays bidirectionally, and flushes on close" {
    const io = std.testing.io;
    var pump = try HttpPump(4, 16).init(io, .{
        .idle_timeout_ns = 5 * std.time.ns_per_s,
        .max_body_bytes = 4096,
    });
    defer pump.deinit();

    const cid = try pump.openConn(1_000);
    _ = pump.pollEvent();

    // Client sends Upgrade request + pipelined raw WebSocket payload in the same segment.
    const req =
        "GET /ws HTTP/1.1\r\nHost: ws.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ++
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n" ++
        "PIPELINED-FRAME";
    _ = try pump.feedRaw(cid, req, 2_000);

    const ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(ev == .http_request);

    const resp_101 =
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ++
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    try pump.beginRawTunnel(cid, resp_101);

    // Downstream receives the 101 head.
    var out: [512]u8 = undefined;
    const n1 = pump.drainRaw(cid, &out);
    try std.testing.expectEqualStrings(resp_101, out[0..n1]);

    // First tunnel read returns the pipelined client bytes.
    var in_buf: [64]u8 = undefined;
    switch (pump.readTunnelBytes(cid, &in_buf)) {
        .bytes => |n| try std.testing.expectEqualStrings("PIPELINED-FRAME", in_buf[0..n]),
        else => return error.TestUnexpectedResult,
    }

    // Subsequent client bytes arrive through the filter into readTunnelBytes.
    _ = try pump.feedRaw(cid, "SECOND-CHUNK", 3_000);
    switch (pump.readTunnelBytes(cid, &in_buf)) {
        .bytes => |n| try std.testing.expectEqualStrings("SECOND-CHUNK", in_buf[0..n]),
        else => return error.TestUnexpectedResult,
    }

    // Upstream writes flow downstream and closeTunnel flushes before releasing the slot.
    try std.testing.expect(pump.canWriteTunnel(cid));
    const wn = try pump.writeTunnelBytes(cid, "UPSTREAM-REPLY");
    try std.testing.expectEqual(@as(usize, "UPSTREAM-REPLY".len), wn);
    pump.closeTunnel(cid);

    const n2 = pump.drainRaw(cid, &out);
    try std.testing.expectEqualStrings("UPSTREAM-REPLY", out[0..n2]);
    try std.testing.expectEqual(@as(u32, 0), pump.activeCount());
}

test "StreamPump H2 finishPushResponseWithTrailers delivers DATA followed by trailing HEADERS with END_STREAM" {
    if (comptime !build_options.enable_h2) return;
    const pump = try std.testing.allocator.create(StreamPump(H2PlainFilter, 4, 32));
    defer std.testing.allocator.destroy(pump);
    pump.* = try StreamPump(H2PlainFilter, 4, 32).init(std.testing.io, .{ .enable_h2 = true });
    defer pump.deinit();

    const cid = try pump.openConn(10);
    _ = pump.pollEvent();

    const client: *TestClient = try .create(std.testing.allocator, .{});
    defer client.destroy();
    const sid = try client.request("POST", "/svc/Call", .{ .authority = "grpc.test", .fields = &.{
        .{ .name = "content-type", .value = "application/grpc" },
        .{ .name = "te", .value = "trailers" },
    } });
    try std.testing.expectEqual(1, sid);

    var responded = false;
    var step: usize = 0;
    while (step < 32 and client.closed == 0) : (step += 1) {
        while (true) {
            const bytes = try client.output();
            if (bytes.len == 0) break;
            try client.sent(try pump.feedRaw(cid, bytes, 100 + @as(i64, @intCast(step))));
        }
        while (pump.pollEvent()) |ev| {
            switch (ev) {
                .http_request => |r| {
                    responded = true;
                    var resp = http_server.Response{ .status = 200, .content_type = "application/grpc" };
                    try pump.beginPushH2Response(cid, r.stream_id, &resp, false);
                    const pushed = try pump.pushResponseBytes(cid, r.stream_id, "\x00\x00\x00\x00\x02hi");
                    try std.testing.expectEqual(@as(usize, 7), pushed);
                    try pump.finishPushResponseWithTrailers(cid, r.stream_id, "grpc-status: 0\r\ngrpc-message: ok\r\n");
                },
                else => {},
            }
        }
        var rx: [4096]u8 = undefined;
        while (true) {
            const got = pump.drainRaw(cid, &rx);
            if (got == 0) break;
            try client.receive(rx[0..got]);
        }
    }

    try std.testing.expect(responded);
    const exchange = client.exchange(sid);
    try std.testing.expectEqual(200, exchange.status);
    try std.testing.expectEqual(.no_error, exchange.closed.?);
    try std.testing.expectEqualStrings("\x00\x00\x00\x00\x02hi", exchange.body.items);
    try std.testing.expectEqualStrings("0", exchange.field("grpc-status").?);
    try std.testing.expectEqualStrings("ok", exchange.field("grpc-message").?);
}

test "StreamPump HTTP/1.1 finishPushResponseWithTrailers emits chunked trailers and strips forbidden names; H2 validates trailer bounds" {
    const wire = @import("stream_pump_wire.zig");

    // 1. HTTP/1.1 chunked response emits valid trailers between 0\r\n and final \r\n and strips forbidden names.
    {
        var pump = try HttpPump(4, 16).init(std.testing.io, .{});
        defer pump.deinit();

        const cid = try pump.openConn(10);
        _ = pump.pollEvent();
        _ = try pump.feedRaw(cid, "GET /stream HTTP/1.1\r\nHost: local\r\n\r\n", 15);
        _ = pump.pollEvent();

        const head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        try pump.beginPushResponseHead(cid, head, true, false);
        _ = try pump.pushResponseBytes(cid, 0, "hello");
        try pump.finishPushResponseWithTrailers(
            cid,
            0,
            "grpc-status: 0\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nHost: evil\r\n:status: 200\r\nX-Custom: yes\r\n",
        );

        var out: [1024]u8 = undefined;
        const n = pump.drainRaw(cid, &out);
        const res = out[0..n];
        try std.testing.expect(std.mem.indexOf(u8, res, "5\r\nhello\r\n0\r\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, res, "grpc-status: 0\r\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, res, "X-Custom: yes\r\n") != null);
        try std.testing.expect(std.mem.endsWith(u8, res, "\r\n\r\n"));
        // Forbidden trailers must not appear after the 0\r\n terminator.
        const zero_pos = std.mem.indexOf(u8, res, "0\r\n").?;
        const trailer_section = res[zero_pos + 3 ..];
        try std.testing.expect(std.mem.indexOf(u8, trailer_section, "Transfer-Encoding") == null);
        try std.testing.expect(std.mem.indexOf(u8, trailer_section, "Content-Length") == null);
        try std.testing.expect(std.mem.indexOf(u8, trailer_section, "Host:") == null);
        try std.testing.expect(std.mem.indexOf(u8, trailer_section, ":status") == null);
    }

    // 2. validateH2Trailers accepts up to 64 trailers and rejects >64 trailers or >64-byte names.
    {
        var many_ok: [40 * 10]u8 = undefined;
        var pos: usize = 0;
        for (0..40) |i| {
            const line = std.fmt.bufPrint(many_ok[pos..], "x-{d:0>2}: ok\r\n", .{i}) catch unreachable;
            pos += line.len;
        }
        try std.testing.expect(wire.validateH2Trailers(many_ok[0..pos]));

        var too_many: [65 * 10]u8 = undefined;
        pos = 0;
        for (0..65) |i| {
            const line = std.fmt.bufPrint(too_many[pos..], "x-{d:0>2}: ok\r\n", .{i}) catch unreachable;
            pos += line.len;
        }
        try std.testing.expect(!wire.validateH2Trailers(too_many[0..pos]));

        const long_name = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ++ ": v\r\n";
        try std.testing.expect(!wire.validateH2Trailers(long_name));
    }
}

fn openRealtimeForTest(pump: anytype, mode: ConnMode) !ConnId {
    const conn = try pump.openConn(0);
    _ = try pump.feedRaw(conn, "GET / HTTP/1.1\r\nHost: local\r\n\r\n", 1);
    while (pump.pollEvent()) |_| {}
    switch (mode) {
        .websocket => try pump.upgradeWebSocket(conn, "dGhlIHNhbXBsZSBub25jZQ=="),
        .sse => try pump.beginSse(conn),
        else => unreachable,
    }
    var head: [256]u8 = undefined;
    try std.testing.expect(pump.drainRaw(conn, &head) > 0);
    return conn;
}

// Fill both bounded queues through public APIs, leaving room for just one byte.
fn fillRealtimeForTest(pump: anytype, conn: ConnId, mode: ConnMode) !void {
    const block: [4096]u8 = @splat('a');
    const blocks = (2 * tx_buf_bytes) / block.len;
    for (0..blocks) |i| {
        const len: usize = if (i + 1 == blocks) block.len - 1 else block.len;
        switch (mode) {
            .websocket => try pump.sendWsFrame(conn, .binary, block[0 .. len - 4]),
            .sse => try pump.sendSseEvent(conn, null, null, block[0 .. len - 8], null),
            else => unreachable,
        }
    }
}

test "WS pressure rejects entire frames without committing fragment or close state" {
    var pump = try HttpPump(2, 8).init(std.testing.io, .{});
    defer pump.deinit();
    const slow = try openRealtimeForTest(&pump, .websocket);
    _ = try openRealtimeForTest(&pump, .websocket);
    try fillRealtimeForTest(&pump, slow, .websocket);
    try std.testing.expectEqual(@as(u32, 1), pump.broadcastWs(.binary, "abc", null));
    try std.testing.expectError(error.WouldBlock, pump.sendWsFrameFin(slow, .text, false, "a"));
    try std.testing.expectError(error.UnexpectedContinuation, pump.sendWsFrame(slow, .continuation, "b"));
    try std.testing.expectError(error.WouldBlock, pump.sendWsFrame(slow, .close, ""));
    var out: [tx_buf_bytes]u8 = undefined;
    try std.testing.expectEqual(tx_buf_bytes, pump.drainRaw(slow, &out));
    try std.testing.expectEqual(tx_buf_bytes - 1, pump.drainRaw(slow, &out));
    try pump.sendWsFrame(slow, .text, "abc");
    try std.testing.expectEqualStrings("\x81\x03abc", out[0..pump.drainRaw(slow, &out)]);
}

test "SSE pressure counts complete events and leaves no prefix on retry" {
    var pump = try HttpPump(2, 8).init(std.testing.io, .{});
    defer pump.deinit();
    const slow = try openRealtimeForTest(&pump, .sse);
    _ = try openRealtimeForTest(&pump, .sse);
    try fillRealtimeForTest(&pump, slow, .sse);
    try std.testing.expectEqual(@as(u32, 1), try pump.broadcastSse(null, null, "abc", null));
    try std.testing.expectError(error.WouldBlock, pump.sendSseEvent(slow, null, null, "abc", null));
    var out: [tx_buf_bytes]u8 = undefined;
    try std.testing.expectEqual(tx_buf_bytes, pump.drainRaw(slow, &out));
    try std.testing.expectEqual(tx_buf_bytes - 1, pump.drainRaw(slow, &out));
    try pump.sendSseEvent(slow, null, null, "abc", null);
    try std.testing.expectEqualStrings("data: abc\n\n", out[0..pump.drainRaw(slow, &out)]);
    try pump.sendSseEvent(slow, null, null, "last", null);
    pump.beginDrain();
    try std.testing.expectError(error.ConnectionClosing, pump.sendSseEvent(slow, null, null, "late", null));
    try std.testing.expectEqual(0, try pump.broadcastSse(null, null, "late", null));
    try std.testing.expectEqualStrings("data: last\n\n", out[0..pump.drainRaw(slow, &out)]);
}

test "WS automatic controls abort when no complete reply can be queued" {
    var pump = try HttpPump(1, 8).init(std.testing.io, .{});
    defer pump.deinit();
    for ([_]realtime.WsOpcode{ .ping, .close }) |opcode| {
        const conn = try openRealtimeForTest(&pump, .websocket);
        try fillRealtimeForTest(&pump, conn, .websocket);
        var buf: [32]u8 = undefined;
        const frame = encodeMaskedClientFrameForTest(opcode, true, .{ 1, 2, 3, 4 }, "", &buf);
        _ = try pump.feedRaw(conn, frame, 2);
        const ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
        try std.testing.expect(ev == .closed and ev.closed.conn_id == conn and ev.closed.reason == .ws_closed);
        try std.testing.expectEqual(0, pump.drainRaw(conn, &buf));
    }
}

test "application HTTP/1 observes resets during finish and backpressure but replies after FIN" {
    try checkParkedUpload(false, &.{ .reset, .empty, .buffered, .full, .fin });
    if (comptime build_options.enable_tls) try checkParkedUpload(true, &.{.reset});
}

test "application HTTP/1 checks FIN at a full upload buffer while reserve waits" {
    const cases = [_]ParkedCase{ .short_fixed, .short_chunk, .exact_fixed, .exact_chunk, .queued, .rearm };
    try checkParkedUpload(false, &cases);
    if (comptime build_options.enable_tls) {
        try checkParkedUpload(true, &cases);
        try checkParkedUpload(true, &.{.filtered});
    }
}

const ParkedCase = enum { reset, empty, buffered, full, fin, short_fixed, short_chunk, exact_fixed, exact_chunk, queued, rearm, filtered };

fn checkParkedUpload(comptime secure: bool, cases: []const ParkedCase) !void {
    const t = std.testing;
    const io = t.io;
    const upload = http_server.upload;
    const App = struct {
        const Self = @This();
        buf: [9]u8 = undefined,
        destination: ?[]u8 = null,
        used: usize = 0,
        blocked: bool,
        aborts: usize = 0,
        finishes: usize = 0,
        polls: usize = 0,
        reason: ?upload.AbortReason = null,
        status: ?u16 = null,

        fn select(_: []const u8, _: []const u8) bool {
            return true;
        }
        fn reserve(ctx: *anyopaque, limit: usize) upload.Reservation {
            const self: *Self = @ptrCast(@alignCast(ctx));
            const dst = self.destination orelse &self.buf;
            if (self.blocked or self.used == dst.len) return .{ .wait = .{ .until_ns = std.math.maxInt(i64) } };
            return .{ .granted = dst[self.used..][0..@min(limit, dst.len - self.used)] };
        }
        fn commit(ctx: *anyopaque, n: usize) void {
            const self: *Self = @ptrCast(@alignCast(ctx));
            self.used += n;
        }
        fn finish(ctx: *anyopaque) upload.Completion {
            const self: *Self = @ptrCast(@alignCast(ctx));
            self.finishes += 1;
            return .{ .wait = .{ .until_ns = std.math.maxInt(i64) } };
        }
        fn check(ctx: *anyopaque) upload.Completion {
            const self: *Self = @ptrCast(@alignCast(ctx));
            self.polls += 1;
            return .{ .done = .{ .status = 204 } };
        }
        fn abort(ctx: *anyopaque, reason: upload.AbortReason) void {
            const self: *Self = @ptrCast(@alignCast(ctx));
            std.debug.assert(self.reason == null);
            self.aborts += 1;
            self.reason = reason;
        }
        pub fn openUpload(self: *Self, raw: []const u8, _: ?*const @import("tls").PeerCert, _: i64, _: ?*anyopaque, _: []u8, _: ?u64, _: bool) upload.Admission {
            return .{ .accepted = .{
                .sink = .{ .context = self, .reserve = reserve, .return_grant = commit, .finish = finish, .poll_finish = check, .abort = abort },
                .max_body_bytes = if (self.blocked) 2 * req_buf_bytes else self.buf.len,
                .expect_continue = std.mem.indexOf(u8, raw, "Expect:") != null,
            } };
        }
        pub fn dispatchRawWithContext(_: *Self, _: []const u8, _: ?*const @import("tls").PeerCert, _: i64, _: ?*anyopaque, _: []u8) http_server.Response {
            unreachable;
        }
        pub fn recordUpload(self: *Self, _: ?@import("telemetry").TraceContext, _: i64, _: i64, status: u16) void {
            std.debug.assert(self.status == null);
            self.status = status;
        }
    };
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);
    try t.expect(listener.setListenerNonBlocking());
    for (cases) |case| {
        const Pump = if (secure) http_server.TlsPump(1, 4) else HttpPump(2, 4);
        const pump = try t.allocator.create(Pump);
        defer t.allocator.destroy(pump);
        try pump.initInPlace(io, .{ .enable_h2 = false });
        defer pump.deinit();
        pump.setApplicationBodyPolicy(App.select);
        const head = "PUT / HTTP/1.1\r\nHost: localhost\r\nContent-Length: ";
        const chunked = "PUT / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n";
        const request: []const u8 = switch (case) {
            .empty => head ++ "0\r\n\r\n",
            .buffered => head ++ "9\r\n\r\n123456789",
            .full, .short_fixed, .rearm => head ++ std.fmt.comptimePrint("{d}\r\n\r\n", .{2 * req_buf_bytes}),
            .reset, .fin => head ++ "9\r\nExpect: 100-continue\r\n\r\n",
            .short_chunk => chunked ++ "4000\r\n",
            .exact_chunk => chunked ++ "3ff9\r\n",
            .exact_fixed => head ++ "16326\r\n\r\n",
            .queued => head ++ "16384\r\n\r\n",
            .filtered => head ++ "16327\r\n\r\n",
        };
        var client = try sendLiveRequest(listener.bound_addr, if (secure) "" else request);
        var closed = false;
        defer if (!closed) client.close(io);
        const tls = @import("tls");
        const ctx = if (secure) try tls.ctx.createClientCtx(.{
            .verify_peer = false,
            .insecure_skip_verify = true,
        }) else {};
        defer if (secure) tls.ctx.freeCtx(ctx);
        var bio = if (secure) try @import("serve_tls_test.zig").TestBioClient.init(io, &client, @ptrCast(@alignCast(ctx))) else {};
        defer if (secure) bio.deinit();
        if (secure) {
            for (0..64) |_| {
                _ = bio.sess.pullAvailableCiphertext() orelse return error.ReadFailed;
                const step = try bio.sess.pipe.stepHandshake({}, struct {
                    fn verify(_: void, _: *anyopaque) !void {}
                }.verify);
                try t.expect(bio.sess.flushNetBio(io, 3000, null));
                if (step == .established) break;
                pump.stepPoll(io, &listener, 50, 0);
            } else return error.HandshakeTimeout;
            try t.expect(bio.write(request));
        }
        var app = App{ .blocked = case != .reset and case != .fin and case != .empty };
        var driver: @import("upload_driver.zig").Driver(1) = .{};
        for (0..32) |_| {
            pump.stepPoll(io, &listener, 50, 1);
            while (pump.pollEvent()) |event| {
                if (event == .http_request) driver.dispatch(pump, &app, io, null, event.http_request, &.{}, 0, false);
            }
            if (driver.active == 1) break;
        } else return error.NoUpload;
        driver.advance(pump, &app, io);
        switch (case) {
            .reset, .empty, .buffered, .full, .fin => {},
            else => {
                var other: ?core_io.os_driver.TcpStream = null;
                defer if (other) |*peer| peer.close(io);
                var sibling: ?stream_pump.HttpRequestEvent = null;
                if (!secure and case == .short_fixed) {
                    other = try sendLiveRequest(listener.bound_addr, head ++ "4\r\n\r\nsafe");
                    for (0..32) |_| {
                        pump.stepPoll(io, &listener, 50, 1);
                        for (0..Pump.max_events_count) |_| {
                            const event = pump.pollEvent() orelse break;
                            if (event == .http_request) sibling = event.http_request;
                        }
                        if (sibling) |ev| {
                            if (pump.slots[ev.slot_idx].req_len == ev.raw_len + 4) break;
                        }
                    } else return error.NoSibling;
                }
                try checkFullUpload(secure, case, pump, &listener, &client, &bio, &closed, &driver, &app);
                for (0..32) |_| {
                    pump.stepPoll(io, &listener, 50, 10);
                    if (!pump.slots[0].active) break;
                } else return error.UploadNotReleased;
                if (!secure and app.status == 204) {
                    var wire: [512]u8 = undefined;
                    try t.expect(std.mem.startsWith(u8, try readClosedResponse(&client, &wire), "HTTP/1.1 204"));
                }
                if (sibling) |ev| {
                    try t.expect(pump.isRequestLive(ev));
                    var data: [4]u8 = undefined;
                    try t.expectEqual(data.len, pump.readRequestBody(ev.conn_id, 0, &data).bytes);
                    try t.expectEqualStrings("safe", &data);
                }
                continue;
            },
        }
        if (case == .full) {
            const block: [4096]u8 = @splat('x');
            for (0..64) |_| {
                try client.writeAll(io, &block);
                pump.stepPoll(io, &listener, 50, 2);
                if (pump.slots[0].req_len == req_buf_bytes) break;
            } else return error.BufferNotFull;
            while (pump.slots[0].filter.availableFeedBytes() != 0) {
                const n = @min(block.len, pump.slots[0].filter.availableFeedBytes());
                try t.expectEqual(n, try pump.feedRaw(pump.slots[0].conn_id, block[0..n], 2));
            }
        } else if (case == .buffered) {
            for (0..32) |_| {
                if (pump.slots[0].req_len == request.len) break;
                pump.stepPoll(io, &listener, 50, 2);
            } else return error.BodyNotBuffered;
        } else if (case != .empty) {
            pump.stepPoll(io, &listener, 100, 2);
            const interim = "HTTP/1.1 100 Continue\r\n\r\n";
            var reply: [interim.len]u8 = undefined;
            var n: usize = 0;
            const deadline = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
            while (n < reply.len) {
                if (!secure) try client.waitReady(io, true, false, deadline, null);
                const got: isize = if (secure) bio.read(reply[n..]) else @intCast(try client.read(io, reply[n..]));
                if (got <= 0) return error.ReadFailed;
                n += @intCast(got);
            }
            try t.expectEqualStrings(interim, &reply);
            if (secure) try t.expect(bio.write("123456789")) else try client.writeAll(io, "123456789");
            for (0..32) |_| {
                pump.stepPoll(io, &listener, 50, 3);
                driver.advance(pump, &app, io);
                if (app.finishes == 1) break;
            } else return error.NoFinish;
            try t.expectEqualStrings("123456789", &app.buf);
        }
        try t.expectEqual(@intFromBool(!app.blocked), app.finishes);
        if (case == .empty or case == .buffered) {
            try client.writeAll(io, "GET /next HTTP/1.1\r\nHost: localhost\r\n\r\n");
            _ = pump.stepPollWithWake(io, &listener, 10, 4, 0, &.{});
            try t.expect(!pump.slots[0].http1_extra_input);
            try t.expectEqual(request.len, pump.slots[0].req_len);
        }
        if (case == .fin) {
            core_io.poller.shutdownWrite(client.handle());
            _ = pump.stepPollWithWake(io, &listener, 10, 4, 0, &.{});
            driver.slots[0].?.wait = .{ .until_ns = 0 };
            driver.advance(pump, &app, io);
            try t.expectEqual(1, app.polls);
            try t.expect(app.reason == null);
            pump.stepPoll(io, &listener, 100, 5);
            var wire: [512]u8 = undefined;
            try t.expect(std.mem.startsWith(u8, try readClosedResponse(&client, &wire), "HTTP/1.1 204"));
        } else {
            core_io.poller.setResetOnClose(client.handle());
            client.close(io);
            closed = true;
            _ = pump.stepPollWithWake(io, &listener, 250, 4, 0, &.{});
            driver.advance(pump, &app, io);
            driver.advance(pump, &app, io);
            try t.expectEqual(0, driver.active);
            try t.expectEqual(.disconnected, app.reason.?);
            try t.expectEqual(499, app.status.?);
            try t.expectEqual(0, app.polls);
        }
    }
}

fn checkFullUpload(
    comptime secure: bool,
    case: ParkedCase,
    pump: anytype,
    listener: *core_io.os_driver.TcpListener,
    client: *core_io.os_driver.TcpStream,
    bio: anytype,
    closed: *bool,
    driver: anytype,
    app: anytype,
) !void {
    const t = std.testing;
    const io = t.io;
    const ops = @TypeOf(pump.*).io_ops;
    const slot = &pump.slots[0];
    const chunked = case == .short_chunk or case == .exact_chunk;
    if (chunked) {
        // Let framing consume the size line before filling the payload buffer.
        for (0..32) |_| {
            if (slot.req_body_decoder.state == .chunk_data) break;
            pump.stepPoll(io, listener, 50, 2);
            driver.advance(pump, app, io);
        } else return error.NoChunk;
    } else try t.expectEqual(58, slot.req_len);
    try t.expect(driver.slots[0].?.wait != null);
    try t.expect(driver.slots[0].?.ingress_deadline == null);

    var body: [req_buf_bytes]u8 = @splat('x');
    const end = "\r\n0\r\n\r\n";
    const n: usize = if (chunked) body.len else body.len - 58;
    if (case == .exact_chunk) @memcpy(body[n - end.len ..], end);
    // The last byte of this TLS record must stay in the filter until a grant.
    if (case == .filtered) body[n] = 'z';
    const bytes = body[0 .. n + @as(usize, @intFromBool(case == .filtered))];
    if (secure) try t.expect(bio.write(bytes)) else try client.writeAll(io, bytes);
    for (0..32) |_| {
        pump.stepPoll(io, listener, 50, 3);
        driver.advance(pump, app, io);
        if (slot.req_len == req_buf_bytes) break;
    } else return error.BufferNotFull;
    pump.stepPoll(io, listener, 0, 4);
    driver.advance(pump, app, io);
    try t.expect(!slot.peer_read_eof and !slot.req_body_read_queued);
    try t.expectEqual(case != .exact_fixed, ops.wantsHttp1BodyRead(pump, slot));
    try t.expectEqual(1, driver.active);
    try t.expectEqual(0, app.used);

    const queued = case == .queued or case == .rearm;
    if (queued) {
        @memset(body[n..], 'y');
        if (secure) try t.expect(bio.write(body[n..])) else try client.writeAll(io, body[n..]);
        for (0..32) |_| {
            pump.stepPoll(io, listener, 50, 5);
            if (slot.req_body_read_queued) break;
        } else return error.NoQueuedInput;
        // Level-triggered data must disarm the watch, without a receive.
        for (0..3) |_| {
            pump.stepPoll(io, listener, 0, 6);
            driver.advance(pump, app, io);
            try t.expect(slot.req_body_read_queued and !slot.peer_read_eof);
            try t.expect(!ops.wantsHttp1BodyRead(pump, slot));
            try t.expect(core_io.poller.peekNonBlocking(slot.fd) == .bytes);
        }
    }
    if (!secure and case == .short_fixed) {
        client.close(io);
        closed.* = true;
    } else core_io.poller.shutdownWrite(client.handle());

    var received: [req_buf_bytes]u8 = undefined;
    if (case == .rearm) {
        // A single grant frees the head. The queued bytes fill that space
        // exactly, leaving another full buffer and a parked sink before FIN.
        app.destination = received[0..1];
        app.blocked = false;
        driver.slots[0].?.wait = .{ .until_ns = 0 };
        driver.advance(pump, app, io);
        try t.expectEqual(1, app.used);
        try t.expect(driver.slots[0].?.wait != null);
        for (0..32) |_| {
            pump.stepPoll(io, listener, 50, 7);
            if (slot.req_len == req_buf_bytes) break;
        } else return error.NoRefill;
        try t.expect(!slot.req_body_read_queued and !slot.peer_read_eof);
        try t.expect(ops.wantsHttp1BodyRead(pump, slot));
    }
    if (case != .queued and case != .exact_fixed) {
        for (0..32) |_| {
            pump.stepPoll(io, listener, 50, 8);
            if (slot.peer_read_eof) break;
        } else return error.NoPeerEof;
    } else pump.stepPoll(io, listener, 0, 8);
    driver.advance(pump, app, io);
    driver.advance(pump, app, io);
    if (case == .short_fixed or case == .short_chunk or case == .rearm) {
        try t.expectEqual(0, driver.active);
        try t.expectEqual(1, app.aborts);
        try t.expectEqual(.invalid_body, app.reason.?);
        try t.expectEqual(400, app.status.?);
        try t.expectEqual(0, app.finishes);
        return;
    }

    try t.expectEqual(1, driver.active);
    try t.expectEqual(0, app.used);
    if (case == .exact_chunk) try t.expect(slot.req_body_chunks_verified);
    app.destination = &received;
    app.blocked = false;
    driver.slots[0].?.wait = .{ .until_ns = 0 };
    for (0..32) |_| {
        driver.advance(pump, app, io);
        if (app.finishes == 1) break;
        pump.stepPoll(io, listener, 50, 9);
    } else return error.NoFinish;
    const expected = if (case == .exact_chunk) body[0 .. n - end.len] else if (queued) &body else bytes;
    try t.expectEqualSlices(u8, expected, received[0..app.used]);
    driver.slots[0].?.wait = .{ .until_ns = 0 };
    driver.advance(pump, app, io);
    try t.expectEqual(0, driver.active);
    try t.expectEqual(0, app.aborts);
    try t.expectEqual(204, app.status.?);
}
