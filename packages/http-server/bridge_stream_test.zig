//! Keep-alive and streamed exchanges of `BlockingBridge`, over loopback with real workers.

const std = @import("std");
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const bb = @import("blocking_bridge.zig");
const bridge_stream = @import("bridge_stream.zig");
const keep_alive_test = @import("keep_alive_test.zig");
const TcpStream = core_io.os_driver.TcpStream;
const TcpListener = core_io.os_driver.TcpListener;
const readReply = keep_alive_test.readReply;
const expectClosed = keep_alive_test.expectClosed;
const t = std.testing;

const window = 16 * 1024;
const Bridge = bb.BlockingBridge(.{
    .max_conns = 4,
    .max_events = 16,
    .max_slots = 2,
    .max_workers = 2,
    .max_req_body_bytes = window,
    .max_resp_bytes = window,
});

fn classify(_: ?*anyopaque, parsed: *const http_wire.ParsedRequest) bb.RouteClass {
    if (std.mem.eql(u8, parsed.path, "/livez")) return .inline_fast;
    if (std.mem.eql(u8, parsed.path, "/buffered") or std.mem.eql(u8, parsed.path, "/legacy")) return .offload;
    return .stream;
}

fn inlineHandler(_: ?*anyopaque, parsed: *const http_wire.ParsedRequest, is_draining: bool, out: []u8) []const u8 {
    return out[0..bb.formatWireResponseKeepAlive(out, parsed.wantsKeepAlive() and !is_draining, 200, "text/plain", "ok")];
}

fn worker(_: ?*anyopaque, req: *const bb.RequestView, out: []u8) usize {
    if (std.mem.eql(u8, req.parsed.path, "/legacy")) return bb.formatWireResponse(out, 200, "text/plain", req.body);
    return req.formatResponse(out, 200, "text/plain", req.body);
}

/// The byte at `offset` of every large test body. Not periodic in any buffer size used here.
fn pattern(offset: u64) u8 {
    return @truncate(offset *% 31 +% (offset >> 8) *% 7 +% (offset >> 16));
}

fn fillPattern(offset: u64, buf: []u8) void {
    for (buf, 0..) |*b, i| b.* = pattern(offset + i);
}

fn checkPattern(offset: u64, bytes: []const u8) !void {
    for (bytes, 0..) |b, i| if (b != pattern(offset + i)) return error.CorruptBody;
}

/// Records how the last failing exchange ended.
const State = struct {
    outcome: std.atomic.Value(u32) = .init(0),

    const disconnected = 1;
    const other = 2;
};

fn streamHandler(ctx: ?*anyopaque, ex: *bb.StreamExchange) anyerror!void {
    const path = ex.parsed.path;
    var buf: [1000]u8 = undefined;
    if (std.mem.eql(u8, path, "/upload")) {
        var total: u64 = 0;
        while (true) {
            const n = try ex.read(&buf);
            if (n == 0) break;
            try checkPattern(total, buf[0..n]);
            total += n;
        }
        const text = try std.fmt.bufPrint(&buf, "{d}", .{total});
        try ex.respond(.{ .status = 201, .content_length = text.len });
        return ex.write(text);
    }
    if (std.mem.startsWith(u8, path, "/download/")) {
        // /download/<size> declares its length and /download/chunked/<size> does not.
        const sized = std.mem.startsWith(u8, path, "/download/chunked/");
        const size = try std.fmt.parseInt(u64, path[if (sized) "/download/chunked/".len else "/download/".len..], 10);
        try ex.respond(.{ .content_length = if (sized) null else size });
        var sent: u64 = 0;
        while (sent < size) {
            const n: usize = @intCast(@min(buf.len, size - sent));
            fillPattern(sent, buf[0..n]);
            ex.write(buf[0..n]) catch |err| {
                const state: *State = @ptrCast(@alignCast(ctx.?));
                state.outcome.store(if (err == error.Disconnected) State.disconnected else State.other, .release);
                return err;
            };
            sent += n;
        }
        return;
    }
    if (std.mem.eql(u8, path, "/refuse")) {
        return ex.respond(.{ .status = 415, .content_length = 0 });
    }
    if (std.mem.startsWith(u8, path, "/linger/")) {
        const body = path["/linger/".len..];
        try ex.respond(.{ .content_length = body.len });
        try ex.write(body);
        return ex.io.sleep(.fromMilliseconds(30), .awake);
    }
    if (std.mem.startsWith(u8, path, "/fail/")) {
        const body = path["/fail/".len..];
        try ex.respond(.{ .content_length = body.len });
        try ex.write(body);
        // Time for the reactor to send what it has.
        try ex.io.sleep(.fromMilliseconds(30), .awake);
        return error.Late;
    }
    if (std.mem.eql(u8, path, "/short")) {
        try ex.respond(.{ .content_length = 10 });
        return ex.write("half");
    }
    if (std.mem.eql(u8, path, "/order")) {
        try t.expectError(error.OutOfOrder, ex.write("early"));
        try t.expectError(error.InvalidHeader, ex.respond(.{ .headers = &.{.{ .name = "X", .value = "a\r\nb: c" }} }));
        try ex.respond(.{ .headers = &.{.{ .name = "X-Kind", .value = "order" }}, .content_length = 2 });
        try t.expectError(error.OutOfOrder, ex.respond(.{}));
        try t.expectError(error.OutOfOrder, ex.read(&buf));
        try t.expectError(error.BodyOverrun, ex.write("abc"));
        return ex.write("ab");
    }
    return error.NoSuchPath;
}

const Fixture = struct {
    state: State = .{},
    bridge: *Bridge,
    listener: TcpListener,
    thread: std.Thread = undefined,

    fn start(self: *Fixture, cfg: bb.BridgeConfig) !void {
        self.* = .{
            .bridge = try t.allocator.create(Bridge),
            .listener = undefined,
        };
        errdefer t.allocator.destroy(self.bridge);
        self.bridge.initInPlace(cfg, classify, inlineHandler, worker, &self.state);
        self.bridge.setStreamHandler(streamHandler);
        self.listener = try .bind(t.io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
        errdefer self.listener.close(t.io);
        self.thread = try .spawn(.{}, run, .{self});
    }

    fn run(self: *Fixture) void {
        self.bridge.serveListener(t.io, &self.listener) catch |err| std.debug.panic("bridge failed: {t}", .{err});
    }

    fn stop(self: *Fixture) void {
        self.bridge.signalStop(t.io);
        self.thread.join();
        self.listener.close(t.io);
        t.allocator.destroy(self.bridge);
    }

    fn connect(self: *Fixture) !TcpStream {
        var client = try TcpStream.connect(t.io, self.listener.bound_addr);
        client.setTimeouts(10_000, 10_000);
        return client;
    }
};

fn sendPattern(client: *TcpStream, size: u64, chunked: bool) !void {
    var buf: [8192]u8 = undefined;
    var sent: u64 = 0;
    while (sent < size) {
        const n: usize = @intCast(@min(buf.len, size - sent));
        if (chunked) {
            var line: [16]u8 = undefined;
            try client.writeAll(t.io, try std.fmt.bufPrint(&line, "{x}\r\n", .{n}));
        }
        fillPattern(sent, buf[0..n]);
        try client.writeAll(t.io, buf[0..n]);
        if (chunked) try client.writeAll(t.io, "\r\n");
        sent += n;
    }
    if (chunked) try client.writeAll(t.io, "0\r\n\r\n");
}

/// Reads and checks a body of `size` pattern bytes without storing it.
fn receivePattern(client: *TcpStream, size: u64, chunked: bool) !http_wire.ParsedResponse {
    var head_buf: [512]u8 = undefined;
    var len: usize = 0;
    // One byte at a time, so that no body byte is taken.
    while (!std.mem.endsWith(u8, head_buf[0..len], "\r\n\r\n")) {
        if (try client.read(t.io, head_buf[len..][0..1]) == 0) return error.UnexpectedEof;
        len += 1;
    }
    const parsed = try http_wire.parseHttp1ResponseHead(head_buf[0..len]);
    try t.expectEqual(chunked, parsed.chunked);
    var decoder: http_wire.ChunkedDecoder = .{};
    var raw: [8192]u8 = undefined;
    var plain: [8192]u8 = undefined;
    var got: u64 = 0;
    while (if (chunked) !decoder.isDone() else got < size) {
        const n = try client.read(t.io, &raw);
        if (n == 0) return error.UnexpectedEof;
        if (!chunked) {
            try checkPattern(got, raw[0..n]);
            got += n;
            continue;
        }
        var used: usize = 0;
        while (used < n) {
            const step = try decoder.feed(raw[used..n], &plain);
            used += step.consumed;
            try checkPattern(got, plain[0..step.written]);
            got += step.written;
            if (step.done) try t.expectEqual(n, used);
        }
    }
    try t.expectEqual(size, got);
    return parsed;
}

test "BlockingBridge streams uploads and downloads far larger than its memory on one connection" {
    const size = 6 * 1024 * 1024 + 123;
    // Everything the bridge and its pump can hold, for every connection and slot.
    try t.expect(@sizeOf(Bridge) + @sizeOf(Bridge.PumpType) < size / 4);

    var fixture: Fixture = undefined;
    try fixture.start(.{});
    defer fixture.stop();
    var client = try fixture.connect();
    defer client.close(t.io);
    var buf: [1024]u8 = undefined;
    for ([_]bool{ false, true }) |chunked| {
        const framing = if (chunked) "Transfer-Encoding: chunked" else std.fmt.comptimePrint("Content-Length: {d}", .{size});
        try client.writeAll(t.io, try std.fmt.bufPrint(&buf, "POST /upload HTTP/1.1\r\nHost: x\r\n{s}\r\n\r\n", .{framing}));
        try sendPattern(&client, size, chunked);
        const reply = try readReply(&client, false, &buf);
        try t.expectEqual(201, reply.status);
        try t.expectEqualStrings(std.fmt.comptimePrint("{d}", .{size}), reply.body);
        try t.expect(reply.keep_alive);

        const prefix = if (chunked) "chunked/" else "";
        try client.writeAll(t.io, try std.fmt.bufPrint(&buf, "GET /download/{s}{d} HTTP/1.1\r\nHost: x\r\n\r\n", .{ prefix, size }));
        const head = try receivePattern(&client, size, chunked);
        try t.expectEqualStrings("keep-alive", head.getHeader("Connection").?);
    }
    // The connection is still in step after four bodies.
    try client.writeAll(t.io, "GET /livez HTTP/1.1\r\nHost: x\r\n\r\n");
    try t.expectEqualStrings("ok", (try readReply(&client, false, &buf)).body);
}

test "BlockingBridge keeps connections open for buffered, inline and streamed routes" {
    var fixture: Fixture = undefined;
    try fixture.start(.{});
    defer fixture.stop();
    var buf: [32 * 1024]u8 = undefined;

    const Step = struct { request: []const u8, status: u16 = 200, body: []const u8 = "", head: bool = false, keep_alive: bool = true };
    {
        var client = try fixture.connect();
        defer client.close(t.io);
        for (0..3) |_| {
            for ([_]Step{
                .{ .request = "GET /livez HTTP/1.1\r\nHost: x\r\n\r\n", .body = "ok" },
                .{ .request = "HEAD /livez HTTP/1.1\r\nHost: x\r\n\r\n", .head = true },
                .{ .request = "POST /buffered HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello", .body = "hello" },
                .{ .request = "POST /buffered HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n", .body = "hi" },
                .{ .request = "HEAD /buffered HTTP/1.1\r\nHost: x\r\n\r\n", .head = true },
                .{ .request = "POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n", .status = 201, .body = "0" },
                .{ .request = "GET /order HTTP/1.1\r\nHost: x\r\n\r\n", .body = "ab" },
                .{ .request = "HEAD /download/70000 HTTP/1.1\r\nHost: x\r\n\r\n", .head = true },
                .{ .request = "GET /livez HTTP/1.0\r\nConnection: keep-alive\r\n\r\n", .body = "ok" },
            }) |step| {
                try client.writeAll(t.io, step.request);
                const reply = try readReply(&client, step.head, &buf);
                try t.expectEqual(step.status, reply.status);
                try t.expectEqualStrings(step.body, reply.body);
                try t.expect(reply.keep_alive);
            }
        }
    }
    for ([_]Step{
        .{ .request = "GET /livez HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", .body = "ok" },
        .{ .request = "GET /buffered HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n" },
        .{ .request = "GET /livez HTTP/1.0\r\n\r\n", .body = "ok" },
        .{ .request = "GET /buffered HTTP/1.0\r\n\r\n" },
        // `formatWireResponse` still means one response per connection.
        .{ .request = "GET /legacy HTTP/1.1\r\nHost: x\r\n\r\n" },
        .{ .request = "GET /order HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", .body = "ab" },
        .{ .request = "GET /order HTTP/1.1\r\nHost: x\r\nBad Name: 1\r\n\r\n", .status = 400, .body = "bad request" },
        .{ .request = "GET /unknown HTTP/1.1\r\nHost: x\r\n\r\n", .status = 500, .body = "internal error" },
        .{ .request = "POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 999999999\r\n\r\n", .status = 413, .body = "payload too large" },
    }) |step| {
        var client = try fixture.connect();
        defer client.close(t.io);
        try client.writeAll(t.io, step.request);
        const reply = try readReply(&client, step.head, &buf);
        try t.expectEqual(step.status, reply.status);
        try t.expectEqualStrings(step.body, reply.body);
        try t.expect(!reply.keep_alive);
        try expectClosed(&client);
    }

    // An HTTP/1.0 client gets a body of unknown length delimited by the end of the connection.
    var client = try fixture.connect();
    defer client.close(t.io);
    try client.writeAll(t.io, "GET /download/chunked/50000 HTTP/1.0\r\nConnection: keep-alive\r\n\r\n");
    const head = try receivePattern(&client, 50_000, false);
    try t.expectEqualStrings("close", head.getHeader("Connection").?);
    try t.expect(head.content_length == null);
    try expectClosed(&client);
}

test "BlockingBridge takes the next request after a stream handler that returns late" {
    var fixture: Fixture = undefined;
    try fixture.start(.{});
    defer fixture.stop();
    var client = try fixture.connect();
    defer client.close(t.io);
    var buf: [1024]u8 = undefined;
    for (0..2) |_| {
        for ([_]struct { target: []const u8, body: []const u8 }{
            .{ .target = "GET /linger/ab", .body = "ab" },
            .{ .target = "GET /linger/a", .body = "a" },
            .{ .target = "GET /linger/", .body = "" },
            .{ .target = "HEAD /linger/ab", .body = "" },
        }) |step| {
            try client.writeAll(t.io, try std.fmt.bufPrint(&buf, "{s} HTTP/1.1\r\nHost: x\r\n\r\n", .{step.target}));
            const reply = try readReply(&client, std.mem.startsWith(u8, step.target, "HEAD"), &buf);
            try t.expectEqualStrings(step.body, reply.body);
            try t.expect(reply.keep_alive);
        }
    }
}

test "BlockingBridge truncates a response whose handler fails after writing all of it" {
    var fixture: Fixture = undefined;
    try fixture.start(.{});
    defer fixture.stop();
    var buf: [1024]u8 = undefined;
    for ([_][]const u8{ "close", "keep-alive" }) |connection| {
        for ([_][]const u8{ "GET /fail/ab", "GET /fail/a", "GET /fail/", "HEAD /fail/ab" }) |target| {
            var client = try fixture.connect();
            defer client.close(t.io);
            try client.writeAll(t.io, try std.fmt.bufPrint(&buf, "{s} HTTP/1.1\r\nHost: x\r\nConnection: {s}\r\n\r\n", .{ target, connection }));
            if (readReply(&client, std.mem.startsWith(u8, target, "HEAD"), &buf)) |_| {
                std.debug.print("whole response: {s}, {s}\n", .{ target, connection });
                return error.TestUnexpectedResult;
            } else |err| try t.expectEqual(error.UnexpectedEof, err);
        }
    }
}

test "BlockingBridge wipes the bytes of a streamed body that exceed its limit" {
    var fixture: Fixture = undefined;
    try fixture.start(.{ .max_stream_body_bytes = 8 });
    defer fixture.stop();
    var client = try fixture.connect();
    defer client.close(t.io);
    var buf: [1024]u8 = undefined;
    try client.writeAll(t.io, "POST /upload HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n");
    var interim: ["HTTP/1.1 100 Continue\r\n\r\n".len]u8 = undefined;
    var got: usize = 0;
    while (got < interim.len) {
        const n = try client.read(t.io, interim[got..]);
        try t.expect(n > 0);
        got += n;
    }
    try client.writeAll(t.io, "20\r\n0123456789abcdef0123456789abcdef\r\n0\r\n\r\n");
    try t.expectEqual(413, (try readReply(&client, false, &buf)).status);
    for (0..500) |_| {
        if (fixture.bridge.activeSlotCount(t.io) == 0) break;
        try t.io.sleep(.fromMilliseconds(10), .awake);
    }
    try t.expectEqual(0, fixture.bridge.activeSlotCount(t.io));
    for (&fixture.bridge.slots) |*slot| try t.expect(std.mem.allEqual(u8, &slot.body_buf, 0));
}

test "BlockingBridge streamed exchanges report bad, oversized and abandoned bodies" {
    var fixture: Fixture = undefined;
    try fixture.start(.{ .max_stream_body_bytes = 40_000 });
    defer fixture.stop();
    var buf: [1024]u8 = undefined;
    const chunked = "POST /upload HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n";
    {
        // `100 Continue` goes out once the handler reads.
        var client = try fixture.connect();
        defer client.close(t.io);
        try client.writeAll(t.io, chunked);
        var interim: ["HTTP/1.1 100 Continue\r\n\r\n".len]u8 = undefined;
        var got: usize = 0;
        while (got < interim.len) {
            const n = try client.read(t.io, interim[got..]);
            try t.expect(n > 0);
            got += n;
        }
        try t.expectEqualStrings("HTTP/1.1 100 Continue\r\n\r\n", &interim);
        try sendPattern(&client, 40_000, true);
        const reply = try readReply(&client, false, &buf);
        try t.expectEqualStrings("40000", reply.body);
        try t.expect(reply.keep_alive);
    }
    {
        // A handler that answers without reading the body refuses it.
        var client = try fixture.connect();
        defer client.close(t.io);
        try client.writeAll(t.io, "POST /refuse HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 30000\r\n\r\n");
        const reply = try readReply(&client, false, &buf);
        try t.expectEqual(415, reply.status);
        try t.expect(!reply.keep_alive);
        try expectClosed(&client);
    }
    for ([_]struct { rest: []const u8, status: u16 }{
        .{ .rest = "zz\r\n", .status = 400 },
        .{ .rest = "9c41\r\n", .status = 413 },
    }) |case| {
        var client = try fixture.connect();
        defer client.close(t.io);
        try client.writeAll(t.io, "POST /upload HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n");
        var interim: ["HTTP/1.1 100 Continue\r\n\r\n".len]u8 = undefined;
        var got: usize = 0;
        while (got < interim.len) got += try client.read(t.io, interim[got..]);
        try client.writeAll(t.io, case.rest);
        if (case.status == 413) {
            var body: [40_001]u8 = undefined;
            fillPattern(0, &body);
            try client.writeAll(t.io, &body);
        }
        const reply = try readReply(&client, false, &buf);
        try t.expectEqual(case.status, reply.status);
        try t.expect(!reply.keep_alive);
        try expectClosed(&client);
    }
    {
        // Fewer bytes than declared must not look like a whole response.
        var client = try fixture.connect();
        defer client.close(t.io);
        try client.writeAll(t.io, "GET /short HTTP/1.1\r\nHost: x\r\n\r\n");
        if (readReply(&client, false, &buf)) |_| return error.TestUnexpectedResult else |_| {}
    }
    {
        // A client that leaves unblocks a worker waiting for room, and its slot is reused.
        var client = try fixture.connect();
        try client.writeAll(t.io, "GET /download/100000000 HTTP/1.1\r\nHost: x\r\n\r\n");
        var first: [1]u8 = undefined;
        _ = try client.read(t.io, &first);
        client.close(t.io);
        for (0..500) |_| {
            if (fixture.bridge.activeSlotCount(t.io) == 0) break;
            try t.io.sleep(.fromMilliseconds(10), .awake);
        }
        try t.expectEqual(0, fixture.bridge.activeSlotCount(t.io));
        try t.expectEqual(State.disconnected, fixture.state.outcome.load(.acquire));
    }
}

test "BlockingBridge ends a streamed exchange at stream_timeout_ns and on stop" {
    const stalled = "POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 30000\r\n\r\n";
    var buf: [1024]u8 = undefined;
    {
        var fixture: Fixture = undefined;
        try fixture.start(.{ .stream_timeout_ns = 100 * std.time.ns_per_ms });
        defer fixture.stop();
        var client = try fixture.connect();
        defer client.close(t.io);
        try client.writeAll(t.io, stalled);
        try t.expectEqual(408, (try readReply(&client, false, &buf)).status);
        try expectClosed(&client);
    }
    // `signalStop` must release a worker blocked on a body that never arrives.
    var fixture: Fixture = undefined;
    try fixture.start(.{ .drain_grace_ms = 0 });
    var client = try fixture.connect();
    defer client.close(t.io);
    defer fixture.stop();
    try client.writeAll(t.io, stalled);
    for (0..500) |_| {
        if (fixture.bridge.slotState(t.io, 0) == .running) break;
        try t.io.sleep(.fromMilliseconds(5), .awake);
    }
    try t.expectEqual(.running, fixture.bridge.slotState(t.io, 0));
}

test "stream_timeout_ns applies until the last response byte is sent" {
    const limit = 1_000_000;
    for ([_][]const u8{ "close", "keep-alive" }) |connection| {
        for ([_]bool{ true, false }) |stalled| {
            const bridge = try t.allocator.create(Bridge);
            defer t.allocator.destroy(bridge);
            bridge.initInPlace(.{ .stream_timeout_ns = limit }, classify, inlineHandler, worker, null);
            bridge.setStreamHandler(streamHandler);
            const pump = try t.allocator.create(Bridge.PumpType);
            defer t.allocator.destroy(pump);
            try pump.initInPlace(t.io, .{});
            defer pump.deinit();
            pump.setHttp1KeepAlive(true);

            const cid = try pump.openConn(0);
            var buf: [1024]u8 = undefined;
            _ = try pump.feedRaw(cid, try std.fmt.bufPrint(&buf, "GET /order HTTP/1.1\r\nHost: x\r\nConnection: {s}\r\n\r\n", .{connection}), 0);
            bridge.stepReactor(t.io, pump, 0);
            bridge.runJob(t.io, bridge.tryPopJob(t.io, 0) orelse return error.MissingJob);
            // The exchange is over, but its response is still in the pump.
            bridge.stepReactor(t.io, pump, 0);
            try t.expectEqual(0, bridge.activeSlotCount(t.io));
            try t.expectEqual(0, pump.tick(limit - 1));
            try t.expectEqual(1, pump.activeCount());
            if (!stalled) while (pump.drainRaw(cid, &buf) != 0) {};
            // A connection that got its response and stays open is no longer limited.
            const open: u32 = if (stalled or std.mem.eql(u8, connection, "close")) 0 else 1;
            _ = pump.tick(limit);
            try t.expectEqual(open, pump.activeCount());
        }
    }
}

test "bridge Ring keeps order across wraps and tracks what it wrote" {
    var buf: [7]u8 = undefined;
    var ring: bridge_stream.Ring = .{ .buf = &buf };
    var in: u8 = 0;
    var out: u8 = 0;
    var total: usize = 0;
    for (0..200) |step| {
        const to = ring.writable();
        const w = @min(to.len, step % 5);
        for (to[0..w]) |*b| {
            b.* = in;
            in +%= 1;
        }
        ring.commit(w);
        total += w;
        const from = ring.readable();
        const r = @min(from.len, (step * 3) % 4);
        for (from[0..r]) |b| {
            try t.expectEqual(out, b);
            out +%= 1;
        }
        ring.consume(r);
        try t.expect(ring.len <= buf.len and ring.high <= buf.len);
    }
    try t.expectEqual(buf.len, ring.high);
    try t.expect(total > 10 * buf.len);
}
