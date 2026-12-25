//! HTTP/1 connection reuse on pump listeners, over loopback and on a bare pump.

const std = @import("std");
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const http_server = @import("root.zig");
const serve = @import("serve.zig");
const TcpStream = core_io.os_driver.TcpStream;
const TcpListener = core_io.os_driver.TcpListener;
const t = std.testing;

const large_body: [20_000]u8 = @splat('L');

const Chunks = struct {
    left: u32 = 0,
    fail: bool = false,
    released: u32 = 0,

    fn next(ctx: *anyopaque, buf: []u8) anyerror!?u32 {
        const self: *Chunks = @ptrCast(@alignCast(ctx));
        if (self.left == 0) return if (self.fail) error.Broken else null;
        self.left -= 1;
        @memset(buf, 'c');
        return @intCast(buf.len);
    }

    fn release(ctx: *anyopaque) void {
        const self: *Chunks = @ptrCast(@alignCast(ctx));
        self.released += 1;
    }
};

fn handle(ctx: *const http_server.RequestContext) http_server.Response {
    const path = ctx.parsed.path;
    if (std.mem.eql(u8, path, "/large")) return .{ .status = 200, .body = .{ .slice = &large_body } };
    if (std.mem.eql(u8, path, "/none")) return .{ .status = 204 };
    if (std.mem.eql(u8, path, "/bye")) {
        var resp: http_server.Response = .{ .status = 200, .body = .{ .slice = "bye" } };
        _ = resp.addHeader("Connection", "close");
        return resp;
    }
    if (std.mem.eql(u8, path, "/chunks") or std.mem.eql(u8, path, "/broken")) {
        const chunks = ctx.appState(Chunks).?;
        chunks.left = 6;
        chunks.fail = std.mem.eql(u8, path, "/broken");
        return .{ .status = 200, .body = .{ .stream = .{ .ctx = chunks, .nextFn = Chunks.next, .releaseFn = Chunks.release } } };
    }
    const len = @min(ctx.body.len, ctx.scratch.len);
    @memcpy(ctx.scratch[0..len], ctx.body[0..len]);
    return .{ .status = 200, .body = .{ .slice = ctx.scratch[0..len] } };
}

const App = http_server.Server(.{ .routes = &.{
    .{ .method = .GET, .path = "/large", .handler = handle },
    .{ .method = .HEAD, .path = "/large", .handler = handle },
    .{ .method = .GET, .path = "/none", .handler = handle },
    .{ .method = .GET, .path = "/bye", .handler = handle },
    .{ .method = .GET, .path = "/chunks", .handler = handle },
    .{ .method = .GET, .path = "/broken", .handler = handle },
    .{ .method = .GET, .path = "/", .handler = handle },
    .{ .method = .POST, .path = "/", .handler = handle },
} });

pub const Reply = struct {
    status: u16,
    keep_alive: bool,
    body: []const u8,
};

/// Reads exactly one response and fails if the server sent more or closed early.
pub fn readReply(client: *TcpStream, head_request: bool, buf: []u8) !Reply {
    var len: usize = 0;
    while (std.mem.indexOf(u8, buf[0..len], "\r\n\r\n") == null) len += try readSome(client, buf[len..]);
    const parsed = try http_wire.parseHttp1ResponseHead(buf[0..len]);
    const keep_alive = http_wire.connectionPersists(parsed.http_minor, parsed.headers[0..parsed.header_count]);
    const body = buf[parsed.body_offset..];
    var got = len - parsed.body_offset;
    if (parsed.chunked and !head_request) {
        var decoder: http_wire.ChunkedDecoder = .{};
        var used: usize = 0;
        var written: usize = 0;
        while (true) {
            var plain: [4096]u8 = undefined;
            const step = try decoder.feed(body[used..got], &plain);
            used += step.consumed;
            // The payload never outgrows its framing, so it fits before the unread input.
            @memcpy(body[written..][0..step.written], plain[0..step.written]);
            written += step.written;
            if (step.done) break;
            if (used == got) got += try readSome(client, body[got..]);
        }
        try t.expectEqual(used, got);
        return .{ .status = parsed.status, .keep_alive = keep_alive, .body = body[0..written] };
    }
    const expected: usize = if (head_request or http_wire.isBodylessStatus(parsed.status)) 0 else @intCast(parsed.content_length.?);
    while (got < expected) got += try readSome(client, body[got..]);
    try t.expectEqual(expected, got);
    return .{ .status = parsed.status, .keep_alive = keep_alive, .body = body[0..got] };
}

fn readSome(client: *TcpStream, buf: []u8) !usize {
    if (buf.len == 0) return error.ReplyTooLong;
    const n = try client.read(t.io, buf);
    if (n == 0) return error.UnexpectedEof;
    return n;
}

/// The server closed the connection, with FIN or with RST for input it never read.
pub fn expectClosed(client: *TcpStream) !void {
    var byte: [1]u8 = undefined;
    try t.expectEqual(0, client.read(t.io, &byte) catch 0);
}

const Fixture = struct {
    app: App = .{},
    chunks: Chunks = .{},
    listener: TcpListener,
    thread: std.Thread = undefined,

    fn start(self: *Fixture, cfg: serve.ServeConfig) !void {
        self.* = .{ .listener = try .bind(t.io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 64) };
        errdefer self.listener.close(t.io);
        self.thread = try .spawn(.{}, run, .{ self, cfg });
    }

    fn run(self: *Fixture, cfg: serve.ServeConfig) void {
        serve.serveHttpPumpListener(t.io, App, &self.app, &self.chunks, &self.listener, cfg) catch |err| std.debug.panic("listener failed: {t}", .{err});
    }

    fn stop(self: *Fixture) void {
        self.app.beginDrain();
        self.thread.join();
        self.listener.close(t.io);
    }

    fn connect(self: *Fixture) !TcpStream {
        var client = try TcpStream.connect(t.io, self.listener.bound_addr);
        client.setTimeouts(5000, 5000);
        return client;
    }
};

test "serveHttpPumpListener answers sequential requests on one connection" {
    var fixture: Fixture = undefined;
    try fixture.start(.{ .drain_grace_ms = 500 });
    defer fixture.stop();
    var buf: [32 * 1024]u8 = undefined;

    var client = try fixture.connect();
    defer client.close(t.io);
    const Step = struct { request: []const u8, status: u16 = 200, body: []const u8 = "", head: bool = false };
    const chunk_body: [6 * 4096]u8 = @splat('c');
    for (0..3) |_| {
        for ([_]Step{
            .{ .request = "GET / HTTP/1.1\r\nHost: x\r\n\r\n" },
            .{ .request = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello", .body = "hello" },
            .{ .request = "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n", .body = "abcde" },
            .{ .request = "GET /large HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n", .body = &large_body },
            .{ .request = "HEAD /large HTTP/1.1\r\nHost: x\r\n\r\n", .head = true },
            .{ .request = "GET /none HTTP/1.1\r\nHost: x\r\n\r\n", .status = 204 },
            .{ .request = "GET /chunks HTTP/1.1\r\nHost: x\r\n\r\n", .body = &chunk_body },
            .{ .request = "GET /missing HTTP/1.1\r\nHost: x\r\n\r\n", .status = 404, .body = "not found" },
            .{ .request = "GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n" },
        }) |step| {
            try client.writeAll(t.io, step.request);
            const reply = try readReply(&client, step.head, &buf);
            try t.expectEqual(step.status, reply.status);
            if (step.status != 404) try t.expectEqualStrings(step.body, reply.body);
            try t.expect(reply.keep_alive);
        }
    }
    try t.expectEqual(3, fixture.chunks.released);

    try client.writeAll(t.io, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    try t.expect(!(try readReply(&client, false, &buf)).keep_alive);
    try expectClosed(&client);
}

test "serveHttpPumpListener closes when the client, the application or an error asks for it" {
    var fixture: Fixture = undefined;
    try fixture.start(.{ .drain_grace_ms = 500 });
    defer fixture.stop();
    var buf: [32 * 1024]u8 = undefined;

    const Case = struct { request: []const u8, status: u16 = 200 };
    for ([_]Case{
        .{ .request = "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n" },
        .{ .request = "GET / HTTP/1.1\r\nHost: x\r\nConnection: keep-alive, close\r\n\r\n" },
        .{ .request = "GET / HTTP/1.0\r\n\r\n" },
        // HTTP/1.0 has no chunked framing to end the body with.
        .{ .request = "GET /chunks HTTP/1.0\r\nConnection: keep-alive\r\n\r\n" },
        .{ .request = "GET /bye HTTP/1.1\r\nHost: x\r\n\r\n" },
        .{ .request = "GET / HTTP/1.1\r\nHost: x\r\nX Bad: 1\r\n\r\n", .status = 400 },
        .{ .request = "GET / HTTP/1.2\r\nHost: x\r\n\r\n", .status = 400 },
        .{ .request = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1000000\r\n\r\n", .status = 413 },
    }) |case| {
        for ([_]bool{ false, true }) |reused| {
            var client = try fixture.connect();
            defer client.close(t.io);
            if (reused) {
                try client.writeAll(t.io, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
                try t.expect((try readReply(&client, false, &buf)).keep_alive);
            }
            try client.writeAll(t.io, case.request);
            const reply = try readReply(&client, false, &buf);
            try t.expectEqual(case.status, reply.status);
            try t.expect(!reply.keep_alive);
            try expectClosed(&client);
        }
    }

    // A body that fails midway must not be followed by another response.
    var client = try fixture.connect();
    defer client.close(t.io);
    try client.writeAll(t.io, "GET /broken HTTP/1.1\r\nHost: x\r\n\r\n");
    try t.expectError(error.UnexpectedEof, readReply(&client, false, &buf));
}

test "ServeConfig.keep_alive and max_requests end connections after a response" {
    var buf: [1024]u8 = undefined;
    for ([_]serve.ServeConfig{ .{ .keep_alive = false }, .{ .max_requests = 1 } }) |cfg| {
        var fixture: Fixture = undefined;
        try fixture.start(cfg);
        defer fixture.stop();
        var client = try fixture.connect();
        defer client.close(t.io);
        try client.writeAll(t.io, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        try t.expect(!(try readReply(&client, false, &buf)).keep_alive);
        try expectClosed(&client);
    }
}

test "a full listener replaces its longest idle connection" {
    var fixture: Fixture = undefined;
    // Only replacement can free a slot within the client's read timeout.
    try fixture.start(.{ .read_timeout_ms = 60_000, .drain_grace_ms = 500 });
    defer fixture.stop();
    var buf: [1024]u8 = undefined;

    var clients: [33]TcpStream = undefined;
    var opened: usize = 0;
    defer for (clients[0..opened]) |*client| client.close(t.io);
    for (&clients) |*client| {
        client.* = try fixture.connect();
        opened += 1;
        try client.writeAll(t.io, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        try t.expect((try readReply(client, false, &buf)).keep_alive);
    }
    try expectClosed(&clients[0]);
    for (clients[1..]) |*client| {
        try client.writeAll(t.io, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        try t.expect((try readReply(client, false, &buf)).keep_alive);
    }
}

test "a pump without keep-alive or with unread input closes after the response" {
    const Pump = http_server.stream_pump.HttpPump(2, 8);
    const pump = try t.allocator.create(Pump);
    defer t.allocator.destroy(pump);
    const get = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    for ([_]struct { enabled: bool, input: []const u8 }{
        .{ .enabled = false, .input = get },
        .{ .enabled = true, .input = get ++ get },
    }) |case| {
        try pump.initInPlace(t.io, .{});
        defer pump.deinit();
        pump.setHttp1KeepAlive(case.enabled);
        const cid = try pump.openConn(0);
        _ = try pump.feedRaw(cid, case.input, 0);
        try t.expect(pump.pollEvent().? == .connected);
        const ev = pump.pollEvent().?.http_request;
        try t.expect(!pump.canKeepAliveHttp1(ev.conn_id));
        if (case.enabled) try t.expectError(error.InvalidStreamState, pump.respondRawKeepAlive(cid, "HTTP/1.1 204 No Content\r\n\r\n"));
        try pump.respondStream(cid, 0, &.{ .status = 200, .body = .{ .slice = "one" } });
        var out: [512]u8 = undefined;
        const n = pump.drainRaw(cid, &out);
        try t.expect(std.mem.indexOf(u8, out[0..n], "\r\nConnection: close\r\n") != null);
        try t.expect(std.mem.endsWith(u8, out[0..n], "\r\n\r\none"));
        try t.expectEqual(0, pump.activeCount());
    }
}
