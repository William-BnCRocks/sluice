//! Loopback TLS 1.3, 304/204 body suppression, large-response streaming,
//! and pump drain tests for `http_server.serve`.

const std = @import("std");
const assert = std.debug.assert;
const builtin = @import("builtin");
const build_options = @import("build_options");
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const pki = @import("pki");
const tls = @import("tls");
const http_server = @import("root.zig");
const serve = @import("serve.zig");
const serve_tls = @import("serve_tls.zig");
const serve_wire = @import("serve_wire.zig");
const TlsBioSession = serve_tls.TlsBioSession;
const writeTlsAll = serve_tls.writeTlsAll;
const computeDeadlineFromTimeoutMs = serve_wire.computeDeadlineFromTimeoutMs;
const waitStreamReady = serve_wire.waitStreamReady;

const c = http_wire.c_cores.c;
const ServeConfig = serve.ServeConfig;
const TlsServeConfig = serve.TlsServeConfig;
const formatHttp1ResponseHead = serve.formatHttp1ResponseHead;
const formatHttp1Response = serve.formatHttp1Response;
const serveHttp1Listener = serve.serveHttp1Listener;
const serveTlsListener = serve.serveTlsListener;
const serveHttpPumpListener = serve.serveHttpPumpListener;
const serveTlsPumpListener = serve.serveTlsPumpListener;

pub const TestBioClient = if (build_options.enable_tls) struct {
    io: std.Io,
    sess: TlsBioSession,

    pub fn init(io: std.Io, stream: *const core_io.os_driver.TcpStream, ssl_ctx: *c.SSL_CTX) !@This() {
        return .{
            .io = io,
            .sess = TlsBioSession.init(stream, .client, @ptrCast(ssl_ctx)) orelse return error.BioPairFailed,
        };
    }

    pub fn deinit(self: *@This()) void {
        self.sess.deinit();
    }

    pub fn connect(self: *@This()) bool {
        const dl = computeDeadlineFromTimeoutMs(self.io, 3_000);
        return self.sess.connectHandshake(self.io, 3_000, 3_000, dl);
    }

    pub fn write(self: *@This(), data: []const u8) bool {
        return writeTlsAll(self.io, &self.sess, data, 3_000, computeDeadlineFromTimeoutMs(self.io, 3_000));
    }

    pub fn read(self: *@This(), buf: []u8) isize {
        if (!self.sess.stream.setNonBlocking()) return -1;
        const dl = computeDeadlineFromTimeoutMs(self.io, 3_000);
        while (true) {
            _ = self.sess.pullAvailableCiphertext() orelse return -1;
            switch (self.sess.pipe.readPlain(buf)) {
                .bytes => |n| return @intCast(n),
                .eof => return 0,
                .want_write => {
                    if (!self.sess.flushNetBio(self.io, 3_000, dl)) return -1;
                    continue;
                },
                .want_read => {
                    const pulled = self.sess.pullAvailableCiphertext() orelse return -1;
                    if (pulled) continue;
                    if (self.sess.peer_eof) return 0;
                    if (self.sess.rx_err) return -1;
                    if (!waitStreamReady(self.io, self.sess.stream, true, false, dl)) return -1;
                    _ = self.sess.pullAvailableCiphertext() orelse return -1;
                    continue;
                },
                .failed => return -1,
            }
        }
    }
} else struct {};

test "formatHttp1ResponseHead and serveHttp1Listener omit Content-Length on 304 and 204 for nonempty representations and suppress HEAD/204/304/1xx bodies" {
    var buf: [512]u8 = undefined;

    // 1. Direct formatter checks: 304 and 204 omit Content-Length: 0, while 200 emits Content-Length.
    const payload = "nonempty static file";
    var resp_200 = http_server.Response{ .status = 200, .body = .{ .slice = payload } };
    _ = resp_200.addHeader("ETag", "\"abc-20\"");
    const head_200 = try formatHttp1ResponseHead(&resp_200, &buf);
    try std.testing.expect(std.mem.indexOf(u8, head_200, "Content-Length: 20\r\n") != null);

    var resp_304 = http_server.Response{ .status = 304 };
    _ = resp_304.addHeader("ETag", "\"abc-20\"");
    const head_304 = try formatHttp1ResponseHead(&resp_304, &buf);
    try std.testing.expect(std.mem.startsWith(u8, head_304, "HTTP/1.1 304 Not Modified\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, head_304, "Content-Length:") == null);
    try std.testing.expect(std.mem.indexOf(u8, head_304, "ETag: \"abc-20\"\r\n") != null);

    // 304 with an empty slice body also omits Content-Length rather than advertising Content-Length: 0.
    const resp_304_empty_slice = http_server.Response{ .status = 304, .body = .{ .slice = "" } };
    const head_304_slice = try formatHttp1ResponseHead(&resp_304_empty_slice, &buf);
    try std.testing.expect(std.mem.indexOf(u8, head_304_slice, "Content-Length:") == null);

    // 304 with a positive slice or explicit Content-Length header preserves the representation Content-Length
    // in the head while formatHttp1Response omits the body bytes.
    const resp_304_rep_slice = http_server.Response{ .status = 304, .body = .{ .slice = payload } };
    const wire_304_rep = try formatHttp1Response(&resp_304_rep_slice, &buf);
    try std.testing.expect(std.mem.indexOf(u8, wire_304_rep, "Content-Length: 20\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, wire_304_rep, "\r\n\r\n"));

    var resp_304_explicit_cl = http_server.Response{ .status = 304 };
    resp_304_explicit_cl.headers[0] = .{ .name = "Content-Length", .value = "42" };
    resp_304_explicit_cl.header_count = 1;
    const head_304_explicit = try formatHttp1ResponseHead(&resp_304_explicit_cl, &buf);
    try std.testing.expect(std.mem.indexOf(u8, head_304_explicit, "Content-Length: 42\r\n") != null);

    // 204 No Content omits Content-Length and Transfer-Encoding even with a nonempty slice or direct headers.
    var resp_204 = http_server.Response{ .status = 204, .body = .{ .slice = "discarded" } };
    resp_204.headers[0] = .{ .name = "Content-Length", .value = "9" };
    resp_204.headers[1] = .{ .name = "Transfer-Encoding", .value = "chunked" };
    resp_204.header_count = 2;
    const wire_204 = try formatHttp1Response(&resp_204, &buf);
    try std.testing.expect(std.mem.startsWith(u8, wire_204, "HTTP/1.1 204 No Content\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, wire_204, "Content-Length:") == null);
    try std.testing.expect(std.mem.indexOf(u8, wire_204, "Transfer-Encoding:") == null);
    try std.testing.expect(std.mem.endsWith(u8, wire_204, "\r\n\r\n"));

    // 2. Live loopback 200 -> 304 conditional GET, HEAD body suppression, and 1xx coercion regression.
    if (comptime builtin.os.tag != .windows) {
        const io = std.testing.io;
        const StaticCondApp = http_server.Server(.{
            .routes = &.{
                .{
                    .method = .GET,
                    .path = "/asset.txt",
                    .handler = struct {
                        fn handle(ctx: *const http_server.RequestContext) http_server.Response {
                            const body = "nonempty static file";
                            const etag = "\"v1-20\"";
                            if (ctx.header("If-None-Match")) |inm| {
                                if (std.mem.eql(u8, inm, etag)) {
                                    var r304 = http_server.Response{ .status = 304 };
                                    _ = r304.addHeader("ETag", etag);
                                    return r304;
                                }
                            }
                            var r200 = http_server.Response{ .status = 200, .body = .{ .slice = body } };
                            _ = r200.addHeader("ETag", etag);
                            return r200;
                        }
                    }.handle,
                },
                .{
                    .method = .HEAD,
                    .path = "/asset.txt",
                    .handler = struct {
                        fn handle(_: *const http_server.RequestContext) http_server.Response {
                            var r200 = http_server.Response{ .status = 200, .body = .{ .slice = "nonempty static file" } };
                            _ = r200.addHeader("ETag", "\"v1-20\"");
                            return r200;
                        }
                    }.handle,
                },
                .{
                    .method = .GET,
                    .path = "/interim",
                    .handler = struct {
                        fn handle(_: *const http_server.RequestContext) http_server.Response {
                            return .{ .status = 103 };
                        }
                    }.handle,
                },
            },
        });
        var app = StaticCondApp{};
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);

        const srv = try std.Thread.spawn(.{}, struct {
            fn run(l: *core_io.os_driver.TcpListener, a: *StaticCondApp, t_io: std.Io) void {
                _ = serveHttp1Listener(t_io, StaticCondApp, a, null, l, .{ .max_requests = 4 }) catch {};
            }
        }.run, .{ &listener, &app, io });
        defer {
            app.beginDrain();
            srv.join();
        }

        // First request: 200 OK with Content-Length: 20 and full body.
        {
            var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
            defer cli.close(io);
            cli.setTimeouts(2_000, 2_000);
            try cli.writeAll(io, "GET /asset.txt HTTP/1.1\r\nHost: localhost\r\n\r\n");
            var rx: [512]u8 = undefined;
            var total: usize = 0;
            while (total < rx.len) {
                const n = cli.read(io, rx[total..]) catch break;
                if (n == 0) break;
                total += n;
            }
            const resp = rx[0..total];
            try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
            try std.testing.expect(std.mem.indexOf(u8, resp, "Content-Length: 20\r\n") != null);
            try std.testing.expect(std.mem.endsWith(u8, resp, "\r\n\r\nnonempty static file"));
        }

        // Second request: conditional GET -> 304 Not Modified without Content-Length and empty body.
        {
            var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
            defer cli.close(io);
            cli.setTimeouts(2_000, 2_000);
            try cli.writeAll(io, "GET /asset.txt HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: \"v1-20\"\r\n\r\n");
            var rx: [512]u8 = undefined;
            var total: usize = 0;
            while (total < rx.len) {
                const n = cli.read(io, rx[total..]) catch break;
                if (n == 0) break;
                total += n;
            }
            const resp = rx[0..total];
            try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 304 Not Modified\r\n"));
            try std.testing.expect(std.mem.indexOf(u8, resp, "Content-Length:") == null);
            try std.testing.expect(std.mem.indexOf(u8, resp, "ETag: \"v1-20\"\r\n") != null);
            try std.testing.expect(std.mem.endsWith(u8, resp, "\r\n\r\n"));
        }

        // Third request: HEAD /asset.txt preserves Content-Length: 20 and omits body payload.
        {
            var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
            defer cli.close(io);
            cli.setTimeouts(2_000, 2_000);
            try cli.writeAll(io, "HEAD /asset.txt HTTP/1.1\r\nHost: localhost\r\n\r\n");
            var rx: [512]u8 = undefined;
            var total: usize = 0;
            while (total < rx.len) {
                const n = cli.read(io, rx[total..]) catch break;
                if (n == 0) break;
                total += n;
            }
            const resp = rx[0..total];
            try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
            try std.testing.expect(std.mem.indexOf(u8, resp, "Content-Length: 20\r\n") != null);
            try std.testing.expect(std.mem.endsWith(u8, resp, "\r\n\r\n"));
        }

        // Fourth request: handler returning 1xx in a single-response terminal send path is coerced to 500.
        {
            var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
            defer cli.close(io);
            cli.setTimeouts(2_000, 2_000);
            try cli.writeAll(io, "GET /interim HTTP/1.1\r\nHost: localhost\r\n\r\n");
            var rx: [512]u8 = undefined;
            var total: usize = 0;
            while (total < rx.len) {
                const n = cli.read(io, rx[total..]) catch break;
                if (n == 0) break;
                total += n;
            }
            const resp = rx[0..total];
            try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 500 Internal Server Error\r\n"));
        }
    }
}

test "serveHttp1Listener and serveTlsListener stream 160 KiB slice responses larger than the default 64 KiB write buffer to slow readers and enforce write timeouts" {
    if (comptime builtin.os.tag == .windows) return;
    const io = std.testing.io;
    const large_len: usize = 160 * 1024; // 163,840 bytes (> 144 KiB and > 64 KiB default write_buf)

    const LargeSliceApp = http_server.Server(.{
        .routes = &[_]http_server.RouteDef{
            .{
                .method = .GET,
                .path = "/large-meta",
                .handler = struct {
                    fn handle(ctx: *const http_server.RequestContext) http_server.Response {
                        assert(ctx.scratch.len >= large_len);
                        const out = ctx.scratch[0..large_len];
                        for (out, 0..) |*b, idx| {
                            b.* = 'A' + @as(u8, @intCast((idx *% 31 + 17) % 26));
                        }
                        var resp = http_server.Response{
                            .status = 201,
                            .content_type = "application/json",
                            .body = .{ .slice = out },
                        };
                        _ = resp.addHeader("X-Meta-Version", "7");
                        _ = resp.addHeader("Cache-Control", "no-store");
                        return resp;
                    }
                }.handle,
            },
        },
    });

    // 1. Plain HTTP/1.1 with default 64 KiB write buffer, 192 KiB scratch storage, and a slow reader.
    {
        var app = LargeSliceApp{};
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);

        const scratch_mem = try std.testing.allocator.alloc(u8, 192 * 1024);
        defer std.testing.allocator.free(scratch_mem);
        @memset(scratch_mem, 0);

        const srv = try std.Thread.spawn(.{}, struct {
            fn run(l: *core_io.os_driver.TcpListener, a: *LargeSliceApp, t_io: std.Io, ext_scratch: []u8) void {
                if (comptime builtin.os.tag == .linux) {
                    const sndbuf: c_int = 4096;
                    std.posix.setsockopt(l.handle(), std.posix.SOL.SOCKET, std.posix.SO.SNDBUF, std.mem.asBytes(&sndbuf)) catch {};
                }
                _ = serveHttp1Listener(t_io, LargeSliceApp, a, null, l, .{
                    .max_requests = 1,
                    .external_scratch_buf = ext_scratch,
                    .write_timeout_ms = 2_000,
                    .total_write_timeout_ms = 5_000,
                }) catch {};
            }
        }.run, .{ &listener, &app, io, scratch_mem });

        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        if (comptime builtin.os.tag == .linux) {
            const rcvbuf: c_int = 4096;
            std.posix.setsockopt(cli.handle(), std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, std.mem.asBytes(&rcvbuf)) catch {};
        }
        cli.setTimeouts(3_000, 3_000);
        try cli.writeAll(io, "GET /large-meta HTTP/1.1\r\nHost: localhost\r\n\r\n");

        const rx_buf = try std.testing.allocator.alloc(u8, large_len + 4096);
        defer std.testing.allocator.free(rx_buf);
        var total: usize = 0;
        var reads: usize = 0;
        while (total < rx_buf.len) {
            const chunk_cap = @min(@as(usize, 4096), rx_buf.len - total);
            const n = cli.read(io, rx_buf[total .. total + chunk_cap]) catch break;
            if (n == 0) break;
            total += n;
            reads += 1;
            if (reads <= 6) {
                std.Io.sleep(io, .fromMilliseconds(3), .awake) catch {};
            }
        }
        srv.join();

        const raw_resp = rx_buf[0..total];
        const parsed = try http_wire.parseHttp1ResponseHead(raw_resp[0..@min(raw_resp.len, http_wire.header_bytes_max)]);
        try std.testing.expectEqual(@as(u16, 201), parsed.status);
        try std.testing.expectEqual(@as(?u64, large_len), parsed.content_length);
        try std.testing.expectEqualStrings("application/json", parsed.getHeader("Content-Type").?);
        try std.testing.expectEqualStrings("7", parsed.getHeader("X-Meta-Version").?);
        try std.testing.expectEqualStrings("no-store", parsed.getHeader("Cache-Control").?);

        const body = raw_resp[parsed.body_offset..];
        try std.testing.expectEqual(large_len, body.len);
        for (body, 0..) |b, idx| {
            const expected: u8 = 'A' + @as(u8, @intCast((idx *% 31 + 17) % 26));
            if (b != expected) return error.TestUnexpectedResult;
        }
        // Verify scratch storage was zeroed only after the response write finished.
        for (scratch_mem[0..64]) |b| {
            try std.testing.expectEqual(@as(u8, 0), b);
        }
    }

    // 2. Stalled reader on a large slice response triggers write timeout within bounded time.
    if (comptime builtin.os.tag == .linux) {
        var app = LargeSliceApp{};
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);

        const scratch_mem = try std.testing.allocator.alloc(u8, 192 * 1024);
        defer std.testing.allocator.free(scratch_mem);

        const srv = try std.Thread.spawn(.{}, struct {
            fn run(l: *core_io.os_driver.TcpListener, a: *LargeSliceApp, t_io: std.Io, ext_scratch: []u8) void {
                _ = serveHttp1Listener(t_io, LargeSliceApp, a, null, l, .{
                    .max_requests = 1,
                    .external_scratch_buf = ext_scratch,
                    .write_timeout_ms = 50,
                    .total_write_timeout_ms = 120,
                }) catch {};
            }
        }.run, .{ &listener, &app, io, scratch_mem });

        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        const rcvbuf: c_int = 2048;
        std.posix.setsockopt(cli.handle(), std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, std.mem.asBytes(&rcvbuf)) catch {};
        const start_ns = std.Io.Clock.awake.now(io).nanoseconds;
        try cli.writeAll(io, "GET /large-meta HTTP/1.1\r\nHost: localhost\r\n\r\n");
        // Do not read from cli; wait for server thread to time out the backpressured 160 KiB write and exit.
        srv.join();
        const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - start_ns, std.time.ns_per_ms);
        try std.testing.expect(elapsed_ms < 2_500);
    }

    // 3. TLS 1.3 (serveTlsListener) with a 160 KiB slice response, default 64 KiB write buffer, and slow reader.
    if (comptime build_options.enable_tls) {
        var app = LargeSliceApp{};
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);

        const scratch_mem = try std.testing.allocator.alloc(u8, 192 * 1024);
        defer std.testing.allocator.free(scratch_mem);

        const srv = try std.Thread.spawn(.{}, struct {
            fn run(l: *core_io.os_driver.TcpListener, a: *LargeSliceApp, t_io: std.Io, ext_scratch: []u8) void {
                _ = serveTlsListener(t_io, LargeSliceApp, a, null, l, .{
                    .serve = .{
                        .max_requests = 1,
                        .external_scratch_buf = ext_scratch,
                        .write_timeout_ms = 2_000,
                        .total_write_timeout_ms = 5_000,
                    },
                }) catch {};
            }
        }.run, .{ &listener, &app, io, scratch_mem });

        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        cli.setTimeouts(3_000, 3_000);

        const method = c.TLS_client_method() orelse return error.TlsInitFailed;
        const ctx = c.SSL_CTX_new(method) orelse return error.TlsInitFailed;
        defer c.SSL_CTX_free(ctx);
        _ = c.SSL_CTX_set_min_proto_version(ctx, c.TLS1_3_VERSION);
        c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_NONE, null);

        var bio_cli = try TestBioClient.init(io, &cli, ctx);
        defer bio_cli.deinit();
        try std.testing.expect(bio_cli.connect());

        const req = "GET /large-meta HTTP/1.1\r\nHost: localhost\r\n\r\n";
        try std.testing.expect(bio_cli.write(req));

        const rx_buf = try std.testing.allocator.alloc(u8, large_len + 4096);
        defer std.testing.allocator.free(rx_buf);
        var total: usize = 0;
        var reads: usize = 0;
        while (total < rx_buf.len) {
            const chunk_cap = @min(@as(usize, 4096), rx_buf.len - total);
            const n = bio_cli.read(rx_buf[total .. total + chunk_cap]);
            if (n <= 0) break;
            total += @intCast(n);
            reads += 1;
            if (reads <= 6) {
                std.Io.sleep(io, .fromMilliseconds(3), .awake) catch {};
            }
        }
        srv.join();

        const raw_resp = rx_buf[0..total];
        const parsed = try http_wire.parseHttp1ResponseHead(raw_resp[0..@min(raw_resp.len, http_wire.header_bytes_max)]);
        try std.testing.expectEqual(@as(u16, 201), parsed.status);
        try std.testing.expectEqual(@as(?u64, large_len), parsed.content_length);
        try std.testing.expectEqualStrings("application/json", parsed.getHeader("Content-Type").?);
        try std.testing.expectEqualStrings("7", parsed.getHeader("X-Meta-Version").?);
        try std.testing.expectEqualStrings("no-store", parsed.getHeader("Cache-Control").?);

        const body = raw_resp[parsed.body_offset..];
        try std.testing.expectEqual(large_len, body.len);
        for (body, 0..) |b, idx| {
            const expected: u8 = 'A' + @as(u8, @intCast((idx *% 31 + 17) % 26));
            if (b != expected) return error.TestUnexpectedResult;
        }
    }
}

// A connected client only proves that the OS queued it. This pump accepts one
// connection per turn. A reply on a later connection gives it a turn to read
// the already queued partial request, even if the server thread started late.
fn waitForPumpTurn(io: std.Io, addr: core_io.Address, tls_ctx: anytype) !void {
    var probe = try core_io.os_driver.TcpStream.connect(io, addr);
    defer probe.close(io);
    probe.setTimeouts(2_000, 2_000);
    const request = "GET /ping HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n";
    const status = "HTTP/1.1 200";
    var reply: [status.len]u8 = undefined;
    var received: usize = 0;
    if (comptime @TypeOf(tls_ctx) == @TypeOf(null)) {
        try probe.writeAll(io, request);
        while (received < reply.len) {
            const n = try probe.read(io, reply[received..]);
            if (n == 0) return error.UnexpectedEof;
            received += n;
        }
    } else {
        var client = try TestBioClient.init(io, &probe, tls_ctx);
        defer client.deinit();
        try std.testing.expect(client.connect());
        try std.testing.expect(client.write(request));
        while (received < reply.len) {
            const n = client.read(reply[received..]);
            if (n <= 0) return error.UnexpectedEof;
            received += @intCast(n);
        }
    }
    try std.testing.expectEqualStrings(status, &reply);
}

test "serveHttpPumpListener and serveTlsPumpListener bound drain past drain_grace_ms and return AcceptFailed when listener becomes invalid" {
    const io = std.testing.io;
    const App = http_server.Server(.{
        .routes = &.{
            .{ .method = .GET, .path = "/ping", .handler = struct {
                fn handle(_: *const http_server.RequestContext) http_server.Response {
                    return .{ .status = 200, .body = .{ .slice = "pong" } };
                }
            }.handle },
        },
    });
    var app = App{};

    // Case 1: Invalid listener with zero active connections returns AcceptFailed immediately.
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);
        var invalid_immediate = listener;
        invalid_immediate.server.socket.handle = core_io.poller.invalid_socket;
        try std.testing.expectError(error.AcceptFailed, serveHttpPumpListener(io, App, &app, null, &invalid_immediate, .{
            .handle_signals = false,
            .drain_grace_ms = 40,
        }));
        if (comptime build_options.enable_tls) {
            try std.testing.expectError(error.AcceptFailed, serveTlsPumpListener(io, App, &app, null, &invalid_immediate, .{
                .serve = .{
                    .handle_signals = false,
                    .drain_grace_ms = 40,
                },
            }));
        }
    }

    // Case 2: Listener invalidated while an in-flight partial request is retained for drain
    // waits up to drain_grace_ms, then exits with error.AcceptFailed instead of hanging until read_timeout_ms.
    if (comptime @import("builtin").os.tag != .windows) {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        const listen_fd = listener.handle();
        var listener_closed_raw = false;
        defer if (!listener_closed_raw) listener.close(io);

        var serve_err: ?anyerror = null;
        const srv = try std.Thread.spawn(.{}, struct {
            fn run(l: *core_io.os_driver.TcpListener, a: *App, server_io: std.Io, out_err: *?anyerror) void {
                serveHttpPumpListener(server_io, App, a, null, l, .{
                    .handle_signals = false,
                    .read_timeout_ms = 5_000,
                    .drain_grace_ms = 60,
                }) catch |err| {
                    out_err.* = err;
                };
            }
        }.run, .{ &listener, &app, io, &serve_err });
        var srv_joined = false;
        defer if (!srv_joined) {
            app.beginDrain();
            srv.join();
        };

        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        cli.setTimeouts(2_000, 2_000);
        try cli.writeAll(io, "GET /ping HTTP/1.1\r\nHost: local");
        try waitForPumpTurn(io, listener.bound_addr, null);

        const start_ns = std.Io.Clock.awake.now(io).nanoseconds;
        core_io.poller.closeSocket(listen_fd);
        listener_closed_raw = true;

        srv.join();
        srv_joined = true;
        const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - start_ns, std.time.ns_per_ms);
        try std.testing.expectEqual(@as(?anyerror, error.AcceptFailed), serve_err);
        try std.testing.expect(elapsed_ms >= 40 and elapsed_ms < 2_000);
    }

    // Case 3: Same bounded drain verification for serveTlsPumpListener when TLS is enabled.
    if (comptime build_options.enable_tls and @import("builtin").os.tag != .windows) {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        const listen_fd = listener.handle();
        var listener_closed_raw = false;
        defer if (!listener_closed_raw) listener.close(io);

        var serve_err: ?anyerror = null;
        const srv = try std.Thread.spawn(.{}, struct {
            fn run(l: *core_io.os_driver.TcpListener, a: *App, server_io: std.Io, out_err: *?anyerror) void {
                serveTlsPumpListener(server_io, App, a, null, l, .{
                    .serve = .{
                        .handle_signals = false,
                        .read_timeout_ms = 5_000,
                        .drain_grace_ms = 60,
                    },
                }) catch |err| {
                    out_err.* = err;
                };
            }
        }.run, .{ &listener, &app, io, &serve_err });
        var srv_joined = false;
        defer if (!srv_joined) {
            app.beginDrain();
            srv.join();
        };

        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        cli.setTimeouts(2_000, 2_000);
        const method = c.TLS_client_method() orelse return error.TlsInitFailed;
        const ctx = c.SSL_CTX_new(method) orelse return error.TlsInitFailed;
        defer c.SSL_CTX_free(ctx);
        _ = c.SSL_CTX_set_min_proto_version(ctx, c.TLS1_3_VERSION);
        c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_NONE, null);
        var bio_cli = try TestBioClient.init(io, &cli, ctx);
        defer bio_cli.deinit();
        try std.testing.expect(bio_cli.connect());
        const partial = "GET /ping HTTP/1.1\r\nHost: local";
        try std.testing.expect(bio_cli.write(partial));
        try waitForPumpTurn(io, listener.bound_addr, ctx);

        const start_ns = std.Io.Clock.awake.now(io).nanoseconds;
        core_io.poller.closeSocket(listen_fd);
        listener_closed_raw = true;

        srv.join();
        srv_joined = true;
        const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - start_ns, std.time.ns_per_ms);
        try std.testing.expectEqual(@as(?anyerror, error.AcceptFailed), serve_err);
        try std.testing.expect(elapsed_ms >= 40 and elapsed_ms < 2_000);
    }
}

test "serveTlsListener prefers hybrid X25519MLKEM768 over classical-first client and rejects unpinned P-384" {
    if (comptime !build_options.enable_tls or builtin.os.tag == .windows) return;
    const io = std.testing.io;

    const App = http_server.Server(.{
        .routes = &.{
            .{ .method = .GET, .path = "/pq", .handler = struct {
                fn handle(_: *const http_server.RequestContext) http_server.Response {
                    return .{ .status = 200, .body = .{ .slice = "pq-ok" } };
                }
            }.handle },
        },
    });
    var app = App{};
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    const srv = try std.Thread.spawn(.{}, struct {
        fn run(l: *core_io.os_driver.TcpListener, a: *App, server_io: std.Io) void {
            serveTlsListener(server_io, App, a, null, l, .{
                .serve = .{
                    .max_requests = 2,
                    .handle_signals = false,
                },
            }) catch {};
        }
    }.run, .{ &listener, &app, io });
    defer srv.join();

    // 1. Unpinned P-384-only client is rejected by serveTlsListener.
    {
        const cli_raw = try tls.ctx.createClientCtx(.{
            .groups = "P-384",
            .verify_peer = false,
            .insecure_skip_verify = true,
        });
        defer tls.ctx.freeCtx(cli_raw);
        const cli_ctx: *c.SSL_CTX = @ptrCast(@alignCast(cli_raw));
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        cli.setTimeouts(2_000, 2_000);
        const ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(ssl);
        try std.testing.expectEqual(@as(c_int, 1), c.SSL_set_fd(ssl, @intCast(cli.handle())));
        try std.testing.expect(c.SSL_connect(ssl) != 1);
    }

    // 2. Classical-first client (X25519:X25519MLKEM768) negotiates hybrid X25519MLKEM768 (0x11EC) via server preference.
    {
        const cli_raw = try tls.ctx.createClientCtx(.{
            .groups = "X25519:X25519MLKEM768",
            .verify_peer = false,
            .insecure_skip_verify = true,
        });
        defer tls.ctx.freeCtx(cli_raw);
        const cli_ctx: *c.SSL_CTX = @ptrCast(@alignCast(cli_raw));
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        cli.setTimeouts(2_000, 2_000);
        const ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(ssl);
        try std.testing.expectEqual(@as(c_int, 1), c.SSL_set_fd(ssl, @intCast(cli.handle())));
        try std.testing.expectEqual(@as(c_int, 1), c.SSL_connect(ssl));
        try std.testing.expectEqual(tls.ctx.hybrid_x25519_mlkem768_id, tls.ctx.negotiatedGroupId(ssl));
        const req = "GET /pq HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        try std.testing.expect(c.SSL_write(ssl, req.ptr, @intCast(req.len)) > 0);
        var buf: [256]u8 = undefined;
        const n = c.SSL_read(ssl, &buf, @intCast(buf.len));
        try std.testing.expect(n > 0);
        try std.testing.expect(std.mem.indexOf(u8, buf[0..@intCast(n)], "pq-ok") != null);
        _ = c.SSL_shutdown(ssl);
    }
}

test "serveTlsListener returns 400 Bad Request when peer sends incomplete request and half-closes TCP without close_notify" {
    if (comptime !build_options.enable_tls or builtin.os.tag == .windows) return;
    const io = std.testing.io;

    const App = http_server.Server(.{
        .routes = &.{
            .{ .method = .POST, .path = "/halfclose", .handler = struct {
                fn handle(_: *const http_server.RequestContext) http_server.Response {
                    return .{ .status = 200, .body = .{ .slice = "ok" } };
                }
            }.handle },
        },
    });
    var app = App{};
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    const srv = try std.Thread.spawn(.{}, struct {
        fn run(l: *core_io.os_driver.TcpListener, a: *App, server_io: std.Io) void {
            serveTlsListener(server_io, App, a, null, l, .{
                .serve = .{
                    .max_requests = 1,
                    .handle_signals = false,
                    .read_timeout_ms = 2_000,
                    .write_timeout_ms = 2_000,
                },
            }) catch {};
        }
    }.run, .{ &listener, &app, io });
    defer srv.join();

    var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    defer cli.close(io);
    cli.setTimeouts(3_000, 3_000);

    const method = c.TLS_client_method() orelse return error.TlsInitFailed;
    const ctx = c.SSL_CTX_new(method) orelse return error.TlsInitFailed;
    defer c.SSL_CTX_free(ctx);
    _ = c.SSL_CTX_set_min_proto_version(ctx, c.TLS1_3_VERSION);
    c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_NONE, null);

    var bio_cli = try TestBioClient.init(io, &cli, ctx);
    defer bio_cli.deinit();
    try std.testing.expect(bio_cli.connect());

    // Send an incomplete HTTP/1.1 request and half-close the TCP write side without TLS close_notify.
    const partial = "POST /halfclose HTTP/1.1\r\nHost: localhost\r\nContent-Length: 32\r\n\r\nabc";
    try std.testing.expect(bio_cli.write(partial));
    try std.testing.expectEqual(std.posix.E.SUCCESS, std.posix.errno(std.posix.system.shutdown(cli.handle(), std.posix.SHUT.WR)));

    var rx: [512]u8 = undefined;
    var total: usize = 0;
    while (total < rx.len) {
        const n = bio_cli.read(rx[total..]);
        if (n <= 0) break;
        total += @intCast(n);
    }
    const resp = rx[0..total];
    try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 400 Bad Request\r\n"));
}
