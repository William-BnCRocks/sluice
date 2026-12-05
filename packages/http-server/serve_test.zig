//! Unit and loopback tests for `http_server.serve` HTTP/1.1 framing,
//! chunked request decoding, timeouts, and graceful shutdown.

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
const serve_wire = @import("serve_wire.zig");
const serve_tls_test = @import("serve_tls_test.zig");

const c = http_wire.c_cores.c;
const ServeConfig = serve.ServeConfig;
const TlsServeConfig = serve.TlsServeConfig;
const parseBindAddress = serve.parseBindAddress;
const activeSignalListenerCount = serve.activeSignalListenerCount;
const triggerSignalDrain = serve.triggerSignalDrain;
const formatHttp1ResponseHead = serve.formatHttp1ResponseHead;
const formatHttp1Response = serve.formatHttp1Response;
const resolvePumpRequestTimeoutNs = serve.resolvePumpRequestTimeoutNs;
const serveHttp1Listener = serve.serveHttp1Listener;
const serveTlsListener = serve.serveTlsListener;
const serveHttpPumpListener = serve.serveHttpPumpListener;
const serveTlsPumpListener = serve.serveTlsPumpListener;
const stepChunkedInPlace = serve_wire.stepChunkedInPlace;
const TestBioClient = serve_tls_test.TestBioClient;
const test_spurious_poll_wakeups = &serve.test_spurious_poll_wakeups;

test "parseBindAddress resolves 0.0.0.0, ::, localhost, and dotted-quad IPv4" {
    const any_v4 = try parseBindAddress("0.0.0.0", 8080);
    try std.testing.expectEqual([4]u8{ 0, 0, 0, 0 }, any_v4.ip_v4);
    try std.testing.expectEqual(@as(u16, 8080), any_v4.port);

    const any_v6 = try parseBindAddress("::", 9090);
    try std.testing.expectEqual([4]u8{ 0, 0, 0, 0 }, any_v6.ip_v4);

    const lo = try parseBindAddress("localhost", 3000);
    try std.testing.expectEqual([4]u8{ 127, 0, 0, 1 }, lo.ip_v4);

    const custom = try parseBindAddress("10.20.30.40", 4000);
    try std.testing.expectEqual([4]u8{ 10, 20, 30, 40 }, custom.ip_v4);

    try std.testing.expectError(error.InvalidBindHost, parseBindAddress("999.1.1.1", 80));
}

test "resolvePumpRequestTimeoutNs defaults null to 30s and preserves explicit 0 as disabled" {
    try std.testing.expectEqual(@as(i64, 30_000_000_000), resolvePumpRequestTimeoutNs(null));
    try std.testing.expectEqual(@as(i64, 0), resolvePumpRequestTimeoutNs(0));
    try std.testing.expectEqual(@as(i64, 55_000_000), resolvePumpRequestTimeoutNs(55));
}

test "formatHttp1Response writes status, content-type, custom headers, and rejects CRLF content-type" {
    var resp = http_server.Response{
        .status = 200,
        .body = .{ .slice = "{\"ok\":true}" },
        .content_type = "application/json",
    };
    assert(resp.addHeader("Content-Security-Policy", "default-src 'none'"));

    var out: [512]u8 = undefined;
    const wire = try formatHttp1Response(&resp, &out);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\n" ++
            "Content-Length: 11\r\n" ++
            "Connection: close\r\n" ++
            "Content-Type: application/json\r\n" ++
            "Content-Security-Policy: default-src 'none'\r\n" ++
            "\r\n" ++
            "{\"ok\":true}",
        wire,
    );

    const bad_resp = http_server.Response{
        .status = 200,
        .body = .{ .slice = "x" },
        .content_type = "text/plain\r\nSet-Cookie: pwn=1",
    };
    try std.testing.expectError(error.InvalidHeader, formatHttp1Response(&bad_resp, &out));
}

test "serveHttp1Listener handles live TCP loopback with app_ctx, scratch, CSP, chunked request body, and 413 body cap" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;

    const AppCtx = struct {
        tag: []const u8,
    };

    const surfaceHandler = struct {
        fn handle(ctx: *const http_server.RequestContext) http_server.Response {
            const state = ctx.appState(AppCtx) orelse return .{ .status = 500, .body = .{ .slice = "missing ctx" } };
            const id = ctx.param("id") orelse "none";
            const msg = std.fmt.bufPrint(ctx.scratch, "{s}:{s}:{s}", .{ state.tag, id, ctx.body }) catch {
                return .{ .status = 500, .body = .{ .slice = "scratch overflow" } };
            };
            var resp = http_server.Response{
                .status = 200,
                .body = .{ .slice = msg },
                .content_type = "text/plain",
            };
            assert(resp.addHeader("Content-Security-Policy", "default-src 'none'; connect-src 'none'"));
            return resp;
        }
    }.handle;

    const TestApp = http_server.Server(.{
        .routes = &.{
            .{ .method = .POST, .path = "/surfaces/:id", .handler = surfaceHandler },
        },
    });

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    var app: TestApp = .{};
    var app_ctx = AppCtx{ .tag = "surface" };

    const ServerArgs = struct {
        io: std.Io,
        app: *TestApp,
        app_ctx: *AppCtx,
        listener: *core_io.os_driver.TcpListener,
    };

    const serverFn = struct {
        fn run(args: ServerArgs) void {
            serveHttp1Listener(args.io, TestApp, args.app, args.app_ctx, args.listener, .{
                .max_requests = 4,
                .max_body_bytes = 128,
            }) catch {};
        }
    }.run;

    const srv_thread = try std.Thread.spawn(.{}, serverFn, .{ServerArgs{
        .io = io,
        .app = &app,
        .app_ctx = &app_ctx,
        .listener = &listener,
    }});
    defer srv_thread.join();
    defer app.beginDrain();

    // Request 1: /healthz built-in
    {
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        try cli.writeAll(io, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        var buf: [512]u8 = undefined;
        const n = try cli.read(io, &buf);
        try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "200 OK") != null);
        try std.testing.expect(std.mem.endsWith(u8, buf[0..n], "\r\n\r\nok"));
    }

    // Request 2: POST /surfaces/s42 with body + app_ctx + CSP header
    {
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        try cli.writeAll(io, "POST /surfaces/s42 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\npins");
        var buf: [512]u8 = undefined;
        const n = try cli.read(io, &buf);
        const resp_wire = buf[0..n];
        try std.testing.expect(std.mem.indexOf(u8, resp_wire, "Content-Type: text/plain\r\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp_wire, "Content-Security-Policy: default-src 'none'; connect-src 'none'\r\n") != null);
        try std.testing.expect(std.mem.endsWith(u8, resp_wire, "\r\n\r\nsurface:s42:pins"));
    }

    // Request 3: POST /surfaces/s99 with chunked Transfer-Encoding body
    {
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        try cli.writeAll(io, "POST /surfaces/s99 HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nchun\r\n3\r\nked\r\n0\r\n\r\n");
        var buf: [512]u8 = undefined;
        const n = try cli.read(io, &buf);
        try std.testing.expect(std.mem.endsWith(u8, buf[0..n], "\r\n\r\nsurface:s99:chunked"));
    }

    // Request 4: Oversized Content-Length -> 413 Payload Too Large
    {
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        try cli.writeAll(io, "POST /surfaces/s42 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 99999\r\n\r\nhi");
        var buf: [512]u8 = undefined;
        const n = try cli.read(io, &buf);
        try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "413 Payload Too Large") != null);
    }
}

test "serveHttp1Listener supports BodySource.stream chunked responses and >64 KiB external_read_buf" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;

    const StreamGen = struct {
        step: u8 = 0,
        fn next(ctx_raw: *anyopaque, out: []u8) anyerror!?u32 {
            const self: *@This() = @ptrCast(@alignCast(ctx_raw));
            self.step += 1;
            const part: []const u8 = switch (self.step) {
                1 => "data: chunk-1\n\n",
                2 => "data: [DONE]\n\n",
                else => return null,
            };
            @memcpy(out[0..part.len], part);
            return @intCast(part.len);
        }
    };

    var global_gen = StreamGen{};
    const TestApp = http_server.Server(.{
        .routes = &.{
            .{
                .method = .POST,
                .path = "/big",
                .handler = struct {
                    fn handle(ctx: *const http_server.RequestContext) http_server.Response {
                        const gen_ptr = ctx.appState(StreamGen) orelse return .{ .status = 500 };
                        if (ctx.body.len != 80 * 1024) return .{ .status = 400 };
                        gen_ptr.step = 0;
                        return .{
                            .status = 200,
                            .content_type = "text/event-stream",
                            .body = .{ .stream = .{ .ctx = gen_ptr, .nextFn = StreamGen.next } },
                        };
                    }
                }.handle,
            },
        },
    });

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    var app: TestApp = .{};
    var big_read_buf: [128 * 1024]u8 = undefined;

    const ServerArgs = struct {
        io: std.Io,
        app: *TestApp,
        gen: *StreamGen,
        listener: *core_io.os_driver.TcpListener,
        ext_read: []u8,
    };

    const srv_thread = try std.Thread.spawn(.{}, struct {
        fn run(args: ServerArgs) void {
            serveHttp1Listener(args.io, TestApp, args.app, args.gen, args.listener, .{
                .max_requests = 1,
                .max_body_bytes = 96 * 1024,
                .external_read_buf = args.ext_read,
            }) catch {};
        }
    }.run, .{ServerArgs{
        .io = io,
        .app = &app,
        .gen = &global_gen,
        .listener = &listener,
        .ext_read = &big_read_buf,
    }});
    defer {
        app.beginDrain();
        srv_thread.join();
    }

    var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    defer cli.close(io);
    try cli.writeAll(io, "POST /big HTTP/1.1\r\nHost: localhost\r\nContent-Length: 81920\r\n\r\n");
    const chunk_8k: [8192]u8 = @splat('A');
    for (0..10) |_| {
        try cli.writeAll(io, &chunk_8k);
    }

    var rx_buf: [1024]u8 = undefined;
    var rx_len: usize = 0;
    while (rx_len < rx_buf.len) {
        const n = try cli.read(io, rx_buf[rx_len..]);
        if (n == 0) break;
        rx_len += n;
    }
    const wire = rx_buf[0..rx_len];
    try std.testing.expect(std.mem.indexOf(u8, wire, "Transfer-Encoding: chunked\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "data: chunk-1\n\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "data: [DONE]\n\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, wire, "\r\n0\r\n\r\n"));
}

test "serveHttp1Listener and serveTlsListener exit cleanly on shutdown when readiness disappears before accept" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;

    const TestApp = http_server.Server(.{
        .routes = &.{
            .{
                .method = .GET,
                .path = "/noop",
                .handler = struct {
                    fn handle(_: *const http_server.RequestContext) http_server.Response {
                        return .{ .status = 200, .body = .{ .slice = "ok" } };
                    }
                }.handle,
            },
        },
    });

    // 1. Test serveHttp1Listener when waitListenerReadable reports readiness but no pending
    // connection remains when acceptIfReady() runs (WouldBlock), followed by signal drain.
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);
        var app: TestApp = .{};
        test_spurious_poll_wakeups.store(2, .release);

        const Args = struct {
            io: std.Io,
            app: *TestApp,
            listener: *core_io.os_driver.TcpListener,
        };
        const srv_thread = try std.Thread.spawn(.{}, struct {
            fn run(args: Args) void {
                serveHttp1Listener(args.io, TestApp, args.app, null, args.listener, .{
                    .max_requests = 0,
                    .handle_signals = true,
                }) catch {};
            }
        }.run, .{Args{ .io = io, .app = &app, .listener = &listener }});

        var spins: u32 = 0;
        while ((activeSignalListenerCount() == 0 or test_spurious_poll_wakeups.load(.acquire) > 0) and spins < 5_000_000) : (spins += 1) {
            std.atomic.spinLoopHint();
        }
        triggerSignalDrain();
        app.beginDrain();
        srv_thread.join();
        try std.testing.expectEqual(@as(u32, 0), test_spurious_poll_wakeups.load(.acquire));
        try std.testing.expect(app.draining.load(.acquire));
    }

    // 2. Test serveTlsListener under the exact same disappeared-readiness + signal-drain sequence.
    if (build_options.enable_tls) {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);
        var app: TestApp = .{};
        test_spurious_poll_wakeups.store(2, .release);

        const Args = struct {
            io: std.Io,
            app: *TestApp,
            listener: *core_io.os_driver.TcpListener,
        };
        const srv_thread = try std.Thread.spawn(.{}, struct {
            fn run(args: Args) void {
                serveTlsListener(args.io, TestApp, args.app, null, args.listener, .{
                    .serve = .{
                        .max_requests = 0,
                        .handle_signals = true,
                    },
                }) catch {};
            }
        }.run, .{Args{ .io = io, .app = &app, .listener = &listener }});

        var spins: u32 = 0;
        while ((activeSignalListenerCount() == 0 or test_spurious_poll_wakeups.load(.acquire) > 0) and spins < 5_000_000) : (spins += 1) {
            std.atomic.spinLoopHint();
        }
        triggerSignalDrain();
        app.beginDrain();
        srv_thread.join();
        try std.testing.expectEqual(@as(u32, 0), test_spurious_poll_wakeups.load(.acquire));
        try std.testing.expect(app.draining.load(.acquire));
    }
}

test "serveTlsListener serves TLS 1.3 sandboxedHtml, rejects TLS 1.2 downgrade, and enforces 413" {
    if (builtin.os.tag == .windows or !build_options.enable_tls) return;
    const io = std.testing.io;

    const AppCtx = struct {
        label: []const u8,
    };

    const pageHandler = struct {
        fn handle(ctx: *const http_server.RequestContext) http_server.Response {
            const st = ctx.appState(AppCtx) orelse return .{ .status = 500, .body = .{ .slice = "missing" } };
            const html = std.fmt.bufPrint(ctx.scratch, "<h1>{s}</h1>", .{st.label}) catch {
                return .{ .status = 500, .body = .{ .slice = "overflow" } };
            };
            return http_server.Response.sandboxedHtml(html, "default-src 'none'") catch .{ .status = 500, .body = .{ .slice = "hdr" } };
        }
    }.handle;

    const TestApp = http_server.Server(.{
        .routes = &.{
            .{ .method = .GET, .path = "/page", .handler = pageHandler },
        },
    });

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    var app: TestApp = .{};
    var app_ctx = AppCtx{ .label = "tls13-ok" };

    const ServerArgs = struct {
        io: std.Io,
        app: *TestApp,
        app_ctx: *AppCtx,
        listener: *core_io.os_driver.TcpListener,
    };

    const serverFn = struct {
        fn run(args: ServerArgs) void {
            serveTlsListener(args.io, TestApp, args.app, args.app_ctx, args.listener, .{
                .serve = .{
                    .max_requests = 3,
                    .max_body_bytes = 64,
                },
            }) catch {};
        }
    }.run;

    const srv_thread = try std.Thread.spawn(.{}, serverFn, .{ServerArgs{
        .io = io,
        .app = &app,
        .app_ctx = &app_ctx,
        .listener = &listener,
    }});
    defer srv_thread.join();
    defer app.beginDrain();

    // 1. TLS 1.3 request succeeds and returns sandboxedHtml headers.
    {
        const ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
        defer c.SSL_CTX_free(ctx);
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        const ssl = c.SSL_new(ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(ssl);
        var bio_cli = try TestBioClient.init(io, &cli, ssl);
        defer bio_cli.deinit();
        try std.testing.expect(bio_cli.connect());
        const req = "GET /page HTTP/1.1\r\nHost: localhost\r\n\r\n";
        try std.testing.expect(bio_cli.write(req));
        var buf: [1024]u8 = undefined;
        const n = bio_cli.read(&buf);
        try std.testing.expect(n > 0);
        const resp_wire = buf[0..@intCast(n)];
        try std.testing.expect(std.mem.indexOf(u8, resp_wire, "200 OK") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp_wire, "X-Content-Type-Options: nosniff\r\n") != null);
        try std.testing.expect(std.mem.endsWith(u8, resp_wire, "\r\n\r\n<h1>tls13-ok</h1>"));
    }

    // 2. TLS 1.2 downgrade attempt is rejected.
    {
        const ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
        defer c.SSL_CTX_free(ctx);
        _ = c.SSL_CTX_set_max_proto_version(ctx, c.TLS1_2_VERSION);
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        const ssl = c.SSL_new(ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(ssl);
        var bio_cli = try TestBioClient.init(io, &cli, ssl);
        defer bio_cli.deinit();
        try std.testing.expect(!bio_cli.connect());
    }

    // 3. Oversized Content-Length over TLS 1.3 -> 413 Payload Too Large.
    {
        const ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
        defer c.SSL_CTX_free(ctx);
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        const ssl = c.SSL_new(ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(ssl);
        var bio_cli = try TestBioClient.init(io, &cli, ssl);
        defer bio_cli.deinit();
        try std.testing.expect(bio_cli.connect());
        const req = "POST /page HTTP/1.1\r\nHost: localhost\r\nContent-Length: 99999\r\n\r\nhi";
        try std.testing.expect(bio_cli.write(req));
        var buf: [512]u8 = undefined;
        const n = bio_cli.read(&buf);
        try std.testing.expect(n > 0);
        try std.testing.expect(std.mem.indexOf(u8, buf[0..@intCast(n)], "413 Payload Too Large") != null);
    }
}

test "serveTlsPumpListener serves concurrent TLS 1.3 requests without blocking on slowloris peer" {
    if (builtin.os.tag == .windows or !build_options.enable_tls) return;
    const io = std.testing.io;

    const TestApp = http_server.Server(.{
        .routes = &.{
            .{
                .method = .GET,
                .path = "/pump",
                .handler = struct {
                    fn handle(_: *const http_server.RequestContext) http_server.Response {
                        return .{ .status = 200, .content_type = "text/plain", .body = .{ .slice = "serve-tls-pump-ok" } };
                    }
                }.handle,
            },
        },
    });

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    var app: TestApp = .{};
    const Args = struct {
        io: std.Io,
        app: *TestApp,
        listener: *core_io.os_driver.TcpListener,
    };
    const srv_thread = try std.Thread.spawn(.{}, struct {
        fn run(args: Args) void {
            serveTlsPumpListener(args.io, TestApp, args.app, null, args.listener, .{
                .serve = .{ .max_requests = 1, .read_timeout_ms = 2_000, .drain_grace_ms = 50 },
            }) catch {};
        }
    }.run, .{Args{ .io = io, .app = &app, .listener = &listener }});
    defer {
        app.beginDrain();
        srv_thread.join();
    }

    // Open a stalled slowloris peer that sends nothing.
    var slow = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    defer slow.close(io);

    const ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
    defer c.SSL_CTX_free(ctx);
    var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    defer cli.close(io);
    cli.setTimeouts(3_000, 3_000);
    const ssl = c.SSL_new(ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(ssl);
    var bio_cli = try TestBioClient.init(io, &cli, ssl);
    defer bio_cli.deinit();
    try std.testing.expect(bio_cli.connect());
    const req = "GET /pump HTTP/1.1\r\nHost: localhost\r\n\r\n";
    try std.testing.expect(bio_cli.write(req));
    var buf: [512]u8 = undefined;
    const n = bio_cli.read(&buf);
    try std.testing.expect(n > 0);
    try std.testing.expect(std.mem.endsWith(u8, buf[0..@intCast(n)], "\r\n\r\nserve-tls-pump-ok"));
}

test "stepChunkedInPlace preserves decoder progress across multi-read chunk boundaries without corrupting read_buf" {
    const head = "POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n";
    const part1 = "4\r\nWiki\r\n";
    const part2 = "5\r\npedia\r\n0\r\n\r\n";

    var buf: [512]u8 = undefined;
    @memcpy(buf[0..head.len], head);
    @memcpy(buf[head.len .. head.len + part1.len], part1);
    var total: usize = head.len + part1.len;

    var dec = http_wire.ChunkedDecoder{};
    var raw_offset: usize = 0;
    var write_len: usize = 0;

    const s1 = stepChunkedInPlace(&dec, &buf, head.len, total, &raw_offset, &write_len, 1024);
    try std.testing.expect(s1 == .incomplete);
    try std.testing.expectEqual(@as(usize, part1.len), raw_offset);
    try std.testing.expectEqual(@as(usize, 4), write_len);

    @memcpy(buf[total .. total + part2.len], part2);
    total += part2.len;
    const s2 = stepChunkedInPlace(&dec, &buf, head.len, total, &raw_offset, &write_len, 1024);
    const expected_wire = "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 9\r\n\r\nWikipedia";
    try std.testing.expectEqual(expected_wire.len, s2.ok);
    try std.testing.expectEqualStrings(expected_wire, buf[0..s2.ok]);
}

test "serveHttp1Listener decodes split-read Transfer-Encoding: chunked request bodies and normalizes Content-Length" {
    const io = std.testing.io;

    const Handler = struct {
        fn echoChunked(ctx: *const http_server.RequestContext) http_server.Response {
            if (ctx.parsed.chunked) return .{ .status = 400, .body = .{ .slice = "stale chunked flag" } };
            if ((ctx.parsed.content_length orelse 0) != ctx.body.len) {
                return .{ .status = 400, .body = .{ .slice = "mismatched content-length" } };
            }
            return .{ .status = 200, .body = .{ .slice = ctx.body } };
        }
    };

    const App = http_server.Server(.{
        .routes = &.{
            .{ .method = .POST, .path = "/chunked", .handler = Handler.echoChunked },
        },
    });

    var app = App{};
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);
    const port = listener.bound_addr.port;

    const ClientCtx = struct {
        io: std.Io,
        port: u16,
        fn run(cctx: *@This()) void {
            var cli = core_io.os_driver.TcpStream.connect(cctx.io, .{
                .ip_v4 = .{ 127, 0, 0, 1 },
                .port = cctx.port,
            }) catch return;
            defer cli.close(cctx.io);
            cli.writeAll(cctx.io, "POST /chunked HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n") catch return;
            cctx.io.sleep(std.Io.Duration.fromMilliseconds(15), .awake) catch {};
            cli.writeAll(cctx.io, "5\r\npedia\r\n0\r\nX-Trailer: ok\r\n\r\n") catch return;
            var rx: [512]u8 = undefined;
            const n = cli.read(cctx.io, &rx) catch return;
            std.debug.assert(std.mem.indexOf(u8, rx[0..n], "200 OK") != null);
            std.debug.assert(std.mem.endsWith(u8, rx[0..n], "Wikipedia"));
        }
    };

    var cctx = ClientCtx{ .io = io, .port = port };
    var th = try std.Thread.spawn(.{}, ClientCtx.run, .{&cctx});
    try serveHttp1Listener(io, App, &app, null, &listener, .{
        .max_requests = 1,
        .handle_signals = false,
    });
    th.join();
}

test "serveTlsListener decodes split-read Transfer-Encoding: chunked request bodies over TLS 1.3" {
    if (builtin.os.tag == .windows or !build_options.enable_tls) return;
    const io = std.testing.io;

    const Handler = struct {
        fn echoChunked(ctx: *const http_server.RequestContext) http_server.Response {
            if (ctx.parsed.chunked) return .{ .status = 400, .body = .{ .slice = "stale chunked flag" } };
            if ((ctx.parsed.content_length orelse 0) != ctx.body.len) {
                return .{ .status = 400, .body = .{ .slice = "mismatched content-length" } };
            }
            return .{ .status = 200, .body = .{ .slice = ctx.body } };
        }
    };

    const App = http_server.Server(.{
        .routes = &.{
            .{ .method = .POST, .path = "/chunked", .handler = Handler.echoChunked },
        },
    });

    var app = App{};
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    const Args = struct {
        io: std.Io,
        app: *App,
        listener: *core_io.os_driver.TcpListener,
    };
    const srv_thread = try std.Thread.spawn(.{}, struct {
        fn run(args: Args) void {
            serveTlsListener(args.io, App, args.app, null, args.listener, .{
                .serve = .{ .max_requests = 1, .handle_signals = false, .read_timeout_ms = 2_000 },
            }) catch {};
        }
    }.run, .{Args{ .io = io, .app = &app, .listener = &listener }});
    defer srv_thread.join();
    defer app.beginDrain();

    const ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
    defer c.SSL_CTX_free(ctx);
    var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    defer cli.close(io);
    cli.setTimeouts(3_000, 3_000);
    const ssl = c.SSL_new(ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(ssl);
    var bio_cli = try TestBioClient.init(io, &cli, ssl);
    defer bio_cli.deinit();
    try std.testing.expect(bio_cli.connect());

    const part1 = "POST /chunked HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n";
    const part2 = "5\r\npedia\r\n0\r\nX-Trailer: ok\r\n\r\n";
    try std.testing.expect(bio_cli.write(part1));
    io.sleep(std.Io.Duration.fromMilliseconds(15), .awake) catch {};
    try std.testing.expect(bio_cli.write(part2));

    var buf: [512]u8 = undefined;
    const n = bio_cli.read(&buf);
    try std.testing.expect(n > 0);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..@intCast(n)], "200 OK") != null);
    try std.testing.expect(std.mem.endsWith(u8, buf[0..@intCast(n)], "Wikipedia"));
}

test "serveHttp1Listener and serveTlsListener treat read_timeout_ms=0 as disabled and separate per-read from total_read_timeout_ms" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;

    const EchoApp = http_server.Server(.{
        .routes = &.{
            .{
                .method = .POST,
                .path = "/upload",
                .handler = struct {
                    fn handle(ctx: *const http_server.RequestContext) http_server.Response {
                        return .{ .status = 200, .body = .{ .slice = ctx.body } };
                    }
                }.handle,
            },
        },
    });

    // 1. Plain HTTP/1.1 listener:
    //    - Request 1 with read_timeout_ms = 0, total_read_timeout_ms = 0 succeeds even when split across >130 ms (previously clamped to 100 ms -> 400).
    //    - Request 2 with read_timeout_ms = 80, total_read_timeout_ms = 400 succeeds across 3 chunks spaced 35 ms apart (~105 ms total > 80 ms per-read).
    //    - Request 3 with read_timeout_ms = 200, total_read_timeout_ms = 55 aborts with 400 Bad Request when total duration exceeds 55 ms.
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);
        var app = EchoApp{};

        const SrvArgs = struct {
            io: std.Io,
            app: *EchoApp,
            listener: *core_io.os_driver.TcpListener,
        };
        const srv = try std.Thread.spawn(.{}, struct {
            fn run(args: SrvArgs) void {
                serveHttp1Listener(args.io, EchoApp, args.app, null, args.listener, .{
                    .max_requests = 1,
                    .read_timeout_ms = 0,
                    .total_read_timeout_ms = 0,
                }) catch {};
                serveHttp1Listener(args.io, EchoApp, args.app, null, args.listener, .{
                    .max_requests = 1,
                    .read_timeout_ms = 80,
                    .total_read_timeout_ms = 400,
                }) catch {};
                serveHttp1Listener(args.io, EchoApp, args.app, null, args.listener, .{
                    .max_requests = 1,
                    .read_timeout_ms = 200,
                    .total_read_timeout_ms = 55,
                }) catch {};
            }
        }.run, .{SrvArgs{ .io = io, .app = &app, .listener = &listener }});
        defer srv.join();
        defer app.beginDrain();

        // Request 1: read_timeout_ms = 0, total_read_timeout_ms = 0 over 135 ms
        {
            var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
            defer cli.close(io);
            cli.setTimeouts(3_000, 3_000);
            try cli.writeAll(io, "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 6\r\n\r\nabc");
            io.sleep(std.Io.Duration.fromMilliseconds(135), .awake) catch {};
            try cli.writeAll(io, "def");
            var rx: [256]u8 = undefined;
            const n = try cli.read(io, &rx);
            try std.testing.expect(std.mem.indexOf(u8, rx[0..n], "200 OK") != null);
            try std.testing.expect(std.mem.endsWith(u8, rx[0..n], "abcdef"));
        }

        // Request 2: read_timeout_ms = 80, total_read_timeout_ms = 400 with 35 ms intervals (total ~105 ms > 80 ms)
        {
            var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
            defer cli.close(io);
            cli.setTimeouts(3_000, 3_000);
            try cli.writeAll(io, "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\n");
            for (0..3) |_| {
                io.sleep(std.Io.Duration.fromMilliseconds(35), .awake) catch {};
                try cli.writeAll(io, "x");
            }
            var rx: [256]u8 = undefined;
            const n = try cli.read(io, &rx);
            try std.testing.expect(std.mem.indexOf(u8, rx[0..n], "200 OK") != null);
            try std.testing.expect(std.mem.endsWith(u8, rx[0..n], "xxx"));
        }

        // Request 3: read_timeout_ms = 200, total_read_timeout_ms = 55 with all 4 bytes sent at 25 ms intervals (~100 ms > 55 ms) -> 400 Bad Request
        {
            var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
            defer cli.close(io);
            cli.setTimeouts(3_000, 3_000);
            try cli.writeAll(io, "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\n");
            for (0..4) |_| {
                io.sleep(std.Io.Duration.fromMilliseconds(25), .awake) catch {};
                cli.writeAll(io, "y") catch break;
            }
            var rx: [256]u8 = undefined;
            const n = try cli.read(io, &rx);
            try std.testing.expect(std.mem.indexOf(u8, rx[0..n], "400 Bad Request") != null);
        }
    }

    // 2. TLS 1.3 listener (when TLS is enabled):
    //    - Request 1: read_timeout_ms = 0, total_read_timeout_ms = 0 succeeds over >135 ms split body.
    //    - Request 2: read_timeout_ms = 80, total_read_timeout_ms = 400 succeeds across 3 chunks spaced 35 ms apart.
    //    - Request 3: read_timeout_ms = 200, total_read_timeout_ms = 55 aborts with 400 Bad Request when 4 body bytes arrive at 25 ms intervals.
    //    - Request 4: stalled TLS handshake (no ClientHello) times out under total_read_timeout_ms = 55 without hanging the listener.
    if (build_options.enable_tls) {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);
        var app = EchoApp{};

        const TlsSrvArgs = struct {
            io: std.Io,
            app: *EchoApp,
            listener: *core_io.os_driver.TcpListener,
        };
        const srv = try std.Thread.spawn(.{}, struct {
            fn run(args: TlsSrvArgs) void {
                serveTlsListener(args.io, EchoApp, args.app, null, args.listener, .{
                    .serve = .{
                        .max_requests = 1,
                        .read_timeout_ms = 0,
                        .total_read_timeout_ms = 0,
                    },
                }) catch {};
                serveTlsListener(args.io, EchoApp, args.app, null, args.listener, .{
                    .serve = .{
                        .max_requests = 1,
                        .read_timeout_ms = 80,
                        .total_read_timeout_ms = 400,
                    },
                }) catch {};
                serveTlsListener(args.io, EchoApp, args.app, null, args.listener, .{
                    .serve = .{
                        .max_requests = 1,
                        .read_timeout_ms = 200,
                        .total_read_timeout_ms = 55,
                    },
                }) catch {};
                serveTlsListener(args.io, EchoApp, args.app, null, args.listener, .{
                    .serve = .{
                        .max_requests = 1,
                        .read_timeout_ms = 200,
                        .total_read_timeout_ms = 55,
                    },
                }) catch {};
            }
        }.run, .{TlsSrvArgs{ .io = io, .app = &app, .listener = &listener }});
        defer srv.join();
        defer app.beginDrain();

        const ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
        defer c.SSL_CTX_free(ctx);

        // TLS Request 1: read_timeout_ms = 0, total_read_timeout_ms = 0 over 135 ms
        {
            var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
            defer cli.close(io);
            cli.setTimeouts(3_000, 3_000);
            const ssl = c.SSL_new(ctx) orelse return error.SslInitFailed;
            defer c.SSL_free(ssl);
            var bio_cli = try TestBioClient.init(io, &cli, ssl);
            defer bio_cli.deinit();
            try std.testing.expect(bio_cli.connect());

            const p1 = "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 6\r\n\r\nabc";
            const p2 = "def";
            try std.testing.expect(bio_cli.write(p1));
            io.sleep(std.Io.Duration.fromMilliseconds(135), .awake) catch {};
            try std.testing.expect(bio_cli.write(p2));
            var rx: [256]u8 = undefined;
            const n = bio_cli.read(&rx);
            try std.testing.expect(n > 0);
            try std.testing.expect(std.mem.indexOf(u8, rx[0..@intCast(n)], "200 OK") != null);
            try std.testing.expect(std.mem.endsWith(u8, rx[0..@intCast(n)], "abcdef"));
        }

        // TLS Request 2: read_timeout_ms = 80, total_read_timeout_ms = 400 across 35 ms intervals
        {
            var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
            defer cli.close(io);
            cli.setTimeouts(3_000, 3_000);
            const ssl = c.SSL_new(ctx) orelse return error.SslInitFailed;
            defer c.SSL_free(ssl);
            var bio_cli = try TestBioClient.init(io, &cli, ssl);
            defer bio_cli.deinit();
            try std.testing.expect(bio_cli.connect());

            const hdr = "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\n";
            try std.testing.expect(bio_cli.write(hdr));
            for (0..3) |_| {
                io.sleep(std.Io.Duration.fromMilliseconds(35), .awake) catch {};
                try std.testing.expect(bio_cli.write("x"));
            }
            var rx: [256]u8 = undefined;
            const n = bio_cli.read(&rx);
            try std.testing.expect(n > 0);
            try std.testing.expect(std.mem.indexOf(u8, rx[0..@intCast(n)], "200 OK") != null);
            try std.testing.expect(std.mem.endsWith(u8, rx[0..@intCast(n)], "xxx"));
        }

        // TLS Request 3: read_timeout_ms = 200, total_read_timeout_ms = 55 with all 4 bytes at 25 ms intervals -> 400 Bad Request
        {
            var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
            defer cli.close(io);
            cli.setTimeouts(3_000, 3_000);
            const ssl = c.SSL_new(ctx) orelse return error.SslInitFailed;
            defer c.SSL_free(ssl);
            var bio_cli = try TestBioClient.init(io, &cli, ssl);
            defer bio_cli.deinit();
            try std.testing.expect(bio_cli.connect());

            const hdr = "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\n";
            try std.testing.expect(bio_cli.write(hdr));
            for (0..4) |_| {
                io.sleep(std.Io.Duration.fromMilliseconds(25), .awake) catch {};
                if (!bio_cli.write("y")) break;
            }
            var rx: [256]u8 = undefined;
            const n = bio_cli.read(&rx);
            try std.testing.expect(n > 0);
            try std.testing.expect(std.mem.indexOf(u8, rx[0..@intCast(n)], "400 Bad Request") != null);
        }

        // TLS Request 4: stalled handshake times out under total_read_timeout_ms = 55
        {
            var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
            defer cli.close(io);
            cli.setTimeouts(500, 500);
            var rx: [64]u8 = undefined;
            const n = cli.read(io, &rx) catch 0;
            try std.testing.expectEqual(@as(usize, 0), n);
        }
    }
}
