//! sluice: Unified umbrella module re-exporting the composable networking
//! packages plus top-level ergonomic aliases for downstream Zig consumers.

const std = @import("std");

pub const version = "0.4.0";

pub const core_io = @import("core_io");
pub const tls = @import("tls");
pub const pki = @import("pki");
pub const http_framing = @import("http_framing");
pub const brotli = @import("brotli");
pub const content_coding = @import("content_coding");
pub const http_wire = @import("http_wire");
pub const http_middleware = @import("http_middleware");
pub const acme = @import("acme");
pub const client = @import("client");
pub const realtime = @import("realtime");
pub const webrtc = @import("webrtc");
pub const cluster = @import("cluster");
pub const http_server = @import("http_server");
pub const telemetry = @import("telemetry");
pub const ingress = @import("ingress");

// Ergonomic top-level aliases for common server, client, and deterministic pump types.
pub const Limits = core_io.Limits;
pub const Poller = core_io.Poller;
pub const SluicePump = core_io.pump.SluicePump;
pub const TcpPump = core_io.tcp_pump.TcpPump;
pub const Method = http_wire.Method;
pub const ByteSpan = http_wire.ByteSpan;
pub const HeaderSpan = http_wire.HeaderSpan;
pub const ParsedRequest = http_wire.ParsedRequest;
pub const ParsedRequestSpans = http_wire.ParsedRequestSpans;
pub const OutboundRequest = http_wire.OutboundRequest;
pub const ParsedResponse = http_wire.ParsedResponse;
pub const parseHttp1Head = http_wire.parseHttp1Head;
pub const parseHttp1HeadSpans = http_wire.parseHttp1HeadSpans;
pub const encodeHttp1Request = http_wire.encodeHttp1Request;
pub const parseHttp1ResponseHead = http_wire.parseHttp1ResponseHead;
pub const OutboundResponse = http_wire.OutboundResponse;
pub const encodeHttp1ResponseHead = http_wire.encodeHttp1ResponseHead;
pub const multipart = http_wire.multipart;
pub const Server = http_server.Server;
pub const ServerConfig = http_server.ServerConfig;
pub const RouteDef = http_server.RouteDef;
pub const StreamRoute = http_server.StreamRoute;
pub const streamRoute = http_server.streamRoute;
pub const upload = http_server.upload;
pub const RequestContext = http_server.RequestContext;
pub const Response = http_server.Response;
pub const ResponseHeader = http_server.ResponseHeader;
pub const response_headers_max = http_server.response_headers_max;
pub const ServeConfig = http_server.ServeConfig;
pub const TlsServeConfig = http_server.TlsServeConfig;
pub const parseBindAddress = http_server.serve.parseBindAddress;
pub const formatHttp1Response = http_server.formatHttp1Response;
pub const formatHttp1ResponseHead = http_server.serve.formatHttp1ResponseHead;
pub const serveHttp1 = http_server.serveHttp1;
pub const serveHttp1Listener = http_server.serveHttp1Listener;
pub const serveTls = http_server.serveTls;
pub const serveTlsListener = http_server.serveTlsListener;
pub const serveTlsPump = http_server.serveTlsPump;
pub const serveTlsPumpListener = http_server.serveTlsPumpListener;
pub const PumpServer = http_server.PumpServer;
pub const StreamPump = http_server.StreamPump;
pub const PassThroughFilter = http_server.PassThroughFilter;
pub const HttpPump = http_server.HttpPump;
pub const blocking_bridge = http_server.blocking_bridge;
pub const BlockingBridge = http_server.BlockingBridge;
pub const Tls13BioFilter = http_server.Tls13BioFilter;
pub const serveHttpPump = http_server.serveHttpPump;
pub const serveHttpPumpListener = http_server.serveHttpPumpListener;
pub const static_dev_server = http_server.static_dev_server;
pub const TlsPump = http_server.TlsPump;
pub const TlsPumpConfig = http_server.TlsPumpConfig;
pub const TlsPumpEvent = http_server.TlsPumpEvent;
pub const HttpRequestEvent = http_server.HttpRequestEvent;
pub const WsFrameEvent = http_server.WsFrameEvent;
pub const ConnMode = http_server.ConnMode;
pub const BodySource = http_server.BodySource;
pub const HandlerFn = http_server.HandlerFn;
pub const PreRouteFn = http_server.PreRouteFn;
pub const HostTlsPolicy = tls.HostTlsPolicy;
pub const LoopbackMtlsHarness = pki.x509.LoopbackMtlsHarness;
pub const CircuitBreaker = client.CircuitBreaker;
pub const ConnectionPool = client.ConnectionPool;
pub const SsrfPolicy = client.SsrfPolicy;
pub const Transport = client.Transport;
pub const Upload = client.Upload;
pub const ResponseSink = client.ResponseSink;
pub const RequestOptions = client.RequestOptions;
pub const TrustMode = client.TrustMode;
pub const TlsRequestOptions = client.TlsRequestOptions;
pub const ClientResponse = client.ClientResponse;
pub const ResponseHead = client.ResponseHead;
pub const executeOnTransport = client.executeOnTransport;
pub const readResponseHeadOnTransport = client.readResponseHeadOnTransport;
pub const readResponseHead = client.readResponseHead;
pub const Url = client.Url;
pub const FetchOptions = client.FetchOptions;
pub const FetchRoots = client.FetchRoots;
pub const fetch = client.fetch;
pub const Connection = client.Connection;
pub const ConnectionOptions = client.ConnectionOptions;
pub const MinTlsVersion = client.MinTlsVersion;
pub const requestHttp1 = client.requestHttp1;
pub const requestHttp1Loopback = client.requestHttp1Loopback;
pub const requestTls13 = client.requestTls13;
pub const ChunkedDecoder = http_wire.ChunkedDecoder;
pub const SseDecoder = http_wire.SseDecoder;
pub const SseEvent = http_wire.SseEvent;
pub const AtomicLatencyHistogram = telemetry.AtomicLatencyHistogram;
pub const MetricLine = telemetry.MetricLine;
pub const MetricType = telemetry.MetricType;
pub const formatPrometheusWithMetrics = telemetry.formatPrometheusWithMetrics;
pub const HmacSha256Config = http_middleware.HmacSha256Config;
pub const verifyHmacSha256Header = http_middleware.verifyHmacSha256Header;
pub const verifyHmacSha256Request = http_middleware.verifyHmacSha256Request;
pub const formatSseComment = realtime.formatSseComment;
pub const sse_response_headers = realtime.sse_response_headers;

test "sluice umbrella re-exports compile and compose cleanly" {
    const App = Server(.{
        .routes = &.{
            .{
                .method = .GET,
                .path = "/hello/:name",
                .handler = struct {
                    fn handle(ctx: *const RequestContext) Response {
                        const name = ctx.param("name") orelse "world";
                        return .{ .status = 200, .body = .{ .slice = name } };
                    }
                }.handle,
            },
        },
    });

    var app: App = .{};
    const raw = "GET /hello/sluice HTTP/1.1\r\nHost: example.test\r\n\r\n";
    const resp = app.dispatchRaw(raw, null, 0);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqualStrings("sluice", resp.body.slice);
    comptime {
        std.debug.assert(http_framing.ParsedRequest == http_wire.ParsedRequest);
        std.debug.assert(http_framing.Method == http_wire.Method);
    }
}

test "default pump helpers use PumpServer(32)" {
    const Default = PumpServer(32);
    comptime {
        std.debug.assert(serveHttpPump == Default.serveHttp);
        std.debug.assert(serveHttpPumpListener == Default.serveHttpListener);
        std.debug.assert(serveTlsPump == Default.serveTls);
        std.debug.assert(serveTlsPumpListener == Default.serveTlsListener);
    }
}

test "sized pump servers validate bind and TLS options and honor drain before polling" {
    const io = std.testing.io;
    const App = Server(.{
        .routes = &.{
            .{ .method = .GET, .path = "/", .handler = struct {
                fn handle(_: *const RequestContext) Response {
                    return .{ .status = 200, .body = .{ .slice = "ok" } };
                }
            }.handle },
        },
    });
    var app: App = .{};
    const Sized = PumpServer(3);
    try std.testing.expectError(error.InvalidBindHost, Sized.serveHttp(io, App, &app, null, .{ .bind_host = "invalid" }));
    try std.testing.expectError(error.InvalidBindHost, Sized.serveTls(io, App, &app, null, .{ .serve = .{ .bind_host = "invalid" } }));

    app.beginDrain();
    // A draining app with no active connections must exit without touching the listener.
    var listener: core_io.os_driver.TcpListener = undefined;
    try Sized.serveHttpListener(io, App, &app, null, &listener, .{});
    if (tls.ctx.tls_enabled) {
        try std.testing.expectError(error.InvalidAlpnProtocol, Sized.serveTlsListener(io, App, &app, null, &listener, .{ .alpn_protocol = "" }));
        try Sized.serveTlsListener(io, App, &app, null, &listener, .{});
    } else {
        try std.testing.expectError(error.TlsCoresDisabled, Sized.serveTlsListener(io, App, &app, null, &listener, .{}));
    }
}

test "Move 3 scope gate enforces transport-only umbrella exports and serve entrypoint budget" {
    const forbidden_app_tokens = [_][]const u8{
        "webhook",
        "tenant",
        "billing",
        "invoice",
        "customer",
        "subscription",
    };

    for (std.meta.declarations(@This())) |decl_name| {
        var lower_buf: [128]u8 = undefined;
        const n = @min(decl_name.len, lower_buf.len);
        for (decl_name[0..n], 0..) |ch, i| {
            lower_buf[i] = std.ascii.toLower(ch);
        }
        const lower = lower_buf[0..n];
        for (forbidden_app_tokens) |tok| {
            try std.testing.expect(std.mem.indexOf(u8, lower, tok) == null);
        }
    }

    var serve_entrypoints: u32 = 0;
    for (std.meta.declarations(http_server.serve)) |decl_name| {
        if (std.mem.startsWith(u8, decl_name, "serve")) {
            serve_entrypoints += 1;
        }
    }
    try std.testing.expect(serve_entrypoints <= 8);
}

test "requestTls13 and TlsPump enforce custom ALPN fail-closed on match, mismatch, and omission" {
    if (!tls.ctx.tls_enabled or @import("builtin").os.tag == .windows) return;
    const io = std.testing.io;

    const App = http_server.Server(.{
        .routes = &.{
            .{ .method = .GET, .path = "/alpn", .handler = struct {
                fn handle(_: *const http_server.RequestContext) http_server.Response {
                    return .{ .status = 200, .body = .{ .slice = "alpn-ok" } };
                }
            }.handle },
        },
    });

    // 1. Server requiring custom ALPN "proto/2" via serveTlsPumpListener.
    {
        var app = App{};
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
        defer listener.close(io);
        const port = listener.bound_addr.port;

        const ServerJob = struct {
            io: std.Io,
            app: *App,
            listener: *core_io.os_driver.TcpListener,
            fn run(job: @This()) void {
                http_server.serve.serveTlsPumpListener(job.io, App, job.app, null, job.listener, .{
                    .serve = .{
                        .max_requests = 0,
                        .read_timeout_ms = 2000,
                        .drain_grace_ms = 500,
                    },
                    .alpn_protocol = "proto/2",
                }) catch {};
            }
        };
        const srv_thread = try std.Thread.spawn(.{}, ServerJob.run, .{ServerJob{ .io = io, .app = &app, .listener = &listener }});
        defer {
            app.beginDrain();
            srv_thread.join();
        }

        var wire_scratch: [4096]u8 = undefined;
        var resp_buf: [4096]u8 = undefined;
        const addr = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port };

        // Matching ALPN succeeds.
        const ok_resp = try client.requestTls13(io, addr, .{
            .request = .{
                .method = .GET,
                .path = "/alpn",
                .host = "localhost",
                .ssrf_policy = .{ .allow_loopback = true },
                .read_timeout_ms = 2000,
                .write_timeout_ms = 2000,
                .total_timeout_ms = 3000,
            },
            .server_name = "localhost",
            .verify_peer = false,
            .alpn_protocol = "proto/2",
        }, &wire_scratch, &resp_buf);
        try std.testing.expectEqual(@as(u16, 200), ok_resp.status);
        try std.testing.expectEqualStrings("alpn-ok", ok_resp.body);

        // Mismatched ALPN fails closed at the TLS handshake.
        try std.testing.expectError(error.TlsHandshakeFailed, client.requestTls13(io, addr, .{
            .request = .{
                .method = .GET,
                .path = "/alpn",
                .host = "localhost",
                .ssrf_policy = .{ .allow_loopback = true },
                .read_timeout_ms = 2000,
                .write_timeout_ms = 2000,
                .total_timeout_ms = 3000,
            },
            .server_name = "localhost",
            .verify_peer = false,
            .alpn_protocol = "other/1",
        }, &wire_scratch, &resp_buf));

        // Client omitting ALPN fails closed during ClientHello with a fatal alert.
        try std.testing.expectError(error.TlsHandshakeFailed, client.requestTls13(io, addr, .{
            .request = .{
                .method = .GET,
                .path = "/alpn",
                .host = "localhost",
                .ssrf_policy = .{ .allow_loopback = true },
                .read_timeout_ms = 2000,
                .write_timeout_ms = 2000,
                .total_timeout_ms = 3000,
            },
            .server_name = "localhost",
            .verify_peer = false,
        }, &wire_scratch, &resp_buf));
    }

    // 2. Client requiring custom ALPN "proto/2" against a default server (no "proto/2") fails with AlpnMismatch.
    {
        var app = App{};
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
        defer listener.close(io);
        const port = listener.bound_addr.port;

        const ServerJob = struct {
            io: std.Io,
            app: *App,
            listener: *core_io.os_driver.TcpListener,
            fn run(job: @This()) void {
                http_server.serve.serveTlsListener(job.io, App, job.app, null, job.listener, .{
                    .serve = .{
                        .max_requests = 0,
                        .read_timeout_ms = 2000,
                    },
                }) catch {};
            }
        };
        const srv_thread = try std.Thread.spawn(.{}, ServerJob.run, .{ServerJob{ .io = io, .app = &app, .listener = &listener }});
        defer {
            app.beginDrain();
            srv_thread.join();
        }

        var wire_scratch: [4096]u8 = undefined;
        var resp_buf: [4096]u8 = undefined;
        const addr = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port };

        try std.testing.expectError(error.AlpnMismatch, client.requestTls13(io, addr, .{
            .request = .{
                .method = .GET,
                .path = "/alpn",
                .host = "localhost",
                .ssrf_policy = .{ .allow_loopback = true },
                .read_timeout_ms = 2000,
                .write_timeout_ms = 2000,
                .total_timeout_ms = 3000,
            },
            .server_name = "localhost",
            .verify_peer = false,
            .alpn_protocol = "proto/2",
        }, &wire_scratch, &resp_buf));
    }

    // 3. HTTP/1.1-only endpoints reject "h2" custom ALPN before dialing or accepting.
    {
        var wire_scratch: [1024]u8 = undefined;
        var resp_buf: [1024]u8 = undefined;
        const addr = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 1 };
        try std.testing.expectError(error.UnsupportedAlpnProtocol, client.requestTls13(io, addr, .{
            .request = .{
                .method = .GET,
                .path = "/alpn",
                .host = "localhost",
                .ssrf_policy = .{ .allow_loopback = true },
            },
            .server_name = "localhost",
            .verify_peer = false,
            .alpn_protocol = "h2",
        }, &wire_scratch, &resp_buf));

        var app = App{};
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
        defer listener.close(io);
        try std.testing.expectError(error.UnsupportedAlpnProtocol, http_server.serve.serveTlsListener(io, App, &app, null, &listener, .{
            .alpn_protocol = "h2",
        }));
    }
}

test "stream routes share the route table with directly callable buffered handlers" {
    const Routes = struct {
        fn get(_: *const RequestContext) Response {
            return .{ .status = 200 };
        }
        fn open(_: *const RequestContext) upload.OpenResult {
            return .{ .reject = .{ .status = 507 } };
        }
        const table = [_]RouteDef{
            .{ .method = .GET, .path = "/objects/:id", .handler = get },
            streamRoute(.{ .method = .PUT, .path = "/objects/:id", .max_body_bytes = 8 * 1024 * 1024 * 1024, .open = open }),
        };
    };
    const App = Server(.{ .max_active_uploads = 2, .routes = &Routes.table });
    try std.testing.expectEqual(@as(usize, 2), App.upload_capacity);
    try std.testing.expect(App.wantsStream("PUT", "/objects/1?v=2"));
    try std.testing.expect(!App.wantsStream("GET", "/objects/1"));

    const parsed = try parseHttp1Head("PUT /objects/1 HTTP/1.1\r\nHost: s\r\n\r\n");
    const ctx: RequestContext = .{ .parsed = &parsed };
    const legacy: HandlerFn = Routes.table[0].handler;
    try std.testing.expectEqual(@as(u16, 200), legacy(&ctx).status);
    try std.testing.expectEqual(@as(u16, 501), Routes.table[1].handler(&ctx).status);

    var app: App = .{};
    const admission = app.openUpload("PUT /objects/1 HTTP/1.1\r\nHost: s\r\n\r\n", null, 0, null, &.{}, null, true);
    try std.testing.expectEqual(@as(u16, 507), admission.reject.response.status);
    try std.testing.expect(admission.reject.trace == null);
    try std.testing.expect(app.openUpload("GET /objects/1 HTTP/1.1\r\nHost: s\r\n\r\n", null, 0, null, &.{}, null, true) == .buffered);
    try std.testing.expectEqual(@as(u16, 501), app.dispatchRaw("PUT /objects/1 HTTP/1.1\r\nHost: s\r\n\r\n", null, 0).status);
}
