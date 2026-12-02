//! sluice: Unified umbrella module re-exporting all 12 composable networking
//! packages plus top-level ergonomic aliases for downstream Zig consumers.

const std = @import("std");

pub const version = "0.3.0";

pub const core_io = @import("core_io");
pub const tls = @import("tls");
pub const pki = @import("pki");
pub const http_wire = @import("http_wire");
pub const http_middleware = @import("http_middleware");
pub const acme = @import("acme");
pub const client = @import("client");
pub const realtime = @import("realtime");
pub const webrtc = @import("webrtc");
pub const cluster = @import("cluster");
pub const http_server = @import("http_server");
pub const telemetry = @import("telemetry");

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
pub const Server = http_server.Server;
pub const ServerConfig = http_server.ServerConfig;
pub const RouteDef = http_server.RouteDef;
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
pub const StreamPump = http_server.StreamPump;
pub const PassThroughFilter = http_server.PassThroughFilter;
pub const HttpPump = http_server.HttpPump;
pub const Tls13BioFilter = http_server.Tls13BioFilter;
pub const serveHttpPump = http_server.serveHttpPump;
pub const serveHttpPumpListener = http_server.serveHttpPumpListener;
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
pub const TlsRequestOptions = client.TlsRequestOptions;
pub const ClientResponse = client.ClientResponse;
pub const ResponseHead = client.ResponseHead;
pub const executeOnTransport = client.executeOnTransport;
pub const readResponseHeadOnTransport = client.readResponseHeadOnTransport;
pub const readResponseHead = client.readResponseHead;
pub const requestHttp1 = client.requestHttp1;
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
