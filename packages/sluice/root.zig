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
pub const ParsedRequest = http_wire.ParsedRequest;
pub const Server = http_server.Server;
pub const ServerConfig = http_server.ServerConfig;
pub const RouteDef = http_server.RouteDef;
pub const RequestContext = http_server.RequestContext;
pub const Response = http_server.Response;
pub const ResponseHeader = http_server.ResponseHeader;
pub const response_headers_max = http_server.response_headers_max;
pub const ServeConfig = http_server.ServeConfig;
pub const TlsServeConfig = http_server.TlsServeConfig;
pub const formatHttp1Response = http_server.formatHttp1Response;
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
pub const HostTlsPolicy = tls.HostTlsPolicy;
pub const CircuitBreaker = client.CircuitBreaker;
pub const ConnectionPool = client.ConnectionPool;

// Outbound HTTP/1.1 wire codec, webhook signatures, and the bounded HTTP client.
pub const Header = http_wire.Header;
pub const OutboundRequest = http_wire.OutboundRequest;
pub const encodeRequest = http_wire.encodeRequest;
pub const encodeRequestHead = http_wire.encodeRequestHead;
pub const ParsedResponse = http_wire.ParsedResponse;
pub const parseResponseHead = http_wire.parseResponseHead;
pub const ChunkedDecoder = http_wire.ChunkedDecoder;
pub const HmacSha256Verifier = http_middleware.HmacSha256Verifier;
pub const verifyWebhookSignature = http_middleware.verifyWebhookSignature;
pub const WebhookSignatureError = http_middleware.WebhookSignatureError;
pub const SsrfPolicy = client.SsrfPolicy;
pub const isSsrfBlocked = client.isSsrfBlocked;
pub const HttpClient = client.HttpClient;
pub const HttpClientConfig = client.HttpClientConfig;
pub const HttpClientError = client.HttpClientError;
pub const ClientBuffers = client.ClientBuffers;
pub const ClientRequest = client.ClientRequest;
pub const ClientResponse = client.ClientResponse;
pub const TlsTrust = client.TlsTrust;
pub const Url = client.Url;
pub const parseUrl = client.parseUrl;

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

test "sluice umbrella re-exports the outbound HTTP codec, webhook verifier, and client policy" {
    var out: [256]u8 = undefined;
    const wire = try encodeRequest(&.{ .method = .POST, .target = "/hook", .host = "example.test", .body = "{}" }, &out);
    try std.testing.expect(std.mem.indexOf(u8, wire, "Content-Length: 2\r\n") != null);

    const raw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n";
    const head: ParsedResponse = try parseResponseHead(raw);
    try std.testing.expect(head.chunked);
    var body: [16]u8 = undefined;
    var dec = ChunkedDecoder.init(body.len);
    const step = try dec.feed(raw[head.body_offset..], &body);
    try std.testing.expect(step.done);
    try std.testing.expectEqualStrings("ok", body[0..step.produced]);

    var sig: [71]u8 = undefined;
    const signature = HmacSha256Verifier.sign("s3cret", "payload", &sig);
    try verifyWebhookSignature("s3cret", signature, "payload");
    try std.testing.expectError(error.SignatureMismatch, verifyWebhookSignature("other", signature, "payload"));

    const policy = SsrfPolicy{};
    try std.testing.expect(policy.isBlocked(.{ .v4 = .{ 169, 254, 169, 254 } }));
    try std.testing.expect(isSsrfBlocked(.{ .v4 = .{ 10, 0, 0, 1 } }));
    const url = try parseUrl("https://example.test:8443/v1");
    try std.testing.expectEqual(@as(u16, 8443), url.port);
    _ = HttpClient;
    _ = ClientBuffers;
}
