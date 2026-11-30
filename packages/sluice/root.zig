//! sluice: Unified umbrella module re-exporting all 12 composable networking
//! packages plus top-level ergonomic aliases for downstream Zig consumers.

const std = @import("std");

pub const version = "0.4.0";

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
pub const Tls13ClientBioFilter = http_server.Tls13ClientBioFilter;
pub const TlsClientConfig = http_server.TlsClientConfig;
pub const ClientPump = http_server.ClientPump;
pub const HttpClientPump = http_server.HttpClientPump;
pub const TlsClientPump = http_server.TlsClientPump;
pub const ClientPumpEvent = http_server.ClientPumpEvent;
pub const ClientCloseReason = http_server.ClientCloseReason;
pub const HttpResponseEvent = http_server.HttpResponseEvent;
pub const EdgeNode = http_server.EdgeNode;
pub const HttpEdgeNode = http_server.HttpEdgeNode;
pub const TlsEdgeNode = http_server.TlsEdgeNode;
pub const EdgeEvent = http_server.EdgeEvent;
pub const EdgeStats = http_server.EdgeStats;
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
