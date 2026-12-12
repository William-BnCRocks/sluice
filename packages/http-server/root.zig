//! http-server: Comptime-compiled router & pipeline with named path params,
//! prefix wildcards, BodySource, watermark load shedding (503), 0-RTT mutation
//! guard (425), draining /readyz, mTLS PeerCert authorization, Admin API, and OTel spans.

const std = @import("std");
const assert = std.debug.assert;
const core_io = @import("core_io");
const tls = @import("tls");
const http_wire = @import("http_wire");
const telemetry = @import("telemetry");

pub const admin_api = @import("admin_api.zig");
pub const proxy = @import("proxy.zig");
pub const route_preview = @import("route_preview.zig");
pub const snapshot = @import("snapshot.zig");
pub const conn_pipeline = @import("conn_pipeline.zig");
pub const l4_frontdoor = @import("l4_frontdoor.zig");
pub const blocking_bridge = @import("blocking_bridge.zig");
pub const BlockingBridge = blocking_bridge.BlockingBridge;
pub const serve = @import("serve.zig");
pub const static_dev_server = @import("static_dev_server.zig");
pub const ServeConfig = serve.ServeConfig;
pub const TlsServeConfig = serve.TlsServeConfig;
pub const formatHttp1Response = serve.formatHttp1Response;
pub const serveHttp1 = serve.serveHttp1;
pub const serveHttp1Listener = serve.serveHttp1Listener;
pub const serveTls = serve.serveTls;
pub const serveTlsListener = serve.serveTlsListener;
pub const serveTlsPump = serve.serveTlsPump;
pub const serveTlsPumpListener = serve.serveTlsPumpListener;
pub const stream_pump = @import("stream_pump.zig");
pub const tls_filter = @import("tls_filter.zig");
pub const StreamPump = stream_pump.StreamPump;
pub const PassThroughFilter = stream_pump.PassThroughFilter;
pub const HttpPump = stream_pump.HttpPump;
pub const Tls13BioFilter = tls_filter.Tls13BioFilter;
pub const serveHttpPump = serve.serveHttpPump;
pub const serveHttpPumpListener = serve.serveHttpPumpListener;
pub const tls_pump = @import("tls_pump.zig");
pub const TlsPump = tls_pump.TlsPump;
pub const TlsPumpConfig = tls_pump.TlsPumpConfig;
pub const TlsPumpEvent = tls_pump.TlsPumpEvent;
pub const HttpRequestEvent = tls_pump.HttpRequestEvent;
pub const WsFrameEvent = tls_pump.WsFrameEvent;
pub const ConnMode = tls_pump.ConnMode;

pub const route_params_max: u32 = 8;
/// Room for sixteen relayed fields plus generated Allow-Origin and Vary.
pub const response_headers_max: u32 = 16 + 2;

pub const RouteParam = struct {
    name: []const u8,
    value: []const u8,
};

pub const ResponseHeader = struct {
    name: []const u8,
    value: []const u8,
};

pub const BodySource = union(enum) {
    empty,
    slice: []const u8,
    file_region: struct { fd: std.posix.fd_t, offset: u64, len: u64 },
    stream: struct {
        ctx: *anyopaque,
        nextFn: *const fn (ctx: *anyopaque, buf: []u8) anyerror!?u32,
        releaseFn: ?*const fn (ctx: *anyopaque) void = null,
    },
};

pub const RequestContext = struct {
    parsed: *const http_wire.ParsedRequest,
    clean_path: []const u8 = "",
    query: []const u8 = "",
    body: []const u8 = "",
    app_ctx: ?*anyopaque = null,
    scratch: []u8 = &.{},
    peer_cert: ?*const tls.PeerCert = null,
    trace: ?telemetry.TraceContext = null,
    now_ns: i64 = 0,
    params: [route_params_max]RouteParam = undefined,
    param_count: u32 = 0,
    wildcard_rest: ?[]const u8 = null,

    pub fn param(self: *const RequestContext, name: []const u8) ?[]const u8 {
        assert(self.param_count <= route_params_max);
        for (self.params[0..self.param_count]) |p| {
            if (std.mem.eql(u8, p.name, name)) return p.value;
        }
        return null;
    }

    pub fn header(self: *const RequestContext, name: []const u8) ?[]const u8 {
        return self.parsed.getHeader(name);
    }

    pub fn appState(self: *const RequestContext, comptime T: type) ?*T {
        const ptr = self.app_ctx orelse return null;
        return @ptrCast(@alignCast(ptr));
    }
};

pub const response_header_name_max: usize = 64;

pub fn isCleanHeaderToken(name: []const u8) bool {
    if (name.len == 0 or name.len > response_header_name_max) return false;
    for (name) |c| {
        if (c <= 0x20 or c >= 0x7F or c == ':') return false;
    }
    return true;
}

pub fn isCleanHeaderValue(value: []const u8) bool {
    for (value) |c| {
        if (c == '\r' or c == '\n' or c == 0) return false;
    }
    return true;
}

fn isCleanCookiePart(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| {
        if (c <= 0x20 or c >= 0x7F or c == ';' or c == ',') return false;
    }
    return true;
}

pub const Response = struct {
    status: u16,
    body: BodySource = .empty,
    /// Upstream representation size for HTTP/2 HEAD and 304 responses without a body.
    representation_length: ?u64 = null,
    content_type: ?[]const u8 = null,
    retry_after_sec: ?u32 = null,
    headers: [response_headers_max]ResponseHeader = undefined,
    header_count: u32 = 0,

    pub fn addHeader(self: *Response, name: []const u8, value: []const u8) bool {
        assert(self.header_count <= response_headers_max);
        if (!isCleanHeaderToken(name) or !isCleanHeaderValue(value)) {
            return false;
        }
        if (std.ascii.eqlIgnoreCase(name, "Content-Length") or
            std.ascii.eqlIgnoreCase(name, "Transfer-Encoding"))
        {
            return false;
        }
        if (self.header_count >= response_headers_max) return false;
        self.headers[self.header_count] = .{ .name = name, .value = value };
        self.header_count += 1;
        return true;
    }

    pub fn withHeaders(self: Response, extra: []const ResponseHeader) error{ InvalidHeader, TooManyHeaders }!Response {
        var out = self;
        for (extra) |hdr| {
            if (out.header_count >= response_headers_max) return error.TooManyHeaders;
            if (!out.addHeader(hdr.name, hdr.value)) return error.InvalidHeader;
        }
        return out;
    }

    pub fn headerSlice(self: *const Response) []const ResponseHeader {
        assert(self.header_count <= response_headers_max);
        return self.headers[0..self.header_count];
    }

    /// Fail-closed HTML constructor for sandboxed surfaces: requires a clean non-empty CSP
    /// and enforces `X-Content-Type-Options: nosniff` + `Referrer-Policy: no-referrer`.
    pub fn sandboxedHtml(html: []const u8, csp: []const u8) error{InvalidHeader}!Response {
        if (csp.len == 0 or !isCleanHeaderValue(csp)) return error.InvalidHeader;
        var r = Response{
            .status = 200,
            .body = .{ .slice = html },
            .content_type = "text/html; charset=utf-8",
        };
        if (!r.addHeader("Content-Security-Policy", csp)) return error.InvalidHeader;
        if (!r.addHeader("X-Content-Type-Options", "nosniff")) return error.InvalidHeader;
        if (!r.addHeader("Referrer-Policy", "no-referrer")) return error.InvalidHeader;
        return r;
    }

    /// Appends a secure `Set-Cookie` header defaulting to `HttpOnly; Secure; SameSite=Lax; Path=/`.
    pub fn setCookie(
        self: *Response,
        scratch: []u8,
        name: []const u8,
        value: []const u8,
        max_age_sec: ?u32,
    ) error{ InvalidHeader, BufferTooSmall }![]const u8 {
        if (!isCleanCookiePart(name) or !isCleanCookiePart(value)) return error.InvalidHeader;
        const formatted = if (max_age_sec) |ma|
            (std.fmt.bufPrint(scratch, "{s}={s}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age={d}", .{ name, value, ma }) catch return error.BufferTooSmall)
        else
            (std.fmt.bufPrint(scratch, "{s}={s}; HttpOnly; Secure; SameSite=Lax; Path=/", .{ name, value }) catch return error.BufferTooSmall);
        if (!self.addHeader("Set-Cookie", formatted)) return error.InvalidHeader;
        return formatted;
    }
};

pub const HandlerFn = *const fn (ctx: *const RequestContext) Response;
pub const PreRouteFn = *const fn (ctx: *const RequestContext) ?Response;

pub const RouteDef = struct {
    method: http_wire.Method,
    /// Optional exact wire method token (e.g. `"LOCK"`, `"UNLOCK"`). When set,
    /// routing matches `ctx.parsed.methodToken()` against this token.
    method_token: ?[]const u8 = null,
    path: []const u8,
    handler: HandlerFn,
    require_client_cert_prefix: ?[]const u8 = null,

    pub fn effectiveMethodToken(comptime self: RouteDef) []const u8 {
        return self.method_token orelse self.method.asText();
    }
};

pub const ServerConfig = struct {
    limits: core_io.Limits = .{},
    allow_zero_rtt_mutations: bool = false,
    intercept_probes: bool = true,
    pre_route: ?PreRouteFn = null,
    routes: []const RouteDef,
};

fn hasExactRoute(comptime routes: []const RouteDef, comptime method: http_wire.Method, comptime target_path: []const u8) bool {
    for (routes) |r| {
        if (std.mem.eql(u8, r.effectiveMethodToken(), method.asText()) and std.mem.eql(u8, r.path, target_path)) return true;
    }
    return false;
}

fn maxAllowBufBytes(comptime routes: []const RouteDef, comptime intercept_probes: bool) usize {
    comptime {
        var total: usize = if (intercept_probes) "GET".len else 0;
        var count: usize = if (intercept_probes) 1 else 0;
        for (routes) |r| {
            if (count > 0) total += 2;
            total += r.effectiveMethodToken().len;
            count += 1;
        }
        return @max(total, 1);
    }
}

/// Matches a route pattern supporting exact segments, `:param` captures, and trailing `/*` wildcard.
fn matchRoute(
    pattern: []const u8,
    actual: []const u8,
    out_params: *[route_params_max]RouteParam,
    out_count: *u32,
    out_wildcard: *?[]const u8,
) bool {
    out_count.* = 0;
    out_wildcard.* = null;

    const clean_actual = if (std.mem.indexOfScalar(u8, actual, '?')) |q| actual[0..q] else actual;

    if (std.mem.endsWith(u8, pattern, "/*")) {
        const prefix = pattern[0 .. pattern.len - 1];
        if (std.mem.startsWith(u8, clean_actual, prefix)) {
            out_wildcard.* = clean_actual[prefix.len..];
            return true;
        }
        return false;
    }

    var pat_it = std.mem.splitScalar(u8, pattern, '/');
    var act_it = std.mem.splitScalar(u8, clean_actual, '/');

    while (true) {
        const p_opt = pat_it.next();
        const a_opt = act_it.next();
        if (p_opt == null and a_opt == null) return true;
        if (p_opt == null or a_opt == null) return false;

        const p_seg = p_opt.?;
        const a_seg = a_opt.?;
        if (p_seg.len > 1 and p_seg[0] == ':') {
            if (a_seg.len == 0) return false;
            if (out_count.* >= route_params_max) return false;
            out_params[out_count.*] = .{ .name = p_seg[1..], .value = a_seg };
            out_count.* += 1;
        } else if (!std.mem.eql(u8, p_seg, a_seg)) {
            return false;
        }
    }
}

pub fn Server(comptime config: ServerConfig) type {
    comptime {
        config.limits.validate();
        assert(config.routes.len > 0);
        for (config.routes) |r| {
            if (r.method_token) |tok| {
                assert(http_wire.isValidMethodToken(tok));
            }
        }
    }

    return struct {
        const Self = @This();
        const custom_healthz = hasExactRoute(config.routes, .GET, "/healthz");
        const custom_readyz = hasExactRoute(config.routes, .GET, "/readyz");

        draining: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        active_connections: u32 = 0,
        shed_count: u64 = 0,
        spans: telemetry.SpanRing(256) = .{},
        allow_buf: [maxAllowBufBytes(config.routes, config.intercept_probes)]u8 = undefined,

        pub fn beginDrain(self: *Self) void {
            self.draining.store(true, .release);
        }

        pub fn isOverloaded(self: *const Self) bool {
            const threshold: u32 = (config.limits.connections_max * @as(u32, config.limits.pool_shed_watermark_pct)) / 100;
            return self.active_connections >= threshold;
        }

        /// Pure in-memory dispatch: zero sockets, zero heap allocation, comptime route table.
        pub fn dispatchRaw(
            self: *Self,
            raw_http1: []const u8,
            peer_cert: ?*const tls.PeerCert,
            now_ns: i64,
        ) Response {
            return self.dispatchRawWithContext(raw_http1, peer_cert, now_ns, null, &.{});
        }

        /// Pure in-memory dispatch with caller-owned application state and scratch buffer.
        pub fn dispatchRawWithContext(
            self: *Self,
            raw_http1: []const u8,
            peer_cert: ?*const tls.PeerCert,
            now_ns: i64,
            app_ctx: ?*anyopaque,
            scratch: []u8,
        ) Response {
            const head_slice = raw_http1[0..@min(raw_http1.len, http_wire.header_bytes_max)];
            const parsed = http_wire.parseHttp1Head(head_slice) catch |err| {
                return switch (err) {
                    error.HeadersTooLarge, error.TooManyHeaders => .{ .status = 431, .body = .{ .slice = "headers too large" } },
                    else => .{ .status = 400, .body = .{ .slice = "bad request" } },
                };
            };

            const body_slice: []const u8 = if (parsed.body_offset <= raw_http1.len)
                raw_http1[parsed.body_offset..]
            else
                "";

            const q_idx = std.mem.indexOfScalar(u8, parsed.path, '?');
            const clean_path = if (q_idx) |q| parsed.path[0..q] else parsed.path;
            const query_slice = if (q_idx) |q| parsed.path[q + 1 ..] else "";

            if (config.intercept_probes) {
                if (!custom_healthz and parsed.method == .GET and std.mem.eql(u8, clean_path, "/healthz")) {
                    return .{ .status = 200, .body = .{ .slice = "ok" } };
                }
                if (parsed.method == .GET and std.mem.eql(u8, clean_path, "/readyz")) {
                    if (self.draining.load(.acquire)) {
                        return .{ .status = 503, .body = .{ .slice = "draining" }, .retry_after_sec = 5 };
                    }
                    if (!custom_readyz) {
                        return .{ .status = 200, .body = .{ .slice = "ready" } };
                    }
                }
            }

            if (self.isOverloaded()) {
                self.shed_count += 1;
                return .{ .status = 503, .body = .{ .slice = "overloaded" }, .retry_after_sec = 1 };
            }

            if (!config.allow_zero_rtt_mutations and parsed.early_data and !parsed.method.isIdempotent()) {
                return .{ .status = 425, .body = .{ .slice = "too early" } };
            }

            const trace = if (parsed.getHeader("traceparent")) |tp|
                telemetry.TraceContext.parseTraceparent(tp)
            else
                null;

            var ctx = RequestContext{
                .parsed = &parsed,
                .clean_path = clean_path,
                .query = query_slice,
                .body = body_slice,
                .app_ctx = app_ctx,
                .scratch = scratch,
                .peer_cert = peer_cert,
                .trace = trace,
                .now_ns = now_ns,
            };

            if (config.pre_route) |hook| {
                if (hook(&ctx)) |early_resp| {
                    if (trace) |t| {
                        _ = self.spans.push(.{
                            .trace_id = t.trace_id,
                            .span_id = t.span_id,
                            .start_ns = now_ns,
                            .duration_ns = 0,
                            .status_code = early_resp.status,
                        });
                    }
                    return early_resp;
                }
            }

            var matched_path = false;
            var allow_pos: usize = 0;
            var seen_allow: [config.routes.len + 1][]const u8 = undefined;
            var seen_allow_count: usize = 0;
            const probe_serves_get = config.intercept_probes and
                ((!custom_healthz and std.mem.eql(u8, clean_path, "/healthz")) or
                    (!custom_readyz and std.mem.eql(u8, clean_path, "/readyz")));
            if (probe_serves_get) {
                matched_path = true;
                @memcpy(self.allow_buf[0..3], "GET");
                allow_pos = 3;
                seen_allow[0] = "GET";
                seen_allow_count = 1;
            }
            inline for (config.routes) |route| {
                if (matchRoute(
                    route.path,
                    parsed.path,
                    &ctx.params,
                    &ctx.param_count,
                    &ctx.wildcard_rest,
                )) {
                    const method_matches = if (route.method_token) |tok|
                        std.mem.eql(u8, parsed.methodToken(), tok)
                    else
                        parsed.method == route.method;

                    if (method_matches) {
                        if (route.require_client_cert_prefix) |prefix| {
                            const cert = peer_cert orelse {
                                return .{ .status = 401, .body = .{ .slice = "client cert required" } };
                            };
                            if (!std.mem.startsWith(u8, cert.san_uri, prefix)) {
                                return .{ .status = 403, .body = .{ .slice = "forbidden identity" } };
                            }
                        }

                        const res = route.handler(&ctx);
                        if (trace) |t| {
                            _ = self.spans.push(.{
                                .trace_id = t.trace_id,
                                .span_id = t.span_id,
                                .start_ns = now_ns,
                                .duration_ns = 0,
                                .status_code = res.status,
                            });
                        }
                        return res;
                    }
                    matched_path = true;
                    const tok = comptime route.effectiveMethodToken();
                    var dup = false;
                    for (seen_allow[0..seen_allow_count]) |prev| {
                        if (std.mem.eql(u8, prev, tok)) {
                            dup = true;
                            break;
                        }
                    }
                    if (!dup) {
                        const sep: []const u8 = if (allow_pos > 0) ", " else "";
                        @memcpy(self.allow_buf[allow_pos..][0..sep.len], sep);
                        allow_pos += sep.len;
                        @memcpy(self.allow_buf[allow_pos..][0..tok.len], tok);
                        allow_pos += tok.len;
                        seen_allow[seen_allow_count] = tok;
                        seen_allow_count += 1;
                    }
                }
            }

            if (matched_path) {
                var resp = Response{
                    .status = 405,
                    .body = .{ .slice = "method not allowed" },
                };
                if (allow_pos > 0) {
                    _ = resp.addHeader("Allow", self.allow_buf[0..allow_pos]);
                }
                return resp;
            }

            return .{ .status = 404, .body = .{ .slice = "not found" } };
        }
    };
}

fn okHandler(_: *const RequestContext) Response {
    return .{ .status = 200, .body = .{ .slice = "job accepted" } };
}

fn jobByIdHandler(ctx: *const RequestContext) Response {
    const id = ctx.param("id") orelse return .{ .status = 400 };
    return .{ .status = 200, .body = .{ .slice = id } };
}

fn assetHandler(ctx: *const RequestContext) Response {
    const rest = ctx.wildcard_rest orelse return .{ .status = 404 };
    return .{ .status = 200, .body = .{ .slice = rest } };
}

test "comptime Server supports params, wildcards, mTLS, 0-RTT guard, shedding, and OTel" {
    const TestServer = Server(.{
        .limits = .{ .connections_max = 100, .pool_shed_watermark_pct = 90 },
        .routes = &.{
            .{
                .method = .POST,
                .path = "/api/internal/jobs",
                .handler = okHandler,
                .require_client_cert_prefix = "spiffe://myapp/",
            },
            .{
                .method = .GET,
                .path = "/api/jobs/:id",
                .handler = jobByIdHandler,
            },
            .{
                .method = .GET,
                .path = "/assets/*",
                .handler = assetHandler,
            },
        },
    });

    var srv = TestServer{};
    const valid_cert = tls.PeerCert{
        .subject_cn = "worker-1",
        .san_uri = "spiffe://myapp/worker-1",
        .serial = 42,
        .sha256 = @splat(0),
        .not_after_epoch = 9999,
    };

    const param_res = srv.dispatchRaw("GET /api/jobs/98765?verbose=1 HTTP/1.1\r\nHost: localhost\r\n\r\n", null, 100);
    try std.testing.expectEqual(@as(u16, 200), param_res.status);
    try std.testing.expectEqualStrings("98765", param_res.body.slice);

    const asset_res = srv.dispatchRaw("GET /assets/js/app.min.js HTTP/1.1\r\nHost: localhost\r\n\r\n", null, 100);
    try std.testing.expectEqual(@as(u16, 200), asset_res.status);
    try std.testing.expectEqualStrings("js/app.min.js", asset_res.body.slice);

    const req_raw =
        "POST /api/internal/jobs HTTP/1.1\r\n" ++
        "Host: internal.local\r\n" ++
        "traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n\r\n";

    try std.testing.expectEqual(@as(u16, 401), srv.dispatchRaw(req_raw, null, 100).status);
    try std.testing.expectEqual(@as(u16, 200), srv.dispatchRaw(req_raw, &valid_cert, 100).status);
    try std.testing.expectEqual(@as(u32, 1), srv.spans.len());

    const early_raw = "POST /api/internal/jobs HTTP/1.1\r\nHost: internal.local\r\nEarly-Data: 1\r\n\r\n";
    try std.testing.expectEqual(@as(u16, 425), srv.dispatchRaw(early_raw, &valid_cert, 100).status);

    srv.active_connections = 90;
    try std.testing.expectEqual(@as(u16, 503), srv.dispatchRaw(req_raw, &valid_cert, 100).status);
    try std.testing.expectEqual(@as(u64, 1), srv.shed_count);

    srv.beginDrain();
    try std.testing.expectEqual(@as(u16, 503), srv.dispatchRaw("GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n", null, 100).status);
    try std.testing.expectEqual(@as(u16, 200), srv.dispatchRaw("GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n", null, 100).status);
}

test "Server supports custom /healthz & /readyz handlers, pre_route hook, and Response.withHeaders" {
    const CustomServer = Server(.{
        .pre_route = struct {
            fn check(ctx: *const RequestContext) ?Response {
                if (std.mem.startsWith(u8, ctx.clean_path, "/mcp")) {
                    const ver = ctx.header("MCP-Protocol-Version") orelse {
                        return .{ .status = 400, .body = .{ .slice = "missing protocol version" } };
                    };
                    if (!std.mem.eql(u8, ver, "2025-06-18")) {
                        return .{ .status = 400, .body = .{ .slice = "unsupported protocol version" } };
                    }
                }
                return null;
            }
        }.check,
        .routes = &.{
            .{
                .method = .GET,
                .path = "/healthz",
                .handler = struct {
                    fn handle(_: *const RequestContext) Response {
                        const r = Response{
                            .status = 200,
                            .content_type = "application/json",
                            .body = .{ .slice = "{\"status\":\"healthy\"}" },
                        };
                        return r.withHeaders(&.{
                            .{ .name = "Cache-Control", .value = "no-store" },
                            .{ .name = "Access-Control-Allow-Origin", .value = "*" },
                        }) catch .{ .status = 500 };
                    }
                }.handle,
            },
            .{
                .method = .GET,
                .path = "/readyz",
                .handler = struct {
                    fn handle(_: *const RequestContext) Response {
                        return .{
                            .status = 200,
                            .content_type = "application/json",
                            .body = .{ .slice = "{\"ready\":true}" },
                        };
                    }
                }.handle,
            },
            .{
                .method = .POST,
                .path = "/mcp",
                .handler = struct {
                    fn handle(ctx: *const RequestContext) Response {
                        return .{ .status = 200, .body = .{ .slice = ctx.query } };
                    }
                }.handle,
            },
        },
    });

    var srv = CustomServer{};
    const hz = srv.dispatchRaw("GET /healthz HTTP/1.1\r\nHost: local\r\n\r\n", null, 10);
    try std.testing.expectEqual(@as(u16, 200), hz.status);
    try std.testing.expectEqualStrings("{\"status\":\"healthy\"}", hz.body.slice);
    try std.testing.expectEqual(@as(u32, 2), hz.header_count);

    const rz_ok = srv.dispatchRaw("GET /readyz HTTP/1.1\r\nHost: local\r\n\r\n", null, 15);
    try std.testing.expectEqual(@as(u16, 200), rz_ok.status);
    try std.testing.expectEqualStrings("{\"ready\":true}", rz_ok.body.slice);

    const bad_mcp = srv.dispatchRaw("POST /mcp?session=1 HTTP/1.1\r\nHost: local\r\n\r\n", null, 20);
    try std.testing.expectEqual(@as(u16, 400), bad_mcp.status);
    try std.testing.expectEqualStrings("missing protocol version", bad_mcp.body.slice);

    const ok_mcp = srv.dispatchRaw("POST /mcp?session=1 HTTP/1.1\r\nHost: local\r\nMCP-Protocol-Version: 2025-06-18\r\n\r\n", null, 30);
    try std.testing.expectEqual(@as(u16, 200), ok_mcp.status);
    try std.testing.expectEqualStrings("session=1", ok_mcp.body.slice);

    srv.beginDrain();
    const rz_drain = srv.dispatchRaw("GET /readyz HTTP/1.1\r\nHost: local\r\n\r\n", null, 40);
    try std.testing.expectEqual(@as(u16, 503), rz_drain.status);
    try std.testing.expectEqual(@as(?u32, 5), rz_drain.retry_after_sec);
    try std.testing.expectEqualStrings("draining", rz_drain.body.slice);
}

test "Response.sandboxedHtml and setCookie enforce fail-closed security invariants" {
    var r = try Response.sandboxedHtml("<h1>hi</h1>", "default-src 'none'");
    try std.testing.expectEqualStrings("text/html; charset=utf-8", r.content_type.?);
    try std.testing.expectEqual(@as(u32, 3), r.header_count);

    var cbuf: [256]u8 = undefined;
    const cookie = try r.setCookie(&cbuf, "sid", "abc123", 3600);
    try std.testing.expectEqualStrings("sid=abc123; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=3600", cookie);

    try std.testing.expectError(error.InvalidHeader, Response.sandboxedHtml("<p>x</p>", ""));
    try std.testing.expectError(error.InvalidHeader, Response.sandboxedHtml("<p>x</p>", "default-src 'none'\r\nX-Bad: 1"));
    try std.testing.expectError(error.InvalidHeader, r.setCookie(&cbuf, "sid", "bad;Path=/evil", null));
}

test {
    _ = admin_api;
    _ = serve;
    _ = static_dev_server;
    _ = stream_pump;
    _ = tls_pump;
    _ = @import("live_loopback.zig");
    _ = @import("sim_faults.zig");
}

test {
    _ = proxy;
    _ = snapshot;
    _ = route_preview;
    _ = conn_pipeline;
    _ = l4_frontdoor;
    _ = tls_filter;
}

fn stateMethodEchoHandler(ctx: *const RequestContext) Response {
    return .{ .status = 200, .body = .{ .slice = ctx.parsed.methodToken() } };
}

test "comptime Server dispatches extension methods (LOCK/UNLOCK) and returns 405 with Allow" {
    const ExtServer = Server(.{
        .routes = &.{
            .{ .method = .GET, .path = "/v1/apps", .handler = okHandler },
            .{ .method = .POST, .path = "/v1/apps", .handler = okHandler },
            .{ .method = .GET, .path = "/v1/state/:id", .handler = stateMethodEchoHandler },
            .{ .method = .OTHER, .method_token = "LOCK", .path = "/v1/state/:id", .handler = stateMethodEchoHandler },
            .{ .method = .OTHER, .method_token = "UNLOCK", .path = "/v1/state/:id", .handler = stateMethodEchoHandler },
        },
    });
    var srv: ExtServer = .{};

    // Extension methods reach registered handlers with exact wire token.
    const lock_res = srv.dispatchRaw("LOCK /v1/state/prod HTTP/1.1\r\nHost: ctrl\r\n\r\n", null, 100);
    try std.testing.expectEqual(@as(u16, 200), lock_res.status);
    try std.testing.expectEqualStrings("LOCK", lock_res.body.slice);

    const unlock_res = srv.dispatchRaw("UNLOCK /v1/state/prod HTTP/1.1\r\nHost: ctrl\r\n\r\n", null, 101);
    try std.testing.expectEqual(@as(u16, 200), unlock_res.status);
    try std.testing.expectEqualStrings("UNLOCK", unlock_res.body.slice);

    // Extension method against a route that only allows GET/POST returns 405 with Allow.
    const disallowed_res = srv.dispatchRaw("LOCK /v1/apps HTTP/1.1\r\nHost: ctrl\r\n\r\n", null, 102);
    try std.testing.expectEqual(@as(u16, 405), disallowed_res.status);
    var allow_found: ?[]const u8 = null;
    for (disallowed_res.headerSlice()) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "Allow")) allow_found = h.value;
    }
    try std.testing.expectEqualStrings("GET, POST", allow_found.?);

    // Unknown path still returns 404.
    const missing_res = srv.dispatchRaw("LOCK /v1/missing HTTP/1.1\r\nHost: ctrl\r\n\r\n", null, 103);
    try std.testing.expectEqual(@as(u16, 404), missing_res.status);
}

test "Server unions Allow across overlapping patterns and respects method_token on health probes" {
    const OverlapServer = Server(.{
        .routes = &.{
            .{ .method = .GET, .path = "/api/*", .handler = okHandler },
            .{ .method = .POST, .path = "/api/users", .handler = okHandler },
            .{ .method = .GET, .method_token = "LOCK", .path = "/healthz", .handler = stateMethodEchoHandler },
        },
    });
    var srv: OverlapServer = .{};

    const res = srv.dispatchRaw("DELETE /api/users HTTP/1.1\r\nHost: ctrl\r\n\r\n", null, 100);
    try std.testing.expectEqual(@as(u16, 405), res.status);
    var allow_found: ?[]const u8 = null;
    for (res.headerSlice()) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "Allow")) allow_found = h.value;
    }
    try std.testing.expectEqualStrings("GET, POST", allow_found.?);

    // A LOCK /healthz route must not suppress the built-in GET /healthz probe,
    // and DELETE /healthz includes both the built-in GET probe and LOCK in Allow.
    const hz = srv.dispatchRaw("GET /healthz HTTP/1.1\r\nHost: ctrl\r\n\r\n", null, 101);
    try std.testing.expectEqual(@as(u16, 200), hz.status);
    try std.testing.expectEqualStrings("ok", hz.body.slice);

    const hz_del = srv.dispatchRaw("DELETE /healthz HTTP/1.1\r\nHost: ctrl\r\n\r\n", null, 102);
    try std.testing.expectEqual(@as(u16, 405), hz_del.status);
    var hz_allow: ?[]const u8 = null;
    for (hz_del.headerSlice()) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "Allow")) hz_allow = h.value;
    }
    try std.testing.expectEqualStrings("GET, LOCK", hz_allow.?);

    // Format 405 over HTTP/1 wire and verify exact status reason.
    var wire_buf: [512]u8 = undefined;
    const wire = try formatHttp1Response(&res, &wire_buf);
    try std.testing.expect(std.mem.startsWith(u8, wire, "HTTP/1.1 405 Method Not Allowed\r\n"));

    // Four distinct 64-byte extension tokens on the same path must never truncate Allow.
    const t1 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const t2 = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    const t3 = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";
    const t4 = "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD";
    const LongAllowServer = Server(.{
        .routes = &.{
            .{ .method = .OTHER, .method_token = t1, .path = "/long", .handler = okHandler },
            .{ .method = .OTHER, .method_token = t2, .path = "/long", .handler = okHandler },
            .{ .method = .OTHER, .method_token = t3, .path = "/long", .handler = okHandler },
            .{ .method = .OTHER, .method_token = t4, .path = "/long", .handler = okHandler },
        },
    });
    var long_srv: LongAllowServer = .{};
    const long_res = long_srv.dispatchRaw("GET /long HTTP/1.1\r\nHost: ctrl\r\n\r\n", null, 103);
    try std.testing.expectEqual(@as(u16, 405), long_res.status);
    var long_allow: ?[]const u8 = null;
    for (long_res.headerSlice()) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "Allow")) long_allow = h.value;
    }
    try std.testing.expectEqualStrings(t1 ++ ", " ++ t2 ++ ", " ++ t3 ++ ", " ++ t4, long_allow.?);
}

test {
    _ = blocking_bridge;
}
