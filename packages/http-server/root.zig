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
pub const PumpServer = serve.PumpServer;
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
pub const upload = @import("upload.zig");

pub const route_params_max: u32 = 8;
/// Room for the entire relayed field section plus generated Allow-Origin and Vary.
pub const response_headers_max: u32 = http_wire.headers_max + 2;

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
    /// Declared body size; set only for a stream route's `open` callback.
    content_length: ?u64 = null,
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

pub const response_header_name_max: usize = http_wire.header_bytes_max;

pub fn isCleanHeaderToken(name: []const u8) bool {
    return name.len <= response_header_name_max and http_wire.framing.isFieldName(name);
}

pub fn isCleanHeaderValue(value: []const u8) bool {
    return http_wire.framing.isFieldValue(value);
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
    /// For a `streamRoute` this answers 501 so direct and buffered callers never open the upload.
    handler: HandlerFn,
    require_client_cert_prefix: ?[]const u8 = null,
    /// Set only by `streamRoute`.
    stream: ?Stream = null,

    pub const Stream = struct {
        open: upload.OpenFn,
        max_body_bytes: u64,
    };

    pub fn effectiveMethodToken(comptime self: RouteDef) []const u8 {
        return self.method_token orelse self.method.asText();
    }
};

/// Route whose body is handed to an `upload.Sink` instead of being buffered.
/// `max_body_bytes` is independent of the listener's buffered body limit.
pub const StreamRoute = struct {
    method: http_wire.Method,
    method_token: ?[]const u8 = null,
    path: []const u8,
    max_body_bytes: u64,
    open: upload.OpenFn,
    require_client_cert_prefix: ?[]const u8 = null,
};

pub fn streamRoute(def: StreamRoute) RouteDef {
    return .{
        .method = def.method,
        .method_token = def.method_token,
        .path = def.path,
        .handler = streamOnlyHandler,
        .require_client_cert_prefix = def.require_client_cert_prefix,
        .stream = .{ .open = def.open, .max_body_bytes = def.max_body_bytes },
    };
}

fn streamOnlyHandler(_: *const RequestContext) Response {
    return .{ .status = 501, .body = .{ .slice = "streaming route not supported by this listener" } };
}

pub const ServerConfig = struct {
    limits: core_io.Limits = .{},
    allow_zero_rtt_mutations: bool = false,
    intercept_probes: bool = true,
    pre_route: ?PreRouteFn = null,
    routes: []const RouteDef,
    /// Concurrent stream route bodies; unused without stream routes.
    max_active_uploads: usize = 32,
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

/// Stream routes keep the internal 501 handler; ordinary routes never borrow it.
fn routeShapeValid(comptime r: RouteDef) bool {
    return (r.handler == streamOnlyHandler) == (r.stream != null);
}

fn hasStreamRoutes(comptime routes: []const RouteDef) bool {
    for (routes) |r| {
        if (r.stream != null) return true;
    }
    return false;
}

fn methodMatches(comptime route: RouteDef, method: http_wire.Method, method_token: []const u8) bool {
    return if (route.method_token) |tok|
        std.mem.eql(u8, method_token, tok)
    else
        method == route.method;
}

/// Whether every `Expect` field, repeated or comma-joined, asks only for
/// `100-continue`; null when any expectation is unsupported.
fn expectsContinue(parsed: *const http_wire.ParsedRequest) ?bool {
    var expect_continue = false;
    for (parsed.headers[0..parsed.header_count]) |field| {
        if (!std.ascii.eqlIgnoreCase(field.name, "Expect")) continue;
        var items = std.mem.splitScalar(u8, field.value, ',');
        while (items.next()) |item| {
            const value = std.mem.trim(u8, item, " \t");
            if (value.len == 0) continue;
            if (!std.ascii.eqlIgnoreCase(value, "100-continue")) return null;
            expect_continue = true;
        }
    }
    return expect_continue;
}

/// HTTP/1.0 clients cannot expect `100 Continue` (RFC 9110, section 10.1.1).
fn isHttp10(head: []const u8) bool {
    const line = head[0 .. std.mem.indexOf(u8, head, "\r\n") orelse head.len];
    return std.mem.endsWith(u8, line, " HTTP/1.0");
}

fn clientCertRejection(comptime route: RouteDef, peer_cert: ?*const tls.PeerCert) ?Response {
    const prefix = route.require_client_cert_prefix orelse return null;
    const cert = peer_cert orelse return .{ .status = 401, .body = .{ .slice = "client cert required" } };
    if (!std.mem.startsWith(u8, cert.san_uri, prefix)) {
        return .{ .status = 403, .body = .{ .slice = "forbidden identity" } };
    }
    return null;
}

/// Answer for `/readyz` and for requests refused once a server stops taking work.
pub const draining_response: Response = .{ .status = 503, .body = .{ .slice = "draining" }, .retry_after_sec = 5 };

pub fn Server(comptime config: ServerConfig) type {
    const has_stream_routes = comptime hasStreamRoutes(config.routes);
    comptime {
        config.limits.validate();
        assert(config.routes.len > 0);
        for (config.routes) |r| {
            if (r.method_token) |tok| {
                assert(http_wire.isValidMethodToken(tok));
            }
            if (!routeShapeValid(r)) {
                @compileError("route '" ++ r.path ++ "' must be built by streamRoute() alone or set its own .handler");
            }
            if (r.stream) |s| {
                if (s.max_body_bytes == 0) @compileError("stream route '" ++ r.path ++ "' needs max_body_bytes > 0");
            }
        }
        if (has_stream_routes) {
            if (config.pre_route != null) {
                @compileError("pre_route may read request bodies, which stream routes never buffer; " ++
                    "move the check into each stream route's open callback or each handler");
            }
            if (config.max_active_uploads == 0) {
                @compileError("max_active_uploads must be > 0 when stream routes are configured");
            }
        }
    }

    return struct {
        const Self = @This();
        const custom_healthz = hasExactRoute(config.routes, .GET, "/healthz");
        const custom_readyz = hasExactRoute(config.routes, .GET, "/readyz");

        /// Stream route bodies a driver may hold open at once; 0 without stream routes.
        pub const upload_capacity: usize = if (has_stream_routes) config.max_active_uploads else 0;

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

        /// Built-in probes answer these requests before any route sees them.
        fn probeOwns(method: http_wire.Method, clean_path: []const u8) bool {
            if (!config.intercept_probes or method != .GET) return false;
            return (!custom_healthz and std.mem.eql(u8, clean_path, "/healthz")) or
                (!custom_readyz and std.mem.eql(u8, clean_path, "/readyz"));
        }

        fn selectStream(
            method: http_wire.Method,
            method_token: []const u8,
            target: []const u8,
            out_params: *[route_params_max]RouteParam,
            out_count: *u32,
            out_wildcard: *?[]const u8,
        ) ?usize {
            if (comptime !has_stream_routes) return null;
            const clean_path = if (std.mem.indexOfScalar(u8, target, '?')) |q| target[0..q] else target;
            if (probeOwns(method, clean_path)) return null;
            inline for (config.routes, 0..) |route, i| {
                if (matchRoute(route.path, target, out_params, out_count, out_wildcard) and
                    methodMatches(route, method, method_token)) return if (route.stream != null) i else null;
            }
            return null;
        }

        /// Side-effect-free body selector for `StreamPump.setApplicationBodyPolicy`.
        /// Takes the exact wire method token and the raw target, query included.
        pub fn wantsStream(method_token: []const u8, raw_target: []const u8) bool {
            if (comptime !has_stream_routes) return false;
            if (!http_wire.isValidMethodToken(method_token)) return false;
            const method = http_wire.Method.parse(method_token) orelse .OTHER;
            var params: [route_params_max]RouteParam = undefined;
            var param_count: u32 = 0;
            var wildcard: ?[]const u8 = null;
            return selectStream(method, method_token, raw_target, &params, &param_count, &wildcard) != null;
        }

        /// Head-only admission. Returns `.buffered` without side effects unless
        /// `raw` selects a stream route; dispatch such requests as usual. A
        /// selected request passes drain, overload, early-data, client-cert,
        /// `Expect`, declared-size and capacity checks before `open` runs.
        /// Rejections borrow `raw` and `scratch` until encoded.
        pub fn openUpload(
            self: *Self,
            raw: []const u8,
            peer_cert: ?*const tls.PeerCert,
            now_ns: i64,
            app_ctx: ?*anyopaque,
            scratch: []u8,
            content_length: ?u64,
            capacity_available: bool,
        ) upload.Admission {
            return self.openUploadWithDeadline(raw, peer_cert, now_ns, app_ctx, scratch, content_length, capacity_available, null);
        }

        /// Apply the absolute request deadline only after selecting a stream route.
        pub fn openUploadWithDeadline(
            self: *Self,
            raw: []const u8,
            peer_cert: ?*const tls.PeerCert,
            now_ns: i64,
            app_ctx: ?*anyopaque,
            scratch: []u8,
            content_length: ?u64,
            capacity_available: bool,
            deadline_ns: ?i64,
        ) upload.Admission {
            if (comptime !has_stream_routes) return .buffered;
            const head_slice = raw[0..@min(raw.len, http_wire.header_bytes_max)];
            const parsed = http_wire.parseHttp1Head(head_slice) catch return .buffered;
            var ctx = RequestContext{
                .parsed = &parsed,
                .app_ctx = app_ctx,
                .scratch = scratch,
                .peer_cert = peer_cert,
                .now_ns = now_ns,
                .content_length = parsed.content_length orelse content_length,
            };
            const idx = selectStream(
                parsed.method,
                parsed.methodToken(),
                parsed.path,
                &ctx.params,
                &ctx.param_count,
                &ctx.wildcard_rest,
            ) orelse return .buffered;
            if (deadline_ns) |deadline| {
                if (now_ns >= deadline) return rejectUpload(.{ .status = 408 });
            }
            const q_idx = std.mem.indexOfScalar(u8, parsed.path, '?');
            ctx.clean_path = if (q_idx) |q| parsed.path[0..q] else parsed.path;
            ctx.query = if (q_idx) |q| parsed.path[q + 1 ..] else "";

            if (self.draining.load(.acquire)) {
                return rejectUpload(draining_response);
            }
            if (self.isOverloaded()) {
                self.shed_count += 1;
                return rejectUpload(.{ .status = 503, .body = .{ .slice = "overloaded" }, .retry_after_sec = 1 });
            }
            if (!config.allow_zero_rtt_mutations and parsed.early_data and !parsed.method.isIdempotent()) {
                return rejectUpload(.{ .status = 425, .body = .{ .slice = "too early" } });
            }
            inline for (config.routes, 0..) |route, i| {
                if (route.stream) |stream| {
                    if (i == idx) return admitUpload(route, stream, &ctx, capacity_available, isHttp10(head_slice));
                }
            }
            unreachable;
        }

        fn rejectUpload(response: Response) upload.Admission {
            return .{ .reject = .{ .response = response } };
        }

        fn admitUpload(
            comptime route: RouteDef,
            comptime stream: RouteDef.Stream,
            ctx: *RequestContext,
            capacity_available: bool,
            http10: bool,
        ) upload.Admission {
            if (clientCertRejection(route, ctx.peer_cert)) |resp| return rejectUpload(resp);
            const expect_continue = expectsContinue(ctx.parsed) orelse
                return rejectUpload(.{ .status = 417, .body = .{ .slice = "expectation failed" } });
            if (ctx.content_length) |len| {
                if (len > stream.max_body_bytes) {
                    return rejectUpload(.{ .status = 413, .body = .{ .slice = "payload too large" } });
                }
            }
            if (!capacity_available) {
                return rejectUpload(.{ .status = 503, .body = .{ .slice = "upload capacity exhausted" }, .retry_after_sec = 1 });
            }
            ctx.trace = if (ctx.parsed.getHeader("traceparent")) |tp|
                telemetry.TraceContext.parseTraceparent(tp)
            else
                null;
            switch (stream.open(ctx)) {
                .reject => |resp| return .{ .reject = .{ .response = resp, .trace = ctx.trace } },
                .accept => |sink| return .{ .accepted = .{
                    .sink = sink,
                    .max_body_bytes = stream.max_body_bytes,
                    .expect_continue = expect_continue and !http10 and ctx.content_length != 0,
                    .trace = ctx.trace,
                } },
            }
        }

        /// Records the span of an upload once its final status is known.
        pub fn recordUpload(self: *Self, trace: ?telemetry.TraceContext, start_ns: i64, end_ns: i64, status: u16) void {
            const t = trace orelse return;
            _ = self.spans.push(.{
                .trace_id = t.trace_id,
                .span_id = t.span_id,
                .start_ns = start_ns,
                .duration_ns = @intCast(@max(end_ns -| start_ns, 0)),
                .status_code = status,
            });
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
                        return draining_response;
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
                if (matchRoute(route.path, parsed.path, &ctx.params, &ctx.param_count, &ctx.wildcard_rest)) {
                    if (methodMatches(route, parsed.method, parsed.methodToken())) {
                        if (clientCertRejection(route, peer_cert)) |resp| return resp;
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

const UploadLog = struct {
    opens: u32 = 0,
    reject_next: bool = false,
    id: []const u8 = "",
    query: []const u8 = "",
    wildcard: ?[]const u8 = null,
    body_len: usize = 0,
    content_length: ?u64 = null,
    method: []const u8 = "",
    finished: u32 = 0,

    fn open(ctx: *const RequestContext) upload.OpenResult {
        const log = ctx.appState(UploadLog).?;
        log.opens += 1;
        log.id = ctx.param("id") orelse "";
        log.query = ctx.query;
        log.wildcard = ctx.wildcard_rest;
        log.body_len = ctx.body.len;
        log.content_length = ctx.content_length;
        log.method = ctx.parsed.methodToken();
        if (log.reject_next) return .{ .reject = .{ .status = 409, .body = .{ .slice = "exists" } } };
        return .{ .accept = .{
            .context = log,
            .reserve = reserve,
            .return_grant = returnGrant,
            .finish = finish,
            .abort = abort,
        } };
    }

    fn reserve(_: *anyopaque, _: usize) upload.Reservation {
        return .{ .wait = .{ .until_ns = 0 } };
    }

    fn returnGrant(_: *anyopaque, _: usize) void {}

    fn finish(context: *anyopaque) upload.Completion {
        const log: *UploadLog = @ptrCast(@alignCast(context));
        log.finished += 1;
        return .{ .done = .{ .status = 201 } };
    }

    fn abort(_: *anyopaque, _: upload.AbortReason) void {}
};

const UploadServer = Server(.{
    .limits = .{ .connections_max = 100, .pool_shed_watermark_pct = 90 },
    .max_active_uploads = 4,
    .routes = &.{
        .{ .method = .PUT, .path = "/objects/manifest", .handler = okHandler },
        streamRoute(.{ .method = .PUT, .path = "/objects/:id", .max_body_bytes = 8 * 1024 * 1024 * 1024, .open = UploadLog.open }),
        .{ .method = .GET, .path = "/objects/:id", .handler = jobByIdHandler },
        streamRoute(.{ .method = .POST, .path = "/bulk/*", .max_body_bytes = 64, .open = UploadLog.open }),
        streamRoute(.{ .method = .OTHER, .method_token = "MKOBJ", .path = "/objects/:id", .max_body_bytes = 64, .open = UploadLog.open }),
        streamRoute(.{
            .method = .PUT,
            .path = "/secure/:id",
            .max_body_bytes = 64,
            .open = UploadLog.open,
            .require_client_cert_prefix = "spiffe://myapp/",
        }),
        streamRoute(.{ .method = .POST, .path = "/healthz", .max_body_bytes = 64, .open = UploadLog.open }),
    },
});

fn expectReject(admission: upload.Admission, status: u16, body: []const u8) !void {
    try std.testing.expect(admission == .reject);
    try std.testing.expectEqual(status, admission.reject.response.status);
    try std.testing.expectEqualStrings(body, admission.reject.response.body.slice);
}

test "stream route selection follows method tokens, route order, parameters, wildcards and probes" {
    try std.testing.expectEqual(@as(usize, 4), UploadServer.upload_capacity);

    try std.testing.expect(UploadServer.wantsStream("PUT", "/objects/42"));
    try std.testing.expect(UploadServer.wantsStream("PUT", "/objects/42?part=1&x=/y"));
    try std.testing.expect(UploadServer.wantsStream("MKOBJ", "/objects/42?a=b"));
    try std.testing.expect(UploadServer.wantsStream("POST", "/bulk/a/b?c"));
    try std.testing.expect(UploadServer.wantsStream("POST", "/healthz"));

    // An earlier buffered route wins over a later stream pattern.
    try std.testing.expect(!UploadServer.wantsStream("PUT", "/objects/manifest"));
    try std.testing.expect(!UploadServer.wantsStream("PUT", "/objects/manifest?x=1"));
    try std.testing.expect(!UploadServer.wantsStream("GET", "/objects/42"));
    try std.testing.expect(!UploadServer.wantsStream("put", "/objects/42"));
    try std.testing.expect(!UploadServer.wantsStream("POST", "/objects/42"));
    try std.testing.expect(!UploadServer.wantsStream("PUT", "/objects/"));
    try std.testing.expect(!UploadServer.wantsStream("PUT", "/objects/42/x"));
    try std.testing.expect(!UploadServer.wantsStream("PUT", "/objects?id=1"));
    try std.testing.expect(!UploadServer.wantsStream("PUT", "http://h/objects/42"));
    try std.testing.expect(!UploadServer.wantsStream("POST", "/bulk"));
    try std.testing.expect(!UploadServer.wantsStream("GET", "/healthz"));
    try std.testing.expect(!UploadServer.wantsStream("P UT", "/objects/42"));
    try std.testing.expect(!UploadServer.wantsStream("", "/objects/42"));

    // The selector is pure: it neither sheds nor records while overloaded or draining.
    var srv: UploadServer = .{};
    srv.active_connections = 95;
    srv.beginDrain();
    try std.testing.expect(UploadServer.wantsStream("PUT", "/objects/42"));
    try std.testing.expectEqual(@as(u64, 0), srv.shed_count);
}

test "openUpload admits stream routes with a head-only context and leaves other requests buffered" {
    var srv: UploadServer = .{};
    var log: UploadLog = .{};
    var scratch: [64]u8 = undefined;

    const raw =
        "PUT /objects/abc?part=2 HTTP/1.1\r\n" ++
        "Host: store\r\n" ++
        "Content-Length: 5\r\n" ++
        "expect: 100-Continue\r\n" ++
        "traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n\r\nhello";
    const admission = srv.openUpload(raw, null, 500, &log, &scratch, 5, true);
    try std.testing.expect(admission == .accepted);
    const accepted = admission.accepted;
    try std.testing.expectEqual(@as(u64, 8 * 1024 * 1024 * 1024), accepted.max_body_bytes);
    try std.testing.expect(accepted.expect_continue);
    try std.testing.expectEqual(@as(u8, 0xb7), accepted.trace.?.span_id[7]);
    try std.testing.expectEqual(@as(u32, 1), log.opens);
    try std.testing.expectEqualStrings("abc", log.id);
    try std.testing.expectEqualStrings("part=2", log.query);
    try std.testing.expectEqualStrings("PUT", log.method);
    try std.testing.expectEqual(@as(usize, 0), log.body_len);
    try std.testing.expectEqual(@as(?u64, 5), log.content_length);
    // Spans for accepted uploads are recorded by the driver at completion.
    try std.testing.expectEqual(@as(u32, 0), srv.spans.len());
    try std.testing.expect(accepted.sink.finish(accepted.sink.context) == .done);
    try std.testing.expectEqual(@as(u32, 1), log.finished);

    srv.recordUpload(accepted.trace, 500, 1_700, 201);
    try std.testing.expectEqual(@as(u32, 1), srv.spans.len());
    srv.recordUpload(null, 500, 1_700, 201);
    srv.recordUpload(accepted.trace, 10, 5, 500);
    try std.testing.expectEqual(@as(u32, 2), srv.spans.len());

    const unknown_len = srv.openUpload("MKOBJ /objects/x HTTP/1.1\r\nHost: s\r\nTransfer-Encoding: chunked\r\n\r\n", null, 1, &log, &scratch, null, true);
    try std.testing.expect(unknown_len == .accepted);
    try std.testing.expect(!unknown_len.accepted.expect_continue);
    try std.testing.expectEqual(@as(?u64, null), log.content_length);
    try std.testing.expectEqualStrings("MKOBJ", log.method);

    const wildcard = srv.openUpload("POST /bulk/a/b HTTP/1.1\r\nHost: s\r\nContent-Length: 0\r\n\r\n", null, 1, &log, &scratch, 0, true);
    try std.testing.expect(wildcard == .accepted);
    try std.testing.expectEqualStrings("a/b", log.wildcard.?);
    try std.testing.expectEqual(@as(u32, 3), log.opens);

    // Unselected methods, earlier buffered routes, probes, unknown paths and
    // malformed heads stay buffered with no callback, shedding or span.
    srv.active_connections = 95;
    const buffered = [_][]const u8{
        "GET /objects/abc HTTP/1.1\r\nHost: s\r\n\r\n",
        "PUT /objects/manifest HTTP/1.1\r\nHost: s\r\nContent-Length: 1\r\n\r\nx",
        "DELETE /objects/abc HTTP/1.1\r\nHost: s\r\n\r\n",
        "GET /healthz HTTP/1.1\r\nHost: s\r\n\r\n",
        "PUT /missing HTTP/1.1\r\nHost: s\r\n\r\n",
        "PUT /objects/abc HTTP/1.1\r\n\r\n",
        "PUT /objects/abc",
    };
    for (buffered) |req| {
        try std.testing.expect(srv.openUpload(req, null, 1, &log, &scratch, 1, true) == .buffered);
    }
    try std.testing.expectEqual(@as(u32, 3), log.opens);
    try std.testing.expectEqual(@as(u64, 0), srv.shed_count);
    try std.testing.expectEqual(@as(u32, 2), srv.spans.len());
}

test "openUpload distinguishes explicit zero from unknown length without an event hint" {
    var srv: UploadServer = .{};
    var log: UploadLog = .{};
    var scratch: [64]u8 = undefined;
    const head = "PUT /objects/a HTTP/1.1\r\nHost: s\r\n";
    const expect = "Expect: 100-continue\r\n\r\n";

    const empty = srv.openUpload(head ++ "Content-Length: 0\r\n" ++ expect, null, 1, &log, &scratch, null, true);
    try std.testing.expect(empty == .accepted);
    try std.testing.expectEqual(@as(?u64, 0), log.content_length);
    try std.testing.expect(!empty.accepted.expect_continue);

    const unknown = srv.openUpload(head ++ expect, null, 1, &log, &scratch, null, true);
    try std.testing.expect(unknown == .accepted);
    try std.testing.expectEqual(@as(?u64, null), log.content_length);
    try std.testing.expect(unknown.accepted.expect_continue);

    try expectReject(srv.openUpload(head ++ "Content-Length: 0\r\nExpect: other\r\n\r\n", null, 1, &log, &scratch, null, true), 417, "expectation failed");
    try std.testing.expectEqual(@as(u32, 2), log.opens);
}

test "openUpload ignores 100-continue from HTTP/1.0 but still validates the expectation" {
    var srv: UploadServer = .{};
    var log: UploadLog = .{};
    var scratch: [64]u8 = undefined;
    const fields = "Host: s\r\nContent-Length: 5\r\n";

    const old = srv.openUpload("PUT /objects/a HTTP/1.0\r\n" ++ fields ++ "Expect: 100-continue\r\n\r\n", null, 1, &log, &scratch, 5, true);
    try std.testing.expect(old == .accepted);
    try std.testing.expect(!old.accepted.expect_continue);
    try std.testing.expectEqual(@as(?u64, 5), log.content_length);
    try expectReject(srv.openUpload("PUT /objects/a HTTP/1.0\r\n" ++ fields ++ "Expect: 100-continue, x\r\n\r\n", null, 1, &log, &scratch, 5, true), 417, "expectation failed");
    const current = srv.openUpload("PUT /objects/a HTTP/1.1\r\n" ++ fields ++ "Via: HTTP/1.0 x\r\nExpect: 100-continue\r\n\r\n", null, 1, &log, &scratch, 5, true);
    try std.testing.expect(current.accepted.expect_continue);
    try std.testing.expectEqual(@as(u32, 2), log.opens);
}

test "openUpload checks the declared size without a hint and keeps a hint without a header" {
    var srv: UploadServer = .{};
    var log: UploadLog = .{};
    var scratch: [64]u8 = undefined;
    const head = "POST /bulk/x HTTP/1.1\r\nHost: s\r\n";

    try expectReject(srv.openUpload(head ++ "Content-Length: 65\r\n\r\n", null, 1, &log, &scratch, null, true), 413, "payload too large");
    try std.testing.expectEqual(@as(u32, 0), log.opens);
    const declared = srv.openUpload(head ++ "Content-Length: 64\r\nExpect: 100-continue\r\n\r\n", null, 1, &log, &scratch, null, true);
    try std.testing.expect(declared == .accepted);
    try std.testing.expectEqual(@as(?u64, 64), log.content_length);
    try std.testing.expect(declared.accepted.expect_continue);
    try std.testing.expect(srv.openUpload(head ++ "\r\n", null, 1, &log, &scratch, 7, true) == .accepted);
    try std.testing.expectEqual(@as(?u64, 7), log.content_length);
}

test "openUpload enforces head policy, size, Expect and capacity before the open callback" {
    var srv: UploadServer = .{};
    var log: UploadLog = .{};
    var scratch: [64]u8 = undefined;
    const put = "PUT /objects/abc HTTP/1.1\r\nHost: s\r\n\r\n";
    const secure = "PUT /secure/abc HTTP/1.1\r\nHost: s\r\n\r\n";
    const good_cert = tls.PeerCert{
        .subject_cn = "worker-1",
        .san_uri = "spiffe://myapp/worker-1",
        .serial = 1,
        .sha256 = @splat(0),
        .not_after_epoch = 9999,
    };
    const bad_cert = tls.PeerCert{
        .subject_cn = "other",
        .san_uri = "spiffe://other/worker",
        .serial = 2,
        .sha256 = @splat(0),
        .not_after_epoch = 9999,
    };

    try expectReject(srv.openUpload(secure, null, 1, &log, &scratch, 1, true), 401, "client cert required");
    try expectReject(srv.openUpload(secure, &bad_cert, 1, &log, &scratch, 1, true), 403, "forbidden identity");
    try std.testing.expect(srv.openUpload(secure, &good_cert, 1, &log, &scratch, 1, true) == .accepted);
    try std.testing.expectEqual(@as(u32, 1), log.opens);

    try expectReject(srv.openUpload("POST /bulk/x HTTP/1.1\r\nHost: s\r\n\r\n", null, 1, &log, &scratch, 65, true), 413, "payload too large");
    try std.testing.expect(srv.openUpload("POST /bulk/x HTTP/1.1\r\nHost: s\r\n\r\n", null, 1, &log, &scratch, 64, true) == .accepted);
    try expectReject(srv.openUpload("PUT /objects/a HTTP/1.1\r\nHost: s\r\nExpect: 101-upgrade\r\n\r\n", null, 1, &log, &scratch, 1, true), 417, "expectation failed");
    const empty_expect = srv.openUpload("PUT /objects/a HTTP/1.1\r\nHost: s\r\nExpect:\r\n\r\n", null, 1, &log, &scratch, 1, true);
    try std.testing.expect(!empty_expect.accepted.expect_continue);
    const unsupported_expects = [_][]const u8{
        "Expect: 100-continue\r\nExpect: 101-upgrade\r\n",
        "Expect:\r\nExpect: 100-continue\r\nexpect: x\r\n",
        "Expect: 100-continue, 101-upgrade\r\n",
        "Expect: 100-continue,,x\r\n",
    };
    for (unsupported_expects) |fields| {
        var req: [96]u8 = undefined;
        const raw = try std.fmt.bufPrint(&req, "PUT /objects/a HTTP/1.1\r\nHost: s\r\n{s}\r\n", .{fields});
        try expectReject(srv.openUpload(raw, null, 1, &log, &scratch, 1, true), 417, "expectation failed");
    }
    // Repeated continue expectations still yield one interim response.
    const repeated = srv.openUpload("PUT /objects/a HTTP/1.1\r\nHost: s\r\nExpect:\r\nExpect: 100-continue, 100-CONTINUE\r\nEXPECT: 100-continue\r\n\r\n", null, 1, &log, &scratch, 1, true);
    try std.testing.expect(repeated.accepted.expect_continue);
    try expectReject(srv.openUpload(put, null, 1, &log, &scratch, 1, false), 503, "upload capacity exhausted");
    try std.testing.expectEqual(@as(u32, 4), log.opens);

    // Mutating uploads never start from early data unless the server allows it.
    const early_post = "POST /bulk/x HTTP/1.1\r\nHost: s\r\nEarly-Data: 1\r\n\r\n";
    try expectReject(srv.openUpload(early_post, null, 1, &log, &scratch, 1, true), 425, "too early");
    try expectReject(srv.openUpload("PUT /objects/a HTTP/1.1\r\nHost: s\r\nEarly-Data: 1\r\n\r\n", null, 1, &log, &scratch, 1, true), 425, "too early");
    const EarlyServer = Server(.{ .allow_zero_rtt_mutations = true, .routes = &.{
        streamRoute(.{ .method = .POST, .path = "/bulk/*", .max_body_bytes = 64, .open = UploadLog.open }),
    } });
    var early_srv: EarlyServer = .{};
    try std.testing.expect(early_srv.openUpload(early_post, null, 1, &log, &scratch, 1, true) == .accepted);
    try std.testing.expectEqual(@as(u32, 5), log.opens);

    log.reject_next = true;
    const traced = "PUT /objects/dup HTTP/1.1\r\nHost: s\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n\r\n";
    const refused = srv.openUpload(traced, null, 7, &log, &scratch, 1, true);
    try expectReject(refused, 409, "exists");
    try std.testing.expectEqual(0xb7, refused.reject.trace.?.span_id[7]);
    try std.testing.expectEqual(0, srv.spans.len());
    log.reject_next = false;

    srv.active_connections = 90;
    try expectReject(srv.openUpload(put, null, 1, &log, &scratch, 1, true), 503, "overloaded");
    try std.testing.expectEqual(@as(u64, 1), srv.shed_count);
    srv.active_connections = 0;

    srv.beginDrain();
    const drained = srv.openUpload(traced, null, 1, &log, &scratch, 1, true);
    try expectReject(drained, 503, "draining");
    try std.testing.expect(drained.reject.trace == null);
    try std.testing.expectEqual(0, srv.spans.len());
    try std.testing.expectEqual(@as(?u32, 5), drained.reject.response.retry_after_sec);
    try std.testing.expectEqual(@as(u32, 6), log.opens);
    try std.testing.expectEqual(@as(u64, 1), srv.shed_count);
}

test "buffered dispatch keeps 404/405 and Allow for stream routes but never opens them" {
    var srv: UploadServer = .{};
    var log: UploadLog = .{};

    const direct = srv.dispatchRawWithContext("PUT /objects/abc HTTP/1.1\r\nHost: s\r\nContent-Length: 2\r\n\r\nhi", null, 1, &log, &.{});
    try std.testing.expectEqual(@as(u16, 501), direct.status);
    const traced = srv.dispatchRawWithContext(
        "MKOBJ /objects/abc?x=1 HTTP/1.1\r\nHost: s\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n\r\n",
        null,
        1,
        &log,
        &.{},
    );
    try std.testing.expectEqual(@as(u16, 501), traced.status);
    try std.testing.expectEqual(@as(u32, 1), srv.spans.len());
    try std.testing.expectEqual(@as(u32, 0), log.opens);
    try std.testing.expectEqual(@as(u16, 401), srv.dispatchRaw("PUT /secure/abc HTTP/1.1\r\nHost: s\r\n\r\n", null, 1).status);

    const manifest = srv.dispatchRaw("PUT /objects/manifest HTTP/1.1\r\nHost: s\r\n\r\n", null, 1);
    try std.testing.expectEqualStrings("job accepted", manifest.body.slice);
    const get = srv.dispatchRaw("GET /objects/abc?x=1 HTTP/1.1\r\nHost: s\r\n\r\n", null, 1);
    try std.testing.expectEqualStrings("abc", get.body.slice);
    try std.testing.expectEqualStrings("ok", srv.dispatchRaw("GET /healthz HTTP/1.1\r\nHost: s\r\n\r\n", null, 1).body.slice);

    const not_allowed = srv.dispatchRaw("DELETE /objects/abc HTTP/1.1\r\nHost: s\r\n\r\n", null, 1);
    try std.testing.expectEqual(@as(u16, 405), not_allowed.status);
    try std.testing.expectEqualStrings("Allow", not_allowed.headerSlice()[0].name);
    try std.testing.expectEqualStrings("PUT, GET, MKOBJ", not_allowed.headerSlice()[0].value);
    const probe_allow = srv.dispatchRaw("DELETE /healthz HTTP/1.1\r\nHost: s\r\n\r\n", null, 1);
    try std.testing.expectEqualStrings("GET, POST", probe_allow.headerSlice()[0].value);
    try std.testing.expectEqual(@as(u16, 404), srv.dispatchRaw("PUT /bulk HTTP/1.1\r\nHost: s\r\n\r\n", null, 1).status);
}

test "route handlers stay directly callable and stream routes never open through them" {
    const legacy: RouteDef = .{ .method = .GET, .path = "/objects/:id", .handler = jobByIdHandler };
    const stream = comptime streamRoute(.{ .method = .PUT, .path = "/objects/:id", .max_body_bytes = 1, .open = UploadLog.open });
    const parsed = try http_wire.parseHttp1Head("PUT /objects/7 HTTP/1.1\r\nHost: s\r\n\r\n");
    var log: UploadLog = .{};
    var ctx: RequestContext = .{ .parsed = &parsed, .app_ctx = &log, .param_count = 1 };
    ctx.params[0] = .{ .name = "id", .value = "7" };

    const handler: HandlerFn = legacy.handler;
    try std.testing.expectEqualStrings("7", handler(&ctx).body.slice);
    try std.testing.expectEqual(@as(u16, 501), stream.handler(&ctx).status);
    try std.testing.expectEqual(@as(u32, 0), log.opens);
    try std.testing.expect(stream.stream.?.max_body_bytes == 1);

    comptime {
        assert(routeShapeValid(legacy) and routeShapeValid(stream));
        var hand_built = legacy;
        hand_built.stream = stream.stream;
        assert(!routeShapeValid(hand_built));
        var overridden = stream;
        overridden.handler = okHandler;
        assert(!routeShapeValid(overridden));
        var stripped = stream;
        stripped.stream = null;
        assert(!routeShapeValid(stripped));
    }
}

test "servers without stream routes carry no upload state" {
    const handler_route: RouteDef = .{ .method = .PUT, .path = "/b", .handler = okHandler };
    const Buffered = Server(.{ .routes = &.{
        .{ .method = .GET, .path = "/a", .handler = okHandler },
        handler_route,
    } });
    const Mixed = Server(.{ .max_active_uploads = 1, .routes = &.{
        .{ .method = .GET, .path = "/a", .handler = okHandler },
        streamRoute(.{ .method = .PUT, .path = "/b", .max_body_bytes = 1, .open = UploadLog.open }),
    } });
    comptime {
        assert(Buffered.upload_capacity == 0);
        assert(Mixed.upload_capacity == 1);
        assert(@sizeOf(Buffered) == @sizeOf(Mixed));
    }
    try std.testing.expect(!Buffered.wantsStream("PUT", "/b"));
    try std.testing.expect(Mixed.wantsStream("PUT", "/b"));
    var srv: Buffered = .{};
    try std.testing.expect(srv.openUpload("PUT /b HTTP/1.1\r\nHost: s\r\n\r\n", null, 1, null, &.{}, 1, true) == .buffered);
}

test {
    _ = upload;
}
