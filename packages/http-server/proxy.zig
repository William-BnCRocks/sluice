//! http-server/proxy: Bounded declarative configuration and HTTP/1.1 reverse
//! proxy request/header rewriting with hop-by-hop stripping, Host preservation,
//! and verified client address overwriting (`X-Forwarded-For`, `X-Real-IP`, `Fly-Client-IP`).

const std = @import("std");
const assert = std.debug.assert;
const http_wire = @import("http_wire");
const realtime = @import("realtime");
const snapshot = @import("snapshot.zig");

pub const routes_max: u32 = 32;
pub const str_field_max: u32 = 128;

pub const BoundedStr = BoundedText(str_field_max);
pub const UpgradeProtocol = BoundedText(64);

fn BoundedText(comptime capacity: usize) type {
    return struct {
        buf: [capacity]u8 = @splat(0),
        len: usize = 0,

        pub fn set(self: *@This(), s: []const u8) error{InputTooLong}!void {
            if (s.len > capacity) return error.InputTooLong;
            @memcpy(self.buf[0..s.len], s);
            self.len = s.len;
        }

        pub fn slice(self: *const @This()) []const u8 {
            assert(self.len <= capacity);
            return self.buf[0..self.len];
        }
    };
}

pub fn validUpgradeProtocol(token: []const u8) bool {
    return token.len <= 64 and http_wire.framing.isFieldName(token) and
        !std.ascii.eqlIgnoreCase(token, "websocket") and !std.ascii.eqlIgnoreCase(token, "h2c");
}

pub const ProxyRoute = struct {
    host: BoundedStr = .{},
    path_prefix: BoundedStr = .{},
    upstream_host: BoundedStr = .{},
    upstream_port: u16 = 8080,
    /// An opaque target has no TCP fallback and requires the validated request authority.
    admission_target: ?[16]u8 = null,
    strip_prefix: bool = false,
    /// Preserves the incoming `Host` header by default; set false to rewrite `Host` to `{upstream_host}:{upstream_port}`.
    preserve_host: bool = true,
    /// Omit client request fields whose names contain an underscore.
    drop_underscore_headers: bool = false,
    /// Overwrites `X-Forwarded-For`, `X-Real-IP`, and `Fly-Client-IP` with the verified peer IP
    /// and strips client-spoofed `Forwarded` / `X-Forwarded-*` headers by default.
    overwrite_forwarded: bool = true,
    /// Permits WebSocket upgrades via the TCP pump or admitted origin scheduler.
    allow_websocket: bool = false,
    /// One case-sensitive opaque HTTP/1.1 upgrade token on a direct TCP route.
    upgrade_protocol: UpgradeProtocol = .{},
    /// Forwards HTTP requests to the upstream origin using cleartext HTTP/2 prior knowledge (h2c / gRPC).
    upstream_h2c: bool = false,
    /// Operator-declared scheduling class, independent of HTTP body framing.
    streaming: bool = false,
    /// Optional time from admission to dispatch, independent of transfer idle time.
    queue_timeout_ms: ?u32 = null,
    /// Maximum request payload bytes after transfer decoding. Zero permits only empty bodies.
    max_body_bytes: ?u64 = null,
    /// Managed HTTP budget from admission through origin response completion.
    timeout_ms: ?u32 = null,
    connect_timeout_ms: ?u32 = null,
    idle_timeout_ms: ?u32 = null,

    pub const IoTimeouts = struct {
        connect_ns: i64,
        idle_ns: i64,
        explicit_idle: bool,
    };

    pub fn ioTimeouts(self: *const ProxyRoute, default_connect_ns: i64, default_idle_ns: i64) IoTimeouts {
        const connect = if (self.connect_timeout_ms) |ms| @as(i64, ms) * std.time.ns_per_ms else default_connect_ns;
        const idle = if (self.idle_timeout_ms) |ms| @as(i64, ms) * std.time.ns_per_ms else default_idle_ns;
        return .{
            .connect_ns = if (self.idle_timeout_ms != null) @min(connect, idle) else connect,
            .idle_ns = idle,
            .explicit_idle = self.idle_timeout_ms != null,
        };
    }

    pub fn deadlineNs(self: *const ProxyRoute, admitted_ns: i64) i64 {
        const ms = self.timeout_ms orelse return std.math.maxInt(i64);
        return admitted_ns +| @as(i64, ms) * std.time.ns_per_ms;
    }
};

pub const ProxyConfig = struct {
    listen_port: ?u16 = null,
    workers: ?u32 = null,
    cert_dir: BoundedStr = .{},
    static_dir: BoundedStr = .{},
    cors_origin: BoundedStr = .{},
    acme_domain: BoundedStr = .{},
    acme_directory_url: BoundedStr = .{},
    routes: [routes_max]ProxyRoute = @splat(.{}),
    route_count: u32 = 0,

    pub fn addRoute(
        self: *ProxyConfig,
        host: []const u8,
        path_prefix: []const u8,
        upstream_host: []const u8,
        upstream_port: u16,
        strip_prefix: bool,
    ) error{ TooManyRoutes, InputTooLong }!void {
        return self.addRouteWithOpts(host, path_prefix, upstream_host, upstream_port, strip_prefix, true, true);
    }

    pub fn addRouteWithOpts(
        self: *ProxyConfig,
        host: []const u8,
        path_prefix: []const u8,
        upstream_host: []const u8,
        upstream_port: u16,
        strip_prefix: bool,
        preserve_host: bool,
        overwrite_forwarded: bool,
    ) error{ TooManyRoutes, InputTooLong }!void {
        if (self.route_count >= routes_max) return error.TooManyRoutes;
        var r = ProxyRoute{
            .upstream_port = upstream_port,
            .strip_prefix = strip_prefix,
            .preserve_host = preserve_host,
            .overwrite_forwarded = overwrite_forwarded,
        };
        try r.host.set(host);
        try r.path_prefix.set(path_prefix);
        try r.upstream_host.set(upstream_host);
        self.routes[self.route_count] = r;
        self.route_count += 1;
    }

    pub fn addValidatedRoute(
        self: *ProxyConfig,
        host: []const u8,
        path_prefix: []const u8,
        upstream_host: []const u8,
        upstream_port: u16,
        strip_prefix: bool,
    ) error{ TooManyRoutes, InputTooLong, InvalidUpstream }!void {
        return self.addValidatedRouteWithOpts(host, path_prefix, upstream_host, upstream_port, strip_prefix, true, true);
    }

    pub fn addValidatedRouteWithOpts(
        self: *ProxyConfig,
        host: []const u8,
        path_prefix: []const u8,
        upstream_host: []const u8,
        upstream_port: u16,
        strip_prefix: bool,
        preserve_host: bool,
        overwrite_forwarded: bool,
    ) error{ TooManyRoutes, InputTooLong, InvalidUpstream }!void {
        _ = try parseEndpoint(upstream_host, upstream_port);
        return self.addRouteWithOpts(host, path_prefix, upstream_host, upstream_port, strip_prefix, preserve_host, overwrite_forwarded);
    }

    /// Selects the most specific matching route (exact host + longest segment-aware path_prefix) for `(host, path)`.
    pub fn matchRoute(self: *const ProxyConfig, host: ?[]const u8, path: []const u8) ?*const ProxyRoute {
        assert(self.route_count <= routes_max);
        const abs_target = http_wire.parseAbsoluteRequestTarget(path) catch return null;
        const effective_host: ?[]const u8 = if (abs_target) |abs| blk: {
            if (host) |h| {
                const trimmed = std.mem.trim(u8, h, " \t");
                if (!http_wire.authoritiesMatch(abs.authority, trimmed, abs.default_port)) return null;
                break :blk trimmed;
            }
            break :blk abs.authority;
        } else if (host) |h|
            std.mem.trim(u8, h, " \t")
        else
            null;
        const clean_host = if (effective_host) |h| blk: {
            const parsed_auth = http_wire.parseAuthority(h) catch return null;
            break :blk parsed_auth.host;
        } else "";
        const norm_path = if (abs_target) |abs|
            (if (abs.origin_path.len == 0 or abs.origin_path[0] == '?') "/" else abs.origin_path)
        else
            path;
        const clean_path = if (std.mem.indexOfScalar(u8, norm_path, '?')) |q| norm_path[0..q] else norm_path;

        var best: ?*const ProxyRoute = null;
        var best_score: usize = 0;

        for (self.routes[0..self.route_count]) |*r| {
            const raw_rh = snapshot.stripTrailingDot(std.mem.trim(u8, r.host.slice(), " \t"));
            const rh = if (snapshot.isValidBareIpv6(raw_rh)) raw_rh else snapshot.extractHostWithoutPort(raw_rh);
            const is_wc_all = rh.len == 0 or std.mem.eql(u8, rh, "*");
            const is_wc_label = std.mem.startsWith(u8, rh, "*.");
            const host_ok = if (is_wc_all)
                true
            else if (is_wc_label)
                snapshot.matchesOneLabelWildcard(rh, clean_host)
            else
                http_wire.hostsMatch(rh, clean_host);
            if (!host_ok) continue;

            const rp = r.path_prefix.slice();
            if (rp.len == 0 or snapshot.matchesPathPrefix(clean_path, rp)) {
                const host_bonus: usize = if (!is_wc_all and !is_wc_label) 2048 else if (is_wc_label) 1024 else 0;
                const score = host_bonus + rp.len;
                if (best == null or score > best_score) {
                    best = r;
                    best_score = score;
                }
            }
        }
        return best;
    }

    const JsonRoute = struct {
        host: []const u8 = "",
        path_prefix: []const u8 = "/",
        upstream_host: []const u8,
        upstream_port: u16,
        strip_prefix: bool = false,
        preserve_host: bool = true,
        drop_underscore_headers: bool = false,
        overwrite_forwarded: bool = true,
        allow_websocket: bool = false,
        upgrade_protocol: ?[]const u8 = null,
        upstream_h2c: bool = false,
    };

    const JsonDoc = struct {
        port: ?u16 = null,
        workers: ?u32 = null,
        cert_dir: ?[]const u8 = null,
        static_dir: ?[]const u8 = null,
        cors_origin: ?[]const u8 = null,
        acme_domain: ?[]const u8 = null,
        acme_directory_url: ?[]const u8 = null,
        routes: []const JsonRoute = &.{},
    };

    /// Parses a bounded JSON configuration file without global heap allocation.
    pub fn parseJson(raw: []const u8) !ProxyConfig {
        var stack_mem: [32768]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&stack_mem);
        const parsed = try std.json.parseFromSlice(JsonDoc, fba.allocator(), raw, .{
            .ignore_unknown_fields = false,
        });
        defer parsed.deinit();

        const doc = parsed.value;
        var cfg = ProxyConfig{
            .listen_port = doc.port,
            .workers = doc.workers,
        };
        if (doc.cert_dir) |v| try cfg.cert_dir.set(v);
        if (doc.static_dir) |v| try cfg.static_dir.set(v);
        if (doc.cors_origin) |v| try cfg.cors_origin.set(v);
        if (doc.acme_domain) |v| try cfg.acme_domain.set(v);
        if (doc.acme_directory_url) |v| try cfg.acme_directory_url.set(v);

        for (doc.routes) |r| {
            try cfg.addValidatedRouteWithOpts(
                r.host,
                r.path_prefix,
                r.upstream_host,
                r.upstream_port,
                r.strip_prefix,
                r.preserve_host,
                r.overwrite_forwarded,
            );
            cfg.routes[cfg.route_count - 1].drop_underscore_headers = r.drop_underscore_headers;
            cfg.routes[cfg.route_count - 1].allow_websocket = r.allow_websocket;
            if (r.upgrade_protocol) |protocol| {
                if (r.upstream_h2c or !validUpgradeProtocol(protocol)) return error.InvalidUpgradeProtocol;
                try cfg.routes[cfg.route_count - 1].upgrade_protocol.set(protocol);
            }
            cfg.routes[cfg.route_count - 1].upstream_h2c = r.upstream_h2c;
        }
        return cfg;
    }
};

pub fn isHopByHopHeader(name: []const u8) bool {
    const hop_headers = [_][]const u8{
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "trailers",
        "transfer-encoding",
        "upgrade",
    };
    for (hop_headers) |h| {
        if (std.ascii.eqlIgnoreCase(name, h)) return true;
    }
    return false;
}

pub fn isSpoofableForwardedHeader(name: []const u8) bool {
    const x_fwd_prefix = "x-forwarded-";
    if (name.len >= x_fwd_prefix.len and std.ascii.eqlIgnoreCase(name[0..x_fwd_prefix.len], x_fwd_prefix)) {
        return true;
    }
    const fwd_headers = [_][]const u8{
        "forwarded",
        "x-real-ip",
        "fly-client-ip",
        "x-envoy-external-address",
        "x-client-ip",
        "true-client-ip",
        "cf-connecting-ip",
    };
    for (fwd_headers) |h| {
        if (std.ascii.eqlIgnoreCase(name, h)) return true;
    }
    return false;
}

pub fn isNamedInAnyConnectionHeader(head: []const u8, name: []const u8) bool {
    var scan_lines = std.mem.splitSequence(u8, head, "\r\n");
    _ = scan_lines.next();
    while (scan_lines.next()) |line| {
        if (line.len == 0) continue;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const hname = std.mem.trim(u8, line[0..colon], " \t");
        if (!std.ascii.eqlIgnoreCase(hname, "connection")) continue;
        const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
        var it = std.mem.splitScalar(u8, val, ',');
        while (it.next()) |part| {
            const tok = std.mem.trim(u8, part, " \t");
            if (tok.len > 0 and std.ascii.eqlIgnoreCase(tok, name)) return true;
        }
    }
    return false;
}

/// Rewrites an inbound HTTP/1.1 request for an upstream backend:
/// strips hop-by-hop headers and client-spoofed forwarding headers, preserves the
/// client's original `Host` header by default (or rewrites to upstream when
/// `route.preserve_host == false`), strips optional path prefix while preserving
/// query strings, and injects verified `X-Forwarded-For`, `X-Real-IP`,
/// `Fly-Client-IP`, `X-Forwarded-Proto`, `X-Forwarded-Host`, and `Via`.
pub fn formatUpstreamRequest(
    raw_req: []const u8,
    route: *const ProxyRoute,
    client_ip: []const u8,
    out: []u8,
) ![]const u8 {
    return formatUpstreamRequestWithPersistence(raw_req, route, client_ip, out, false);
}

pub const UpstreamFraming = union(enum) {
    buffered: struct { body_len: usize },
    streamed: struct { content_length: ?u64, chunked: bool },
    websocket_upgrade,
    protocol_upgrade,
};

pub fn headerListContainsToken(val: []const u8, token: []const u8) bool {
    var it = std.mem.splitScalar(u8, val, ',');
    while (it.next()) |part| {
        const trimmed = std.mem.trim(u8, part, " \t");
        if (trimmed.len > 0 and std.ascii.eqlIgnoreCase(trimmed, token)) return true;
    }
    return false;
}

/// Returns the client's `Sec-WebSocket-Key` if `raw_head` is a valid RFC 6455
/// HTTP/1.1 WebSocket upgrade request, or `null` otherwise.
pub fn isWebSocketUpgradeRequest(raw_head: []const u8) ?[]const u8 {
    const head_slice = raw_head[0..@min(raw_head.len, http_wire.header_bytes_max)];
    const line_end = std.mem.indexOf(u8, head_slice, "\r\n") orelse return null;
    if (!std.mem.endsWith(u8, head_slice[0..line_end], " HTTP/1.1")) return null;
    const parsed = http_wire.parseHttp1Head(head_slice) catch return null;
    return webSocketKey(&parsed);
}

pub fn webSocketKey(parsed: *const http_wire.ParsedRequest) ?[]const u8 {
    if (parsed.method != .GET) return null;
    if (parsed.chunked or (parsed.content_length orelse 0) != 0) return null;

    var has_upgrade_ws = false;
    var has_conn_upgrade = false;
    var has_version_13 = false;
    var ws_key: ?[]const u8 = null;

    for (parsed.headers[0..parsed.header_count]) |hdr| {
        if (std.ascii.eqlIgnoreCase(hdr.name, "upgrade")) {
            const val = std.mem.trim(u8, hdr.value, " \t");
            if (has_upgrade_ws or !std.ascii.eqlIgnoreCase(val, "websocket")) return null;
            has_upgrade_ws = true;
        } else if (std.ascii.eqlIgnoreCase(hdr.name, "connection")) {
            if (headerListContainsToken(hdr.value, "upgrade")) has_conn_upgrade = true;
        } else if (std.ascii.eqlIgnoreCase(hdr.name, "sec-websocket-version")) {
            const val = std.mem.trim(u8, hdr.value, " \t");
            if (!std.mem.eql(u8, val, "13")) return null;
            has_version_13 = true;
        } else if (std.ascii.eqlIgnoreCase(hdr.name, "sec-websocket-key")) {
            if (ws_key != null) return null;
            const val = std.mem.trim(u8, hdr.value, " \t");
            if (val.len != 24) return null;
            const decoded_len = std.base64.standard.Decoder.calcSizeForSlice(val) catch return null;
            if (decoded_len != 16) return null;
            var decoded: [16]u8 = undefined;
            std.base64.standard.Decoder.decode(&decoded, val) catch return null;
            ws_key = val;
        }
    }

    if (!has_upgrade_ws or !has_conn_upgrade or !has_version_13) return null;
    return ws_key;
}

fn singleUpgradeToken(headers: []const http_wire.Header) ?[]const u8 {
    var token: ?[]const u8 = null;
    var connection_upgrade = false;
    for (headers) |field| {
        if (std.ascii.eqlIgnoreCase(field.name, "upgrade")) {
            if (token != null) return null;
            token = std.mem.trim(u8, field.value, " \t");
        } else if (std.ascii.eqlIgnoreCase(field.name, "connection")) {
            if (headerListContainsToken(field.value, "upgrade")) connection_upgrade = true;
        }
    }
    return if (connection_upgrade) token else null;
}

fn responseUpgradeToken(parsed: *const http_wire.ParsedResponse) ?[]const u8 {
    if (parsed.status != 101 or parsed.http_minor != 1) return null;
    const token = singleUpgradeToken(parsed.headers[0..parsed.header_count]) orelse return null;
    if (std.ascii.eqlIgnoreCase(token, "websocket")) return "websocket";
    if (!validUpgradeProtocol(token) or parsed.chunked or parsed.content_length != null) return null;
    return token;
}

/// Own the verification material across buffer reuse during origin I/O.
pub const UpgradeHandshake = union(enum) {
    websocket: [24]u8,
    protocol: UpgradeProtocol,

    pub fn validate(self: *const UpgradeHandshake, raw: []const u8) bool {
        switch (self.*) {
            .websocket => |*key| return validateWebSocketUpgradeResponse(raw, key),
            .protocol => |*protocol| {
                const parsed = http_wire.parseHttp1ResponseHead(raw) catch return false;
                const token = responseUpgradeToken(&parsed) orelse return false;
                return std.mem.eql(u8, token, protocol.slice());
            },
        }
    }
};

fn upgradeHandshake(raw: []const u8, route: *const ProxyRoute) ?UpgradeHandshake {
    const head = raw[0..@min(raw.len, http_wire.header_bytes_max)];
    const line_end = std.mem.indexOf(u8, head, "\r\n") orelse return null;
    if (!std.mem.endsWith(u8, head[0..line_end], " HTTP/1.1")) return null;
    const parsed = http_wire.parseHttp1Head(head) catch return null;
    if (route.allow_websocket) {
        if (webSocketKey(&parsed)) |key| return .{ .websocket = key[0..24].* };
    }
    if (route.upstream_h2c or route.admission_target != null) return null;
    if (parsed.method != .GET and parsed.method != .POST) return null;
    if (parsed.chunked or (parsed.content_length orelse 0) != 0) return null;
    const protocol = route.upgrade_protocol.slice();
    if (!validUpgradeProtocol(protocol)) return null;
    const token = singleUpgradeToken(parsed.headers[0..parsed.header_count]) orelse return null;
    if (!std.mem.eql(u8, token, protocol)) return null;
    return .{ .protocol = route.upgrade_protocol };
}

/// Validates an upstream HTTP/1.1 `101 Switching Protocols` WebSocket handshake response
/// against the client's `Sec-WebSocket-Key`.
pub fn validateWebSocketUpgradeResponse(raw_head: []const u8, ws_key: []const u8) bool {
    const parsed = http_wire.parseHttp1ResponseHead(raw_head[0..@min(raw_head.len, http_wire.header_bytes_max)]) catch return false;
    if (parsed.status != 101 or parsed.http_minor != 1) return false;
    const head_bytes = raw_head[0..parsed.body_offset];
    if (isNamedInAnyConnectionHeader(head_bytes, "sec-websocket-accept")) return false;

    var expected_accept: [28]u8 = undefined;
    realtime.computeAcceptKey(ws_key, &expected_accept);

    var has_upgrade_ws = false;
    var has_conn_upgrade = false;
    var has_valid_accept = false;

    for (parsed.headers[0..parsed.header_count]) |hdr| {
        if (std.ascii.eqlIgnoreCase(hdr.name, "upgrade")) {
            const val = std.mem.trim(u8, hdr.value, " \t");
            if (has_upgrade_ws or !std.ascii.eqlIgnoreCase(val, "websocket")) return false;
            has_upgrade_ws = true;
        } else if (std.ascii.eqlIgnoreCase(hdr.name, "connection")) {
            if (headerListContainsToken(hdr.value, "upgrade")) has_conn_upgrade = true;
        } else if (std.ascii.eqlIgnoreCase(hdr.name, "sec-websocket-accept")) {
            const val = std.mem.trim(u8, hdr.value, " \t");
            if (has_valid_accept or !std.mem.eql(u8, val, &expected_accept)) return false;
            has_valid_accept = true;
        }
    }
    return has_upgrade_ws and has_conn_upgrade and has_valid_accept;
}

/// Formats a validated upstream `101 Switching Protocols` response head for the downstream client.
pub fn formatDownstreamUpgradeHead(raw_head: []const u8, out: []u8) ![]const u8 {
    const parsed = try http_wire.parseHttp1ResponseHead(raw_head[0..@min(raw_head.len, http_wire.header_bytes_max)]);
    const protocol = responseUpgradeToken(&parsed) orelse return error.InvalidResponse;
    const head_bytes = raw_head[0..parsed.body_offset];
    var w = std.Io.Writer.fixed(out);
    try w.print("HTTP/1.1 101 Switching Protocols\r\nUpgrade: {s}\r\nConnection: Upgrade\r\n", .{protocol});
    for (parsed.headers[0..parsed.header_count]) |field| {
        const is_accept = std.mem.eql(u8, protocol, "websocket") and std.ascii.eqlIgnoreCase(field.name, "sec-websocket-accept");
        if (!is_accept and (isHopByHopHeader(field.name) or isNamedInAnyConnectionHeader(head_bytes, field.name))) continue;
        if (std.ascii.eqlIgnoreCase(field.name, "content-length") or std.ascii.eqlIgnoreCase(field.name, "transfer-encoding")) continue;
        try w.print("{s}: {s}\r\n", .{ field.name, field.value });
    }
    try w.writeAll("\r\n");
    return w.buffered();
}

fn formatUpstreamHeadImpl(
    raw_head: []const u8,
    route: *const ProxyRoute,
    client_ip: []const u8,
    out: []u8,
    persistent: bool,
    framing: UpstreamFraming,
) ![]const u8 {
    const parsed = http_wire.parseHttp1Head(raw_head) catch return error.InvalidRequest;
    return formatValidatedHead(&parsed, route, client_ip, out, persistent, framing);
}

pub fn connectionNames(head: *const http_wire.ParsedRequest, name: []const u8) bool {
    for (head.headers[0..head.header_count]) |field| {
        if (std.ascii.eqlIgnoreCase(field.name, "connection") and headerListContainsToken(field.value, name)) return true;
    }
    return false;
}

pub fn formatValidatedHead(
    parsed_head: *const http_wire.ParsedRequest,
    route: *const ProxyRoute,
    client_ip: []const u8,
    out: []u8,
    persistent: bool,
    framing: UpstreamFraming,
) ![]const u8 {
    const is_upgrade = framing == .websocket_upgrade or framing == .protocol_upgrade;
    const connection = if (is_upgrade) "Upgrade" else if (persistent) "keep-alive" else "close";
    const method = parsed_head.methodToken();
    const origin_target = parsed_head.originPath();
    const clean_target = if (origin_target.len > 0 and origin_target[0] == '?')
        "/"
    else if (std.mem.indexOfScalar(u8, origin_target, '?')) |q|
        origin_target[0..q]
    else
        origin_target;

    var target = origin_target;
    const prefix = route.path_prefix.slice();
    if (route.strip_prefix and prefix.len > 1 and snapshot.matchesPathPrefix(clean_target, prefix)) {
        const rest = origin_target[prefix.len..];
        target = if (rest.len == 0) "/" else rest;
    }
    const target_leading_slash: []const u8 = if (!std.mem.eql(u8, origin_target, "*") and target.len > 0 and target[0] != '/') "/" else "";

    // Use the single validated authority from parseHttp1Head so routing and forwarding never diverge.
    const orig_host = parsed_head.authority;
    if (route.admission_target != null and (!route.preserve_host or orig_host == null))
        return error.InvalidRequest;
    var existing_xff: ?[]const u8 = null;
    var had_framing_header = false;

    for (parsed_head.headers[0..parsed_head.header_count]) |hdr| {
        if (std.ascii.eqlIgnoreCase(hdr.name, "x-forwarded-for")) {
            if (!connectionNames(parsed_head, hdr.name)) {
                existing_xff = hdr.value;
            }
        } else if (std.ascii.eqlIgnoreCase(hdr.name, "content-length") or std.ascii.eqlIgnoreCase(hdr.name, "transfer-encoding")) {
            had_framing_header = true;
        }
    }

    const effective_orig_host = orig_host orelse route.upstream_host.slice();
    const ipv6 = std.mem.indexOfScalar(u8, route.upstream_host.slice(), ':') != null;
    var pos: usize = 0;
    const line0 = if (route.preserve_host and orig_host != null)
        try std.fmt.bufPrint(out[pos..], "{s} {s}{s} HTTP/1.1\r\nHost: {s}\r\n", .{
            method,
            target_leading_slash,
            target,
            effective_orig_host,
        })
    else
        try std.fmt.bufPrint(out[pos..], "{s} {s}{s} HTTP/1.1\r\nHost: {s}{s}{s}:{d}\r\n", .{
            method,
            target_leading_slash,
            target,
            if (ipv6) "[" else "",
            route.upstream_host.slice(),
            if (ipv6) "]" else "",
            route.upstream_port,
        });
    pos += line0.len;

    var sent_cookie = false;
    for (parsed_head.headers[0..parsed_head.header_count], 0..) |field, idx| {
        const name = field.name;
        const val = field.value;
        if (std.ascii.eqlIgnoreCase(name, "host")) continue;
        if (std.ascii.eqlIgnoreCase(name, "content-length") or std.ascii.eqlIgnoreCase(name, "transfer-encoding")) continue;
        if (route.drop_underscore_headers and std.mem.indexOfScalar(u8, name, '_') != null) continue;
        if (isHopByHopHeader(name) or connectionNames(parsed_head, name)) continue;
        if (isSpoofableForwardedHeader(name)) continue;

        if (std.ascii.eqlIgnoreCase(name, "cookie")) {
            if (sent_cookie) continue;
            sent_cookie = true;
            pos += (try std.fmt.bufPrint(out[pos..], "{s}: {s}", .{ name, val })).len;
            for (parsed_head.headers[idx + 1 .. parsed_head.header_count]) |next| {
                if (std.ascii.eqlIgnoreCase(next.name, "cookie"))
                    pos += (try std.fmt.bufPrint(out[pos..], "; {s}", .{next.value})).len;
            }
            if (out.len - pos < 2) return error.BufferTooSmall;
            out[pos..][0..2].* = "\r\n".*;
            pos += 2;
            continue;
        }
        const copied = try std.fmt.bufPrint(out[pos..], "{s}: {s}\r\n", .{ name, val });
        pos += copied.len;
    }

    switch (framing) {
        .buffered => |b| {
            if (b.body_len > 0 or had_framing_header) {
                const cl_hdr = try std.fmt.bufPrint(out[pos..], "Content-Length: {d}\r\n", .{b.body_len});
                pos += cl_hdr.len;
            }
        },
        .streamed => |s| {
            if (s.chunked) {
                const te_hdr = try std.fmt.bufPrint(out[pos..], "Transfer-Encoding: chunked\r\n", .{});
                pos += te_hdr.len;
            } else if (s.content_length) |cl| {
                const cl_hdr = try std.fmt.bufPrint(out[pos..], "Content-Length: {d}\r\n", .{cl});
                pos += cl_hdr.len;
            }
        },
        .websocket_upgrade => {
            const up_hdr = try std.fmt.bufPrint(out[pos..], "Upgrade: websocket\r\n", .{});
            pos += up_hdr.len;
        },
        .protocol_upgrade => {
            const protocol = route.upgrade_protocol.slice();
            if (!validUpgradeProtocol(protocol)) return error.InvalidRequest;
            pos += (try std.fmt.bufPrint(out[pos..], "Upgrade: {s}\r\n", .{protocol})).len;
        },
    }

    const fwd = if (!route.overwrite_forwarded and existing_xff != null)
        try std.fmt.bufPrint(
            out[pos..],
            "X-Forwarded-For: {s}, {s}\r\nX-Real-IP: {s}\r\nFly-Client-IP: {s}\r\nX-Forwarded-Proto: https\r\nX-Forwarded-Host: {s}\r\nVia: 1.1 sluice\r\nConnection: {s}\r\n\r\n",
            .{ existing_xff.?, client_ip, client_ip, client_ip, effective_orig_host, connection },
        )
    else
        try std.fmt.bufPrint(
            out[pos..],
            "X-Forwarded-For: {s}\r\nX-Real-IP: {s}\r\nFly-Client-IP: {s}\r\nX-Forwarded-Proto: https\r\nX-Forwarded-Host: {s}\r\nVia: 1.1 sluice\r\nConnection: {s}\r\n\r\n",
            .{ client_ip, client_ip, client_ip, effective_orig_host, connection },
        );
    pos += fwd.len;
    return out[0..pos];
}

pub fn formatUpstreamRequestHead(
    raw_head: []const u8,
    route: *const ProxyRoute,
    client_ip: []const u8,
    out: []u8,
    persistent: bool,
    content_length: ?u64,
    chunked: bool,
) ![]const u8 {
    return formatUpstreamHeadImpl(raw_head, route, client_ip, out, persistent, .{
        .streamed = .{ .content_length = content_length, .chunked = chunked },
    });
}

pub fn prepareUpgrade(
    raw_head: []const u8,
    route: *const ProxyRoute,
    client_ip: []const u8,
    out: []u8,
) !struct { head: []const u8, handshake: UpgradeHandshake } {
    if (!route.allow_websocket and route.upgrade_protocol.len == 0) return error.UpgradeNotAllowed;
    const handshake = upgradeHandshake(raw_head, route) orelse return error.InvalidRequest;
    const framing: UpstreamFraming = switch (handshake) {
        .websocket => .websocket_upgrade,
        .protocol => .protocol_upgrade,
    };
    return .{
        .head = try formatUpstreamHeadImpl(raw_head, route, client_ip, out, false, framing),
        .handshake = handshake,
    };
}

pub fn formatUpstreamWebSocketRequest(
    raw_head: []const u8,
    route: *const ProxyRoute,
    client_ip: []const u8,
    out: []u8,
) ![]const u8 {
    if (!route.allow_websocket) return error.UpgradeNotAllowed;
    if (isWebSocketUpgradeRequest(raw_head) == null) return error.InvalidRequest;
    return formatUpstreamHeadImpl(raw_head, route, client_ip, out, false, .websocket_upgrade);
}

pub fn formatUpstreamRequestWithPersistence(
    raw_req: []const u8,
    route: *const ProxyRoute,
    client_ip: []const u8,
    out: []u8,
    persistent: bool,
) ![]const u8 {
    const head_end = std.mem.indexOf(u8, raw_req, "\r\n\r\n") orelse return error.InvalidRequest;
    const body = raw_req[head_end + 4 ..];
    const formatted_head = try formatUpstreamHeadImpl(raw_req[0 .. head_end + 4], route, client_ip, out, persistent, .{
        .buffered = .{ .body_len = body.len },
    });
    const pos = formatted_head.len;
    if (pos + body.len > out.len) return error.BufferTooSmall;
    if (body.len > 0) {
        @memcpy(out[pos .. pos + body.len], body);
    }
    return out[0 .. pos + body.len];
}

/// Parses a strict IPv4 literal or `"localhost"` into its 4-byte IPv4 address.
/// Returns `null` for unparsable hosts, DNS names, or addresses with whitespace/ports
/// so callers fail closed instead of silently falling back to loopback.
pub fn parseIpv4OrLocalhost(host: []const u8) ?[4]u8 {
    if (std.mem.eql(u8, host, "localhost")) return .{ 127, 0, 0, 1 };
    const addr = std.Io.net.Ip4Address.parse(host, 0) catch return null;
    return addr.bytes;
}

/// Numeric origins only. JSON stores bare literals and never an interface name.
pub fn parseEndpoint(host: []const u8, port: u16) error{InvalidUpstream}!std.Io.net.IpAddress {
    if (port == 0 or host.len == 0 or std.mem.indexOfAny(u8, host, "[]%") != null) return error.InvalidUpstream;
    const literal = if (std.mem.eql(u8, host, "localhost")) "127.0.0.1" else host;
    return std.Io.net.IpAddress.parse(literal, port) catch error.InvalidUpstream;
}

/// Require brackets only for an IPv6 host sharing a string with its port.
pub fn parseHostPort(spec: []const u8) !struct { host: []const u8, port: u16 } {
    const colon = std.mem.lastIndexOfScalar(u8, spec, ':') orelse return error.InvalidUpstream;
    const bracketed = colon >= 2 and spec[0] == '[' and spec[colon - 1] == ']';
    const host = if (bracketed) spec[1 .. colon - 1] else spec[0..colon];
    const digits = spec[colon + 1 ..];
    for (digits) |ch| if (!std.ascii.isDigit(ch)) return error.InvalidUpstream;
    const port = std.fmt.parseInt(u16, digits, 10) catch return error.InvalidUpstream;
    const endpoint = try parseEndpoint(host, port);
    if (bracketed != (endpoint == .ip6)) return error.InvalidUpstream;
    return .{ .host = host, .port = port };
}

test "numeric origin syntax distinguishes bare route addresses from CLI authorities" {
    const hp = try parseHostPort("[2001:db8::1]:8080");
    try std.testing.expectEqualStrings("2001:db8::1", hp.host);
    try std.testing.expectEqual(@as(u16, 8080), hp.port);
    for ([_][]const u8{ "::1:80", "[localhost]:80", "[127.0.0.1]:80", "[::1]:+1", "[::1]:65536", "[::1]:", "[fe80::1%lo]:80" }) |spec|
        try std.testing.expectError(error.InvalidUpstream, parseHostPort(spec));
    for ([_][]const u8{ "[::1]", "::1%2", "::g", "bad.test" }) |host|
        try std.testing.expectError(error.InvalidUpstream, parseEndpoint(host, 80));
}

test "ProxyConfig parses JSON and matches host + longest segment-aware path prefix" {
    const json =
        \\{
        \\  "port": 443,
        \\  "workers": 4,
        \\  "cert_dir": "/var/lib/sluice/certs",
        \\  "routes": [
        \\    { "host": "*", "path_prefix": "/", "upstream_host": "127.0.0.1", "upstream_port": 3000 },
        \\    { "host": "api.example.com", "path_prefix": "/v1", "upstream_host": "127.0.0.1", "upstream_port": 9001, "strip_prefix": true }
        \\  ]
        \\}
    ;
    const cfg = try ProxyConfig.parseJson(json);
    try std.testing.expectEqual(@as(?u16, 443), cfg.listen_port);
    try std.testing.expectEqual(@as(?u32, 4), cfg.workers);
    try std.testing.expectEqualStrings("/var/lib/sluice/certs", cfg.cert_dir.slice());
    try std.testing.expectEqual(@as(u32, 2), cfg.route_count);

    const r1 = cfg.matchRoute("api.example.com:443", "/v1/items?limit=5").?;
    try std.testing.expectEqual(@as(u16, 9001), r1.upstream_port);
    try std.testing.expect(r1.strip_prefix);
    try std.testing.expect(r1.preserve_host);

    // "/v10" must NOT match segment prefix "/v1", falling back to wildcard route 3000.
    const r_non_seg = cfg.matchRoute("api.example.com", "/v10").?;
    try std.testing.expectEqual(@as(u16, 3000), r_non_seg.upstream_port);

    const r2 = cfg.matchRoute("web.example.com", "/index.html").?;
    try std.testing.expectEqual(@as(u16, 3000), r2.upstream_port);
}

test "formatUpstreamRequest preserves original Host by default, overwrites spoofed forwarded headers, and strips prefix" {
    var cfg = ProxyConfig{};
    try cfg.addRoute("api.example.com", "/api", "127.0.0.1", 8081, true);
    const route = cfg.matchRoute("api.example.com", "/api/hello").?;

    const raw =
        "POST /api/hello HTTP/1.1\r\n" ++
        "Host: api.example.com\r\n" ++
        "Connection: keep-alive, X-Drop-Me\r\n" ++
        "Keep-Alive: timeout=5\r\n" ++
        "X-Drop-Me: secret\r\n" ++
        "X-Forwarded-For: 1.2.3.4\r\n" ++
        "X-Real-IP: 1.2.3.4\r\n" ++
        "Fly-Client-IP: 1.2.3.4\r\n" ++
        "Forwarded: for=1.2.3.4;proto=http\r\n" ++
        "X-Envoy-External-Address: 1.2.3.4\r\n" ++
        "X-Custom: ok\r\n" ++
        "Content-Length: 5\r\n\r\nhello";

    var out: [1024]u8 = undefined;
    const wire = try formatUpstreamRequest(raw, route, "203.0.113.7", &out);
    try std.testing.expect(std.mem.startsWith(u8, wire, "POST /hello HTTP/1.1\r\nHost: api.example.com\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, wire, "Keep-Alive:") == null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "X-Drop-Me:") == null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "1.2.3.4") == null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "Forwarded:") == null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "X-Envoy-External-Address:") == null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "X-Custom: ok\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "X-Forwarded-For: 203.0.113.7\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "X-Real-IP: 203.0.113.7\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "Fly-Client-IP: 203.0.113.7\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "X-Forwarded-Proto: https\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "X-Forwarded-Host: api.example.com\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, wire, "\r\n\r\nhello"));

    // Also verify preserve_host = false rewrites Host to upstream_host:upstream_port.
    var rewrite_route = route.*;
    rewrite_route.preserve_host = false;
    const wire_rewritten = try formatUpstreamRequest(raw, &rewrite_route, "203.0.113.7", &out);
    try std.testing.expect(std.mem.startsWith(u8, wire_rewritten, "POST /hello HTTP/1.1\r\nHost: 127.0.0.1:8081\r\n"));
}

test "ProxyConfig preserves bare IPv6 route host and formatUpstreamRequest strips multi-line Connection tokens and X-Forwarded-* headers" {
    var cfg = ProxyConfig{};
    try cfg.addRoute("::1", "/v6", "127.0.0.1", 9006, false);
    try std.testing.expect(cfg.matchRoute("example.com", "/v6/test") == null);
    const matched_v6 = cfg.matchRoute("[::1]:8443", "/v6/test") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u16, 9006), matched_v6.upstream_port);

    const raw_req =
        "GET /v6/items HTTP/1.1\r\n" ++
        "Host: [::1]:8443\r\n" ++
        "Connection: X-Drop-First\r\n" ++
        "Connection: keep-alive, X-Drop-Second\r\n" ++
        "X-Drop-First: secret1\r\n" ++
        "X-Drop-Second: secret2\r\n" ++
        "X-Forwarded-Server: spoof-srv\r\n" ++
        "True-Client-IP: 1.2.3.4\r\n" ++
        "CF-Connecting-IP: 1.2.3.4\r\n" ++
        "X-Keep-Me: ok\r\n\r\n";
    var out: [2048]u8 = undefined;
    const formatted = try formatUpstreamRequest(raw_req, matched_v6, "192.0.2.55", &out);
    try std.testing.expect(std.mem.indexOf(u8, formatted, "X-Drop-First") == null);
    try std.testing.expect(std.mem.indexOf(u8, formatted, "X-Drop-Second") == null);
    try std.testing.expect(std.mem.indexOf(u8, formatted, "X-Forwarded-Server") == null);
    try std.testing.expect(std.mem.indexOf(u8, formatted, "True-Client-IP") == null);
    try std.testing.expect(std.mem.indexOf(u8, formatted, "CF-Connecting-IP") == null);
    try std.testing.expect(std.mem.indexOf(u8, formatted, "X-Keep-Me: ok\r\n") != null);
}

test "formatUpstreamRequest prevents Connection: Content-Length and de-chunked body request smuggling" {
    const json =
        \\{
        \\  "routes": [
        \\    { "host": "api.example.com", "path_prefix": "/", "upstream_host": "127.0.0.1", "upstream_port": 8080 }
        \\  ]
        \\}
    ;
    const cfg = try ProxyConfig.parseJson(json);
    const route = cfg.matchRoute("api.example.com", "/submit").?;
    var out: [2048]u8 = undefined;

    // 1. Client attempts to strip Content-Length via Connection: Content-Length while sending a body.
    const smuggle_req =
        "POST /submit HTTP/1.1\r\n" ++
        "Host: api.example.com\r\n" ++
        "Connection: Content-Length\r\n" ++
        "Content-Length: 27\r\n\r\n" ++
        "GET /admin HTTP/1.1\r\nHost:x";
    const wire1 = try formatUpstreamRequest(smuggle_req, route, "198.51.100.7", &out);
    try std.testing.expect(std.mem.indexOf(u8, wire1, "Content-Length: 27\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, wire1, "\r\n\r\nGET /admin HTTP/1.1\r\nHost:x"));

    // 2. De-chunked body arriving with original Transfer-Encoding: chunked header gets authoritative Content-Length.
    const dechunked_req =
        "POST /submit HTTP/1.1\r\n" ++
        "Host: api.example.com\r\n" ++
        "Transfer-Encoding: chunked\r\n\r\n" ++
        "Wikipedia";
    const wire2 = try formatUpstreamRequest(dechunked_req, route, "198.51.100.7", &out);
    try std.testing.expect(std.mem.indexOf(u8, wire2, "Transfer-Encoding") == null);
    try std.testing.expect(std.mem.indexOf(u8, wire2, "Content-Length: 9\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, wire2, "\r\n\r\nWikipedia"));
}

test "ProxyConfig and formatUpstreamRequest enforce one validated canonical authority" {
    var cfg = ProxyConfig{};
    try cfg.addRoute("api.example.com", "/v1", "127.0.0.1", 9001, false);
    try cfg.addRoute("admin.example.com", "/", "127.0.0.1", 9002, false);

    // Malformed authority values fail closed at route selection.
    try std.testing.expect(cfg.matchRoute("user@api.example.com", "/v1/items") == null);
    try std.testing.expect(cfg.matchRoute("api.example.com/evil", "/v1/items") == null);
    try std.testing.expect(cfg.matchRoute("api.example.com:0", "/v1/items") == null);
    try std.testing.expect(cfg.matchRoute("::1", "/v1/items") == null);

    const route = cfg.matchRoute("API.EXAMPLE.COM.:443", "/v1/items") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u16, 9001), route.upstream_port);

    var out: [2048]u8 = undefined;
    // Duplicate Host headers must be rejected rather than routing on the first and forwarding the last.
    const dup_host =
        "GET /v1/items HTTP/1.1\r\n" ++
        "Host: api.example.com\r\n" ++
        "Host: admin.example.com\r\n\r\n";
    try std.testing.expectError(error.InvalidRequest, formatUpstreamRequest(dup_host, route, "198.51.100.9", &out));

    // Conflicting absolute-form target authority vs Host header must be rejected.
    const conflict_abs =
        "GET http://admin.example.com/v1/items HTTP/1.1\r\n" ++
        "Host: api.example.com\r\n\r\n";
    try std.testing.expectError(error.InvalidRequest, formatUpstreamRequest(conflict_abs, route, "198.51.100.9", &out));

    // Matching absolute-form target + Host normalizes to origin-form path and forwards the same canonical authority.
    const matching_abs =
        "GET http://api.example.com/v1/items?k=1 HTTP/1.1\r\n" ++
        "Host: api.example.com:80\r\n\r\n";
    const wire = try formatUpstreamRequest(matching_abs, route, "198.51.100.9", &out);
    try std.testing.expect(std.mem.startsWith(u8, wire, "GET /v1/items?k=1 HTTP/1.1\r\nHost: api.example.com:80\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, wire, "X-Forwarded-Host: api.example.com:80\r\n") != null);

    // Query-only absolute-form target > 1024 bytes forwards with leading '/' directly into out without artificial 1024B cap.
    var long_val: [1100]u8 = @splat('a');
    var long_target_buf: [1200]u8 = undefined;
    const long_target = try std.fmt.bufPrint(&long_target_buf, "http://admin.example.com?x={s}", .{&long_val});
    var long_req_buf: [1400]u8 = undefined;
    const long_abs = try std.fmt.bufPrint(&long_req_buf, "GET {s} HTTP/1.1\r\nHost: admin.example.com\r\n\r\n", .{long_target});
    const admin_route = cfg.matchRoute("admin.example.com", long_target).?;
    var big_out: [4096]u8 = undefined;
    const long_wire = try formatUpstreamRequest(long_abs, admin_route, "198.51.100.9", &big_out);
    var expected_prefix_buf: [1200]u8 = undefined;
    const expected_prefix = try std.fmt.bufPrint(&expected_prefix_buf, "GET /?x={s} HTTP/1.1\r\nHost: admin.example.com\r\n", .{&long_val});
    try std.testing.expect(std.mem.startsWith(u8, long_wire, expected_prefix));
}

test "ProxyConfig.matchRoute enforces IPv6 canonical matching, absolute-form authority consistency, and trailing-slash strip_prefix" {
    var cfg = ProxyConfig{};
    try cfg.addRoute("::1", "/private", "127.0.0.1", 9001, false);
    try cfg.addRoute("a.example.com", "/private", "127.0.0.1", 9002, false);
    try cfg.addRoute("*", "/", "127.0.0.1", 9099, false);

    // Equivalent IPv6 spellings match exact ::1 route rather than falling through to *.
    const v6_route = cfg.matchRoute("[0:0:0:0:0:0:0:1]:8443", "/private").?;
    try std.testing.expectEqual(@as(u16, 9001), v6_route.upstream_port);

    // Conflicting absolute-form authority is rejected.
    try std.testing.expectEqual(@as(?*const ProxyRoute, null), cfg.matchRoute("a.example.com", "http://b.example.com/private"));

    // Null host with absolute-form target routes by abs.authority instead of falling through to *.
    const abs_only = cfg.matchRoute(null, "http://a.example.com/private").?;
    try std.testing.expectEqual(@as(u16, 9002), abs_only.upstream_port);

    // Trailing-slash path_prefix with strip_prefix keeps origin-form leading '/'.
    var strip_cfg = ProxyConfig{};
    try strip_cfg.addRoute("api.example.com", "/api/", "127.0.0.1", 9003, true);
    const strip_route = strip_cfg.matchRoute("api.example.com", "/api/foo").?;
    var out: [512]u8 = undefined;
    const fwd = try formatUpstreamRequest(
        "GET /api/foo HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
        strip_route,
        "127.0.0.1",
        &out,
    );
    try std.testing.expect(std.mem.startsWith(u8, fwd, "GET /foo HTTP/1.1\r\n"));

    // Asterisk-form OPTIONS * must stay "*" rather than becoming "/*".
    const opt_route = cfg.matchRoute("a.example.com", "/").?;
    const opt_fwd = try formatUpstreamRequest(
        "OPTIONS * HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
        opt_route,
        "127.0.0.1",
        &out,
    );
    try std.testing.expect(std.mem.startsWith(u8, opt_fwd, "OPTIONS * HTTP/1.1\r\n"));
}

test "parseIpv4OrLocalhost and ProxyConfig reject unparsable or DNS upstreams fail-closed" {
    try std.testing.expectEqual(@as(?[4]u8, .{ 127, 0, 0, 1 }), parseIpv4OrLocalhost("localhost"));
    try std.testing.expectEqual(@as(?[4]u8, .{ 10, 0, 0, 5 }), parseIpv4OrLocalhost("10.0.0.5"));
    try std.testing.expectEqual(@as(?[4]u8, null), parseIpv4OrLocalhost(""));
    try std.testing.expectEqual(@as(?[4]u8, null), parseIpv4OrLocalhost("backend.internal"));
    try std.testing.expectEqual(@as(?[4]u8, null), parseIpv4OrLocalhost("127.0.0.256"));
    try std.testing.expectEqual(@as(?[4]u8, null), parseIpv4OrLocalhost("127.0.0.1:8080"));
    try std.testing.expectEqual(@as(?[4]u8, null), parseIpv4OrLocalhost(" 127.0.0.1"));
    try std.testing.expectEqual(@as(?[4]u8, null), parseIpv4OrLocalhost("::1"));

    var cfg = ProxyConfig{};
    try std.testing.expectError(error.InvalidUpstream, cfg.addValidatedRoute("api.example.com", "/", "backend.internal", 8080, false));
    try std.testing.expectError(error.InvalidUpstream, cfg.addValidatedRoute("api.example.com", "/", "127.0.0.1", 0, false));
    try std.testing.expectEqual(@as(u32, 0), cfg.route_count);

    // Existing addRoute signature preserves its original error{ TooManyRoutes, InputTooLong } error set.
    const LegacyCaller = struct {
        fn call(c: *ProxyConfig) error{ TooManyRoutes, InputTooLong }!void {
            try c.addRoute("api.example.com", "/", "127.0.0.1", 9001, false);
        }
    };
    try LegacyCaller.call(&cfg);
    try std.testing.expectEqual(@as(u32, 1), cfg.route_count);

    const bad_json =
        \\{
        \\  "routes": [
        \\    { "host": "api.example.com", "path_prefix": "/", "upstream_host": "backend.internal", "upstream_port": 8080 }
        \\  ]
        \\}
    ;
    try std.testing.expectError(error.InvalidUpstream, ProxyConfig.parseJson(bad_json));

    // Misspelled or missing upstream keys in JSON must fail closed rather than silently defaulting to loopback.
    const typo_json =
        \\{
        \\  "routes": [
        \\    { "host": "api.example.com", "path_prefix": "/", "upsteam_host": "192.0.2.17", "upstream_port": 8080 }
        \\  ]
        \\}
    ;
    try std.testing.expectError(error.UnknownField, ProxyConfig.parseJson(typo_json));

    const missing_upstream_json =
        \\{
        \\  "routes": [
        \\    { "host": "api.example.com", "path_prefix": "/" }
        \\  ]
        \\}
    ;
    try std.testing.expectError(error.MissingField, ProxyConfig.parseJson(missing_upstream_json));

    // CLI host:port specs (--upstream, --acme-server) must also reject non-IPv4/non-localhost hosts fail-closed.
    const ok_ip = try parseHostPort("127.0.0.1:8080");
    try std.testing.expectEqualStrings("127.0.0.1", ok_ip.host);
    try std.testing.expectEqual(@as(u16, 8080), ok_ip.port);
    const ok_local = try parseHostPort("localhost:443");
    try std.testing.expectEqualStrings("localhost", ok_local.host);
    try std.testing.expectEqual(@as(u16, 443), ok_local.port);
    try std.testing.expectError(error.InvalidUpstream, parseHostPort("backend.internal:8080"));
    try std.testing.expectError(error.InvalidUpstream, parseHostPort("acme.example.com:8443"));
    try std.testing.expectError(error.InvalidUpstream, parseHostPort("127.0.0.256:8080"));
    try std.testing.expectError(error.InvalidUpstream, parseHostPort("127.0.0.1:0"));
    try std.testing.expectError(error.InvalidUpstream, parseHostPort(":8080"));
    try std.testing.expectError(error.InvalidUpstream, parseHostPort("127.0.0.1"));
}

test "drop_underscore_headers filters only request names for buffered and streaming uploads" {
    const head =
        "POST /a_b HTTP/1.1\r\nHost: example.test\r\n" ++
        "X_Mixed: first\r\nx_mixed: second\r\nX-Mixed: a_b\r\n" ++
        "X-Hop: hidden\r\nConnection: x-hop, Content-Length\r\nContent-Length: 3\r\n\r\n";
    var out: [1024]u8 = undefined;
    const original = try formatUpstreamRequest(head ++ "a_b", &.{}, "127.0.0.1", &out);
    try std.testing.expect(std.mem.indexOf(u8, original, "X_Mixed: first\r\nx_mixed: second\r\n") != null);

    const route = ProxyRoute{ .drop_underscore_headers = true };
    for ([_]bool{ false, true }) |streamed| {
        const request = if (streamed)
            try formatUpstreamRequestHead(head, &route, "127.0.0.1", &out, true, null, true)
        else
            try formatUpstreamRequest(head ++ "a_b", &route, "127.0.0.1", &out);
        try std.testing.expect(std.mem.startsWith(u8, request, "POST /a_b HTTP/1.1\r\nHost: example.test\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, request, "X_Mixed:") == null);
        try std.testing.expect(std.mem.indexOf(u8, request, "x_mixed:") == null);
        try std.testing.expect(std.mem.indexOf(u8, request, "X-Mixed: a_b\r\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, request, "X-Hop:") == null);
        if (streamed) {
            try std.testing.expect(std.mem.indexOf(u8, request, "Transfer-Encoding: chunked\r\n") != null);
            try std.testing.expect(std.mem.indexOf(u8, request, "Content-Length:") == null);
        } else {
            try std.testing.expect(std.mem.indexOf(u8, request, "Content-Length: 3\r\n") != null);
            try std.testing.expect(std.mem.endsWith(u8, request, "\r\n\r\na_b"));
        }
    }
}

test "formatUpstreamRequestHead writes Content-Length or Transfer-Encoding chunked for streamed uploads" {
    var cfg = ProxyConfig{};
    try cfg.addRoute("upload.example.com", "/v1", "127.0.0.1", 9002, true);
    const route = cfg.matchRoute("upload.example.com", "/v1/blob").?;

    const raw_head =
        "POST /v1/blob HTTP/1.1\r\n" ++
        "Host: upload.example.com\r\n" ++
        "Content-Type: application/octet-stream\r\n" ++
        "Transfer-Encoding: chunked\r\n" ++
        "X-Custom: stream\r\n\r\n";

    var out: [2048]u8 = undefined;
    const fixed_wire = try formatUpstreamRequestHead(raw_head, route, "10.0.0.9", &out, true, 16 * 1024 * 1024, false);
    try std.testing.expect(std.mem.startsWith(u8, fixed_wire, "POST /blob HTTP/1.1\r\nHost: upload.example.com\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, fixed_wire, "Content-Length: 16777216\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, fixed_wire, "Transfer-Encoding:") == null);
    try std.testing.expect(std.mem.endsWith(u8, fixed_wire, "Connection: keep-alive\r\n\r\n"));

    const chunked_wire = try formatUpstreamRequestHead(raw_head, route, "10.0.0.9", &out, true, null, true);
    try std.testing.expect(std.mem.indexOf(u8, chunked_wire, "Transfer-Encoding: chunked\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, chunked_wire, "Content-Length:") == null);
    try std.testing.expect(std.mem.endsWith(u8, chunked_wire, "Connection: keep-alive\r\n\r\n"));
}

test "formatUpstreamRequest excludes Connection-nominated X-Forwarded-For even when overwrite_forwarded is false" {
    var route = ProxyRoute{ .upstream_port = 8080, .overwrite_forwarded = false };
    try route.upstream_host.set("127.0.0.1");
    var out: [1024]u8 = undefined;
    const raw =
        "POST /upload HTTP/1.1\r\n" ++
        "Host: example.com\r\n" ++
        "Connection: X-Forwarded-For\r\n" ++
        "X-Forwarded-For: 1.2.3.4\r\n" ++
        "Content-Length: 4\r\n\r\nbody";
    const buf_wire = try formatUpstreamRequest(raw, &route, "10.0.0.5", &out);
    try std.testing.expect(std.mem.indexOf(u8, buf_wire, "X-Forwarded-For: 10.0.0.5\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, buf_wire, "1.2.3.4") == null);

    const head_wire = try formatUpstreamRequestHead(raw, &route, "10.0.0.5", &out, true, 4, false);
    try std.testing.expect(std.mem.indexOf(u8, head_wire, "X-Forwarded-For: 10.0.0.5\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, head_wire, "1.2.3.4") == null);
}

test "opaque upgrade configuration accepts a single bounded token and excludes reserved protocols" {
    const max_token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    try std.testing.expect(validUpgradeProtocol(max_token));
    try std.testing.expect(validUpgradeProtocol("a!#$%&'*+-.^_|~"));
    const prefix = "{\"routes\":[{\"upstream_host\":\"127.0.0.1\",\"upstream_port\":8080,\"upgrade_protocol\":\"";
    const suffix = "\"}]}";
    const cfg = try ProxyConfig.parseJson(prefix ++ "DERP" ++ suffix);
    try std.testing.expectEqualStrings("DERP", cfg.routes[0].upgrade_protocol.slice());
    inline for (.{ "", max_token ++ "x", "WebSocket", "H2C", "a b", "a,b", "proto/1", "a\\r\\nb" }) |bad| {
        try std.testing.expectError(error.InvalidUpgradeProtocol, ProxyConfig.parseJson(prefix ++ bad ++ suffix));
    }
    try std.testing.expectError(error.InvalidUpgradeProtocol, ProxyConfig.parseJson(prefix ++ "DERP\",\"upstream_h2c\":true}]}"));
}

test "opaque upgrade matches one protocol in both directions and owns its token" {
    const base = "GET / HTTP/1.1\r\nHost: example.org\r\n";
    const fields = "Connection: keep-alive, Upgrade, X-Hop\r\nUpgrade: DERP\r\nX-Hop: discard\r\n";
    const request = base ++ fields ++ "\r\n";
    const post = "POST / HTTP/1.1\r\nHost: example.org\r\nContent-Length: 0\r\n" ++ fields ++ "\r\n";
    var route = ProxyRoute{ .allow_websocket = true };
    try std.testing.expect(upgradeHandshake(request, &route) == null);
    try route.upgrade_protocol.set("DERP");
    const handshake = upgradeHandshake(request, &route).?;
    var buf: [1024]u8 = undefined;
    const wire = (try prepareUpgrade(post, &route, "192.0.2.1", &buf)).head;
    try std.testing.expect(std.mem.startsWith(u8, wire, "POST / HTTP/1.1\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, wire, "Upgrade: DERP\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "Connection: Upgrade\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "X-Hop") == null);
    const switching = "HTTP/1.1 101 Switching Protocols\r\n";
    const response = switching ++ fields ++ "\r\n";
    try route.upgrade_protocol.set("other");
    try std.testing.expect(handshake.validate(response ++ "tunnel data"));
    try std.testing.expectEqualStrings(switching ++ "Upgrade: DERP\r\nConnection: Upgrade\r\n\r\n", try formatDownstreamUpgradeHead(response, &buf));
    try route.upgrade_protocol.set("DERP");
    inline for (.{
        "Upgrade: DERP\r\n",
        "Connection: Upgrade\r\nUpgrade: other\r\n",
        "Connection: Upgrade\r\nUpgrade: DERP, other\r\n",
        fields ++ "Upgrade: DERP\r\n",
        fields ++ "Content-Length: 1\r\n",
        fields ++ "Transfer-Encoding: chunked\r\n",
    }) |bad| {
        try std.testing.expect(upgradeHandshake(base ++ bad ++ "\r\n", &route) == null);
        try std.testing.expect(!handshake.validate(switching ++ bad ++ "\r\n"));
    }
    try std.testing.expect(upgradeHandshake("PUT / HTTP/1.1\r\nHost: example.org\r\n" ++ fields ++ "\r\n", &route) == null);
    try std.testing.expect(upgradeHandshake("GET / HTTP/1.0\r\nHost: example.org\r\n" ++ fields ++ "\r\n", &route) == null);
    try std.testing.expect(!handshake.validate("HTTP/1.1 200 OK\r\n" ++ fields ++ "\r\n"));
    route.admission_target = @as([16]u8, @splat(1));
    try std.testing.expect(upgradeHandshake(request, &route) == null);
}

test "WebSocket upgrade detection, upstream forwarding, and 101 validation obey route.allow_websocket" {
    const json =
        \\{
        \\  "routes": [
        \\    { "host": "ws.example.com", "path_prefix": "/chat", "upstream_host": "127.0.0.1", "upstream_port": 9010, "strip_prefix": true, "allow_websocket": true, "drop_underscore_headers": true },
        \\    { "host": "no-ws.example.com", "path_prefix": "/", "upstream_host": "127.0.0.1", "upstream_port": 9011 }
        \\  ]
        \\}
    ;
    const cfg = try ProxyConfig.parseJson(json);
    const ws_route = cfg.matchRoute("ws.example.com", "/chat/room1").?;
    try std.testing.expect(ws_route.allow_websocket);
    const no_ws_route = cfg.matchRoute("no-ws.example.com", "/chat/room1").?;
    try std.testing.expect(!no_ws_route.allow_websocket);

    const ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
    const raw_ws =
        "GET /chat/room1?token=abc HTTP/1.1\r\n" ++
        "Host: ws.example.com\r\n" ++
        "Upgrade: websocket\r\n" ++
        "Connection: keep-alive, Upgrade\r\n" ++
        "Sec-WebSocket-Key: " ++ ws_key ++ "\r\n" ++
        "Sec-WebSocket-Version: 13\r\n" ++
        "Sec-WebSocket-Protocol: chat, superchat\r\n" ++
        "X_Client: test\r\n" ++
        "X-Forwarded-For: 1.2.3.4\r\n\r\n";

    try std.testing.expectEqualStrings(ws_key, isWebSocketUpgradeRequest(raw_ws).?);

    // Non-GET, HTTP/1.0, wrong WS version, non-base64 key, or wrong-length key are rejected.
    const bad_ver =
        "GET /chat/room1 HTTP/1.1\r\nHost: ws.example.com\r\nUpgrade: websocket\r\n" ++
        "Connection: Upgrade\r\nSec-WebSocket-Key: " ++ ws_key ++ "\r\nSec-WebSocket-Version: 12\r\n\r\n";
    try std.testing.expect(isWebSocketUpgradeRequest(bad_ver) == null);

    const http10_ws =
        "GET /chat/room1 HTTP/1.0\r\nHost: ws.example.com\r\nUpgrade: websocket\r\n" ++
        "Connection: Upgrade\r\nSec-WebSocket-Key: " ++ ws_key ++ "\r\nSec-WebSocket-Version: 13\r\n\r\n";
    try std.testing.expect(isWebSocketUpgradeRequest(http10_ws) == null);

    const non_b64_key =
        "GET /chat/room1 HTTP/1.1\r\nHost: ws.example.com\r\nUpgrade: websocket\r\n" ++
        "Connection: Upgrade\r\nSec-WebSocket-Key: this-is-not-base64!!!!!!\r\nSec-WebSocket-Version: 13\r\n\r\n";
    try std.testing.expect(isWebSocketUpgradeRequest(non_b64_key) == null);

    const short_key =
        "GET /chat/room1 HTTP/1.1\r\nHost: ws.example.com\r\nUpgrade: websocket\r\n" ++
        "Connection: Upgrade\r\nSec-WebSocket-Key: YWJj\r\nSec-WebSocket-Version: 13\r\n\r\n";
    try std.testing.expect(isWebSocketUpgradeRequest(short_key) == null);

    // Route with allow_websocket=false refuses WebSocket forwarding and strips Upgrade in normal forwarding.
    var out: [1024]u8 = undefined;
    try std.testing.expectError(error.UpgradeNotAllowed, formatUpstreamWebSocketRequest(raw_ws, no_ws_route, "198.51.100.4", &out));
    const normal_wire = try formatUpstreamRequest(raw_ws, no_ws_route, "198.51.100.4", &out);
    try std.testing.expect(std.mem.indexOf(u8, normal_wire, "Upgrade:") == null);
    try std.testing.expect(std.mem.indexOf(u8, normal_wire, "X_Client: test\r\n") != null);

    // Route with allow_websocket=true preserves Upgrade, Connection: Upgrade, Sec-WebSocket-*, and overwrites XFF.
    const ws_wire = try formatUpstreamWebSocketRequest(raw_ws, ws_route, "198.51.100.4", &out);
    try std.testing.expect(std.mem.indexOf(u8, ws_wire, "X_Client:") == null);
    try std.testing.expect(std.mem.startsWith(u8, ws_wire, "GET /room1?token=abc HTTP/1.1\r\nHost: ws.example.com\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, ws_wire, "Upgrade: websocket\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, ws_wire, "Connection: Upgrade\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, ws_wire, "Sec-WebSocket-Key: " ++ ws_key ++ "\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, ws_wire, "Sec-WebSocket-Version: 13\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, ws_wire, "Sec-WebSocket-Protocol: chat, superchat\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, ws_wire, "X-Forwarded-For: 198.51.100.4\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, ws_wire, "1.2.3.4") == null);

    // Validate 101 response against RFC 6455 Sec-WebSocket-Accept.
    var accept: [28]u8 = undefined;
    realtime.computeAcceptKey(ws_key, &accept);
    var resp_buf: [512]u8 = undefined;
    const valid_101 = try std.fmt.bufPrint(
        &resp_buf,
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade, X-Hop\r\nX-Hop: drop\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: chat\r\n\r\n",
        .{accept},
    );
    try std.testing.expect(validateWebSocketUpgradeResponse(valid_101, ws_key));
    const handshake = upgradeHandshake(raw_ws, ws_route).?;
    try std.testing.expect(handshake.validate(valid_101));
    try std.testing.expect(!handshake.validate("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"));
    try std.testing.expect(!validateWebSocketUpgradeResponse(valid_101, "wrong-key-value-12345678"));

    var http10_resp_buf: [512]u8 = undefined;
    const http10_101 = try std.fmt.bufPrint(
        &http10_resp_buf,
        "HTTP/1.0 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\n\r\n",
        .{accept},
    );
    try std.testing.expect(!validateWebSocketUpgradeResponse(http10_101, ws_key));

    var conn_nom_buf: [512]u8 = undefined;
    const conn_nom_101 = try std.fmt.bufPrint(
        &conn_nom_buf,
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade, Sec-WebSocket-Accept\r\nSec-WebSocket-Accept: {s}\r\n\r\n",
        .{accept},
    );
    try std.testing.expect(!validateWebSocketUpgradeResponse(conn_nom_101, ws_key));

    var down_buf: [512]u8 = undefined;
    const down_head = try formatDownstreamUpgradeHead(valid_101, &down_buf);
    try std.testing.expect(std.mem.startsWith(u8, down_head, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, down_head, "Sec-WebSocket-Accept: ") != null);
    try std.testing.expect(std.mem.indexOf(u8, down_head, "Sec-WebSocket-Protocol: chat\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, down_head, "X-Hop:") == null);
}

test "validated forwarding joins cookies at the first crumb and honors late nominations" {
    const raw = "GET /api/a?q=1 HTTP/1.1\r\nHost: fixture\r\nCookie: one=1\r\nX-Test: keep\r\ncookie: two=2\r\nX-Late: drop\r\nConnection: x-late\r\n\r\n";
    const head = try http_wire.parseHttp1Head(raw);
    var route = ProxyRoute{ .strip_prefix = true };
    try route.path_prefix.set("/api");
    var out: [1024]u8 = undefined;
    const first = try formatValidatedHead(&head, &route, "127.0.0.1", &out, true, .{ .buffered = .{ .body_len = 0 } });
    try std.testing.expect(std.mem.startsWith(u8, first, "GET /a?q=1 HTTP/1.1\r\nHost: fixture\r\nCookie: one=1; two=2\r\nX-Test: keep\r\nX-Forwarded-For:"));
    route.strip_prefix = false;
    const second = try formatValidatedHead(&head, &route, "127.0.0.1", &out, true, .{ .buffered = .{ .body_len = 0 } });
    try std.testing.expect(std.mem.startsWith(u8, second, "GET /api/a?q=1 HTTP/1.1\r\nHost: fixture\r\n"));
}
