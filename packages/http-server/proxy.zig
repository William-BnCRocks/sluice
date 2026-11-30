//! http-server/proxy: Bounded declarative configuration and HTTP/1.1 reverse
//! proxy request/header rewriting with hop-by-hop stripping and X-Forwarded-*.

const std = @import("std");
const assert = std.debug.assert;

pub const routes_max: u32 = 32;
pub const str_field_max: u32 = 128;

pub const BoundedStr = struct {
    buf: [str_field_max]u8 = @splat(0),
    len: usize = 0,

    pub fn set(self: *BoundedStr, s: []const u8) error{InputTooLong}!void {
        if (s.len > str_field_max) return error.InputTooLong;
        @memcpy(self.buf[0..s.len], s);
        self.len = s.len;
    }

    pub fn slice(self: *const BoundedStr) []const u8 {
        assert(self.len <= str_field_max);
        return self.buf[0..self.len];
    }
};

pub const ProxyRoute = struct {
    host: BoundedStr = .{},
    path_prefix: BoundedStr = .{},
    upstream_host: BoundedStr = .{},
    upstream_port: u16 = 8080,
    strip_prefix: bool = false,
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
        if (self.route_count >= routes_max) return error.TooManyRoutes;
        var r = ProxyRoute{
            .upstream_port = upstream_port,
            .strip_prefix = strip_prefix,
        };
        try r.host.set(host);
        try r.path_prefix.set(path_prefix);
        try r.upstream_host.set(upstream_host);
        self.routes[self.route_count] = r;
        self.route_count += 1;
    }

    /// Selects the most specific matching route (longest path_prefix) for (host, path).
    pub fn matchRoute(self: *const ProxyConfig, host: ?[]const u8, path: []const u8) ?*const ProxyRoute {
        assert(self.route_count <= routes_max);
        const clean_host = if (host) |h| (if (std.mem.indexOfScalar(u8, h, ':')) |c| h[0..c] else h) else "";
        const clean_path = if (std.mem.indexOfScalar(u8, path, '?')) |q| path[0..q] else path;

        var best: ?*const ProxyRoute = null;
        var best_score: usize = 0;

        for (self.routes[0..self.route_count]) |*r| {
            const rh = r.host.slice();
            const host_ok = rh.len == 0 or std.mem.eql(u8, rh, "*") or std.ascii.eqlIgnoreCase(rh, clean_host);
            if (!host_ok) continue;

            const rp = r.path_prefix.slice();
            if (rp.len == 0 or std.mem.startsWith(u8, clean_path, rp)) {
                const host_bonus: usize = if (rh.len > 0 and !std.mem.eql(u8, rh, "*")) 1024 else 0;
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
        upstream_host: []const u8 = "127.0.0.1",
        upstream_port: u16 = 8080,
        strip_prefix: bool = false,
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
            .ignore_unknown_fields = true,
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
            try cfg.addRoute(r.host, r.path_prefix, r.upstream_host, r.upstream_port, r.strip_prefix);
        }
        return cfg;
    }
};

pub fn isHopByHopHeader(name: []const u8) bool {
    const hop_headers = [_][]const u8{
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    };
    for (hop_headers) |h| {
        if (std.ascii.eqlIgnoreCase(name, h)) return true;
    }
    return false;
}

/// Rewrites an inbound HTTP/1.1 request for an upstream backend:
/// strips hop-by-hop headers, rewrites Host & optional path prefix, and injects
/// X-Forwarded-For, X-Forwarded-Proto, X-Forwarded-Host, and Via.
pub fn formatUpstreamRequest(
    raw_req: []const u8,
    route: *const ProxyRoute,
    client_ip: []const u8,
    out: []u8,
) ![]const u8 {
    const head_end = std.mem.indexOf(u8, raw_req, "\r\n\r\n") orelse return error.InvalidRequest;
    const head = raw_req[0..head_end];
    const body = raw_req[head_end + 4 ..];

    var lines = std.mem.splitSequence(u8, head, "\r\n");
    const req_line = lines.next() orelse return error.InvalidRequest;

    var rl_parts = std.mem.splitScalar(u8, req_line, ' ');
    const method = rl_parts.next() orelse return error.InvalidRequest;
    const raw_target = rl_parts.next() orelse return error.InvalidRequest;

    var target = raw_target;
    const prefix = route.path_prefix.slice();
    if (route.strip_prefix and prefix.len > 1 and std.mem.startsWith(u8, raw_target, prefix)) {
        const rest = raw_target[prefix.len..];
        if (rest.len == 0 or rest[0] == '?') {
            target = "/";
        } else {
            target = rest;
        }
    }

    var orig_host: []const u8 = "localhost";
    var existing_xff: ?[]const u8 = null;

    var pos: usize = 0;
    const line0 = try std.fmt.bufPrint(out[pos..], "{s} {s} HTTP/1.1\r\nHost: {s}:{d}\r\n", .{
        method,
        target,
        route.upstream_host.slice(),
        route.upstream_port,
    });
    pos += line0.len;

    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const val = std.mem.trim(u8, line[colon + 1 ..], " \t");

        if (std.ascii.eqlIgnoreCase(name, "host")) {
            orig_host = val;
            continue;
        }
        if (std.ascii.eqlIgnoreCase(name, "x-forwarded-for")) {
            existing_xff = val;
            continue;
        }
        if (isHopByHopHeader(name)) continue;

        const copied = try std.fmt.bufPrint(out[pos..], "{s}: {s}\r\n", .{ name, val });
        pos += copied.len;
    }

    const fwd = if (existing_xff) |prev|
        try std.fmt.bufPrint(
            out[pos..],
            "X-Forwarded-For: {s}, {s}\r\nX-Forwarded-Proto: https\r\nX-Forwarded-Host: {s}\r\nVia: 1.1 sluice\r\nConnection: close\r\n\r\n",
            .{ prev, client_ip, orig_host },
        )
    else
        try std.fmt.bufPrint(
            out[pos..],
            "X-Forwarded-For: {s}\r\nX-Forwarded-Proto: https\r\nX-Forwarded-Host: {s}\r\nVia: 1.1 sluice\r\nConnection: close\r\n\r\n",
            .{ client_ip, orig_host },
        );
    pos += fwd.len;

    if (pos + body.len > out.len) return error.BufferTooSmall;
    @memcpy(out[pos .. pos + body.len], body);
    pos += body.len;
    return out[0..pos];
}

/// Parses a `host:port` specification into host slice and port integer.
pub fn parseHostPort(spec: []const u8) !struct { host: []const u8, port: u16 } {
    const colon = std.mem.lastIndexOfScalar(u8, spec, ':') orelse return error.InvalidUpstream;
    const host = spec[0..colon];
    if (host.len == 0) return error.InvalidUpstream;
    const port = try std.fmt.parseInt(u16, spec[colon + 1 ..], 10);
    if (port == 0) return error.InvalidUpstream;
    return .{ .host = host, .port = port };
}

test "ProxyConfig parses JSON and matches host + longest path prefix" {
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

    const r2 = cfg.matchRoute("web.example.com", "/index.html").?;
    try std.testing.expectEqual(@as(u16, 3000), r2.upstream_port);
}

test "formatUpstreamRequest strips hop-by-hop headers, strips prefix, and injects X-Forwarded-*" {
    var cfg = ProxyConfig{};
    try cfg.addRoute("api.example.com", "/api", "127.0.0.1", 8081, true);
    const route = cfg.matchRoute("api.example.com", "/api/hello").?;

    const raw =
        "POST /api/hello HTTP/1.1\r\n" ++
        "Host: api.example.com\r\n" ++
        "Connection: keep-alive\r\n" ++
        "Keep-Alive: timeout=5\r\n" ++
        "X-Custom: ok\r\n" ++
        "Content-Length: 5\r\n\r\nhello";

    var out: [1024]u8 = undefined;
    const wire = try formatUpstreamRequest(raw, route, "203.0.113.7", &out);
    try std.testing.expect(std.mem.startsWith(u8, wire, "POST /hello HTTP/1.1\r\nHost: 127.0.0.1:8081\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, wire, "Keep-Alive:") == null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "X-Custom: ok\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "X-Forwarded-For: 203.0.113.7\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "X-Forwarded-Proto: https\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "X-Forwarded-Host: api.example.com\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, wire, "\r\n\r\nhello"));
}
