//! snapshot: Double-buffered, generation-tagged, refcounted `IngressSnapshot`
//! and `SnapshotStore` for atomic runtime route-table swaps (up to 256 exact
//! hostnames + 1 one-label wildcard) with per-version applied/refused answers,
//! segment-aware path prefix matching, bracketed IPv6 Host parsing, and
//! zero-allocation hot-path lookups.

const std = @import("std");
const assert = std.debug.assert;
const http_wire = @import("http_wire");
const proxy = @import("proxy.zig");

pub const exact_routes_max: u32 = 256;
comptime {
    assert(exact_routes_max <= std.math.maxInt(u16));
}
pub const host_bytes_max: usize = 253;
pub const path_bytes_max: usize = 128;
pub const upstream_host_bytes_max: usize = 128;
pub const static_dir_bytes_max: usize = 128;

pub const connect_timeout_ms_min: u32 = 50;
pub const connect_timeout_ms_max: u32 = 60_000;
pub const route_timeout_ms_min: u32 = 1_000;
pub const route_timeout_ms_max: u32 = 300_000;
pub const idle_timeout_ms_min: u32 = 1_000;
pub const idle_timeout_ms_max: u32 = 3_600_000;

pub const ProxyV2Mode = enum(u8) {
    off = 0,
    optional = 1,
    required = 2,
    /// Require a trusted transport and exactly one text v1 or binary v2 header.
    required_v1_or_v2 = 3,

    pub fn requiredHeader(self: ProxyV2Mode) bool {
        return self == .required or self == .required_v1_or_v2;
    }
};

pub const ForwardedHeaderPolicy = enum(u8) {
    /// Overwrites X-Forwarded-For / X-Real-IP with verified peer/PROXY v2 IP
    /// and strips client-spoofed Forwarded / X-Forwarded-* headers.
    overwrite_and_strip = 0,
    /// Appends verified peer IP to incoming X-Forwarded-For.
    append = 1,
};

pub const RefuseReason = enum(u8) {
    empty_host,
    invalid_host,
    invalid_wildcard,
    too_many_wildcards,
    too_many_routes,
    duplicate_route,
    conflicting_passthrough,
    invalid_path_prefix,
    invalid_upstream_host,
    invalid_upgrade_protocol,
    invalid_upstream_port,
    invalid_static_dir,
    conflicting_route_target,
    missing_route_target,
    invalid_timeout,
    input_too_long,
    drain_in_progress,
};

pub const ApplyResult = union(enum) {
    applied: u64,
    refused: struct {
        route_index: u32,
        reason: RefuseReason,
    },
};

pub const RouteSpec = struct {
    /// Exact hostname (e.g. "api.example.com") or one-label wildcard ("*.example.com").
    host: []const u8,
    path_prefix: []const u8 = "/",
    upstream_host: []const u8 = "",
    upstream_port: u16 = 0,
    admission_target: ?[16]u8 = null,
    /// Relative static directory under the operator-configured `--static-root` jail.
    /// Mutually exclusive with `upstream_host` / `upstream_port`.
    static_dir: ?[]const u8 = null,
    /// When true on a `static_dir` route, missing files fall back to `<static_dir>/index.html`.
    spa_fallback: bool = false,
    strip_prefix: bool = false,
    /// Preserves the client's original Host header by default; set false to rewrite to upstream.
    preserve_host: bool = true,
    drop_underscore_headers: bool = false,
    connect_timeout_ms: u32 = 1_000,
    route_timeout_ms: u32 = 15_000,
    idle_timeout_ms: u32 = 60_000,
    streaming: bool = false,
    queue_timeout_ms: ?u32 = null,
    max_body_bytes: ?u64 = null,
    enforce_route_timeout: bool = false,
    override_connect_timeout: bool = false,
    override_idle_timeout: bool = false,
    allow_websocket: bool = false,
    upgrade_protocol: ?[]const u8 = null,
    upstream_h2c: bool = false,
    /// L4 SNI passthrough mode (do not terminate TLS; forward ClientHello + raw stream).
    l4_passthrough: bool = false,
    /// Prepend PROXY v2 header when forwarding to upstream.
    proxy_v2_write: bool = false,
};

pub fn BoundedBytes(comptime max_len: usize) type {
    return struct {
        const Self = @This();
        buf: [max_len]u8 = @splat(0),
        len: u16 = 0,

        pub fn set(self: *Self, src: []const u8) error{InputTooLong}!void {
            if (src.len > max_len) return error.InputTooLong;
            @memcpy(self.buf[0..src.len], src);
            self.len = @intCast(src.len);
        }

        pub fn setLower(self: *Self, src: []const u8) error{InputTooLong}!void {
            if (src.len > max_len) return error.InputTooLong;
            for (src, 0..) |ch, i| {
                self.buf[i] = std.ascii.toLower(ch);
            }
            self.len = @intCast(src.len);
        }

        pub fn slice(self: *const Self) []const u8 {
            assert(self.len <= max_len);
            return self.buf[0..self.len];
        }
    };
}

pub const IngressRoute = struct {
    host: BoundedBytes(host_bytes_max) = .{},
    is_wildcard: bool = false,
    path_prefix: BoundedBytes(path_bytes_max) = .{},
    upstream_host: BoundedBytes(upstream_host_bytes_max) = .{},
    upstream_port: u16 = 0,
    admission_target: ?[16]u8 = null,
    static_dir: BoundedBytes(static_dir_bytes_max) = .{},
    is_static: bool = false,
    spa_fallback: bool = false,
    strip_prefix: bool = false,
    preserve_host: bool = true,
    drop_underscore_headers: bool = false,
    connect_timeout_ms: u32 = 1_000,
    route_timeout_ms: u32 = 15_000,
    idle_timeout_ms: u32 = 60_000,
    streaming: bool = false,
    queue_timeout_ms: ?u32 = null,
    max_body_bytes: ?u64 = null,
    enforce_route_timeout: bool = false,
    override_connect_timeout: bool = false,
    override_idle_timeout: bool = false,
    allow_websocket: bool = false,
    upgrade_protocol: proxy.UpgradeProtocol = .{},
    upstream_h2c: bool = false,
    l4_passthrough: bool = false,
    proxy_v2_write: bool = false,
};

pub fn stripTrailingDot(s: []const u8) []const u8 {
    if (s.len > 1 and s[s.len - 1] == '.') return s[0 .. s.len - 1];
    return s;
}

/// Parses a `Host` header value into its lower-case-comparable hostname without port or trailing FQDN dot,
/// supporting bracketed IPv6 literals (`[::1]:8443` -> `::1`), IPv4 (`127.0.0.1:80` -> `127.0.0.1`),
/// and DNS names (`Example.COM.:443` -> `Example.COM`).
pub fn extractHostWithoutPort(raw_host: []const u8) []const u8 {
    const trimmed = std.mem.trim(u8, raw_host, " \t");
    if (trimmed.len == 0) return "";
    if (trimmed[0] == '[') {
        const close = std.mem.indexOfScalar(u8, trimmed, ']') orelse return trimmed;
        return trimmed[1..close];
    }
    const stripped = stripTrailingDot(trimmed);
    if (isValidBareIpv6(stripped)) return stripped;
    if (std.mem.indexOfScalar(u8, trimmed, ':')) |colon| {
        return stripTrailingDot(trimmed[0..colon]);
    }
    return stripped;
}

/// Segment-aware path prefix check: `"/api"` matches `"/api"` and `"/api/v1"`,
/// but does NOT match `"/apiv2"`. `"/"` matches any path starting with `'/'`.
pub fn matchesPathPrefix(clean_path: []const u8, prefix: []const u8) bool {
    if (prefix.len == 0 or std.mem.eql(u8, prefix, "/")) {
        return clean_path.len > 0 and clean_path[0] == '/';
    }
    if (!std.mem.startsWith(u8, clean_path, prefix)) return false;
    if (clean_path.len == prefix.len) return true;
    if (prefix[prefix.len - 1] == '/') return true;
    return clean_path[prefix.len] == '/';
}

/// Matches a one-label wildcard `"*.example.com"` against `host`.
/// Matches `"a.example.com"`, rejects `"example.com"` and `"a.b.example.com"`.
pub fn matchesOneLabelWildcard(wildcard_host: []const u8, candidate_host: []const u8) bool {
    if (!std.mem.startsWith(u8, wildcard_host, "*.")) return false;
    const suffix = wildcard_host[1..]; // ".example.com"
    if (candidate_host.len <= suffix.len) return false;
    const tail = candidate_host[candidate_host.len - suffix.len ..];
    if (!std.ascii.eqlIgnoreCase(tail, suffix)) return false;
    const label = candidate_host[0 .. candidate_host.len - suffix.len];
    if (label.len == 0) return false;
    return std.mem.indexOfScalar(u8, label, '.') == null;
}

fn isCleanDnsChars(s: []const u8) bool {
    if (s.len == 0 or s.len > host_bytes_max) return false;
    for (s) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or
            (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or
            ch == '.' or ch == '-' or ch == '_';
        if (!ok) return false;
    }
    return true;
}

fn hasEmptyDnsLabel(s: []const u8) bool {
    return s.len == 0 or s[0] == '.' or s[s.len - 1] == '.' or std.mem.indexOf(u8, s, "..") != null;
}

fn isValidIpv4Tail(s: []const u8) bool {
    if (s.len < 7 or s.len > 15) return false;
    var it = std.mem.splitScalar(u8, s, '.');
    var idx: usize = 0;
    while (it.next()) |part| : (idx += 1) {
        if (idx >= 4 or part.len == 0 or part.len > 3) return false;
        if (part.len > 1 and part[0] == '0') return false;
        for (part) |ch| {
            if (ch < '0' or ch > '9') return false;
        }
        _ = std.fmt.parseInt(u8, part, 10) catch return false;
    }
    return idx == 4;
}

/// Pure-Zig RFC 4291 bare IPv6 literal validator (1..8 16-bit hex groups, at most one `"::"`,
/// plus optional trailing dotted-quad IPv4 tail such as `"::ffff:192.0.2.1"`).
pub fn isValidBareIpv6(s: []const u8) bool {
    if (s.len < 2 or s.len > 45) return false;
    var groups: usize = 0;
    var saw_double_colon = false;
    var i: usize = 0;

    if (s[0] == ':') {
        if (s[1] != ':') return false;
        saw_double_colon = true;
        i = 2;
        if (i == s.len) return true; // "::"
    }

    while (i < s.len) {
        const group_start = i;
        var digits: usize = 0;
        while (i < s.len and s[i] != ':' and s[i] != '.') : (i += 1) {
            const ch = s[i];
            const is_hex = (ch >= '0' and ch <= '9') or
                (ch >= 'a' and ch <= 'f') or
                (ch >= 'A' and ch <= 'F');
            if (!is_hex) return false;
            digits += 1;
            if (digits > 4) return false;
        }
        if (i < s.len and s[i] == '.') {
            if (!isValidIpv4Tail(s[group_start..])) return false;
            groups += 2;
            i = s.len;
            break;
        }
        if (digits == 0) return false;
        groups += 1;
        if (i == s.len) break;

        // s[i] == ':'
        i += 1;
        if (i == s.len) return false; // trailing single ':'
        if (s[i] == ':') {
            if (saw_double_colon) return false;
            saw_double_colon = true;
            i += 1;
            if (i == s.len) break;
        }
    }

    return if (saw_double_colon) (groups < 8) else (groups == 8);
}

/// Accepts DNS hostnames, IPv4 literals, and bare IPv6 literals (`::1`, `2001:db8::1`),
/// while rejecting `host:port` suffixes (single colon), malformed IPv6, and bracketed `[...]` forms.
fn isCleanHostOrBareIpv6(s: []const u8) bool {
    if (s.len == 0 or s.len > host_bytes_max) return false;
    var colons: usize = 0;
    for (s) |ch| {
        if (ch == ':') colons += 1;
    }
    if (colons == 0) return isCleanDnsChars(s);
    if (colons < 2) return false;
    return isValidBareIpv6(s);
}

/// Validates a relative `static_dir` path strictly under the operator's `--static-root` jail.
/// Accepts `"."` (the jail root itself) or clean `'/'`-separated relative segments without
/// leading/trailing slashes, empty segments, `"."`, `".."`, backslashes, drive colons, or control bytes.
pub fn isValidRelativeStaticDir(s: []const u8) bool {
    if (s.len == 0 or s.len > static_dir_bytes_max) return false;
    if (std.mem.eql(u8, s, ".")) return true;
    if (s[0] == '/' or s[s.len - 1] == '/') return false;
    for (s) |ch| {
        if (ch == 0 or ch == '\\' or ch == ':' or ch < 0x20 or ch == 0x7f) return false;
    }
    var it = std.mem.splitScalar(u8, s, '/');
    var count: usize = 0;
    while (it.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return false;
        count += 1;
    }
    return count > 0;
}

fn validateRouteSpec(spec: RouteSpec) ?RefuseReason {
    if (spec.host.len == 0) return .empty_host;
    if (spec.host.len > host_bytes_max or
        spec.path_prefix.len > path_bytes_max or
        spec.upstream_host.len > upstream_host_bytes_max)
    {
        return .input_too_long;
    }
    if (spec.static_dir) |sdir| {
        if (sdir.len > static_dir_bytes_max) return .input_too_long;
    }
    const clean_host = stripTrailingDot(spec.host);
    if (clean_host.len == 0) return .invalid_host;

    if (std.mem.indexOfScalar(u8, clean_host, '*') != null) {
        // Only a single leading one-label wildcard "*.domain.tld" is allowed.
        if (!std.mem.startsWith(u8, clean_host, "*.")) return .invalid_wildcard;
        const rest = clean_host[2..];
        if (rest.len < 3 or std.mem.indexOfScalar(u8, rest, '*') != null) return .invalid_wildcard;
        if (std.mem.indexOfScalar(u8, rest, '.') == null) return .invalid_wildcard;
        if (!isCleanDnsChars(rest) or hasEmptyDnsLabel(rest)) return .invalid_wildcard;
    } else {
        if (!isCleanHostOrBareIpv6(clean_host)) return .invalid_host;
        if (std.mem.indexOfScalar(u8, clean_host, ':') == null and hasEmptyDnsLabel(clean_host)) return .invalid_host;
    }

    if (spec.path_prefix.len == 0 or spec.path_prefix[0] != '/') return .invalid_path_prefix;
    if (spec.l4_passthrough and !std.mem.eql(u8, spec.path_prefix, "/")) return .invalid_path_prefix;

    const has_static = spec.static_dir != null;
    if ((has_static or spec.l4_passthrough) and
        (spec.drop_underscore_headers or spec.streaming or spec.queue_timeout_ms != null or spec.max_body_bytes != null))
        return .conflicting_route_target;
    const has_upstream = spec.upstream_host.len != 0 or spec.upstream_port != 0;
    if (spec.upgrade_protocol) |token| {
        if (!proxy.validUpgradeProtocol(token)) return .invalid_upgrade_protocol;
        if (has_static or spec.admission_target != null or spec.l4_passthrough or
            spec.upstream_h2c or spec.proxy_v2_write) return .conflicting_route_target;
    }
    if (spec.admission_target != null) {
        if (has_static or has_upstream or spec.spa_fallback or spec.l4_passthrough or
            spec.proxy_v2_write or !spec.preserve_host) return .conflicting_route_target;
    } else if (has_static) {
        if (has_upstream) return .conflicting_route_target;
        if (spec.enforce_route_timeout or spec.override_connect_timeout or spec.override_idle_timeout or
            spec.l4_passthrough or spec.allow_websocket or spec.upstream_h2c or spec.proxy_v2_write or spec.strip_prefix)
        {
            return .conflicting_route_target;
        }
        if (!isValidRelativeStaticDir(spec.static_dir.?)) return .invalid_static_dir;
    } else {
        if (spec.spa_fallback) return .conflicting_route_target;
        const clean_upstream = stripTrailingDot(spec.upstream_host);
        if (clean_upstream.len == 0 or !isCleanHostOrBareIpv6(clean_upstream)) return .invalid_upstream_host;
        if (spec.l4_passthrough and !std.mem.eql(u8, clean_upstream, "localhost")) {
            const addr_text = if (clean_upstream.len >= 2 and clean_upstream[0] == '[' and clean_upstream[clean_upstream.len - 1] == ']')
                clean_upstream[1 .. clean_upstream.len - 1]
            else
                clean_upstream;
            _ = std.Io.net.IpAddress.parse(addr_text, 1) catch return .invalid_upstream_host;
        }
        if (spec.upstream_port == 0) return .invalid_upstream_port;
    }
    if (spec.connect_timeout_ms < connect_timeout_ms_min or spec.connect_timeout_ms > connect_timeout_ms_max) {
        return .invalid_timeout;
    }
    if (spec.route_timeout_ms < route_timeout_ms_min or spec.route_timeout_ms > route_timeout_ms_max) {
        return .invalid_timeout;
    }
    if (spec.queue_timeout_ms) |ms| {
        if (ms < route_timeout_ms_min or ms > route_timeout_ms_max) return .invalid_timeout;
    }
    if (spec.idle_timeout_ms < idle_timeout_ms_min or spec.idle_timeout_ms > idle_timeout_ms_max) {
        return .invalid_timeout;
    }
    return null;
}

/// Immutable, fixed-capacity ingress routing and listener policy snapshot.
pub const IngressSnapshot = struct {
    generation: u64 = 0,
    proxy_v2_mode: ProxyV2Mode = .off,
    forwarded_policy: ForwardedHeaderPolicy = .overwrite_and_strip,
    exact_routes: [exact_routes_max]IngressRoute = @splat(.{}),
    exact_count: u32 = 0,
    wildcard_route: IngressRoute = .{},
    has_wildcard: bool = false,

    pub fn clear(self: *IngressSnapshot) void {
        self.generation = 0;
        self.proxy_v2_mode = .off;
        self.forwarded_policy = .overwrite_and_strip;
        self.exact_count = 0;
        self.has_wildcard = false;
    }

    /// Populates this snapshot from `specs` in place, validating every route up front.
    /// On failure, returns the offending route index and reason without partial activation.
    pub fn buildFromSpecs(
        self: *IngressSnapshot,
        generation: u64,
        specs: []const RouteSpec,
        proxy_v2_mode: ProxyV2Mode,
        forwarded_policy: ForwardedHeaderPolicy,
    ) ApplyResult {
        var exact_n: u32 = 0;
        var seen_wildcard = false;

        // Pass 1: validate all specs and check for duplicates/passthrough conflicts before mutating state.
        for (specs, 0..) |spec, i| {
            if (validateRouteSpec(spec)) |reason| {
                return .{ .refused = .{ .route_index = @intCast(i), .reason = reason } };
            }
            const is_wc = std.mem.startsWith(u8, spec.host, "*.");
            if (is_wc) {
                if (seen_wildcard) {
                    return .{ .refused = .{ .route_index = @intCast(i), .reason = .too_many_wildcards } };
                }
                seen_wildcard = true;
            } else {
                if (exact_n >= exact_routes_max) {
                    return .{ .refused = .{ .route_index = @intCast(i), .reason = .too_many_routes } };
                }
                const clean_spec_host = stripTrailingDot(spec.host);
                for (specs[0..i]) |prev| {
                    if (http_wire.hostsMatch(stripTrailingDot(prev.host), clean_spec_host)) {
                        if (prev.l4_passthrough != spec.l4_passthrough) {
                            return .{ .refused = .{ .route_index = @intCast(i), .reason = .conflicting_passthrough } };
                        }
                        if (spec.l4_passthrough or std.mem.eql(u8, prev.path_prefix, spec.path_prefix)) {
                            return .{ .refused = .{ .route_index = @intCast(i), .reason = .duplicate_route } };
                        }
                    }
                }
                exact_n += 1;
            }
        }

        // Pass 2: commit validated specs into the inactive snapshot slot.
        self.clear();
        self.generation = generation;
        self.proxy_v2_mode = proxy_v2_mode;
        self.forwarded_policy = forwarded_policy;

        for (specs) |spec| {
            const is_wc = std.mem.startsWith(u8, spec.host, "*.");
            var dst: *IngressRoute = if (is_wc) &self.wildcard_route else &self.exact_routes[self.exact_count];
            dst.* = .{
                .is_wildcard = is_wc,
                .upstream_port = if (spec.static_dir != null) 0 else spec.upstream_port,
                .admission_target = spec.admission_target,
                .is_static = spec.static_dir != null,
                .spa_fallback = spec.spa_fallback,
                .strip_prefix = spec.strip_prefix,
                .preserve_host = spec.preserve_host,
                .drop_underscore_headers = spec.drop_underscore_headers,
                .connect_timeout_ms = spec.connect_timeout_ms,
                .route_timeout_ms = spec.route_timeout_ms,
                .enforce_route_timeout = spec.enforce_route_timeout,
                .override_connect_timeout = spec.override_connect_timeout,
                .override_idle_timeout = spec.override_idle_timeout,
                .idle_timeout_ms = spec.idle_timeout_ms,
                .streaming = spec.streaming,
                .queue_timeout_ms = spec.queue_timeout_ms,
                .max_body_bytes = spec.max_body_bytes,
                .allow_websocket = spec.allow_websocket,
                .upstream_h2c = spec.upstream_h2c,
                .l4_passthrough = spec.l4_passthrough,
                .proxy_v2_write = spec.proxy_v2_write,
            };
            dst.host.setLower(stripTrailingDot(spec.host)) catch unreachable;
            dst.path_prefix.set(spec.path_prefix) catch unreachable;
            if (spec.static_dir) |sdir| {
                dst.static_dir.set(sdir) catch unreachable;
            } else {
                dst.upstream_host.set(stripTrailingDot(spec.upstream_host)) catch unreachable;
                if (spec.upgrade_protocol) |token| dst.upgrade_protocol.set(token) catch unreachable;
            }

            if (is_wc) {
                self.has_wildcard = true;
            } else {
                self.exact_count += 1;
            }
        }

        return .{ .applied = generation };
    }

    /// Matches `(raw_host, raw_path)` against exact routes first (longest segment-aware
    /// prefix wins), falling back to the single one-label wildcard route if present.
    pub fn matchHttp(self: *const IngressSnapshot, raw_host: []const u8, raw_path: []const u8) ?*const IngressRoute {
        assert(self.exact_count <= exact_routes_max);
        const trimmed_host = std.mem.trim(u8, raw_host, " \t");
        const parsed_auth = http_wire.parseAuthority(trimmed_host) catch return null;
        const host = parsed_auth.host;
        if (host.len == 0) return null;
        const abs_target = http_wire.parseAbsoluteRequestTarget(raw_path) catch return null;
        if (abs_target) |abs| {
            if (!http_wire.authoritiesMatch(abs.authority, trimmed_host, abs.default_port)) return null;
        }
        const norm_path = if (abs_target) |abs|
            (if (abs.origin_path.len == 0 or abs.origin_path[0] == '?') "/" else abs.origin_path)
        else
            raw_path;
        const clean_path = if (std.mem.indexOfScalar(u8, norm_path, '?')) |q| norm_path[0..q] else norm_path;

        var best: ?*const IngressRoute = null;
        var best_len: usize = 0;
        var host_matched_exact = false;
        for (self.exact_routes[0..self.exact_count]) |*r| {
            if (!http_wire.hostsMatch(r.host.slice(), host)) continue;
            host_matched_exact = true;
            const prefix = r.path_prefix.slice();
            if (!matchesPathPrefix(clean_path, prefix)) continue;
            if (best == null or prefix.len > best_len) {
                best = r;
                best_len = prefix.len;
            }
        }
        if (best != null or host_matched_exact) return best;

        if (self.has_wildcard) {
            const wc = &self.wildcard_route;
            if (matchesOneLabelWildcard(wc.host.slice(), host) and
                matchesPathPrefix(clean_path, wc.path_prefix.slice()))
            {
                return wc;
            }
        }
        return null;
    }

    /// Matches an L4 SNI hostname (exact name first, then one-label wildcard).
    pub fn matchSni(self: *const IngressSnapshot, raw_sni_host: []const u8) ?*const IngressRoute {
        assert(self.exact_count <= exact_routes_max);
        const sni_host = stripTrailingDot(raw_sni_host);
        if (sni_host.len == 0) return null;
        for (self.exact_routes[0..self.exact_count]) |*r| {
            if (std.ascii.eqlIgnoreCase(r.host.slice(), sni_host)) return r;
        }
        if (self.has_wildcard and matchesOneLabelWildcard(self.wildcard_route.host.slice(), sni_host)) {
            return &self.wildcard_route;
        }
        return null;
    }
};

pub const default_upstream_drain_grace_ns: i64 = 5 * std.time.ns_per_s;
pub const default_listener_drain_grace_ms: u32 = 5_000;
pub const listener_drain_grace_ms_min: u32 = 100;
pub const listener_drain_grace_ms_max: u32 = 300_000;
pub const upstream_drains_max: u32 = 64;

/// Drain status returned by `drainUpstream` and `pollListenerDrain`.
pub const DrainOutcome = union(enum) {
    proved_zero,
    remaining: u32,
};

pub const UpstreamDrainEntry = struct {
    upstream_host: BoundedBytes(upstream_host_bytes_max) = .{},
    upstream_port: u16 = 0,
    deadline_ns: i64 = 0,
    aborted: bool = false,
    active: bool = false,
};

/// Generation-pinned handle acquired by a connection for its lifetime.
pub const SnapshotHandle = struct {
    slot: u1,
    is_route_pin: bool = false,
    generation: u64 = 0,
    slot_abort_epoch: u32 = 0,
    snapshot: *const IngressSnapshot,
};

/// Route- and generation-pinned handle acquired by an active downstream/upstream exchange.
/// Tracks both the snapshot generation pin and the route's in-flight count so per-upstream
/// draining (`drainUpstream`) and mid-flight snapshot swaps work without a separate drain table.
/// Per-upstream drain tracks `RoutePin` holders acquired via `acquireRouteHttp`, `acquireRouteSni`,
/// or `pinRouteOnHandle`; unrouted `SnapshotHandle` pre-peek connections are tracked by listener drain.
pub const RoutePin = struct {
    handle: SnapshotHandle,
    route_index: u16,
    is_wildcard: bool,
    route_abort_epoch: u32,
    route: *const IngressRoute,
};

fn routeMatchesUpstream(route: *const IngressRoute, clean_host: []const u8, port: u16) bool {
    if (route.is_static or route.admission_target != null or route.upstream_port != port) return false;
    return std.ascii.eqlIgnoreCase(route.upstream_host.slice(), clean_host);
}

/// Single-thread-owned, double-buffered, refcounted store for atomic zero-downtime
/// `IngressSnapshot` swaps on the event-loop thread. In-flight connections hold a
/// `SnapshotHandle` or `RoutePin` on their generation while new connections immediately
/// see the newly applied generation.
pub const SnapshotStore = struct {
    slots: [2]IngressSnapshot = .{ .{}, .{} },
    refcounts: [2]u32 = .{ 0, 0 },
    /// Counts aborted-but-not-yet-released holders on each slot so `apply` never overwrites
    /// memory while any caller still holds a live pointer into `slots[s]`.
    aborted_holders: [2]u32 = .{ 0, 0 },
    slot_abort_epochs: [2]u32 = .{ 0, 0 },
    route_in_flight: [2][exact_routes_max]u32 = .{ @splat(0), @splat(0) },
    route_abort_epochs: [2][exact_routes_max]u32 = .{ @splat(0), @splat(0) },
    wildcard_in_flight: [2]u32 = .{ 0, 0 },
    wildcard_abort_epochs: [2]u32 = .{ 0, 0 },
    upstream_drains: [upstream_drains_max]UpstreamDrainEntry = @splat(.{}),
    listener_drain_grace_ms: u32 = default_listener_drain_grace_ms,
    listener_draining: bool = false,
    listener_drain_aborted: bool = false,
    listener_drain_deadline_ns: i64 = 0,
    active_slot: u1 = 0,
    generation: u64 = 0,

    pub fn initInPlace(self: *SnapshotStore) void {
        self.slots[0].clear();
        self.slots[1].clear();
        self.refcounts = .{ 0, 0 };
        self.aborted_holders = .{ 0, 0 };
        self.slot_abort_epochs = .{ 0, 0 };
        self.route_in_flight = .{ @splat(0), @splat(0) };
        self.route_abort_epochs = .{ @splat(0), @splat(0) };
        self.wildcard_in_flight = .{ 0, 0 };
        self.wildcard_abort_epochs = .{ 0, 0 };
        self.upstream_drains = @splat(.{});
        self.listener_drain_grace_ms = default_listener_drain_grace_ms;
        self.listener_draining = false;
        self.listener_drain_aborted = false;
        self.listener_drain_deadline_ns = 0;
        self.active_slot = 0;
        self.generation = 0;
    }

    pub fn setListenerDrainGraceMs(self: *SnapshotStore, grace_ms: u32) error{InvalidTimeout}!void {
        if (grace_ms < listener_drain_grace_ms_min or grace_ms > listener_drain_grace_ms_max) {
            return error.InvalidTimeout;
        }
        self.listener_drain_grace_ms = grace_ms;
    }

    pub fn active(self: *const SnapshotStore) *const IngressSnapshot {
        return &self.slots[self.active_slot];
    }

    pub fn activeGeneration(self: *const SnapshotStore) u64 {
        return self.generation;
    }

    pub fn totalInFlight(self: *const SnapshotStore) u32 {
        return self.refcounts[0] + self.refcounts[1];
    }

    pub fn totalPendingHolders(self: *const SnapshotStore) u32 {
        return (self.refcounts[0] + self.aborted_holders[0]) +
            (self.refcounts[1] + self.aborted_holders[1]);
    }

    /// Acquires a pinned reference to the current active snapshot generation, returning
    /// `null` if the listener is currently draining.
    pub fn tryAcquire(self: *SnapshotStore) ?SnapshotHandle {
        if (self.listener_draining) return null;
        return self.acquire();
    }

    /// Acquires a pinned reference to the current active snapshot generation.
    pub fn acquire(self: *SnapshotStore) SnapshotHandle {
        const s = self.active_slot;
        self.refcounts[s] += 1;
        return .{
            .slot = s,
            .generation = self.slots[s].generation,
            .slot_abort_epoch = self.slot_abort_epochs[s],
            .snapshot = &self.slots[s],
        };
    }

    /// Returns `true` if `handle` still refers to a live, non-aborted snapshot slot.
    pub fn isHandleValid(self: *const SnapshotStore, handle: SnapshotHandle) bool {
        const s = handle.slot;
        return handle.slot_abort_epoch == self.slot_abort_epochs[s] and
            handle.generation == self.slots[s].generation;
    }

    /// Releases a previously acquired `SnapshotHandle`. If the handle was forcibly
    /// aborted upon listener drain deadline expiry, decrements `aborted_holders` so the
    /// underlying slot becomes eligible for reuse only after all holders release.
    pub fn release(self: *SnapshotStore, handle: SnapshotHandle) void {
        assert(!handle.is_route_pin);
        const s = handle.slot;
        if (!self.isHandleValid(handle)) {
            if (self.aborted_holders[s] > 0) {
                self.aborted_holders[s] -= 1;
            }
            return;
        }
        assert(self.refcounts[s] > 0);
        self.refcounts[s] -= 1;
    }

    /// Upgrades an existing `SnapshotHandle` to a `RoutePin` for `route` on the same
    /// snapshot slot without changing `refcounts[s]`, allowing connections that pin a
    /// generation before SNI peek (such as `ConnPipeline`) to participate in per-upstream
    /// draining once the target route is known. Returns `null` if the handle was aborted,
    /// the listener is draining, or the route's upstream is draining.
    pub fn pinRouteOnHandle(
        self: *SnapshotStore,
        handle: SnapshotHandle,
        route: *const IngressRoute,
    ) ?RoutePin {
        assert(!handle.is_route_pin);
        if (self.listener_draining or !self.isHandleValid(handle)) return null;
        if (!route.is_static and self.isUpstreamDraining(route.upstream_host.slice(), route.upstream_port)) return null;
        const s = handle.slot;
        const snap = &self.slots[s];
        var h = handle;
        h.is_route_pin = true;
        if (route == &snap.wildcard_route) {
            self.wildcard_in_flight[s] += 1;
            return .{
                .handle = h,
                .route_index = 0,
                .is_wildcard = true,
                .route_abort_epoch = self.wildcard_abort_epochs[s],
                .route = route,
            };
        }
        const base_ptr = @intFromPtr(&snap.exact_routes[0]);
        const route_ptr = @intFromPtr(route);
        assert(route_ptr >= base_ptr);
        const idx: usize = (route_ptr - base_ptr) / @sizeOf(IngressRoute);
        assert(idx < snap.exact_count);
        self.route_in_flight[s][idx] += 1;
        return .{
            .handle = h,
            .route_index = @intCast(idx),
            .is_wildcard = false,
            .route_abort_epoch = self.route_abort_epochs[s][idx],
            .route = route,
        };
    }

    fn pinMatchedRoute(self: *SnapshotStore, route: *const IngressRoute) RoutePin {
        const h = self.acquire();
        return self.pinRouteOnHandle(h, route).?;
    }

    /// Matches `(raw_host, raw_path)` on the active snapshot and pins both the generation
    /// and the route's upstream in-flight counter. Returns `null` if no route matches,
    /// the listener is draining, or the target upstream is currently draining.
    pub fn acquireRouteHttp(self: *SnapshotStore, raw_host: []const u8, raw_path: []const u8) ?RoutePin {
        if (self.listener_draining) return null;
        const route = self.active().matchHttp(raw_host, raw_path) orelse return null;
        if (!route.is_static and self.isUpstreamDraining(route.upstream_host.slice(), route.upstream_port)) return null;
        return self.pinMatchedRoute(route);
    }

    /// Matches `raw_sni_host` on the active snapshot and pins both the generation
    /// and the route's upstream in-flight counter. Returns `null` if no route matches,
    /// the listener is draining, or the target upstream is currently draining.
    pub fn acquireRouteSni(self: *SnapshotStore, raw_sni_host: []const u8) ?RoutePin {
        if (self.listener_draining) return null;
        const route = self.active().matchSni(raw_sni_host) orelse return null;
        if (!route.is_static and self.isUpstreamDraining(route.upstream_host.slice(), route.upstream_port)) return null;
        return self.pinMatchedRoute(route);
    }

    /// Returns `true` if `pin` is still active (not forcibly aborted by an expired
    /// per-upstream or listener drain grace period).
    pub fn isPinValid(self: *const SnapshotStore, pin: RoutePin) bool {
        assert(pin.handle.is_route_pin);
        assert(pin.is_wildcard or pin.route_index < exact_routes_max);
        if (!self.isHandleValid(pin.handle)) return false;
        const s = pin.handle.slot;
        const cur_epoch = if (pin.is_wildcard)
            self.wildcard_abort_epochs[s]
        else
            self.route_abort_epochs[s][pin.route_index];
        return pin.route_abort_epoch == cur_epoch;
    }

    /// Releases a `RoutePin`. If the pin was already forcibly aborted when a
    /// per-upstream or listener drain grace period expired, decrements `aborted_holders`
    /// so the underlying snapshot slot cannot be overwritten before the holder releases.
    pub fn releaseRoute(self: *SnapshotStore, pin: RoutePin) void {
        const s = pin.handle.slot;
        if (!self.isPinValid(pin)) {
            if (self.aborted_holders[s] > 0) {
                self.aborted_holders[s] -= 1;
            }
            return;
        }
        if (pin.is_wildcard) {
            assert(self.wildcard_in_flight[s] > 0);
            self.wildcard_in_flight[s] -= 1;
        } else {
            assert(self.route_in_flight[s][pin.route_index] > 0);
            self.route_in_flight[s][pin.route_index] -= 1;
        }
        assert(self.refcounts[s] > 0);
        self.refcounts[s] -= 1;
    }

    /// Sums in-flight route pins targeting `(upstream_host, upstream_port)` across both
    /// active and previous snapshot generations.
    pub fn countUpstreamInFlight(self: *const SnapshotStore, upstream_host: []const u8, upstream_port: u16) u32 {
        const clean_host = extractHostWithoutPort(upstream_host);
        if (clean_host.len == 0 or upstream_port == 0) return 0;
        var total: u32 = 0;
        for (0..2) |s| {
            const snap = &self.slots[s];
            var idx: u32 = 0;
            while (idx < snap.exact_count) : (idx += 1) {
                if (routeMatchesUpstream(&snap.exact_routes[idx], clean_host, upstream_port)) {
                    total += self.route_in_flight[s][idx];
                }
            }
            if (snap.has_wildcard and routeMatchesUpstream(&snap.wildcard_route, clean_host, upstream_port)) {
                total += self.wildcard_in_flight[s];
            }
        }
        return total;
    }

    fn findUpstreamDrainMut(self: *SnapshotStore, clean_host: []const u8, port: u16) ?*UpstreamDrainEntry {
        for (&self.upstream_drains) |*entry| {
            if (entry.active and entry.upstream_port == port and
                std.ascii.eqlIgnoreCase(entry.upstream_host.slice(), clean_host))
            {
                return entry;
            }
        }
        return null;
    }

    pub fn isUpstreamDraining(self: *const SnapshotStore, upstream_host: []const u8, upstream_port: u16) bool {
        const clean_host = extractHostWithoutPort(upstream_host);
        for (self.upstream_drains) |entry| {
            if (entry.active and entry.upstream_port == upstream_port and
                std.ascii.eqlIgnoreCase(entry.upstream_host.slice(), clean_host))
            {
                return true;
            }
        }
        return false;
    }

    fn abortUpstreamInFlight(self: *SnapshotStore, clean_host: []const u8, upstream_port: u16) void {
        for (0..2) |s| {
            const snap = &self.slots[s];
            var idx: u32 = 0;
            while (idx < snap.exact_count) : (idx += 1) {
                if (routeMatchesUpstream(&snap.exact_routes[idx], clean_host, upstream_port)) {
                    const n = self.route_in_flight[s][idx];
                    if (n > 0) {
                        self.route_in_flight[s][idx] = 0;
                        self.route_abort_epochs[s][idx] +%= 1;
                        assert(self.refcounts[s] >= n);
                        self.refcounts[s] -= n;
                        self.aborted_holders[s] += n;
                    }
                }
            }
            if (snap.has_wildcard and routeMatchesUpstream(&snap.wildcard_route, clean_host, upstream_port)) {
                const n = self.wildcard_in_flight[s];
                if (n > 0) {
                    self.wildcard_in_flight[s] = 0;
                    self.wildcard_abort_epochs[s] +%= 1;
                    assert(self.refcounts[s] >= n);
                    self.refcounts[s] -= n;
                    self.aborted_holders[s] += n;
                }
            }
        }
    }

    /// Initiates or polls a per-upstream drain with a grace period (`grace_ns <= 0` uses
    /// the 5-second default `default_upstream_drain_grace_ns`). While draining, new route
    /// pins to this upstream are refused. Once `now_ns >= deadline_ns`, any remaining
    /// in-flight pins on this upstream are forcibly aborted and `.proved_zero` is returned.
    pub fn drainUpstream(
        self: *SnapshotStore,
        upstream_host: []const u8,
        upstream_port: u16,
        now_ns: i64,
        grace_ns: i64,
    ) error{ DrainTableFull, InputTooLong, InvalidUpstream }!DrainOutcome {
        assert(now_ns >= 0);
        const clean_host = extractHostWithoutPort(upstream_host);
        if (clean_host.len == 0 or upstream_port == 0) return error.InvalidUpstream;
        if (clean_host.len > upstream_host_bytes_max) return error.InputTooLong;
        if (!isCleanHostOrBareIpv6(clean_host) or std.mem.startsWith(u8, clean_host, "*.")) {
            return error.InvalidUpstream;
        }
        const effective_grace = if (grace_ns > 0) grace_ns else default_upstream_drain_grace_ns;

        var entry_ptr = self.findUpstreamDrainMut(clean_host, upstream_port);
        if (entry_ptr == null) {
            for (&self.upstream_drains) |*slot| {
                if (!slot.active) {
                    slot.* = .{
                        .upstream_port = upstream_port,
                        .deadline_ns = now_ns +| effective_grace,
                        .aborted = false,
                        .active = true,
                    };
                    try slot.upstream_host.setLower(clean_host);
                    entry_ptr = slot;
                    break;
                }
            }
        }
        const entry = entry_ptr orelse return error.DrainTableFull;
        if (now_ns >= entry.deadline_ns) {
            self.abortUpstreamInFlight(clean_host, upstream_port);
            entry.aborted = true;
            return .proved_zero;
        }
        const rem = self.countUpstreamInFlight(clean_host, upstream_port);
        if (rem == 0) return .proved_zero;
        return .{ .remaining = rem };
    }

    /// Clears the drain entry for `(upstream_host, upstream_port)` so future requests
    /// to that upstream can be admitted again.
    pub fn clearUpstreamDrain(self: *SnapshotStore, upstream_host: []const u8, upstream_port: u16) bool {
        const clean_host = extractHostWithoutPort(upstream_host);
        if (self.findUpstreamDrainMut(clean_host, upstream_port)) |entry| {
            entry.* = .{};
            return true;
        }
        return false;
    }

    /// Starts a listener-wide drain using `grace_ms` (clamped to
    /// `[listener_drain_grace_ms_min, listener_drain_grace_ms_max]`, or
    /// `self.listener_drain_grace_ms` when `null`).
    pub fn beginListenerDrain(self: *SnapshotStore, now_ns: i64, grace_ms: ?u32) DrainOutcome {
        assert(now_ns >= 0);
        const raw_ms = grace_ms orelse self.listener_drain_grace_ms;
        const clamped_ms = @min(@max(raw_ms, listener_drain_grace_ms_min), listener_drain_grace_ms_max);
        if (!self.listener_draining) {
            self.listener_draining = true;
            self.listener_drain_aborted = false;
            self.listener_drain_deadline_ns = now_ns +| (@as(i64, clamped_ms) *| std.time.ns_per_ms);
        }
        return self.pollListenerDrain(now_ns);
    }

    /// Clears listener-wide draining state so new routes can be admitted again.
    pub fn resetListenerDrain(self: *SnapshotStore) void {
        self.listener_draining = false;
        self.listener_drain_aborted = false;
        self.listener_drain_deadline_ns = 0;
    }

    /// Polls listener-wide drain progress; forcibly aborts any remaining pins across
    /// both snapshot slots once `now_ns >= listener_drain_deadline_ns`.
    pub fn pollListenerDrain(self: *SnapshotStore, now_ns: i64) DrainOutcome {
        assert(now_ns >= 0);
        if (self.listener_draining and now_ns >= self.listener_drain_deadline_ns) {
            if (!self.listener_drain_aborted) {
                for (0..2) |s| {
                    const n = self.refcounts[s];
                    if (n > 0) {
                        self.refcounts[s] = 0;
                        self.aborted_holders[s] += n;
                    }
                    self.slot_abort_epochs[s] +%= 1;
                    self.route_in_flight[s] = @splat(0);
                    self.wildcard_in_flight[s] = 0;
                }
                self.listener_drain_aborted = true;
            }
            return .proved_zero;
        }
        const rem = self.totalInFlight();
        if (rem == 0) return .proved_zero;
        return .{ .remaining = rem };
    }

    pub fn inFlightOnPrevious(self: *const SnapshotStore) u32 {
        const inactive: u1 = self.active_slot ^ 1;
        return self.refcounts[inactive];
    }

    /// Validates and atomically swaps in a new `IngressSnapshot` into the inactive buffer.
    /// Refuses with `.drain_in_progress` if connections from two generations ago are still
    /// draining or if aborted holders have not yet released their pointers into the slot.
    pub fn apply(
        self: *SnapshotStore,
        specs: []const RouteSpec,
        proxy_v2_mode: ProxyV2Mode,
        forwarded_policy: ForwardedHeaderPolicy,
    ) ApplyResult {
        const inactive: u1 = self.active_slot ^ 1;
        if (self.refcounts[inactive] > 0 or self.aborted_holders[inactive] > 0) {
            return .{ .refused = .{ .route_index = 0, .reason = .drain_in_progress } };
        }
        const next_gen = self.generation + 1;
        const res = self.slots[inactive].buildFromSpecs(next_gen, specs, proxy_v2_mode, forwarded_policy);
        switch (res) {
            .applied => {
                self.route_in_flight[inactive] = @splat(0);
                self.wildcard_in_flight[inactive] = 0;
                self.active_slot = inactive;
                self.generation = next_gen;
                return .{ .applied = next_gen };
            },
            .refused => return res,
        }
    }
};

test "SnapshotStore applies atomic 256-route + 1-wildcard table, refuses invalid routes, and drains old generation" {
    const alloc = std.testing.allocator;
    const store = try alloc.create(SnapshotStore);
    defer alloc.destroy(store);
    store.initInPlace();

    // 1. Apply valid generation 1 (exact + bare IPv6 + IPv4-embedded IPv6 + one-label wildcard + segment prefix)
    const gen1_specs = [_]RouteSpec{
        .{ .host = "api.example.com", .path_prefix = "/api", .upstream_host = "10.0.0.10", .upstream_port = 8080 },
        .{ .host = "api.example.com", .path_prefix = "/api/v2", .upstream_host = "10.0.0.11", .upstream_port = 8081 },
        .{ .host = "::1", .path_prefix = "/", .upstream_host = "::1", .upstream_port = 8082 },
        .{ .host = "::ffff:192.0.2.1", .path_prefix = "/", .upstream_host = "::ffff:192.0.2.1", .upstream_port = 8083 },
        .{ .host = "*.apps.example.com", .path_prefix = "/", .upstream_host = "10.0.0.20", .upstream_port = 9000 },
    };
    const r1 = store.apply(&gen1_specs, .required, .overwrite_and_strip);
    try std.testing.expectEqual(@as(u64, 1), r1.applied);

    // Pin an in-flight connection on generation 1.
    const h1 = store.acquire();
    try std.testing.expectEqual(@as(u64, 1), h1.snapshot.generation);

    // Segment-aware prefix matching: /api/v2 wins over /api, and /apiv2 does NOT match /api.
    try std.testing.expectEqual(@as(u16, 8081), h1.snapshot.matchHttp("api.example.com:443", "/api/v2/items?k=1").?.upstream_port);
    try std.testing.expectEqual(@as(u16, 8080), h1.snapshot.matchHttp("API.EXAMPLE.COM.", "/api").?.upstream_port);
    try std.testing.expect(h1.snapshot.matchHttp("api.example.com", "/apiv2") == null);

    // One-label wildcard matches single label only, not nested subdomains or apex.
    try std.testing.expectEqual(@as(u16, 9000), h1.snapshot.matchHttp("shop.apps.example.com.", "/").?.upstream_port);
    try std.testing.expect(h1.snapshot.matchHttp("a.b.apps.example.com", "/") == null);
    try std.testing.expect(h1.snapshot.matchHttp("apps.example.com", "/") == null);

    // Bracketed IPv6 Host parsing and matching against bare "::1" and "::ffff:192.0.2.1" routes.
    try std.testing.expectEqualStrings("::1", extractHostWithoutPort("[::1]:8443"));
    try std.testing.expectEqual(@as(u16, 8082), h1.snapshot.matchHttp("[::1]:8443", "/").?.upstream_port);
    try std.testing.expectEqual(@as(u16, 8083), h1.snapshot.matchHttp("[::FFFF:192.0.2.1]:8443", "/").?.upstream_port);

    // 2. Refuse invalid route (port 0, host:port suffix, malformed IPv6, or mixed l4_passthrough) naming exact route_index.
    const bad_specs = [_]RouteSpec{
        .{ .host = "ok.example.com", .upstream_host = "127.0.0.1", .upstream_port = 8080 },
        .{ .host = "bad.example.com", .upstream_host = "127.0.0.1", .upstream_port = 0 },
    };
    const bad_res = store.apply(&bad_specs, .off, .overwrite_and_strip);
    try std.testing.expectEqual(@as(u32, 1), bad_res.refused.route_index);
    try std.testing.expectEqual(RefuseReason.invalid_upstream_port, bad_res.refused.reason);

    const bad_host_port = [_]RouteSpec{
        .{ .host = "api.example.com:443", .upstream_host = "127.0.0.1", .upstream_port = 8080 },
    };
    try std.testing.expectEqual(RefuseReason.invalid_host, store.apply(&bad_host_port, .off, .overwrite_and_strip).refused.reason);

    const bad_ipv6 = [_]RouteSpec{
        .{ .host = "dead::beef::1", .upstream_host = "127.0.0.1", .upstream_port = 8080 },
    };
    try std.testing.expectEqual(RefuseReason.invalid_host, store.apply(&bad_ipv6, .off, .overwrite_and_strip).refused.reason);

    const bad_ipv4_embedded = [_]RouteSpec{
        .{ .host = "::ffff:999.0.2.1", .upstream_host = "127.0.0.1", .upstream_port = 8080 },
    };
    try std.testing.expectEqual(RefuseReason.invalid_host, store.apply(&bad_ipv4_embedded, .off, .overwrite_and_strip).refused.reason);

    const bad_mixed_l4 = [_]RouteSpec{
        .{ .host = "mix.example.com", .path_prefix = "/", .upstream_host = "127.0.0.1", .upstream_port = 8080, .l4_passthrough = true },
        .{ .host = "mix.example.com", .path_prefix = "/api", .upstream_host = "127.0.0.1", .upstream_port = 8081, .l4_passthrough = false },
    };
    try std.testing.expectEqual(RefuseReason.conflicting_passthrough, store.apply(&bad_mixed_l4, .off, .overwrite_and_strip).refused.reason);
    try std.testing.expectEqual(@as(u64, 1), store.activeGeneration());

    // 3. Apply generation 2 while h1 is still pinned on generation 1.
    const gen2_specs = [_]RouteSpec{
        .{ .host = "api.example.com", .path_prefix = "/", .upstream_host = "10.0.0.99", .upstream_port = 9999 },
    };
    const r2 = store.apply(&gen2_specs, .optional, .overwrite_and_strip);
    try std.testing.expectEqual(@as(u64, 2), r2.applied);
    try std.testing.expectEqual(@as(u32, 1), store.inFlightOnPrevious());

    // New connections see gen 2; h1 still sees gen 1 safely!
    try std.testing.expectEqual(@as(u16, 9999), store.active().matchHttp("api.example.com", "/api/v2").?.upstream_port);
    try std.testing.expectEqual(@as(u16, 8081), h1.snapshot.matchHttp("api.example.com", "/api/v2").?.upstream_port);

    // Attempting gen 3 while gen 1 still has in-flight refs refuses cleanly with .drain_in_progress.
    const r3_blocked = store.apply(&gen2_specs, .optional, .overwrite_and_strip);
    try std.testing.expectEqual(RefuseReason.drain_in_progress, r3_blocked.refused.reason);

    // Releasing h1 unblocks gen 3.
    store.release(h1);
    const r3_ok = store.apply(&gen2_specs, .optional, .overwrite_and_strip);
    try std.testing.expectEqual(@as(u64, 3), r3_ok.applied);
}

test "IngressSnapshot normalizes trailing dot before wildcard validation and duplicate/passthrough conflict checks" {
    var snap = IngressSnapshot{};
    const bad_wc = [_]RouteSpec{
        .{ .host = "*.com.", .path_prefix = "/", .upstream_host = "127.0.0.1", .upstream_port = 8080 },
    };
    const r_wc = snap.buildFromSpecs(1, &bad_wc, .off, .overwrite_and_strip);
    try std.testing.expectEqual(RefuseReason.invalid_wildcard, r_wc.refused.reason);

    const dup_dot = [_]RouteSpec{
        .{ .host = "mix.example.com", .path_prefix = "/api", .upstream_host = "127.0.0.1", .upstream_port = 8080 },
        .{ .host = "mix.example.com.", .path_prefix = "/api", .upstream_host = "127.0.0.1", .upstream_port = 8081 },
    };
    const r_dup = snap.buildFromSpecs(2, &dup_dot, .off, .overwrite_and_strip);
    try std.testing.expectEqual(RefuseReason.duplicate_route, r_dup.refused.reason);

    const conflict_dot = [_]RouteSpec{
        .{ .host = "mix.example.com", .path_prefix = "/", .upstream_host = "127.0.0.1", .upstream_port = 8080, .l4_passthrough = false },
        .{ .host = "mix.example.com.", .path_prefix = "/", .upstream_host = "127.0.0.1", .upstream_port = 8443, .l4_passthrough = true },
    };
    const r_conf = snap.buildFromSpecs(3, &conflict_dot, .off, .overwrite_and_strip);
    try std.testing.expectEqual(RefuseReason.conflicting_passthrough, r_conf.refused.reason);
}

test "SnapshotStore 100-seed deterministic mid-flight snapshot-swap, per-upstream 5s grace drain, and listener drain" {
    const alloc = std.testing.allocator;
    const store = try alloc.create(SnapshotStore);
    defer alloc.destroy(store);

    // 1. Verify per-upstream drain (default 5s grace, then abort -> proved_zero), slot-reuse safety, and error paths.
    store.initInPlace();
    try store.setListenerDrainGraceMs(2_500);
    try std.testing.expectError(error.InvalidTimeout, store.setListenerDrainGraceMs(50));
    try std.testing.expectError(error.InvalidUpstream, store.drainUpstream("[::1", 8001, 0, 0));
    try std.testing.expectError(error.InvalidUpstream, store.drainUpstream("not a host!", 8001, 0, 0));
    try std.testing.expectError(error.InvalidUpstream, store.drainUpstream("*.wild.example.com", 8001, 0, 0));

    const specs_v1 = [_]RouteSpec{
        .{ .host = "a.example.com", .path_prefix = "/v1", .upstream_host = "10.10.0.1", .upstream_port = 8001 },
        .{ .host = "b.example.com", .path_prefix = "/", .upstream_host = "10.10.0.2", .upstream_port = 8002 },
        .{ .host = "*.wild.example.com", .path_prefix = "/", .upstream_host = "10.10.0.1", .upstream_port = 8001 },
    };
    try std.testing.expectEqual(@as(u64, 1), store.apply(&specs_v1, .off, .overwrite_and_strip).applied);

    const pin_a1 = store.acquireRouteHttp("a.example.com", "/v1/items").?;
    const pin_w1 = store.acquireRouteSni("sub.wild.example.com").?;
    const pin_b1 = store.acquireRouteHttp("b.example.com", "/").?;
    try std.testing.expectEqual(@as(u32, 2), store.countUpstreamInFlight("10.10.0.1", 8001));
    try std.testing.expectEqual(@as(u32, 1), store.countUpstreamInFlight("10.10.0.2", 8002));

    // Also test upgrading a raw SnapshotHandle via pinRouteOnHandle.
    const raw_h = store.tryAcquire().?;
    const matched_r = raw_h.snapshot.matchSni("a.example.com").?;
    const upgraded_pin = store.pinRouteOnHandle(raw_h, matched_r).?;
    try std.testing.expectEqual(@as(u32, 3), store.countUpstreamInFlight("10.10.0.1", 8001));
    store.releaseRoute(upgraded_pin);
    try std.testing.expectEqual(@as(u32, 2), store.countUpstreamInFlight("10.10.0.1", 8001));

    // Swap to generation 2 while 3 pins remain on generation 1.
    const specs_v2 = [_]RouteSpec{
        .{ .host = "a.example.com", .path_prefix = "/v1", .upstream_host = "10.10.0.1", .upstream_port = 8001 },
        .{ .host = "b.example.com", .path_prefix = "/", .upstream_host = "10.10.0.3", .upstream_port = 8003 },
    };
    try std.testing.expectEqual(@as(u64, 2), store.apply(&specs_v2, .off, .overwrite_and_strip).applied);
    const pin_a2 = store.acquireRouteHttp("a.example.com", "/v1/new").?;
    try std.testing.expectEqual(@as(u32, 3), store.countUpstreamInFlight("10.10.0.1", 8001));

    // Start per-upstream drain on 10.10.0.1:8001 at t = 1_000_000 using default 5s grace (grace_ns = 0).
    const d1 = try store.drainUpstream("10.10.0.1.", 8001, 1_000_000, 0);
    try std.testing.expectEqual(@as(u32, 3), d1.remaining);
    try std.testing.expect(store.acquireRouteHttp("a.example.com", "/v1") == null);
    try std.testing.expect(store.acquireRouteSni("a.example.com") == null);
    const pin_b2 = store.acquireRouteHttp("b.example.com", "/").?;
    store.releaseRoute(pin_b2);

    // One gen-1 pin finishes naturally during grace window.
    store.releaseRoute(pin_a1);
    const d2 = try store.drainUpstream("10.10.0.1", 8001, 2_000_000_000, 0);
    try std.testing.expectEqual(@as(u32, 2), d2.remaining);
    try std.testing.expect(store.isPinValid(pin_w1));
    try std.testing.expect(store.isPinValid(pin_a2));

    // Release pin_b1 before the abort so pin_w1 is the sole remaining holder on gen 1.
    store.releaseRoute(pin_b1);

    // At t = 1_000_000 + 5_000_000_000 (5s grace elapsed), drainUpstream aborts remaining pins -> proved_zero.
    const d3 = try store.drainUpstream("10.10.0.1", 8001, 5_001_000_000, 0);
    try std.testing.expect(d3 == .proved_zero);
    try std.testing.expectEqual(@as(u32, 0), store.countUpstreamInFlight("10.10.0.1", 8001));
    try std.testing.expect(!store.isPinValid(pin_w1));
    try std.testing.expect(!store.isPinValid(pin_a2));

    // Critical slot-reuse safety: even though refcounts[0] is 0 after abort, pin_w1 has not called
    // releaseRoute yet, so apply(gen 3) MUST refuse with .drain_in_progress rather than overwriting slot 0!
    try std.testing.expectEqual(
        RefuseReason.drain_in_progress,
        store.apply(&specs_v1, .off, .overwrite_and_strip).refused.reason,
    );
    try std.testing.expectEqual(@as(u16, 8001), pin_w1.route.upstream_port);

    // Once aborted holders release, slot 0 becomes eligible for generation 3.
    store.releaseRoute(pin_w1);
    store.releaseRoute(pin_a2);
    try std.testing.expectEqual(@as(u32, 0), store.totalPendingHolders());
    try std.testing.expectEqual(@as(u64, 3), store.apply(&specs_v1, .off, .overwrite_and_strip).applied);
    try std.testing.expect(store.clearUpstreamDrain("10.10.0.1", 8001));

    // 2. Active listener drain expiry test: clamps grace_ms, gates tryAcquire/acquireRoute*, and aborts once.
    const active_pin = store.acquireRouteSni("a.example.com").?;
    const ld_start = store.beginListenerDrain(10_000_000, 0); // clamped to 100ms min
    try std.testing.expectEqual(@as(u32, 1), ld_start.remaining);
    try std.testing.expect(store.tryAcquire() == null);
    try std.testing.expect(store.acquireRouteHttp("a.example.com", "/v1") == null);
    try std.testing.expect(store.acquireRouteSni("a.example.com") == null);
    // At +50ms, still within 100ms minimum grace.
    try std.testing.expectEqual(@as(u32, 1), store.pollListenerDrain(60_000_000).remaining);
    // At +100ms, listener drain deadline expires and aborts active_pin once.
    try std.testing.expect(store.pollListenerDrain(110_000_000) == .proved_zero);
    try std.testing.expect(!store.isPinValid(active_pin));
    store.releaseRoute(active_pin);
    store.resetListenerDrain();
    try std.testing.expect(!store.listener_draining);

    // 3. 100-seed deterministic mid-flight snapshot-swap & upstream drain simulation with alternating route tables.
    var seed: u64 = 1;
    while (seed <= 100) : (seed += 1) {
        store.initInPlace();
        var prng = std.Random.Xoshiro256.init(seed);
        const rnd = prng.random();

        const table_a = [_]RouteSpec{
            .{ .host = "svc-a.example.com", .path_prefix = "/", .upstream_host = "10.20.0.1", .upstream_port = 9001 },
            .{ .host = "svc-b.example.com", .path_prefix = "/", .upstream_host = "10.20.0.2", .upstream_port = 9002 },
            .{ .host = "*.edge.example.com", .path_prefix = "/", .upstream_host = "10.20.0.3", .upstream_port = 9003 },
        };
        const table_b = [_]RouteSpec{
            .{ .host = "svc-a.example.com", .path_prefix = "/", .upstream_host = "10.20.0.1", .upstream_port = 9001 },
            .{ .host = "svc-b.example.com", .path_prefix = "/", .upstream_host = "10.20.0.4", .upstream_port = 9004 },
            .{ .host = "*.edge.example.com", .path_prefix = "/", .upstream_host = "10.20.0.5", .upstream_port = 9005 },
        };
        try std.testing.expectEqual(@as(u64, 1), store.apply(&table_a, .off, .overwrite_and_strip).applied);
        var use_table_b = true;

        const TrackedPin = struct {
            pin: RoutePin,
            expected_port: u16,
        };
        var pins: [16]?TrackedPin = @splat(null);
        var now_ns: i64 = 1_000_000;

        var step: u32 = 0;
        while (step < 40) : (step += 1) {
            now_ns += 250_000_000; // +250ms per tick
            const action = rnd.uintLessThan(u8, 5);
            switch (action) {
                0, 1 => {
                    for (&pins) |*slot| {
                        if (slot.* == null) {
                            const which = rnd.uintLessThan(u8, 3);
                            const host = switch (which) {
                                0 => "svc-a.example.com",
                                1 => "svc-b.example.com",
                                else => "app.edge.example.com",
                            };
                            const maybe_pin = if (rnd.boolean())
                                store.acquireRouteHttp(host, "/")
                            else
                                store.acquireRouteSni(host);
                            if (maybe_pin) |p| {
                                slot.* = .{ .pin = p, .expected_port = p.route.upstream_port };
                            }
                            break;
                        }
                    }
                },
                2 => {
                    const idx = rnd.uintLessThan(usize, pins.len);
                    if (pins[idx]) |tp| {
                        try std.testing.expectEqual(tp.expected_port, tp.pin.route.upstream_port);
                        store.releaseRoute(tp.pin);
                        pins[idx] = null;
                    }
                },
                3 => {
                    const next_specs: []const RouteSpec = if (use_table_b) &table_b else &table_a;
                    const res = store.apply(next_specs, .off, .overwrite_and_strip);
                    switch (res) {
                        .applied => use_table_b = !use_table_b,
                        .refused => |r| try std.testing.expectEqual(RefuseReason.drain_in_progress, r.reason),
                    }
                },
                else => {
                    const outcome = try store.drainUpstream("10.20.0.1", 9001, now_ns, 500 * std.time.ns_per_ms);
                    if (outcome == .proved_zero) {
                        _ = store.clearUpstreamDrain("10.20.0.1", 9001);
                    }
                },
            }

            // Every held pin's route pointer must remain untampered with across swaps and drains.
            var valid_count: u32 = 0;
            for (pins) |maybe_tp| {
                if (maybe_tp) |tp| {
                    try std.testing.expectEqual(tp.expected_port, tp.pin.route.upstream_port);
                    if (store.isPinValid(tp.pin)) valid_count += 1;
                }
            }
            try std.testing.expectEqual(valid_count, store.totalInFlight());
        }

        for (&pins) |*slot| {
            if (slot.*) |tp| {
                try std.testing.expectEqual(tp.expected_port, tp.pin.route.upstream_port);
                store.releaseRoute(tp.pin);
                slot.* = null;
            }
        }
        _ = store.clearUpstreamDrain("10.20.0.1", 9001);
        try std.testing.expectEqual(@as(u32, 0), store.totalInFlight());
        try std.testing.expectEqual(@as(u32, 0), store.totalPendingHolders());
        const l_drain = store.beginListenerDrain(now_ns, 1_000);
        try std.testing.expect(l_drain == .proved_zero);
    }
}

test "IngressSnapshot.matchHttp fails closed on malformed authority strings" {
    var store = SnapshotStore{};
    const routes = [_]RouteSpec{
        .{ .host = "api.example.com", .path_prefix = "/", .upstream_host = "127.0.0.1", .upstream_port = 8080 },
    };
    try std.testing.expectEqual(ApplyResult{ .applied = 1 }, store.apply(&routes, .required, .overwrite_and_strip));
    const snap = store.active();
    try std.testing.expect(snap.matchHttp("api.example.com:443", "/ok") != null);
    try std.testing.expect(snap.matchHttp("user@api.example.com", "/ok") == null);
    try std.testing.expect(snap.matchHttp("api.example.com/evil", "/ok") == null);
    try std.testing.expect(snap.matchHttp("api.example.com:99999", "/ok") == null);
    try std.testing.expect(snap.matchHttp("[::1", "/ok") == null);
}

test "IngressSnapshot.matchHttp matches equivalent IPv6 spellings and rejects conflicting absolute-form authorities" {
    var snap = IngressSnapshot{};
    const specs = [_]RouteSpec{
        .{ .host = "::1", .path_prefix = "/private", .upstream_host = "127.0.0.1", .upstream_port = 9006 },
        .{ .host = "a.example.com", .path_prefix = "/private", .upstream_host = "127.0.0.1", .upstream_port = 9007 },
    };
    try std.testing.expectEqual(ApplyResult{ .applied = 1 }, snap.buildFromSpecs(1, &specs, .off, .overwrite_and_strip));

    const v6 = snap.matchHttp("[0:0:0:0:0:0:0:1]:443", "/private").?;
    try std.testing.expectEqual(@as(u16, 9006), v6.upstream_port);

    try std.testing.expectEqual(@as(?*const IngressRoute, null), snap.matchHttp("a.example.com", "http://b.example.com/private"));
    const same_abs = snap.matchHttp("a.example.com", "http://a.example.com/private").?;
    try std.testing.expectEqual(@as(u16, 9007), same_abs.upstream_port);

    // Empty DNS labels in exact or wildcard route hosts are refused before activation.
    const bad_exact = [_]RouteSpec{.{ .host = "a..b.example.com", .upstream_host = "127.0.0.1", .upstream_port = 9008 }};
    try std.testing.expectEqual(RefuseReason.invalid_host, snap.buildFromSpecs(2, &bad_exact, .off, .overwrite_and_strip).refused.reason);
    const bad_wc = [_]RouteSpec{.{ .host = "*.a..b.example.com", .upstream_host = "127.0.0.1", .upstream_port = 9008 }};
    try std.testing.expectEqual(RefuseReason.invalid_wildcard, snap.buildFromSpecs(2, &bad_wc, .off, .overwrite_and_strip).refused.reason);
}

test "IngressSnapshot validates and matches per-route static_dir targets" {
    const alloc = std.testing.allocator;
    const store = try alloc.create(SnapshotStore);
    defer alloc.destroy(store);
    store.initInPlace();

    const valid = [_]RouteSpec{
        .{ .host = "docs.example.com", .path_prefix = "/", .static_dir = "sites/docs", .spa_fallback = true },
        .{ .host = "docs.example.com", .path_prefix = "/api", .upstream_host = "127.0.0.1", .upstream_port = 8080 },
        .{ .host = "root.example.com", .path_prefix = "/", .static_dir = "." },
    };
    const res = store.apply(&valid, .off, .overwrite_and_strip);
    try std.testing.expect(res == .applied);

    const r_docs = store.active().matchHttp("docs.example.com", "/guide/intro").?;
    try std.testing.expect(r_docs.is_static);
    try std.testing.expect(r_docs.spa_fallback);
    try std.testing.expectEqualStrings("sites/docs", r_docs.static_dir.slice());

    const r_api = store.active().matchHttp("docs.example.com", "/api/v1").?;
    try std.testing.expect(!r_api.is_static);
    try std.testing.expectEqual(@as(u16, 8080), r_api.upstream_port);

    const r_root = store.active().matchHttp("root.example.com", "/").?;
    try std.testing.expect(r_root.is_static);
    try std.testing.expectEqualStrings(".", r_root.static_dir.slice());

    // Reject conflicting upstream + static_dir.
    const both = [_]RouteSpec{
        .{ .host = "bad.example.com", .upstream_host = "127.0.0.1", .upstream_port = 8080, .static_dir = "docs" },
    };
    try std.testing.expectEqual(RefuseReason.conflicting_route_target, store.apply(&both, .off, .overwrite_and_strip).refused.reason);

    // Reject spa_fallback on an upstream route.
    const bad_spa = [_]RouteSpec{
        .{ .host = "bad.example.com", .upstream_host = "127.0.0.1", .upstream_port = 8080, .spa_fallback = true },
    };
    try std.testing.expectEqual(RefuseReason.conflicting_route_target, store.apply(&bad_spa, .off, .overwrite_and_strip).refused.reason);

    // Reject invalid static_dir paths.
    const bad_dirs = [_][]const u8{
        "",
        "/etc/passwd",
        "../outside",
        "sites/../outside",
        "sites/./docs",
        "sites//docs",
        "sites/docs/",
        "sites\\docs",
        "C:docs",
        "bad\x00dir",
    };
    for (bad_dirs) |bad| {
        const specs = [_]RouteSpec{.{ .host = "bad.example.com", .static_dir = bad }};
        try std.testing.expectEqual(RefuseReason.invalid_static_dir, store.apply(&specs, .off, .overwrite_and_strip).refused.reason);
    }
}

test "L4 passthrough has no HTTP request or scheduling policy" {
    var spec = RouteSpec{ .host = "app.test", .upstream_host = "127.0.0.1", .upstream_port = 443, .l4_passthrough = true };
    try std.testing.expect(validateRouteSpec(spec) == null);
    spec.drop_underscore_headers = true;
    try std.testing.expectEqual(RefuseReason.conflicting_route_target, validateRouteSpec(spec).?);
    spec.drop_underscore_headers = false;
    spec.streaming = true;
    try std.testing.expectEqual(RefuseReason.conflicting_route_target, validateRouteSpec(spec).?);
    spec.streaming = false;
    spec.queue_timeout_ms = 1000;
    try std.testing.expectEqual(RefuseReason.conflicting_route_target, validateRouteSpec(spec).?);
}

test "validateRouteSpec rejects DNS upstream_host for l4_passthrough routes" {
    try std.testing.expectEqual(
        @as(?RefuseReason, .invalid_upstream_host),
        validateRouteSpec(.{
            .host = "pass.example.com",
            .upstream_host = "backend.internal",
            .upstream_port = 8443,
            .l4_passthrough = true,
        }),
    );
    try std.testing.expectEqual(
        @as(?RefuseReason, null),
        validateRouteSpec(.{
            .host = "pass.example.com",
            .upstream_host = "127.0.0.1",
            .upstream_port = 8443,
            .l4_passthrough = true,
        }),
    );
    try std.testing.expectEqual(
        @as(?RefuseReason, null),
        validateRouteSpec(.{
            .host = "pass.example.com",
            .upstream_host = "localhost",
            .upstream_port = 8443,
            .l4_passthrough = true,
        }),
    );
    try std.testing.expectEqual(
        @as(?RefuseReason, null),
        validateRouteSpec(.{
            .host = "pass.example.com",
            .upstream_host = "::1",
            .upstream_port = 8443,
            .l4_passthrough = true,
        }),
    );
}
