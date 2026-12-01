//! snapshot: Double-buffered, generation-tagged, refcounted `IngressSnapshot`
//! and `SnapshotStore` for atomic runtime route-table swaps (up to 256 exact
//! hostnames + 1 one-label wildcard) with per-version applied/refused answers,
//! segment-aware path prefix matching, bracketed IPv6 Host parsing, and
//! zero-allocation hot-path lookups.

const std = @import("std");
const assert = std.debug.assert;

pub const exact_routes_max: u32 = 256;
pub const host_bytes_max: usize = 253;
pub const path_bytes_max: usize = 128;
pub const upstream_host_bytes_max: usize = 128;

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
    invalid_upstream_port,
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
    upstream_host: []const u8,
    upstream_port: u16,
    strip_prefix: bool = false,
    /// Preserves the client's original Host header by default; set false to rewrite to upstream.
    preserve_host: bool = true,
    connect_timeout_ms: u32 = 1_000,
    route_timeout_ms: u32 = 15_000,
    idle_timeout_ms: u32 = 60_000,
    allow_websocket: bool = false,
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
    strip_prefix: bool = false,
    preserve_host: bool = true,
    connect_timeout_ms: u32 = 1_000,
    route_timeout_ms: u32 = 15_000,
    idle_timeout_ms: u32 = 60_000,
    allow_websocket: bool = false,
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

fn validateRouteSpec(spec: RouteSpec) ?RefuseReason {
    if (spec.host.len == 0) return .empty_host;
    if (spec.host.len > host_bytes_max or
        spec.path_prefix.len > path_bytes_max or
        spec.upstream_host.len > upstream_host_bytes_max)
    {
        return .input_too_long;
    }
    const clean_host = stripTrailingDot(spec.host);
    if (clean_host.len == 0) return .invalid_host;

    if (std.mem.indexOfScalar(u8, clean_host, '*') != null) {
        // Only a single leading one-label wildcard "*.domain.tld" is allowed.
        if (!std.mem.startsWith(u8, clean_host, "*.")) return .invalid_wildcard;
        const rest = clean_host[2..];
        if (rest.len < 3 or std.mem.indexOfScalar(u8, rest, '*') != null) return .invalid_wildcard;
        if (std.mem.indexOfScalar(u8, rest, '.') == null) return .invalid_wildcard;
        if (!isCleanDnsChars(rest)) return .invalid_wildcard;
    } else {
        if (!isCleanHostOrBareIpv6(clean_host)) return .invalid_host;
    }

    if (spec.path_prefix.len == 0 or spec.path_prefix[0] != '/') return .invalid_path_prefix;
    if (spec.l4_passthrough and !std.mem.eql(u8, spec.path_prefix, "/")) return .invalid_path_prefix;
    const clean_upstream = stripTrailingDot(spec.upstream_host);
    if (clean_upstream.len == 0 or !isCleanHostOrBareIpv6(clean_upstream)) return .invalid_upstream_host;
    if (spec.upstream_port == 0) return .invalid_upstream_port;
    if (spec.connect_timeout_ms < connect_timeout_ms_min or spec.connect_timeout_ms > connect_timeout_ms_max) {
        return .invalid_timeout;
    }
    if (spec.route_timeout_ms < route_timeout_ms_min or spec.route_timeout_ms > route_timeout_ms_max) {
        return .invalid_timeout;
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
                    if (std.ascii.eqlIgnoreCase(stripTrailingDot(prev.host), clean_spec_host)) {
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
                .upstream_port = spec.upstream_port,
                .strip_prefix = spec.strip_prefix,
                .preserve_host = spec.preserve_host,
                .connect_timeout_ms = spec.connect_timeout_ms,
                .route_timeout_ms = spec.route_timeout_ms,
                .idle_timeout_ms = spec.idle_timeout_ms,
                .allow_websocket = spec.allow_websocket,
                .upstream_h2c = spec.upstream_h2c,
                .l4_passthrough = spec.l4_passthrough,
                .proxy_v2_write = spec.proxy_v2_write,
            };
            dst.host.setLower(stripTrailingDot(spec.host)) catch unreachable;
            dst.path_prefix.set(spec.path_prefix) catch unreachable;
            dst.upstream_host.set(stripTrailingDot(spec.upstream_host)) catch unreachable;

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
        const host = extractHostWithoutPort(raw_host);
        if (host.len == 0) return null;
        const clean_path = if (std.mem.indexOfScalar(u8, raw_path, '?')) |q| raw_path[0..q] else raw_path;

        var best: ?*const IngressRoute = null;
        var best_len: usize = 0;
        var host_matched_exact = false;
        for (self.exact_routes[0..self.exact_count]) |*r| {
            if (!std.ascii.eqlIgnoreCase(r.host.slice(), host)) continue;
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

/// Generation-pinned handle acquired by a connection for its lifetime.
pub const SnapshotHandle = struct {
    slot: u1,
    snapshot: *const IngressSnapshot,
};

/// Single-thread-owned, double-buffered, refcounted store for atomic zero-downtime
/// `IngressSnapshot` swaps on the event-loop thread. In-flight connections hold a
/// `SnapshotHandle` on their generation while new connections immediately see the
/// newly applied generation.
pub const SnapshotStore = struct {
    slots: [2]IngressSnapshot = .{ .{}, .{} },
    refcounts: [2]u32 = .{ 0, 0 },
    active_slot: u1 = 0,
    generation: u64 = 0,

    pub fn initInPlace(self: *SnapshotStore) void {
        self.slots[0].clear();
        self.slots[1].clear();
        self.refcounts = .{ 0, 0 };
        self.active_slot = 0;
        self.generation = 0;
    }

    pub fn active(self: *const SnapshotStore) *const IngressSnapshot {
        return &self.slots[self.active_slot];
    }

    pub fn activeGeneration(self: *const SnapshotStore) u64 {
        return self.generation;
    }

    /// Acquires a pinned reference to the current active snapshot generation.
    pub fn acquire(self: *SnapshotStore) SnapshotHandle {
        const s = self.active_slot;
        self.refcounts[s] += 1;
        return .{
            .slot = s,
            .snapshot = &self.slots[s],
        };
    }

    /// Releases a previously acquired `SnapshotHandle`.
    pub fn release(self: *SnapshotStore, handle: SnapshotHandle) void {
        assert(self.refcounts[handle.slot] > 0);
        self.refcounts[handle.slot] -= 1;
    }

    pub fn inFlightOnPrevious(self: *const SnapshotStore) u32 {
        const inactive: u1 = self.active_slot ^ 1;
        return self.refcounts[inactive];
    }

    /// Validates and atomically swaps in a new `IngressSnapshot` into the inactive buffer.
    /// Refuses with `.drain_in_progress` if connections from two generations ago are still draining.
    pub fn apply(
        self: *SnapshotStore,
        specs: []const RouteSpec,
        proxy_v2_mode: ProxyV2Mode,
        forwarded_policy: ForwardedHeaderPolicy,
    ) ApplyResult {
        const inactive: u1 = self.active_slot ^ 1;
        if (self.refcounts[inactive] > 0) {
            return .{ .refused = .{ .route_index = 0, .reason = .drain_in_progress } };
        }
        const next_gen = self.generation + 1;
        const res = self.slots[inactive].buildFromSpecs(next_gen, specs, proxy_v2_mode, forwarded_policy);
        switch (res) {
            .applied => {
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
