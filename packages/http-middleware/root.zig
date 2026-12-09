//! http-middleware: Comptime HTTP middleware primitives (static paths, ETag/Range, gzip, CORS, CSRF, HMAC-SHA256, security headers, rate limiting).

const std = @import("std");
const assert = std.debug.assert;
const http_wire = @import("http_wire");

pub const static_path_bytes_max: u32 = 1024;
pub const rate_limiter_buckets_max: u32 = 4096;

pub const PathError = error{
    EmptyPath,
    PathTooLong,
    PathTraversal,
    InvalidByte,
    BufferTooSmall,
};

/// Canonicalizes an untrusted URL path into a safe relative filesystem path.
/// Rejects null bytes, backslashes, `..` segments, and percent-encoded traversal.
pub fn sanitizeStaticPath(raw_path: []const u8, out: []u8) PathError![]const u8 {
    if (raw_path.len == 0) return error.EmptyPath;
    if (raw_path.len > static_path_bytes_max) return error.PathTooLong;

    // Strip query string and fragment if present.
    var end = raw_path.len;
    if (std.mem.indexOfAny(u8, raw_path, "?#")) |idx| {
        end = idx;
    }
    const clean = raw_path[0..end];

    // Reject control bytes, backslashes, and percent-encoded dot/slash/backslash.
    var i: usize = 0;
    while (i < clean.len) : (i += 1) {
        const ch = clean[i];
        if (ch == 0 or ch == '\\' or ch < 0x20 or ch == 0x7F) return error.InvalidByte;
        if (ch == '%') {
            if (i + 2 >= clean.len) return error.InvalidByte;
            const hi = hexVal(clean[i + 1]) orelse return error.InvalidByte;
            const lo = hexVal(clean[i + 2]) orelse return error.InvalidByte;
            const decoded: u8 = (hi << 4) | lo;
            if (decoded == 0 or decoded == '/' or decoded == '\\' or decoded == '.') {
                return error.PathTraversal;
            }
        }
    }

    var written: usize = 0;
    var seg_it = std.mem.splitScalar(u8, clean, '/');
    while (seg_it.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".")) continue;
        if (std.mem.eql(u8, seg, "..")) return error.PathTraversal;
        if (written > 0) {
            if (written >= out.len) return error.BufferTooSmall;
            out[written] = '/';
            written += 1;
        }
        if (written + seg.len > out.len) return error.BufferTooSmall;
        @memcpy(out[written .. written + seg.len], seg);
        written += seg.len;
    }

    if (written == 0) return error.EmptyPath;
    return out[0..written];
}

fn hexVal(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => null,
    };
}

/// Evaluates HTTP `If-None-Match` against a resource `etag` using weak comparison (RFC 9110).
pub fn etagMatches(if_none_match: []const u8, resource_etag: []const u8) bool {
    const trimmed_inm = std.mem.trim(u8, if_none_match, " \t");
    if (std.mem.eql(u8, trimmed_inm, "*")) return true;

    const target = stripWeakPrefix(std.mem.trim(u8, resource_etag, " \t"));
    var it = std.mem.splitScalar(u8, trimmed_inm, ',');
    while (it.next()) |raw_tag| {
        const candidate = stripWeakPrefix(std.mem.trim(u8, raw_tag, " \t"));
        if (candidate.len > 0 and std.mem.eql(u8, candidate, target)) {
            return true;
        }
    }
    return false;
}

fn stripWeakPrefix(tag: []const u8) []const u8 {
    if (tag.len >= 2 and tag[0] == 'W' and tag[1] == '/') {
        return tag[2..];
    }
    return tag;
}

pub const ByteRange = struct {
    start: u64,
    end_inclusive: u64,

    pub fn length(self: ByteRange) u64 {
        assert(self.end_inclusive >= self.start);
        return (self.end_inclusive - self.start) + 1;
    }
};

pub const RangeError = error{
    InvalidRange,
    RangeNotSatisfiable,
};

/// Parses a single `Range: bytes=...` header against `total_len` bytes.
pub fn parseByteRange(header_value: []const u8, total_len: u64) RangeError!ByteRange {
    const trimmed = std.mem.trim(u8, header_value, " \t");
    const prefix = "bytes=";
    if (!std.mem.startsWith(u8, trimmed, prefix)) return error.InvalidRange;

    const spec = trimmed[prefix.len..];
    // Multi-range requests are rejected here to prevent amplification; callers serve 200 or single 206.
    if (std.mem.indexOfScalar(u8, spec, ',') != null) return error.InvalidRange;

    const dash = std.mem.indexOfScalar(u8, spec, '-') orelse return error.InvalidRange;
    const left = std.mem.trim(u8, spec[0..dash], " \t");
    const right = std.mem.trim(u8, spec[dash + 1 ..], " \t");

    if (left.len == 0 and right.len == 0) return error.InvalidRange;

    if (left.len == 0) {
        // Suffix range: `-N` (last N bytes).
        const suffix = std.fmt.parseInt(u64, right, 10) catch return error.InvalidRange;
        if (suffix == 0 or total_len == 0) return error.RangeNotSatisfiable;
        const start = if (suffix >= total_len) 0 else total_len - suffix;
        return .{ .start = start, .end_inclusive = total_len - 1 };
    }

    const start = std.fmt.parseInt(u64, left, 10) catch return error.InvalidRange;
    if (start >= total_len) return error.RangeNotSatisfiable;

    if (right.len == 0) {
        return .{ .start = start, .end_inclusive = total_len - 1 };
    }

    const end_raw = std.fmt.parseInt(u64, right, 10) catch return error.InvalidRange;
    if (end_raw < start) return error.InvalidRange;
    const end_clamped = @min(end_raw, total_len - 1);
    return .{ .start = start, .end_inclusive = end_clamped };
}

pub const ContentEncoding = enum(u8) {
    identity = 0,
    gzip = 1,
    br = 2,
    zstd = 3,

    pub fn headerValue(self: ContentEncoding) []const u8 {
        return switch (self) {
            .identity => "identity",
            .gzip => "gzip",
            .br => "br",
            .zstd => "zstd",
        };
    }
};

/// Selects the strongest supported encoding (zstd > br > gzip > identity), respecting `;q=0`.
pub fn negotiateEncoding(accept_encoding: ?[]const u8) ContentEncoding {
    const raw = accept_encoding orelse return .identity;
    var allow_zstd = false;
    var allow_br = false;
    var allow_gzip = false;

    var it = std.mem.splitScalar(u8, raw, ',');
    while (it.next()) |item| {
        const semi = std.mem.indexOfScalar(u8, item, ';');
        const token = std.mem.trim(u8, if (semi) |s| item[0..s] else item, " \t");
        if (semi) |s| {
            if (isZeroQValue(item[s + 1 ..])) continue;
        }
        if (std.ascii.eqlIgnoreCase(token, "zstd")) {
            allow_zstd = true;
        } else if (std.ascii.eqlIgnoreCase(token, "br")) {
            allow_br = true;
        } else if (std.ascii.eqlIgnoreCase(token, "gzip")) {
            allow_gzip = true;
        }
    }

    if (allow_zstd) return .zstd;
    if (allow_br) return .br;
    if (allow_gzip) return .gzip;
    return .identity;
}

fn isZeroQValue(params: []const u8) bool {
    var it = std.mem.splitScalar(u8, params, ';');
    while (it.next()) |part| {
        const kv = std.mem.trim(u8, part, " \t");
        if (kv.len >= 3 and (kv[0] == 'q' or kv[0] == 'Q') and kv[1] == '=') {
            const val = std.mem.trim(u8, kv[2..], " \t");
            if (std.mem.eql(u8, val, "0") or
                std.mem.eql(u8, val, "0.0") or
                std.mem.eql(u8, val, "0.00") or
                std.mem.eql(u8, val, "0.000"))
            {
                return true;
            }
        }
    }
    return false;
}

pub const CorsConfig = struct {
    allowed_origins: []const []const u8,
    allow_credentials: bool = false,
    max_age_sec: u32 = 600,
};

pub const CorsDecision = struct {
    allowed: bool,
    allow_origin: ?[]const u8 = null,
    is_preflight: bool = false,
    max_age_sec: u32 = 0,
};

pub fn evaluateCors(config: CorsConfig, method: http_wire.Method, origin: ?[]const u8, is_preflight_header: bool) CorsDecision {
    const req_origin = origin orelse return .{ .allowed = true };
    var matched = false;
    var allow_value: []const u8 = req_origin;

    for (config.allowed_origins) |allowed| {
        if (std.mem.eql(u8, allowed, "*") and !config.allow_credentials) {
            matched = true;
            allow_value = "*";
            break;
        }
        if (std.mem.eql(u8, allowed, req_origin)) {
            matched = true;
            allow_value = req_origin;
            break;
        }
    }

    if (!matched) return .{ .allowed = false };

    const preflight = (method == .OPTIONS and is_preflight_header);
    return .{
        .allowed = true,
        .allow_origin = allow_value,
        .is_preflight = preflight,
        .max_age_sec = if (preflight) config.max_age_sec else 0,
    };
}

/// CSRF guard using browser `Sec-Fetch-Site` metadata header.
/// Safe methods (GET/HEAD/OPTIONS) always pass; mutating methods reject `cross-site`.
pub fn checkCsrf(method: http_wire.Method, sec_fetch_site: ?[]const u8) bool {
    if (method == .GET or method == .HEAD or method == .OPTIONS) return true;
    const sfs = sec_fetch_site orelse return true;
    const trimmed = std.mem.trim(u8, sfs, " \t");
    if (std.ascii.eqlIgnoreCase(trimmed, "same-origin") or
        std.ascii.eqlIgnoreCase(trimmed, "same-site") or
        std.ascii.eqlIgnoreCase(trimmed, "none"))
    {
        return true;
    }
    return false;
}

pub const HmacSha256Config = struct {
    header_name: []const u8 = "X-Signature-256",
    prefix: []const u8 = "sha256=",
    primary_secret: []const u8,
    secondary_secret: ?[]const u8 = null,
};

/// Computes `"<prefix><64-hex-hmac-sha256>"` into `out` (zero heap allocation).
pub fn formatHmacSha256Signature(
    secret: []const u8,
    prefix: []const u8,
    body: []const u8,
    out: []u8,
) error{BufferTooSmall}![]const u8 {
    if (out.len < prefix.len + 64) return error.BufferTooSmall;
    var mac: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, body, secret);
    defer std.crypto.secureZero(u8, &mac);

    @memcpy(out[0..prefix.len], prefix);
    const hex_chars = "0123456789abcdef";
    for (mac, 0..) |b, i| {
        out[prefix.len + i * 2] = hex_chars[b >> 4];
        out[prefix.len + i * 2 + 1] = hex_chars[b & 0x0F];
    }
    return out[0 .. prefix.len + 64];
}

fn verifySingleSecretHmacSha256(secret: []const u8, candidate_mac: [32]u8, body: []const u8) bool {
    if (secret.len == 0) return false;
    var expected_mac: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&expected_mac, body, secret);
    defer std.crypto.secureZero(u8, &expected_mac);
    return std.crypto.timing_safe.eql([32]u8, expected_mac, candidate_mac);
}

/// Constant-time HTTP request-body HMAC-SHA256 verifier (supports single secret and
/// zero-downtime dual-key rotation). Rejects missing, truncated, or non-hex headers.
pub fn verifyHmacSha256Header(
    cfg: HmacSha256Config,
    header_value: ?[]const u8,
    body: []const u8,
) bool {
    const raw = std.mem.trim(u8, header_value orelse return false, " \t");
    if (!std.mem.startsWith(u8, raw, cfg.prefix)) return false;
    const hex_digest = raw[cfg.prefix.len..];
    if (hex_digest.len != 64) return false;

    var candidate_mac: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&candidate_mac, hex_digest) catch return false;
    defer std.crypto.secureZero(u8, &candidate_mac);

    const primary_ok = verifySingleSecretHmacSha256(cfg.primary_secret, candidate_mac, body);
    const secondary_ok = if (cfg.secondary_secret) |sec|
        verifySingleSecretHmacSha256(sec, candidate_mac, body)
    else
        false;
    return primary_ok or secondary_ok;
}

/// Verifies a parsed HTTP/1.1 request's HMAC-SHA256 header against `body` in constant time.
pub fn verifyHmacSha256Request(
    cfg: HmacSha256Config,
    parsed: *const http_wire.ParsedRequest,
    body: []const u8,
) bool {
    return verifyHmacSha256Header(cfg, parsed.getHeader(cfg.header_name), body);
}

pub const SecurityHeadersConfig = struct {
    hsts_max_age_sec: u32 = 31_536_000,
    hsts_include_subdomains: bool = true,
    alt_svc_h3_port: ?u16 = 443,
    referrer_policy: []const u8 = "strict-origin-when-cross-origin",
};

/// Formats default security response headers into a caller-owned buffer.
pub fn formatSecurityHeaders(config: SecurityHeadersConfig, out: []u8) error{NoSpaceLeft}![]const u8 {
    var pos: usize = 0;
    const hsts = if (config.hsts_include_subdomains)
        try std.fmt.bufPrint(out[pos..], "Strict-Transport-Security: max-age={d}; includeSubDomains\r\n", .{config.hsts_max_age_sec})
    else
        try std.fmt.bufPrint(out[pos..], "Strict-Transport-Security: max-age={d}\r\n", .{config.hsts_max_age_sec});
    pos += hsts.len;

    if (config.alt_svc_h3_port) |port| {
        const alt = try std.fmt.bufPrint(out[pos..], "Alt-Svc: h3=\":{d}\"; ma=86400\r\n", .{port});
        pos += alt.len;
    }

    const rest = try std.fmt.bufPrint(
        out[pos..],
        "X-Content-Type-Options: nosniff\r\nReferrer-Policy: {s}\r\n",
        .{config.referrer_policy},
    );
    pos += rest.len;
    return out[0..pos];
}

pub const RateLimitDecision = struct {
    allowed: bool,
    retry_after_sec: u32 = 0,
    table_full: bool = false,
};

/// Formats an HTTP `Retry-After` response header line for a 429 response with zero heap allocation.
pub fn formatRetryAfterHeader(retry_after_sec: u32, out: []u8) error{NoSpaceLeft}![]const u8 {
    return std.fmt.bufPrint(out, "Retry-After: {d}\r\n", .{@max(@as(u32, 1), retry_after_sec)});
}

/// Fixed-capacity per-key token-bucket rate limiter with zero heap allocations.
/// Uses integer nanotokens (1 token = 1_000_000_000 units) stored in `u64` (`Entry` stays 32 bytes)
/// and widened to `u128` during refill math for exact, lossless deterministic refills with zero
/// sub-millisecond truncation.
/// When all slots are occupied, reclaims the fullest non-throttled slot (`refilled >= 1 token`,
/// breaking ties by oldest `last_ns`), and fails closed (`table_full = true`) only when every
/// occupied slot holds an actively throttled key (`refilled < 1 token`).
/// `now_ns` must come from a monotonic clock; backwards clock steps clamp `last_ns` to `now_ns`.
pub fn TokenBucketTable(comptime capacity_max: u32) type {
    comptime {
        assert(capacity_max > 0);
        assert(capacity_max <= rate_limiter_buckets_max);
    }

    return struct {
        const Self = @This();
        const scale: u64 = 1_000_000_000;
        const scale_u128: u128 = 1_000_000_000;

        pub const Entry = struct {
            key_hash: u64 = 0,
            /// Stored balance in nanotokens (1 token = 1_000_000_000 units); field name retained
            /// for struct compatibility while keeping `Entry` at 32 bytes.
            millitokens: u64 = 0,
            last_ns: i64 = 0,
            occupied: bool = false,
        };

        burst_tokens: u32,
        refill_per_sec: u32,
        seed: u64 = 0,
        entries: [capacity_max]Entry = @splat(.{}),

        /// Initializes a token-bucket table with a default seed (`0`). Callers hashing untrusted
        /// network keys via `checkKey` should prefer `initWithSeed` with a random per-process seed.
        pub fn init(burst_tokens: u32, refill_per_sec: u32) Self {
            return initWithSeed(burst_tokens, refill_per_sec, 0);
        }

        pub fn initWithSeed(burst_tokens: u32, refill_per_sec: u32, seed: u64) Self {
            assert(burst_tokens > 0);
            assert(refill_per_sec > 0);
            return .{
                .burst_tokens = burst_tokens,
                .refill_per_sec = refill_per_sec,
                .seed = seed,
            };
        }

        fn refilledNanotokens(self: *const Self, entry: Entry, now_ns: i64, max_nano: u64) u64 {
            if (now_ns <= entry.last_ns) return entry.millitokens;
            const elapsed_ns: u128 = @intCast(now_ns - entry.last_ns);
            const added: u128 = elapsed_ns *| @as(u128, self.refill_per_sec);
            const total: u128 = @min(@as(u128, max_nano), @as(u128, entry.millitokens) +| added);
            return @intCast(total);
        }

        fn retryAfterSecForDeficit(self: *const Self, deficit_nano: u64) u32 {
            if (deficit_nano == 0) return 0;
            const denom: u128 = @as(u128, self.refill_per_sec) * scale_u128;
            const sec: u128 = (@as(u128, deficit_nano) +| (denom - 1)) / denom;
            return @intCast(@min(@max(@as(u128, 1), sec), std.math.maxInt(u32)));
        }

        /// Returns the number of occupied slots in the table.
        pub fn occupiedCount(self: *const Self) u32 {
            var count: u32 = 0;
            for (self.entries) |entry| {
                if (entry.occupied) count += 1;
            }
            return count;
        }

        /// Returns the number of actively throttled keys (`refilled < 1 token`) at `now_ns`.
        pub fn activeThrottledCount(self: *const Self, now_ns: i64) u32 {
            assert(now_ns >= 0);
            const max_nano: u64 = @as(u64, self.burst_tokens) * scale;
            var count: u32 = 0;
            for (self.entries) |entry| {
                if (entry.occupied and self.refilledNanotokens(entry, now_ns, max_nano) < scale) {
                    count += 1;
                }
            }
            return count;
        }

        pub fn check(self: *Self, key_hash: u64, now_ns: i64) RateLimitDecision {
            assert(now_ns >= 0);
            const max_nano: u64 = @as(u64, self.burst_tokens) * scale;

            var slot_idx: ?usize = null;
            var free_idx: ?usize = null;
            var reclaim_idx: ?usize = null;
            var reclaim_best_tokens: u64 = 0;
            var reclaim_oldest_ns: i64 = std.math.maxInt(i64);
            var min_reclaim_deficit: u64 = std.math.maxInt(u64);

            for (&self.entries, 0..) |*entry, idx| {
                if (entry.occupied) {
                    if (now_ns < entry.last_ns) {
                        entry.last_ns = now_ns;
                    }
                    if (entry.key_hash == key_hash) {
                        slot_idx = idx;
                        break;
                    }
                    const refilled = self.refilledNanotokens(entry.*, now_ns, max_nano);
                    if (refilled >= scale) {
                        if (reclaim_idx == null or
                            refilled > reclaim_best_tokens or
                            (refilled == reclaim_best_tokens and entry.last_ns < reclaim_oldest_ns))
                        {
                            reclaim_best_tokens = refilled;
                            reclaim_oldest_ns = entry.last_ns;
                            reclaim_idx = idx;
                        }
                    } else {
                        const deficit = scale - refilled;
                        if (deficit < min_reclaim_deficit) min_reclaim_deficit = deficit;
                    }
                } else if (free_idx == null) {
                    free_idx = idx;
                }
            }

            if (slot_idx) |idx| {
                var e = &self.entries[idx];
                if (now_ns > e.last_ns) {
                    e.millitokens = self.refilledNanotokens(e.*, now_ns, max_nano);
                    e.last_ns = now_ns;
                }
                if (e.millitokens < scale) {
                    return .{
                        .allowed = false,
                        .retry_after_sec = self.retryAfterSecForDeficit(scale - e.millitokens),
                        .table_full = false,
                    };
                }
                e.millitokens -= scale;
                return .{ .allowed = true };
            }

            const target_idx = free_idx orelse reclaim_idx orelse return .{
                .allowed = false,
                .retry_after_sec = self.retryAfterSecForDeficit(min_reclaim_deficit),
                .table_full = true,
            };
            self.entries[target_idx] = .{
                .key_hash = key_hash,
                .millitokens = max_nano - scale,
                .last_ns = now_ns,
                .occupied = true,
            };
            return .{ .allowed = true };
        }

        /// Hashes `key` with `Wyhash(self.seed, key)` and evaluates rate-limit admission.
        /// Use `initWithSeed` with a random per-process seed when `key` comes from untrusted peers.
        pub fn checkKey(self: *Self, key: []const u8, now_ns: i64) RateLimitDecision {
            return self.check(std.hash.Wyhash.hash(self.seed, key), now_ns);
        }

        pub fn allow(self: *Self, key_hash: u64, now_ns: i64) bool {
            return self.check(key_hash, now_ns).allowed;
        }
    };
}

test "sanitizeStaticPath normalizes safe paths and blocks traversal" {
    var buf: [256]u8 = undefined;
    const ok = try sanitizeStaticPath("/assets//js/./app.min.js?v=42", &buf);
    try std.testing.expectEqualStrings("assets/js/app.min.js", ok);

    try std.testing.expectError(error.PathTraversal, sanitizeStaticPath("/assets/../../etc/passwd", &buf));
    try std.testing.expectError(error.PathTraversal, sanitizeStaticPath("/assets/%2e%2e/secret", &buf));
    try std.testing.expectError(error.InvalidByte, sanitizeStaticPath("/assets\\win.ini", &buf));
}

test "ETag, Range, and Accept-Encoding negotiation" {
    try std.testing.expect(etagMatches("W/\"abc\", \"def\"", "\"abc\""));
    try std.testing.expect(etagMatches("*", "\"xyz\""));
    try std.testing.expect(!etagMatches("\"other\"", "\"abc\""));

    const r1 = try parseByteRange("bytes=0-499", 1000);
    try std.testing.expectEqual(@as(u64, 0), r1.start);
    try std.testing.expectEqual(@as(u64, 499), r1.end_inclusive);
    try std.testing.expectEqual(@as(u64, 500), r1.length());

    const r2 = try parseByteRange("bytes=-100", 1000);
    try std.testing.expectEqual(@as(u64, 900), r2.start);
    try std.testing.expectEqual(@as(u64, 999), r2.end_inclusive);

    try std.testing.expectError(error.RangeNotSatisfiable, parseByteRange("bytes=1000-1200", 1000));
    try std.testing.expectError(error.InvalidRange, parseByteRange("widgets=0-1", 0));
    try std.testing.expectError(error.RangeNotSatisfiable, parseByteRange("bytes=0-1", 0));
    try std.testing.expectError(error.RangeNotSatisfiable, parseByteRange("bytes=-1", 0));

    try std.testing.expectEqual(ContentEncoding.zstd, negotiateEncoding("gzip, br, zstd"));
    try std.testing.expectEqual(ContentEncoding.br, negotiateEncoding("zstd;q=0, br, gzip"));
    try std.testing.expectEqual(ContentEncoding.identity, negotiateEncoding("gzip;q=0"));
}

test "CORS, CSRF, security headers, and token bucket rate limiter" {
    const cors = evaluateCors(
        .{ .allowed_origins = &.{"https://app.example.com"} },
        .OPTIONS,
        "https://app.example.com",
        true,
    );
    try std.testing.expect(cors.allowed);
    try std.testing.expect(cors.is_preflight);
    try std.testing.expectEqualStrings("https://app.example.com", cors.allow_origin.?);

    const denied = evaluateCors(
        .{ .allowed_origins = &.{"https://app.example.com"} },
        .POST,
        "https://evil.example.net",
        false,
    );
    try std.testing.expect(!denied.allowed);

    try std.testing.expect(checkCsrf(.GET, "cross-site"));
    try std.testing.expect(checkCsrf(.POST, "same-origin"));
    try std.testing.expect(!checkCsrf(.POST, "cross-site"));

    var hbuf: [512]u8 = undefined;
    const headers = try formatSecurityHeaders(.{}, &hbuf);
    try std.testing.expect(std.mem.indexOf(u8, headers, "Alt-Svc: h3=\":443\"; ma=86400") != null);
    try std.testing.expect(std.mem.indexOf(u8, headers, "Strict-Transport-Security:") != null);

    var rl = TokenBucketTable(4).init(2, 1); // burst 2, refill 1/sec
    try std.testing.expect(rl.allow(1001, 0));
    try std.testing.expect(rl.allow(1001, 0));
    try std.testing.expect(!rl.allow(1001, 500_000_000)); // 0.5s -> not yet 1 token
    try std.testing.expect(rl.allow(1001, 1_000_000_000)); // 1.0s -> 1 token refilled
}

test "verifyHmacSha256Header validates constant-time HMAC-SHA256 and dual-key rotation" {
    const body = "{\"action\":\"opened\",\"number\":42}";
    var sig_buf: [128]u8 = undefined;
    const sig_v1 = try formatHmacSha256Signature("secret-v1", "sha256=", body, &sig_buf);

    var sig_v2_buf: [128]u8 = undefined;
    const sig_v2 = try formatHmacSha256Signature("secret-v2", "sha256=", body, &sig_v2_buf);

    const cfg = HmacSha256Config{
        .primary_secret = "secret-v2",
        .secondary_secret = "secret-v1",
    };
    try std.testing.expect(verifyHmacSha256Header(cfg, sig_v1, body));
    try std.testing.expect(verifyHmacSha256Header(cfg, sig_v2, body));
    try std.testing.expect(!verifyHmacSha256Header(cfg, sig_v1, "{\"action\":\"tampered\"}"));
    try std.testing.expect(!verifyHmacSha256Header(cfg, "sha256=deadbeef", body));
    try std.testing.expect(!verifyHmacSha256Header(cfg, null, body));
}

pub const gzip_min_bytes: usize = 256;

/// Returns true if the Accept-Encoding header permits gzip (not explicitly q=0).
pub fn acceptsGzip(accept_encoding: ?[]const u8) bool {
    const hdr = accept_encoding orelse return false;
    var it = std.mem.splitScalar(u8, hdr, ',');
    while (it.next()) |raw_part| {
        const part = std.mem.trim(u8, raw_part, " \t");
        if (part.len == 0) continue;
        var semi = std.mem.splitScalar(u8, part, ';');
        const tok = std.mem.trim(u8, semi.next() orelse "", " \t");
        if (!std.ascii.eqlIgnoreCase(tok, "gzip") and !std.mem.eql(u8, tok, "*")) continue;
        var q_zero = false;
        while (semi.next()) |param| {
            const p = std.mem.trim(u8, param, " \t");
            if (std.mem.startsWith(u8, p, "q=") or std.mem.startsWith(u8, p, "Q=")) {
                const qv = std.mem.trim(u8, p[2..], " \t");
                if (std.mem.eql(u8, qv, "0") or std.mem.eql(u8, qv, "0.0") or std.mem.eql(u8, qv, "0.00") or std.mem.eql(u8, qv, "0.000")) {
                    q_zero = true;
                }
            }
        }
        if (!q_zero) return true;
    }
    return false;
}

/// Compresses `input` into an RFC 1952 gzip stream written to `out` without heap allocation.
pub fn compressGzip(input: []const u8, out: []u8) ![]const u8 {
    if (out.len < 32) return error.BufferTooSmall;
    var out_w = std.Io.Writer.fixed(out);
    var window_buf: [std.compress.flate.max_window_len]u8 = undefined;
    var comp = try std.compress.flate.Compress.init(&out_w, &window_buf, .gzip, .fastest);
    try comp.writer.writeAll(input);
    try comp.finish();
    return out_w.buffered();
}

test "compressGzip produces valid RFC 1952 gzip payload that round-trips" {
    try std.testing.expect(acceptsGzip("gzip, deflate, br"));
    try std.testing.expect(!acceptsGzip("gzip;q=0, br"));
    try std.testing.expect(!acceptsGzip(null));

    var payload_buf: [500]u8 = undefined;
    for (0..20) |i| @memcpy(payload_buf[i * 25 .. (i + 1) * 25], "sluice-gzip-test-payload-");
    const payload = payload_buf[0..];
    var gz_buf: [2048]u8 = undefined;
    const gz = try compressGzip(payload, &gz_buf);
    try std.testing.expect(gz.len < payload.len);
    try std.testing.expectEqual(@as(u8, 0x1f), gz[0]);
    try std.testing.expectEqual(@as(u8, 0x8b), gz[1]);

    var in_r = std.Io.Reader.fixed(gz);
    var dec_win: [std.compress.flate.max_window_len]u8 = undefined;
    var decomp = std.compress.flate.Decompress.init(&in_r, .gzip, &dec_win);
    var plain_buf: [1024]u8 = undefined;
    const n = try decomp.reader.readSliceShort(&plain_buf);
    try std.testing.expectEqualStrings(payload, plain_buf[0..n]);
}

test "TokenBucketTable fails closed only when all slots are throttled, reclaims non-throttled buckets, and computes Retry-After" {
    try std.testing.expectEqual(@as(usize, 32), @sizeOf(TokenBucketTable(2).Entry));
    var rl = TokenBucketTable(2).initWithSeed(1, 1, 0xCAFE_BEEF); // burst 1, refill 1/sec, capacity 2

    // Fill both slots with active throttled keys.
    const d1 = rl.checkKey("198.51.100.1", 0);
    const d2 = rl.checkKey("198.51.100.2", 0);
    try std.testing.expect(d1.allowed);
    try std.testing.expect(d2.allowed);
    try std.testing.expectEqual(@as(u32, 2), rl.occupiedCount());
    try std.testing.expectEqual(@as(u32, 2), rl.activeThrottledCount(0));

    // Both keys are depleted at t=0.5s; Retry-After is 1s.
    const denied_existing = rl.checkKey("198.51.100.1", 500_000_000);
    try std.testing.expect(!denied_existing.allowed);
    try std.testing.expect(!denied_existing.table_full);
    try std.testing.expectEqual(@as(u32, 1), denied_existing.retry_after_sec);

    // Third key at t=0.5s must fail closed (both occupied slots have refilled < 1 token).
    const denied_full = rl.checkKey("198.51.100.3", 500_000_000);
    try std.testing.expect(!denied_full.allowed);
    try std.testing.expect(denied_full.table_full);
    try std.testing.expectEqual(@as(u32, 1), denied_full.retry_after_sec);

    var hdr_buf: [64]u8 = undefined;
    const hdr = try formatRetryAfterHeader(denied_full.retry_after_sec, &hdr_buf);
    try std.testing.expectEqualStrings("Retry-After: 1\r\n", hdr);

    // At t=1.0s, both buckets have refilled to 1 token (activeThrottledCount == 0), so a new key reclaims a slot.
    try std.testing.expectEqual(@as(u32, 0), rl.activeThrottledCount(1_000_000_000));
    const reclaimed = rl.checkKey("198.51.100.3", 1_000_000_000);
    try std.testing.expect(reclaimed.allowed);
    try std.testing.expect(!reclaimed.table_full);

    // Non-throttled keys (having >= 1 token available, even if < burst_tokens) must NOT lock out new clients.
    var bursty = TokenBucketTable(1).initWithSeed(10, 1, 0x1234);
    try std.testing.expect(bursty.checkKey("light-client", 0).allowed); // 9 tokens remain (>= 1 token)
    const admitted = bursty.checkKey("new-client", 0);
    try std.testing.expect(admitted.allowed);
    try std.testing.expect(!admitted.table_full);

    // Depleting all 10 tokens on the single slot causes a new client to fail closed with Retry-After = 1s.
    for (0..9) |_| try std.testing.expect(bursty.checkKey("new-client", 0).allowed);
    const full_dec = bursty.checkKey("third-client", 0);
    try std.testing.expect(!full_dec.allowed);
    try std.testing.expect(full_dec.table_full);
    try std.testing.expectEqual(@as(u32, 1), full_dec.retry_after_sec);

    // Backwards clock step clamps last_ns to now_ns so future refills are not frozen.
    var skew = TokenBucketTable(1).initWithSeed(1, 1, 0x55);
    try std.testing.expect(skew.checkKey("k", 10_000_000_000).allowed);
    try std.testing.expect(!skew.checkKey("k", 5_000_000_000).allowed); // clamps last_ns to 5s
    try std.testing.expect(skew.checkKey("k", 6_000_000_000).allowed); // +1s from clamped 5s -> refilled!

    // Sub-millisecond retries must never lose fractional refill progress.
    var sub_ms = TokenBucketTable(2).initWithSeed(1, 1, 0x9e37_79b9_7f4a_7c15);
    try std.testing.expect(sub_ms.checkKey("client-a", 0).allowed);
    var t: i64 = 500_000; // 0.5 ms steps
    while (t < 1_000_000_000) : (t += 500_000) {
        try std.testing.expect(!sub_ms.checkKey("client-a", t).allowed);
    }
    try std.testing.expect(sub_ms.checkKey("client-a", 1_000_000_000).allowed);

    // Very large elapsed time (100 days) refills cleanly without overflow.
    const far_future: i64 = 100 * 86_400 * @as(i64, 1_000_000_000);
    try std.testing.expect(rl.checkKey("198.51.100.3", far_future).allowed);
}
