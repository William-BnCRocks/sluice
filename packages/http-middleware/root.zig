//! http-middleware: Opt-in comptime-friendly HTTP middleware plugins:
//! - Traversal-safe static path canonicalizer
//! - ETag / If-None-Match matcher and HTTP Range (206) parser
//! - Accept-Encoding (zstd / br / gzip / identity) negotiator
//! - CORS preflight evaluator
//! - CSRF Sec-Fetch-Site guard
//! - Security headers (HSTS, Alt-Svc, nosniff, Referrer-Policy)
//! - Fixed-capacity per-key token-bucket rate limiter
//! - Constant-time HMAC-SHA256 webhook signature verifier with secret rotation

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
    if (total_len == 0) return error.RangeNotSatisfiable;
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
        if (suffix == 0) return error.RangeNotSatisfiable;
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

/// Fixed-capacity per-key token-bucket rate limiter with zero heap allocations.
/// Uses integer millitokens (1 token = 1000 units) for deterministic refill math.
pub fn TokenBucketTable(comptime capacity_max: u32) type {
    comptime {
        assert(capacity_max > 0);
        assert(capacity_max <= rate_limiter_buckets_max);
    }

    return struct {
        const Self = @This();
        const scale: u64 = 1000;

        pub const Entry = struct {
            key_hash: u64 = 0,
            millitokens: u64 = 0,
            last_ns: i64 = 0,
            occupied: bool = false,
        };

        burst_tokens: u32,
        refill_per_sec: u32,
        entries: [capacity_max]Entry = @splat(.{}),

        pub fn init(burst_tokens: u32, refill_per_sec: u32) Self {
            assert(burst_tokens > 0);
            assert(refill_per_sec > 0);
            return .{
                .burst_tokens = burst_tokens,
                .refill_per_sec = refill_per_sec,
            };
        }

        pub fn allow(self: *Self, key_hash: u64, now_ns: i64) bool {
            assert(now_ns >= 0);
            const max_milli: u64 = @as(u64, self.burst_tokens) * scale;

            var slot_idx: ?usize = null;
            var free_idx: ?usize = null;
            var oldest_idx: usize = 0;
            var oldest_ns: i64 = std.math.maxInt(i64);

            for (self.entries, 0..) |entry, idx| {
                if (entry.occupied) {
                    if (entry.key_hash == key_hash) {
                        slot_idx = idx;
                        break;
                    }
                    if (entry.last_ns < oldest_ns) {
                        oldest_ns = entry.last_ns;
                        oldest_idx = idx;
                    }
                } else if (free_idx == null) {
                    free_idx = idx;
                }
            }

            if (slot_idx) |idx| {
                var e = &self.entries[idx];
                if (now_ns > e.last_ns) {
                    const elapsed_ns: u64 = @intCast(now_ns - e.last_ns);
                    // millitokens added = elapsed_ns * refill_per_sec / 1_000_000
                    const added: u64 = (elapsed_ns * @as(u64, self.refill_per_sec)) / 1_000_000;
                    e.millitokens = @min(max_milli, e.millitokens + added);
                    e.last_ns = now_ns;
                }
                if (e.millitokens < scale) return false;
                e.millitokens -= scale;
                return true;
            }

            const target_idx = free_idx orelse oldest_idx;
            self.entries[target_idx] = .{
                .key_hash = key_hash,
                .millitokens = max_milli - scale,
                .last_ns = now_ns,
                .occupied = true,
            };
            return true;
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

pub const webhook_signature_hex_len: usize = 2 * std.crypto.auth.hmac.sha2.HmacSha256.mac_length;
pub const webhook_signature_prefix = "sha256=";

pub const WebhookSignatureError = error{
    EmptySecret,
    MissingSignature,
    MalformedSignature,
    SignatureMismatch,
};

/// Constant-time HMAC-SHA256 webhook signature verifier (GitHub `X-Hub-Signature-256`
/// style `sha256=<64-hex>` or raw 64-hex, case-insensitive) with optional secondary
/// secret for zero-downtime rotation. Both secrets are always evaluated and hex is
/// decoded branch-free, so timing reveals neither which secret matched nor where a
/// malformed digit sits.
pub const HmacSha256Verifier = struct {
    const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
    pub const mac_length = HmacSha256.mac_length;

    primary_secret: []const u8,
    secondary_secret: ?[]const u8 = null,

    pub fn verify(self: *const HmacSha256Verifier, signature_header: ?[]const u8, payload: []const u8) WebhookSignatureError!void {
        if (self.primary_secret.len == 0) return error.EmptySecret;
        if (self.secondary_secret) |s| {
            if (s.len == 0) return error.EmptySecret;
        }
        const raw = signature_header orelse return error.MissingSignature;
        const hex = stripSignaturePrefix(std.mem.trim(u8, raw, " \t"));
        if (hex.len == 0) return error.MissingSignature;
        // Length is public (fixed by the algorithm), so it may short-circuit.
        if (hex.len != webhook_signature_hex_len) return error.MalformedSignature;

        var provided: [mac_length]u8 = undefined;
        const hex_ok = decodeHexConstantTime(hex[0..webhook_signature_hex_len], &provided);

        var expected: [mac_length]u8 = undefined;
        HmacSha256.create(&expected, payload, self.primary_secret);
        var matched: u8 = @intFromBool(std.crypto.timing_safe.eql([mac_length]u8, expected, provided));

        // Always compute a second MAC so rotation does not add a timing signal.
        const secondary = self.secondary_secret orelse self.primary_secret;
        HmacSha256.create(&expected, payload, secondary);
        const secondary_match: u8 = @intFromBool(std.crypto.timing_safe.eql([mac_length]u8, expected, provided));
        if (self.secondary_secret != null) matched |= secondary_match;

        std.crypto.secureZero(u8, &expected);
        if (hex_ok == 0) return error.MalformedSignature;
        if (matched == 0) return error.SignatureMismatch;
    }

    /// Writes the lowercase `sha256=<hex>` signature for `payload` into `out`.
    pub fn sign(secret: []const u8, payload: []const u8, out: *[webhook_signature_prefix.len + webhook_signature_hex_len]u8) []const u8 {
        var mac: [mac_length]u8 = undefined;
        HmacSha256.create(&mac, payload, secret);
        defer std.crypto.secureZero(u8, &mac);
        @memcpy(out[0..webhook_signature_prefix.len], webhook_signature_prefix);
        const hex = std.fmt.bytesToHex(mac, .lower);
        @memcpy(out[webhook_signature_prefix.len..], &hex);
        return out;
    }
};

/// Verifies a webhook `signature_header` against `payload` with a single secret.
pub fn verifyWebhookSignature(secret: []const u8, signature_header: ?[]const u8, payload: []const u8) WebhookSignatureError!void {
    const verifier = HmacSha256Verifier{ .primary_secret = secret };
    return verifier.verify(signature_header, payload);
}

fn stripSignaturePrefix(value: []const u8) []const u8 {
    const prefix = webhook_signature_prefix;
    if (value.len >= prefix.len and std.ascii.eqlIgnoreCase(value[0..prefix.len], prefix)) {
        return value[prefix.len..];
    }
    return value;
}

/// Branch-free hex decode: returns 1 when every digit is valid, else 0.
fn decodeHexConstantTime(hex: *const [webhook_signature_hex_len]u8, out: *[HmacSha256Verifier.mac_length]u8) u8 {
    var valid: u8 = 1;
    for (out, 0..) |*byte, i| {
        const hi = hexNibbleConstantTime(hex[2 * i]);
        const lo = hexNibbleConstantTime(hex[2 * i + 1]);
        valid &= hi.valid & lo.valid;
        byte.* = (hi.value << 4) | lo.value;
    }
    return valid;
}

const Nibble = struct { value: u8, valid: u8 };

fn hexNibbleConstantTime(ch: u8) Nibble {
    const digit: u8 = ch -% '0';
    const alpha: u8 = (ch | 0x20) -% 'a';
    // 1 when x < n, computed via the borrow bit of a widened subtraction.
    const is_digit: u8 = @truncate((@as(u16, digit) -% 10) >> 15);
    const is_alpha: u8 = @truncate((@as(u16, alpha) -% 6) >> 15);
    const digit_mask: u8 = 0 -% is_digit;
    const alpha_mask: u8 = 0 -% is_alpha;
    return .{
        .value = ((digit & digit_mask) | ((alpha +% 10) & alpha_mask)) & 0x0F,
        .valid = is_digit | is_alpha,
    };
}

test "HmacSha256Verifier accepts GitHub-style and raw hex signatures with rotation" {
    // GitHub documentation vector: secret "It's a Secret to Everybody", payload "Hello, World!".
    const secret = "It's a Secret to Everybody";
    const payload = "Hello, World!";
    const expected_hex = "757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";

    try verifyWebhookSignature(secret, "sha256=" ++ expected_hex, payload);
    try verifyWebhookSignature(secret, expected_hex, payload);
    var upper: [expected_hex.len]u8 = undefined;
    _ = std.ascii.upperString(&upper, expected_hex);
    try verifyWebhookSignature(secret, "SHA256=" ++ upper, payload);

    var sig_buf: [webhook_signature_prefix.len + webhook_signature_hex_len]u8 = undefined;
    try std.testing.expectEqualStrings("sha256=" ++ expected_hex, HmacSha256Verifier.sign(secret, payload, &sig_buf));

    // Rotation: a signature from either secret verifies; a third secret does not.
    const rotating = HmacSha256Verifier{ .primary_secret = "new-secret", .secondary_secret = secret };
    try rotating.verify("sha256=" ++ expected_hex, payload);
    const new_sig = HmacSha256Verifier.sign("new-secret", payload, &sig_buf);
    try rotating.verify(new_sig, payload);
    const stale = HmacSha256Verifier{ .primary_secret = "new-secret" };
    try std.testing.expectError(error.SignatureMismatch, stale.verify("sha256=" ++ expected_hex, payload));
}

test "HmacSha256Verifier rejects tampered, malformed, short, and missing signatures" {
    const secret = "It's a Secret to Everybody";
    const good = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";

    try std.testing.expectError(error.SignatureMismatch, verifyWebhookSignature(secret, good, "Hello, World?"));
    try std.testing.expectError(error.SignatureMismatch, verifyWebhookSignature(secret, "sha256=857107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17", "Hello, World!"));
    try std.testing.expectError(error.MalformedSignature, verifyWebhookSignature(secret, "sha256=g57107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17", "Hello, World!"));
    try std.testing.expectError(error.MalformedSignature, verifyWebhookSignature(secret, "sha256=757107ea", "Hello, World!"));
    try std.testing.expectError(error.MalformedSignature, verifyWebhookSignature(secret, good ++ "00", "Hello, World!"));
    try std.testing.expectError(error.MalformedSignature, verifyWebhookSignature(secret, "sha1=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17", "Hello, World!"));
    try std.testing.expectError(error.MissingSignature, verifyWebhookSignature(secret, null, "Hello, World!"));
    try std.testing.expectError(error.MissingSignature, verifyWebhookSignature(secret, "sha256=", "Hello, World!"));
    try std.testing.expectError(error.EmptySecret, verifyWebhookSignature("", good, "Hello, World!"));

    // Every byte value decodes consistently with std.fmt.charToDigit.
    for (0..256) |c| {
        const ch: u8 = @intCast(c);
        const n = hexNibbleConstantTime(ch);
        if (std.fmt.charToDigit(ch, 16)) |d| {
            try std.testing.expectEqual(@as(u8, 1), n.valid);
            try std.testing.expectEqual(d, n.value);
        } else |_| {
            try std.testing.expectEqual(@as(u8, 0), n.valid);
        }
    }
}
