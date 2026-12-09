//! acme/rfc8555: Zero-heap, sans-IO RFC 8555 (ACME v2) protocol state machine and bounded HTTP-01 responder.

const std = @import("std");
const assert = std.debug.assert;
const jws = @import("jws.zig");

const b64url = std.base64.url_safe_no_pad;

pub const domain_bytes_max: usize = 253;
pub const url_bytes_max: usize = 512;
pub const authz_urls_max: usize = 8;
/// One authorization per identifier (RFC 8555 §7.1.3), so both bounds move together.
pub const identifiers_max: usize = authz_urls_max;
pub const token_bytes_max: usize = 128;
pub const key_auth_bytes_max: usize = token_bytes_max + 1 + 43;
pub const nonce_bytes_max: usize = 128;
pub const csr_der_bytes_max: usize = 4096;
pub const cert_chain_bytes_max: usize = 16 * 1024;
pub const max_bad_nonce_retries: u8 = 3;
pub const max_poll_attempts_default: u16 = 32;
pub const retry_after_sec_max: u32 = 3600;

pub const ChallengeType = enum(u8) {
    http_01 = 0,
    tls_alpn_01 = 1,
    dns_01 = 2,

    pub fn rfcName(self: ChallengeType) []const u8 {
        return switch (self) {
            .http_01 => "http-01",
            .tls_alpn_01 => "tls-alpn-01",
            .dns_01 => "dns-01",
        };
    }
};

pub const SessionState = enum(u8) {
    fetch_directory = 0,
    fetch_nonce = 1,
    register_account = 2,
    create_order = 3,
    fetch_authz = 4,
    waiting_challenge_ready = 5,
    ack_challenge = 6,
    poll_order = 7,
    finalize_order = 8,
    download_cert = 9,
    complete = 10,
    failed = 11,
};

pub const FailureReason = enum(u8) {
    none = 0,
    http_error = 1,
    malformed_json = 2,
    missing_location = 3,
    missing_nonce = 4,
    challenge_not_found = 5,
    order_invalid = 6,
    poll_limit_exceeded = 7,
    bad_nonce_exhausted = 8,
    buffer_too_small = 9,
    signing_failed = 10,
    empty_certificate = 11,
    /// An authorization or order does not cover exactly the requested identifiers.
    identifier_mismatch = 12,
};

pub const HttpMethod = enum(u8) {
    GET = 0,
    HEAD = 1,
    POST = 2,
};

pub const OutboundRequest = struct {
    method: HttpMethod,
    url: []const u8,
    content_type: ?[]const u8,
    accept: ?[]const u8,
    body: []const u8,
};

pub const ResponseInput = struct {
    status: u16,
    replay_nonce: ?[]const u8 = null,
    location: ?[]const u8 = null,
    retry_after: ?[]const u8 = null,
    now_epoch: ?i64 = null,
    body: []const u8 = "",
};

const BoundedStr = struct {
    fn copy(dst: []u8, dst_len: *u16, src: []const u8) bool {
        if (src.len > dst.len) return false;
        @memcpy(dst[0..src.len], src);
        dst_len.* = @intCast(src.len);
        return true;
    }
};

/// Validates that an ACME endpoint URL uses `https://` and contains no control characters,
/// whitespace, quotes, or backslashes (preventing JWS protected-header JSON injection).
pub fn isValidHttpsUrl(u: []const u8) bool {
    if (u.len <= "https://".len or u.len > url_bytes_max) return false;
    if (!std.mem.startsWith(u8, u, "https://")) return false;
    for (u) |ch| {
        if (ch <= 0x20 or ch >= 0x7F or ch == '"' or ch == '\\') return false;
    }
    return true;
}

fn isCleanIdentifier(s: []const u8) bool {
    for (s) |ch| {
        if (ch <= 0x20 or ch >= 0x7F or ch == '"' or ch == '\\') return false;
    }
    return true;
}

/// Validates RFC 8555 base64url tokens and Replay-Nonce values (`[A-Za-z0-9_-]+`).
pub fn isValidBase64UrlToken(s: []const u8, max_len: usize) bool {
    if (s.len == 0 or s.len > max_len) return false;
    for (s) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or
            (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or
            ch == '-' or ch == '_';
        if (!ok) return false;
    }
    return true;
}

/// Parses a `Retry-After` header value as non-negative integer seconds (RFC 9110 §10.2.3).
/// Returns `null` for non-digit or empty values and clamps to `retry_after_sec_max`.
pub fn parseRetryAfterSeconds(raw: []const u8) ?u32 {
    const trimmed = std.mem.trim(u8, raw, " \t");
    if (trimmed.len == 0) return null;
    for (trimmed) |ch| {
        if (ch < '0' or ch > '9') return null;
    }
    const parsed = std.fmt.parseInt(u32, trimmed, 10) catch return retry_after_sec_max;
    return @min(parsed, retry_after_sec_max);
}

fn parseTwoDigits(s: []const u8) ?u8 {
    if (s.len != 2) return null;
    if (s[0] < '0' or s[0] > '9' or s[1] < '0' or s[1] > '9') return null;
    return (s[0] - '0') * 10 + (s[1] - '0');
}

fn civilToEpochSeconds(year: i64, month: u8, day: u8, hour: u8, min: u8, sec: u8) ?i64 {
    if (month < 1 or month > 12 or day < 1 or day > 31 or hour > 23 or min > 59 or sec > 60) return null;
    const y: i64 = if (month <= 2) year - 1 else year;
    const era: i64 = @divFloor(if (y >= 0) y else y - 399, 400);
    const yoe: i64 = y - era * 400;
    const m: i64 = month;
    const doy: i64 = @divFloor(153 * (if (m > 2) m - 3 else m + 9) + 2, 5) + @as(i64, day) - 1;
    const doe: i64 = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy;
    const days: i64 = era * 146097 + doe - 719468;
    const clamped_sec: i64 = @min(@as(i64, sec), 59);
    return days * 86400 + @as(i64, hour) * 3600 + @as(i64, min) * 60 + clamped_sec;
}

/// Parses an RFC 9110 §5.6.7 IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`) into Unix epoch seconds.
pub fn parseHttpDateEpoch(raw: []const u8) ?i64 {
    const s = std.mem.trim(u8, raw, " \t");
    // Exact IMF-fixdate length is 29 bytes: "Day, DD Mon YYYY HH:MM:SS GMT"
    if (s.len != 29) return null;
    if (s[3] != ',' or s[4] != ' ' or s[7] != ' ' or s[11] != ' ' or s[16] != ' ') return null;
    if (s[19] != ':' or s[22] != ':' or s[25] != ' ') return null;
    if (!std.mem.eql(u8, s[26..29], "GMT")) return null;

    const day = parseTwoDigits(s[5..7]) orelse return null;
    const mon_str = s[8..11];
    const month: u8 = if (std.mem.eql(u8, mon_str, "Jan"))
        1
    else if (std.mem.eql(u8, mon_str, "Feb"))
        2
    else if (std.mem.eql(u8, mon_str, "Mar"))
        3
    else if (std.mem.eql(u8, mon_str, "Apr"))
        4
    else if (std.mem.eql(u8, mon_str, "May"))
        5
    else if (std.mem.eql(u8, mon_str, "Jun"))
        6
    else if (std.mem.eql(u8, mon_str, "Jul"))
        7
    else if (std.mem.eql(u8, mon_str, "Aug"))
        8
    else if (std.mem.eql(u8, mon_str, "Sep"))
        9
    else if (std.mem.eql(u8, mon_str, "Oct"))
        10
    else if (std.mem.eql(u8, mon_str, "Nov"))
        11
    else if (std.mem.eql(u8, mon_str, "Dec"))
        12
    else
        return null;

    const y_hi = parseTwoDigits(s[12..14]) orelse return null;
    const y_lo = parseTwoDigits(s[14..16]) orelse return null;
    const year: i64 = @as(i64, y_hi) * 100 + @as(i64, y_lo);
    const hour = parseTwoDigits(s[17..19]) orelse return null;
    const min = parseTwoDigits(s[20..22]) orelse return null;
    const sec = parseTwoDigits(s[23..25]) orelse return null;
    return civilToEpochSeconds(year, month, day, hour, min, sec);
}

const der_cert_bytes_max: usize = 16384;

fn readDerTlv(bytes: []const u8, pos: *usize, expected_tag: u8) ?[]const u8 {
    if (pos.* >= bytes.len or bytes[pos.*] != expected_tag) return null;
    pos.* += 1;
    if (pos.* >= bytes.len) return null;
    const first = bytes[pos.*];
    pos.* += 1;
    var len: usize = 0;
    if (first < 0x80) {
        len = first;
    } else {
        const octets: usize = first & 0x7f;
        if (octets == 0 or octets > 3 or pos.* + octets > bytes.len) return null;
        if (bytes[pos.*] == 0) return null;
        for (bytes[pos.* .. pos.* + octets]) |b| {
            len = (len << 8) | b;
        }
        if (len < 0x80) return null;
        pos.* += octets;
    }
    if (pos.* + len > bytes.len) return null;
    const val = bytes[pos.* .. pos.* + len];
    pos.* += len;
    return val;
}

fn isValidDerCertificateEnvelope(der: []const u8) bool {
    var outer_pos: usize = 0;
    const cert_seq = readDerTlv(der, &outer_pos, 0x30) orelse return false;
    if (outer_pos != der.len) return false;
    var inner_pos: usize = 0;
    _ = readDerTlv(cert_seq, &inner_pos, 0x30) orelse return false;
    _ = readDerTlv(cert_seq, &inner_pos, 0x30) orelse return false;
    const sig_bits = readDerTlv(cert_seq, &inner_pos, 0x03) orelse return false;
    if (sig_bits.len < 1 or sig_bits[0] > 7) return false;
    return inner_pos == cert_seq.len;
}

/// Validates that `body` contains only one or more `-----BEGIN CERTIFICATE-----` /
/// `-----END CERTIFICATE-----` PEM blocks separated by whitespace, with valid standard
/// Base64 payloads that decode to valid DER X.509 certificate envelopes.
pub fn isValidPemCertificateChain(body: []const u8) bool {
    const begin_cert = "-----BEGIN CERTIFICATE-----";
    const end_cert = "-----END CERTIFICATE-----";

    var rest = std.mem.trim(u8, body, " \t\r\n");
    if (rest.len == 0) return false;

    var cert_blocks: usize = 0;
    var compact: [((der_cert_bytes_max + 2) / 3) * 4]u8 = undefined;
    var der_buf: [der_cert_bytes_max]u8 = undefined;

    while (rest.len > 0) {
        if (!std.mem.startsWith(u8, rest, begin_cert)) return false;
        const after_begin = begin_cert.len;
        if (after_begin >= rest.len or (rest[after_begin] != '\n' and rest[after_begin] != '\r')) return false;
        const e_idx = std.mem.indexOfPos(u8, rest, after_begin, end_cert) orelse return false;
        const payload = rest[after_begin..e_idx];

        var n: usize = 0;
        for (payload) |ch| {
            switch (ch) {
                ' ', '\t', '\r', '\n' => continue,
                else => {
                    if (n >= compact.len) return false;
                    compact[n] = ch;
                    n += 1;
                },
            }
        }
        if (n == 0) return false;
        const decoded_len = std.base64.standard.Decoder.calcSizeForSlice(compact[0..n]) catch return false;
        if (decoded_len == 0 or decoded_len > der_buf.len) return false;
        std.base64.standard.Decoder.decode(der_buf[0..decoded_len], compact[0..n]) catch return false;
        if (!isValidDerCertificateEnvelope(der_buf[0..decoded_len])) return false;

        const after_end = e_idx + end_cert.len;
        if (after_end < rest.len and rest[after_end] != '\n' and rest[after_end] != '\r' and rest[after_end] != ' ' and rest[after_end] != '\t') {
            return false;
        }
        cert_blocks += 1;
        rest = std.mem.trimStart(u8, rest[after_end..], " \t\r\n");
    }
    return cert_blocks > 0;
}

/// Zero-heap sans-IO RFC 8555 ACME v2 client session.
pub const Rfc8555Session = struct {
    state: SessionState = .fetch_directory,
    failure: FailureReason = .none,
    challenge_type: ChallengeType = .http_01,

    account_key: jws.AccountKey,
    thumbprint_buf: [43]u8 = @splat(0),

    domain_buf: [domain_bytes_max]u8 = @splat(0),
    domain_len: u16 = 0,
    identifier_bufs: [identifiers_max][domain_bytes_max]u8 = @splat(@splat(0)),
    identifier_lens: [identifiers_max]u16 = @splat(0),
    identifier_count: u8 = 0,
    identifiers_authorized: std.bit_set.IntegerBitSet(identifiers_max) = .empty,
    authz_domain_buf: [domain_bytes_max]u8 = @splat(0),
    authz_domain_len: u16 = 0,

    directory_url_buf: [url_bytes_max]u8 = @splat(0),
    directory_url_len: u16 = 0,

    new_nonce_url_buf: [url_bytes_max]u8 = @splat(0),
    new_nonce_url_len: u16 = 0,

    new_account_url_buf: [url_bytes_max]u8 = @splat(0),
    new_account_url_len: u16 = 0,

    new_order_url_buf: [url_bytes_max]u8 = @splat(0),
    new_order_url_len: u16 = 0,

    account_kid_buf: [url_bytes_max]u8 = @splat(0),
    account_kid_len: u16 = 0,

    order_url_buf: [url_bytes_max]u8 = @splat(0),
    order_url_len: u16 = 0,

    authz_url_buf: [url_bytes_max]u8 = @splat(0),
    authz_url_len: u16 = 0,
    pending_authz_urls_buf: [authz_urls_max][url_bytes_max]u8 = @splat(@splat(0)),
    pending_authz_urls_len: [authz_urls_max]u16 = @splat(0),
    authz_count: u8 = 0,
    authz_index: u8 = 0,

    challenge_url_buf: [url_bytes_max]u8 = @splat(0),
    challenge_url_len: u16 = 0,

    finalize_url_buf: [url_bytes_max]u8 = @splat(0),
    finalize_url_len: u16 = 0,

    cert_url_buf: [url_bytes_max]u8 = @splat(0),
    cert_url_len: u16 = 0,

    nonce_buf: [nonce_bytes_max]u8 = @splat(0),
    nonce_len: u16 = 0,

    challenge_token_buf: [token_bytes_max]u8 = @splat(0),
    challenge_token_len: u16 = 0,

    key_auth_buf: [key_auth_bytes_max]u8 = @splat(0),
    key_auth_len: u16 = 0,

    csr_der_buf: [csr_der_bytes_max]u8 = @splat(0),
    csr_der_len: u16 = 0,

    cert_chain_buf: [cert_chain_bytes_max]u8 = @splat(0),
    cert_chain_len: u16 = 0,

    retry_after_sec: u32 = 0,
    retry_after_http_date_epoch: ?i64 = null,
    poll_attempts: u16 = 0,
    poll_attempts_max: u16 = max_poll_attempts_default,
    transient_retries: u16 = 0,
    bad_nonce_retries: u8 = 0,
    fetching_fresh_nonce: bool = false,

    pub fn init(
        host_domain: []const u8,
        directory_url: []const u8,
        account_key: jws.AccountKey,
        csr_der: []const u8,
        challenge_type: ChallengeType,
    ) error{ InputTooLong, InvalidInput }!Rfc8555Session {
        return initMulti(&.{host_domain}, directory_url, account_key, csr_der, challenge_type);
    }

    /// Starts a session for one order covering every DNS identifier in `dns_identifiers`
    /// (at most `identifiers_max`, no case-insensitive duplicates). The first identifier is
    /// the primary `domain()`. `csr_der` must carry every identifier as a SAN.
    pub fn initMulti(
        dns_identifiers: []const []const u8,
        directory_url: []const u8,
        account_key: jws.AccountKey,
        csr_der: []const u8,
        challenge_type: ChallengeType,
    ) error{ InputTooLong, InvalidInput }!Rfc8555Session {
        if (dns_identifiers.len == 0 or directory_url.len == 0 or csr_der.len == 0) return error.InvalidInput;
        if (dns_identifiers.len > identifiers_max) return error.InputTooLong;
        if (directory_url.len > url_bytes_max or csr_der.len > csr_der_bytes_max) return error.InputTooLong;
        if (!isValidHttpsUrl(directory_url)) return error.InvalidInput;
        for (dns_identifiers, 0..) |ident, idx| {
            if (ident.len == 0) return error.InvalidInput;
            if (ident.len > domain_bytes_max) return error.InputTooLong;
            if (!isCleanIdentifier(ident)) return error.InvalidInput;
            for (dns_identifiers[0..idx]) |prev| {
                if (std.ascii.eqlIgnoreCase(prev, ident)) return error.InvalidInput;
            }
        }

        var sess = Rfc8555Session{
            .state = .fetch_directory,
            .challenge_type = challenge_type,
            .account_key = account_key,
        };
        _ = account_key.jwkThumbprint(&sess.thumbprint_buf) catch return error.InvalidInput;
        for (dns_identifiers, 0..) |ident, idx| {
            _ = BoundedStr.copy(&sess.identifier_bufs[idx], &sess.identifier_lens[idx], ident);
        }
        sess.identifier_count = @intCast(dns_identifiers.len);
        _ = BoundedStr.copy(&sess.domain_buf, &sess.domain_len, dns_identifiers[0]);
        _ = BoundedStr.copy(&sess.authz_domain_buf, &sess.authz_domain_len, dns_identifiers[0]);
        _ = BoundedStr.copy(&sess.directory_url_buf, &sess.directory_url_len, directory_url);
        @memcpy(sess.csr_der_buf[0..csr_der.len], csr_der);
        sess.csr_der_len = @intCast(csr_der.len);
        return sess;
    }

    /// Optional: seed an already-registered account `kid` URL to skip `newAccount` registration.
    pub fn setExistingAccountKid(self: *Rfc8555Session, kid: []const u8) error{ InputTooLong, InvalidInput }!void {
        if (kid.len > url_bytes_max) return error.InputTooLong;
        if (!isValidHttpsUrl(kid)) return error.InvalidInput;
        _ = BoundedStr.copy(&self.account_kid_buf, &self.account_kid_len, kid);
    }

    pub fn domain(self: *const Rfc8555Session) []const u8 {
        return self.domain_buf[0..self.domain_len];
    }

    pub fn identifierCount(self: *const Rfc8555Session) u8 {
        return self.identifier_count;
    }

    pub fn identifier(self: *const Rfc8555Session, idx: usize) []const u8 {
        assert(idx < self.identifier_count);
        return self.identifier_bufs[idx][0..self.identifier_lens[idx]];
    }

    /// Number of requested identifiers whose authorization has been seen `pending` or `valid`.
    pub fn authorizedIdentifierCount(self: *const Rfc8555Session) usize {
        return self.identifiers_authorized.count();
    }

    /// Returns the identifier domain of the active authorization (falling back to the order domain).
    pub fn authzDomain(self: *const Rfc8555Session) []const u8 {
        if (self.authz_domain_len > 0) return self.authz_domain_buf[0..self.authz_domain_len];
        return self.domain();
    }

    pub fn challengeToken(self: *const Rfc8555Session) []const u8 {
        return self.challenge_token_buf[0..self.challenge_token_len];
    }

    pub fn keyAuthorization(self: *const Rfc8555Session) []const u8 {
        return self.key_auth_buf[0..self.key_auth_len];
    }

    pub fn accountKid(self: *const Rfc8555Session) []const u8 {
        return self.account_kid_buf[0..self.account_kid_len];
    }

    pub fn certificateChainPem(self: *const Rfc8555Session) []const u8 {
        return self.cert_chain_buf[0..self.cert_chain_len];
    }

    /// Signals that the challenge token/key-authorization is live on the ingress/responder
    /// and advances from `.waiting_challenge_ready` to `.ack_challenge`.
    pub fn markChallengeLive(self: *Rfc8555Session) void {
        if (self.state == .waiting_challenge_ready) {
            self.state = .ack_challenge;
        }
    }

    /// Builds the next outbound HTTP request into `body_scratch`, or returns `null`
    /// when waiting on the challenge barrier (`.waiting_challenge_ready`) or terminal.
    pub fn nextRequest(self: *Rfc8555Session, body_scratch: []u8) ?OutboundRequest {
        switch (self.state) {
            .fetch_directory => return .{
                .method = .GET,
                .url = self.directory_url_buf[0..self.directory_url_len],
                .content_type = null,
                .accept = "application/json",
                .body = "",
            },
            .fetch_nonce => return .{
                .method = .HEAD,
                .url = self.new_nonce_url_buf[0..self.new_nonce_url_len],
                .content_type = null,
                .accept = null,
                .body = "",
            },
            .register_account => return self.signPost(
                self.new_account_url_buf[0..self.new_account_url_len],
                null,
                "{\"termsOfServiceAgreed\":true}",
                "application/json",
                body_scratch,
            ),
            .create_order => {
                var payload_buf: [new_order_payload_bytes_max]u8 = undefined;
                const payload = self.formatNewOrderPayload(&payload_buf) catch {
                    self.fail(.buffer_too_small);
                    return null;
                };
                return self.signPost(
                    self.new_order_url_buf[0..self.new_order_url_len],
                    self.accountKid(),
                    payload,
                    "application/json",
                    body_scratch,
                );
            },
            .fetch_authz => return self.signPost(
                self.authz_url_buf[0..self.authz_url_len],
                self.accountKid(),
                "",
                "application/json",
                body_scratch,
            ),
            .ack_challenge => return self.signPost(
                self.challenge_url_buf[0..self.challenge_url_len],
                self.accountKid(),
                "{}",
                "application/json",
                body_scratch,
            ),
            .poll_order => return self.signPost(
                self.order_url_buf[0..self.order_url_len],
                self.accountKid(),
                "",
                "application/json",
                body_scratch,
            ),
            .finalize_order => {
                var csr_b64_buf: [b64url.Encoder.calcSize(csr_der_bytes_max)]u8 = undefined;
                const csr_b64 = b64url.Encoder.encode(&csr_b64_buf, self.csr_der_buf[0..self.csr_der_len]);
                var payload_buf: [csr_b64_buf.len + 32]u8 = undefined;
                const payload = std.fmt.bufPrint(&payload_buf, "{{\"csr\":\"{s}\"}}", .{csr_b64}) catch {
                    self.fail(.buffer_too_small);
                    return null;
                };
                return self.signPost(
                    self.finalize_url_buf[0..self.finalize_url_len],
                    self.accountKid(),
                    payload,
                    "application/json",
                    body_scratch,
                );
            },
            .download_cert => return self.signPost(
                self.cert_url_buf[0..self.cert_url_len],
                self.accountKid(),
                "",
                "application/pem-certificate-chain",
                body_scratch,
            ),
            .waiting_challenge_ready, .complete, .failed => return null,
        }
    }

    const new_order_identifier_bytes_max = "{\"type\":\"dns\",\"value\":\"\"},".len + domain_bytes_max;
    const new_order_payload_bytes_max = "{\"identifiers\":[]}".len + identifiers_max * new_order_identifier_bytes_max;

    fn formatNewOrderPayload(self: *const Rfc8555Session, out: []u8) error{WriteFailed}![]const u8 {
        var w: std.Io.Writer = .fixed(out);
        try w.writeAll("{\"identifiers\":[");
        for (0..self.identifier_count) |idx| {
            if (idx > 0) try w.writeByte(',');
            try w.print("{{\"type\":\"dns\",\"value\":\"{s}\"}}", .{self.identifier(idx)});
        }
        try w.writeAll("]}");
        return w.buffered();
    }

    /// Maps an authorization identifier back to its requested index. A wildcard request
    /// `*.example.com` is authorized as `example.com` with `"wildcard":true` (RFC 8555 §7.1.4).
    fn requestedIdentifierIndex(self: *const Rfc8555Session, value: []const u8, wildcard: bool) ?usize {
        for (0..self.identifier_count) |idx| {
            const want = self.identifier(idx);
            const is_wild = std.mem.startsWith(u8, want, "*.");
            if (is_wild != wildcard) continue;
            const base = if (is_wild) want[2..] else want;
            if (std.ascii.eqlIgnoreCase(base, value)) return idx;
        }
        return null;
    }

    fn signPost(
        self: *Rfc8555Session,
        url: []const u8,
        kid: ?[]const u8,
        payload_json: []const u8,
        accept: ?[]const u8,
        body_scratch: []u8,
    ) ?OutboundRequest {
        if (self.nonce_len == 0) {
            if (self.new_nonce_url_len > 0) {
                self.fetching_fresh_nonce = true;
                return .{
                    .method = .HEAD,
                    .url = self.new_nonce_url_buf[0..self.new_nonce_url_len],
                    .content_type = null,
                    .accept = null,
                    .body = "",
                };
            }
            self.fail(.missing_nonce);
            return null;
        }
        const signed = self.account_key.signFlattenedJws(
            self.nonce_buf[0..self.nonce_len],
            url,
            kid,
            payload_json,
            body_scratch,
        ) catch {
            self.fail(.signing_failed);
            return null;
        };
        // Consume the single-use anti-replay nonce upon signing so it is never reused.
        self.nonce_len = 0;
        return .{
            .method = .POST,
            .url = url,
            .content_type = "application/jose+json",
            .accept = accept,
            .body = signed,
        };
    }

    fn fail(self: *Rfc8555Session, reason: FailureReason) void {
        self.failure = reason;
        self.state = .failed;
    }

    fn advanceNextAuthzOrPollOrder(self: *Rfc8555Session) void {
        if (self.authz_index + 1 < self.authz_count) {
            self.authz_index += 1;
            const idx = self.authz_index;
            const next_url = self.pending_authz_urls_buf[idx][0..self.pending_authz_urls_len[idx]];
            _ = BoundedStr.copy(&self.authz_url_buf, &self.authz_url_len, next_url);
            self.state = .fetch_authz;
        } else {
            if (self.authorizedIdentifierCount() != self.identifier_count) {
                self.fail(.identifier_mismatch);
                return;
            }
            self.poll_attempts = 0;
            self.state = .poll_order;
        }
    }

    /// Feeds an HTTP response from the ACME server into the state machine.
    pub fn onResponse(self: *Rfc8555Session, resp: ResponseInput) void {
        if (self.state == .complete or self.state == .failed or self.state == .waiting_challenge_ready) return;

        const was_fetching_nonce = self.fetching_fresh_nonce;
        self.fetching_fresh_nonce = false;

        self.retry_after_sec = 0;
        self.retry_after_http_date_epoch = null;
        var parsed_retry_after = false;
        if (resp.retry_after) |ra| {
            if (parseRetryAfterSeconds(ra)) |sec| {
                self.retry_after_sec = sec;
                parsed_retry_after = true;
            } else if (parseHttpDateEpoch(ra)) |target_epoch| {
                self.retry_after_http_date_epoch = target_epoch;
                parsed_retry_after = true;
                if (resp.now_epoch) |now| {
                    const delta: i64 = @max(@as(i64, 0), target_epoch - now);
                    self.retry_after_sec = @intCast(@min(delta, @as(i64, retry_after_sec_max)));
                } else {
                    self.retry_after_sec = 1;
                }
            }
        }

        var got_fresh_nonce = false;
        if (resp.replay_nonce) |n| {
            const trimmed = std.mem.trim(u8, n, " \t");
            if (trimmed.len > 0) {
                if (trimmed.len > nonce_bytes_max) {
                    self.fail(.buffer_too_small);
                    return;
                }
                if (!isValidBase64UrlToken(trimmed, nonce_bytes_max)) {
                    self.fail(.malformed_json);
                    return;
                }
                _ = BoundedStr.copy(&self.nonce_buf, &self.nonce_len, trimmed);
                got_fresh_nonce = true;
            }
        }

        // RFC 8555 §6.5: automatic retry on badNonce when a fresh Replay-Nonce was supplied.
        if (resp.status == 400 and !was_fetching_nonce and self.isPostState() and
            std.mem.indexOf(u8, resp.body, "urn:ietf:params:acme:error:badNonce") != null)
        {
            if (got_fresh_nonce and self.bad_nonce_retries < max_bad_nonce_retries) {
                self.bad_nonce_retries += 1;
                return;
            }
            self.fail(.bad_nonce_exhausted);
            return;
        }

        // Transient 429 / 503 with Retry-After keeps the current state for bounded backoff retry.
        if ((resp.status == 429 or resp.status == 503) and
            parsed_retry_after and
            (!self.isPostState() or got_fresh_nonce or self.new_nonce_url_len > 0))
        {
            self.transient_retries += 1;
            if (self.transient_retries >= self.poll_attempts_max) {
                self.fail(.poll_limit_exceeded);
            }
            return;
        }

        if (resp.status < 200 or resp.status >= 300) {
            self.fail(.http_error);
            return;
        }

        self.bad_nonce_retries = 0;
        if (was_fetching_nonce) {
            if (self.nonce_len == 0) {
                self.fail(.missing_nonce);
            }
            return;
        }

        switch (self.state) {
            .fetch_directory => self.handleDirectory(resp.body),
            .fetch_nonce => {
                if (self.nonce_len == 0) {
                    self.fail(.missing_nonce);
                    return;
                }
                self.state = if (self.account_kid_len > 0) .create_order else .register_account;
            },
            .register_account => {
                const loc = resp.location orelse {
                    self.fail(.missing_location);
                    return;
                };
                if (loc.len > url_bytes_max) {
                    self.fail(.buffer_too_small);
                    return;
                }
                if (!isValidHttpsUrl(loc)) {
                    self.fail(.malformed_json);
                    return;
                }
                _ = BoundedStr.copy(&self.account_kid_buf, &self.account_kid_len, loc);
                self.state = .create_order;
            },
            .create_order => self.handleOrderCreated(resp.location, resp.body),
            .fetch_authz => self.handleAuthz(resp.body),
            .ack_challenge => self.advanceNextAuthzOrPollOrder(),
            .poll_order => self.handleOrderPoll(resp.body),
            .finalize_order => self.handleFinalize(resp.body),
            .download_cert => {
                if (resp.body.len == 0) {
                    self.fail(.empty_certificate);
                    return;
                }
                if (resp.body.len > cert_chain_bytes_max) {
                    self.fail(.buffer_too_small);
                    return;
                }
                if (!isValidPemCertificateChain(resp.body)) {
                    self.fail(.empty_certificate);
                    return;
                }
                @memcpy(self.cert_chain_buf[0..resp.body.len], resp.body);
                self.cert_chain_len = @intCast(resp.body.len);
                self.state = .complete;
            },
            .waiting_challenge_ready, .complete, .failed => {},
        }
    }

    fn isPostState(self: *const Rfc8555Session) bool {
        return switch (self.state) {
            .register_account, .create_order, .fetch_authz, .ack_challenge, .poll_order, .finalize_order, .download_cert => true,
            else => false,
        };
    }

    fn handleDirectory(self: *Rfc8555Session, body: []const u8) void {
        const DirectoryDoc = struct {
            newNonce: []const u8,
            newAccount: []const u8,
            newOrder: []const u8,
        };
        var mem: [8192]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&mem);
        const parsed = std.json.parseFromSlice(DirectoryDoc, fba.allocator(), body, .{ .ignore_unknown_fields = true }) catch {
            self.fail(.malformed_json);
            return;
        };
        defer parsed.deinit();

        if (!BoundedStr.copy(&self.new_nonce_url_buf, &self.new_nonce_url_len, parsed.value.newNonce) or
            !BoundedStr.copy(&self.new_account_url_buf, &self.new_account_url_len, parsed.value.newAccount) or
            !BoundedStr.copy(&self.new_order_url_buf, &self.new_order_url_len, parsed.value.newOrder))
        {
            self.fail(.buffer_too_small);
            return;
        }
        if (!isValidHttpsUrl(parsed.value.newNonce) or
            !isValidHttpsUrl(parsed.value.newAccount) or
            !isValidHttpsUrl(parsed.value.newOrder))
        {
            self.fail(.malformed_json);
            return;
        }
        self.state = .fetch_nonce;
    }

    fn handleOrderCreated(self: *Rfc8555Session, location: ?[]const u8, body: []const u8) void {
        const loc = location orelse {
            self.fail(.missing_location);
            return;
        };
        if (!BoundedStr.copy(&self.order_url_buf, &self.order_url_len, loc)) {
            self.fail(.buffer_too_small);
            return;
        }
        if (!isValidHttpsUrl(loc)) {
            self.fail(.malformed_json);
            return;
        }

        const OrderDoc = struct {
            status: []const u8,
            authorizations: []const []const u8 = &.{},
            finalize: []const u8 = "",
            certificate: ?[]const u8 = null,
        };
        var mem: [8192]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&mem);
        const parsed = std.json.parseFromSlice(OrderDoc, fba.allocator(), body, .{ .ignore_unknown_fields = true }) catch {
            self.fail(.malformed_json);
            return;
        };
        defer parsed.deinit();

        if (parsed.value.finalize.len > 0) {
            if (!BoundedStr.copy(&self.finalize_url_buf, &self.finalize_url_len, parsed.value.finalize)) {
                self.fail(.buffer_too_small);
                return;
            }
            if (!isValidHttpsUrl(parsed.value.finalize)) {
                self.fail(.malformed_json);
                return;
            }
        }
        if (std.mem.eql(u8, parsed.value.status, "valid")) {
            const cert_u = parsed.value.certificate orelse {
                self.fail(.malformed_json);
                return;
            };
            if (!BoundedStr.copy(&self.cert_url_buf, &self.cert_url_len, cert_u)) {
                self.fail(.buffer_too_small);
                return;
            }
            if (!isValidHttpsUrl(cert_u)) {
                self.fail(.malformed_json);
                return;
            }
            self.state = .download_cert;
            return;
        }
        if (std.mem.eql(u8, parsed.value.status, "ready")) {
            if (self.finalize_url_len == 0) {
                self.fail(.malformed_json);
                return;
            }
            self.poll_attempts = 0;
            self.state = .finalize_order;
            return;
        }
        if (std.mem.eql(u8, parsed.value.status, "invalid")) {
            self.fail(.order_invalid);
            return;
        }
        if (parsed.value.authorizations.len == 0) {
            self.fail(.malformed_json);
            return;
        }
        if (parsed.value.authorizations.len > authz_urls_max) {
            self.fail(.buffer_too_small);
            return;
        }
        self.identifiers_authorized = .empty;
        for (parsed.value.authorizations, 0..) |authz_u, idx| {
            if (!BoundedStr.copy(&self.pending_authz_urls_buf[idx], &self.pending_authz_urls_len[idx], authz_u)) {
                self.fail(.buffer_too_small);
                return;
            }
            if (!isValidHttpsUrl(authz_u)) {
                self.fail(.malformed_json);
                return;
            }
        }
        self.authz_count = @intCast(parsed.value.authorizations.len);
        self.authz_index = 0;
        _ = BoundedStr.copy(&self.authz_url_buf, &self.authz_url_len, parsed.value.authorizations[0]);
        self.state = .fetch_authz;
    }

    fn handleAuthz(self: *Rfc8555Session, body: []const u8) void {
        const IdentifierDoc = struct {
            type: []const u8,
            value: []const u8,
        };
        const ChallengeEntry = struct {
            type: []const u8,
            url: []const u8,
            token: ?[]const u8 = null,
            status: []const u8 = "pending",
        };
        const AuthzDoc = struct {
            status: []const u8,
            identifier: IdentifierDoc,
            wildcard: bool = false,
            challenges: []const ChallengeEntry = &.{},
        };
        var mem: [8192]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&mem);
        const parsed = std.json.parseFromSlice(AuthzDoc, fba.allocator(), body, .{ .ignore_unknown_fields = true }) catch {
            self.fail(.malformed_json);
            return;
        };
        defer parsed.deinit();

        const id_doc = parsed.value.identifier;
        if (!std.mem.eql(u8, id_doc.type, "dns") or id_doc.value.len == 0 or
            id_doc.value.len > domain_bytes_max or !isCleanIdentifier(id_doc.value))
        {
            self.fail(.malformed_json);
            return;
        }
        const requested_idx = self.requestedIdentifierIndex(id_doc.value, parsed.value.wildcard) orelse {
            self.fail(.identifier_mismatch);
            return;
        };
        _ = BoundedStr.copy(&self.authz_domain_buf, &self.authz_domain_len, id_doc.value);

        if (std.mem.eql(u8, parsed.value.status, "valid")) {
            self.identifiers_authorized.set(requested_idx);
            self.advanceNextAuthzOrPollOrder();
            return;
        }
        if (!std.mem.eql(u8, parsed.value.status, "pending")) {
            self.fail(.order_invalid);
            return;
        }
        self.identifiers_authorized.set(requested_idx);

        const want_type = self.challenge_type.rfcName();
        for (parsed.value.challenges) |ch| {
            if (std.mem.eql(u8, ch.type, want_type) and std.mem.eql(u8, ch.status, "pending")) {
                const tok = ch.token orelse {
                    self.fail(.malformed_json);
                    return;
                };
                if (!isValidBase64UrlToken(tok, token_bytes_max) or !isValidHttpsUrl(ch.url)) {
                    self.fail(.malformed_json);
                    return;
                }
                if (!BoundedStr.copy(&self.challenge_url_buf, &self.challenge_url_len, ch.url) or
                    !BoundedStr.copy(&self.challenge_token_buf, &self.challenge_token_len, tok))
                {
                    self.fail(.buffer_too_small);
                    return;
                }
                const ka = std.fmt.bufPrint(&self.key_auth_buf, "{s}.{s}", .{ tok, self.thumbprint_buf[0..43] }) catch {
                    self.fail(.buffer_too_small);
                    return;
                };
                self.key_auth_len = @intCast(ka.len);
                self.state = .waiting_challenge_ready;
                return;
            }
        }
        self.fail(.challenge_not_found);
    }

    fn handleOrderPoll(self: *Rfc8555Session, body: []const u8) void {
        const OrderPollDoc = struct {
            status: []const u8,
            finalize: ?[]const u8 = null,
            certificate: ?[]const u8 = null,
        };
        var mem: [8192]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&mem);
        const parsed = std.json.parseFromSlice(OrderPollDoc, fba.allocator(), body, .{ .ignore_unknown_fields = true }) catch {
            self.fail(.malformed_json);
            return;
        };
        defer parsed.deinit();

        if (parsed.value.finalize) |fin| {
            if (fin.len > 0) {
                if (!BoundedStr.copy(&self.finalize_url_buf, &self.finalize_url_len, fin)) {
                    self.fail(.buffer_too_small);
                    return;
                }
                if (!isValidHttpsUrl(fin)) {
                    self.fail(.malformed_json);
                    return;
                }
            }
        }

        if (std.mem.eql(u8, parsed.value.status, "valid")) {
            const cert_u = parsed.value.certificate orelse {
                self.fail(.malformed_json);
                return;
            };
            if (!BoundedStr.copy(&self.cert_url_buf, &self.cert_url_len, cert_u)) {
                self.fail(.buffer_too_small);
                return;
            }
            if (!isValidHttpsUrl(cert_u)) {
                self.fail(.malformed_json);
                return;
            }
            self.state = .download_cert;
            return;
        }
        if (std.mem.eql(u8, parsed.value.status, "ready")) {
            if (self.finalize_url_len == 0) {
                self.fail(.malformed_json);
                return;
            }
            self.state = .finalize_order;
            return;
        }
        if (std.mem.eql(u8, parsed.value.status, "invalid")) {
            self.fail(.order_invalid);
            return;
        }

        self.poll_attempts += 1;
        if (self.poll_attempts >= self.poll_attempts_max) {
            self.fail(.poll_limit_exceeded);
        }
    }

    fn handleFinalize(self: *Rfc8555Session, body: []const u8) void {
        const FinalizeDoc = struct {
            status: []const u8,
            certificate: ?[]const u8 = null,
        };
        var mem: [8192]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&mem);
        const parsed = std.json.parseFromSlice(FinalizeDoc, fba.allocator(), body, .{ .ignore_unknown_fields = true }) catch {
            self.fail(.malformed_json);
            return;
        };
        defer parsed.deinit();

        if (std.mem.eql(u8, parsed.value.status, "valid")) {
            const cert_u = parsed.value.certificate orelse {
                self.fail(.malformed_json);
                return;
            };
            if (!BoundedStr.copy(&self.cert_url_buf, &self.cert_url_len, cert_u)) {
                self.fail(.buffer_too_small);
                return;
            }
            if (!isValidHttpsUrl(cert_u)) {
                self.fail(.malformed_json);
                return;
            }
            self.state = .download_cert;
            return;
        }
        if (std.mem.eql(u8, parsed.value.status, "invalid")) {
            self.fail(.order_invalid);
            return;
        }
        self.poll_attempts += 1;
        if (self.poll_attempts >= self.poll_attempts_max) {
            self.fail(.poll_limit_exceeded);
            return;
        }
        // RFC 8555: "processing" transitions back to polling the order URL until "valid".
        self.state = .poll_order;
    }
};

// ============================================================================
// Bounded HTTP-01 Challenge Responder (controller-installed tokens)
// ============================================================================

pub const responder_entries_max: usize = 64;
pub const http01_prefix = "/.well-known/acme-challenge/";

pub const ResponderReply = struct {
    status: u16,
    body: []const u8,
    content_type: ?[]const u8 = null,
    cache_control: ?[]const u8 = null,
};

fn normalizeHost(raw: []const u8, out: []u8) ?[]const u8 {
    var s = std.mem.trim(u8, raw, " \t");
    if (s.len == 0) return null;
    if (std.mem.lastIndexOfScalar(u8, s, ':')) |colon| {
        s = s[0..colon];
    }
    if (s.len > 0 and s[s.len - 1] == '.') {
        s = s[0 .. s.len - 1];
    }
    if (s.len == 0 or s.len > out.len) return null;
    for (s, 0..) |ch, i| {
        out[i] = std.ascii.toLower(ch);
    }
    return out[0..s.len];
}

pub const Http01Responder = struct {
    const Entry = struct {
        active: bool = false,
        order_id: u64 = 0,
        deadline_ns: i64 = 0,
        domain_buf: [domain_bytes_max]u8 = @splat(0),
        domain_len: u16 = 0,
        token_buf: [token_bytes_max]u8 = @splat(0),
        token_len: u16 = 0,
        key_auth_buf: [key_auth_bytes_max]u8 = @splat(0),
        key_auth_len: u16 = 0,
    };

    lock: std.atomic.Value(u8) = std.atomic.Value(u8).init(0),
    entries: [responder_entries_max]Entry = @splat(.{}),

    fn acquire(self: *Http01Responder) void {
        while (self.lock.cmpxchgWeak(0, 1, .acquire, .monotonic) != null) {
            std.atomic.spinLoopHint();
        }
    }

    fn release(self: *Http01Responder) void {
        self.lock.store(0, .release);
    }

    pub fn install(
        self: *Http01Responder,
        host_domain: []const u8,
        token: []const u8,
        key_authorization: []const u8,
        order_id: u64,
        deadline_ns: i64,
    ) error{ InvalidInput, TokenCollision, TableFull }!void {
        if (host_domain.len == 0 or token.len == 0 or key_authorization.len == 0) return error.InvalidInput;
        if (!isValidBase64UrlToken(token, token_bytes_max) or key_authorization.len > key_auth_bytes_max) return error.InvalidInput;

        var norm_buf: [domain_bytes_max]u8 = undefined;
        const norm_domain = normalizeHost(host_domain, &norm_buf) orelse return error.InvalidInput;

        self.acquire();
        defer self.release();

        var free_slot: ?*Entry = null;
        for (&self.entries) |*e| {
            if (e.active) {
                if (std.mem.eql(u8, e.token_buf[0..e.token_len], token)) {
                    if (e.order_id != order_id) return error.TokenCollision;
                    free_slot = e;
                    break;
                }
            } else if (free_slot == null) {
                free_slot = e;
            }
        }

        const slot = free_slot orelse return error.TableFull;
        slot.order_id = order_id;
        slot.deadline_ns = deadline_ns;
        _ = BoundedStr.copy(&slot.domain_buf, &slot.domain_len, norm_domain);
        _ = BoundedStr.copy(&slot.token_buf, &slot.token_len, token);
        _ = BoundedStr.copy(&slot.key_auth_buf, &slot.key_auth_len, key_authorization);
        slot.active = true;
    }

    pub fn clearByOrder(self: *Http01Responder, order_id: u64) u32 {
        self.acquire();
        defer self.release();

        var cleared: u32 = 0;
        for (&self.entries) |*e| {
            if (e.active and e.order_id == order_id) {
                e.active = false;
                cleared += 1;
            }
        }
        return cleared;
    }

    pub fn clearByToken(self: *Http01Responder, token: []const u8) bool {
        self.acquire();
        defer self.release();

        for (&self.entries) |*e| {
            if (e.active and std.mem.eql(u8, e.token_buf[0..e.token_len], token)) {
                e.active = false;
                return true;
            }
        }
        return false;
    }

    pub fn clearByTokenAndOrder(self: *Http01Responder, token: []const u8, order_id: u64) bool {
        self.acquire();
        defer self.release();

        for (&self.entries) |*e| {
            if (e.active and e.order_id == order_id and std.mem.eql(u8, e.token_buf[0..e.token_len], token)) {
                e.active = false;
                return true;
            }
        }
        return false;
    }

    /// Thread-safe lookup that copies the matched key authorization into
    /// `out_buf` under the responder lock so concurrent `install`/`clear*`
    /// calls cannot race with the caller reading `reply.body`.
    pub fn serveInto(
        self: *Http01Responder,
        method: HttpMethod,
        raw_path: []const u8,
        host_header: ?[]const u8,
        now_ns: i64,
        out_buf: []u8,
    ) ResponderReply {
        if (method != .GET and method != .HEAD) {
            return .{ .status = 404, .body = "" };
        }
        if (!std.mem.startsWith(u8, raw_path, http01_prefix)) {
            return .{ .status = 404, .body = "" };
        }
        const token = raw_path[http01_prefix.len..];
        if (token.len == 0 or std.mem.indexOfScalar(u8, token, '/') != null) {
            return .{ .status = 404, .body = "" };
        }
        const host_raw = host_header orelse return .{ .status = 404, .body = "" };
        var norm_buf: [domain_bytes_max]u8 = undefined;
        const norm_host = normalizeHost(host_raw, &norm_buf) orelse return .{ .status = 404, .body = "" };

        self.acquire();
        defer self.release();

        for (&self.entries) |*e| {
            if (!e.active) continue;
            if (!std.mem.eql(u8, e.token_buf[0..e.token_len], token)) continue;
            if (now_ns > e.deadline_ns) return .{ .status = 404, .body = "" };
            if (!std.mem.eql(u8, e.domain_buf[0..e.domain_len], norm_host)) return .{ .status = 404, .body = "" };
            if (method == .HEAD) {
                return .{
                    .status = 200,
                    .body = "",
                    .content_type = "text/plain",
                    .cache_control = "no-store",
                };
            }
            if (e.key_auth_len > out_buf.len) {
                return .{ .status = 500, .body = "" };
            }
            @memcpy(out_buf[0..e.key_auth_len], e.key_auth_buf[0..e.key_auth_len]);
            return .{
                .status = 200,
                .body = out_buf[0..e.key_auth_len],
                .content_type = "text/plain",
                .cache_control = "no-store",
            };
        }
        return .{ .status = 404, .body = "" };
    }

    /// Single-threaded lookup returning a slice directly into the responder's
    /// internal slot buffer. Concurrent callers should use `serveInto`.
    pub fn serve(
        self: *Http01Responder,
        method: HttpMethod,
        raw_path: []const u8,
        host_header: ?[]const u8,
        now_ns: i64,
    ) ResponderReply {
        if (method != .GET and method != .HEAD) {
            return .{ .status = 404, .body = "" };
        }
        if (!std.mem.startsWith(u8, raw_path, http01_prefix)) {
            return .{ .status = 404, .body = "" };
        }
        const token = raw_path[http01_prefix.len..];
        if (token.len == 0 or std.mem.indexOfScalar(u8, token, '/') != null) {
            return .{ .status = 404, .body = "" };
        }
        const host_raw = host_header orelse return .{ .status = 404, .body = "" };
        var norm_buf: [domain_bytes_max]u8 = undefined;
        const norm_host = normalizeHost(host_raw, &norm_buf) orelse return .{ .status = 404, .body = "" };

        self.acquire();
        defer self.release();

        for (&self.entries) |*e| {
            if (!e.active) continue;
            if (!std.mem.eql(u8, e.token_buf[0..e.token_len], token)) continue;
            if (now_ns > e.deadline_ns) return .{ .status = 404, .body = "" };
            if (!std.mem.eql(u8, e.domain_buf[0..e.domain_len], norm_host)) return .{ .status = 404, .body = "" };
            return .{
                .status = 200,
                .body = if (method == .HEAD) "" else e.key_auth_buf[0..e.key_auth_len],
                .content_type = "text/plain",
                .cache_control = "no-store",
            };
        }
        return .{ .status = 404, .body = "" };
    }
};

// ============================================================================
// Tests: Full RFC 8555 Pebble-style transcript + badNonce + Retry-After + HTTP-01
// ============================================================================

test "Rfc8555Session completes full RFC 8555 transcript with JWS verification, badNonce retry, Retry-After, and Http01Responder" {
    const seed: [32]u8 = @splat(0x55);
    const acct = try jws.AccountKey.fromSeed(seed);
    const fake_csr_der = "DER-CSR-BYTES-FOR-EXAMPLE-COM";

    var sess = try Rfc8555Session.initMulti(
        &.{ "app.example.com", "example.com" },
        "https://ca.test/dir",
        acct,
        fake_csr_der,
        .http_01,
    );
    var responder = Http01Responder{};

    var body_scratch: [16 * 1024]u8 = undefined;
    var injected_bad_nonce = false;
    var order_poll_count: u32 = 0;
    var finalize_seen = false;
    var steps: u32 = 0;

    while (sess.state != .complete and sess.state != .failed and steps < 32) : (steps += 1) {
        if (sess.state == .waiting_challenge_ready) {
            try responder.install(
                sess.authzDomain(),
                sess.challengeToken(),
                sess.keyAuthorization(),
                1001,
                10_000,
            );
            // Verify HTTP-01 responder enforces Host, trailing dot, port, token collision, and expiry.
            const ok_get = responder.serve(.GET, "/.well-known/acme-challenge/tok-pebble-01", "APP.EXAMPLE.COM.:80", 5_000);
            try std.testing.expectEqual(@as(u16, 200), ok_get.status);
            try std.testing.expectEqualStrings(sess.keyAuthorization(), ok_get.body);
            try std.testing.expectEqualStrings("no-store", ok_get.cache_control.?);

            const ok_head = responder.serve(.HEAD, "/.well-known/acme-challenge/tok-pebble-01", "app.example.com", 5_000);
            try std.testing.expectEqual(@as(u16, 200), ok_head.status);
            try std.testing.expectEqualStrings("", ok_head.body);

            try std.testing.expectEqual(@as(u16, 404), responder.serve(.GET, "/.well-known/acme-challenge/tok-pebble-01", "other.example.com", 5_000).status);
            try std.testing.expectEqual(@as(u16, 404), responder.serve(.GET, "/.well-known/acme-challenge/tok-pebble-01", "app.example.com", 10_001).status);
            try std.testing.expectError(error.TokenCollision, responder.install("app.example.com", "tok-pebble-01", "other-ka", 1002, 10_000));
            try std.testing.expectError(error.InvalidInput, responder.install("app.example.com", "../bad", "other-ka", 1003, 10_000));

            sess.markChallengeLive();
            continue;
        }

        const req = sess.nextRequest(&body_scratch) orelse return error.TestUnexpectedResult;

        // Verify ES256 JWS signature on every POST request.
        if (req.method == .POST) {
            try std.testing.expectEqualStrings("application/jose+json", req.content_type.?);
            const ParsedJws = struct {
                protected: []const u8,
                payload: []const u8,
                signature: []const u8,
            };
            var mem: [8192]u8 = undefined;
            var fba = std.heap.FixedBufferAllocator.init(&mem);
            const pj = try std.json.parseFromSlice(ParsedJws, fba.allocator(), req.body, .{});
            defer pj.deinit();
            try acct.verifyFlattenedJws(pj.value.protected, pj.value.payload, pj.value.signature);
        }

        if (std.mem.eql(u8, req.url, "https://ca.test/dir")) {
            sess.onResponse(.{
                .status = 200,
                .body = "{\"newNonce\":\"https://ca.test/nonce\",\"newAccount\":\"https://ca.test/acct\",\"newOrder\":\"https://ca.test/order\"}",
            });
        } else if (std.mem.eql(u8, req.url, "https://ca.test/nonce")) {
            sess.onResponse(.{ .status = 200, .replay_nonce = "nonce-1" });
        } else if (std.mem.eql(u8, req.url, "https://ca.test/acct")) {
            sess.onResponse(.{
                .status = 201,
                .replay_nonce = "nonce-2",
                .location = "https://ca.test/acct/7",
                .body = "{\"status\":\"valid\"}",
            });
        } else if (std.mem.eql(u8, req.url, "https://ca.test/order")) {
            sess.onResponse(.{
                .status = 201,
                .replay_nonce = "nonce-3",
                .location = "https://ca.test/order/42",
                .body = "{\"status\":\"pending\",\"authorizations\":[\"https://ca.test/authz/98\",\"https://ca.test/authz/99\"],\"finalize\":\"https://ca.test/order/42/finalize\"}",
            });
        } else if (std.mem.eql(u8, req.url, "https://ca.test/authz/98")) {
            sess.onResponse(.{
                .status = 200,
                .replay_nonce = "nonce-3b",
                .body = "{\"status\":\"valid\",\"identifier\":{\"type\":\"dns\",\"value\":\"example.com\"},\"challenges\":[]}",
            });
        } else if (std.mem.eql(u8, req.url, "https://ca.test/authz/99")) {
            sess.onResponse(.{
                .status = 200,
                .replay_nonce = "nonce-4",
                .body = "{\"status\":\"pending\",\"identifier\":{\"type\":\"dns\",\"value\":\"app.example.com\"},\"challenges\":[{\"type\":\"ext-no-token\",\"url\":\"https://ca.test/ch/ext\"},{\"type\":\"dns-01\",\"url\":\"https://ca.test/ch/dns\",\"token\":\"tok-dns\"},{\"type\":\"http-01\",\"url\":\"https://ca.test/ch/http\",\"token\":\"tok-pebble-01\"}]}",
            });
        } else if (std.mem.eql(u8, req.url, "https://ca.test/ch/http")) {
            if (!injected_bad_nonce) {
                injected_bad_nonce = true;
                sess.onResponse(.{
                    .status = 400,
                    .replay_nonce = "nonce-5-fresh",
                    .body = "{\"type\":\"urn:ietf:params:acme:error:badNonce\",\"detail\":\"JWS has an invalid anti-replay nonce\"}",
                });
            } else {
                sess.onResponse(.{
                    .status = 200,
                    .replay_nonce = "nonce-6",
                    .retry_after = "3",
                    .body = "{\"status\":\"pending\"}",
                });
                try std.testing.expectEqual(@as(u32, 3), sess.retry_after_sec);
            }
        } else if (std.mem.eql(u8, req.url, "https://ca.test/order/42")) {
            order_poll_count += 1;
            if (!finalize_seen) {
                if (order_poll_count == 1) {
                    sess.onResponse(.{
                        .status = 200,
                        .replay_nonce = "nonce-7",
                        .retry_after = "Sun, 06 Nov 1994 08:49:37 GMT",
                        .now_epoch = 784111775,
                        .body = "{\"status\":\"pending\",\"finalize\":\"https://ca.test/order/42/finalize\"}",
                    });
                    try std.testing.expectEqual(@as(u32, 2), sess.retry_after_sec);
                    try std.testing.expectEqual(@as(?i64, 784111777), sess.retry_after_http_date_epoch);
                } else {
                    sess.onResponse(.{
                        .status = 200,
                        .replay_nonce = "nonce-8",
                        .body = "{\"status\":\"ready\",\"finalize\":\"https://ca.test/order/42/finalize\"}",
                    });
                }
            } else {
                sess.onResponse(.{
                    .status = 200,
                    .replay_nonce = "nonce-10",
                    .body = "{\"status\":\"valid\",\"certificate\":\"https://ca.test/cert/42\"}",
                });
            }
        } else if (std.mem.eql(u8, req.url, "https://ca.test/order/42/finalize")) {
            finalize_seen = true;
            sess.onResponse(.{
                .status = 200,
                .replay_nonce = "nonce-9",
                .retry_after = "1",
                .body = "{\"status\":\"processing\"}",
            });
        } else if (std.mem.eql(u8, req.url, "https://ca.test/cert/42")) {
            try std.testing.expectEqualStrings("application/pem-certificate-chain", req.accept.?);
            sess.onResponse(.{
                .status = 200,
                .replay_nonce = "nonce-11",
                .body = "-----BEGIN CERTIFICATE-----\nMAwwAgUAMAIFAAMCAAE=\n-----END CERTIFICATE-----\n",
            });
        } else {
            return error.TestUnexpectedResult;
        }
    }

    try std.testing.expectEqual(SessionState.complete, sess.state);
    try std.testing.expectEqual(FailureReason.none, sess.failure);
    try std.testing.expect(injected_bad_nonce);
    try std.testing.expectEqualStrings("https://ca.test/acct/7", sess.accountKid());
    try std.testing.expect(std.mem.startsWith(u8, sess.certificateChainPem(), "-----BEGIN CERTIFICATE-----"));
    try std.testing.expect(!isValidPemCertificateChain("-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n"));
    try std.testing.expectEqual(@as(u32, 1), responder.clearByOrder(1001));
    try std.testing.expectEqual(@as(u16, 404), responder.serve(.GET, "/.well-known/acme-challenge/tok-pebble-01", "app.example.com", 5_000).status);
}

test "Rfc8555Session recovers missing Replay-Nonce via HEAD newNonce and handles Retry-After: 0 and HTTP-date without now_epoch" {
    const seed: [32]u8 = @splat(0x77);
    const acct = try jws.AccountKey.fromSeed(seed);
    var sess = try Rfc8555Session.init(
        "recover.example.com",
        "https://ca.test/dir",
        acct,
        "DER-CSR",
        .http_01,
    );
    var scratch: [16 * 1024]u8 = undefined;

    _ = sess.nextRequest(&scratch).?;
    sess.onResponse(.{
        .status = 200,
        .body = "{\"newNonce\":\"https://ca.test/nonce\",\"newAccount\":\"https://ca.test/acct\",\"newOrder\":\"https://ca.test/order\"}",
    });
    _ = sess.nextRequest(&scratch).?;
    sess.onResponse(.{ .status = 200, .replay_nonce = "nonce-init" });

    // register_account POST succeeds without a Replay-Nonce header on the response.
    const acct_req = sess.nextRequest(&scratch).?;
    try std.testing.expectEqual(HttpMethod.POST, acct_req.method);
    sess.onResponse(.{
        .status = 201,
        .location = "https://ca.test/acct/1",
        .body = "{\"status\":\"valid\"}",
    });
    try std.testing.expectEqual(SessionState.create_order, sess.state);
    try std.testing.expectEqual(@as(u16, 0), sess.nonce_len);

    // Next request in create_order automatically issues HEAD newNonce instead of failing.
    const recover_req = sess.nextRequest(&scratch).?;
    try std.testing.expectEqual(HttpMethod.HEAD, recover_req.method);
    try std.testing.expectEqualStrings("https://ca.test/nonce", recover_req.url);
    sess.onResponse(.{ .status = 200, .replay_nonce = "nonce-recovered" });
    try std.testing.expectEqual(SessionState.create_order, sess.state);

    // create_order POST encounters 503 with Retry-After: 0 and then HTTP-date without now_epoch.
    const order_req1 = sess.nextRequest(&scratch).?;
    try std.testing.expectEqual(HttpMethod.POST, order_req1.method);
    sess.onResponse(.{
        .status = 503,
        .replay_nonce = "nonce-retry-0",
        .retry_after = "0",
        .body = "busy",
    });
    try std.testing.expectEqual(SessionState.create_order, sess.state);
    try std.testing.expectEqual(@as(u32, 0), sess.retry_after_sec);

    const order_req2 = sess.nextRequest(&scratch).?;
    try std.testing.expectEqual(HttpMethod.POST, order_req2.method);
    sess.onResponse(.{
        .status = 429,
        .replay_nonce = "nonce-retry-date",
        .retry_after = "Sun, 06 Nov 1994 08:49:37 GMT",
        .body = "rate limited",
    });
    try std.testing.expectEqual(SessionState.create_order, sess.state);
    try std.testing.expectEqual(@as(u32, 1), sess.retry_after_sec);
}

test "isValidPemCertificateChain rejects non-base64, trailing junk, and non-DER payloads" {
    const valid = "-----BEGIN CERTIFICATE-----\nMAwwAgUAMAIFAAMCAAE=\n-----END CERTIFICATE-----\n";
    try std.testing.expect(isValidPemCertificateChain(valid));
    try std.testing.expect(!isValidPemCertificateChain("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"));
    try std.testing.expect(!isValidPemCertificateChain("garbage\n" ++ valid));
    try std.testing.expect(!isValidPemCertificateChain(valid ++ "trailing-junk"));
    try std.testing.expect(!isValidPemCertificateChain("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"));
}

test "handleAuthz rejects terminal authz states, skips invalid challenges, and allows multiple authzs per identifier" {
    const key = try jws.AccountKey.fromSeed(@splat(0x44));
    const expired_cases = [_][]const u8{ "invalid", "expired", "deactivated", "revoked" };
    for (expired_cases) |st| {
        var sess = try Rfc8555Session.init("app.example.com", "https://ca.test/dir", key, "csr", .http_01);
        sess.state = .fetch_authz;
        sess.authz_count = 1;
        var body_buf: [256]u8 = undefined;
        const body = try std.fmt.bufPrint(&body_buf, "{{\"status\":\"{s}\",\"identifier\":{{\"type\":\"dns\",\"value\":\"app.example.com\"}},\"challenges\":[]}}", .{st});
        sess.onResponse(.{ .status = 200, .replay_nonce = "n-1", .body = body });
        try std.testing.expectEqual(SessionState.failed, sess.state);
        try std.testing.expectEqual(FailureReason.order_invalid, sess.failure);
        try std.testing.expectEqual(@as(u8, 0), sess.authorizedIdentifierCount());
    }

    {
        var sess = try Rfc8555Session.init("app.example.com", "https://ca.test/dir", key, "csr", .http_01);
        sess.state = .fetch_authz;
        sess.authz_count = 1;
        sess.onResponse(.{
            .status = 200,
            .replay_nonce = "n-2",
            .body = "{\"status\":\"pending\",\"identifier\":{\"type\":\"dns\",\"value\":\"app.example.com\"},\"challenges\":[{\"type\":\"http-01\",\"status\":\"invalid\",\"url\":\"https://ca.test/ch/bad\",\"token\":\"badtok12345\"},{\"type\":\"http-01\",\"status\":\"pending\",\"url\":\"https://ca.test/ch/good\",\"token\":\"goodtok12345\"}]}",
        });
        try std.testing.expectEqual(SessionState.waiting_challenge_ready, sess.state);
        try std.testing.expectEqualStrings("goodtok12345", sess.challengeToken());
    }

    {
        var sess = try Rfc8555Session.init("app.example.com", "https://ca.test/dir", key, "csr", .http_01);
        sess.state = .create_order;
        sess.onResponse(.{
            .status = 201,
            .replay_nonce = "n-3",
            .location = "https://ca.test/order/9",
            .body = "{\"status\":\"pending\",\"authorizations\":[\"https://ca.test/authz/9/0\",\"https://ca.test/authz/9/1\"],\"finalize\":\"https://ca.test/order/9/fin\"}",
        });
        try std.testing.expectEqual(SessionState.fetch_authz, sess.state);
        sess.onResponse(.{
            .status = 200,
            .replay_nonce = "n-4",
            .body = "{\"status\":\"valid\",\"identifier\":{\"type\":\"dns\",\"value\":\"app.example.com\"},\"challenges\":[]}",
        });
        try std.testing.expectEqual(SessionState.fetch_authz, sess.state);
        sess.onResponse(.{
            .status = 200,
            .replay_nonce = "n-5",
            .body = "{\"status\":\"valid\",\"identifier\":{\"type\":\"dns\",\"value\":\"app.example.com\"},\"challenges\":[]}",
        });
        try std.testing.expectEqual(SessionState.poll_order, sess.state);
        try std.testing.expectEqual(@as(u8, 1), sess.authorizedIdentifierCount());
    }
}
