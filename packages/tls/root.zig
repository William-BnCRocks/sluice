//! tls: Runtime-swappable CertStore, TrustStore, RevocationList, opaque Signer hook
//! (for HSM/TPM/KMS), and secret memory zeroing.

const std = @import("std");
const assert = std.debug.assert;

pub const revocations_max: u32 = 1024;
pub const hosts_max: u32 = 64;
pub const serial_bytes_max: usize = 20;

/// Strips leading zero octets from a positive big-endian RFC 5280 certificate serial number
/// (1..20 octets). Fails closed with `error.InvalidSerial` if empty, all-zero, or `> 20` octets.
pub fn normalizeSerialBytes(raw: []const u8) error{InvalidSerial}![]const u8 {
    var s = raw;
    while (s.len > 0 and s[0] == 0) {
        s = s[1..];
    }
    if (s.len == 0 or s.len > serial_bytes_max) return error.InvalidSerial;
    return s;
}

/// Encodes a non-zero `u64` serial into canonical big-endian bytes without leading zero octets.
pub fn encodeU64SerialBytes(serial: u64, out: *[8]u8) []const u8 {
    assert(serial > 0);
    std.mem.writeInt(u64, out, serial, .big);
    var start: usize = 0;
    while (start < 7 and out[start] == 0) : (start += 1) {}
    return out[start..8];
}

pub const ClientAuthMode = enum(u8) {
    none = 0,
    optional = 1,
    required = 2,
};

pub const PrivateKey = union(enum) {
    /// Raw DER bytes owned in RAM; wiped with secureZero on deinit.
    der_bytes: []u8,
    /// Opaque external signer (TPM / HSM / KMS) so keys never enter process RAM.
    opaque_signer: struct {
        ctx: *anyopaque,
        signFn: *const fn (ctx: *anyopaque, digest: []const u8, out_sig: []u8) anyerror!u32,
    },

    pub fn wipe(self: *PrivateKey) void {
        switch (self.*) {
            .der_bytes => |buf| std.crypto.secureZero(u8, buf),
            .opaque_signer => {},
        }
    }
};

pub const CertBundle = struct {
    leaf_der: []const u8,
    intermediates_der: []const []const u8,
    private_key: PrivateKey,
    not_after_epoch: i64,

    pub fn isExpired(self: *const CertBundle, now_epoch: i64) bool {
        return now_epoch >= self.not_after_epoch;
    }
};

pub const PeerCert = struct {
    subject_cn: []const u8,
    san_uri: []const u8, // e.g. "spiffe://myapp/worker-1"
    serial: u64,
    serial_bytes: [serial_bytes_max]u8 = @splat(0),
    serial_len: u8 = 0,
    /// Optional SHA-256 digest of the DER-encoded issuer distinguished name (`X509_get_issuer_name`).
    /// When present, issuer-scoped revocations in `RevocationList` must match this digest.
    issuer_sha256: ?[32]u8 = null,
    sha256: [32]u8,
    not_after_epoch: i64,

    pub fn isExpired(self: *const PeerCert, now_epoch: i64) bool {
        return now_epoch >= self.not_after_epoch;
    }

    pub fn canonicalSerialBytes(self: *const PeerCert, tmp: *[8]u8) []const u8 {
        if (self.serial_len > 0) {
            return normalizeSerialBytes(self.serial_bytes[0..self.serial_len]) catch &.{};
        }
        if (self.serial == 0) return &.{};
        return encodeU64SerialBytes(self.serial, tmp);
    }
};

/// Fixed-capacity mTLS revocation deny-list storing both canonical 1..20 byte RFC 5280
/// serial numbers and optional issuer DN SHA-256 digests so multi-CA trust stores never
/// collide on identical serial numbers across unrelated CAs.
pub const RevocationList = struct {
    serials: [revocations_max]u64 = @splat(0),
    serial_bytes: [revocations_max][serial_bytes_max]u8 = @splat(@splat(0)),
    serial_lens: [revocations_max]u8 = @splat(0),
    issuer_sha256s: [revocations_max][32]u8 = @splat(@splat(0)),
    has_issuer: [revocations_max]bool = @splat(false),
    count: u32 = 0,

    fn entryMatchesSerial(self: *const RevocationList, idx: usize, norm: []const u8, maybe_u64: ?u64) bool {
        const len = self.serial_lens[idx];
        if (len == 0) {
            if (maybe_u64) |v| {
                return self.serials[idx] != 0 and self.serials[idx] == v;
            }
            return false;
        }
        return len == norm.len and std.mem.eql(u8, self.serial_bytes[idx][0..len], norm);
    }

    fn entryMatchesIssuer(self: *const RevocationList, idx: usize, issuer_sha256: ?[32]u8) bool {
        if (!self.has_issuer[idx]) return true;
        // Fail closed when a caller omits issuer_sha256 against an issuer-scoped revocation.
        const actual = issuer_sha256 orelse return true;
        return std.crypto.timing_safe.eql([32]u8, self.issuer_sha256s[idx], actual);
    }

    fn hasExactEntry(self: *const RevocationList, norm: []const u8, issuer_sha256: ?[32]u8) bool {
        const maybe_u64: ?u64 = if (norm.len <= 8) blk: {
            var v: u64 = 0;
            for (norm) |b| v = (v << 8) | b;
            break :blk v;
        } else null;
        for (0..self.count) |i| {
            if (!self.entryMatchesSerial(i, norm, maybe_u64)) continue;
            if (!self.has_issuer[i]) return true; // wildcard entry already covers all issuers
            if (issuer_sha256) |iss| {
                if (std.crypto.timing_safe.eql([32]u8, self.issuer_sha256s[i], iss)) return true;
            }
        }
        return false;
    }

    pub fn revokeBytesForIssuer(
        self: *RevocationList,
        issuer_sha256: ?[32]u8,
        raw_serial: []const u8,
    ) error{ InvalidSerial, RevocationListFull }!void {
        const norm = try normalizeSerialBytes(raw_serial);
        if (self.hasExactEntry(norm, issuer_sha256)) return;
        if (issuer_sha256 == null) {
            const maybe_u64: ?u64 = if (norm.len <= 8) blk: {
                var v: u64 = 0;
                for (norm) |b| v = (v << 8) | b;
                break :blk v;
            } else null;
            var upgraded = false;
            var i: usize = 0;
            while (i < self.count) {
                if (self.entryMatchesSerial(i, norm, maybe_u64)) {
                    if (!upgraded) {
                        self.has_issuer[i] = false;
                        @memset(&self.issuer_sha256s[i], 0);
                        upgraded = true;
                        i += 1;
                    } else {
                        const last: usize = self.count - 1;
                        if (i != last) {
                            self.serials[i] = self.serials[last];
                            self.serial_bytes[i] = self.serial_bytes[last];
                            self.serial_lens[i] = self.serial_lens[last];
                            self.issuer_sha256s[i] = self.issuer_sha256s[last];
                            self.has_issuer[i] = self.has_issuer[last];
                        }
                        self.count -= 1;
                    }
                } else {
                    i += 1;
                }
            }
            if (upgraded) return;
        }
        if (self.count >= revocations_max) return error.RevocationListFull;
        const idx = self.count;
        @memset(&self.serial_bytes[idx], 0);
        @memcpy(self.serial_bytes[idx][0..norm.len], norm);
        self.serial_lens[idx] = @intCast(norm.len);
        if (issuer_sha256) |iss| {
            self.issuer_sha256s[idx] = iss;
            self.has_issuer[idx] = true;
        } else {
            @memset(&self.issuer_sha256s[idx], 0);
            self.has_issuer[idx] = false;
        }
        if (norm.len <= 8) {
            var v: u64 = 0;
            for (norm) |b| v = (v << 8) | b;
            self.serials[idx] = v;
        } else {
            var digest: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(norm, &digest, .{});
            const folded = std.mem.readInt(u64, digest[0..8], .big);
            self.serials[idx] = if (folded == 0) 1 else folded;
        }
        self.count += 1;
        assert(self.count <= revocations_max);
    }

    pub fn revokeForIssuer(
        self: *RevocationList,
        issuer_sha256: [32]u8,
        serial: u64,
    ) error{RevocationListFull}!void {
        assert(serial > 0);
        var buf: [8]u8 = undefined;
        const norm = encodeU64SerialBytes(serial, &buf);
        self.revokeBytesForIssuer(issuer_sha256, norm) catch |err| switch (err) {
            error.RevocationListFull => return error.RevocationListFull,
            error.InvalidSerial => unreachable,
        };
    }

    pub fn revokeBytes(self: *RevocationList, raw_serial: []const u8) error{ InvalidSerial, RevocationListFull }!void {
        return self.revokeBytesForIssuer(null, raw_serial);
    }

    pub fn isRevokedBytesForIssuer(
        self: *const RevocationList,
        issuer_sha256: ?[32]u8,
        raw_serial: []const u8,
    ) bool {
        assert(self.count <= revocations_max);
        const norm = normalizeSerialBytes(raw_serial) catch return false;
        const maybe_u64: ?u64 = if (norm.len <= 8) blk: {
            var v: u64 = 0;
            for (norm) |b| v = (v << 8) | b;
            break :blk v;
        } else null;
        for (0..self.count) |i| {
            if (self.entryMatchesSerial(i, norm, maybe_u64) and self.entryMatchesIssuer(i, issuer_sha256)) {
                return true;
            }
        }
        return false;
    }

    pub fn isRevokedBytes(self: *const RevocationList, raw_serial: []const u8) bool {
        return self.isRevokedBytesForIssuer(null, raw_serial);
    }

    pub fn revoke(self: *RevocationList, serial: u64) error{RevocationListFull}!void {
        assert(serial > 0);
        var buf: [8]u8 = undefined;
        const norm = encodeU64SerialBytes(serial, &buf);
        self.revokeBytesForIssuer(null, norm) catch |err| switch (err) {
            error.RevocationListFull => return error.RevocationListFull,
            error.InvalidSerial => unreachable,
        };
    }

    pub fn isRevokedForIssuer(self: *const RevocationList, issuer_sha256: ?[32]u8, serial: u64) bool {
        if (serial == 0) return false;
        var buf: [8]u8 = undefined;
        const norm = encodeU64SerialBytes(serial, &buf);
        if (self.isRevokedBytesForIssuer(issuer_sha256, norm)) return true;
        for (0..self.count) |i| {
            if (self.serial_lens[i] == 0 and self.serials[i] == serial and self.entryMatchesIssuer(i, issuer_sha256)) {
                return true;
            }
        }
        return false;
    }

    pub fn isRevoked(self: *const RevocationList, serial: u64) bool {
        return self.isRevokedForIssuer(null, serial);
    }

    pub fn isRevokedBytesWildcard(self: *const RevocationList, raw_serial: []const u8) bool {
        assert(self.count <= revocations_max);
        const norm = normalizeSerialBytes(raw_serial) catch return false;
        const maybe_u64: ?u64 = if (norm.len <= 8) blk: {
            var v: u64 = 0;
            for (norm) |b| v = (v << 8) | b;
            break :blk v;
        } else null;
        for (0..self.count) |i| {
            if (!self.has_issuer[i] and self.entryMatchesSerial(i, norm, maybe_u64)) {
                return true;
            }
        }
        return false;
    }

    /// Reports whether any entry, wildcard or issuer-scoped, holds `raw_serial`.
    /// A wildcard revocation of such a serial reuses that entry, so it never
    /// needs a free slot. Invalid serials hold no entry.
    pub fn hasSerialEntry(self: *const RevocationList, raw_serial: []const u8) bool {
        assert(self.count <= revocations_max);
        const norm = normalizeSerialBytes(raw_serial) catch return false;
        const maybe_u64: ?u64 = if (norm.len <= 8) blk: {
            var v: u64 = 0;
            for (norm) |b| v = (v << 8) | b;
            break :blk v;
        } else null;
        for (0..self.count) |i| {
            if (self.entryMatchesSerial(i, norm, maybe_u64)) return true;
        }
        return false;
    }

    pub fn isRevokedWildcard(self: *const RevocationList, serial: u64) bool {
        if (serial == 0) return false;
        var buf: [8]u8 = undefined;
        const norm = encodeU64SerialBytes(serial, &buf);
        if (self.isRevokedBytesWildcard(norm)) return true;
        for (0..self.count) |i| {
            if (!self.has_issuer[i] and self.serial_lens[i] == 0 and self.serials[i] == serial) {
                return true;
            }
        }
        return false;
    }

    pub fn isPeerRevoked(self: *const RevocationList, peer: *const PeerCert) bool {
        var tmp: [8]u8 = undefined;
        const norm = peer.canonicalSerialBytes(&tmp);
        // Verified X.509 peers carry their full serial. Their u64 field is a
        // hash for serials longer than eight bytes, not a second serial to match.
        if (peer.serial_len > 0) return self.isRevokedBytesForIssuer(peer.issuer_sha256, norm);
        return self.isRevokedForIssuer(peer.issuer_sha256, peer.serial);
    }

    /// Parses a `0x`/`0X`-prefixed 1..40 hex-digit RFC 5280 serial or an unprefixed decimal `u64` serial
    /// into canonical big-endian serial bytes in `out`. Unprefixed values never silently fall back to hex.
    pub fn parseSerialText(serial_str: []const u8, out: *[serial_bytes_max]u8) error{InvalidSerial}![]const u8 {
        if (serial_str.len == 0) return error.InvalidSerial;
        const has_hex_prefix = serial_str.len >= 2 and serial_str[0] == '0' and (serial_str[1] == 'x' or serial_str[1] == 'X');
        if (!has_hex_prefix) {
            // parseInt also takes a sign and digit separators; a serial is plain digits.
            for (serial_str) |ch| if (!std.ascii.isDigit(ch)) return error.InvalidSerial;
            const dec_val = std.fmt.parseInt(u64, serial_str, 10) catch return error.InvalidSerial;
            if (dec_val == 0) return error.InvalidSerial;
            var tmp8: [8]u8 = undefined;
            const s8 = encodeU64SerialBytes(dec_val, &tmp8);
            @memcpy(out[0..s8.len], s8);
            return out[0..s8.len];
        }
        const hex_raw = serial_str[2..];
        if (hex_raw.len == 0 or hex_raw.len > serial_bytes_max * 2) return error.InvalidSerial;
        for (hex_raw) |ch| {
            const is_hex = (ch >= '0' and ch <= '9') or (ch >= 'a' and ch <= 'f') or (ch >= 'A' and ch <= 'F');
            if (!is_hex) return error.InvalidSerial;
        }
        var padded_hex: [serial_bytes_max * 2]u8 = @splat('0');
        const start = padded_hex.len - hex_raw.len;
        @memcpy(padded_hex[start..], hex_raw);
        for (0..serial_bytes_max) |bi| {
            const hi = std.fmt.charToDigit(padded_hex[bi * 2], 16) catch return error.InvalidSerial;
            const lo = std.fmt.charToDigit(padded_hex[bi * 2 + 1], 16) catch return error.InvalidSerial;
            out[bi] = (hi << 4) | lo;
        }
        return normalizeSerialBytes(out[0..serial_bytes_max]);
    }
};

pub const HostTlsPolicy = struct {
    sni: []const u8,
    cert: std.atomic.Value(?*const CertBundle),
    client_auth: ClientAuthMode = .none,
    revocations: ?*const RevocationList = null,

    pub fn init(sni: []const u8, initial_cert: *const CertBundle, client_auth: ClientAuthMode) HostTlsPolicy {
        assert(sni.len > 0);
        return .{
            .sni = sni,
            .cert = std.atomic.Value(?*const CertBundle).init(initial_cert),
            .client_auth = client_auth,
        };
    }

    /// Zero-downtime atomic certificate rotation; returns previous bundle for safe retirement.
    pub fn rotateCert(self: *HostTlsPolicy, next_cert: *const CertBundle) ?*const CertBundle {
        return self.cert.swap(next_cert, .acq_rel);
    }

    pub fn activeCert(self: *const HostTlsPolicy) ?*const CertBundle {
        return self.cert.load(.acquire);
    }
};

test "HostTlsPolicy hot-swaps cert atomically and wipes retired key" {
    var key1 = [_]u8{ 0xAA, 0xBB, 0xCC, 0xDD };
    var key2 = [_]u8{ 0x11, 0x22, 0x33, 0x44 };

    var b1 = CertBundle{
        .leaf_der = "cert-v1",
        .intermediates_der = &.{},
        .private_key = .{ .der_bytes = &key1 },
        .not_after_epoch = 1000,
    };
    const b2 = CertBundle{
        .leaf_der = "cert-v2",
        .intermediates_der = &.{},
        .private_key = .{ .der_bytes = &key2 },
        .not_after_epoch = 2000,
    };

    var policy = HostTlsPolicy.init("example.com", &b1, .required);
    try std.testing.expectEqualStrings("cert-v1", policy.activeCert().?.leaf_der);

    const old = policy.rotateCert(&b2);
    try std.testing.expect(old == &b1);
    try std.testing.expectEqualStrings("cert-v2", policy.activeCert().?.leaf_der);

    b1.private_key.wipe();
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0, 0, 0, 0 }, &key1);
}

test "RevocationList blocks revoked serials" {
    var rev = RevocationList{};
    try rev.revoke(9901);
    try std.testing.expect(rev.isRevoked(9901));
    try std.testing.expect(!rev.isRevoked(9902));
}

test "RevocationList stores and matches full 16-byte RFC 5280 certificate serials without truncation" {
    var rev = RevocationList{};
    const s16_a = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10 };
    const s16_b = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x11 };
    var parsed_buf: [serial_bytes_max]u8 = undefined;
    const parsed = try RevocationList.parseSerialText("0x0102030405060708090a0b0c0d0e0f10", &parsed_buf);
    try rev.revokeBytes(parsed);
    try std.testing.expect(rev.isRevokedBytes(&s16_a));
    try std.testing.expect(!rev.isRevokedBytes(&s16_b));
}

test "RevocationList does not match a long peer serial through its u64 hash" {
    const raw = [_]u8{ 0x7f, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&raw, &digest, .{});
    const folded = std.mem.readInt(u64, digest[0..8], .big);
    const short_serial = if (folded == 0) @as(u64, 1) else folded;
    var serial_bytes: [serial_bytes_max]u8 = @splat(0);
    @memcpy(serial_bytes[0..raw.len], &raw);
    var peer: PeerCert = .{
        .subject_cn = "long-serial",
        .san_uri = "",
        .serial = short_serial,
        .serial_bytes = serial_bytes,
        .serial_len = raw.len,
        .sha256 = @splat(0),
        .not_after_epoch = 0,
    };
    var rev = RevocationList{};
    try rev.revoke(short_serial);
    try std.testing.expect(!rev.isPeerRevoked(&peer));
    peer.serial_len = 0;
    try std.testing.expect(rev.isPeerRevoked(&peer));
    peer.serial_len = raw.len;
    try rev.revokeBytes(&raw);
    try std.testing.expect(rev.isPeerRevoked(&peer));
}

test "RevocationList isRevokedBytes matches u64 revoke, direct serials field writes, and 16-byte serials" {
    var rev = RevocationList{};
    try rev.revoke(42);
    try std.testing.expect(rev.isRevoked(42));
    try std.testing.expect(rev.isRevokedBytes(&[_]u8{42}));
    try std.testing.expect(rev.isRevokedBytes(&[_]u8{ 0, 0, 42 }));

    // Legacy direct field assignment where serial_lens[idx] remains 0.
    rev.serials[rev.count] = 0x1234;
    rev.count += 1;
    try std.testing.expect(rev.isRevoked(0x1234));
    try std.testing.expect(rev.isRevokedBytes(&[_]u8{ 0x12, 0x34 }));

    // Full 16-byte RFC 5280 serial without 64-bit truncation collision.
    const s16_a = [_]u8{ 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80 };
    const s16_b = [_]u8{ 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x81 };
    try rev.revokeBytes(&s16_a);
    try std.testing.expect(rev.isRevokedBytes(&s16_a));
    try std.testing.expect(!rev.isRevokedBytes(&s16_b));
}

test "RevocationList hasSerialEntry finds wildcard, issuer-scoped and legacy entries" {
    var rev = RevocationList{};
    const s20: [serial_bytes_max]u8 = @splat(0x7f);
    try std.testing.expect(!rev.hasSerialEntry(&s20));
    try rev.revokeBytesForIssuer(@splat(0xAA), &s20);
    try std.testing.expect(rev.hasSerialEntry(&s20));
    try std.testing.expect(rev.hasSerialEntry(&([_]u8{ 0, 0 } ++ s20)));
    try rev.revoke(9);
    try std.testing.expect(rev.hasSerialEntry(&[_]u8{9}));
    rev.serials[rev.count] = 0x1234;
    rev.count += 1;
    try std.testing.expect(rev.hasSerialEntry(&[_]u8{ 0x12, 0x34 }));
    try std.testing.expect(!rev.hasSerialEntry(&[_]u8{ 0x12, 0x35 }));
    try std.testing.expect(!rev.hasSerialEntry(&[_]u8{ 0, 0 }));
    try std.testing.expect(!rev.hasSerialEntry(&([_]u8{0x01} ++ s20)));
}

test "RevocationList.parseSerialText accepts decimal u64 and 1..20 byte hex serials only" {
    var buf: [serial_bytes_max]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &[_]u8{0x01}, try RevocationList.parseSerialText("1", &buf));
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }, try RevocationList.parseSerialText("18446744073709551615", &buf));
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x02, 0xbc }, try RevocationList.parseSerialText("0x00000000000002BC", &buf));
    const nine = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09 };
    try std.testing.expectEqualSlices(u8, &nine, try RevocationList.parseSerialText("0x010203040506070809", &buf));
    const s20: [serial_bytes_max]u8 = @splat(0x7f);
    try std.testing.expectEqualSlices(u8, &s20, try RevocationList.parseSerialText("0x7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f", &buf));
    for ([_][]const u8{ "", "0", "00", "0x", "0x0", "0x0000000000000000000000000000000000000000", "0x10000000000000000000000000000000000000000", "18446744073709551616", "-1", "+1", "1_0", "1 ", "0xg1", "abc" }) |text| {
        try std.testing.expectError(error.InvalidSerial, RevocationList.parseSerialText(text, &buf));
    }
}

test "RevocationList scopes revocations by issuer_sha256 across multi-CA trust stores while preserving wildcard revocations" {
    var rev = RevocationList{};
    const ca_a: [32]u8 = @splat(0xAA);
    const ca_b: [32]u8 = @splat(0xBB);
    const shared_serial = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09 };

    try rev.revokeBytesForIssuer(ca_a, &shared_serial);
    try std.testing.expect(rev.isRevokedBytesForIssuer(ca_a, &shared_serial));
    try std.testing.expect(!rev.isRevokedBytesForIssuer(ca_b, &shared_serial));
    // Omitting issuer_sha256 fails closed against issuer-scoped revocations.
    try std.testing.expect(rev.isRevokedBytes(&shared_serial));

    const peer_a = PeerCert{
        .subject_cn = "svc-a",
        .san_uri = "spiffe://ca-a/svc",
        .serial = 777,
        .serial_bytes = blk: {
            var b: [serial_bytes_max]u8 = @splat(0);
            @memcpy(b[0..shared_serial.len], &shared_serial);
            break :blk b;
        },
        .serial_len = shared_serial.len,
        .issuer_sha256 = ca_a,
        .sha256 = @splat(0x11),
        .not_after_epoch = 2_000_000_000,
    };
    var peer_b = peer_a;
    peer_b.issuer_sha256 = ca_b;

    try std.testing.expect(rev.isPeerRevoked(&peer_a));
    try std.testing.expect(!rev.isPeerRevoked(&peer_b));

    // Wildcard revocation (issuer_sha256 = null) revokes across all issuers.
    try rev.revoke(9001);
    var peer_b_9001 = peer_b;
    peer_b_9001.serial = 9001;
    peer_b_9001.serial_len = 0;
    try std.testing.expect(rev.isPeerRevoked(&peer_b_9001));
}

test "RevocationList fails closed on null PeerCert issuer_sha256 and upgrades scoped entries to wildcard when full" {
    var rev = RevocationList{};
    const ca_a: [32]u8 = @splat(0x1A);
    const ca_b: [32]u8 = @splat(0x2B);

    try rev.revokeForIssuer(ca_a, 42);
    const default_peer = PeerCert{
        .subject_cn = "svc",
        .san_uri = "spiffe://svc",
        .serial = 42,
        .sha256 = @splat(0x33),
        .not_after_epoch = 2_000_000_000,
    };
    try std.testing.expect(rev.isPeerRevoked(&default_peer));
    try std.testing.expect(rev.isRevoked(42));
    try std.testing.expect(!rev.isRevokedForIssuer(ca_b, 42));

    // Fill all revocations_max slots with issuer-scoped entries, then broaden serial 42 to wildcard in place.
    var serial: u64 = 1000;
    while (rev.count < revocations_max) : (serial += 1) {
        try rev.revokeForIssuer(ca_a, serial);
    }
    try std.testing.expectEqual(revocations_max, rev.count);
    try rev.revoke(42);
    try std.testing.expectEqual(revocations_max, rev.count);
    try std.testing.expect(rev.isRevokedForIssuer(ca_a, 42));
    try std.testing.expect(rev.isRevokedForIssuer(ca_b, 42));
}
