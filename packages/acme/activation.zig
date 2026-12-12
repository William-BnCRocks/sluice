//! acme/activation: Fail-closed certificate, private key, chain, and SAN identity
//! validation before atomic publication into `acme.storage`.
//!
//! If any check fails (malformed PEM/DER, expired/not-yet-valid, private key
//! mismatch, missing requested dNSName SAN, CN-only certificate, CA-flagged leaf,
//! broken chain signature, or untrusted issuer), publication is refused and the
//! last known good active generation in `storage` stays untouched.

const std = @import("std");
const assert = std.debug.assert;
const certificate_policy = @import("certificate_policy");
const account_key = @import("account_key.zig");
const storage = @import("storage.zig");

const Sha256 = std.crypto.hash.sha2.Sha256;
const b64std = std.base64.standard;
const Path = certificate_policy.Path;
const Certificate = std.crypto.Certificate;

pub const chain_certs_max: usize = 8;
pub const cert_der_bytes_max: usize = 8 * 1024;
pub const trust_anchors_max: usize = 512;
pub const trust_anchors_pem_bytes_max: usize = 1024 * 1024;

const pem_begin = "-----BEGIN CERTIFICATE-----";
const pem_end = "-----END CERTIFICATE-----";

pub const ValidateOptions = struct {
    /// Optional PEM bundle of trusted CA certificates. When provided, the
    /// presented certificate chain must verify against one of these anchors
    /// at `now_epoch`.
    trust_anchors_pem: ?[]const u8 = null,
    /// A self-issued bootstrap leaf is never an ACME renewal.
    reject_self_issued: bool = false,
};

pub const ValidatedCert = struct {
    not_before_epoch: i64,
    not_after_epoch: i64,
    /// Earliest expiry on the verified peer path. Renewal jitter and the
    /// advertised leaf lifetime still use the leaf's own not_after_epoch.
    chain_not_after_epoch: i64 = std.math.maxInt(i64),
    chain_len: u8,
    leaf_sha256: [32]u8,

    pub fn publicationDeadline(self: ValidatedCert) i64 {
        return @min(self.not_after_epoch, self.chain_not_after_epoch);
    }
};

pub const Error = error{
    InvalidCertificate,
    InvalidPrivateKey,
    KeyMismatch,
    IdentityMismatch,
    CertificateExpired,
    CertificateNotYetValid,
    ChainVerificationFailed,
    UntrustedIssuer,
    MissingIdentifiers,
    TooManyCertificates,
    PayloadTooLarge,
};

const PemCertIterator = struct {
    rest: []const u8,

    fn nextDer(self: *PemCertIterator, dst: *[cert_der_bytes_max]u8) Error!?[]const u8 {
        const trimmed = std.mem.trimStart(u8, self.rest, " \t\r\n");
        if (trimmed.len == 0) {
            self.rest = trimmed;
            return null;
        }
        if (!std.mem.startsWith(u8, trimmed, pem_begin)) return error.InvalidCertificate;

        const after_begin = trimmed[pem_begin.len..];
        if (after_begin.len == 0 or (after_begin[0] != '\n' and after_begin[0] != '\r')) {
            return error.InvalidCertificate;
        }
        const end_idx = std.mem.indexOf(u8, after_begin, pem_end) orelse return error.InvalidCertificate;
        const body = after_begin[0..end_idx];
        const after_end = after_begin[end_idx + pem_end.len ..];
        if (after_end.len > 0 and after_end[0] != '\n' and after_end[0] != '\r' and after_end[0] != ' ' and after_end[0] != '\t') {
            return error.InvalidCertificate;
        }

        const der_len = try decodeBase64Strict(body, dst);
        if (der_len == 0) return error.InvalidCertificate;
        self.rest = after_end;
        return dst[0..der_len];
    }
};

fn decodeBase64Strict(body: []const u8, dst: []u8) Error!usize {
    var clean: [cert_der_bytes_max * 2]u8 = undefined;
    var clean_len: usize = 0;
    for (body) |ch| {
        if (ch == '\r' or ch == '\n' or ch == ' ' or ch == '\t') continue;
        if (clean_len >= clean.len) return error.PayloadTooLarge;
        clean[clean_len] = ch;
        clean_len += 1;
    }
    if (clean_len == 0 or (clean_len % 4) != 0) return error.InvalidCertificate;
    const decoded_len = b64std.Decoder.calcSizeForSlice(clean[0..clean_len]) catch return error.InvalidCertificate;
    if (decoded_len > dst.len) return error.PayloadTooLarge;
    b64std.Decoder.decode(dst[0..decoded_len], clean[0..clean_len]) catch return error.InvalidCertificate;
    return decoded_len;
}

fn readDerTlv(rest: *[]const u8) ?struct { tag: u8, value: []const u8 } {
    const bytes = rest.*;
    if (bytes.len < 2) return null;
    const tag = bytes[0];
    var pos: usize = 2;
    var len: usize = bytes[1];
    if (len >= 0x80) {
        const count = len & 0x7f;
        if (count == 0 or count > 3 or pos + count > bytes.len) return null;
        len = 0;
        for (bytes[pos..][0..count]) |b| len = (len << 8) | b;
        pos += count;
    }
    if (pos + len > bytes.len) return null;
    rest.* = bytes[pos + len ..];
    return .{ .tag = tag, .value = bytes[pos .. pos + len] };
}

fn isValidWildcardSuffix(suffix: []const u8) bool {
    if (suffix.len == 0 or suffix[0] == '.' or suffix[suffix.len - 1] == '.') return false;
    var labels: usize = 1;
    var label_len: usize = 0;
    for (suffix) |ch| {
        if (ch == '*') return false;
        if (ch == '.') {
            if (label_len == 0) return false;
            labels += 1;
            label_len = 0;
        } else {
            label_len += 1;
        }
    }
    return label_len > 0 and labels >= 2;
}

fn leafHasExactDnsSan(leaf: Certificate.Parsed, expected_dns: []const u8) bool {
    var san_rest = leaf.subjectAltName();
    if (san_rest.len == 0) return false;
    const seq = readDerTlv(&san_rest) orelse return false;
    if (seq.tag != 0x30 or san_rest.len != 0) return false;
    var entries = seq.value;
    while (entries.len > 0) {
        const entry = readDerTlv(&entries) orelse return false;
        if (entry.tag == 0x82 and std.ascii.eqlIgnoreCase(entry.value, expected_dns)) {
            return true;
        }
    }
    return false;
}

fn verifyIdentifierCoverage(leaf: Certificate.Parsed, id: []const u8) Error!void {
    if (id.len == 0 or id.len >= 256 or id[0] == '.' or id[id.len - 1] == '.') return error.IdentityMismatch;
    for (id) |ch| {
        if (ch == 0 or ch == '\r' or ch == '\n' or ch == ' ' or ch == '\t') return error.IdentityMismatch;
    }
    if (std.mem.startsWith(u8, id, "*.")) {
        const suffix = id[2..];
        if (!isValidWildcardSuffix(suffix)) return error.IdentityMismatch;
        if (!leafHasExactDnsSan(leaf, id)) return error.IdentityMismatch;
        return;
    }
    leaf.verifyHostName(id) catch return error.IdentityMismatch;
}

fn verifyAgainstAnchors(
    path: Path,
    subject: Certificate.Parsed,
    anchors_pem: []const u8,
    now_epoch: i64,
    der_scratch: *[cert_der_bytes_max]u8,
) Error!bool {
    if (anchors_pem.len == 0) return error.InvalidCertificate;
    if (anchors_pem.len > trust_anchors_pem_bytes_max) return error.PayloadTooLarge;
    var anchor_iter = PemCertIterator{ .rest = anchors_pem };
    var anchor_count: usize = 0;
    while (try anchor_iter.nextDer(der_scratch)) |anchor_der| {
        if (anchor_count >= trust_anchors_max) return error.TooManyCertificates;
        anchor_count += 1;
        if (path.verifyAnchor(anchor_der, subject, now_epoch)) {
            return true;
        } else |_| {}
    }
    if (anchor_count == 0) return error.InvalidCertificate;
    return false;
}

/// Validates a candidate certificate chain PEM, matching P-256 private key PEM,
/// requested DNS identifiers, validity window at `now_epoch`, intermediate chain
/// signatures, and optional trust anchor bundle before activation.
pub fn validateCertPair(
    cert_chain_pem: []const u8,
    key_pem: []const u8,
    expected_identifiers: []const []const u8,
    now_epoch: i64,
    opts: ValidateOptions,
) Error!ValidatedCert {
    if (expected_identifiers.len == 0) return error.MissingIdentifiers;
    if (cert_chain_pem.len == 0) return error.InvalidCertificate;
    if (cert_chain_pem.len > storage.pem_bytes_max) return error.PayloadTooLarge;
    if (key_pem.len == 0 or key_pem.len > storage.pem_bytes_max) return error.InvalidPrivateKey;

    var key = account_key.parsePem(key_pem) catch return error.InvalidPrivateKey;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&key));
    const expected_pub = key.kp.public_key.toUncompressedSec1();

    var der_slots: [2][cert_der_bytes_max]u8 = undefined;
    var active_slot: usize = 0;

    var iter = PemCertIterator{ .rest = cert_chain_pem };
    const leaf_der = (try iter.nextDer(&der_slots[active_slot])) orelse return error.InvalidCertificate;

    var path = Path.init(true, true);
    const leaf = path.peer(leaf_der, 0) catch return error.InvalidCertificate;
    if (now_epoch < 0 or @as(u64, @intCast(now_epoch)) < leaf.validity.not_before) return error.CertificateNotYetValid;
    if (@as(u64, @intCast(now_epoch)) > leaf.validity.not_after) return error.CertificateExpired;
    if (leaf.validity.not_before > std.math.maxInt(i64) or leaf.validity.not_after > std.math.maxInt(i64)) {
        return error.InvalidCertificate;
    }

    if (opts.reject_self_issued and std.mem.eql(u8, leaf.subject(), leaf.issuer())) return error.UntrustedIssuer;
    const leaf_pub = leaf.pubKey();
    if (leaf_pub.len != expected_pub.len or !std.crypto.timing_safe.eql([65]u8, leaf_pub[0..65].*, expected_pub)) {
        return error.KeyMismatch;
    }

    for (expected_identifiers) |id| {
        try verifyIdentifierCoverage(leaf, id);
    }

    var leaf_sha256: [32]u8 = undefined;
    Sha256.hash(leaf_der, &leaf_sha256, .{});
    const leaf_not_before: i64 = @intCast(leaf.validity.not_before);
    const leaf_not_after: i64 = @intCast(leaf.validity.not_after);
    var path_not_after = leaf.validity.not_after;

    var anchored = false;
    if (opts.trust_anchors_pem) |anchors_pem| {
        anchored = try verifyAgainstAnchors(path, leaf, anchors_pem, now_epoch, &der_slots[1 - active_slot]);
    }

    var prev = leaf;
    var chain_count: usize = 1;
    while (try iter.nextDer(&der_slots[1 - active_slot])) |issuer_der| {
        if (chain_count >= chain_certs_max) return error.TooManyCertificates;
        if (anchored) {
            Path.validateTrailingCa(issuer_der) catch return error.InvalidCertificate;
            chain_count += 1;
            continue;
        }
        const issuer = path.peer(issuer_der, chain_count) catch return error.InvalidCertificate;
        if (@as(u64, @intCast(now_epoch)) < issuer.validity.not_before) return error.CertificateNotYetValid;
        if (@as(u64, @intCast(now_epoch)) > issuer.validity.not_after) return error.CertificateExpired;
        prev.verify(issuer, now_epoch) catch return error.ChainVerificationFailed;
        path_not_after = @min(path_not_after, issuer.validity.not_after);
        prev = issuer;
        active_slot = 1 - active_slot;
        chain_count += 1;

        if (opts.trust_anchors_pem) |anchors_pem| {
            anchored = try verifyAgainstAnchors(path, prev, anchors_pem, now_epoch, &der_slots[1 - active_slot]);
        }
    }

    if (opts.trust_anchors_pem != null and !anchored) {
        return error.UntrustedIssuer;
    }

    return .{
        .not_before_epoch = leaf_not_before,
        .not_after_epoch = leaf_not_after,
        .chain_not_after_epoch = @intCast(path_not_after),
        .chain_len = @intCast(chain_count),
        .leaf_sha256 = leaf_sha256,
    };
}

/// Validates a candidate certificate chain and private key against `expected_identifiers`
/// and `now_epoch`, then atomically publishes the pair to `dir` via `storage.saveCertPairAtomic`.
/// If validation fails, `dir` is not modified and the last known good generation stays active.
pub fn publishValidatedCertPair(
    io: std.Io,
    dir: std.Io.Dir,
    cert_chain_pem: []const u8,
    key_pem: []const u8,
    expected_identifiers: []const []const u8,
    now_epoch: i64,
    opts: ValidateOptions,
) !ValidatedCert {
    const validated = try validateCertPair(cert_chain_pem, key_pem, expected_identifiers, now_epoch, opts);
    try storage.saveCertPairAtomic(io, dir, cert_chain_pem, key_pem);
    return validated;
}

// ---------------------------------------------------------------------------
// Local pure-Zig X.509 v3 P-256 test fixtures & rollback verification tests.

const TestEcdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;

const DerBuf = struct {
    buf: [4096]u8 = undefined,
    len: usize = 0,

    fn append(self: *DerBuf, bytes: []const u8) void {
        assert(self.len + bytes.len <= self.buf.len);
        @memcpy(self.buf[self.len..][0..bytes.len], bytes);
        self.len += bytes.len;
    }

    fn appendByte(self: *DerBuf, b: u8) void {
        self.append(&.{b});
    }

    fn appendTlv(self: *DerBuf, tag: u8, value: []const u8) void {
        self.appendByte(tag);
        if (value.len < 0x80) {
            self.appendByte(@intCast(value.len));
        } else if (value.len <= 0xFF) {
            self.append(&.{ 0x81, @intCast(value.len) });
        } else {
            self.append(&.{ 0x82, @intCast(value.len >> 8), @intCast(value.len & 0xFF) });
        }
        self.append(value);
    }

    fn slice(self: *const DerBuf) []const u8 {
        return self.buf[0..self.len];
    }
};

fn derNameCn(cn: []const u8, out: *DerBuf) void {
    var oid_cn: DerBuf = .{};
    oid_cn.appendTlv(0x06, &.{ 0x55, 0x04, 0x03 });
    oid_cn.appendTlv(0x0C, cn);
    var atv: DerBuf = .{};
    atv.appendTlv(0x30, oid_cn.slice());
    var rdn: DerBuf = .{};
    rdn.appendTlv(0x31, atv.slice());
    out.appendTlv(0x30, rdn.slice());
}

fn derSpkiP256(pub_sec1: [65]u8, out: *DerBuf) void {
    var alg: DerBuf = .{};
    alg.appendTlv(0x06, &.{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 }); // id-ecPublicKey
    alg.appendTlv(0x06, &.{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 }); // prime256v1
    var body: DerBuf = .{};
    body.appendTlv(0x30, alg.slice());
    var bits: [66]u8 = undefined;
    bits[0] = 0x00;
    @memcpy(bits[1..66], &pub_sec1);
    body.appendTlv(0x03, &bits);
    out.appendTlv(0x30, body.slice());
}

fn derSigAlgEcdsaSha256(out: *DerBuf) void {
    var alg: DerBuf = .{};
    alg.appendTlv(0x06, &.{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 }); // ecdsa-with-SHA256
    out.appendTlv(0x30, alg.slice());
}

fn derExt(oid_bytes: []const u8, critical: bool, value_der: []const u8, out: *DerBuf) void {
    var body: DerBuf = .{};
    body.appendTlv(0x06, oid_bytes);
    if (critical) body.appendTlv(0x01, &.{0xFF});
    body.appendTlv(0x04, value_der);
    out.appendTlv(0x30, body.slice());
}

const TestCertSpec = struct {
    serial: u8,
    subject_cn: []const u8,
    issuer_cn: []const u8,
    not_before_utc: []const u8,
    not_after_utc: []const u8,
    is_ca: bool,
    path_len: ?u8 = null,
    dns_sans: []const []const u8 = &.{},
};

fn buildSignedTestCertPem(
    spec: TestCertSpec,
    subject_kp: TestEcdsa.KeyPair,
    issuer_kp: TestEcdsa.KeyPair,
    out_pem: []u8,
) ![]const u8 {
    var tbs_body: DerBuf = .{};
    var ver: DerBuf = .{};
    ver.appendTlv(0x02, &.{0x02});
    tbs_body.appendTlv(0xA0, ver.slice());
    tbs_body.appendTlv(0x02, &.{spec.serial});
    derSigAlgEcdsaSha256(&tbs_body);
    derNameCn(spec.issuer_cn, &tbs_body);
    var val: DerBuf = .{};
    val.appendTlv(0x17, spec.not_before_utc);
    val.appendTlv(0x17, spec.not_after_utc);
    tbs_body.appendTlv(0x30, val.slice());
    derNameCn(spec.subject_cn, &tbs_body);
    derSpkiP256(subject_kp.public_key.toUncompressedSec1(), &tbs_body);

    var exts_seq: DerBuf = .{};
    var bc: DerBuf = .{};
    if (spec.is_ca) {
        var bc_inner: DerBuf = .{};
        bc_inner.appendTlv(0x01, &.{0xFF});
        if (spec.path_len) |pl| bc_inner.appendTlv(0x02, &.{pl});
        bc.appendTlv(0x30, bc_inner.slice());
    } else {
        bc.appendTlv(0x30, &.{});
    }
    derExt(&.{ 0x55, 0x1D, 0x13 }, true, bc.slice(), &exts_seq);

    var ku: DerBuf = .{};
    if (spec.is_ca) {
        ku.appendTlv(0x03, &.{ 0x01, 0x06 });
    } else {
        ku.appendTlv(0x03, &.{ 0x07, 0x80 });
    }
    derExt(&.{ 0x55, 0x1D, 0x0F }, true, ku.slice(), &exts_seq);

    if (spec.dns_sans.len > 0) {
        var san_entries: DerBuf = .{};
        for (spec.dns_sans) |dns| {
            san_entries.appendTlv(0x82, dns);
        }
        var san_seq: DerBuf = .{};
        san_seq.appendTlv(0x30, san_entries.slice());
        derExt(&.{ 0x55, 0x1D, 0x11 }, false, san_seq.slice(), &exts_seq);
    }

    var exts_wrap: DerBuf = .{};
    exts_wrap.appendTlv(0x30, exts_seq.slice());
    tbs_body.appendTlv(0xA3, exts_wrap.slice());

    var tbs_der: DerBuf = .{};
    tbs_der.appendTlv(0x30, tbs_body.slice());

    const sig = try issuer_kp.sign(tbs_der.slice(), null);
    var sig_der_buf: [TestEcdsa.Signature.der_encoded_length_max]u8 = undefined;
    const sig_der = sig.toDer(&sig_der_buf);

    var cert_body: DerBuf = .{};
    cert_body.append(tbs_der.slice());
    derSigAlgEcdsaSha256(&cert_body);
    var sig_bits: [TestEcdsa.Signature.der_encoded_length_max + 1]u8 = undefined;
    sig_bits[0] = 0x00;
    @memcpy(sig_bits[1..][0..sig_der.len], sig_der);
    cert_body.appendTlv(0x03, sig_bits[0 .. sig_der.len + 1]);

    var cert_der: DerBuf = .{};
    cert_der.appendTlv(0x30, cert_body.slice());

    var b64_buf: [8192]u8 = undefined;
    const b64 = b64std.Encoder.encode(&b64_buf, cert_der.slice());
    return std.fmt.bufPrint(out_pem, "{s}\n{s}\n{s}\n", .{ pem_begin, b64, pem_end });
}

test "publishValidatedCertPair verifies cert, key, SANs, chain, and anchor and preserves last good generation on failure" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const jws = @import("jws.zig");
    const ca_key = try jws.AccountKey.fromSeed(@splat(0x11));
    const inter_key = try jws.AccountKey.fromSeed(@splat(0x15));
    const other_ca_key = try jws.AccountKey.fromSeed(@splat(0x22));
    const leaf_key_v1 = try jws.AccountKey.fromSeed(@splat(0x33));
    const leaf_key_v2 = try jws.AccountKey.fromSeed(@splat(0x44));

    const now_valid: i64 = 1_798_761_600; // 2027-01-01T00:00:00Z
    const now_expired: i64 = 1_861_920_000; // 2029-01-01T00:00:00Z
    const now_early: i64 = 1_735_689_600; // 2025-01-01T00:00:00Z

    var ca_pem_buf: [4096]u8 = undefined;
    const ca_pem = try buildSignedTestCertPem(.{
        .serial = 1,
        .subject_cn = "Test Root CA",
        .issuer_cn = "Test Root CA",
        .not_before_utc = "260101000000Z",
        .not_after_utc = "280101000000Z",
        .is_ca = true,
    }, ca_key.kp, ca_key.kp, &ca_pem_buf);

    var inter_pem_buf: [4096]u8 = undefined;
    const inter_pem = try buildSignedTestCertPem(.{
        .serial = 10,
        .subject_cn = "Test Intermediate CA",
        .issuer_cn = "Test Root CA",
        .not_before_utc = "260101000000Z",
        .not_after_utc = "270102000000Z",
        .is_ca = true,
        .path_len = 0,
    }, inter_key.kp, ca_key.kp, &inter_pem_buf);

    var leaf_v1_pem_buf: [4096]u8 = undefined;
    const leaf_v1_pem = try buildSignedTestCertPem(.{
        .serial = 2,
        .subject_cn = "api.example.test",
        .issuer_cn = "Test Intermediate CA",
        .not_before_utc = "260101000000Z",
        .not_after_utc = "280101000000Z",
        .is_ca = false,
        .dns_sans = &.{ "api.example.test", "*.edge.example.test" },
    }, leaf_key_v1.kp, inter_key.kp, &leaf_v1_pem_buf);

    var fullchain_v1_buf: [8192]u8 = undefined;
    const fullchain_v1 = try std.fmt.bufPrint(&fullchain_v1_buf, "{s}{s}", .{ leaf_v1_pem, inter_pem });

    var key_v1_pem_buf: [512]u8 = undefined;
    const key_v1_pem = try account_key.encodeSec1Pem(&leaf_key_v1, &key_v1_pem_buf);
    var key_v2_pem_buf: [512]u8 = undefined;
    const key_v2_pem = try account_key.encodeSec1Pem(&leaf_key_v2, &key_v2_pem_buf);

    // 1. Publish generation 1 (valid 2-cert chain + matching key + matching SANs + trusted anchor).
    const v1 = try publishValidatedCertPair(
        io,
        tmp.dir,
        fullchain_v1,
        key_v1_pem,
        &.{ "api.example.test", "*.edge.example.test" },
        now_valid,
        .{ .trust_anchors_pem = ca_pem },
    );
    try std.testing.expectEqual(@as(u8, 2), v1.chain_len);
    // The intermediate expires one day after now_valid, well before the leaf.
    try std.testing.expectEqual(now_valid + 86400, v1.publicationDeadline());
    try std.testing.expectEqual(@as(i64, 1_830_297_600), v1.not_after_epoch);
    const unpinned = try validateCertPair(fullchain_v1, key_v1_pem, &.{"api.example.test"}, now_valid, .{});
    try std.testing.expectEqual(v1.publicationDeadline(), unpinned.publicationDeadline());

    // 1b. Pinned non-self-signed intermediate CA (pathLen=0) included in both chain and trust anchors succeeds.
    _ = try validateCertPair(
        fullchain_v1,
        key_v1_pem,
        &.{"api.example.test"},
        now_valid,
        .{ .trust_anchors_pem = inter_pem },
    );

    // 1b2. Corrupt trailing certificate block after an already-matched anchor is rejected fail-closed.
    var corrupt_trail_buf: [8192]u8 = undefined;
    const corrupt_trail = try std.fmt.bufPrint(
        &corrupt_trail_buf,
        "{s}{s}\nAAAA\n{s}\n",
        .{ leaf_v1_pem, pem_begin, pem_end },
    );
    try std.testing.expectError(
        error.InvalidCertificate,
        publishValidatedCertPair(io, tmp.dir, corrupt_trail, key_v1_pem, &.{"api.example.test"}, now_valid, .{ .trust_anchors_pem = inter_pem }),
    );

    // 1c. Larger trust anchor bundle (> 8 certs) finds matching anchor at entry 10.
    var other_ca_pem_buf: [4096]u8 = undefined;
    const other_ca_pem = try buildSignedTestCertPem(.{
        .serial = 20,
        .subject_cn = "Other CA",
        .issuer_cn = "Other CA",
        .not_before_utc = "260101000000Z",
        .not_after_utc = "280101000000Z",
        .is_ca = true,
    }, other_ca_key.kp, other_ca_key.kp, &other_ca_pem_buf);
    var large_bundle_buf: [32 * 1024]u8 = undefined;
    var bundle_len: usize = 0;
    for (0..9) |_| {
        @memcpy(large_bundle_buf[bundle_len..][0..other_ca_pem.len], other_ca_pem);
        bundle_len += other_ca_pem.len;
    }
    @memcpy(large_bundle_buf[bundle_len..][0..ca_pem.len], ca_pem);
    bundle_len += ca_pem.len;
    _ = try validateCertPair(
        fullchain_v1,
        key_v1_pem,
        &.{"api.example.test"},
        now_valid,
        .{ .trust_anchors_pem = large_bundle_buf[0..bundle_len] },
    );

    var loaded_cert: [storage.pem_bytes_max]u8 = undefined;
    var loaded_key: [storage.pem_bytes_max]u8 = undefined;
    const active_v1 = try storage.loadCertPair(io, tmp.dir, &loaded_cert, &loaded_key);
    try std.testing.expectEqualStrings(fullchain_v1, loaded_cert[0..active_v1.cert_len]);
    try std.testing.expectEqualStrings(key_v1_pem, loaded_key[0..active_v1.key_len]);

    // 2. Mismatched private key fails closed.
    try std.testing.expectError(
        error.KeyMismatch,
        publishValidatedCertPair(io, tmp.dir, fullchain_v1, key_v2_pem, &.{"api.example.test"}, now_valid, .{ .trust_anchors_pem = ca_pem }),
    );

    // 3. Missing requested SAN and non-wildcard SANs when wildcard requested fail closed.
    try std.testing.expectError(
        error.IdentityMismatch,
        publishValidatedCertPair(io, tmp.dir, fullchain_v1, key_v1_pem, &.{ "api.example.test", "other.example.test" }, now_valid, .{ .trust_anchors_pem = ca_pem }),
    );
    var non_wild_buf: [4096]u8 = undefined;
    const non_wild_pem = try buildSignedTestCertPem(.{
        .serial = 11,
        .subject_cn = "a.edge.example.test",
        .issuer_cn = "Test Root CA",
        .not_before_utc = "260101000000Z",
        .not_after_utc = "280101000000Z",
        .is_ca = false,
        .dns_sans = &.{ "a.edge.example.test", "b.edge.example.test", "a.com", "b.com" },
    }, leaf_key_v2.kp, ca_key.kp, &non_wild_buf);
    try std.testing.expectError(
        error.IdentityMismatch,
        validateCertPair(non_wild_pem, key_v2_pem, &.{"*.edge.example.test"}, now_valid, .{ .trust_anchors_pem = ca_pem }),
    );
    try std.testing.expectError(
        error.IdentityMismatch,
        validateCertPair(non_wild_pem, key_v2_pem, &.{"*.com"}, now_valid, .{ .trust_anchors_pem = ca_pem }),
    );

    // 4. Expired and not-yet-valid checks fail closed.
    try std.testing.expectError(
        error.CertificateExpired,
        publishValidatedCertPair(io, tmp.dir, fullchain_v1, key_v1_pem, &.{"api.example.test"}, now_expired, .{ .trust_anchors_pem = ca_pem }),
    );
    try std.testing.expectError(
        error.CertificateNotYetValid,
        publishValidatedCertPair(io, tmp.dir, fullchain_v1, key_v1_pem, &.{"api.example.test"}, now_early, .{ .trust_anchors_pem = ca_pem }),
    );

    // 5. CN-only cert (no SAN) and CA-flagged leaf are rejected fail-closed.
    var cn_only_pem_buf: [4096]u8 = undefined;
    const cn_only_pem = try buildSignedTestCertPem(.{
        .serial = 3,
        .subject_cn = "api.example.test",
        .issuer_cn = "Test Root CA",
        .not_before_utc = "260101000000Z",
        .not_after_utc = "280101000000Z",
        .is_ca = false,
        .dns_sans = &.{},
    }, leaf_key_v2.kp, ca_key.kp, &cn_only_pem_buf);
    try std.testing.expectError(
        error.InvalidCertificate,
        publishValidatedCertPair(io, tmp.dir, cn_only_pem, key_v2_pem, &.{"api.example.test"}, now_valid, .{ .trust_anchors_pem = ca_pem }),
    );

    var ca_leaf_pem_buf: [4096]u8 = undefined;
    const ca_leaf_pem = try buildSignedTestCertPem(.{
        .serial = 6,
        .subject_cn = "api.example.test",
        .issuer_cn = "Test Root CA",
        .not_before_utc = "260101000000Z",
        .not_after_utc = "280101000000Z",
        .is_ca = true,
        .dns_sans = &.{"api.example.test"},
    }, leaf_key_v2.kp, ca_key.kp, &ca_leaf_pem_buf);
    try std.testing.expectError(
        error.InvalidCertificate,
        publishValidatedCertPair(io, tmp.dir, ca_leaf_pem, key_v2_pem, &.{"api.example.test"}, now_valid, .{ .trust_anchors_pem = ca_pem }),
    );

    // 6. Broken intermediate signature (leaf signed by other_ca, paired with valid intermediate).
    var bad_link_leaf_buf: [4096]u8 = undefined;
    const bad_link_leaf = try buildSignedTestCertPem(.{
        .serial = 7,
        .subject_cn = "api.example.test",
        .issuer_cn = "Test Intermediate CA",
        .not_before_utc = "260101000000Z",
        .not_after_utc = "280101000000Z",
        .is_ca = false,
        .dns_sans = &.{"api.example.test"},
    }, leaf_key_v2.kp, other_ca_key.kp, &bad_link_leaf_buf);
    var broken_chain_buf: [8192]u8 = undefined;
    const broken_chain = try std.fmt.bufPrint(&broken_chain_buf, "{s}{s}", .{ bad_link_leaf, inter_pem });
    try std.testing.expectError(
        error.ChainVerificationFailed,
        publishValidatedCertPair(io, tmp.dir, broken_chain, key_v2_pem, &.{"api.example.test"}, now_valid, .{ .trust_anchors_pem = ca_pem }),
    );

    // 7. Untrusted issuer (signed by another CA) is rejected fail-closed.
    var untrusted_pem_buf: [4096]u8 = undefined;
    const untrusted_pem = try buildSignedTestCertPem(.{
        .serial = 4,
        .subject_cn = "api.example.test",
        .issuer_cn = "Other CA",
        .not_before_utc = "260101000000Z",
        .not_after_utc = "280101000000Z",
        .is_ca = false,
        .dns_sans = &.{"api.example.test"},
    }, leaf_key_v2.kp, other_ca_key.kp, &untrusted_pem_buf);
    try std.testing.expectError(
        error.UntrustedIssuer,
        publishValidatedCertPair(io, tmp.dir, untrusted_pem, key_v2_pem, &.{"api.example.test"}, now_valid, .{ .trust_anchors_pem = ca_pem }),
    );

    // Verify last known good generation (v1) is STILL active and byte-identical after all failures.
    const still_v1 = try storage.loadCertPair(io, tmp.dir, &loaded_cert, &loaded_key);
    try std.testing.expectEqualStrings(fullchain_v1, loaded_cert[0..still_v1.cert_len]);
    try std.testing.expectEqualStrings(key_v1_pem, loaded_key[0..still_v1.key_len]);

    // 8. Valid renewal cert (v2) advances active generation cleanly.
    var leaf_v2_pem_buf: [4096]u8 = undefined;
    const leaf_v2_pem = try buildSignedTestCertPem(.{
        .serial = 5,
        .subject_cn = "api.example.test",
        .issuer_cn = "Test Root CA",
        .not_before_utc = "260101000000Z",
        .not_after_utc = "280101000000Z",
        .is_ca = false,
        .dns_sans = &.{"api.example.test"},
    }, leaf_key_v2.kp, ca_key.kp, &leaf_v2_pem_buf);
    const v2 = try publishValidatedCertPair(
        io,
        tmp.dir,
        leaf_v2_pem,
        key_v2_pem,
        &.{"api.example.test"},
        now_valid,
        .{ .trust_anchors_pem = ca_pem },
    );
    try std.testing.expect(!std.mem.eql(u8, &v1.leaf_sha256, &v2.leaf_sha256));

    const active_v2 = try storage.loadCertPair(io, tmp.dir, &loaded_cert, &loaded_key);
    try std.testing.expectEqualStrings(leaf_v2_pem, loaded_cert[0..active_v2.cert_len]);
    try std.testing.expectEqualStrings(key_v2_pem, loaded_key[0..active_v2.key_len]);
}
