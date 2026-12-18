//! Real X.509 v3 parent-CA certificate chain builder, PEM codec, SPKI/cert
//! SHA-256 pinning, reusable in-process LoopbackMtlsHarness, & mTLS verifier
//! backed by AWS-LC.

const std = @import("std");
const assert = std.debug.assert;
const build_options = @import("build_options");

pub const c = if (build_options.enable_tls) @import("pki_c") else struct {};

pub const LeafUsage = enum(u8) {
    server_auth,
    client_auth,
    both,
};

pub const KeyCertPair = if (build_options.enable_tls) struct {
    pkey: *c.EVP_PKEY,
    cert: *c.X509,

    pub fn deinit(self: *KeyCertPair) void {
        c.X509_free(self.cert);
        c.EVP_PKEY_free(self.pkey);
    }
} else struct {};

fn addExt(cert: *c.X509, issuer: *c.X509, nid: c_int, value: [*:0]const u8) !void {
    var ctx: c.X509V3_CTX = undefined;
    c.X509V3_set_nconf(&ctx, null);
    c.X509V3_set_ctx(&ctx, issuer, cert, null, null, 0);
    const ext = c.X509V3_EXT_conf_nid(null, &ctx, nid, value) orelse return error.ExtBuildFailed;
    defer c.X509_EXTENSION_free(ext);
    if (c.X509_add_ext(cert, ext, -1) != 1) return error.ExtAddFailed;
}

fn setCommonName(cert: *c.X509, cn: [*:0]const u8) !void {
    const subj = c.X509_get_subject_name(cert) orelse return error.SubjectFailed;
    if (c.X509_NAME_add_entry_by_txt(subj, "CN", c.MBSTRING_ASC, cn, -1, -1, 0) != 1) {
        return error.SubjectFailed;
    }
}

fn generateEcP256Key() !*c.EVP_PKEY {
    const ec = c.EC_KEY_new_by_curve_name(c.NID_X9_62_prime256v1) orelse return error.KeyGenFailed;
    if (c.EC_KEY_generate_key(ec) != 1) {
        c.EC_KEY_free(ec);
        return error.KeyGenFailed;
    }
    const pkey = c.EVP_PKEY_new() orelse {
        c.EC_KEY_free(ec);
        return error.KeyGenFailed;
    };
    errdefer c.EVP_PKEY_free(pkey);
    if (c.EVP_PKEY_assign_EC_KEY(pkey, ec) != 1) {
        c.EC_KEY_free(ec);
        return error.KeyGenFailed;
    }
    return pkey;
}

/// Generates a Root CA (parent == null) or Intermediate CA (parent != null).
pub fn generateCa(
    cn: [*:0]const u8,
    parent: ?*const KeyCertPair,
    serial: c_long,
    ttl_seconds: c_long,
) !KeyCertPair {
    return generateCaWithKeyUsage(cn, parent, serial, ttl_seconds, "critical,keyCertSign,cRLSign");
}

fn generateCaWithKeyUsage(
    cn: [*:0]const u8,
    parent: ?*const KeyCertPair,
    serial: c_long,
    ttl_seconds: c_long,
    key_usage: [*:0]const u8,
) !KeyCertPair {
    if (!build_options.enable_tls) return error.CryptoDisabled;
    assert(serial > 0);
    assert(ttl_seconds > 0);

    const pkey = try generateEcP256Key();
    errdefer c.EVP_PKEY_free(pkey);

    const cert = c.X509_new() orelse return error.CertGenFailed;
    errdefer c.X509_free(cert);

    if (c.X509_set_version(cert, 2) != 1) return error.CertGenFailed;
    if (c.ASN1_INTEGER_set(c.X509_get_serialNumber(cert), serial) != 1) return error.CertGenFailed;
    _ = c.X509_gmtime_adj(c.X509_getm_notBefore(cert), -60);
    _ = c.X509_gmtime_adj(c.X509_getm_notAfter(cert), ttl_seconds);
    if (c.X509_set_pubkey(cert, pkey) != 1) return error.CertGenFailed;
    try setCommonName(cert, cn);

    const issuer_cert = if (parent) |p| p.cert else cert;
    const signer_key = if (parent) |p| p.pkey else pkey;
    if (c.X509_set_issuer_name(cert, c.X509_get_subject_name(issuer_cert)) != 1) return error.CertGenFailed;

    const bc: [*:0]const u8 = if (parent == null) "critical,CA:TRUE" else "critical,CA:TRUE,pathlen:0";
    try addExt(cert, issuer_cert, c.NID_basic_constraints, bc);
    try addExt(cert, issuer_cert, c.NID_key_usage, key_usage);
    try addExt(cert, issuer_cert, c.NID_subject_key_identifier, "hash");

    if (c.X509_sign(cert, signer_key, c.EVP_sha256()) == 0) return error.CertSignFailed;
    return .{ .pkey = pkey, .cert = cert };
}

/// Issues an X.509 v3 leaf certificate signed by `issuer` (or self-signed if `issuer == null`).
pub fn issueLeaf(
    issuer: ?*const KeyCertPair,
    cn: [*:0]const u8,
    san: [*:0]const u8,
    usage: LeafUsage,
    serial: c_long,
    ttl_seconds: c_long,
) !KeyCertPair {
    if (!build_options.enable_tls) return error.CryptoDisabled;
    assert(serial > 0);
    assert(ttl_seconds > 0);

    const pkey = try generateEcP256Key();
    errdefer c.EVP_PKEY_free(pkey);

    const cert = c.X509_new() orelse return error.CertGenFailed;
    errdefer c.X509_free(cert);

    if (c.X509_set_version(cert, 2) != 1) return error.CertGenFailed;
    if (c.ASN1_INTEGER_set(c.X509_get_serialNumber(cert), serial) != 1) return error.CertGenFailed;
    _ = c.X509_gmtime_adj(c.X509_getm_notBefore(cert), -60);
    _ = c.X509_gmtime_adj(c.X509_getm_notAfter(cert), ttl_seconds);
    if (c.X509_set_pubkey(cert, pkey) != 1) return error.CertGenFailed;
    try setCommonName(cert, cn);

    const issuer_cert = if (issuer) |p| p.cert else cert;
    const signer_key = if (issuer) |p| p.pkey else pkey;
    if (c.X509_set_issuer_name(cert, c.X509_get_subject_name(issuer_cert)) != 1) return error.CertGenFailed;

    try addExt(cert, issuer_cert, c.NID_basic_constraints, "critical,CA:FALSE");
    try addExt(cert, issuer_cert, c.NID_key_usage, "critical,digitalSignature");
    const eku: [*:0]const u8 = switch (usage) {
        .server_auth => "serverAuth",
        .client_auth => "clientAuth",
        .both => "serverAuth,clientAuth",
    };
    try addExt(cert, issuer_cert, c.NID_ext_key_usage, eku);
    try addExt(cert, issuer_cert, c.NID_subject_alt_name, san);

    if (c.X509_sign(cert, signer_key, c.EVP_sha256()) == 0) return error.CertSignFailed;
    return .{ .pkey = pkey, .cert = cert };
}

fn computeX509NameSha256(name: *const c.X509_NAME) error{IssuerEncodeFailed}![32]u8 {
    var digest: [32]u8 = undefined;
    var md_len: c_uint = 0;
    if (c.X509_NAME_digest(name, c.EVP_sha256(), &digest, &md_len) != 1 or md_len != 32) {
        return error.IssuerEncodeFailed;
    }
    return digest;
}

/// Computes the SHA-256 digest over the DER-encoded issuer distinguished name (`X509_get_issuer_name`)
/// of a leaf/issued certificate `cert_raw`. Pass an issuing CA certificate to `computeSubjectSha256`
/// to compute the matching issuer digest for `RevocationList.revokeForIssuer`.
pub fn computeIssuerSha256(cert_raw: *anyopaque) error{ CryptoDisabled, IssuerEncodeFailed }![32]u8 {
    if (!build_options.enable_tls) return error.CryptoDisabled;
    const cert: *c.X509 = @ptrCast(@alignCast(cert_raw));
    const issuer_name = c.X509_get_issuer_name(cert) orelse return error.IssuerEncodeFailed;
    return computeX509NameSha256(issuer_name);
}

/// Computes the SHA-256 digest over the DER-encoded subject distinguished name (`X509_get_subject_name`)
/// of an issuing CA certificate (root or intermediate) `ca_cert_raw`. The returned digest matches
/// `computeIssuerSha256(leaf)` for every leaf certificate issued by that CA.
pub fn computeSubjectSha256(ca_cert_raw: *anyopaque) error{ CryptoDisabled, IssuerEncodeFailed }![32]u8 {
    if (!build_options.enable_tls) return error.CryptoDisabled;
    const cert: *c.X509 = @ptrCast(@alignCast(ca_cert_raw));
    const subject_name = c.X509_get_subject_name(cert) orelse return error.IssuerEncodeFailed;
    return computeX509NameSha256(subject_name);
}

/// Computes the SHA-256 digest over the full DER-encoded X.509 certificate.
pub fn computeCertSha256(cert_raw: *anyopaque) ![32]u8 {
    if (!build_options.enable_tls) return error.CryptoDisabled;
    const cert: *c.X509 = @ptrCast(@alignCast(cert_raw));
    var digest: [32]u8 = undefined;
    var digest_len: c_uint = 0;
    if (c.X509_digest(cert, c.EVP_sha256(), &digest, &digest_len) != 1 or digest_len != digest.len)
        return error.CertEncodeFailed;
    return digest;
}

/// Computes the SHA-256 digest over the DER-encoded SubjectPublicKeyInfo (SPKI) of `cert`.
pub fn computeSpkiSha256(cert_raw: *anyopaque) ![32]u8 {
    if (!build_options.enable_tls) return error.CryptoDisabled;
    const cert: *c.X509 = @ptrCast(@alignCast(cert_raw));
    const pkey = c.X509_get_pubkey(cert) orelse return error.SpkiExtractFailed;
    defer c.EVP_PKEY_free(pkey);
    var der_buf: [2048]u8 = undefined;
    const len_i = c.i2d_PUBKEY(pkey, null);
    if (len_i <= 0 or @as(usize, @intCast(len_i)) > der_buf.len) return error.SpkiEncodeFailed;
    var ptr: [*c]u8 = &der_buf;
    const written = c.i2d_PUBKEY(pkey, &ptr);
    if (written != len_i) return error.SpkiEncodeFailed;
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(der_buf[0..@intCast(len_i)], &digest, .{});
    return digest;
}

/// Constant-time SPKI SHA-256 pin check against `cert`.
pub fn verifySpkiPin(cert_raw: *anyopaque, expected_sha256: [32]u8) !bool {
    const actual = try computeSpkiSha256(cert_raw);
    return std.crypto.timing_safe.eql([32]u8, actual, expected_sha256);
}

/// Constant-time full-certificate SHA-256 pin check against `cert`.
pub fn verifyCertPin(cert_raw: *anyopaque, expected_sha256: [32]u8) !bool {
    const actual = try computeCertSha256(cert_raw);
    return std.crypto.timing_safe.eql([32]u8, actual, expected_sha256);
}

/// Extracts a 64-bit certificate serial identifier from an `X509` pointer.
/// Supports both `<= 64-bit` positive integers directly and standard 9–20 byte
/// positive RFC 5280 serial numbers (folded deterministically via SHA-256 into a
/// non-zero `u64`). Fails closed with `error.InvalidSerial` if the serial is
/// missing, zero, negative, or exceeds 20 octets.
pub fn extractCertSerial(cert_raw: *anyopaque) error{ CryptoDisabled, InvalidSerial }!u64 {
    const raw_serial = try extractCertSerialBytes(cert_raw);
    const raw = raw_serial.slice();
    if (raw.len <= 8) {
        var val: u64 = 0;
        for (raw) |b| val = (val << 8) | b;
        return val;
    }
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(raw, &digest, .{});
    const folded = std.mem.readInt(u64, digest[0..8], .big);
    return if (folded == 0) 1 else folded;
}

/// Alias for `extractCertSerial` supporting 1..20 byte positive RFC 5280 certificate serials.
pub fn extractCertSerialForPeer(cert_raw: *anyopaque) error{ CryptoDisabled, InvalidSerial }!u64 {
    return extractCertSerial(cert_raw);
}

pub const RawCertSerial = struct {
    bytes: [20]u8 = @splat(0),
    len: u8 = 0,

    pub fn slice(self: *const RawCertSerial) []const u8 {
        return self.bytes[0..self.len];
    }
};

/// Extracts the canonical positive big-endian RFC 5280 certificate serial bytes (1..20 octets,
/// stripped of leading zero octets) from an `X509` pointer. Fails closed with `error.InvalidSerial`
/// if missing, zero, negative, or longer than 20 octets.
pub fn extractCertSerialBytes(cert_raw: *anyopaque) error{ CryptoDisabled, InvalidSerial }!RawCertSerial {
    if (!build_options.enable_tls) return error.CryptoDisabled;
    const cert: *c.X509 = @ptrCast(@alignCast(cert_raw));
    const asn1_serial = c.X509_get_serialNumber(cert) orelse return error.InvalidSerial;
    if (asn1_serial.*.type == c.V_ASN1_NEG_INTEGER) return error.InvalidSerial;
    const data_ptr = c.ASN1_STRING_get0_data(@ptrCast(asn1_serial)) orelse return error.InvalidSerial;
    const len_i = c.ASN1_STRING_length(@ptrCast(asn1_serial));
    if (len_i <= 0) return error.InvalidSerial;
    var raw = data_ptr[0..@intCast(len_i)];
    while (raw.len > 0 and raw[0] == 0) {
        raw = raw[1..];
    }
    if (raw.len == 0 or raw.len > 20) return error.InvalidSerial;
    var out = RawCertSerial{ .len = @intCast(raw.len) };
    @memcpy(out.bytes[0..raw.len], raw);
    return out;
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

/// Extracts the certificate's `notAfter` timestamp as Unix epoch seconds (RFC 5280 UTCTime / GeneralizedTime).
pub fn extractCertNotAfterEpoch(cert_raw: *anyopaque) error{ CryptoDisabled, InvalidTime }!i64 {
    if (!build_options.enable_tls) return error.CryptoDisabled;
    const cert: *c.X509 = @ptrCast(@alignCast(cert_raw));
    const asn1_t = c.X509_getm_notAfter(cert) orelse return error.InvalidTime;
    const data_ptr = c.ASN1_STRING_get0_data(@ptrCast(asn1_t)) orelse return error.InvalidTime;
    const data_len_i = c.ASN1_STRING_length(@ptrCast(asn1_t));
    if (data_len_i <= 0) return error.InvalidTime;
    const raw = data_ptr[0..@intCast(data_len_i)];
    if (raw[raw.len - 1] != 'Z') return error.InvalidTime;

    var year: i64 = 0;
    var rest: []const u8 = "";
    if (raw.len == 13) {
        const yy = parseTwoDigits(raw[0..2]) orelse return error.InvalidTime;
        year = if (yy >= 50) 1900 + @as(i64, yy) else 2000 + @as(i64, yy);
        rest = raw[2..12];
    } else if (raw.len == 15) {
        const c_hi = parseTwoDigits(raw[0..2]) orelse return error.InvalidTime;
        const c_lo = parseTwoDigits(raw[2..4]) orelse return error.InvalidTime;
        year = @as(i64, c_hi) * 100 + @as(i64, c_lo);
        rest = raw[4..14];
    } else {
        return error.InvalidTime;
    }

    const month = parseTwoDigits(rest[0..2]) orelse return error.InvalidTime;
    const day = parseTwoDigits(rest[2..4]) orelse return error.InvalidTime;
    const hour = parseTwoDigits(rest[4..6]) orelse return error.InvalidTime;
    const min = parseTwoDigits(rest[6..8]) orelse return error.InvalidTime;
    const sec = parseTwoDigits(rest[8..10]) orelse return error.InvalidTime;
    return civilToEpochSeconds(year, month, day, hour, min, sec) orelse error.InvalidTime;
}

/// Reusable in-process Root -> Intermediate -> Server Leaf + Client Leaf mTLS test harness.
/// Eliminates shelling out to `openssl` in downstream integration tests.
pub const LoopbackMtlsHarness = struct {
    root_ca: KeyCertPair,
    inter_ca: KeyCertPair,
    server_leaf: KeyCertPair,
    client_leaf: KeyCertPair,
    server_spki_sha256: [32]u8,
    client_spki_sha256: [32]u8,

    pub fn init(
        server_cn: [*:0]const u8,
        server_san: [*:0]const u8,
        client_cn: [*:0]const u8,
        client_san: [*:0]const u8,
    ) !LoopbackMtlsHarness {
        if (!build_options.enable_tls) return error.CryptoDisabled;
        var root_ca = try generateCa("Sluice Loopback Root CA", null, 1, 86400);
        errdefer root_ca.deinit();

        var inter_ca = try generateCa("Sluice Loopback Intermediate CA", &root_ca, 2, 43200);
        errdefer inter_ca.deinit();

        var server_leaf = try issueLeaf(&inter_ca, server_cn, server_san, .server_auth, 100, 3600);
        errdefer server_leaf.deinit();

        var client_leaf = try issueLeaf(&inter_ca, client_cn, client_san, .client_auth, 200, 3600);
        errdefer client_leaf.deinit();

        return .{
            .root_ca = root_ca,
            .inter_ca = inter_ca,
            .server_leaf = server_leaf,
            .client_leaf = client_leaf,
            .server_spki_sha256 = try computeSpkiSha256(server_leaf.cert),
            .client_spki_sha256 = try computeSpkiSha256(client_leaf.cert),
        };
    }

    pub fn deinit(self: *LoopbackMtlsHarness) void {
        if (!build_options.enable_tls) return;
        self.client_leaf.deinit();
        self.server_leaf.deinit();
        self.inter_ca.deinit();
        self.root_ca.deinit();
    }

    /// Installs `[server_leaf, inter_ca]` and `root_ca` trust anchor into `ssl_ctx_raw`.
    pub fn configureServerSslCtx(self: *const LoopbackMtlsHarness, ssl_ctx_raw: *anyopaque, require_client_cert: bool) !void {
        if (!build_options.enable_tls) return error.CryptoDisabled;
        const srv_ctx: *c.SSL_CTX = @ptrCast(@alignCast(ssl_ctx_raw));
        if (c.SSL_CTX_use_certificate(srv_ctx, self.server_leaf.cert) != 1) return error.CertLoadFailed;
        if (c.SSL_CTX_use_PrivateKey(srv_ctx, self.server_leaf.pkey) != 1) return error.KeyLoadFailed;
        _ = c.X509_up_ref(self.inter_ca.cert);
        if (c.SSL_CTX_add_extra_chain_cert(srv_ctx, self.inter_ca.cert) != 1) {
            c.X509_free(self.inter_ca.cert);
            return error.CertLoadFailed;
        }
        const store = c.SSL_CTX_get_cert_store(srv_ctx) orelse return error.StoreInitFailed;
        if (c.X509_STORE_add_cert(store, self.root_ca.cert) != 1) return error.CaLoadFailed;
        if (require_client_cert) {
            c.SSL_CTX_set_verify(srv_ctx, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
        }
    }

    /// Installs `root_ca` trust anchor and optional `[client_leaf, inter_ca]` into `ssl_ctx_raw`.
    pub fn configureClientSslCtx(self: *const LoopbackMtlsHarness, ssl_ctx_raw: *anyopaque, present_client_cert: bool) !void {
        if (!build_options.enable_tls) return error.CryptoDisabled;
        const cli_ctx: *c.SSL_CTX = @ptrCast(@alignCast(ssl_ctx_raw));
        const store = c.SSL_CTX_get_cert_store(cli_ctx) orelse return error.StoreInitFailed;
        if (c.X509_STORE_add_cert(store, self.root_ca.cert) != 1) return error.CaLoadFailed;
        c.SSL_CTX_set_verify(cli_ctx, c.SSL_VERIFY_PEER, null);
        if (present_client_cert) {
            if (c.SSL_CTX_use_certificate(cli_ctx, self.client_leaf.cert) != 1) return error.CertLoadFailed;
            if (c.SSL_CTX_use_PrivateKey(cli_ctx, self.client_leaf.pkey) != 1) return error.KeyLoadFailed;
            _ = c.X509_up_ref(self.inter_ca.cert);
            if (c.SSL_CTX_add_extra_chain_cert(cli_ctx, self.inter_ca.cert) != 1) {
                c.X509_free(self.inter_ca.cert);
                return error.CertLoadFailed;
            }
        }
    }
};

/// Serializes an X.509 certificate to PEM into a caller-owned buffer.
pub fn exportCertPem(cert: *c.X509, out: []u8) ![]const u8 {
    if (!build_options.enable_tls) return error.CryptoDisabled;
    const bio = c.BIO_new(c.BIO_s_mem()) orelse return error.BioInitFailed;
    defer _ = c.BIO_free(bio);
    if (c.PEM_write_bio_X509(bio, cert) != 1) return error.PemEncodeFailed;
    const pending = c.BIO_ctrl_pending(bio);
    if (pending == 0) return error.PemEncodeFailed;
    if (pending > out.len or pending > std.math.maxInt(c_int)) return error.BufferTooSmall;
    const n = c.BIO_read(bio, out.ptr, @intCast(pending));
    if (n <= 0 or @as(usize, @intCast(n)) != pending) return error.PemEncodeFailed;
    return out[0..pending];
}

/// Serializes an EVP_PKEY private key to PKCS#8 PEM into a caller-owned buffer.
pub fn exportKeyPem(pkey: *c.EVP_PKEY, out: []u8) ![]const u8 {
    if (!build_options.enable_tls) return error.CryptoDisabled;
    const bio = c.BIO_new(c.BIO_s_mem()) orelse return error.BioInitFailed;
    defer _ = c.BIO_free(bio);
    if (c.PEM_write_bio_PrivateKey(bio, pkey, null, null, 0, null, null) != 1) return error.PemEncodeFailed;
    const pending = c.BIO_ctrl_pending(bio);
    if (pending == 0) return error.PemEncodeFailed;
    if (pending > out.len or pending > std.math.maxInt(c_int)) return error.BufferTooSmall;
    errdefer std.crypto.secureZero(u8, out[0..pending]);
    const n = c.BIO_read(bio, out.ptr, @intCast(pending));
    if (n <= 0 or @as(usize, @intCast(n)) != pending) return error.PemEncodeFailed;
    return out[0..pending];
}

/// Password callback passed to every PEM read. It never prompts or reads a
/// terminal and refuses every encrypted block. It returns -1 rather than an
/// empty password, so a key encrypted with an empty password is refused too.
fn refusePemPassword(buf: [*c]u8, size: c_int, rwflag: c_int, userdata: ?*anyopaque) callconv(.c) c_int {
    _ = buf;
    _ = size;
    _ = rwflag;
    _ = userdata;
    return -1;
}

/// Wraps caller-owned PEM bytes in a read-only memory BIO. AWS-LC parses PEM
/// with `int` lengths, so input longer than `maxInt(c_int)` is refused first.
fn memBio(pem: []const u8) error{ PemTooLarge, BioInitFailed }!*c.BIO {
    const len = std.math.cast(c_int, pem.len) orelse return error.PemTooLarge;
    return c.BIO_new_mem_buf(pem.ptr, len) orelse error.BioInitFailed;
}

/// True when the last PEM read stopped because no further block begins,
/// rather than at a block it could not decode or decrypt.
fn pemReadReachedEnd() bool {
    const err = c.ERR_peek_last_error();
    return (err >> 24) == c.ERR_LIB_PEM and (err & 0xfff) == c.PEM_R_NO_START_LINE;
}

// The existing PEM APIs accept additional input such as OpenSSL EC parameters
// or bag attributes surrounding the first key. Password input is disabled.
fn readPrivateKey(pem: []const u8) error{ KeyLoadFailed, PemTooLarge, BioInitFailed }!*c.EVP_PKEY {
    const bio = try memBio(pem);
    defer _ = c.BIO_free(bio);
    return c.PEM_read_bio_PrivateKey(bio, null, refusePemPassword, null) orelse error.KeyLoadFailed;
}

/// Parses a PEM certificate and an unencrypted PEM private key into a pair.
pub fn importPem(cert_pem: []const u8, key_pem: []const u8) !KeyCertPair {
    if (!build_options.enable_tls) return error.CryptoDisabled;
    c.ERR_clear_error();
    defer c.ERR_clear_error();
    const cbio = try memBio(cert_pem);
    defer _ = c.BIO_free(cbio);
    const cert = c.PEM_read_bio_X509(cbio, null, refusePemPassword, null) orelse return error.PemDecodeFailed;
    errdefer c.X509_free(cert);

    const pkey = readPrivateKey(key_pem) catch |err| switch (err) {
        error.KeyLoadFailed => return error.PemDecodeFailed,
        else => |e| return e,
    };
    return .{ .pkey = pkey, .cert = cert };
}

/// Loads optional CA PEM, certificate chain PEM, and private key PEM from disk
/// via Zig `std.Io` + AWS-LC memory BIOs (with `secureZero` wiping on key RAM).
/// Encrypted blocks are refused without prompting, and a certificate block
/// that does not decode is reported instead of ending the bundle early. The
/// key file must hold one unencrypted private key block.
pub fn loadPemFilesIntoSslCtx(
    io: std.Io,
    ssl_ctx_raw: *anyopaque,
    cacert_path: ?[]const u8,
    cert_path: ?[]const u8,
    key_path: ?[]const u8,
) !void {
    if (!build_options.enable_tls) return error.CryptoDisabled;
    const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(ssl_ctx_raw));
    const cwd = std.Io.Dir.cwd();
    c.ERR_clear_error();
    defer c.ERR_clear_error();

    if (cacert_path) |path| {
        var buf: [16384]u8 = @splat(0);
        const pem = try cwd.readFile(io, path, &buf);
        const bio = try memBio(pem);
        defer _ = c.BIO_free(bio);
        const store = c.SSL_CTX_get_cert_store(ssl_ctx) orelse return error.StoreInitFailed;
        var loaded: usize = 0;
        while (c.PEM_read_bio_X509(bio, null, refusePemPassword, null)) |ca_cert| {
            defer c.X509_free(ca_cert);
            if (c.X509_STORE_add_cert(store, ca_cert) != 1) return error.CaLoadFailed;
            loaded += 1;
        }
        if (loaded == 0 or !pemReadReachedEnd()) return error.CaLoadFailed;
        c.ERR_clear_error();
    }

    if (cert_path) |path| {
        var buf: [16384]u8 = @splat(0);
        const pem = try cwd.readFile(io, path, &buf);
        const bio = try memBio(pem);
        defer _ = c.BIO_free(bio);
        const leaf = c.PEM_read_bio_X509(bio, null, refusePemPassword, null) orelse return error.CertLoadFailed;
        defer c.X509_free(leaf);
        if (c.SSL_CTX_use_certificate(ssl_ctx, leaf) != 1) return error.CertLoadFailed;
        while (c.PEM_read_bio_X509(bio, null, refusePemPassword, null)) |extra| {
            if (c.SSL_CTX_add_extra_chain_cert(ssl_ctx, extra) != 1) {
                c.X509_free(extra);
                return error.CertLoadFailed;
            }
        }
        if (!pemReadReachedEnd()) return error.CertLoadFailed;
        c.ERR_clear_error();
    }

    if (key_path) |path| {
        var buf: [16384]u8 = @splat(0);
        defer std.crypto.secureZero(u8, &buf);
        const pem = try cwd.readFile(io, path, &buf);
        const pkey = try readPrivateKey(pem);
        defer c.EVP_PKEY_free(pkey);
        if (c.SSL_CTX_use_PrivateKey(ssl_ctx, pkey) != 1) return error.KeyLoadFailed;
    }
}

/// A server identity prepared by `initMtlsServerIdentity`, owned by the caller.
pub const MtlsServerIdentity = struct {
    /// Holds the leaf, issuers, key and client trust store. Install it with
    /// `copyServerCredentials`.
    ctx: *anyopaque,
    /// SHA-256 of the DER leaf certificate.
    leaf_sha256: [32]u8,
    /// SHA-256 over the DER encodings of the client trust anchors, concatenated
    /// in file order. For a single anchor this is that certificate's SHA-256.
    client_ca_sha256: [32]u8,

    pub fn deinit(self: *MtlsServerIdentity) void {
        deinitServerIdentity(self.ctx);
        self.* = undefined;
    }
};

/// Prepares a server identity from operator-provisioned mutual TLS PEM bytes:
/// at least one client trust anchor, a server leaf followed by any issuers, and
/// a private key matching that leaf. `ca_pem` and `chain_pem` must consist of
/// complete `CERTIFICATE` blocks separated only by whitespace, and every block
/// must decode. A partial, malformed or trailing block after the first is
/// reported, not treated as the end of the bundle. `key_pem` must be exactly one
/// unencrypted `PRIVATE KEY`, `EC PRIVATE KEY` or `RSA PRIVATE KEY` block with
/// only whitespace around it. Each block must decode to exactly one DER
/// SEQUENCE with no bytes after it. Encrypted blocks are refused without
/// prompting.
///
/// At `now_epoch` every certificate must be within its validity period. Each
/// client trust anchor must be a CA certificate. Every anchor, including an
/// intermediate, ends a client chain, so a listed intermediate trusts clients
/// issued under it but not its own issuer or sibling CAs. The leaf may stand
/// alone; each certificate after it must be a CA that issued the one before it,
/// by name, key identifier, key usage and signature. The server chain need not
/// lead to the client trust anchors, and its root need not be present.
///
/// Release the result with `MtlsServerIdentity.deinit`. The PEM bytes are not
/// retained.
pub fn initMtlsServerIdentity(ca_pem: []const u8, chain_pem: []const u8, key_pem: []const u8, now_epoch: i64) !MtlsServerIdentity {
    const prepared = try prepareServerIdentity(ca_pem, chain_pem, key_pem, now_epoch);
    return .{ .ctx = prepared.ctx, .leaf_sha256 = prepared.leaf_sha256, .client_ca_sha256 = prepared.client_ca_sha256 };
}

/// A server identity prepared by `initServerIdentity`, owned by the caller.
pub const ServerIdentity = struct {
    /// Holds the leaf, issuers and key. Install it with `copyServerCredentials`.
    ctx: *anyopaque,
    /// SHA-256 of the DER leaf certificate.
    leaf_sha256: [32]u8,

    pub fn deinit(self: *ServerIdentity) void {
        deinitServerIdentity(self.ctx);
        self.* = undefined;
    }
};

/// Prepares a server identity without client authentication from a server
/// leaf followed by any issuers and the leaf's private key, under the same
/// strict PEM, validity, purpose and chain rules as `initMtlsServerIdentity`.
/// The resulting context requests no client certificate. The PEM bytes are not
/// retained.
pub fn initServerIdentity(chain_pem: []const u8, key_pem: []const u8, now_epoch: i64) !ServerIdentity {
    const prepared = try prepareServerIdentity(null, chain_pem, key_pem, now_epoch);
    return .{ .ctx = prepared.ctx, .leaf_sha256 = prepared.leaf_sha256 };
}

const PreparedIdentity = struct {
    ctx: *anyopaque,
    leaf_sha256: [32]u8,
    client_ca_sha256: [32]u8,
};

fn prepareServerIdentity(ca_pem: ?[]const u8, chain_pem: []const u8, key_pem: []const u8, now_epoch: i64) !PreparedIdentity {
    if (!build_options.enable_tls) return error.CryptoDisabled;
    const pem_max = std.math.maxInt(c_int);
    if ((if (ca_pem) |pem| pem.len else 0) > pem_max or chain_pem.len > pem_max or key_pem.len > pem_max) return error.PemTooLarge;
    c.ERR_clear_error();
    defer c.ERR_clear_error();
    const ctx = c.SSL_CTX_new(c.TLS_method()) orelse return error.SslCtxInitFailed;
    errdefer c.SSL_CTX_free(ctx);

    var anchors_sha256 = std.crypto.hash.sha2.Sha256.init(.{});
    if (ca_pem) |anchor_pem| {
        const store = c.SSL_CTX_get_cert_store(ctx) orelse return error.StoreInitFailed;
        var anchors: PemCertificates = .{ .blocks = .{ .rest = anchor_pem } };
        var anchor_count: usize = 0;
        while (try anchors.next(if (anchor_count == 0) error.CaLoadFailed else error.CaBundleMalformed)) |anchor| : (anchor_count += 1) {
            defer c.X509_free(anchor);
            if (!isValidAt(anchor, now_epoch)) return error.CaNotCurrentlyValid;
            if (!isCertificateAuthority(anchor)) return error.CaNotCertificateAuthority;
            try hashCertDer(&anchors_sha256, anchor);
            if (c.X509_STORE_add_cert(store, anchor) != 1) return error.CaLoadFailed;
        }
        if (anchor_count == 0) return error.CaLoadFailed;
        // Listener contexts share this store, so TCP and QUIC both verify clients
        // against the configured anchors themselves, not only self-signed roots.
        if (c.X509_STORE_set_flags(store, c.X509_V_FLAG_PARTIAL_CHAIN) != 1) return error.StoreInitFailed;
    }

    var chain: PemCertificates = .{ .blocks = .{ .rest = chain_pem } };
    const leaf = (try chain.next(error.CertLoadFailed)) orelse return error.CertLoadFailed;
    defer c.X509_free(leaf);
    if (!isValidAt(leaf, now_epoch)) return error.CertNotCurrentlyValid;
    if (c.X509_get_extension_flags(leaf) & c.EXFLAG_CRITICAL != 0) return error.CertCriticalExtension;
    if (c.X509_get_extension_flags(leaf) & c.EXFLAG_INVALID != 0 or
        c.X509_check_purpose(leaf, c.X509_PURPOSE_SSL_SERVER, 0) != 1) return error.CertServerPurpose;
    if (c.SSL_CTX_use_certificate(ctx, leaf) != 1) return error.CertLoadFailed;
    // The context may re-encode and release the issuers it is given, so this
    // keeps its own reference to the last one to check the next against, and
    // collects all intermediates for full AWS-LC path verification (name
    // constraints and unhandled critical extensions).
    var subject = leaf;
    var intermediates_below: usize = 0;
    var held_issuer: ?*c.X509 = null;
    defer if (held_issuer) |cert| c.X509_free(cert);
    const untrusted = c.sk_X509_new_null() orelse return error.StoreInitFailed;
    defer c.sk_X509_pop_free(untrusted, c.X509_free);
    while (try chain.next(error.CertChainMalformed)) |issuer| {
        defer {
            if (held_issuer) |prev| {
                // Move previous issuer into untrusted intermediates; transfer its ref.
                if (c.sk_X509_push(untrusted, prev) == 0) c.X509_free(prev);
            }
            held_issuer = issuer;
            subject = issuer;
        }
        if (!isValidAt(issuer, now_epoch)) return error.CertNotCurrentlyValid;
        if (c.X509_get_extension_flags(issuer) & c.EXFLAG_CRITICAL != 0) return error.CertCriticalExtension;
        if (!isCertificateAuthority(issuer)) return error.CertChainIssuerNotCa;
        if (!issued(issuer, subject)) return error.CertChainBroken;
        if (c.X509_check_purpose(issuer, c.X509_PURPOSE_SSL_SERVER, 1) != 1) return error.CertServerPurpose;
        const path_len = c.X509_get_pathlen(issuer);
        if (path_len >= 0 and intermediates_below > @as(usize, @intCast(path_len))) return error.CertChainPathLength;
        // RFC 5280 excludes self-issued CA certificates from the path length.
        if (c.X509_NAME_cmp(c.X509_get_issuer_name(issuer), c.X509_get_subject_name(issuer)) != 0) intermediates_below += 1;
        if (c.X509_up_ref(issuer) != 1) return error.CertLoadFailed;
        if (c.SSL_CTX_add_extra_chain_cert(ctx, issuer) != 1) {
            c.X509_free(issuer);
            return error.CertLoadFailed;
        }
    }
    if (held_issuer) |terminus| {
        try verifyChainAgainstAnchor(leaf, untrusted, terminus, now_epoch);
    }

    const pkey = try decodePrivateKey(key_pem);
    defer c.EVP_PKEY_free(pkey);
    if (c.X509_check_private_key(leaf, pkey) != 1) return error.KeyCertMismatch;
    if (c.SSL_CTX_use_PrivateKey(ctx, pkey) != 1) return error.KeyLoadFailed;
    if (ca_pem != null) c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
    return .{
        .ctx = ctx,
        .leaf_sha256 = try computeCertSha256(leaf),
        .client_ca_sha256 = anchors_sha256.finalResult(),
    };
}

/// Releases an identity context from `initMtlsServerIdentity`. Listener
/// contexts that copied its credentials keep their own references.
pub fn deinitServerIdentity(identity: *anyopaque) void {
    if (!build_options.enable_tls) return;
    c.SSL_CTX_free(@ptrCast(@alignCast(identity)));
}

/// Returns the SHA-256 digest of the DER leaf certificate in an identity
/// context from `initMtlsServerIdentity`.
pub fn serverIdentityLeafSha256(identity: *anyopaque) ![32]u8 {
    if (!build_options.enable_tls) return error.CryptoDisabled;
    const leaf = c.SSL_CTX_get0_certificate(@ptrCast(@alignCast(identity))) orelse return error.CertLoadFailed;
    return computeCertSha256(leaf);
}

/// True when the installed leaf and every installed chain certificate of a
/// server context lie within their validity periods at `now_epoch`, under the
/// same rule `initServerIdentity` applies. Reads only public certificates.
pub fn serverCredentialsValidAt(ctx_raw: *anyopaque, now_epoch: i64) error{ CryptoDisabled, CertLoadFailed }!bool {
    if (!build_options.enable_tls) return error.CryptoDisabled;
    defer c.ERR_clear_error();
    const ctx: *c.SSL_CTX = @ptrCast(@alignCast(ctx_raw));
    const leaf = c.SSL_CTX_get0_certificate(ctx) orelse return error.CertLoadFailed;
    if (!isValidAt(leaf, now_epoch)) return false;
    var chain: ?*c.struct_stack_st_X509 = null;
    if (c.SSL_CTX_get0_chain_certs(ctx, &chain) != 1) return error.CertLoadFailed;
    const sk = chain orelse return true;
    for (0..c.sk_X509_num(sk)) |i| {
        const cert = c.sk_X509_value(sk, i) orelse return error.CertLoadFailed;
        if (!isValidAt(cert, now_epoch)) return false;
    }
    return true;
}

/// True when the leaf in an identity context from `initServerIdentity` or
/// `initMtlsServerIdentity` is valid for `host`. A one-label wildcard host
/// such as `*.example.com` is covered only by a certificate name that matches
/// every label in that position, never by one exact name below it. An IPv4
/// or IPv6 literal is covered only by a matching IP address name.
pub fn serverIdentityCoversHost(identity: *anyopaque, host: []const u8) error{ CryptoDisabled, CertLoadFailed, InvalidHost }!bool {
    if (!build_options.enable_tls) return error.CryptoDisabled;
    const leaf = c.SSL_CTX_get0_certificate(@ptrCast(@alignCast(identity))) orelse return error.CertLoadFailed;
    if (!std.mem.startsWith(u8, host, "*.")) return checkHost(leaf, host);
    if (!hasMatchingWildcardDnsSan(leaf, host)) return false;
    var probe_buf: [probe_host_bytes_max]u8 = undefined;
    const probe = std.fmt.bufPrint(&probe_buf, "a{s}", .{host[1..]}) catch return error.InvalidHost;
    return checkHost(leaf, probe);
}

fn hasMatchingWildcardDnsSan(leaf: *c.X509, wildcard_host: []const u8) bool {
    const raw = c.X509_get_ext_d2i(leaf, c.NID_subject_alt_name, null, null) orelse return false;
    const sans: *c.GENERAL_NAMES = @ptrCast(@alignCast(raw));
    defer c.GENERAL_NAMES_free(sans);
    const count = c.sk_GENERAL_NAME_num(sans);
    for (0..count) |i| {
        const gen = c.sk_GENERAL_NAME_value(sans, i) orelse continue;
        if (gen.*.type != c.GEN_DNS) continue;
        const ia5 = gen.*.d.dNSName orelse continue;
        const len_c = c.ASN1_STRING_length(ia5);
        if (len_c <= 0) continue;
        const data_ptr = c.ASN1_STRING_get0_data(ia5) orelse continue;
        const dns_name = data_ptr[0..@intCast(len_c)];
        if (std.mem.indexOfScalar(u8, dns_name, 0) != null) continue;
        const trimmed = if (dns_name.len > 0 and dns_name[dns_name.len - 1] == '.') dns_name[0 .. dns_name.len - 1] else dns_name;
        if (std.ascii.eqlIgnoreCase(trimmed, wildcard_host)) return true;
    }
    return false;
}

fn verifyChainAgainstAnchor(
    leaf: *c.X509,
    untrusted: *c.stack_st_X509,
    anchor: *c.X509,
    now_epoch: i64,
) error{ StoreInitFailed, CertCriticalExtension, CertNameConstraint, CertChainBroken }!void {
    const store = c.X509_STORE_new() orelse return error.StoreInitFailed;
    defer c.X509_STORE_free(store);
    if (c.X509_STORE_add_cert(store, anchor) != 1) return error.StoreInitFailed;
    if (c.X509_STORE_set_flags(store, c.X509_V_FLAG_PARTIAL_CHAIN) != 1) return error.StoreInitFailed;
    const store_ctx = c.X509_STORE_CTX_new() orelse return error.StoreInitFailed;
    defer c.X509_STORE_CTX_free(store_ctx);
    if (c.X509_STORE_CTX_init(store_ctx, store, leaf, untrusted) != 1) return error.StoreInitFailed;
    c.X509_STORE_CTX_set_time_posix(store_ctx, 0, now_epoch);
    if (c.X509_STORE_CTX_set_purpose(store_ctx, c.X509_PURPOSE_SSL_SERVER) != 1) return error.StoreInitFailed;
    if (c.X509_verify_cert(store_ctx) != 1) {
        return switch (c.X509_STORE_CTX_get_error(store_ctx)) {
            c.X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION => error.CertCriticalExtension,
            c.X509_V_ERR_PERMITTED_VIOLATION, c.X509_V_ERR_EXCLUDED_VIOLATION => error.CertNameConstraint,
            else => error.CertChainBroken,
        };
    }
}

const probe_host_bytes_max = 255;

fn checkHost(leaf: *c.X509, host: []const u8) error{InvalidHost}!bool {
    if (host.len == 0 or host.len > probe_host_bytes_max) return error.InvalidHost;
    if (host[0] == '.' or host[host.len - 1] == '.' or std.mem.indexOfScalar(u8, host, 0) != null) return error.InvalidHost;
    defer c.ERR_clear_error();
    // A literal address is compared with IP address names only; the check
    // returns -2 for text that is not an address.
    var text: [probe_host_bytes_max + 1]u8 = undefined;
    @memcpy(text[0..host.len], host);
    text[host.len] = 0;
    const ip_rc = c.X509_check_ip_asc(leaf, &text, 0);
    if (ip_rc != -2) return ip_rc == 1;
    const rc = c.X509_check_host(leaf, host.ptr, host.len, c.X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS, null);
    if (rc < 0) return error.InvalidHost;
    return rc == 1;
}

/// True when `now_epoch` lies within the certificate's notBefore..notAfter.
fn isValidAt(cert: *c.X509, now_epoch: i64) bool {
    const not_before = c.X509_get0_notBefore(cert) orelse return false;
    const not_after = c.X509_get0_notAfter(cert) orelse return false;
    // X509_cmp_time_posix is negative when the time is <= now, positive when
    // later, and zero when the time cannot be read.
    return c.X509_cmp_time_posix(not_before, now_epoch) < 0 and c.X509_cmp_time_posix(not_after, now_epoch) > 0;
}

/// True for a certificate whose basic constraints mark it as a CA and whose
/// key usage, when present, includes keyCertSign.
fn isCertificateAuthority(cert: *c.X509) bool {
    const flags = c.X509_get_extension_flags(cert);
    if (flags & c.EXFLAG_INVALID != 0 or flags & c.EXFLAG_CA == 0) return false;
    return c.X509_get_key_usage(cert) & c.X509v3_KU_KEY_CERT_SIGN != 0;
}

/// True when `issuer` names, identifies and signed `subject`.
fn issued(issuer: *c.X509, subject: *c.X509) bool {
    if (c.X509_check_issued(issuer, subject) != c.X509_V_OK) return false;
    const key = c.X509_get0_pubkey(issuer) orelse return false;
    return c.X509_verify(subject, key) == 1;
}

fn hashCertDer(hash: *std.crypto.hash.sha2.Sha256, cert: *c.X509) error{CertEncodeFailed}!void {
    var der: [*c]u8 = null;
    const len = c.i2d_X509(cert, &der);
    if (len <= 0 or der == null) return error.CertEncodeFailed;
    defer c.OPENSSL_free(der);
    hash.update(der[0..@intCast(len)]);
}

/// Decodes exactly one unencrypted private key block. Only whitespace may
/// surround it; a second, partial or encrypted block or any other text is
/// refused, and no password is ever requested.
fn decodePrivateKey(pem: []const u8) error{ KeyLoadFailed, KeyEncrypted, PemTooLarge, BioInitFailed }!*c.EVP_PKEY {
    var blocks: PemBlocks = .{ .rest = pem };
    const block = (blocks.next() catch return error.KeyLoadFailed) orelse return error.KeyLoadFailed;
    if (std.mem.eql(u8, block.label, "ENCRYPTED PRIVATE KEY") or block.isEncrypted()) return error.KeyEncrypted;
    const supported = [_][]const u8{ "PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY" };
    for (supported) |label| {
        if (std.mem.eql(u8, block.label, label)) break;
    } else return error.KeyLoadFailed;
    if (block.hasHeaders()) return error.KeyLoadFailed;
    if ((blocks.next() catch return error.KeyLoadFailed) != null) return error.KeyLoadFailed;
    // The key reader parses the first DER value and ignores what follows, so
    // the decoded bytes are checked first and wiped before the key is read.
    const der = PemDer.decode(block) catch |err| switch (err) {
        error.Malformed => return error.KeyLoadFailed,
        else => |e| return e,
    };
    der.deinit();
    return readPrivateKey(block.bytes);
}

/// The decoded contents of one PEM block, allocated by AWS-LC and wiped on
/// release.
const PemDer = struct {
    bytes: []u8,

    /// Decodes `block`, whose label and headers were already checked. The
    /// contents must be exactly one DER SEQUENCE: a truncated value, trailing
    /// bytes or a non-minimal length is `error.Malformed`.
    fn decode(block: PemBlock) error{ Malformed, PemTooLarge, BioInitFailed }!PemDer {
        const bio = try memBio(block.bytes);
        defer _ = c.BIO_free(bio);
        var name: [*c]u8 = null;
        var header: [*c]u8 = null;
        var data: [*c]u8 = null;
        var len: c_long = 0;
        if (c.PEM_read_bio(bio, &name, &header, &data, &len) != 1) return error.Malformed;
        c.OPENSSL_free(name);
        c.OPENSSL_free(header);
        if (data == null) return error.Malformed;
        const der: PemDer = .{ .bytes = data[0 .. std.math.cast(usize, len) orelse 0] };
        errdefer der.deinit();
        var contents: c.CBS = undefined;
        c.CBS_init(&contents, der.bytes.ptr, der.bytes.len);
        var element: c.CBS = undefined;
        if (len < 0 or c.CBS_get_asn1_element(&contents, &element, c.CBS_ASN1_SEQUENCE) != 1 or c.CBS_len(&contents) != 0)
            return error.Malformed;
        return der;
    }

    fn deinit(self: PemDer) void {
        c.OPENSSL_cleanse(self.bytes.ptr, self.bytes.len);
        c.OPENSSL_free(self.bytes.ptr);
    }
};

/// One complete PEM block found by `PemBlocks.next`, borrowing its input.
const PemBlock = struct {
    /// Text between `-----BEGIN ` and `-----`, such as `CERTIFICATE`.
    label: []const u8,
    /// The opening line through the closing delimiter.
    bytes: []const u8,
    /// The lines between the delimiters.
    body: []const u8,

    /// RFC 1421 encryption headers. Base64 lines never contain ':'.
    fn isEncrypted(self: PemBlock) bool {
        return std.mem.indexOf(u8, self.body, "Proc-Type:") != null or std.mem.indexOf(u8, self.body, "DEK-Info:") != null;
    }

    fn hasHeaders(self: PemBlock) bool {
        return std.mem.indexOfScalar(u8, self.body, ':') != null;
    }
};

/// Walks complete PEM blocks in caller-owned bytes. Only whitespace may
/// surround a block. An opening delimiter must end its line and its closing
/// delimiter must repeat the label and be followed by whitespace or the end of
/// input, so a partially copied delimiter or block is never mistaken for the
/// end of the input.
const PemBlocks = struct {
    rest: []const u8,

    const begin_prefix = "-----BEGIN ";
    const end_prefix = "-----END ";
    const dashes = "-----";
    const whitespace = " \t\r\n";
    const label_bytes_max = 64;

    /// Returns the next block, or null once only whitespace remains. Any other
    /// content is `error.Malformed`.
    fn next(self: *PemBlocks) error{Malformed}!?PemBlock {
        const start = std.mem.indexOfNone(u8, self.rest, whitespace) orelse {
            self.rest = self.rest[self.rest.len..];
            return null;
        };
        const tail = self.rest[start..];
        if (!std.mem.startsWith(u8, tail, begin_prefix)) return error.Malformed;
        const label_end = std.mem.indexOfPos(u8, tail, begin_prefix.len, dashes) orelse return error.Malformed;
        const label = tail[begin_prefix.len..label_end];
        if (label.len == 0 or label.len > label_bytes_max) return error.Malformed;
        for (label) |byte| switch (byte) {
            'A'...'Z', '0'...'9', ' ' => {},
            else => return error.Malformed,
        };
        const body_start = label_end + dashes.len;
        const body_end = std.mem.indexOfPos(u8, tail, body_start, end_prefix) orelse return error.Malformed;
        const body = tail[body_start..body_end];
        const opener_ends_line = std.mem.startsWith(u8, body, "\n") or std.mem.startsWith(u8, body, "\r\n");
        if (!opener_ends_line or !std.mem.endsWith(u8, body, "\n")) return error.Malformed;
        if (std.mem.indexOf(u8, body, dashes) != null) return error.Malformed;
        const closer = tail[body_end + end_prefix.len ..];
        if (!std.mem.startsWith(u8, closer, label) or !std.mem.startsWith(u8, closer[label.len..], dashes)) return error.Malformed;
        const block = tail[0 .. body_end + end_prefix.len + label.len + dashes.len];
        if (block.len < tail.len and std.mem.indexOfScalar(u8, whitespace, tail[block.len]) == null) return error.Malformed;
        self.rest = tail[block.len..];
        return .{ .label = label, .bytes = block, .body = body };
    }
};

/// Decodes each complete `CERTIFICATE` block from `PemBlocks` with AWS-LC.
const PemCertificates = struct {
    blocks: PemBlocks,

    const Malformed = error{ CaLoadFailed, CaBundleMalformed, CertLoadFailed, CertChainMalformed };

    /// Returns the next certificate, owned by the caller, or null once only
    /// whitespace remains. Other content, another block, or a block that is not
    /// exactly one DER certificate is `malformed`; a block with encryption
    /// headers is `error.CertEncrypted`.
    fn next(self: *PemCertificates, malformed: Malformed) (Malformed || error{ BioInitFailed, PemTooLarge, CertEncrypted })!?*c.X509 {
        const block = (self.blocks.next() catch return malformed) orelse return null;
        if (!std.mem.eql(u8, block.label, "CERTIFICATE")) return malformed;
        if (block.isEncrypted()) return error.CertEncrypted;
        if (block.hasHeaders()) return malformed;
        const der = PemDer.decode(block) catch |err| switch (err) {
            error.Malformed => return malformed,
            else => |e| return e,
        };
        defer der.deinit();
        var cursor: [*c]const u8 = der.bytes.ptr;
        const cert = c.d2i_X509(null, &cursor, @intCast(der.bytes.len)) orelse return malformed;
        if (@intFromPtr(cursor) != @intFromPtr(der.bytes.ptr) + der.bytes.len) {
            c.X509_free(cert);
            return malformed;
        }
        return cert;
    }
};

/// Install references to one prepared server identity and trust store on a fresh
/// listener context. Each transport retains its own TLS and ALPN configuration.
pub fn copyServerCredentials(from: *anyopaque, to: *anyopaque) !void {
    if (!build_options.enable_tls) return error.CryptoDisabled;
    const source: *c.SSL_CTX = @ptrCast(@alignCast(from));
    const target: *c.SSL_CTX = @ptrCast(@alignCast(to));
    const leaf = c.SSL_CTX_get0_certificate(source) orelse return error.CertLoadFailed;
    const key = c.SSL_CTX_get0_privatekey(source) orelse return error.KeyLoadFailed;
    const trust = c.SSL_CTX_get_cert_store(source) orelse return error.StoreInitFailed;
    if (c.SSL_CTX_use_certificate(target, leaf) != 1) return error.CertLoadFailed;
    var chain: ?*c.struct_stack_st_X509 = null;
    if (c.SSL_CTX_get0_chain_certs(source, &chain) != 1) return error.CertLoadFailed;
    if (chain != null and c.SSL_CTX_set1_chain(target, chain) != 1) return error.CertLoadFailed;
    if (c.SSL_CTX_use_PrivateKey(target, key) != 1) return error.KeyLoadFailed;
    c.SSL_CTX_set1_cert_store(target, trust);
    c.SSL_CTX_set_verify(target, c.SSL_CTX_get_verify_mode(source), c.SSL_CTX_get_verify_callback(source));
}

/// Copies the client-certificate verification mode, callback, and trust store from `from`
/// to `to` when `from` requires peer verification. Returns true when client auth was copied.
pub fn inheritClientAuth(from: *anyopaque, to: *anyopaque) !bool {
    if (!build_options.enable_tls) return error.CryptoDisabled;
    const source: *c.SSL_CTX = @ptrCast(@alignCast(from));
    const target: *c.SSL_CTX = @ptrCast(@alignCast(to));
    const mode = c.SSL_CTX_get_verify_mode(source);
    if ((mode & c.SSL_VERIFY_PEER) == 0) return false;
    const trust = c.SSL_CTX_get_cert_store(source) orelse return error.StoreInitFailed;
    c.SSL_CTX_set1_cert_store(target, trust);
    const cb = c.SSL_CTX_get_verify_callback(source);
    const fail_no_cert = (mode & c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT) != 0;
    const client_once = (mode & c.SSL_VERIFY_CLIENT_ONCE) != 0;
    if (fail_no_cert and client_once) {
        c.SSL_CTX_set_verify(target, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT | c.SSL_VERIFY_CLIENT_ONCE, cb);
    } else if (fail_no_cert) {
        c.SSL_CTX_set_verify(target, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, cb);
    } else if (client_once) {
        c.SSL_CTX_set_verify(target, c.SSL_VERIFY_PEER | c.SSL_VERIFY_CLIENT_ONCE, cb);
    } else {
        c.SSL_CTX_set_verify(target, c.SSL_VERIFY_PEER, cb);
    }
    return true;
}

fn pumpBio(src_net: *c.BIO, dst_net: *c.BIO) void {
    var buf: [4096]u8 = undefined;
    for (0..16) |_| {
        const n = c.BIO_read(src_net, &buf, buf.len);
        if (n <= 0) break;
        const w = c.BIO_write(dst_net, &buf, n);
        assert(w == n);
    }
}

test "fingerprint covers a large leaf inside the provisioned PEM limit" {
    if (!build_options.enable_tls) return;
    var san_buf: [12 * 1024]u8 = undefined;
    var names: std.Io.Writer = .fixed(&san_buf);
    try names.splatBytesAll("DNS:host-with-a-long-name.fixture.example.test,", 210);
    try names.writeAll("DNS:localhost\x00");
    const san = san_buf[0 .. names.end - 1 :0].ptr;
    var leaf = try issueLeaf(null, "localhost", san, .server_auth, 1, 3600);
    defer leaf.deinit();

    var der: [16 * 1024]u8 = undefined;
    const size = c.i2d_X509(leaf.cert, null);
    try std.testing.expect(size > 8192 and size <= der.len);
    var dest: [*c]u8 = &der;
    try std.testing.expectEqual(size, c.i2d_X509(leaf.cert, &dest));
    var pem: [16 * 1024]u8 = undefined;
    _ = try exportCertPem(leaf.cert, &pem);
    var expected: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(der[0..@intCast(size)], &expected, .{});
    try std.testing.expectEqual(expected, try computeCertSha256(leaf.cert));
}

test "X.509 PEM export and import round-trip and 16-byte serial folding" {
    if (!build_options.enable_tls) return;
    var leaf = try issueLeaf(null, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 7, 3600);
    defer leaf.deinit();

    var cert_buf: [4096]u8 = @splat(0);
    var key_buf: [4096]u8 = @splat(0);
    const cert_pem = try exportCertPem(leaf.cert, &cert_buf);
    const key_pem = try exportKeyPem(leaf.pkey, &key_buf);
    defer std.crypto.secureZero(u8, &key_buf);

    try std.testing.expect(std.mem.startsWith(u8, cert_pem, "-----BEGIN CERTIFICATE-----"));
    try std.testing.expect(std.mem.startsWith(u8, key_pem, "-----BEGIN PRIVATE KEY-----"));

    var reloaded = try importPem(cert_pem, key_pem);
    defer reloaded.deinit();
    try std.testing.expectEqual(@as(c_int, 1), c.X509_check_private_key(reloaded.cert, reloaded.pkey));
    try std.testing.expect((try extractCertNotAfterEpoch(reloaded.cert)) > 1_700_000_000);

    // 16-byte positive serial succeeds via deterministic SHA-256 fold in extractCertSerial.
    const asn1_s = c.X509_get_serialNumber(reloaded.cert).?;
    const s16 = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10 };
    try std.testing.expectEqual(@as(c_int, 1), c.ASN1_STRING_set(@ptrCast(asn1_s), &s16, s16.len));
    asn1_s.*.type = c.V_ASN1_INTEGER;
    const folded = try extractCertSerial(reloaded.cert);
    try std.testing.expect(folded != 0);
    const raw_serial = try extractCertSerialBytes(reloaded.cert);
    try std.testing.expectEqualSlices(u8, &s16, raw_serial.slice());
}

test "X.509 v3 LoopbackMtlsHarness and SPKI/cert pinning complete mutual TLS 1.3 handshake" {
    if (!build_options.enable_tls) return;

    var harness = try LoopbackMtlsHarness.init(
        "localhost",
        "DNS:localhost,IP:127.0.0.1",
        "worker-1",
        "URI:spiffe://myapp/worker-1",
    );
    defer harness.deinit();

    const srv_ctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(srv_ctx);
    try harness.configureServerSslCtx(srv_ctx, true);

    const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(cli_ctx);
    try harness.configureClientSslCtx(cli_ctx, true);

    const srv_ssl = c.SSL_new(srv_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(srv_ssl);
    const cli_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(cli_ssl);

    var srv_int: ?*c.BIO = null;
    var srv_net: ?*c.BIO = null;
    var cli_int: ?*c.BIO = null;
    var cli_net: ?*c.BIO = null;
    try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&srv_int, 16384, &srv_net, 16384));
    defer _ = c.BIO_free(srv_net);
    try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&cli_int, 16384, &cli_net, 16384));
    defer _ = c.BIO_free(cli_net);

    c.SSL_set_bio(srv_ssl, srv_int, srv_int);
    c.SSL_set_bio(cli_ssl, cli_int, cli_int);
    c.SSL_set_accept_state(srv_ssl);
    c.SSL_set_connect_state(cli_ssl);

    var srv_done = false;
    var cli_done = false;
    for (0..64) |_| {
        if (!cli_done and c.SSL_do_handshake(cli_ssl) == 1) cli_done = true;
        pumpBio(cli_net.?, srv_net.?);
        if (!srv_done and c.SSL_do_handshake(srv_ssl) == 1) srv_done = true;
        pumpBio(srv_net.?, cli_net.?);
        if (srv_done and cli_done) break;
    }
    try std.testing.expect(srv_done and cli_done);

    const peer_on_srv = c.SSL_get_peer_certificate(srv_ssl) orelse return error.MissingPeerCert;
    defer c.X509_free(peer_on_srv);
    const peer_on_cli = c.SSL_get_peer_certificate(cli_ssl) orelse return error.MissingPeerCert;
    defer c.X509_free(peer_on_cli);

    try std.testing.expectEqual(@as(c_long, c.X509_V_OK), c.SSL_get_verify_result(srv_ssl));
    try std.testing.expectEqual(@as(c_long, c.X509_V_OK), c.SSL_get_verify_result(cli_ssl));
    try std.testing.expect(try verifySpkiPin(peer_on_srv, harness.client_spki_sha256));
    try std.testing.expect(try verifySpkiPin(peer_on_cli, harness.server_spki_sha256));
    try std.testing.expect(!(try verifySpkiPin(peer_on_cli, harness.client_spki_sha256)));
    try std.testing.expectEqual(@as(u64, 200), try extractCertSerial(peer_on_srv));
}

/// Generates a fresh ECDSA P-256 keypair and DER-encoded PKCS#10 CSR (RFC 2986) for `cn`.
pub fn generateCsrDer(
    cn: [*:0]const u8,
    out_der: []u8,
) !struct { pkey: *c.EVP_PKEY, der_len: usize } {
    if (!build_options.enable_tls) return error.CryptoDisabled;
    const pkey = try generateEcP256Key();
    errdefer c.EVP_PKEY_free(pkey);

    const req = c.X509_REQ_new() orelse return error.CsrInitFailed;
    defer c.X509_REQ_free(req);

    if (c.X509_REQ_set_version(req, 0) != 1) return error.CsrBuildFailed;
    const dns = std.mem.span(cn);
    if (dns.len == 0 or dns.len > 253) return error.InvalidHost;
    for (dns) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and ch != '-' and ch != '.') return error.InvalidHost;
    }
    // Common names are limited to 64 bytes. ACME uses the DNS SAN.
    if (dns.len <= 64) {
        const subj = c.X509_REQ_get_subject_name(req) orelse return error.CsrBuildFailed;
        if (c.X509_NAME_add_entry_by_txt(subj, "CN", c.MBSTRING_ASC, cn, -1, -1, 0) != 1)
            return error.CsrBuildFailed;
    }
    var buf: [258]u8 = undefined;
    const san = try std.fmt.bufPrintSentinel(&buf, "DNS:{s}", .{dns}, 0);
    const ext = c.X509V3_EXT_conf_nid(null, null, c.NID_subject_alt_name, san.ptr) orelse return error.CsrBuildFailed;
    defer c.X509_EXTENSION_free(ext);
    const extensions = c.sk_X509_EXTENSION_new_null() orelse return error.CsrBuildFailed;
    defer c.sk_X509_EXTENSION_free(extensions);
    if (c.sk_X509_EXTENSION_push(extensions, ext) == 0 or c.X509_REQ_add_extensions(req, extensions) != 1)
        return error.CsrBuildFailed;
    if (c.X509_REQ_set_pubkey(req, pkey) != 1) return error.CsrBuildFailed;
    if (c.X509_REQ_sign(req, pkey, c.EVP_sha256()) <= 0) return error.CsrSignFailed;

    const der_len_i = c.i2d_X509_REQ(req, null);
    if (der_len_i <= 0) return error.CsrEncodeFailed;
    const der_len: usize = @intCast(der_len_i);
    if (der_len > out_der.len) return error.BufferTooSmall;
    var ptr: [*c]u8 = out_der.ptr;
    const written = c.i2d_X509_REQ(req, &ptr);
    if (written != der_len_i) return error.CsrEncodeFailed;
    return .{ .pkey = pkey, .der_len = der_len };
}

test "initMtlsServerIdentity installs a CA, server chain and matching key and rejects partial material" {
    if (!build_options.enable_tls) return;
    var harness = try LoopbackMtlsHarness.init("localhost", "DNS:localhost", "client", "URI:spiffe://sluice/client");
    defer harness.deinit();

    var ca_buf: [4096]u8 = undefined;
    var leaf_buf: [4096]u8 = undefined;
    var issuer_buf: [4096]u8 = undefined;
    var chain_buf: [8192]u8 = undefined;
    var key_buf: [4096]u8 = undefined;
    var other_key_buf: [4096]u8 = undefined;
    var truncated_ca_buf: [8192]u8 = undefined;
    var truncated_chain_buf: [8192]u8 = undefined;
    defer std.crypto.secureZero(u8, &key_buf);
    defer std.crypto.secureZero(u8, &other_key_buf);
    const ca = try exportCertPem(harness.root_ca.cert, &ca_buf);
    const leaf = try exportCertPem(harness.server_leaf.cert, &leaf_buf);
    const issuer = try exportCertPem(harness.inter_ca.cert, &issuer_buf);
    const chain = try std.fmt.bufPrint(&chain_buf, "{s}{s}", .{ leaf, issuer });
    const key = try exportKeyPem(harness.server_leaf.pkey, &key_buf);
    const client_key = try exportKeyPem(harness.client_leaf.pkey, &other_key_buf);
    // A later block cut off mid-certificate, as from an interrupted copy.
    const truncated_ca = try std.fmt.bufPrint(&truncated_ca_buf, "{s}{s}", .{ ca, issuer[0 .. issuer.len / 2] });
    const truncated_chain = try std.fmt.bufPrint(&truncated_chain_buf, "{s}{s}", .{ leaf, issuer[0 .. issuer.len / 2] });

    const now = std.Io.Clock.real.now(std.testing.io).toSeconds();
    var identity = try initMtlsServerIdentity(ca, chain, key, now);
    try std.testing.expectEqual(try computeCertSha256(harness.server_leaf.cert), identity.leaf_sha256);
    try std.testing.expectEqual(identity.leaf_sha256, try serverIdentityLeafSha256(identity.ctx));
    // A single trust anchor's bundle digest is that certificate's SHA-256.
    try std.testing.expectEqual(try computeCertSha256(harness.root_ca.cert), identity.client_ca_sha256);
    const target = c.SSL_CTX_new(c.TLS_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(target);
    try copyServerCredentials(identity.ctx, target);
    identity.deinit();
    try std.testing.expectEqual(@as(c_int, 0), c.X509_cmp(c.SSL_CTX_get0_certificate(target), harness.server_leaf.cert));
    try std.testing.expectEqual(@as(c_int, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT), c.SSL_CTX_get_verify_mode(target));

    try std.testing.expectError(error.CaLoadFailed, initMtlsServerIdentity("", chain, key, now));
    try std.testing.expectError(error.CaLoadFailed, initMtlsServerIdentity(key, chain, key, now));
    try std.testing.expectError(error.CaBundleMalformed, initMtlsServerIdentity(truncated_ca, chain, key, now));
    try std.testing.expectError(error.CertLoadFailed, initMtlsServerIdentity(ca, "not a certificate", key, now));
    try std.testing.expectError(error.CertChainMalformed, initMtlsServerIdentity(ca, truncated_chain, key, now));
    try std.testing.expectError(error.KeyLoadFailed, initMtlsServerIdentity(ca, chain, chain, now));
    try std.testing.expectError(error.KeyCertMismatch, initMtlsServerIdentity(ca, chain, client_key, now));
    try std.testing.expectEqual(@as(u32, 0), c.ERR_peek_error());
}

test "initServerIdentity loads a chain and key without client authentication and checks host coverage" {
    if (!build_options.enable_tls) return;
    var harness = try LoopbackMtlsHarness.init("site.example", "DNS:site.example", "client", "URI:spiffe://sluice/client");
    defer harness.deinit();
    var wildcard = try issueLeaf(null, "wild.example", "DNS:*.wild.example", .server_auth, 9, 3600);
    defer wildcard.deinit();
    var pair = try issueLeaf(null, "a.pair.example", "DNS:a.pair.example", .server_auth, 10, 3600);
    defer pair.deinit();

    var leaf_buf: [4096]u8 = undefined;
    var issuer_buf: [4096]u8 = undefined;
    var chain_buf: [8192]u8 = undefined;
    var key_buf: [4096]u8 = undefined;
    var other_key_buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &key_buf);
    defer std.crypto.secureZero(u8, &other_key_buf);
    const leaf = try exportCertPem(harness.server_leaf.cert, &leaf_buf);
    const issuer = try exportCertPem(harness.inter_ca.cert, &issuer_buf);
    const chain = try std.fmt.bufPrint(&chain_buf, "{s}{s}", .{ leaf, issuer });
    const key = try exportKeyPem(harness.server_leaf.pkey, &key_buf);
    const client_key = try exportKeyPem(harness.client_leaf.pkey, &other_key_buf);
    const now = std.Io.Clock.real.now(std.testing.io).toSeconds();

    var identity = try initServerIdentity(chain, key, now);
    defer identity.deinit();
    try std.testing.expectEqual(try computeCertSha256(harness.server_leaf.cert), identity.leaf_sha256);
    try std.testing.expectEqual(@as(c_int, 0), c.SSL_CTX_get_verify_mode(@ptrCast(@alignCast(identity.ctx))));
    try std.testing.expect(try serverIdentityCoversHost(identity.ctx, "site.example"));
    try std.testing.expect(try serverIdentityCoversHost(identity.ctx, "SITE.example"));
    try std.testing.expect(!try serverIdentityCoversHost(identity.ctx, "other.example"));
    try std.testing.expect(!try serverIdentityCoversHost(identity.ctx, "*.example"));
    try std.testing.expect(!try serverIdentityCoversHost(identity.ctx, "127.0.0.1"));
    var ip_leaf = try issueLeaf(null, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 11, 3600);
    defer ip_leaf.deinit();
    var ip_buf: [4096]u8 = undefined;
    var ip_key_buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &ip_key_buf);
    var ip_identity = try initServerIdentity(try exportCertPem(ip_leaf.cert, &ip_buf), try exportKeyPem(ip_leaf.pkey, &ip_key_buf), now);
    defer ip_identity.deinit();
    try std.testing.expect(try serverIdentityCoversHost(ip_identity.ctx, "127.0.0.1"));
    try std.testing.expect(try serverIdentityCoversHost(ip_identity.ctx, "localhost"));
    try std.testing.expect(!try serverIdentityCoversHost(ip_identity.ctx, "127.0.0.2"));
    try std.testing.expectError(error.InvalidHost, serverIdentityCoversHost(ip_identity.ctx, "127.0.0.1\x00evil.test"));
    try std.testing.expectError(error.InvalidHost, serverIdentityCoversHost(identity.ctx, ".site.example"));
    try std.testing.expectError(error.InvalidHost, serverIdentityCoversHost(identity.ctx, "site.example."));

    var wildcard_buf: [4096]u8 = undefined;
    var wildcard_key_buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &wildcard_key_buf);
    var wild = try initServerIdentity(try exportCertPem(wildcard.cert, &wildcard_buf), try exportKeyPem(wildcard.pkey, &wildcard_key_buf), now);
    defer wild.deinit();
    try std.testing.expect(try serverIdentityCoversHost(wild.ctx, "*.wild.example"));
    try std.testing.expect(try serverIdentityCoversHost(wild.ctx, "app.wild.example"));
    try std.testing.expect(!try serverIdentityCoversHost(wild.ctx, "wild.example"));
    try std.testing.expect(!try serverIdentityCoversHost(wild.ctx, "*.example"));

    var pair_buf: [4096]u8 = undefined;
    var pair_key_buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &pair_key_buf);
    var exact = try initServerIdentity(try exportCertPem(pair.cert, &pair_buf), try exportKeyPem(pair.pkey, &pair_key_buf), now);
    defer exact.deinit();
    try std.testing.expect(try serverIdentityCoversHost(exact.ctx, "a.pair.example"));
    try std.testing.expect(!try serverIdentityCoversHost(exact.ctx, "*.pair.example"));

    try std.testing.expectError(error.CertLoadFailed, initServerIdentity("", key, now));
    try std.testing.expectError(error.CertLoadFailed, initServerIdentity(key, key, now));
    try std.testing.expectError(error.KeyLoadFailed, initServerIdentity(chain, "", now));
    try std.testing.expectError(error.KeyLoadFailed, initServerIdentity(chain, chain, now));
    try std.testing.expectError(error.KeyCertMismatch, initServerIdentity(chain, client_key, now));
    try std.testing.expectError(error.CertNotCurrentlyValid, initServerIdentity(chain, key, now + 2 * 86400));
    try std.testing.expectEqual(@as(u32, 0), c.ERR_peek_error());
}

test "serverCredentialsValidAt checks the installed leaf and every chain certificate" {
    if (!build_options.enable_tls) return;
    var root = try generateCa("short root", null, 1, 600);
    defer root.deinit();
    var leaf = try issueLeaf(&root, "site.example", "DNS:site.example", .server_auth, 2, 3600);
    defer leaf.deinit();
    var leaf_buf: [4096]u8 = undefined;
    var root_buf: [4096]u8 = undefined;
    var chain_buf: [8192]u8 = undefined;
    var key_buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &key_buf);
    const chain = try std.fmt.bufPrint(&chain_buf, "{s}{s}", .{
        try exportCertPem(leaf.cert, &leaf_buf),
        try exportCertPem(root.cert, &root_buf),
    });
    const key = try exportKeyPem(leaf.pkey, &key_buf);
    const now = std.Io.Clock.real.now(std.testing.io).toSeconds();

    var identity = try initServerIdentity(chain, key, now);
    defer identity.deinit();
    try std.testing.expect(try serverCredentialsValidAt(identity.ctx, now));
    // Only the issuer has expired here; the leaf alone is still current.
    try std.testing.expect(!try serverCredentialsValidAt(identity.ctx, now + 1800));
    try std.testing.expect(!try serverCredentialsValidAt(identity.ctx, now + 7200));
    try std.testing.expect(!try serverCredentialsValidAt(identity.ctx, now - 3600));

    var lone = try initServerIdentity(try exportCertPem(leaf.cert, &leaf_buf), key, now);
    defer lone.deinit();
    try std.testing.expect(try serverCredentialsValidAt(lone.ctx, now + 1800));
    try std.testing.expect(!try serverCredentialsValidAt(lone.ctx, now + 7200));

    const empty = c.SSL_CTX_new(c.TLS_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(empty);
    try std.testing.expectError(error.CertLoadFailed, serverCredentialsValidAt(empty, now));
    try std.testing.expectEqual(@as(u32, 0), c.ERR_peek_error());
}

test "initMtlsServerIdentity accepts only complete certificate blocks separated by whitespace" {
    if (!build_options.enable_tls) return;
    var harness = try LoopbackMtlsHarness.init("localhost", "DNS:localhost", "client", "URI:spiffe://sluice/client");
    defer harness.deinit();

    var ca_buf: [4096]u8 = undefined;
    var leaf_buf: [4096]u8 = undefined;
    var issuer_buf: [4096]u8 = undefined;
    var key_buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &key_buf);
    const ca = try exportCertPem(harness.root_ca.cert, &ca_buf);
    const leaf = try exportCertPem(harness.server_leaf.cert, &leaf_buf);
    const issuer = try exportCertPem(harness.inter_ca.cert, &issuer_buf);
    const key = try exportKeyPem(harness.server_leaf.pkey, &key_buf);
    const now = std.Io.Clock.real.now(std.testing.io).toSeconds();

    // CRLF line endings and surrounding whitespace around several blocks.
    var crlf_ca_buf: [16384]u8 = undefined;
    var crlf_chain_buf: [16384]u8 = undefined;
    var crlf_ca: std.ArrayList(u8) = .initBuffer(&crlf_ca_buf);
    var crlf_chain: std.ArrayList(u8) = .initBuffer(&crlf_chain_buf);
    crlf_ca.appendSliceAssumeCapacity(" \t\r\n");
    for ([_][]const u8{ ca, issuer }) |pem| {
        for (pem) |byte| {
            if (byte == '\n') crlf_ca.appendAssumeCapacity('\r');
            crlf_ca.appendAssumeCapacity(byte);
        }
        crlf_ca.appendSliceAssumeCapacity("\r\n");
    }
    for ([_][]const u8{ leaf, issuer }) |pem| {
        for (pem) |byte| {
            if (byte == '\n') crlf_chain.appendAssumeCapacity('\r');
            crlf_chain.appendAssumeCapacity(byte);
        }
    }
    crlf_chain.appendSliceAssumeCapacity("\t \r\n");
    var crlf_identity = try initMtlsServerIdentity(crlf_ca.items, crlf_chain.items, key, now);
    crlf_identity.deinit();

    const Case = struct { suffix: []const u8, ca_err: anyerror, chain_err: anyerror };
    const cut_issuer = issuer[0 .. issuer.len / 2];
    const cases = [_]Case{
        // Partially copied opening delimiters, which AWS-LC skips as unrelated text.
        .{ .suffix = "-", .ca_err = error.CaBundleMalformed, .chain_err = error.CertChainMalformed },
        .{ .suffix = "-----BEGIN CERT", .ca_err = error.CaBundleMalformed, .chain_err = error.CertChainMalformed },
        .{ .suffix = "\r\n-----BEGIN CERTIFICATE-----", .ca_err = error.CaBundleMalformed, .chain_err = error.CertChainMalformed },
        .{ .suffix = "-----BEGIN CERTIFICATE-----\r\n", .ca_err = error.CaBundleMalformed, .chain_err = error.CertChainMalformed },
        // Missing or partial closing delimiter, and trailing text.
        .{ .suffix = cut_issuer, .ca_err = error.CaBundleMalformed, .chain_err = error.CertChainMalformed },
        .{ .suffix = issuer[0 .. issuer.len - 4], .ca_err = error.CaBundleMalformed, .chain_err = error.CertChainMalformed },
        .{ .suffix = "\n# operator note\n", .ca_err = error.CaBundleMalformed, .chain_err = error.CertChainMalformed },
    };
    var bundle_buf: [16384]u8 = undefined;
    for (cases) |case| {
        const bad_ca = try std.fmt.bufPrint(&bundle_buf, "{s}{s}", .{ ca, case.suffix });
        try std.testing.expectError(case.ca_err, initMtlsServerIdentity(bad_ca, leaf, key, now));
        const bad_chain = try std.fmt.bufPrint(&bundle_buf, "{s}{s}", .{ leaf, case.suffix });
        try std.testing.expectError(case.chain_err, initMtlsServerIdentity(ca, bad_chain, key, now));
    }
    // A cut block followed by a complete one, and a closing delimiter glued to the next block.
    const resumed = try std.fmt.bufPrint(&bundle_buf, "{s}{s}{s}", .{ leaf, cut_issuer, issuer });
    try std.testing.expectError(error.CertChainMalformed, initMtlsServerIdentity(ca, resumed, key, now));
    const glued = try std.fmt.bufPrint(&bundle_buf, "{s}{s}{s}", .{ leaf, issuer[0 .. issuer.len - 1], issuer });
    try std.testing.expectError(error.CertChainMalformed, initMtlsServerIdentity(ca, glued, key, now));
    // Text before the first block is not a certificate.
    const prefixed = try std.fmt.bufPrint(&bundle_buf, "subject=Root\n{s}", .{ca});
    try std.testing.expectError(error.CaLoadFailed, initMtlsServerIdentity(prefixed, leaf, key, now));
    try std.testing.expectError(error.CaLoadFailed, initMtlsServerIdentity(" \r\n\t", leaf, key, now));
    try std.testing.expectError(error.CertLoadFailed, initMtlsServerIdentity(ca, "\r\n", key, now));
    try std.testing.expectEqual(@as(u32, 0), c.ERR_peek_error());
}

/// Writes `pkey` as PEM through `write`, which receives the BIO.
fn writeKeyPemWith(out: []u8, context: anytype, comptime write: fn (*c.BIO, @TypeOf(context)) c_int) ![]const u8 {
    const bio = c.BIO_new(c.BIO_s_mem()) orelse return error.BioInitFailed;
    defer _ = c.BIO_free(bio);
    if (write(bio, context) != 1) return error.PemEncodeFailed;
    const n = c.BIO_read(bio, out.ptr, @intCast(out.len));
    if (n <= 0) return error.BufferTooSmall;
    return out[0..@intCast(n)];
}

fn acceptEmptyPassword(buf: [*c]u8, size: c_int, rwflag: c_int, userdata: ?*anyopaque) callconv(.c) c_int {
    _ = .{ buf, size, rwflag, userdata };
    return 0;
}

test "private keys must be one unencrypted block and are never prompted for" {
    if (!build_options.enable_tls) return;
    var harness = try LoopbackMtlsHarness.init("localhost", "DNS:localhost", "client", "URI:spiffe://sluice/client");
    defer harness.deinit();
    const now = std.Io.Clock.real.now(std.testing.io).toSeconds();
    const pkey = harness.server_leaf.pkey;

    var ca_buf: [4096]u8 = undefined;
    var leaf_buf: [4096]u8 = undefined;
    var key_buf: [4096]u8 = undefined;
    var ec_buf: [4096]u8 = undefined;
    var encrypted_buf: [4096]u8 = undefined;
    var empty_buf: [4096]u8 = undefined;
    var legacy_buf: [4096]u8 = undefined;
    var text_buf: [16384]u8 = undefined;
    defer for ([_][]u8{ &key_buf, &ec_buf, &encrypted_buf, &empty_buf, &legacy_buf, &text_buf }) |buf| std.crypto.secureZero(u8, buf);
    const ca = try exportCertPem(harness.root_ca.cert, &ca_buf);
    const leaf = try exportCertPem(harness.server_leaf.cert, &leaf_buf);
    const key = try exportKeyPem(pkey, &key_buf);

    const Writers = struct {
        fn ec(bio: *c.BIO, key_pair: *c.EVP_PKEY) c_int {
            return c.PEM_write_bio_ECPrivateKey(bio, c.EVP_PKEY_get0_EC_KEY(key_pair), null, null, 0, null, null);
        }
        fn pkcs8WithPassword(bio: *c.BIO, key_pair: *c.EVP_PKEY) c_int {
            return c.PEM_write_bio_PKCS8PrivateKey(bio, key_pair, c.EVP_aes_256_cbc(), "secret", 6, null, null);
        }
        fn pkcs8WithEmptyPassword(bio: *c.BIO, key_pair: *c.EVP_PKEY) c_int {
            return c.PEM_write_bio_PKCS8PrivateKey(bio, key_pair, c.EVP_aes_256_cbc(), "", 0, null, null);
        }
        fn legacyEncrypted(bio: *c.BIO, key_pair: *c.EVP_PKEY) c_int {
            return c.PEM_write_bio_ECPrivateKey(bio, c.EVP_PKEY_get0_EC_KEY(key_pair), c.EVP_aes_128_cbc(), "secret", 6, null, null);
        }
    };
    const ec_key = try writeKeyPemWith(&ec_buf, pkey, Writers.ec);
    const encrypted = try writeKeyPemWith(&encrypted_buf, pkey, Writers.pkcs8WithPassword);
    const empty_password = try writeKeyPemWith(&empty_buf, pkey, Writers.pkcs8WithEmptyPassword);
    const legacy_encrypted = try writeKeyPemWith(&legacy_buf, pkey, Writers.legacyEncrypted);
    try std.testing.expect(std.mem.startsWith(u8, ec_key, "-----BEGIN EC PRIVATE KEY-----"));
    try std.testing.expect(std.mem.indexOf(u8, legacy_encrypted, "Proc-Type: 4,ENCRYPTED") != null);

    // Unencrypted PKCS#8 and traditional EC keys, with surrounding whitespace.
    for ([_][]const u8{ key, ec_key }) |accepted| {
        const padded = try std.fmt.bufPrint(&text_buf, " \r\n{s}\r\n\t", .{accepted});
        var identity = try initMtlsServerIdentity(ca, leaf, padded, now);
        identity.deinit();
    }

    // Encrypted keys are refused, including one with an empty password.
    for ([_][]const u8{ encrypted, empty_password, legacy_encrypted }) |refused| {
        try std.testing.expectError(error.KeyEncrypted, initMtlsServerIdentity(ca, leaf, refused, now));
        try std.testing.expectError(error.PemDecodeFailed, importPem(leaf, refused));
    }
    // The PEM reads themselves refuse the password, not just the label check.
    // An empty password would otherwise decrypt the key.
    {
        const bio = try memBio(empty_password);
        defer _ = c.BIO_free(bio);
        try std.testing.expectEqual(null, c.PEM_read_bio_PrivateKey(bio, null, refusePemPassword, null));
        c.ERR_clear_error();
        const open_bio = try memBio(empty_password);
        defer _ = c.BIO_free(open_bio);
        const decrypted = c.PEM_read_bio_PrivateKey(open_bio, null, acceptEmptyPassword, null) orelse return error.EmptyPasswordFixture;
        c.EVP_PKEY_free(decrypted);
    }
    {
        const bio = try memBio(legacy_encrypted);
        defer _ = c.BIO_free(bio);
        try std.testing.expectEqual(null, c.PEM_read_bio_PrivateKey(bio, null, refusePemPassword, null));
        c.ERR_clear_error();
    }

    // Encryption headers on a certificate are refused.
    const header = "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n";
    const opener_len = "-----BEGIN CERTIFICATE-----\n".len;
    var headed_buf: [4096]u8 = undefined;
    const headed_ca = try std.fmt.bufPrint(&headed_buf, "{s}{s}{s}", .{ ca[0..opener_len], header, ca[opener_len..] });
    try std.testing.expectError(error.CertEncrypted, initMtlsServerIdentity(headed_ca, leaf, key, now));
    var headed_leaf_buf: [4096]u8 = undefined;
    const headed_leaf = try std.fmt.bufPrint(&headed_leaf_buf, "{s}{s}{s}", .{ leaf[0..opener_len], header, leaf[opener_len..] });
    try std.testing.expectError(error.CertEncrypted, initMtlsServerIdentity(ca, headed_leaf, key, now));

    // Exactly one complete key block, with nothing but whitespace around it.
    const two_keys = try std.fmt.bufPrint(&text_buf, "{s}{s}", .{ key, ec_key });
    try std.testing.expectError(error.KeyLoadFailed, initMtlsServerIdentity(ca, leaf, two_keys, now));
    const prefixed = try std.fmt.bufPrint(&text_buf, "junk\n{s}", .{key});
    try std.testing.expectError(error.KeyLoadFailed, initMtlsServerIdentity(ca, leaf, prefixed, now));
    const trailing = try std.fmt.bufPrint(&text_buf, "{s}# note\n", .{key});
    try std.testing.expectError(error.KeyLoadFailed, initMtlsServerIdentity(ca, leaf, trailing, now));
    const cut_second = try std.fmt.bufPrint(&text_buf, "{s}{s}", .{ key, key[0 .. key.len / 2] });
    try std.testing.expectError(error.KeyLoadFailed, initMtlsServerIdentity(ca, leaf, cut_second, now));
    const params = try std.fmt.bufPrint(&text_buf, "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n{s}", .{ec_key});
    try std.testing.expectError(error.KeyLoadFailed, initMtlsServerIdentity(ca, leaf, params, now));
    var imported = try importPem(leaf, params);
    defer imported.deinit();
    try std.testing.expectEqual(@as(c_int, 1), c.X509_check_private_key(imported.cert, imported.pkey));
    try std.testing.expectError(error.KeyLoadFailed, initMtlsServerIdentity(ca, leaf, key[0 .. key.len - 6], now));
    try std.testing.expectError(error.KeyLoadFailed, initMtlsServerIdentity(ca, leaf, key[0 .. key.len / 2], now));
    try std.testing.expectError(error.KeyLoadFailed, initMtlsServerIdentity(ca, leaf, " \r\n", now));
    try std.testing.expectEqual(@as(u32, 0), c.ERR_peek_error());

    // Lengths beyond `int` are refused before AWS-LC sees them.
    const small: [1]u8 = .{'-'};
    const many: [*]const u8 = &small;
    try std.testing.expectError(error.PemTooLarge, memBio(many[0 .. @as(usize, std.math.maxInt(c_int)) + 1]));
}

/// Wraps `der` in one PEM block labelled `label`, with 64-column lines.
fn pemFromDer(out: []u8, label: [*:0]const u8, der: []const u8) ![]const u8 {
    const bio = c.BIO_new(c.BIO_s_mem()) orelse return error.BioInitFailed;
    defer _ = c.BIO_free(bio);
    if (c.PEM_write_bio(bio, label, "", der.ptr, @intCast(der.len)) <= 0) return error.PemEncodeFailed;
    const n = c.BIO_read(bio, out.ptr, @intCast(out.len));
    if (n <= 0) return error.BufferTooSmall;
    return out[0..@intCast(n)];
}

test "provisioned PEM blocks must decode to exactly one DER value" {
    if (!build_options.enable_tls) return;
    var harness = try LoopbackMtlsHarness.init("localhost", "DNS:localhost", "client", "URI:spiffe://sluice/client");
    defer harness.deinit();
    const now = std.Io.Clock.real.now(std.testing.io).toSeconds();

    var cert_bufs: [3][4096]u8 = undefined;
    var key_bufs: [2][4096]u8 = undefined;
    defer for (&key_bufs) |*buf| std.crypto.secureZero(u8, buf);
    const ec_writer = struct {
        fn write(bio: *c.BIO, key_pair: *c.EVP_PKEY) c_int {
            return c.PEM_write_bio_ECPrivateKey(bio, c.EVP_PKEY_get0_EC_KEY(key_pair), null, null, 0, null, null);
        }
    }.write;

    const Slot = enum { anchor, leaf, issuer, key };
    const Source = struct { slot: Slot, label: [*:0]const u8, pem: []const u8, refused: anyerror };
    const sources = [_]Source{
        .{ .slot = .anchor, .label = "CERTIFICATE", .pem = try exportCertPem(harness.root_ca.cert, &cert_bufs[0]), .refused = error.CaLoadFailed },
        .{ .slot = .leaf, .label = "CERTIFICATE", .pem = try exportCertPem(harness.server_leaf.cert, &cert_bufs[1]), .refused = error.CertLoadFailed },
        .{ .slot = .issuer, .label = "CERTIFICATE", .pem = try exportCertPem(harness.inter_ca.cert, &cert_bufs[2]), .refused = error.CertChainMalformed },
        .{ .slot = .key, .label = "PRIVATE KEY", .pem = try exportKeyPem(harness.server_leaf.pkey, &key_bufs[0]), .refused = error.KeyLoadFailed },
        .{ .slot = .key, .label = "EC PRIVATE KEY", .pem = try writeKeyPemWith(&key_bufs[1], harness.server_leaf.pkey, ec_writer), .refused = error.KeyLoadFailed },
    };

    // Replaces one slot of an otherwise valid set with `der` re-encoded as PEM.
    const Set = struct {
        sources: []const Source,
        now: i64,
        pem_buf: [8192]u8 = undefined,
        chain_buf: [16384]u8 = undefined,

        fn load(self: *@This(), replaced: Source, der: []const u8) !void {
            defer std.crypto.secureZero(u8, &self.pem_buf);
            var pems: [4][]const u8 = undefined;
            for (self.sources[0..4], &pems) |source, *pem| pem.* = source.pem;
            pems[@backingInt(replaced.slot)] = try pemFromDer(&self.pem_buf, replaced.label, der);
            const chain = try std.fmt.bufPrint(&self.chain_buf, "{s}{s}", .{ pems[1], pems[2] });
            var identity = try initMtlsServerIdentity(pems[0], chain, pems[3], self.now);
            identity.deinit();
        }
    };
    var set: Set = .{ .sources = &sources, .now = now };
    var variant_buf: [8192]u8 = undefined;
    defer std.crypto.secureZero(u8, &variant_buf);
    for (sources) |source| {
        var blocks: PemBlocks = .{ .rest = source.pem };
        const decoded = try PemDer.decode((try blocks.next()).?);
        defer decoded.deinit();
        const der = decoded.bytes;

        // The decoded contents re-encoded in a fresh envelope are accepted.
        try set.load(source, der);
        // A truncated value.
        try std.testing.expectError(source.refused, set.load(source, der[0 .. der.len - 1]));
        // Zero padding, a NULL, or a second copy after the value.
        for ([_][]const u8{ &.{ 0, 0 }, &.{ 0x05, 0x00 }, der }) |extra| {
            const overlong = try std.fmt.bufPrint(&variant_buf, "{s}{s}", .{ der, extra });
            try std.testing.expectError(source.refused, set.load(source, overlong));
        }
        // The same value with its length in one more byte than DER allows.
        const wide = switch (der[1]) {
            0x00...0x7f => try std.fmt.bufPrint(&variant_buf, "{s}{s}", .{ &[_]u8{ 0x30, 0x81 }, der[1..] }),
            0x81 => try std.fmt.bufPrint(&variant_buf, "{s}{s}", .{ &[_]u8{ 0x30, 0x82, 0x00 }, der[2..] }),
            0x82 => try std.fmt.bufPrint(&variant_buf, "{s}{s}", .{ &[_]u8{ 0x30, 0x83, 0x00 }, der[2..] }),
            else => return error.UnexpectedFixtureLength,
        };
        try std.testing.expectError(source.refused, set.load(source, wide));
        // Bytes that are not a SEQUENCE.
        try std.testing.expectError(source.refused, set.load(source, &.{ 0x05, 0x00 }));
    }
    // A complete block with nothing inside.
    const empty_ca = "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n";
    try std.testing.expectError(error.CaLoadFailed, initMtlsServerIdentity(empty_ca, sources[1].pem, sources[3].pem, now));
    const empty_key = "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n";
    try std.testing.expectError(error.KeyLoadFailed, initMtlsServerIdentity(sources[0].pem, sources[1].pem, empty_key, now));
    try std.testing.expectEqual(@as(u32, 0), c.ERR_peek_error());

    // The generic PEM reader keeps accepting bytes after the value.
    var leaf_blocks: PemBlocks = .{ .rest = sources[1].pem };
    const leaf_der = try PemDer.decode((try leaf_blocks.next()).?);
    defer leaf_der.deinit();
    var key_blocks: PemBlocks = .{ .rest = sources[3].pem };
    const key_der = try PemDer.decode((try key_blocks.next()).?);
    defer key_der.deinit();
    var padded_buf: [2][4096]u8 = undefined;
    var padded_pem_buf: [2][8192]u8 = undefined;
    defer for (&padded_buf) |*buf| std.crypto.secureZero(u8, buf);
    defer for (&padded_pem_buf) |*buf| std.crypto.secureZero(u8, buf);
    const padded_leaf = try pemFromDer(&padded_pem_buf[0], "CERTIFICATE", try std.fmt.bufPrint(&padded_buf[0], "{s}\x00\x00", .{leaf_der.bytes}));
    const padded_key = try pemFromDer(&padded_pem_buf[1], "PRIVATE KEY", try std.fmt.bufPrint(&padded_buf[1], "{s}\x00\x00", .{key_der.bytes}));
    var imported = try importPem(padded_leaf, padded_key);
    defer imported.deinit();
    try std.testing.expectEqual(@as(c_int, 1), c.X509_check_private_key(imported.cert, imported.pkey));
}

/// Runs an in-memory handshake against `server_ctx` from a client presenting
/// `leaf` followed by `issuer`, and returns whether the server completed it.
fn serverAcceptsClient(server_ctx: *c.SSL_CTX, leaf: *const KeyCertPair, issuer: *c.X509) !bool {
    const cli_ctx = c.SSL_CTX_new(c.TLS_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(cli_ctx);
    if (c.SSL_CTX_use_certificate(cli_ctx, leaf.cert) != 1) return error.CertLoadFailed;
    if (c.SSL_CTX_use_PrivateKey(cli_ctx, leaf.pkey) != 1) return error.KeyLoadFailed;
    if (c.X509_up_ref(issuer) != 1) return error.CertLoadFailed;
    if (c.SSL_CTX_add_extra_chain_cert(cli_ctx, issuer) != 1) {
        c.X509_free(issuer);
        return error.CertLoadFailed;
    }
    const srv_ssl = c.SSL_new(server_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(srv_ssl);
    const cli_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(cli_ssl);
    var srv_int: ?*c.BIO = null;
    var srv_net: ?*c.BIO = null;
    var cli_int: ?*c.BIO = null;
    var cli_net: ?*c.BIO = null;
    if (c.BIO_new_bio_pair(&srv_int, 16384, &srv_net, 16384) != 1) return error.BioInitFailed;
    defer _ = c.BIO_free(srv_net);
    // srv_ssl owns srv_int from here, so a failed client pair cannot leak it.
    c.SSL_set_bio(srv_ssl, srv_int, srv_int);
    if (c.BIO_new_bio_pair(&cli_int, 16384, &cli_net, 16384) != 1) return error.BioInitFailed;
    defer _ = c.BIO_free(cli_net);
    c.SSL_set_bio(cli_ssl, cli_int, cli_int);
    c.SSL_set_accept_state(srv_ssl);
    c.SSL_set_connect_state(cli_ssl);
    defer c.ERR_clear_error();
    var srv_done = false;
    var cli_done = false;
    for (0..64) |_| {
        if (!cli_done and c.SSL_do_handshake(cli_ssl) == 1) cli_done = true;
        pumpBio(cli_net.?, srv_net.?);
        if (!srv_done and c.SSL_do_handshake(srv_ssl) == 1) srv_done = true;
        pumpBio(srv_net.?, cli_net.?);
        if (srv_done and cli_done) break;
    }
    return srv_done and c.SSL_get_verify_result(srv_ssl) == c.X509_V_OK;
}

test "an intermediate client CA is a trust anchor for clients issued under it" {
    if (!build_options.enable_tls) return;
    var harness = try LoopbackMtlsHarness.init("localhost", "DNS:localhost", "client", "URI:spiffe://sluice/client");
    defer harness.deinit();
    const now = std.Io.Clock.real.now(std.testing.io).toSeconds();
    var sibling = try generateCa("Sibling Intermediate CA", &harness.root_ca, 3, 3600);
    defer sibling.deinit();
    var sibling_client = try issueLeaf(&sibling, "sibling", "URI:spiffe://sluice/sibling", .client_auth, 20, 3600);
    defer sibling_client.deinit();
    var root_client = try issueLeaf(&harness.root_ca, "root-client", "URI:spiffe://sluice/root-client", .client_auth, 21, 3600);
    defer root_client.deinit();

    var pem_bufs: [3][4096]u8 = undefined;
    var key_buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &key_buf);
    const root = try exportCertPem(harness.root_ca.cert, &pem_bufs[0]);
    const inter = try exportCertPem(harness.inter_ca.cert, &pem_bufs[1]);
    const leaf = try exportCertPem(harness.server_leaf.cert, &pem_bufs[2]);
    const key = try exportKeyPem(harness.server_leaf.pkey, &key_buf);

    var identity = try initMtlsServerIdentity(inter, leaf, key, now);
    defer identity.deinit();
    const store = c.SSL_CTX_get_cert_store(@ptrCast(@alignCast(identity.ctx))) orelse return error.StoreInitFailed;
    try std.testing.expect(c.X509_VERIFY_PARAM_get_flags(c.X509_STORE_get0_param(store)) & c.X509_V_FLAG_PARTIAL_CHAIN != 0);
    // A listener context shares the store and its flags.
    const listener = c.SSL_CTX_new(c.TLS_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(listener);
    try copyServerCredentials(identity.ctx, listener);
    try std.testing.expectEqual(store, c.SSL_CTX_get_cert_store(listener).?);

    try std.testing.expect(try serverAcceptsClient(listener, &harness.client_leaf, harness.inter_ca.cert));
    // The intermediate's issuer and siblings are not trusted through it.
    try std.testing.expect(!try serverAcceptsClient(listener, &sibling_client, sibling.cert));
    try std.testing.expect(!try serverAcceptsClient(listener, &root_client, harness.root_ca.cert));

    // A root anchor still accepts every client that chains to it.
    var rooted = try initMtlsServerIdentity(root, leaf, key, now);
    defer rooted.deinit();
    const rooted_listener = c.SSL_CTX_new(c.TLS_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(rooted_listener);
    try copyServerCredentials(rooted.ctx, rooted_listener);
    try std.testing.expect(try serverAcceptsClient(rooted_listener, &harness.client_leaf, harness.inter_ca.cert));
    try std.testing.expect(try serverAcceptsClient(rooted_listener, &sibling_client, sibling.cert));
    try std.testing.expectEqual(@as(u32, 0), c.ERR_peek_error());
}

test "provisioned certificates must be current, CA-capable and linked" {
    if (!build_options.enable_tls) return;
    var harness = try LoopbackMtlsHarness.init("localhost", "DNS:localhost", "client", "URI:spiffe://sluice/client");
    defer harness.deinit();
    const now = std.Io.Clock.real.now(std.testing.io).toSeconds();

    var signer_only = try generateCaWithKeyUsage("Signing Only CA", &harness.root_ca, 3, 3600, "critical,digitalSignature");
    defer signer_only.deinit();
    var signer_only_leaf = try issueLeaf(&signer_only, "localhost", "DNS:localhost", .server_auth, 10, 3600);
    defer signer_only_leaf.deinit();
    // Same subject as the harness intermediate, but a different key.
    var impostor = try generateCa("Sluice Loopback Intermediate CA", &harness.root_ca, 4, 3600);
    defer impostor.deinit();
    var short_inter = try generateCa("Short Intermediate CA", &harness.root_ca, 5, 600);
    defer short_inter.deinit();
    var outlived_leaf = try issueLeaf(&short_inter, "localhost", "DNS:localhost", .server_auth, 11, 3600);
    defer outlived_leaf.deinit();
    var self_signed = try issueLeaf(null, "localhost", "DNS:localhost", .server_auth, 12, 3600);
    defer self_signed.deinit();
    var other_root = try generateCa("Separate Server Root", null, 6, 86400);
    defer other_root.deinit();
    var other_leaf = try issueLeaf(&other_root, "localhost", "DNS:localhost", .server_auth, 13, 3600);
    defer other_leaf.deinit();

    const Pems = struct {
        buf: [6][4096]u8 = undefined,
        used: usize = 0,
        fn cert(self: *@This(), x: *c.X509) ![]const u8 {
            defer self.used += 1;
            return exportCertPem(x, &self.buf[self.used]);
        }
    };
    var pems: Pems = .{};
    const root = try pems.cert(harness.root_ca.cert);
    const inter = try pems.cert(harness.inter_ca.cert);
    const leaf = try pems.cert(harness.server_leaf.cert);
    const client_leaf = try pems.cert(harness.client_leaf.cert);
    var key_bufs: [4][4096]u8 = undefined;
    defer for (&key_bufs) |*buf| std.crypto.secureZero(u8, buf);
    const key = try exportKeyPem(harness.server_leaf.pkey, &key_bufs[0]);
    const signer_only_key = try exportKeyPem(signer_only_leaf.pkey, &key_bufs[1]);
    const outlived_key = try exportKeyPem(outlived_leaf.pkey, &key_bufs[2]);
    const self_signed_key = try exportKeyPem(self_signed.pkey, &key_bufs[3]);

    var chain_buf: [16384]u8 = undefined;
    const chain = try std.fmt.bufPrint(&chain_buf, "{s}{s}", .{ leaf, inter });
    var identity = try initMtlsServerIdentity(root, chain, key, now);
    identity.deinit();

    // Validity periods of trust anchors, the leaf and its issuers.
    try std.testing.expectError(error.CaNotCurrentlyValid, initMtlsServerIdentity(root, chain, key, now + 2 * 86400));
    try std.testing.expectError(error.CaNotCurrentlyValid, initMtlsServerIdentity(root, chain, key, now - 3600));
    try std.testing.expectError(error.CertNotCurrentlyValid, initMtlsServerIdentity(root, chain, key, now + 7200));
    var pem_buf: [3][4096]u8 = undefined;
    var outlived_chain_buf: [8192]u8 = undefined;
    const outlived_chain = try std.fmt.bufPrint(&outlived_chain_buf, "{s}{s}", .{
        try exportCertPem(outlived_leaf.cert, &pem_buf[0]),
        try exportCertPem(short_inter.cert, &pem_buf[1]),
    });
    var outlived = try initMtlsServerIdentity(root, outlived_chain, outlived_key, now);
    outlived.deinit();
    try std.testing.expectError(error.CertNotCurrentlyValid, initMtlsServerIdentity(root, outlived_chain, outlived_key, now + 1200));

    var client_key_buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &client_key_buf);
    const client_key = try exportKeyPem(harness.client_leaf.pkey, &client_key_buf);
    try std.testing.expectError(error.CertServerPurpose, initMtlsServerIdentity(root, client_leaf, client_key, now));

    // Client trust anchors must be CA certificates that may sign certificates.
    try std.testing.expectError(error.CaNotCertificateAuthority, initMtlsServerIdentity(client_leaf, chain, key, now));
    const signer_only_pem = try exportCertPem(signer_only.cert, &pem_buf[2]);
    var bundle_buf: [8192]u8 = undefined;
    const mixed_bundle = try std.fmt.bufPrint(&bundle_buf, "{s}{s}", .{ root, signer_only_pem });
    try std.testing.expectError(error.CaNotCertificateAuthority, initMtlsServerIdentity(mixed_bundle, chain, key, now));

    // Every certificate after the leaf must be a CA that issued the one before it.
    var bad_buf: [16384]u8 = undefined;
    const leaf_as_issuer = try std.fmt.bufPrint(&bad_buf, "{s}{s}", .{ leaf, client_leaf });
    try std.testing.expectError(error.CertChainIssuerNotCa, initMtlsServerIdentity(root, leaf_as_issuer, key, now));
    var signer_only_chain_buf: [8192]u8 = undefined;
    const signer_only_chain = try std.fmt.bufPrint(&signer_only_chain_buf, "{s}{s}", .{
        try exportCertPem(signer_only_leaf.cert, &pem_buf[0]),
        signer_only_pem,
    });
    try std.testing.expectError(error.CertChainIssuerNotCa, initMtlsServerIdentity(root, signer_only_chain, signer_only_key, now));
    const skipped_issuer = try std.fmt.bufPrint(&bad_buf, "{s}{s}", .{ leaf, root });
    try std.testing.expectError(error.CertChainBroken, initMtlsServerIdentity(root, skipped_issuer, key, now));
    const reversed = try std.fmt.bufPrint(&bad_buf, "{s}{s}{s}", .{ leaf, root, inter });
    try std.testing.expectError(error.CertChainBroken, initMtlsServerIdentity(root, reversed, key, now));
    const impostor_chain = try std.fmt.bufPrint(&bad_buf, "{s}{s}", .{ leaf, try exportCertPem(impostor.cert, &pem_buf[1]) });
    try std.testing.expectError(error.CertChainBroken, initMtlsServerIdentity(root, impostor_chain, key, now));

    // The harness intermediate permits no non-self-issued CA below it.
    var subordinate = try generateCa("Subordinate", &harness.inter_ca, 14, 3600);
    defer subordinate.deinit();
    var below = try issueLeaf(&subordinate, "localhost", "DNS:localhost", .server_auth, 15, 3600);
    defer below.deinit();
    const over_depth = try std.fmt.bufPrint(&bad_buf, "{s}{s}{s}", .{
        try exportCertPem(below.cert, &pem_buf[0]),
        try exportCertPem(subordinate.cert, &pem_buf[1]),
        inter,
    });
    const below_key = try exportKeyPem(below.pkey, &client_key_buf);
    try std.testing.expectError(error.CertChainPathLength, initMtlsServerIdentity(root, over_depth, below_key, now));

    // A complete chain may include its root, a leaf may stand alone, and the
    // server chain may belong to a different trust domain than client anchors.
    var complete_buf: [16384]u8 = undefined;
    const complete = try std.fmt.bufPrint(&complete_buf, "{s}{s}{s}", .{ leaf, inter, root });
    var with_root = try initMtlsServerIdentity(root, complete, key, now);
    with_root.deinit();
    var alone = try initMtlsServerIdentity(root, leaf, key, now);
    alone.deinit();
    var self_signed_identity = try initMtlsServerIdentity(root, try exportCertPem(self_signed.cert, &pem_buf[0]), self_signed_key, now);
    self_signed_identity.deinit();
    var other_key_buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &other_key_buf);
    var other_chain_buf: [8192]u8 = undefined;
    const other_chain = try std.fmt.bufPrint(&other_chain_buf, "{s}{s}", .{
        try exportCertPem(other_leaf.cert, &pem_buf[1]),
        try exportCertPem(other_root.cert, &pem_buf[2]),
    });
    var separate = try initMtlsServerIdentity(root, other_chain, try exportKeyPem(other_leaf.pkey, &other_key_buf), now);
    try std.testing.expectEqual(try computeCertSha256(harness.root_ca.cert), separate.client_ca_sha256);
    separate.deinit();

    // The bundle digest covers every anchor in order.
    const two_anchors = try std.fmt.bufPrint(&bundle_buf, "{s}{s}", .{ root, inter });
    var bundled = try initMtlsServerIdentity(two_anchors, chain, key, now);
    defer bundled.deinit();
    var expected = std.crypto.hash.sha2.Sha256.init(.{});
    try hashCertDer(&expected, harness.root_ca.cert);
    try hashCertDer(&expected, harness.inter_ca.cert);
    try std.testing.expectEqual(expected.finalResult(), bundled.client_ca_sha256);
    try std.testing.expect(!std.mem.eql(u8, &bundled.client_ca_sha256, &try computeCertSha256(harness.root_ca.cert)));
    try std.testing.expectEqual(@as(u32, 0), c.ERR_peek_error());
}

test "generateCsrDer emits valid DER-encoded PKCS#10 CSR" {
    if (!build_options.enable_tls) return;
    var der_buf: [2048]u8 = undefined;
    const res = try generateCsrDer("example.test", &der_buf);
    defer c.EVP_PKEY_free(res.pkey);
    try std.testing.expect(res.der_len > 100);
    // ASN.1 SEQUENCE tag
    try std.testing.expectEqual(@as(u8, 0x30), der_buf[0]);
}

test "computeIssuerSha256 distinguishes leaves issued by different CAs even when serial numbers match" {
    if (!build_options.enable_tls) return;
    var ca_a = try generateCa("Sluice Root CA Alpha", null, 1, 86400);
    defer ca_a.deinit();
    var ca_b = try generateCa("Sluice Root CA Beta", null, 1, 86400);
    defer ca_b.deinit();

    var leaf_a1 = try issueLeaf(&ca_a, "svc.example.com", "DNS:svc.example.com", .client_auth, 42, 3600);
    defer leaf_a1.deinit();
    var leaf_a2 = try issueLeaf(&ca_a, "other.example.com", "DNS:other.example.com", .client_auth, 99, 3600);
    defer leaf_a2.deinit();
    var leaf_b1 = try issueLeaf(&ca_b, "svc.example.com", "DNS:svc.example.com", .client_auth, 42, 3600);
    defer leaf_b1.deinit();

    const iss_a1 = try computeIssuerSha256(leaf_a1.cert);
    const iss_a2 = try computeIssuerSha256(leaf_a2.cert);
    const iss_b1 = try computeIssuerSha256(leaf_b1.cert);

    try std.testing.expectEqualSlices(u8, &iss_a1, &iss_a2);
    try std.testing.expect(!std.mem.eql(u8, &iss_a1, &iss_b1));
}

test "computeSubjectSha256 on root and intermediate CAs matches computeIssuerSha256 on issued leaves" {
    if (!build_options.enable_tls) return;
    var root_ca = try generateCa("root-ca-1", null, 1, 3600);
    defer root_ca.deinit();
    var inter_ca = try generateCa("inter-ca-1", &root_ca, 2, 3600);
    defer inter_ca.deinit();
    var leaf_from_root = try issueLeaf(&root_ca, "leaf-r", "DNS:leaf-r.local", .server_auth, 10, 3600);
    defer leaf_from_root.deinit();
    var leaf_from_inter = try issueLeaf(&inter_ca, "leaf-i", "DNS:leaf-i.local", .server_auth, 10, 3600);
    defer leaf_from_inter.deinit();

    const root_subj = try computeSubjectSha256(root_ca.cert);
    const inter_subj = try computeSubjectSha256(inter_ca.cert);
    const leaf_r_iss = try computeIssuerSha256(leaf_from_root.cert);
    const leaf_i_iss = try computeIssuerSha256(leaf_from_inter.cert);

    try std.testing.expectEqual(root_subj, leaf_r_iss);
    try std.testing.expectEqual(inter_subj, leaf_i_iss);
    try std.testing.expect(!std.mem.eql(u8, &root_subj, &inter_subj));
    // Intermediate CA's issuer is the root CA, NOT the intermediate itself.
    try std.testing.expectEqual(root_subj, try computeIssuerSha256(inter_ca.cert));
}

test "exportCertPem and exportKeyPem reject undersized buffers instead of truncating" {
    if (!build_options.enable_tls) return;
    var leaf = try issueLeaf(null, "pem-bounds", "DNS:pem-bounds.local", .server_auth, 1, 3600);
    defer leaf.deinit();

    var full_cert: [4096]u8 = undefined;
    const cert_pem = try exportCertPem(leaf.cert, &full_cert);
    try std.testing.expect(cert_pem.len > 64);

    var full_key: [4096]u8 = undefined;
    const key_pem = try exportKeyPem(leaf.pkey, &full_key);
    defer std.crypto.secureZero(u8, &full_key);
    try std.testing.expect(key_pem.len > 64);

    var short_cert: [4096]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, exportCertPem(leaf.cert, short_cert[0 .. cert_pem.len - 1]));
    var short_key: [4096]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, exportKeyPem(leaf.pkey, short_key[0 .. key_pem.len - 1]));

    // Exact-size buffers must succeed without truncation.
    const exact_cert = try exportCertPem(leaf.cert, short_cert[0..cert_pem.len]);
    try std.testing.expectEqualStrings(cert_pem, exact_cert);
    const exact_key = try exportKeyPem(leaf.pkey, short_key[0..key_pem.len]);
    defer std.crypto.secureZero(u8, short_key[0..key_pem.len]);
    try std.testing.expectEqualStrings(key_pem, exact_key);
}

test "serverIdentityCoversHost rejects multiple exact SANs for a wildcard hostname" {
    if (!build_options.enable_tls) return;
    const now = std.Io.Clock.real.now(std.testing.io).toSeconds();
    var two_exact = try issueLeaf(null, "a.wild.test", "DNS:a.wild.test,DNS:b.wild.test", .server_auth, 701, 3600);
    defer two_exact.deinit();
    var cert_buf: [4096]u8 = undefined;
    var key_buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &key_buf);
    var id = try initServerIdentity(
        try exportCertPem(two_exact.cert, &cert_buf),
        try exportKeyPem(two_exact.pkey, &key_buf),
        now,
    );
    defer id.deinit();
    try std.testing.expect(try serverIdentityCoversHost(id.ctx, "a.wild.test"));
    try std.testing.expect(try serverIdentityCoversHost(id.ctx, "b.wild.test"));
    try std.testing.expect(!try serverIdentityCoversHost(id.ctx, "*.wild.test"));

    var real_wild = try issueLeaf(null, "*.wild.test", "DNS:*.wild.test", .server_auth, 702, 3600);
    defer real_wild.deinit();
    var wild_id = try initServerIdentity(
        try exportCertPem(real_wild.cert, &cert_buf),
        try exportKeyPem(real_wild.pkey, &key_buf),
        now,
    );
    defer wild_id.deinit();
    try std.testing.expect(try serverIdentityCoversHost(wild_id.ctx, "*.wild.test"));
    try std.testing.expect(!try serverIdentityCoversHost(wild_id.ctx, "*.other.test"));
}

test "initServerIdentity rejects issuer name constraints violations and unhandled critical extensions" {
    if (!build_options.enable_tls) return;
    const now = std.Io.Clock.real.now(std.testing.io).toSeconds();

    // Constrained CA permitting only .allowed.test
    var constrained_ca: KeyCertPair = blk: {
        const ca_pkey = try generateEcP256Key();
        errdefer c.EVP_PKEY_free(ca_pkey);
        const ca_cert = c.X509_new() orelse return error.CertInitFailed;
        errdefer c.X509_free(ca_cert);
        _ = c.X509_set_version(ca_cert, 2);
        _ = c.ASN1_INTEGER_set(c.X509_get_serialNumber(ca_cert), 710);
        _ = c.X509_gmtime_adj(c.X509_getm_notBefore(ca_cert), -300);
        _ = c.X509_gmtime_adj(c.X509_getm_notAfter(ca_cert), 3600);
        _ = c.X509_set_pubkey(ca_cert, ca_pkey);
        const ca_name = c.X509_get_subject_name(ca_cert);
        _ = c.X509_NAME_add_entry_by_txt(ca_name, "CN", c.MBSTRING_ASC, "Constrained CA", -1, -1, 0);
        _ = c.X509_set_issuer_name(ca_cert, ca_name);
        try addExt(ca_cert, ca_cert, c.NID_basic_constraints, "critical,CA:TRUE");
        try addExt(ca_cert, ca_cert, c.NID_key_usage, "critical,keyCertSign,cRLSign");
        try addExt(ca_cert, ca_cert, c.NID_name_constraints, "critical,permitted;DNS:.allowed.test");
        if (c.X509_sign(ca_cert, ca_pkey, c.EVP_sha256()) == 0) return error.SignFailed;
        break :blk .{ .cert = ca_cert, .pkey = ca_pkey };
    };
    defer constrained_ca.deinit();

    var denied = try issueLeaf(&constrained_ca, "denied.test", "DNS:denied.test", .server_auth, 711, 3600);
    defer denied.deinit();
    var allowed = try issueLeaf(&constrained_ca, "ok.allowed.test", "DNS:ok.allowed.test", .server_auth, 712, 3600);
    defer allowed.deinit();

    var pem_a: [4096]u8 = undefined;
    var pem_b: [4096]u8 = undefined;
    var chain_buf: [8192]u8 = undefined;
    var key_buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &key_buf);

    const ca_pem = try exportCertPem(constrained_ca.cert, &pem_b);
    const denied_chain = try std.fmt.bufPrint(&chain_buf, "{s}{s}", .{ try exportCertPem(denied.cert, &pem_a), ca_pem });
    try std.testing.expectError(error.CertNameConstraint, initServerIdentity(denied_chain, try exportKeyPem(denied.pkey, &key_buf), now));

    const allowed_chain = try std.fmt.bufPrint(&chain_buf, "{s}{s}", .{ try exportCertPem(allowed.cert, &pem_a), ca_pem });
    var ok_id = try initServerIdentity(allowed_chain, try exportKeyPem(allowed.pkey, &key_buf), now);
    ok_id.deinit();

    // Standalone leaf with an unknown critical extension
    const crit_pkey = try generateEcP256Key();
    defer c.EVP_PKEY_free(crit_pkey);
    const crit_cert = c.X509_new() orelse return error.CertInitFailed;
    defer c.X509_free(crit_cert);
    _ = c.X509_set_version(crit_cert, 2);
    _ = c.ASN1_INTEGER_set(c.X509_get_serialNumber(crit_cert), 713);
    _ = c.X509_gmtime_adj(c.X509_getm_notBefore(crit_cert), -300);
    _ = c.X509_gmtime_adj(c.X509_getm_notAfter(crit_cert), 3600);
    _ = c.X509_set_pubkey(crit_cert, crit_pkey);
    const crit_name = c.X509_get_subject_name(crit_cert);
    _ = c.X509_NAME_add_entry_by_txt(crit_name, "CN", c.MBSTRING_ASC, "crit.test", -1, -1, 0);
    _ = c.X509_set_issuer_name(crit_cert, crit_name);
    try addExt(crit_cert, crit_cert, c.NID_basic_constraints, "critical,CA:FALSE");
    try addExt(crit_cert, crit_cert, c.NID_subject_alt_name, "DNS:crit.test");
    const ext = c.X509V3_EXT_nconf(null, null, "1.2.3.4.5.6.7", "critical,DER:0500") orelse return error.CertInitFailed;
    defer c.X509_EXTENSION_free(ext);
    if (c.X509_add_ext(crit_cert, ext, -1) != 1) return error.CertInitFailed;
    if (c.X509_sign(crit_cert, crit_pkey, c.EVP_sha256()) == 0) return error.SignFailed;

    try std.testing.expectError(
        error.CertCriticalExtension,
        initServerIdentity(try exportCertPem(crit_cert, &pem_a), try exportKeyPem(crit_pkey, &key_buf), now),
    );
}
