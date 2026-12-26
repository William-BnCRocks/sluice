//! Certificate decoding and path policy for the derived core HTTPS TLS client.
//!
//! `std.crypto.Certificate.parse` follows DER offsets without bounds checks,
//! accepts lengths that are not minimal and reads only some fields: it never
//! compares the two signature algorithm identifiers, it matches tags by number
//! without their class and it treats a legacy object identifier as
//! subjectAltName. So every certificate the client uses, from the peer or from
//! a trust anchor, is first decoded here with a bounds-checked strict DER reader
//! against a narrow certificate profile. Only then does std parse the same
//! isolated bytes, and each field it returns must be the exact byte range this
//! decoder found. Signature, validity and host name checks stay with std.
//!
//! The profile accepts X.509 v3 certificates with:
//! - RSA keys of exactly 2048, 3072 or 4096 bits, P-256 and P-384 EC keys in
//!   uncompressed form, and Ed25519 keys;
//! - RSA PKCS #1 v1.5 signatures with SHA-256, SHA-384 or SHA-512, ECDSA with
//!   SHA-256, SHA-384 or SHA-512, and Ed25519. A trust anchor's own signature
//!   is never checked, so an anchor may also be signed with SHA-1 and RSA;
//! - UTCTime or GeneralizedTime validity in whole seconds with `Z`;
//! - names made of directory strings, and DNS names (letters, digits, hyphens,
//!   an optional leftmost `*` label) or 4- or 16-byte IP addresses in
//!   subjectAltName. Other subjectAltName entries are only checked for their
//!   tag and DER length, and a critical subjectAltName may not contain them;
//! - an empty subject only with a critical subjectAltName (RFC 5280 4.1.2.6).
//!
//! Path policy, applied to every certificate the server sends and to the trust
//! anchor that ends the path: issuers must be CAs with keyCertSign when key
//! usage is present and must permit the number of non-self-issued
//! intermediates below them. The leaf must not be a CA, must allow digital
//! signatures and must not allow keyCertSign when key usage is present. When
//! extended key usage is present it must allow TLS server authentication. A
//! host name check needs at least one DNS or IP subjectAltName; the subject
//! common name is never used. Unknown critical extensions, duplicate
//! extensions, name constraints, policy mappings, policy constraints, inhibit
//! anyPolicy and the legacy subjectAltName and basicConstraints identifiers
//! fail closed. Everything outside the profile is refused, so some valid
//! certificates are rejected.
const std = @import("std");
const Certificate = std.crypto.Certificate;

pub const Error = error{TlsCertificateNotVerified};
const invalid = error.TlsCertificateNotVerified;

/// Certificates larger than this are refused before decoding.
pub const max_certificate_len = 64 * 1024;

/// The system root loader shared by the derived client and its callers; see
/// `system_roots.zig`.
pub const rescanSystemRoots = @import("system_roots.zig").rescanSystemRoots;

test {
    _ = @import("system_roots.zig");
}

const Element = struct {
    tag: u8,
    encoded: []const u8,
    value: []const u8,
};

// DER lengths are definite and minimally encoded and tags fit in one byte.
// Each nested cursor is bounded by its parent, so a field cannot extend into
// the next field or the next certificate.
fn next(rest: *[]const u8) Error!Element {
    const bytes = rest.*;
    if (bytes.len < 2 or bytes[0] == 0 or bytes[0] & 0x1f == 0x1f) return invalid;
    var header: usize = 2;
    var len: usize = bytes[1];
    if (len >= 0x80) {
        const count = len & 0x7f;
        if (count == 0 or count > 3 or count > bytes.len - header or bytes[header] == 0) return invalid;
        len = 0;
        for (bytes[header..][0..count]) |byte| len = (len << 8) | byte;
        if (len < 128) return invalid;
        header += count;
    }
    if (len > bytes.len - header) return invalid;
    const end = header + len;
    rest.* = bytes[end..];
    return .{ .tag = bytes[0], .encoded = bytes[0..end], .value = bytes[header..end] };
}

fn take(rest: *[]const u8, tag: u8) Error!Element {
    const elem = try next(rest);
    if (elem.tag != tag) return invalid;
    return elem;
}

fn single(bytes: []const u8, tag: u8) Error![]const u8 {
    var rest = bytes;
    const elem = try take(&rest, tag);
    if (rest.len != 0) return invalid;
    return elem.value;
}

fn oid(rest: *[]const u8) Error![]const u8 {
    const value = (try take(rest, 0x06)).value;
    if (value.len == 0 or value.len > 128) return invalid;
    var first = true;
    for (value) |byte| {
        if (first and byte == 0x80) return invalid;
        first = byte & 0x80 == 0;
    }
    if (!first) return invalid;
    return value;
}

/// A non-negative, minimally encoded INTEGER. Returns the magnitude without
/// a leading sign byte.
fn unsigned(rest: *[]const u8, max_len: usize) Error![]const u8 {
    const value = (try take(rest, 0x02)).value;
    if (value.len == 0 or value[0] & 0x80 != 0) return invalid;
    if (value.len > 1 and value[0] == 0 and value[1] & 0x80 == 0) return invalid;
    const magnitude = if (value.len > 1 and value[0] == 0) value[1..] else value;
    if (magnitude.len > max_len) return invalid;
    return magnitude;
}

/// A BIT STRING of whole bytes. Returns the bytes after the unused-bit count.
fn bytesOfBits(rest: *[]const u8) Error![]const u8 {
    const value = (try take(rest, 0x03)).value;
    if (value.len < 2 or value[0] != 0) return invalid;
    return value[1..];
}

/// Same bytes at the same address: std read exactly the range decoded here.
fn same(a: []const u8, b: []const u8) bool {
    return a.ptr == b.ptr and a.len == b.len;
}

pub const Use = enum {
    /// Sent by the peer; its signature is verified.
    peer,
    /// A trust anchor; its own signature is not used.
    anchor,
};

const SignatureAlgorithm = struct {
    encoded: []const u8,
    algorithm: Certificate.Algorithm,
    anchor_only: bool = false,
};

// Complete AlgorithmIdentifier encodings. RSA parameters are NULL and ECDSA
// and Ed25519 parameters are absent (RFC 4055, RFC 5758, RFC 8410).
const signature_algorithms = [_]SignatureAlgorithm{
    .{ .encoded = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00", .algorithm = .sha256WithRSAEncryption },
    .{ .encoded = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0c\x05\x00", .algorithm = .sha384WithRSAEncryption },
    .{ .encoded = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0d\x05\x00", .algorithm = .sha512WithRSAEncryption },
    .{ .encoded = "\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02", .algorithm = .ecdsa_with_SHA256 },
    .{ .encoded = "\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x03", .algorithm = .ecdsa_with_SHA384 },
    .{ .encoded = "\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x04", .algorithm = .ecdsa_with_SHA512 },
    .{ .encoded = "\x30\x05\x06\x03\x2b\x65\x70", .algorithm = .curveEd25519 },
    .{ .encoded = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x05\x05\x00", .algorithm = .sha1WithRSAEncryption, .anchor_only = true },
};

/// The TBSCertificate and outer signature algorithms must be byte-identical
/// (RFC 5280 4.1.1.2); std reads only the outer one.
fn signatureAlgorithm(inner: []const u8, outer: []const u8, use: Use) Error!Certificate.Algorithm {
    if (!std.mem.eql(u8, inner, outer)) return invalid;
    for (signature_algorithms) |known| {
        if (std.mem.eql(u8, known.encoded, outer)) {
            if (known.anchor_only and use != .anchor) return invalid;
            return known.algorithm;
        }
    }
    return invalid;
}

const KeyAlgorithm = struct {
    encoded: []const u8,
    algorithm: Certificate.Parsed.PubKeyAlgo,
};

const key_algorithms = [_]KeyAlgorithm{
    .{ .encoded = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00", .algorithm = .rsaEncryption },
    .{ .encoded = "\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07", .algorithm = .{ .X9_62_id_ecPublicKey = .X9_62_prime256v1 } },
    .{ .encoded = "\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x05\x2b\x81\x04\x00\x22", .algorithm = .{ .X9_62_id_ecPublicKey = .secp384r1 } },
    .{ .encoded = "\x30\x05\x06\x03\x2b\x65\x70", .algorithm = .curveEd25519 },
};

fn keyAlgorithm(encoded: []const u8) Error!Certificate.Parsed.PubKeyAlgo {
    for (key_algorithms) |known| if (std.mem.eql(u8, known.encoded, encoded)) return known.algorithm;
    return invalid;
}

fn rsaModulusLen(len: usize) bool {
    return len == 256 or len == 384 or len == 512;
}

/// A minimal INTEGER magnitude of 256, 384 or 512 bytes whose top bit is set,
/// so the modulus has exactly 2048, 3072 or 4096 bits.
fn rsaModulus(modulus: []const u8) bool {
    return rsaModulusLen(modulus.len) and modulus[0] & 0x80 != 0;
}

/// An RSA signature is exactly as long as the modulus (RFC 8017 8.2.2). std's
/// TLS handshake verifier copies the signature into a modulus-sized array
/// without comparing the lengths, so the derived client checks this first.
pub fn rsaHandshakeSignature(modulus_len: usize, signature_len: usize) bool {
    return rsaModulusLen(modulus_len) and signature_len == modulus_len;
}

/// The key bytes std hands to its RSA, ECDSA and Ed25519 code.
fn checkKey(algorithm: Certificate.Parsed.PubKeyAlgo, key: []const u8) Error!void {
    switch (algorithm) {
        .rsaEncryption => {
            // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
            var fields = try single(key, 0x30);
            const modulus = try unsigned(&fields, 512);
            const exponent = try unsigned(&fields, 4);
            if (fields.len != 0) return invalid;
            if (!rsaModulus(modulus)) return invalid;
            if (modulus[modulus.len - 1] & 1 == 0 or exponent[exponent.len - 1] & 1 == 0) return invalid;
            if (exponent.len == 1 and exponent[0] < 3) return invalid;
        },
        .X9_62_id_ecPublicKey => |curve| {
            const coordinate: usize = switch (curve) {
                .X9_62_prime256v1 => 32,
                .secp384r1 => 48,
                .secp521r1 => return invalid,
            };
            if (key.len != 1 + 2 * coordinate or key[0] != 0x04) return invalid;
        },
        .curveEd25519 => if (key.len != 32) return invalid,
        .rsassa_pss => return invalid,
    }
}

fn checkSignature(algorithm: Certificate.Algorithm, signature: []const u8) Error!void {
    switch (algorithm) {
        .sha1WithRSAEncryption, .sha256WithRSAEncryption, .sha384WithRSAEncryption, .sha512WithRSAEncryption => {
            if (!rsaModulusLen(signature.len)) return invalid;
        },
        .ecdsa_with_SHA256, .ecdsa_with_SHA384, .ecdsa_with_SHA512 => {
            // ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }
            var fields = try single(signature, 0x30);
            _ = try unsigned(&fields, 48);
            _ = try unsigned(&fields, 48);
            if (fields.len != 0) return invalid;
        },
        .curveEd25519 => if (signature.len != 64) return invalid,
        else => return invalid,
    }
}

/// Name ::= SEQUENCE OF RelativeDistinguishedName, each a non-empty SET OF
/// { type OBJECT IDENTIFIER, value DirectoryString-like }.
fn name(rest: *[]const u8) Error![]const u8 {
    const elem = try take(rest, 0x30);
    var rdns = elem.value;
    while (rdns.len != 0) {
        var rdn = (try take(&rdns, 0x31)).value;
        if (rdn.len == 0) return invalid;
        while (rdn.len != 0) {
            var attribute = (try take(&rdn, 0x30)).value;
            _ = try oid(&attribute);
            const value = try next(&attribute);
            if (attribute.len != 0) return invalid;
            switch (value.tag) {
                // UTF8, Numeric, Printable, Teletex, IA5, Visible, Universal, BMP
                0x0c, 0x12, 0x13, 0x14, 0x16, 0x1a, 0x1c, 0x1e => {},
                else => return invalid,
            }
        }
    }
    return elem.value;
}

fn digits(text: []const u8) Error!u16 {
    var value: u16 = 0;
    for (text) |c| {
        if (c < '0' or c > '9') return invalid;
        value = value * 10 + (c - '0');
    }
    return value;
}

/// UTCTime `YYMMDDHHMMSSZ` or GeneralizedTime `YYYYMMDDHHMMSSZ` (RFC 5280
/// 4.1.2.5): whole seconds, UTC, a real calendar date from 1970 on.
fn time(rest: *[]const u8) Error!void {
    const elem = try next(rest);
    const text = elem.value;
    const year: u16, const tail = switch (elem.tag) {
        0x17 => blk: {
            if (text.len != 13) return invalid;
            const yy = try digits(text[0..2]);
            break :blk .{ if (yy < 50) 2000 + yy else 1900 + yy, text[2..] };
        },
        0x18 => blk: {
            if (text.len != 15) return invalid;
            break :blk .{ try digits(text[0..4]), text[4..] };
        },
        else => return invalid,
    };
    if (year < 1970 or tail[10] != 'Z') return invalid;
    const month = try digits(tail[0..2]);
    const day = try digits(tail[2..4]);
    if (month < 1 or month > 12 or day < 1) return invalid;
    const leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0);
    const month_days = [12]u16{ 31, if (leap) 29 else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (day > month_days[month - 1]) return invalid;
    if (try digits(tail[4..6]) > 23 or try digits(tail[6..8]) > 59 or try digits(tail[8..10]) > 59) return invalid;
}

/// RFC 1123 host names in ASCII: letters, digits and inner hyphens, labels of
/// 1 to 63 bytes, no trailing dot. A wildcard is a whole leftmost `*` label
/// above at least two more labels.
fn canonicalDnsName(dns: []const u8) bool {
    if (dns.len == 0 or dns.len > 253) return false;
    var labels = std.mem.splitScalar(u8, dns, '.');
    var count: usize = 0;
    var wildcard = false;
    while (labels.next()) |label| : (count += 1) {
        if (count == 0 and std.mem.eql(u8, label, "*")) {
            wildcard = true;
            continue;
        }
        if (label.len == 0 or label.len > 63 or label[0] == '-' or label[label.len - 1] == '-') return false;
        for (label) |c| if (!std.ascii.isAlphanumeric(c) and c != '-') return false;
    }
    return !wildcard or count >= 3;
}

const key_cert_sign: u8 = 0x04;
const digital_signature: u8 = 0x80;

const Policy = struct {
    is_ca: bool = false,
    path_len: ?u32 = null,
    usage: ?u8 = null,
    server_auth: bool = true,
    /// subjectAltName extnValue contents, the bytes std matches host names in.
    san: ?[]const u8 = null,
    san_critical: bool = false,
    /// DNS and IP entries in subjectAltName.
    identities: u32 = 0,

    fn require(self: Policy, issuer: bool, intermediates_below: u32) Error!void {
        if (self.is_ca != issuer or !self.server_auth) return invalid;
        if (self.usage) |usage| {
            if (issuer) {
                if (usage & key_cert_sign == 0) return invalid;
            } else if (usage & digital_signature == 0 or usage & key_cert_sign != 0) return invalid;
        }
        if (self.path_len) |max| if (!issuer or intermediates_below > max) return invalid;
    }

    fn readExtensions(bytes: []const u8) Error!Policy {
        var policy: Policy = .{};
        var fields = try single(bytes, 0x30);
        if (fields.len == 0) return invalid;
        var seen: [64][]const u8 = undefined;
        var count: usize = 0;
        while (fields.len != 0) {
            var ext = (try take(&fields, 0x30)).value;
            const id = try oid(&ext);
            if (count == seen.len) return invalid;
            for (seen[0..count]) |prior| if (std.mem.eql(u8, id, prior)) return invalid;
            seen[count] = id;
            count += 1;

            // DER omits the default FALSE, so a present flag must be TRUE.
            const critical = ext.len != 0 and ext[0] == 0x01;
            if (critical and !std.mem.eql(u8, (try take(&ext, 0x01)).value, "\xff")) return invalid;
            const value = try single(ext, 0x04);
            if (id.len != 3 or id[0] != 0x55 or id[1] != 0x1d) {
                if (critical) return invalid;
                continue;
            }
            switch (id[2]) {
                19 => {
                    var basic = try single(value, 0x30);
                    if (basic.len != 0 and basic[0] == 0x01) {
                        if (!std.mem.eql(u8, (try take(&basic, 0x01)).value, "\xff")) return invalid;
                        policy.is_ca = true;
                    }
                    if (basic.len != 0) {
                        if (!policy.is_ca) return invalid;
                        const limit = try unsigned(&basic, 4);
                        if (basic.len != 0) return invalid;
                        var n: u32 = 0;
                        for (limit) |byte| n = (n << 8) | byte;
                        policy.path_len = n;
                    }
                },
                15 => {
                    const bits = try single(value, 0x03);
                    if (bits.len < 2 or bits.len > 3 or bits[0] > 7 or
                        (bits.len == 3 and (bits[0] != 7 or bits[2] != 0x80))) return invalid;
                    const last = bits[bits.len - 1];
                    if (last == 0 or @ctz(last) != bits[0]) return invalid;
                    policy.usage = bits[1];
                },
                37 => {
                    var purposes = try single(value, 0x30);
                    if (purposes.len == 0) return invalid;
                    policy.server_auth = false;
                    while (purposes.len != 0) {
                        const purpose = try oid(&purposes);
                        if (std.mem.eql(u8, purpose, "\x2b\x06\x01\x05\x05\x07\x03\x01") or
                            std.mem.eql(u8, purpose, "\x55\x1d\x25\x00")) policy.server_auth = true;
                    }
                },
                17 => {
                    var names = try single(value, 0x30);
                    if (names.len == 0) return invalid;
                    policy.san = value;
                    policy.san_critical = critical;
                    // std picks DNS and IP entries by tag number alone, so
                    // every entry must carry its exact context-specific tag.
                    while (names.len != 0) {
                        const general = try next(&names);
                        switch (general.tag) {
                            0x82 => {
                                if (!canonicalDnsName(general.value)) return invalid;
                                policy.identities += 1;
                            },
                            0x87 => {
                                if (general.value.len != 4 and general.value.len != 16) return invalid;
                                policy.identities += 1;
                            },
                            // otherName, rfc822Name, x400Address, directoryName,
                            // ediPartyName, URI, registeredID
                            0xa0, 0x81, 0xa3, 0xa4, 0xa5, 0x86, 0x88 => if (critical) return invalid,
                            else => return invalid,
                        }
                    }
                },
                // 7 and 10 are the obsolete subjectAltName and basicConstraints
                // identifiers; std reads 7 as subjectAltName. The others are
                // restrictions whose semantics are not implemented.
                7, 10, 30, 33, 36, 54 => return invalid,
                else => if (critical) return invalid,
            }
        }
        return policy;
    }

    /// An empty subject leaves subjectAltName as the only name, so it must be
    /// present and critical (RFC 5280 4.1.2.6); readExtensions refuses an
    /// empty one.
    fn named(self: Policy, subject: []const u8) bool {
        return subject.len != 0 or (self.san != null and self.san_critical);
    }
};

const Decoded = struct {
    tbs: []const u8,
    issuer: []const u8,
    subject: []const u8,
    /// SubjectPublicKeyInfo with its header, the bytes a key pin digests.
    spki: []const u8,
    key_algorithm: Certificate.Parsed.PubKeyAlgo,
    key: []const u8,
    signature_algorithm: Certificate.Algorithm,
    signature: []const u8,
    policy: Policy,
};

/// Strict decoding of every field std reads, in std's order.
fn decode(encoded: []const u8, use: Use) Error!Decoded {
    if (encoded.len > max_certificate_len) return invalid;
    var cert = try single(encoded, 0x30);
    const tbs = try take(&cert, 0x30);
    const outer_algorithm = (try take(&cert, 0x30)).encoded;
    const signature = try bytesOfBits(&cert);
    if (cert.len != 0) return invalid;

    var fields = tbs.value;
    if (!std.mem.eql(u8, (try take(&fields, 0xa0)).value, "\x02\x01\x02")) return invalid; // v3
    _ = try unsigned(&fields, 20); // serialNumber (RFC 5280 4.1.2.2)
    const inner_algorithm = (try take(&fields, 0x30)).encoded;
    const signature_algorithm = try signatureAlgorithm(inner_algorithm, outer_algorithm, use);
    const issuer = try name(&fields);
    if (issuer.len == 0) return invalid;
    var validity = (try take(&fields, 0x30)).value;
    try time(&validity);
    try time(&validity);
    if (validity.len != 0) return invalid;
    const subject = try name(&fields);
    const public_key_info = try take(&fields, 0x30);
    var spki = public_key_info.value;
    const key_algorithm = try keyAlgorithm((try take(&spki, 0x30)).encoded);
    const key = try bytesOfBits(&spki);
    if (spki.len != 0) return invalid;
    try checkKey(key_algorithm, key);
    try checkSignature(signature_algorithm, signature);
    // Unique identifiers are outside the profile; only extensions may follow.
    const policy = if (fields.len == 0) Policy{} else try Policy.readExtensions(try single(fields, 0xa3));
    if (!policy.named(subject)) return invalid;
    return .{
        .tbs = tbs.encoded,
        .issuer = issuer,
        .subject = subject,
        .spki = public_key_info.encoded,
        .key_algorithm = key_algorithm,
        .key = key,
        .signature_algorithm = signature_algorithm,
        .signature = signature,
        .policy = policy,
    };
}

const Checked = struct {
    parsed: Certificate.Parsed,
    spki: []const u8,
    policy: Policy,

    fn require(self: Checked, issuer: bool, intermediates_below: u32) Error!void {
        if (issuer and self.parsed.subject().len == 0) return invalid;
        try self.policy.require(issuer, intermediates_below);
    }

    fn selfIssued(self: Checked) bool {
        return std.mem.eql(u8, self.parsed.issuer(), self.parsed.subject());
    }
};

/// The only way this module lets std parse a certificate: decode `encoded`
/// strictly, let std parse the same bytes and require identical fields.
fn check(encoded: []const u8, use: Use) Error!Checked {
    const d = try decode(encoded, use);
    const parsed = Certificate.parse(.{ .buffer = encoded, .index = 0 }) catch return invalid;
    const san = d.policy.san orelse encoded[0..0];
    if (parsed.version != .v3 or parsed.signature_algorithm != d.signature_algorithm or
        !std.meta.eql(parsed.pub_key_algo, d.key_algorithm) or
        !same(parsed.message(), d.tbs) or !same(parsed.issuer(), d.issuer) or
        !same(parsed.subject(), d.subject) or !same(parsed.pubKey(), d.key) or
        !same(parsed.signature(), d.signature) or
        parsed.subjectAltName().len != san.len or (san.len != 0 and !same(parsed.subjectAltName(), san)) or
        parsed.validity.not_before > parsed.validity.not_after) return invalid;
    return .{ .parsed = parsed, .spki = d.spki, .policy = d.policy };
}

/// One TLS certificate path, from the leaf to the chosen trust anchor.
pub const Path = struct {
    /// Apply issuer and leaf roles (CA bundle verification).
    roles: bool,
    /// The leaf will be matched against a host name.
    host_identity: bool,
    intermediates_below: u32 = 0,
    /// SHA-256 of the leaf's SubjectPublicKeyInfo.
    leaf_spki: ?[32]u8 = null,

    pub fn init(roles: bool, host_identity: bool) Path {
        return .{ .roles = roles, .host_identity = host_identity };
    }

    /// Decode and check the `index`th certificate the peer sent (0 is the
    /// leaf). Returns std's view of it for signature and host checks.
    pub fn peer(self: *Path, encoded: []const u8, index: usize) Error!Certificate.Parsed {
        const cert = try check(encoded, .peer);
        const issuer = index != 0;
        if (!issuer) {
            var digest: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(cert.spki, &digest, .{});
            self.leaf_spki = digest;
        }
        if (!issuer and self.host_identity and cert.policy.identities == 0) return invalid;
        if (self.roles) {
            try cert.require(issuer, self.intermediates_below);
            if (issuer and !cert.selfIssued()) self.intermediates_below += 1;
        }
        return cert.parsed;
    }

    /// Call once the path is trusted. With `pins`, the leaf's key must be one
    /// of them; its digest is the only value compared, so a pinned issuer key
    /// does not admit other leaves. Every mismatch gives the same error.
    pub fn requirePin(self: Path, pins: ?[]const [32]u8) error{SpkiPinMismatch}!void {
        const accepted = pins orelse return;
        const actual = self.leaf_spki orelse return error.SpkiPinMismatch;
        var matched = false;
        for (accepted) |pin| matched = std.crypto.timing_safe.eql([32]u8, actual, pin) or matched;
        if (!matched) return error.SpkiPinMismatch;
    }

    /// Call under the bundle's read lock. Apply issuer policy to the actual
    /// anchor found by name and verify the final link against that same key.
    /// Strictly decodes and checks a trailing CA certificate in a chain that has
    /// already been anchored (tolerates SHA-1 root signatures via `.anchor` use).
    pub fn validateTrailingCa(encoded: []const u8) Error!void {
        const cert = try check(encoded, .anchor);
        try cert.require(true, 0);
    }

    pub fn verifyAnchor(self: Path, anchor_der: []const u8, subject: Certificate.Parsed, now_sec: i64) (Certificate.Parsed.VerifyError || Error)!void {
        const anchor = try check(anchor_der, .anchor);
        try anchor.require(true, self.intermediates_below);
        if (now_sec < anchor.parsed.validity.not_before or now_sec > anchor.parsed.validity.not_after) return invalid;
        try subject.verify(anchor.parsed, now_sec);
    }

    pub fn verifyBundle(self: Path, bundle: Certificate.Bundle, subject: Certificate.Parsed, now_sec: i64) (Certificate.Bundle.VerifyError || Error)!void {
        const index = bundle.find(subject.issuer()) orelse return error.CertificateIssuerNotFound;
        var tail: []const u8 = bundle.bytes.items[index..];
        try self.verifyAnchor((try next(&tail)).encoded, subject, now_sec);
    }
};

// ---------------------------------------------------------------------------
// Tests. Certificates in testdata/ are legitimately signed chains made by
// testdata/generate.sh; `openssl verify -purpose sslserver` accepts the normal
// ones. Malformed input is tested on isolated fields or by truncation.

const testing = std.testing;

fn fixture(comptime file: []const u8) []const u8 {
    comptime {
        @setEvalBranchQuota(200_000);
        const pem = @embedFile("testdata/" ++ file ++ ".crt");
        const begin = "-----BEGIN CERTIFICATE-----";
        const start = std.mem.indexOf(u8, pem, begin).? + begin.len;
        const stop = std.mem.indexOf(u8, pem, "-----END CERTIFICATE-----").?;
        var text: [stop - start]u8 = undefined;
        var n: usize = 0;
        for (pem[start..stop]) |c| if (c != '\n' and c != '\r') {
            text[n] = c;
            n += 1;
        };
        const decoder = std.base64.standard.Decoder;
        var der: [decoder.calcSizeForSlice(text[0..n]) catch unreachable]u8 = undefined;
        decoder.decode(&der, text[0..n]) catch unreachable;
        const final = der;
        return &final;
    }
}

const root = fixture("root");
const unrelated_root = fixture("unrelated_root");
const intermediate = fixture("intermediate");
const sub_intermediate = fixture("sub_intermediate");
const leaf = fixture("leaf");
const leaf_rsa = fixture("leaf_rsa");
const leaf_ed25519 = fixture("leaf_ed25519");
const leaf_client_auth = fixture("leaf_client_auth");
const leaf_below_sub = fixture("leaf_below_sub");
const leaf_cn_only = fixture("leaf_cn_only");
const leaf_empty_subject = fixture("leaf_empty_subject");

fn bundleOf(anchors: []const []const u8, now_sec: i64) !Certificate.Bundle {
    var bundle: Certificate.Bundle = .empty;
    errdefer bundle.deinit(testing.allocator);
    for (anchors) |der| {
        const start: u32 = @intCast(bundle.bytes.items.len);
        try bundle.bytes.appendSlice(testing.allocator, der);
        try bundle.parseCert(testing.allocator, start, now_sec);
    }
    return bundle;
}

/// A time inside every fixture's validity period.
fn fixtureNow() i64 {
    const parsed = (check(leaf, .peer) catch unreachable).parsed;
    return @intCast(parsed.validity.not_before + 86400);
}

/// What the TLS client does with a certificate message: check each
/// certificate, verify each link and stop at the first one the bundle issues.
fn handshake(path: *Path, chain: []const []const u8, bundle: Certificate.Bundle, now_sec: i64) !void {
    var prev: Certificate.Parsed = undefined;
    for (chain, 0..) |der, i| {
        const cert = try path.peer(der, i);
        if (i != 0) try prev.verify(cert, now_sec);
        if (path.verifyBundle(bundle, cert, now_sec)) return else |err| switch (err) {
            error.CertificateIssuerNotFound => {},
            else => |e| return e,
        }
        prev = cert;
    }
    return error.CertificateIssuerNotFound;
}

test "a CA -> intermediate -> server chain passes for RSA, EC and Ed25519 leaves" {
    const now = fixtureNow();
    var bundle = try bundleOf(&.{ unrelated_root, root }, now);
    defer bundle.deinit(testing.allocator);
    for ([_][]const u8{ leaf, leaf_rsa, leaf_ed25519, leaf_empty_subject }) |server| {
        var path: Path = .init(true, true);
        try handshake(&path, &.{ server, intermediate }, bundle, now);
        try testing.expectEqual(@as(u32, 1), path.intermediates_below);
    }
}

test "a root that did not issue the chain is not an anchor" {
    const now = fixtureNow();
    var bundle = try bundleOf(&.{unrelated_root}, now);
    defer bundle.deinit(testing.allocator);
    var path: Path = .init(true, true);
    try testing.expectError(error.CertificateIssuerNotFound, handshake(&path, &.{ leaf, intermediate }, bundle, now));
}

test "host names match only canonical subjectAltName entries" {
    var path: Path = .init(true, true);
    const parsed = try path.peer(leaf, 0);
    try parsed.verifyHostName("service.core-https.test");
    try parsed.verifyHostName("SERVICE.core-https.test");
    try parsed.verifyHostName("a.wild.core-https.test");
    try testing.expectError(error.CertificateHostMismatch, parsed.verifyHostName("other.core-https.test"));
    try testing.expectError(error.CertificateHostMismatch, parsed.verifyHostName("a.b.wild.core-https.test"));
    // A certificate with only a subject common name never reaches the matcher.
    try testing.expectError(invalid, path.peer(leaf_cn_only, 0));
    var no_host: Path = .init(true, false);
    _ = try no_host.peer(leaf_cn_only, 0);
}

test "a leaf without the server authentication purpose is refused" {
    var path: Path = .init(true, true);
    try testing.expectError(invalid, path.peer(leaf_client_auth, 0));
    // Without CA verification the role checks do not apply.
    var unverified: Path = .init(false, true);
    _ = try unverified.peer(leaf_client_auth, 0);
}

test "leaf and issuer roles are not interchangeable" {
    var path: Path = .init(true, true);
    try testing.expectError(invalid, path.peer(intermediate, 0));
    var as_issuer: Path = .init(true, true);
    try testing.expectError(invalid, as_issuer.peer(leaf, 1));
}

test "path length limits CAs below a peer intermediate and below the anchor" {
    const now = fixtureNow();
    // The intermediate allows no CA below it but the sub-intermediate is one.
    var bundle = try bundleOf(&.{root}, now);
    defer bundle.deinit(testing.allocator);
    var path: Path = .init(true, true);
    try testing.expectError(invalid, handshake(&path, &.{ leaf_below_sub, sub_intermediate, intermediate }, bundle, now));
    // The same restriction applies when that intermediate is the trust anchor.
    var anchored = try bundleOf(&.{intermediate}, now);
    defer anchored.deinit(testing.allocator);
    var short: Path = .init(true, true);
    try testing.expectError(invalid, handshake(&short, &.{ leaf_below_sub, sub_intermediate }, anchored, now));
    // A path with no CA below the intermediate-anchor is fine.
    var direct: Path = .init(true, true);
    try handshake(&direct, &.{leaf}, anchored, now);
}

test "an anchor outside its validity period is refused" {
    const now = fixtureNow();
    var bundle = try bundleOf(&.{root}, now);
    defer bundle.deinit(testing.allocator);
    var path: Path = .init(true, true);
    const parsed = try path.peer(intermediate, 1);
    const anchor = (try check(root, .anchor)).parsed;
    try testing.expectError(invalid, path.verifyBundle(bundle, parsed, @as(i64, @intCast(anchor.validity.not_before)) - 1));
}

test "a pin matches the SubjectPublicKeyInfo of the leaf only" {
    const digest = struct {
        /// The digest of `openssl x509 -pubkey | openssl pkey -pubin -outform DER`.
        fn digest(der: []const u8) [32]u8 {
            var out: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash((check(der, .peer) catch unreachable).spki, &out, .{});
            return out;
        }
    }.digest;
    var path: Path = .init(true, true);
    try testing.expectError(error.SpkiPinMismatch, path.requirePin(&.{digest(leaf)}));
    _ = try path.peer(leaf, 0);
    _ = try path.peer(intermediate, 1);
    try path.requirePin(null);
    try path.requirePin(&.{digest(leaf)});
    try path.requirePin(&.{ digest(leaf_rsa), digest(leaf) });
    try path.requirePin(&.{ digest(leaf), digest(leaf_rsa) });
    try testing.expectError(error.SpkiPinMismatch, path.requirePin(&.{}));
    try testing.expectError(error.SpkiPinMismatch, path.requirePin(&.{digest(intermediate)}));
    var flipped = digest(leaf);
    flipped[31] ^= 1;
    try testing.expectError(error.SpkiPinMismatch, path.requirePin(&.{flipped}));
    var expected: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, "2da3d45ec8ffc5fbbd2aa9ee893802202c1e3a58796dd28486869101eb66ff52");
    try testing.expectEqualSlices(u8, &expected, &digest(leaf));
}

test "malformed certificate encodings are refused before std parses them" {
    try testing.expectError(invalid, check("", .peer));
    try testing.expectError(invalid, check(leaf[0 .. leaf.len - 1], .peer));
    try testing.expectError(invalid, check(leaf ++ "\x00", .peer));
    for ([_]usize{ 4, 20, leaf.len / 2 }) |cut| {
        var rest: []const u8 = leaf[0..cut];
        try testing.expectError(invalid, next(&rest));
    }
    // Length forms DER forbids: indefinite, leading zero byte, long form under 128.
    for ([_][]const u8{ "\x30\x80\x00\x00", "\x30\x82\x00\x05\x00\x00\x00\x00\x00", "\x30\x81\x05\x00\x00\x00\x00\x00" }) |bytes| {
        var rest = bytes;
        try testing.expectError(invalid, next(&rest));
    }
    // A child element that runs past its parent.
    var inner: []const u8 = try single("\x30\x03\x02\x05\x00", 0x30);
    try testing.expectError(invalid, next(&inner));
    // Multi-byte tags.
    var long_tag: []const u8 = "\x1f\x81\x00\x00";
    try testing.expectError(invalid, next(&long_tag));
    var oversized: [max_certificate_len + 1]u8 = undefined;
    @memcpy(oversized[0..leaf.len], leaf);
    try testing.expectError(invalid, check(&oversized, .peer));
}

test "std's view matches the checked decoding" {
    for ([_][]const u8{ root, unrelated_root, intermediate, sub_intermediate, leaf, leaf_rsa, leaf_ed25519, leaf_empty_subject }) |der| {
        const cert = try check(der, .anchor);
        try testing.expect(same(cert.parsed.certificate.buffer, der));
        try testing.expect(cert.parsed.validity.not_before < cert.parsed.validity.not_after);
    }
    // The leaf's identities are the three subjectAltName entries.
    try testing.expectEqual(@as(u32, 3), (try check(leaf, .peer)).policy.identities);
    const unnamed = try check(leaf_empty_subject, .peer);
    try testing.expectEqual(@as(usize, 0), unnamed.parsed.subject().len);
    try testing.expect(unnamed.policy.san_critical);
    var path: Path = .init(true, true);
    try (try path.peer(leaf_empty_subject, 0)).verifyHostName("service.core-https.test");
}

test "signature algorithm identifiers must agree and be supported" {
    const sha256_rsa = signature_algorithms[0].encoded;
    const sha384_rsa = signature_algorithms[1].encoded;
    const sha1_rsa = signature_algorithms[7].encoded;
    try testing.expectEqual(Certificate.Algorithm.sha256WithRSAEncryption, try signatureAlgorithm(sha256_rsa, sha256_rsa, .peer));
    try testing.expectError(invalid, signatureAlgorithm(sha256_rsa, sha384_rsa, .peer));
    try testing.expectError(invalid, signatureAlgorithm(sha384_rsa, sha256_rsa, .anchor));
    // RSA without the NULL parameter, and ECDSA with one, are outside the profile.
    try testing.expectError(invalid, signatureAlgorithm("\x30\x0b\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b", "\x30\x0b\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b", .peer));
    try testing.expectError(invalid, signatureAlgorithm("\x30\x0c\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x05\x00", "\x30\x0c\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x05\x00", .peer));
    // SHA-1 is only tolerated as an anchor's own, unverified signature.
    try testing.expectError(invalid, signatureAlgorithm(sha1_rsa, sha1_rsa, .peer));
    _ = try signatureAlgorithm(sha1_rsa, sha1_rsa, .anchor);
}

test "integers, keys and times use strict encodings" {
    var negative: []const u8 = "\x02\x01\x80";
    try testing.expectError(invalid, unsigned(&negative, 4));
    var padded: []const u8 = "\x02\x02\x00\x01";
    try testing.expectError(invalid, unsigned(&padded, 4));
    var large: []const u8 = "\x02\x02\x00\x80";
    try testing.expectEqualSlices(u8, "\x80", try unsigned(&large, 1));
    var empty: []const u8 = "\x02\x00";
    try testing.expectError(invalid, unsigned(&empty, 4));

    const p256: Certificate.Parsed.PubKeyAlgo = .{ .X9_62_id_ecPublicKey = .X9_62_prime256v1 };
    try testing.expectError(invalid, checkKey(p256, "\x02" ++ @as([64]u8, @splat(0x11)))); // compressed point
    try testing.expectError(invalid, checkKey(.{ .X9_62_id_ecPublicKey = .secp521r1 }, "\x04" ++ @as([132]u8, @splat(0x11))));
    try testing.expectError(invalid, checkKey(.rsaEncryption, "\x30\x07\x02\x02\x00\xc1\x02\x01\x03")); // 8-bit modulus

    for ([_][]const u8{ tlv(0x17, "491231235959Z"), tlv(0x18, "20520229000000Z"), tlv(0x17, "240229120000Z") }) |ok| {
        var rest = ok;
        try time(&rest);
    }
    for ([_][]const u8{
        tlv(0x18, "20500101000000.5Z"), // fractional seconds
        tlv(0x17, "2401011200Z"), // no seconds
        tlv(0x17, "230229120000Z"), // not a leap year
        tlv(0x17, "240101240000Z"), // hour 24
        tlv(0x17, "24010112000+"), // not UTC
        tlv(0x17, "690101000000Z"), // before 1970
        tlv(0x04, "240101120000Z"), // wrong type
    }) |bad| {
        var rest = bad;
        try testing.expectError(invalid, time(&rest));
    }
}

test "RSA moduli have their exact size and signatures match the modulus length" {
    inline for ([_]usize{ 256, 384, 512 }) |len| {
        const full: [len]u8 = @splat(0x80);
        try testing.expect(rsaModulus(&full));
        // One bit short of the size its byte length suggests.
        const short: [len]u8 = @splat(0x7f);
        try testing.expect(!rsaModulus(&short));
        try testing.expect(rsaHandshakeSignature(len, len));
        try testing.expect(!rsaHandshakeSignature(len, len - 1));
        try testing.expect(!rsaHandshakeSignature(len, len + 1));
        try testing.expect(!rsaHandshakeSignature(len, 0));
    }
    for ([_]usize{ 128, 255, 257, 383, 513 }) |len| {
        try testing.expect(!rsaModulusLen(len));
        try testing.expect(!rsaHandshakeSignature(len, len));
    }
    // The 2048-bit intermediate and 3072-bit server keys are full size.
    for ([_][]const u8{ intermediate, leaf_rsa }) |der| {
        const key = (try check(der, .peer)).parsed.pubKey();
        var fields = try single(key, 0x30);
        try testing.expect(rsaModulus(try unsigned(&fields, 512)));
    }
}

test "an empty subject needs a critical subjectAltName" {
    const san = comptime sanValue(tlv(0x82, "example.com"));
    const critical: Policy = .{ .san = san, .san_critical = true };
    const plain: Policy = .{ .san = san };
    try testing.expect(critical.named(""));
    try testing.expect(!plain.named(""));
    try testing.expect(!(Policy{}).named(""));
    try testing.expect(plain.named("\x31\x00"));
    try testing.expect((Policy{}).named("\x31\x00"));
    const read = try Policy.readExtensions(extensions(extension(17, true, san)));
    try testing.expect(read.san_critical and read.named(""));
    try testing.expect(!(try Policy.readExtensions(extensions(extension(17, false, san)))).named(""));
}

test "issuer and leaf roles, path length, usage and purpose are independent requirements" {
    const issuer: Policy = .{ .is_ca = true, .path_len = 0, .usage = 0x06 };
    try issuer.require(true, 0);
    try testing.expectError(invalid, issuer.require(true, 1));
    try testing.expectError(invalid, (Policy{ .is_ca = true, .usage = 0x02 }).require(true, 0));
    const server: Policy = .{ .usage = digital_signature };
    try server.require(false, 0);
    try testing.expectError(invalid, server.require(true, 0));
    try testing.expectError(invalid, (Policy{ .is_ca = true, .usage = 0x80 }).require(true, 0));
    try testing.expectError(invalid, (Policy{ .server_auth = false }).require(false, 0));
    // keyCertSign is never accepted on a leaf, even next to digitalSignature.
    try testing.expectError(invalid, (Policy{ .usage = digital_signature | key_cert_sign }).require(false, 0));
}

/// A short-form DER element.
fn tlv(comptime tag: u8, comptime value: []const u8) []const u8 {
    if (value.len >= 0x80) @compileError("short form only");
    return [_]u8{ tag, value.len } ++ value;
}

fn extensions(comptime body: []const u8) []const u8 {
    return tlv(0x30, body);
}

fn extension(comptime id: u8, comptime critical: bool, comptime value: []const u8) []const u8 {
    const flag = if (critical) "\x01\x01\xff" else "";
    return tlv(0x30, tlv(0x06, "\x55\x1d" ++ [_]u8{id}) ++ flag ++ tlv(0x04, value));
}

fn sanValue(comptime names: []const u8) []const u8 {
    return tlv(0x30, names);
}

test "unsupported constraints and duplicate, unknown critical or truncated extensions are refused" {
    const bc = comptime extension(19, true, "\x30\x03\x01\x01\xff");
    try testing.expect((try Policy.readExtensions(extensions(bc))).is_ca);
    inline for ([_]u8{ 30, 33, 36, 54 }) |id| {
        const restriction = comptime extension(id, false, "\x30\x00");
        try testing.expectError(invalid, Policy.readExtensions(comptime extensions(restriction)));
    }
    try testing.expectError(invalid, Policy.readExtensions(extensions(extension(0x7f, true, "\x30\x00"))));
    _ = try Policy.readExtensions(extensions(extension(0x7f, false, "\x30\x00")));
    try testing.expectError(invalid, Policy.readExtensions(extensions(bc ++ bc)));
    try testing.expectError(invalid, Policy.readExtensions(extensions(bc)[0 .. bc.len + 1]));
    try testing.expectError(invalid, Policy.readExtensions("\x30\x00"));
    // An explicit FALSE critical flag is not DER.
    try testing.expectError(invalid, Policy.readExtensions(extensions("\x30\x0c\x06\x03\x55\x1d\x13\x01\x01\x00\x04\x02\x30\x00")));
    // Key usage with no bits, or padding bits that are not minimal.
    try testing.expectError(invalid, Policy.readExtensions(extensions(extension(15, true, "\x03\x01\x00"))));
    try testing.expectError(invalid, Policy.readExtensions(extensions(extension(15, true, "\x03\x02\x00\x80"))));
    try testing.expectEqual(@as(?u8, 0x80), (try Policy.readExtensions(extensions(extension(15, true, "\x03\x02\x07\x80")))).usage);
    // pathLenConstraint without cA, or not minimally encoded.
    try testing.expectError(invalid, Policy.readExtensions(extensions(extension(19, true, "\x30\x03\x02\x01\x00"))));
    try testing.expectError(invalid, Policy.readExtensions(extensions(extension(19, true, "\x30\x07\x01\x01\xff\x02\x02\x00\x01"))));
}

test "subjectAltName entries are tagged exactly and DNS names are canonical" {
    const dns = comptime tlv(0x82, "example.com");
    const ip = comptime tlv(0x87, "\x7f\x00\x00\x01");
    const email = comptime tlv(0x81, "a@b");
    const policy = try Policy.readExtensions(extensions(extension(17, false, sanValue(dns ++ ip ++ email))));
    try testing.expectEqual(@as(u32, 2), policy.identities);
    // The obsolete subjectAltName identifier is refused even with valid content.
    try testing.expectError(invalid, Policy.readExtensions(extensions(extension(7, false, sanValue(dns)))));
    try testing.expectError(invalid, Policy.readExtensions(extensions(extension(10, false, "\x30\x00"))));
    // Two subjectAltName extensions.
    try testing.expectError(invalid, Policy.readExtensions(extensions(extension(17, false, sanValue(dns)) ++ extension(17, false, sanValue(dns)))));
    inline for (comptime [_][]const u8{
        tlv(0x02, "example.com"), // universal INTEGER with the dNSName tag number
        tlv(0xa2, "example.com"), // constructed [2]
        tlv(0x42, "example.com"), // application class
        tlv(0x87, "\x7f\x00\x00\x01\x00"), // 5-byte address
        tlv(0x82, ""), // empty name
        tlv(0x82, "example.com."), // trailing dot
        tlv(0x82, "example_com"), // underscore
        tlv(0x82, "exa\x00ple.com"), // NUL
        tlv(0x82, "*.com"), // wildcard over one label
        tlv(0x82, "w*.example.com"), // partial wildcard
        tlv(0x82, "a.*.example.com"), // inner wildcard
        tlv(0x82, "-example.com"), // leading hyphen
        tlv(0x89, "\x00"), // unknown choice
    }) |entry| {
        try testing.expectError(invalid, Policy.readExtensions(comptime extensions(extension(17, false, sanValue(entry)))));
    }
    try testing.expectError(invalid, Policy.readExtensions(extensions(extension(17, false, "\x30\x00"))));
    try testing.expectError(invalid, Policy.readExtensions(extensions(extension(17, true, sanValue(dns ++ email)))));
    try testing.expect(canonicalDnsName("*.example.com"));
    try testing.expect(canonicalDnsName("xn--bcher-kva.example"));
    try testing.expect(canonicalDnsName("localhost"));
}

test "names are sequences of non-empty sets of typed string attributes" {
    const cn = comptime tlv(0x06, "\x55\x04\x03");
    var ok: []const u8 = tlv(0x30, tlv(0x31, tlv(0x30, cn ++ tlv(0x0c, "ab"))));
    _ = try name(&ok);
    for ([_][]const u8{
        tlv(0x30, tlv(0x31, "")), // empty RDN
        tlv(0x30, tlv(0x31, tlv(0x30, cn ++ tlv(0x0c, "ab") ++ tlv(0x05, "")))), // extra field
        tlv(0x30, tlv(0x31, tlv(0x30, cn ++ tlv(0x02, "ab")))), // INTEGER value
        tlv(0x30, tlv(0x30, tlv(0x30, cn ++ tlv(0x0c, "ab")))), // RDN not a SET
    }) |bytes| {
        var rest = bytes;
        try testing.expectError(invalid, name(&rest));
    }
}
