//! acme/account_key: Loads and encodes the persistent, caller-owned ACME account key
//! (P-256 SEC1 `EC PRIVATE KEY` or PKCS#8 `PRIVATE KEY` PEM). Never generates keys.

const std = @import("std");
const assert = std.debug.assert;
const jws = @import("jws.zig");
const storage = @import("storage.zig");

const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const b64std = std.base64.standard;

pub const pem_bytes_max: usize = 4096;
pub const der_bytes_max: usize = 512;
pub const scalar_bytes: usize = Ecdsa.SecretKey.encoded_length;

const sec1_label = "EC PRIVATE KEY";
const pkcs8_label = "PRIVATE KEY";
const oid_prime256v1 = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };
const oid_ec_public_key = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 };

pub const ParseError = error{
    MissingPrivateKey,
    MultiplePrivateKeys,
    EncryptedPrivateKey,
    UnsupportedKeyType,
    MalformedKey,
    PublicKeyMismatch,
};

/// Parses exactly one unencrypted P-256 private key PEM block into a reusable account key.
/// Any embedded public key must match the private scalar, so a tampered file fails closed.
pub fn parsePem(pem: []const u8) ParseError!jws.AccountKey {
    if (std.mem.indexOf(u8, pem, "ENCRYPTED") != null or
        std.mem.indexOf(u8, pem, "Proc-Type:") != null or
        std.mem.indexOf(u8, pem, "DEK-Info:") != null)
    {
        return error.EncryptedPrivateKey;
    }
    const block = try findSingleKeyBlock(pem);

    var der_buf: [der_bytes_max]u8 = undefined;
    defer std.crypto.secureZero(u8, &der_buf);
    const der = decodeBase64Body(block.body, &der_buf) catch return error.MalformedKey;

    return switch (block.kind) {
        .sec1 => parseSec1(der),
        .pkcs8 => parsePkcs8(der),
    };
}

/// Reads a caller-provisioned account key file through the same permission policy as
/// TLS private keys (`storage.readProvisionedPem`), then parses it.
pub fn loadFile(io: std.Io, dir: std.Io.Dir, filename: [:0]const u8) !jws.AccountKey {
    var pem_buf: [pem_bytes_max]u8 = undefined;
    defer std.crypto.secureZero(u8, &pem_buf);
    const pem = try storage.readProvisionedPem(io, dir, filename, .private_key, &pem_buf);
    return parsePem(pem);
}

pub const sec1_der_bytes: usize = 121;
pub const sec1_pem_bytes_max: usize = 256;

/// Encodes `key` as a SEC1 `EC PRIVATE KEY` PEM (with curve OID and public key) so the
/// caller can persist it and reload the same account on every subsequent order.
pub fn encodeSec1Pem(key: *const jws.AccountKey, out: []u8) error{NoSpaceLeft}![]const u8 {
    var der: [sec1_der_bytes]u8 = undefined;
    defer std.crypto.secureZero(u8, &der);
    var scalar = key.kp.secret_key.toBytes();
    defer std.crypto.secureZero(u8, &scalar);
    const sec1_pub = key.kp.public_key.toUncompressedSec1();
    const prefix = [_]u8{ 0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20 };
    const params = [_]u8{ 0xa0, 0x0a, 0x06, 0x08 } ++ oid_prime256v1;
    const pub_prefix = [_]u8{ 0xa1, 0x44, 0x03, 0x42, 0x00 };
    var pos: usize = 0;
    inline for (.{ &prefix, &scalar, &params, &pub_prefix, &sec1_pub }) |part| {
        @memcpy(der[pos..][0..part.len], part);
        pos += part.len;
    }
    assert(pos == sec1_der_bytes);

    var b64_buf: [b64std.Encoder.calcSize(sec1_der_bytes)]u8 = undefined;
    defer std.crypto.secureZero(u8, &b64_buf);
    const b64 = b64std.Encoder.encode(&b64_buf, &der);

    var w: std.Io.Writer = .fixed(out);
    w.writeAll("-----BEGIN " ++ sec1_label ++ "-----\n") catch return error.NoSpaceLeft;
    var off: usize = 0;
    while (off < b64.len) : (off += 64) {
        const end = @min(off + 64, b64.len);
        w.writeAll(b64[off..end]) catch return error.NoSpaceLeft;
        w.writeByte('\n') catch return error.NoSpaceLeft;
    }
    w.writeAll("-----END " ++ sec1_label ++ "-----\n") catch return error.NoSpaceLeft;
    return w.buffered();
}

const BlockKind = enum { sec1, pkcs8 };
const KeyBlock = struct { kind: BlockKind, body: []const u8 };

fn isPemWhitespace(ch: u8) bool {
    return ch == ' ' or ch == '\t' or ch == '\r' or ch == '\n';
}

fn findSingleKeyBlock(pem: []const u8) ParseError!KeyBlock {
    const trimmed = std.mem.trim(u8, pem, " \t\r\n");
    if (trimmed.len == 0) return error.MissingPrivateKey;
    if (!std.mem.startsWith(u8, trimmed, "-----BEGIN ")) return error.MalformedKey;

    var found: ?KeyBlock = null;
    var other_blocks: usize = 0;
    var rest = trimmed;
    while (rest.len > 0) {
        if (!std.mem.startsWith(u8, rest, "-----BEGIN ")) return error.MalformedKey;
        const label_start = "-----BEGIN ".len;
        const label_end = std.mem.indexOfPos(u8, rest, label_start, "-----") orelse return error.MalformedKey;
        const label = rest[label_start..label_end];
        const body_start = label_end + "-----".len;
        var end_marker_buf: [64]u8 = undefined;
        const end_marker = std.fmt.bufPrint(&end_marker_buf, "-----END {s}-----", .{label}) catch return error.MalformedKey;
        const body_end = std.mem.indexOfPos(u8, rest, body_start, end_marker) orelse return error.MalformedKey;
        const body = rest[body_start..body_end];
        const opener_ends_line = std.mem.startsWith(u8, body, "\n") or std.mem.startsWith(u8, body, "\r\n");
        if (!opener_ends_line or !std.mem.endsWith(u8, body, "\n")) return error.MalformedKey;
        if (std.mem.indexOfScalar(u8, body, ':') != null) return error.MalformedKey;

        const after_end = body_end + end_marker.len;
        if (after_end < rest.len and !isPemWhitespace(rest[after_end])) return error.MalformedKey;
        rest = std.mem.trimStart(u8, rest[after_end..], " \t\r\n");

        const kind: BlockKind = if (std.mem.eql(u8, label, sec1_label))
            .sec1
        else if (std.mem.eql(u8, label, pkcs8_label))
            .pkcs8
        else if (std.mem.endsWith(u8, label, "PRIVATE KEY"))
            return error.UnsupportedKeyType
        else {
            other_blocks += 1;
            continue;
        };
        if (found != null) return error.MultiplePrivateKeys;
        found = .{ .kind = kind, .body = body };
    }
    const block = found orelse return error.MissingPrivateKey;
    if (other_blocks > 0) return error.MultiplePrivateKeys;
    return block;
}

fn decodeBase64Body(body: []const u8, out: []u8) ![]u8 {
    var compact: [pem_bytes_max]u8 = undefined;
    defer std.crypto.secureZero(u8, &compact);
    var n: usize = 0;
    for (body) |ch| {
        switch (ch) {
            ' ', '\t', '\r', '\n' => continue,
            else => {
                if (n >= compact.len) return error.MalformedKey;
                compact[n] = ch;
                n += 1;
            },
        }
    }
    const len = try b64std.Decoder.calcSizeForSlice(compact[0..n]);
    if (len > out.len) return error.MalformedKey;
    try b64std.Decoder.decode(out[0..len], compact[0..n]);
    return out[0..len];
}

/// Bounded single-level DER TLV reader; nested structures are walked iteratively.
const Der = struct {
    bytes: []const u8,
    pos: usize = 0,

    const Tlv = struct { tag: u8, value: []const u8 };

    fn done(self: *const Der) bool {
        return self.pos == self.bytes.len;
    }

    fn peekTag(self: *const Der) ?u8 {
        if (self.pos >= self.bytes.len) return null;
        return self.bytes[self.pos];
    }

    fn next(self: *Der) ParseError!Tlv {
        if (self.bytes.len - self.pos < 2) return error.MalformedKey;
        const tag = self.bytes[self.pos];
        var len: usize = self.bytes[self.pos + 1];
        self.pos += 2;
        if (len & 0x80 != 0) {
            const n_len = len & 0x7f;
            if (n_len == 0 or n_len > 2 or self.bytes.len - self.pos < n_len) return error.MalformedKey;
            len = 0;
            for (self.bytes[self.pos..][0..n_len]) |b| len = (len << 8) | b;
            self.pos += n_len;
            if (len < 0x80) return error.MalformedKey;
        }
        if (self.bytes.len - self.pos < len) return error.MalformedKey;
        const value = self.bytes[self.pos..][0..len];
        self.pos += len;
        return .{ .tag = tag, .value = value };
    }

    fn expect(self: *Der, tag: u8) ParseError![]const u8 {
        const tlv = try self.next();
        if (tlv.tag != tag) return error.MalformedKey;
        return tlv.value;
    }
};

fn keyFromScalar(scalar: []const u8) ParseError!jws.AccountKey {
    if (scalar.len != scalar_bytes) return error.MalformedKey;
    var seed: [scalar_bytes]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    @memcpy(&seed, scalar);
    return jws.AccountKey.fromSeed(seed) catch error.MalformedKey;
}

fn parseSec1(der: []const u8) ParseError!jws.AccountKey {
    var outer = Der{ .bytes = der };
    var seq = Der{ .bytes = try outer.expect(0x30) };
    if (!outer.done()) return error.MalformedKey;
    const version = try seq.expect(0x02);
    if (version.len != 1 or version[0] != 1) return error.MalformedKey;
    var key = try keyFromScalar(try seq.expect(0x04));
    errdefer std.crypto.secureZero(u8, std.mem.asBytes(&key));

    if (seq.peekTag() == 0xa0) {
        var params = Der{ .bytes = try seq.expect(0xa0) };
        const oid = try params.expect(0x06);
        if (!params.done()) return error.MalformedKey;
        if (!std.mem.eql(u8, oid, &oid_prime256v1)) return error.UnsupportedKeyType;
    }
    if (seq.peekTag() == 0xa1) {
        var pub_wrap = Der{ .bytes = try seq.expect(0xa1) };
        const bits = try pub_wrap.expect(0x03);
        if (!pub_wrap.done()) return error.MalformedKey;
        if (bits.len < 1 or bits[0] != 0) return error.MalformedKey;
        const embedded = std.crypto.sign.ecdsa.EcdsaP256Sha256.PublicKey.fromSec1(bits[1..]) catch return error.PublicKeyMismatch;
        const embedded_uncompressed = embedded.toUncompressedSec1();
        const expected = key.kp.public_key.toUncompressedSec1();
        if (!std.mem.eql(u8, &embedded_uncompressed, &expected)) return error.PublicKeyMismatch;
    }
    if (!seq.done()) return error.MalformedKey;
    return key;
}

fn parsePkcs8(der: []const u8) ParseError!jws.AccountKey {
    var outer = Der{ .bytes = der };
    var seq = Der{ .bytes = try outer.expect(0x30) };
    if (!outer.done()) return error.MalformedKey;
    const version = try seq.expect(0x02);
    if (version.len != 1 or version[0] != 0) return error.MalformedKey;
    var alg = Der{ .bytes = try seq.expect(0x30) };
    if (!std.mem.eql(u8, try alg.expect(0x06), &oid_ec_public_key)) return error.UnsupportedKeyType;
    if (!std.mem.eql(u8, try alg.expect(0x06), &oid_prime256v1)) return error.UnsupportedKeyType;
    if (!alg.done()) return error.MalformedKey;
    const inner = try seq.expect(0x04);
    // Optional attributes ([0]) are permitted after the private key and ignored.
    if (seq.peekTag() == 0xa0) _ = try seq.next();
    if (!seq.done()) return error.MalformedKey;
    return parseSec1(inner);
}

const test_seed: [32]u8 = @splat(0x31);

test "encodeSec1Pem and parsePem round-trip the same persistent account identity" {
    const key = try jws.AccountKey.fromSeed(test_seed);
    var pem_buf: [sec1_pem_bytes_max]u8 = undefined;
    const pem = try encodeSec1Pem(&key, &pem_buf);
    try std.testing.expect(std.mem.startsWith(u8, pem, "-----BEGIN EC PRIVATE KEY-----\n"));

    const loaded = try parsePem(pem);
    var tp_a: [43]u8 = undefined;
    var tp_b: [43]u8 = undefined;
    try std.testing.expectEqualStrings(try key.jwkThumbprint(&tp_a), try loaded.jwkThumbprint(&tp_b));
    try std.testing.expectEqualSlices(u8, &key.kp.secret_key.toBytes(), &loaded.kp.secret_key.toBytes());
}

test "parsePem accepts PKCS#8 P-256 keys and a minimal SEC1 key without optional fields" {
    const key = try jws.AccountKey.fromSeed(test_seed);
    const scalar = key.kp.secret_key.toBytes();

    // SEC1 without [0] parameters and [1] public key.
    const min_sec1 = [_]u8{ 0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20 } ++ scalar;
    // PKCS#8 wrapping the minimal SEC1 structure.
    const pkcs8 = [_]u8{ 0x30, 0x41, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07 } ++ oid_ec_public_key ++
        [_]u8{ 0x06, 0x08 } ++ oid_prime256v1 ++ [_]u8{ 0x04, 0x27 } ++ min_sec1;

    var b64: [256]u8 = undefined;
    var pem_buf: [512]u8 = undefined;
    const sec1_pem = try std.fmt.bufPrint(&pem_buf, "-----BEGIN EC PRIVATE KEY-----\r\n{s}\r\n-----END EC PRIVATE KEY-----\r\n", .{b64std.Encoder.encode(&b64, &min_sec1)});
    const from_sec1 = try parsePem(sec1_pem);
    try std.testing.expectEqualSlices(u8, &scalar, &from_sec1.kp.secret_key.toBytes());

    var b64_p8: [256]u8 = undefined;
    var pem_p8: [512]u8 = undefined;
    const p8_pem = try std.fmt.bufPrint(&pem_p8, "  \n-----BEGIN PRIVATE KEY-----\n{s}\n-----END PRIVATE KEY-----\n", .{b64std.Encoder.encode(&b64_p8, &pkcs8)});
    const from_p8 = try parsePem(p8_pem);
    try std.testing.expectEqualSlices(u8, &scalar, &from_p8.kp.secret_key.toBytes());

    var junk_buf: [512]u8 = undefined;
    const junk_pem = try std.fmt.bufPrint(&junk_buf, "junk before\n-----BEGIN PRIVATE KEY-----\n{s}\n-----END PRIVATE KEY-----\n", .{b64std.Encoder.encode(&b64_p8, &pkcs8)});
    try std.testing.expectError(error.MalformedKey, parsePem(junk_pem));
}

test "parsePem fails closed on missing, duplicate, encrypted, foreign, tampered, and malformed keys" {
    const key = try jws.AccountKey.fromSeed(test_seed);
    var pem_buf: [sec1_pem_bytes_max]u8 = undefined;
    const pem = try encodeSec1Pem(&key, &pem_buf);

    try std.testing.expectError(error.MissingPrivateKey, parsePem("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"));
    try std.testing.expectError(error.MissingPrivateKey, parsePem(""));

    var dup_buf: [2 * sec1_pem_bytes_max]u8 = undefined;
    const dup = try std.fmt.bufPrint(&dup_buf, "{s}{s}", .{ pem, pem });
    try std.testing.expectError(error.MultiplePrivateKeys, parsePem(dup));

    var mixed_buf: [2 * sec1_pem_bytes_max]u8 = undefined;
    const mixed = try std.fmt.bufPrint(&mixed_buf, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n{s}", .{pem});
    try std.testing.expectError(error.MultiplePrivateKeys, parsePem(mixed));

    try std.testing.expectError(error.EncryptedPrivateKey, parsePem("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"));
    try std.testing.expectError(error.UnsupportedKeyType, parsePem("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n"));
    try std.testing.expectError(error.MalformedKey, parsePem("-----BEGIN EC PRIVATE KEY-----\n!!!!\n-----END EC PRIVATE KEY-----\n"));
    try std.testing.expectError(error.MalformedKey, parsePem("-----BEGIN EC PRIVATE KEY-----\nMAA=\n"));

    // Flip one byte inside the embedded public key: the scalar no longer matches.
    var der: [sec1_der_bytes]u8 = undefined;
    const body = pem["-----BEGIN EC PRIVATE KEY-----\n".len .. pem.len - "-----END EC PRIVATE KEY-----\n".len];
    const decoded = try decodeBase64Body(body, &der);
    der[decoded.len - 1] ^= 0x01;
    var b64: [256]u8 = undefined;
    var tampered_buf: [512]u8 = undefined;
    const tampered = try std.fmt.bufPrint(&tampered_buf, "-----BEGIN EC PRIVATE KEY-----\n{s}\n-----END EC PRIVATE KEY-----\n", .{b64std.Encoder.encode(&b64, &der)});
    try std.testing.expectError(error.PublicKeyMismatch, parsePem(tampered));

    // A zero scalar is not a valid P-256 private key.
    const zero_sec1 = [_]u8{ 0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20 } ++ @as([32]u8, @splat(0));
    var zb64: [128]u8 = undefined;
    var zero_buf: [256]u8 = undefined;
    const zero_pem = try std.fmt.bufPrint(&zero_buf, "-----BEGIN EC PRIVATE KEY-----\n{s}\n-----END EC PRIVATE KEY-----\n", .{b64std.Encoder.encode(&zb64, &zero_sec1)});
    try std.testing.expectError(error.MalformedKey, parsePem(zero_pem));
}

test "loadFile reloads a persisted owner-only account key and rejects world-readable files" {
    const builtin = @import("builtin");
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const key = try jws.AccountKey.fromSeed(test_seed);
    var pem_buf: [sec1_pem_bytes_max]u8 = undefined;
    const pem = try encodeSec1Pem(&key, &pem_buf);

    try tmp.dir.writeFile(io, .{
        .sub_path = "account.pem",
        .data = pem,
        .flags = .{ .permissions = if (comptime builtin.os.tag == .windows) .default_file else .fromMode(0o600) },
    });
    const loaded = try loadFile(io, tmp.dir, "account.pem");
    try std.testing.expectEqualSlices(u8, &key.kp.secret_key.toBytes(), &loaded.kp.secret_key.toBytes());

    if (comptime builtin.os.tag != .windows) {
        try tmp.dir.writeFile(io, .{ .sub_path = "shared.pem", .data = pem, .flags = .{ .permissions = .fromMode(0o644) } });
        var shared = try tmp.dir.openFile(io, "shared.pem", .{});
        defer shared.close(io);
        try shared.setPermissions(io, .fromMode(0o644));
        try std.testing.expectError(error.UnsafePrivateKeyPermissions, loadFile(io, tmp.dir, "shared.pem"));
    }
}
