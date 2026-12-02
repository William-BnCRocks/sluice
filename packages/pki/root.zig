//! pki: Parent-CA / local PKI identity issuance and mTLS peer verification
//! (self-signed leaves, Root -> Intermediate -> Leaf chains, short-lived client certs).

const std = @import("std");
pub const x509 = @import("x509.zig");
const tls = @import("tls");

pub const Ed25519 = std.crypto.sign.Ed25519;

pub const SignedClientIdentity = struct {
    peer: tls.PeerCert,
    signature: Ed25519.Signature,
};

fn computeIdentityDigest(
    issuer_sha256: [32]u8,
    subject_cn: []const u8,
    san_uri: []const u8,
    serial: u64,
    not_after_epoch: i64,
) [32]u8 {
    var digest: [32]u8 = undefined;
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update("sluice.local_ca.v1\x00");
    hasher.update(&issuer_sha256);

    var len_buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &len_buf, @intCast(subject_cn.len), .little);
    hasher.update(&len_buf);
    hasher.update(subject_cn);

    std.mem.writeInt(u64, &len_buf, @intCast(san_uri.len), .little);
    hasher.update(&len_buf);
    hasher.update(san_uri);

    std.mem.writeInt(u64, &len_buf, serial, .little);
    hasher.update(&len_buf);

    var exp_buf: [8]u8 = undefined;
    std.mem.writeInt(i64, &exp_buf, not_after_epoch, .little);
    hasher.update(&exp_buf);

    hasher.final(&digest);
    return digest;
}

/// Minimal parent CA signer for local dev & internal mTLS meshes.
pub const LocalCa = struct {
    key_pair: Ed25519.KeyPair,
    next_serial: u64 = 1,

    pub fn initDeterministic(seed: [Ed25519.KeyPair.seed_length]u8) !LocalCa {
        return .{
            .key_pair = try Ed25519.KeyPair.generateDeterministic(seed),
            .next_serial = 1,
        };
    }

    pub fn issueClientIdentity(
        self: *LocalCa,
        subject_cn: []const u8,
        san_uri: []const u8,
        now_epoch: i64,
        ttl_seconds: i64,
    ) !SignedClientIdentity {
        if (subject_cn.len == 0 or san_uri.len == 0 or ttl_seconds <= 0) {
            return error.InvalidArgument;
        }
        if (self.next_serial == 0) return error.SerialExhausted;

        const not_after_epoch = try std.math.add(i64, now_epoch, ttl_seconds);
        const serial = self.next_serial;
        const next_serial = std.math.add(u64, serial, 1) catch return error.SerialExhausted;

        const digest = computeIdentityDigest(self.key_pair.public_key.bytes, subject_cn, san_uri, serial, not_after_epoch);
        const sig = try self.key_pair.sign(&digest, null);
        self.next_serial = next_serial;
        return .{
            .peer = .{
                .subject_cn = subject_cn,
                .san_uri = san_uri,
                .serial = serial,
                .issuer_sha256 = self.key_pair.public_key.bytes,
                .sha256 = digest,
                .not_after_epoch = not_after_epoch,
            },
            .signature = sig,
        };
    }

    pub fn verifyClientIdentity(
        self: *const LocalCa,
        id: *const SignedClientIdentity,
        now_epoch: i64,
        revocations: ?*const tls.RevocationList,
    ) error{ Expired, Revoked, InvalidSignature }!void {
        if (id.peer.serial_len != 0 or !std.mem.allEqual(u8, &id.peer.serial_bytes, 0)) {
            return error.InvalidSignature;
        }
        const iss = id.peer.issuer_sha256 orelse return error.InvalidSignature;
        if (!std.crypto.timing_safe.eql([32]u8, iss, self.key_pair.public_key.bytes)) {
            return error.InvalidSignature;
        }
        const expected = computeIdentityDigest(
            self.key_pair.public_key.bytes,
            id.peer.subject_cn,
            id.peer.san_uri,
            id.peer.serial,
            id.peer.not_after_epoch,
        );
        if (!std.crypto.timing_safe.eql([32]u8, id.peer.sha256, expected)) {
            return error.InvalidSignature;
        }
        id.signature.verify(&expected, self.key_pair.public_key) catch return error.InvalidSignature;

        if (id.peer.isExpired(now_epoch)) return error.Expired;
        if (revocations) |rev| {
            if (rev.isRevokedForIssuer(self.key_pair.public_key.bytes, id.peer.serial)) return error.Revoked;
        }
    }
};

test "LocalCa issues, verifies, expires, and revokes mTLS client identities" {
    const seed: [Ed25519.KeyPair.seed_length]u8 = @splat(0x5A);
    var ca = try LocalCa.initDeterministic(seed);

    const id = try ca.issueClientIdentity("worker-1", "spiffe://myapp/worker-1", 1000, 3600);
    var rev = tls.RevocationList{};

    try ca.verifyClientIdentity(&id, 1500, &rev);
    try std.testing.expectError(error.Expired, ca.verifyClientIdentity(&id, 5000, &rev));

    try rev.revoke(id.peer.serial);
    try std.testing.expectError(error.Revoked, ca.verifyClientIdentity(&id, 1500, &rev));
}

test "LocalCa verification binds signature to subject, SAN, serial, expiry, and digest" {
    const seed: [Ed25519.KeyPair.seed_length]u8 = @splat(0x7C);
    var ca = try LocalCa.initDeterministic(seed);

    const valid = try ca.issueClientIdentity("worker-1", "spiffe://prod/worker-1", 1000, 3600);
    try ca.verifyClientIdentity(&valid, 1500, null);

    // Tampering with subject_cn must fail even though id.peer.sha256 & signature were unchanged.
    var bad_cn = valid;
    bad_cn.peer.subject_cn = "admin";
    try std.testing.expectError(error.InvalidSignature, ca.verifyClientIdentity(&bad_cn, 1500, null));

    // Tampering with san_uri must fail.
    var bad_san = valid;
    bad_san.peer.san_uri = "spiffe://prod/admin";
    try std.testing.expectError(error.InvalidSignature, ca.verifyClientIdentity(&bad_san, 1500, null));

    // Tampering with not_after_epoch to extend expiry must fail with InvalidSignature.
    var bad_exp = valid;
    bad_exp.peer.not_after_epoch = 999_999;
    try std.testing.expectError(error.InvalidSignature, ca.verifyClientIdentity(&bad_exp, 5000, null));

    // Tampering with serial must fail.
    var bad_serial = valid;
    bad_serial.peer.serial = valid.peer.serial + 1;
    try std.testing.expectError(error.InvalidSignature, ca.verifyClientIdentity(&bad_serial, 1500, null));

    // Tampering with peer.sha256 must fail.
    var bad_hash = valid;
    bad_hash.peer.sha256[0] ^= 0xFF;
    try std.testing.expectError(error.InvalidSignature, ca.verifyClientIdentity(&bad_hash, 1500, null));

    // Tampering with unbound serial_len/serial_bytes must fail before revocation checks.
    var bad_serial_len = valid;
    bad_serial_len.peer.serial_len = 255;
    var rev = tls.RevocationList{};
    try std.testing.expectError(error.InvalidSignature, ca.verifyClientIdentity(&bad_serial_len, 1500, &rev));

    var bad_serial_bytes = valid;
    bad_serial_bytes.peer.serial_len = 1;
    bad_serial_bytes.peer.serial_bytes[0] = 0x42;
    try std.testing.expectError(error.InvalidSignature, ca.verifyClientIdentity(&bad_serial_bytes, 1500, &rev));

    // Length-prefixing prevents delimiter collision between ("a|b", "c") and ("a", "b|c").
    const pipe_id = try ca.issueClientIdentity("a|b", "c", 1000, 3600);
    var collided = pipe_id;
    collided.peer.subject_cn = "a";
    collided.peer.san_uri = "b|c";
    try std.testing.expectError(error.InvalidSignature, ca.verifyClientIdentity(&collided, 1500, null));

    // Invalid issuance arguments fail cleanly instead of relying on Debug asserts.
    try std.testing.expectError(error.InvalidArgument, ca.issueClientIdentity("", "spiffe://x", 1000, 60));
    try std.testing.expectError(error.InvalidArgument, ca.issueClientIdentity("x", "", 1000, 60));
    try std.testing.expectError(error.InvalidArgument, ca.issueClientIdentity("x", "spiffe://x", 1000, 0));
    try std.testing.expectError(error.InvalidArgument, ca.issueClientIdentity("x", "spiffe://x", 1000, -10));
}

test "LocalCa enforces issuer-scoped revocations and rejects null or tampered issuer_sha256" {
    const seed_a: [Ed25519.KeyPair.seed_length]u8 = @splat(0x31);
    const seed_b: [Ed25519.KeyPair.seed_length]u8 = @splat(0x42);
    var ca_a = try LocalCa.initDeterministic(seed_a);
    var ca_b = try LocalCa.initDeterministic(seed_b);

    const id_a = try ca_a.issueClientIdentity("svc-a", "spiffe://a/svc", 1000, 3600);
    const id_b = try ca_b.issueClientIdentity("svc-b", "spiffe://b/svc", 1000, 3600);
    try std.testing.expectEqual(id_a.peer.serial, id_b.peer.serial);

    var rev = tls.RevocationList{};
    try rev.revokeForIssuer(ca_a.key_pair.public_key.bytes, id_a.peer.serial);

    // CA A's serial is revoked; CA B's identical serial remains valid.
    try std.testing.expectError(error.Revoked, ca_a.verifyClientIdentity(&id_a, 1500, &rev));
    try ca_b.verifyClientIdentity(&id_b, 1500, &rev);

    // Clearing or mutating issuer_sha256 must fail with InvalidSignature (cannot bypass revocation).
    var nulled = id_a;
    nulled.peer.issuer_sha256 = null;
    try std.testing.expectError(error.InvalidSignature, ca_a.verifyClientIdentity(&nulled, 1500, &rev));

    var mutated = id_a;
    mutated.peer.issuer_sha256.?[0] ^= 0xFF;
    try std.testing.expectError(error.InvalidSignature, ca_a.verifyClientIdentity(&mutated, 1500, &rev));
}

test {
    _ = x509;
}
