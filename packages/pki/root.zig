//! pki: Parent-CA / local PKI identity issuance and mTLS peer verification
//! (self-signed leaves, Root -> Intermediate -> Leaf chains, short-lived client certs).

const std = @import("std");
pub const x509 = @import("x509.zig");
const assert = std.debug.assert;
const tls = @import("tls");

pub const Ed25519 = std.crypto.sign.Ed25519;

pub const SignedClientIdentity = struct {
    peer: tls.PeerCert,
    signature: Ed25519.Signature,
};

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
        assert(subject_cn.len > 0);
        assert(san_uri.len > 0);
        assert(ttl_seconds > 0);

        const serial = self.next_serial;
        self.next_serial += 1;

        var digest: [32]u8 = undefined;
        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        hasher.update(subject_cn);
        hasher.update("|");
        hasher.update(san_uri);
        hasher.update(std.mem.asBytes(&serial));
        hasher.final(&digest);

        const sig = try self.key_pair.sign(&digest, null);
        return .{
            .peer = .{
                .subject_cn = subject_cn,
                .san_uri = san_uri,
                .serial = serial,
                .sha256 = digest,
                .not_after_epoch = now_epoch + ttl_seconds,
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
        if (id.peer.isExpired(now_epoch)) return error.Expired;
        if (revocations) |rev| {
            if (rev.isRevoked(id.peer.serial)) return error.Revoked;
        }
        id.signature.verify(&id.peer.sha256, self.key_pair.public_key) catch return error.InvalidSignature;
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

test {
    _ = x509;
}
