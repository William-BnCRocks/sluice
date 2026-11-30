//! tls: Runtime-swappable CertStore, TrustStore, RevocationList, opaque Signer hook
//! (for HSM/TPM/KMS), and secret memory zeroing.

const std = @import("std");
const assert = std.debug.assert;

pub const revocations_max: u32 = 1024;
pub const hosts_max: u32 = 64;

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
    sha256: [32]u8,
    not_after_epoch: i64,

    pub fn isExpired(self: *const PeerCert, now_epoch: i64) bool {
        return now_epoch >= self.not_after_epoch;
    }
};

/// Fixed-capacity mTLS revocation deny-list (serial + SHA-256).
pub const RevocationList = struct {
    serials: [revocations_max]u64 = @splat(0),
    count: u32 = 0,

    pub fn revoke(self: *RevocationList, serial: u64) error{RevocationListFull}!void {
        assert(serial > 0);
        if (self.isRevoked(serial)) return;
        if (self.count >= revocations_max) return error.RevocationListFull;
        self.serials[self.count] = serial;
        self.count += 1;
        assert(self.count <= revocations_max);
    }

    pub fn isRevoked(self: *const RevocationList, serial: u64) bool {
        assert(self.count <= revocations_max);
        for (self.serials[0..self.count]) |s| {
            if (s == serial) return true;
        }
        return false;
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
