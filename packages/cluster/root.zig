//! cluster: Multi-node coordination primitives with zero heap allocation:
//! - Single-leader ACME renewal lease coordinator
//! - Session Ticket Encryption Key (STEK) rotation ring with secureZero wiping
//! - Global mTLS revocation delta synchronization into tls.RevocationList

const std = @import("std");
const assert = std.debug.assert;
const tls = @import("tls");

pub const cluster_leases_max: u32 = 64;
pub const stek_ring_slots: usize = 3;
pub const stek_key_bytes: usize = 48;

pub const Lease = struct {
    resource_hash: u64 = 0,
    owner_node_id: u64 = 0,
    expires_at_epoch: i64 = 0,
    occupied: bool = false,
};

/// In-memory deterministic cluster lease coordinator (or adapter target for
/// etcd / Consul / PostgreSQL advisory locks) guaranteeing single-leader ACME
/// certificate renewal across a fleet.
pub const AcmeLeaseCoordinator = struct {
    leases: [cluster_leases_max]Lease = @splat(.{}),

    /// Attempts to acquire or renew a leader lease for `resource_hash`.
    /// Returns true if `node_id` now holds the active lease. An expired lease
    /// on a different resource is reclaimed only when no free slot remains.
    /// Returns error.LeaseExpiryOverflow, leaving every lease unchanged, when
    /// `now_epoch + ttl_sec` does not fit in an i64.
    pub fn tryAcquire(
        self: *AcmeLeaseCoordinator,
        resource_hash: u64,
        node_id: u64,
        now_epoch: i64,
        ttl_sec: u32,
    ) error{ LeaseTableFull, LeaseExpiryOverflow }!bool {
        assert(node_id > 0);
        assert(ttl_sec > 0);

        // Scan every slot before reusing one: a matching lease found after an
        // expired slot must keep its own owner and expiry decision.
        var free_idx: ?usize = null;
        var expired_idx: ?usize = null;
        for (&self.leases, 0..) |*lease, idx| {
            if (lease.occupied) {
                if (lease.resource_hash == resource_hash) {
                    if (lease.owner_node_id == node_id or now_epoch >= lease.expires_at_epoch) {
                        const expires_at_epoch = try leaseExpiry(now_epoch, ttl_sec);
                        lease.owner_node_id = node_id;
                        lease.expires_at_epoch = expires_at_epoch;
                        return true;
                    }
                    return false;
                }
                if (expired_idx == null and now_epoch >= lease.expires_at_epoch) {
                    expired_idx = idx;
                }
            } else if (free_idx == null) {
                free_idx = idx;
            }
        }

        const idx = free_idx orelse expired_idx orelse return error.LeaseTableFull;
        const expires_at_epoch = try leaseExpiry(now_epoch, ttl_sec);
        self.leases[idx] = .{
            .resource_hash = resource_hash,
            .owner_node_id = node_id,
            .expires_at_epoch = expires_at_epoch,
            .occupied = true,
        };
        return true;
    }

    fn leaseExpiry(now_epoch: i64, ttl_sec: u32) error{LeaseExpiryOverflow}!i64 {
        return std.math.add(i64, now_epoch, ttl_sec) catch error.LeaseExpiryOverflow;
    }

    pub fn release(self: *AcmeLeaseCoordinator, resource_hash: u64, node_id: u64) bool {
        for (&self.leases) |*lease| {
            if (lease.occupied and lease.resource_hash == resource_hash and lease.owner_node_id == node_id) {
                lease.occupied = false;
                return true;
            }
        }
        return false;
    }
};

pub const StekEntry = struct {
    epoch: u64 = 0,
    key: [stek_key_bytes]u8 = @splat(0),
    valid: bool = false,
};

/// 3-slot TLS Session Ticket Encryption Key (STEK) ring:
/// slot 0 = active encrypt/decrypt key; slots 1..2 = recent decrypt-only keys.
/// Evicted keys are wiped from RAM with `std.crypto.secureZero`.
pub const StekRing = struct {
    slots: [stek_ring_slots]StekEntry = @splat(.{}),

    pub fn rotate(self: *StekRing, next_epoch: u64, next_key: [stek_key_bytes]u8) void {
        assert(next_epoch > 0);
        if (self.slots[0].valid) {
            assert(next_epoch > self.slots[0].epoch);
        }

        // Wipe the oldest key before evicting it.
        std.crypto.secureZero(u8, &self.slots[stek_ring_slots - 1].key);

        var i: usize = stek_ring_slots - 1;
        while (i > 0) : (i -= 1) {
            self.slots[i] = self.slots[i - 1];
        }
        self.slots[0] = .{
            .epoch = next_epoch,
            .key = next_key,
            .valid = true,
        };
    }

    pub fn currentEncryptKey(self: *const StekRing) ?*const StekEntry {
        if (!self.slots[0].valid) return null;
        return &self.slots[0];
    }

    pub fn lookupDecryptKey(self: *const StekRing, epoch: u64) ?*const StekEntry {
        for (&self.slots) |*slot| {
            if (slot.valid and slot.epoch == epoch) return slot;
        }
        return null;
    }

    pub fn wipeAll(self: *StekRing) void {
        for (&self.slots) |*slot| {
            std.crypto.secureZero(u8, &slot.key);
            slot.valid = false;
            slot.epoch = 0;
        }
    }
};

pub const RevocationDelta = struct {
    version: u64,
    serials: []const u64,
};

/// Applies monotonic cluster-wide mTLS revocation deltas to a local `tls.RevocationList`.
pub const RevocationSync = struct {
    applied_version: u64 = 0,

    pub fn applyDelta(
        self: *RevocationSync,
        delta: RevocationDelta,
        target: *tls.RevocationList,
    ) error{RevocationListFull}!u32 {
        if (delta.version <= self.applied_version) return 0;

        var added: u32 = 0;
        for (delta.serials) |serial| {
            if (!target.isRevokedWildcard(serial)) {
                try target.revoke(serial);
                added += 1;
            }
        }
        self.applied_version = delta.version;
        return added;
    }
};

test "AcmeLeaseCoordinator enforces single-leader renewal and failover on TTL expiry" {
    var coord = AcmeLeaseCoordinator{};
    const domain_hash: u64 = 0xCAFEBABE;

    try std.testing.expect(try coord.tryAcquire(domain_hash, 1, 1000, 60));
    // Node 2 cannot steal an active lease.
    try std.testing.expect(!try coord.tryAcquire(domain_hash, 2, 1030, 60));
    // Node 1 can renew its own lease.
    try std.testing.expect(try coord.tryAcquire(domain_hash, 1, 1040, 60));
    // After expiry (1100), Node 2 cleanly takes over.
    try std.testing.expect(try coord.tryAcquire(domain_hash, 2, 1100, 60));
    try std.testing.expect(coord.release(domain_hash, 2));
}

test "AcmeLeaseCoordinator reclaims expired slots in a full table" {
    var coord = AcmeLeaseCoordinator{};
    for (0..cluster_leases_max) |idx| {
        try std.testing.expect(try coord.tryAcquire(idx + 1, 1, 1000, 60));
    }
    // A live table stays full.
    try std.testing.expectError(error.LeaseTableFull, coord.tryAcquire(0xFFFF, 2, 1030, 60));
    // After expiry, a new resource reuses the first expired slot.
    try std.testing.expect(try coord.tryAcquire(0xFFFF, 2, 1060, 60));
    try std.testing.expectEqual(@as(u64, 0xFFFF), coord.leases[0].resource_hash);
    try std.testing.expectEqual(@as(u64, 2), coord.leases[0].owner_node_id);
    try std.testing.expectEqual(@as(i64, 1120), coord.leases[0].expires_at_epoch);
    // The reclaimed lease is live: another node cannot steal it.
    try std.testing.expect(!try coord.tryAcquire(0xFFFF, 3, 1070, 60));
    try std.testing.expect(coord.release(0xFFFF, 2));
}

test "AcmeLeaseCoordinator keeps a live matching lease found after an expired slot" {
    var coord = AcmeLeaseCoordinator{};
    for (0..cluster_leases_max) |idx| {
        try std.testing.expect(try coord.tryAcquire(idx + 1, 1, 1000, 60));
    }
    const domain_hash: u64 = cluster_leases_max;
    // Node 1 renews the last slot while slot 0 expires.
    try std.testing.expect(try coord.tryAcquire(domain_hash, 1, 1050, 60));

    // Node 2 must not take the live lease or duplicate it into slot 0.
    try std.testing.expect(!try coord.tryAcquire(domain_hash, 2, 1070, 60));
    try std.testing.expectEqual(@as(u64, 1), coord.leases[0].resource_hash);
    try std.testing.expectEqual(@as(u64, 1), coord.leases[cluster_leases_max - 1].owner_node_id);
    try std.testing.expectEqual(@as(i64, 1110), coord.leases[cluster_leases_max - 1].expires_at_epoch);

    // Node 1 renews in place.
    try std.testing.expect(try coord.tryAcquire(domain_hash, 1, 1080, 60));
    try std.testing.expectEqual(@as(i64, 1140), coord.leases[cluster_leases_max - 1].expires_at_epoch);
    try std.testing.expect(coord.release(domain_hash, 1));
    try std.testing.expect(!coord.leases[cluster_leases_max - 1].occupied);
    try std.testing.expect(coord.leases[0].occupied);
}

test "AcmeLeaseCoordinator rejects an unrepresentable expiry when reclaiming a full table" {
    var coord = AcmeLeaseCoordinator{};
    for (0..cluster_leases_max) |idx| {
        try std.testing.expect(try coord.tryAcquire(idx + 1, 1, 1000, 60));
    }
    const before = coord.leases;
    const now_epoch = std.math.maxInt(i64);
    // Every slot has expired, but the reclaimed lease's expiry overflows.
    try std.testing.expectError(error.LeaseExpiryOverflow, coord.tryAcquire(0xFFFF, 2, now_epoch, 1));
    try std.testing.expectEqualDeep(before, coord.leases);
    // An expired resource cannot be taken over with an overflowing expiry either.
    try std.testing.expectError(error.LeaseExpiryOverflow, coord.tryAcquire(1, 2, now_epoch, 1));
    try std.testing.expectEqualDeep(before, coord.leases);
}

test "AcmeLeaseCoordinator rejects an unrepresentable expiry on renewal" {
    var coord = AcmeLeaseCoordinator{};
    const domain_hash: u64 = 0xCAFEBABE;
    const now_epoch = std.math.maxInt(i64) - 60;
    try std.testing.expect(try coord.tryAcquire(domain_hash, 1, now_epoch, 60));
    const before = coord.leases;
    try std.testing.expectError(error.LeaseExpiryOverflow, coord.tryAcquire(domain_hash, 1, now_epoch + 1, 60));
    try std.testing.expectEqualDeep(before, coord.leases);
    // A free slot does not hide the overflow for a new resource.
    try std.testing.expectError(error.LeaseExpiryOverflow, coord.tryAcquire(domain_hash + 1, 1, now_epoch + 1, 60));
    try std.testing.expectEqualDeep(before, coord.leases);
}

test "AcmeLeaseCoordinator denies a live lease held by another node even if expiry would overflow" {
    var coord = AcmeLeaseCoordinator{};
    const domain_hash: u64 = 0xCAFEBABE;
    try std.testing.expect(try coord.tryAcquire(domain_hash, 1, std.math.maxInt(i64) - 1, 1));
    const before = coord.leases;
    // Still live at maxInt(i64) - 1: node 2 is denied, not reported as overflow.
    try std.testing.expect(!try coord.tryAcquire(domain_hash, 2, std.math.maxInt(i64) - 1, 60));
    try std.testing.expectEqualDeep(before, coord.leases);
}

test "StekRing rotates 3-slot keys, retains decrypt history, and wipes evicted secrets" {
    var ring = StekRing{};
    ring.rotate(1, @splat(0x11));
    ring.rotate(2, @splat(0x22));
    ring.rotate(3, @splat(0x33));

    try std.testing.expectEqual(@as(u64, 3), ring.currentEncryptKey().?.epoch);
    try std.testing.expect(ring.lookupDecryptKey(1) != null);
    try std.testing.expect(ring.lookupDecryptKey(2) != null);

    // Rotating to epoch 4 evicts epoch 1.
    ring.rotate(4, @splat(0x44));
    try std.testing.expect(ring.lookupDecryptKey(1) == null);
    try std.testing.expect(ring.lookupDecryptKey(2) != null);

    ring.wipeAll();
    try std.testing.expect(ring.currentEncryptKey() == null);
    try std.testing.expectEqualSlices(u8, &@as([stek_key_bytes]u8, @splat(0)), &ring.slots[0].key);
}

test "RevocationSync applies monotonic mTLS revocation deltas idempotently" {
    var sync = RevocationSync{};
    var list = tls.RevocationList{};

    const added1 = try sync.applyDelta(.{ .version = 1, .serials = &.{ 101, 202 } }, &list);
    try std.testing.expectEqual(@as(u32, 2), added1);
    try std.testing.expect(list.isRevoked(101));
    try std.testing.expect(list.isRevoked(202));

    // Stale version is ignored.
    const added_stale = try sync.applyDelta(.{ .version = 1, .serials = &.{303} }, &list);
    try std.testing.expectEqual(@as(u32, 0), added_stale);
    try std.testing.expect(!list.isRevoked(303));

    const added2 = try sync.applyDelta(.{ .version = 2, .serials = &.{ 202, 303 } }, &list);
    try std.testing.expectEqual(@as(u32, 1), added2);
    try std.testing.expect(list.isRevoked(303));

    // An issuer-scoped entry for serial 404 is upgraded to a cluster-wide wildcard revocation.
    const ca_a: [32]u8 = @splat(0xAA);
    const ca_b: [32]u8 = @splat(0xBB);
    try list.revokeForIssuer(ca_a, 404);
    try std.testing.expect(!list.isRevokedForIssuer(ca_b, 404));
    const added3 = try sync.applyDelta(.{ .version = 3, .serials = &.{404} }, &list);
    try std.testing.expectEqual(@as(u32, 1), added3);
    try std.testing.expect(list.isRevokedForIssuer(ca_b, 404));
    try std.testing.expect(list.isRevokedWildcard(404));
}
