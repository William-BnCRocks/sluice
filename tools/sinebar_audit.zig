//! Lazy, test-only Sinebar verification suite for Sluice.
//!
//! Run via:
//!   zig build audit-sinebar -Denable-sinebar=true
//!   zig build audit-sinebar -Denable-sinebar=true -Daudit-profile=deep
//!
//! Covers:
//! 1. `cluster.AcmeLeaseCoordinator` bounded BFS state-space exploration with
//!    dual-clock `VirtualClock` lease expiry boundaries and transition invariants.
//! 2. `derive_client.derive` step-scoped and exhaustive OOM fault injection.
//! 3. `route_preview.compile` step-scoped and exhaustive OOM fault injection with
//!    post-error `IngressSnapshot` state preservation.

const std = @import("std");
const sinebar = @import("sinebar");
const cluster = @import("cluster");
const derive_client = @import("derive_client");
const route_preview = @import("route_preview");
const IngressSnapshot = std.meta.Child(@typeInfo(@TypeOf(route_preview.compile)).@"fn".param_types[2].?);

const LeaseAction = union(enum) {
    acquire_r1_n1,
    acquire_r1_n2,
    acquire_r2_n1,
    acquire_r2_n2,
    release_r1_n1,
    release_r1_n2,
    release_r2_n1,
    release_r2_n2,
    advance_mono_5s,
    advance_mono_10s,
    jump_wall_forward_1h,
    jump_wall_backward_1h,
};

const LeaseSlotSummary = struct {
    resource_hash: u64 = 0,
    owner_node_id: u64 = 0,
    expires_at_epoch: i64 = 0,
    occupied: bool = false,
};

/// Canonical, padding-free state explored by `sinebar.BfsModelChecker`.
/// Mirrors a real `cluster.AcmeLeaseCoordinator` across 2 resources and 2 nodes
/// under a dual monotonic/wall clock.
const AcmeLeaseModel = struct {
    pub const ttl_sec: u32 = 10;
    pub const max_mono_sec: i64 = 30;
    pub const max_actions: usize = 12;

    pub const State = struct {
        mono_sec: i64 = 0,
        wall_offset_sec: i64 = 0,
        slots: [2]LeaseSlotSummary = @splat(.{}),
        last_acquired: bool = false,
        last_released: bool = false,
        unexpected_error: bool = false,
    };

    pub fn init() State {
        return .{};
    }

    fn toCoordinator(state: *const State) cluster.AcmeLeaseCoordinator {
        var coord: cluster.AcmeLeaseCoordinator = .{};
        for (state.slots, 0..) |slot, i| {
            coord.leases[i] = .{
                .resource_hash = slot.resource_hash,
                .owner_node_id = slot.owner_node_id,
                .expires_at_epoch = slot.expires_at_epoch,
                .occupied = slot.occupied,
            };
        }
        return coord;
    }

    fn fromCoordinator(coord: *const cluster.AcmeLeaseCoordinator, state: *State) void {
        for (0..2) |i| {
            const lease = coord.leases[i];
            state.slots[i] = .{
                .resource_hash = lease.resource_hash,
                .owner_node_id = lease.owner_node_id,
                .expires_at_epoch = lease.expires_at_epoch,
                .occupied = lease.occupied,
            };
        }
    }

    fn findActiveSlot(state: *const State, resource_hash: u64) ?LeaseSlotSummary {
        for (state.slots) |slot| {
            if (slot.occupied and slot.resource_hash == resource_hash) return slot;
        }
        return null;
    }

    pub fn actions(state: *const State, out: []LeaseAction) []const LeaseAction {
        var n: usize = 0;
        out[n] = .acquire_r1_n1;
        n += 1;
        out[n] = .acquire_r1_n2;
        n += 1;
        out[n] = .acquire_r2_n1;
        n += 1;
        out[n] = .acquire_r2_n2;
        n += 1;
        out[n] = .release_r1_n1;
        n += 1;
        out[n] = .release_r1_n2;
        n += 1;
        out[n] = .release_r2_n1;
        n += 1;
        out[n] = .release_r2_n2;
        n += 1;
        if (state.mono_sec < max_mono_sec) {
            out[n] = .advance_mono_5s;
            n += 1;
            out[n] = .advance_mono_10s;
            n += 1;
        }
        if (state.wall_offset_sec == 0) {
            out[n] = .jump_wall_forward_1h;
            n += 1;
            out[n] = .jump_wall_backward_1h;
            n += 1;
        }
        return out[0..n];
    }

    pub fn step(state: *State, action: LeaseAction) bool {
        var coord = toCoordinator(state);
        state.last_acquired = false;
        state.last_released = false;

        switch (action) {
            .acquire_r1_n1 => {
                state.last_acquired = coord.tryAcquire(1, 1, state.mono_sec, ttl_sec) catch {
                    state.unexpected_error = true;
                    return true;
                };
                fromCoordinator(&coord, state);
                return true;
            },
            .acquire_r1_n2 => {
                state.last_acquired = coord.tryAcquire(1, 2, state.mono_sec, ttl_sec) catch {
                    state.unexpected_error = true;
                    return true;
                };
                fromCoordinator(&coord, state);
                return true;
            },
            .acquire_r2_n1 => {
                state.last_acquired = coord.tryAcquire(2, 1, state.mono_sec, ttl_sec) catch {
                    state.unexpected_error = true;
                    return true;
                };
                fromCoordinator(&coord, state);
                return true;
            },
            .acquire_r2_n2 => {
                state.last_acquired = coord.tryAcquire(2, 2, state.mono_sec, ttl_sec) catch {
                    state.unexpected_error = true;
                    return true;
                };
                fromCoordinator(&coord, state);
                return true;
            },
            .release_r1_n1 => {
                state.last_released = coord.release(1, 1);
                fromCoordinator(&coord, state);
                return true;
            },
            .release_r1_n2 => {
                state.last_released = coord.release(1, 2);
                fromCoordinator(&coord, state);
                return true;
            },
            .release_r2_n1 => {
                state.last_released = coord.release(2, 1);
                fromCoordinator(&coord, state);
                return true;
            },
            .release_r2_n2 => {
                state.last_released = coord.release(2, 2);
                fromCoordinator(&coord, state);
                return true;
            },
            .advance_mono_5s => {
                if (state.mono_sec + 5 > max_mono_sec) return false;
                state.mono_sec += 5;
                return true;
            },
            .advance_mono_10s => {
                if (state.mono_sec + 10 > max_mono_sec) return false;
                state.mono_sec += 10;
                return true;
            },
            .jump_wall_forward_1h => {
                if (state.wall_offset_sec != 0) return false;
                state.wall_offset_sec = 3600;
                return true;
            },
            .jump_wall_backward_1h => {
                if (state.wall_offset_sec != 0) return false;
                state.wall_offset_sec = -3600;
                return true;
            },
        }
    }

    pub fn inv_no_unexpected_error(state: *const State) bool {
        return !state.unexpected_error;
    }

    pub fn inv_unique_occupied_resources(state: *const State) bool {
        if (state.slots[0].occupied and state.slots[1].occupied) {
            if (state.slots[0].resource_hash == state.slots[1].resource_hash) return false;
        }
        return true;
    }

    pub fn inv_valid_owners_and_expiry(state: *const State) bool {
        for (state.slots) |slot| {
            if (!slot.occupied) continue;
            if (slot.owner_node_id == 0) return false;
            if (slot.expires_at_epoch <= 0) return false;
        }
        return true;
    }

    pub fn checkTransition(before: *const State, after: *const State, action: LeaseAction) ?[]const u8 {
        switch (action) {
            .acquire_r1_n1, .acquire_r1_n2, .acquire_r2_n1, .acquire_r2_n2 => {
                const res: u64 = switch (action) {
                    .acquire_r1_n1, .acquire_r1_n2 => 1,
                    .acquire_r2_n1, .acquire_r2_n2 => 2,
                    else => unreachable,
                };
                const node: u64 = switch (action) {
                    .acquire_r1_n1, .acquire_r2_n1 => 1,
                    .acquire_r1_n2, .acquire_r2_n2 => 2,
                    else => unreachable,
                };
                const prev = findActiveSlot(before, res);
                const next = findActiveSlot(after, res) orelse return "acquired_slot_missing";
                if (prev) |p| {
                    const unexpired = before.mono_sec < p.expires_at_epoch;
                    if (unexpired and p.owner_node_id != node) {
                        if (after.last_acquired) return "stolen_unexpired_lease";
                        if (next.owner_node_id != p.owner_node_id or next.expires_at_epoch != p.expires_at_epoch) {
                            return "mutated_unexpired_lease";
                        }
                    } else {
                        if (!after.last_acquired) return "failed_valid_acquire_or_renew";
                        if (next.owner_node_id != node) return "wrong_owner_after_acquire";
                        if (next.expires_at_epoch != before.mono_sec + ttl_sec) return "wrong_expiry_after_acquire";
                    }
                } else {
                    if (!after.last_acquired) return "failed_uncontested_acquire";
                    if (next.owner_node_id != node) return "wrong_owner_on_fresh_acquire";
                    if (next.expires_at_epoch != before.mono_sec + ttl_sec) return "wrong_expiry_on_fresh_acquire";
                }
            },
            .release_r1_n1, .release_r1_n2, .release_r2_n1, .release_r2_n2 => {
                const res: u64 = switch (action) {
                    .release_r1_n1, .release_r1_n2 => 1,
                    .release_r2_n1, .release_r2_n2 => 2,
                    else => unreachable,
                };
                const node: u64 = switch (action) {
                    .release_r1_n1, .release_r2_n1 => 1,
                    .release_r1_n2, .release_r2_n2 => 2,
                    else => unreachable,
                };
                const prev = findActiveSlot(before, res);
                const next = findActiveSlot(after, res);
                if (prev) |p| {
                    if (p.owner_node_id == node) {
                        if (!after.last_released or next != null) return "owner_release_failed";
                    } else {
                        if (after.last_released or next == null or next.?.owner_node_id != p.owner_node_id) {
                            return "non_owner_released_lease";
                        }
                    }
                } else {
                    if (after.last_released or next != null) return "empty_release_succeeded";
                }
            },
            .jump_wall_forward_1h, .jump_wall_backward_1h => {
                // Wall-clock NTP jumps must never alter active lease ownership or monotonic expiry.
                if (!sinebar.canonicalEql(before.slots, after.slots)) return "wall_jump_mutated_leases";
            },
            .advance_mono_5s, .advance_mono_10s => {
                if (!sinebar.canonicalEql(before.slots, after.slots)) return "mono_advance_mutated_leases";
            },
        }
        return null;
    }
};

test "AcmeLeaseCoordinator BFS explores expiry boundaries and transition invariants" {
    const profile = sinebar.activeAuditProfile();
    const max_states: usize = switch (profile) {
        .smoke => 2048,
        .deep => 8192,
    };
    const max_depth: u32 = switch (profile) {
        .smoke => 10,
        .deep => 16,
    };

    var result = try sinebar.BfsModelChecker(AcmeLeaseModel, LeaseAction).check(std.testing.allocator, .{
        .max_states = max_states,
        .max_depth = max_depth,
        .min_depth_reached = 4,
    });
    defer result.deinit(std.testing.allocator);

    try std.testing.expect(result.status == .completed or result.status == .budget_exhausted);
    try std.testing.expectEqual(@as(?[]const u8, null), result.failed_invariant);
    try result.expectExploredAtLeast(128, 4);
}

test "AcmeLeaseCoordinator VirtualClock dual-clock expiry, full-table reclamation, and overflow atomicity" {
    var clock = sinebar.VirtualClock.init(100 * std.time.ns_per_s, 1_700_000_000 * std.time.ns_per_s);
    var coord: cluster.AcmeLeaseCoordinator = .{};

    const now_s = @as(i64, @intCast(clock.nowMonoNs() / std.time.ns_per_s));
    try std.testing.expect(try coord.tryAcquire(0xAA01, 1, now_s, 60));

    // Jumping wall clock forward by +2 hours must not expire a monotonic lease.
    clock.jumpWall(2 * 3600 * std.time.ns_per_s);
    const after_wall_jump_s = @as(i64, @intCast(clock.nowMonoNs() / std.time.ns_per_s));
    try std.testing.expectEqual(now_s, after_wall_jump_s);
    try std.testing.expect(!try coord.tryAcquire(0xAA01, 2, after_wall_jump_s, 60));

    // One second before expiry: still owned by node 1.
    clock.advanceMono(59 * std.time.ns_per_s);
    const before_expiry_s = @as(i64, @intCast(clock.nowMonoNs() / std.time.ns_per_s));
    try std.testing.expect(!try coord.tryAcquire(0xAA01, 2, before_expiry_s, 60));

    // Exact expiry boundary (now == expires_at_epoch): node 2 takes over cleanly.
    clock.advanceMono(1 * std.time.ns_per_s);
    const at_expiry_s = @as(i64, @intCast(clock.nowMonoNs() / std.time.ns_per_s));
    try std.testing.expect(try coord.tryAcquire(0xAA01, 2, at_expiry_s, 60));

    // Fill all remaining slots, then verify LeaseExpiryOverflow leaves state byte-identical.
    for (1..cluster.cluster_leases_max) |idx| {
        try std.testing.expect(try coord.tryAcquire(0xBB00 + idx, 1, at_expiry_s, 30));
    }
    const snapshot_before_overflow = coord.leases;
    try std.testing.expectError(
        error.LeaseExpiryOverflow,
        coord.tryAcquire(0xAA01, 2, std.math.maxInt(i64) - 5, 10),
    );
    try std.testing.expect(sinebar.canonicalEql(snapshot_before_overflow, coord.leases));

    // Advance monotonic clock past the 30s TTL of the 0xBB00+ leases and verify reclamation.
    clock.advanceMono(30 * std.time.ns_per_s);
    const reclaimed_s = @as(i64, @intCast(clock.nowMonoNs() / std.time.ns_per_s));
    try std.testing.expect(try coord.tryAcquire(0xCC99, 3, reclaimed_s, 60));
}

fn checkDeriveClientOom(allocator: std.mem.Allocator) !void {
    const src = @embedFile("std_tls_client");
    var diagnostic: [std.crypto.hash.sha2.Sha256.digest_length * 2]u8 = undefined;
    const derived = try derive_client.derive(allocator, src, &diagnostic);
    defer allocator.free(derived);

    try std.testing.expect(derived.len > src.len);
    try std.testing.expect(std.mem.indexOf(u8, derived, "certificate_policy") != null);
}

test "derive_client.derive survives exhaustive and step-scoped OOM fault injection" {
    // Exhaustive failure across every allocation site with leak detection.
    try sinebar.checkAllAllocationFailures(std.testing.allocator, checkDeriveClientOom, .{});

    // Step-scoped StepFailingAllocator + StepOdometer verification.
    const src = @embedFile("std_tls_client");
    var odometer: sinebar.StepOdometer = .{};
    var step_alloc = sinebar.StepFailingAllocator.init(std.testing.allocator);
    step_alloc.attachOdometer(&odometer);
    defer step_alloc.clearOdometer();

    step_alloc.armStep(null);
    var baseline_diag: [std.crypto.hash.sha2.Sha256.digest_length * 2]u8 = undefined;
    const baseline = try derive_client.derive(step_alloc.allocator(), src, &baseline_diag);
    defer std.testing.allocator.free(baseline);

    const total_allocs = odometer.alloc_ops;
    try std.testing.expect(total_allocs >= 3);

    const cap: u16 = @intCast(@min(total_allocs, 64));
    for (0..cap) |idx| {
        odometer = .{};
        step_alloc.armStep(@intCast(idx));
        var diag: [std.crypto.hash.sha2.Sha256.digest_length * 2]u8 = undefined;
        try std.testing.expectError(
            error.OutOfMemory,
            derive_client.derive(step_alloc.allocator(), src, &diag),
        );
    }
}

const sample_routes_json =
    \\{
    \\  "routes": [
    \\    {
    \\      "host": "api.example.com",
    \\      "path_prefix": "/v1",
    \\      "upstream_host": "127.0.0.1",
    \\      "upstream_port": 8081,
    \\      "strip_prefix": true,
    \\      "preserve_host": true
    \\    },
    \\    {
    \\      "host": "app.example.com",
    \\      "path_prefix": "/",
    \\      "upstream_host": "localhost",
    \\      "upstream_port": 8082,
    \\      "strip_prefix": false,
    \\      "preserve_host": false
    \\    }
    \\  ]
    \\}
;

fn checkRoutePreviewOom(allocator: std.mem.Allocator) !void {
    var table: IngressSnapshot = .{};
    var diag: ?route_preview.Diagnostic = null;
    try route_preview.compile(allocator, sample_routes_json, &table, &diag);
    try std.testing.expectEqual(@as(?route_preview.Diagnostic, null), diag);
    try std.testing.expect(table.matchHttp("api.example.com", "/v1/items") != null);
    try std.testing.expect(table.matchHttp("app.example.com", "/home") != null);
}

test "route_preview.compile survives exhaustive OOM and preserves prior IngressSnapshot on failure" {
    try sinebar.checkAllAllocationFailures(std.testing.allocator, checkRoutePreviewOom, .{});

    const replacement_json =
        \\{
        \\  "routes": [
        \\    {
        \\      "host": "next.example.com",
        \\      "path_prefix": "/",
        \\      "upstream_host": "127.0.0.1",
        \\      "upstream_port": 9090
        \\    }
        \\  ]
        \\}
    ;

    var odometer: sinebar.StepOdometer = .{};
    var step_alloc = sinebar.StepFailingAllocator.init(std.testing.allocator);
    step_alloc.attachOdometer(&odometer);
    defer step_alloc.clearOdometer();

    // Control run: measure allocation count and confirm unarmed replacement succeeds.
    var control_table: IngressSnapshot = .{};
    var control_diag: ?route_preview.Diagnostic = null;
    try route_preview.compile(std.testing.allocator, sample_routes_json, &control_table, &control_diag);
    step_alloc.armStep(null);
    try route_preview.compile(step_alloc.allocator(), replacement_json, &control_table, &control_diag);
    try std.testing.expectEqual(@as(u16, 9090), control_table.matchHttp("next.example.com", "/").?.upstream_port);
    try std.testing.expect(control_table.matchHttp("api.example.com", "/v1/items") == null);

    const total_allocs = odometer.alloc_ops;
    try std.testing.expect(total_allocs >= 2);

    // For every allocation failure point, a freshly seeded serving table must stay intact.
    const cap: u16 = @intCast(@min(total_allocs, 64));
    for (0..cap) |idx| {
        var table: IngressSnapshot = .{};
        var init_diag: ?route_preview.Diagnostic = null;
        try route_preview.compile(std.testing.allocator, sample_routes_json, &table, &init_diag);
        const saved_port: u16 = table.matchHttp("api.example.com", "/v1/items").?.upstream_port;
        const saved_app_port: u16 = table.matchHttp("app.example.com", "/home").?.upstream_port;

        odometer = .{};
        step_alloc.armStep(@intCast(idx));
        var fail_diag: ?route_preview.Diagnostic = null;
        try std.testing.expectError(
            error.OutOfMemory,
            route_preview.compile(step_alloc.allocator(), replacement_json, &table, &fail_diag),
        );
        try std.testing.expectEqual(saved_port, table.matchHttp("api.example.com", "/v1/items").?.upstream_port);
        try std.testing.expectEqual(saved_app_port, table.matchHttp("app.example.com", "/home").?.upstream_port);
        try std.testing.expect(table.matchHttp("next.example.com", "/") == null);
    }
}
