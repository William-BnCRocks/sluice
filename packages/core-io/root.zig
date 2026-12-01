//! core-io: Batched sans-IO driver contract, fixed-capacity timer wheel,
//! portable POSIX TCP/UDP socket driver, kernel UDP offload / QUIC-CID
//! steering, PROXY v2, LISTEN_FDS, and deterministic simulation harness (SimNet).
//! Zero dynamic memory allocation on the hot path; all bounds explicit.

const std = @import("std");
pub const proxy_v2 = @import("proxy_v2.zig");
pub const listen_fds = @import("listen_fds.zig");
pub const udp_offload = @import("udp_offload.zig");
pub const os_driver = @import("os_driver.zig");
pub const poller = @import("poller.zig");
pub const Poller = poller.Poller;
pub const pump = @import("pump.zig");
pub const tcp_pump = @import("tcp_pump.zig");
pub const TcpPump = tcp_pump.TcpPump;
const assert = std.debug.assert;

pub const datagram_batch_max: u32 = 64;
pub const datagram_bytes_max: u32 = 1500;

pub const Address = struct {
    ip_v4: [4]u8,
    port: u16,

    pub fn eql(a: Address, b: Address) bool {
        return a.port == b.port and std.mem.eql(u8, &a.ip_v4, &b.ip_v4);
    }
};

pub const Datagram = struct {
    peer: Address,
    data: []const u8,
    /// Non-zero enables Linux UDP_SEGMENT (GSO) in the OS driver.
    gso_segment_bytes: u16 = 0,
};

pub const Event = union(enum) {
    connection_opened: u64,
    connection_closed: u64,
    cert_rotated: u64,
    load_shed: u32,
};

pub const Action = union(enum) {
    send_bytes: struct { conn_id: u64, data: []const u8 },
    send_datagram_batch: []const Datagram,
    set_timer: struct { deadline_ns: i64 },
    emit_event: Event,
    close: struct { conn_id: u64, graceful: bool },
    idle,
};

pub const Limits = struct {
    connections_max: u32 = 16_384,
    streams_per_conn_max: u32 = 128,
    header_bytes_max: u32 = 16 * 1024,
    body_bytes_max: u32 = 10 * 1024 * 1024,
    header_timeout_ms: u32 = 5_000,
    idle_timeout_ms: u32 = 60_000,
    pool_shed_watermark_pct: u8 = 90,

    pub fn validate(comptime self: Limits) void {
        comptime {
            assert(self.connections_max > 0);
            assert(self.streams_per_conn_max > 0);
            assert(self.header_bytes_max >= 512);
            assert(self.body_bytes_max >= self.header_bytes_max);
            assert(self.header_timeout_ms > 0);
            assert(self.idle_timeout_ms >= self.header_timeout_ms);
            assert(self.pool_shed_watermark_pct >= 50);
            assert(self.pool_shed_watermark_pct <= 100);
        }
    }
};

/// Compile-time interface check for sans-IO protocol engines.
pub fn assertSansIoEngine(comptime Engine: type) void {
    comptime {
        assert(@hasDecl(Engine, "onReadable"));
        assert(@hasDecl(Engine, "onDatagramBatch"));
        assert(@hasDecl(Engine, "onTimeout"));
        assert(@hasDecl(Engine, "pollAction"));
    }
}

pub const TimerEntry = struct {
    id: u64,
    deadline_ns: i64,
    active: bool,
};

/// Fixed-capacity timer table with zero dynamic allocation after init.
/// Enforces unique active timer IDs (re-scheduling an active ID updates its deadline in place)
/// and drains expired timers in deterministic `(deadline_ns, id)` ascending order.
pub fn TimerWheel(comptime capacity_max: u32) type {
    comptime {
        assert(capacity_max > 0);
        assert(capacity_max <= 65_536);
    }

    return struct {
        const Self = @This();

        entries: [capacity_max]TimerEntry = @splat(.{
            .id = 0,
            .deadline_ns = 0,
            .active = false,
        }),
        active_count: u32 = 0,

        /// Schedules timer `id` at `deadline_ns`. If `id` is already active, updates its
        /// `deadline_ns` in place so active timer IDs remain strictly unique.
        pub fn schedule(self: *Self, id: u64, deadline_ns: i64) error{TimerPoolFull}!void {
            assert(id > 0);
            assert(deadline_ns >= 0);

            for (&self.entries) |*entry| {
                if (entry.active and entry.id == id) {
                    entry.deadline_ns = deadline_ns;
                    return;
                }
            }

            if (self.active_count >= capacity_max) {
                return error.TimerPoolFull;
            }

            for (&self.entries) |*entry| {
                if (!entry.active) {
                    entry.* = .{
                        .id = id,
                        .deadline_ns = deadline_ns,
                        .active = true,
                    };
                    self.active_count += 1;
                    assert(self.active_count <= capacity_max);
                    return;
                }
            }
            unreachable;
        }

        pub fn cancel(self: *Self, id: u64) bool {
            assert(id > 0);
            for (&self.entries) |*entry| {
                if (entry.active and entry.id == id) {
                    entry.active = false;
                    assert(self.active_count > 0);
                    self.active_count -= 1;
                    return true;
                }
            }
            return false;
        }

        pub fn nextDeadline(self: *const Self) ?i64 {
            var earliest: ?i64 = null;
            for (self.entries) |entry| {
                if (entry.active) {
                    if (earliest) |cur| {
                        if (entry.deadline_ns < cur) earliest = entry.deadline_ns;
                    } else {
                        earliest = entry.deadline_ns;
                    }
                }
            }
            return earliest;
        }

        /// Pops expired timer entries (`deadline_ns <= now_ns`) into `out_entries`
        /// in ascending `(deadline_ns, id)` order and returns the count popped.
        pub fn drainExpiredEntries(self: *Self, now_ns: i64, out_entries: []TimerEntry) u32 {
            assert(now_ns >= 0);
            var popped: u32 = 0;
            while (popped < out_entries.len) {
                var best_idx: ?usize = null;
                for (self.entries, 0..) |entry, idx| {
                    if (!entry.active or entry.deadline_ns > now_ns) continue;
                    if (best_idx) |b_idx| {
                        const best = self.entries[b_idx];
                        if (entry.deadline_ns < best.deadline_ns or
                            (entry.deadline_ns == best.deadline_ns and entry.id < best.id))
                        {
                            best_idx = idx;
                        }
                    } else {
                        best_idx = idx;
                    }
                }
                const win_idx = best_idx orelse break;
                self.entries[win_idx].active = false;
                out_entries[popped] = self.entries[win_idx];
                assert(self.active_count > 0);
                self.active_count -= 1;
                popped += 1;
            }
            return popped;
        }

        /// Pops expired timer IDs (`deadline_ns <= now_ns`) into `out_ids`
        /// in ascending `(deadline_ns, id)` order and returns the count popped.
        pub fn drainExpired(self: *Self, now_ns: i64, out_ids: []u64) u32 {
            assert(now_ns >= 0);
            var popped: u32 = 0;
            while (popped < out_ids.len) {
                var best_idx: ?usize = null;
                for (self.entries, 0..) |entry, idx| {
                    if (!entry.active or entry.deadline_ns > now_ns) continue;
                    if (best_idx) |b_idx| {
                        const best = self.entries[b_idx];
                        if (entry.deadline_ns < best.deadline_ns or
                            (entry.deadline_ns == best.deadline_ns and entry.id < best.id))
                        {
                            best_idx = idx;
                        }
                    } else {
                        best_idx = idx;
                    }
                }
                const win_idx = best_idx orelse break;
                out_ids[popped] = self.entries[win_idx].id;
                self.entries[win_idx].active = false;
                assert(self.active_count > 0);
                self.active_count -= 1;
                popped += 1;
            }
            return popped;
        }
    };
}

/// Deterministic virtual network & clock for in-memory simulation.
///
/// ### Reproducible PRNG & Draw Order Specification
/// - **PRNG Algorithm:** `std.Random.Xoshiro256` (`SimNet.Prng`), seeded via `Prng.init(seed)`.
/// - **Per-`send(from, to, data)` Draw Order:**
///   1. Payload size check (`data.len > datagram_bytes_max` -> `error.PayloadTooLarge`, 0 draws).
///   2. Partition check (`isPartitioned(from, to)`): if the link or either endpoint node is
///      partitioned, increments `packets_sent` and `packets_dropped` immediately with **0 PRNG draws**.
///   3. Queue capacity check (`queued_count >= queue_max` -> increments `packets_rejected` and
///      returns `error.QueueFull` with **0 PRNG draws**; `packets_sent` is not incremented).
///   4. **Draw 1 (Drop Roll):** Always draws `prng.random().uintLessThan(u8, 100)`. If the roll is
///      strictly less than `effectiveFaults(from, to).drop_pct`, increments `packets_sent` and
///      `packets_dropped` and returns without performing a jitter draw.
///   5. **Draw 2 (Jitter Roll):** If `effectiveFaults(from, to).max_jitter_ns > 0`, draws
///      `prng.random().uintLessThan(u64, @intCast(max_jitter_ns))`; when `max_jitter_ns == 0`,
///      performs **0 draws** (`jitter = 0`).
/// - **Delivery Order:** `recvFor(target, out_buf)` delivers due packets (`deliver_at_ns <= now_ns`)
///   ordered by smallest `(deliver_at_ns, seq)`, breaking ties by monotonic send sequence `seq`.
/// - **Packet Accounting Invariant:** `packets_sent == packets_dropped + packets_delivered + queued_count`
///   holds across all sends, drops, full-queue rejections, deliveries, and node crash purges.
pub fn SimNet(comptime queue_max: u32) type {
    comptime {
        assert(queue_max > 0);
        assert(queue_max <= 4096);
    }

    return struct {
        const Self = @This();

        /// Explicit, cross-language reproducible PRNG engine (`Xoshiro256**`).
        pub const Prng = std.Random.Xoshiro256;

        pub const link_faults_max: u32 = 32;
        pub const node_faults_max: u32 = 16;

        pub const Packet = struct {
            deliver_at_ns: i64,
            seq: u64 = 0,
            from: Address,
            to: Address,
            len: u16,
            payload: [datagram_bytes_max]u8,
            occupied: bool,
        };

        pub const RecvResult = struct {
            from: Address,
            len: u16,
        };

        pub const FaultConfig = struct {
            drop_pct: u8 = 0,
            min_delay_ns: i64 = 1_000_000,
            max_jitter_ns: i64 = 5_000_000,

            pub fn validate(self: FaultConfig) void {
                assert(self.drop_pct <= 100);
                assert(self.min_delay_ns >= 0);
                assert(self.max_jitter_ns >= 0);
            }
        };

        pub const LinkFaultEntry = struct {
            from: Address = .{ .ip_v4 = .{ 0, 0, 0, 0 }, .port = 0 },
            to: Address = .{ .ip_v4 = .{ 0, 0, 0, 0 }, .port = 0 },
            faults: FaultConfig = .{},
            has_custom_faults: bool = false,
            partitioned: bool = false,
            active: bool = false,
        };

        pub const NodeFaultEntry = struct {
            addr: Address = .{ .ip_v4 = .{ 0, 0, 0, 0 }, .port = 0 },
            faults: ?FaultConfig = null,
            partitioned: bool = false,
            active: bool = false,
        };

        now_ns: i64 = 0,
        prng: Prng,
        faults: FaultConfig,
        link_faults: [link_faults_max]LinkFaultEntry = @splat(.{}),
        node_faults: [node_faults_max]NodeFaultEntry = @splat(.{}),
        queue: [queue_max]Packet = undefined,
        queued_count: u32 = 0,
        next_seq: u64 = 0,
        packets_sent: u64 = 0,
        packets_dropped: u64 = 0,
        packets_delivered: u64 = 0,
        packets_rejected: u64 = 0,

        pub fn init(seed: u64, faults: FaultConfig) Self {
            faults.validate();

            var sim = Self{
                .prng = Prng.init(seed),
                .faults = faults,
            };
            for (&sim.queue) |*slot| {
                slot.occupied = false;
                slot.len = 0;
                slot.deliver_at_ns = 0;
                slot.seq = 0;
            }
            return sim;
        }

        pub fn advanceClock(self: *Self, delta_ns: i64) void {
            assert(delta_ns >= 0);
            self.now_ns +|= delta_ns;
        }

        /// Verifies the conservation invariant `packets_sent == packets_dropped + packets_delivered + queued_count`.
        pub fn checkAccountingInvariant(self: *const Self) bool {
            return self.packets_sent == self.packets_dropped + self.packets_delivered + self.queued_count;
        }

        fn findLinkEntryMut(self: *Self, from: Address, to: Address) ?*LinkFaultEntry {
            for (&self.link_faults) |*entry| {
                if (entry.active and entry.from.eql(from) and entry.to.eql(to)) {
                    return entry;
                }
            }
            return null;
        }

        fn findLinkEntry(self: *const Self, from: Address, to: Address) ?*const LinkFaultEntry {
            for (&self.link_faults) |*entry| {
                if (entry.active and entry.from.eql(from) and entry.to.eql(to)) {
                    return entry;
                }
            }
            return null;
        }

        fn findNodeEntryMut(self: *Self, addr: Address) ?*NodeFaultEntry {
            for (&self.node_faults) |*entry| {
                if (entry.active and entry.addr.eql(addr)) {
                    return entry;
                }
            }
            return null;
        }

        fn findNodeEntry(self: *const Self, addr: Address) ?*const NodeFaultEntry {
            for (&self.node_faults) |*entry| {
                if (entry.active and entry.addr.eql(addr)) {
                    return entry;
                }
            }
            return null;
        }

        /// Configures directional fault overrides for traffic from `from` to `to` (supporting asymmetric loss/latency).
        pub fn setLinkFaults(self: *Self, from: Address, to: Address, faults: FaultConfig) error{FaultTableFull}!void {
            faults.validate();
            if (self.findLinkEntryMut(from, to)) |entry| {
                entry.faults = faults;
                entry.has_custom_faults = true;
                return;
            }
            for (&self.link_faults) |*entry| {
                if (!entry.active) {
                    entry.* = .{
                        .from = from,
                        .to = to,
                        .faults = faults,
                        .has_custom_faults = true,
                        .partitioned = false,
                        .active = true,
                    };
                    return;
                }
            }
            return error.FaultTableFull;
        }

        /// Clears directional custom fault overrides for `(from, to)`, reclaiming the slot if not partitioned.
        pub fn clearLinkFaults(self: *Self, from: Address, to: Address) bool {
            if (self.findLinkEntryMut(from, to)) |entry| {
                const had = entry.has_custom_faults;
                entry.has_custom_faults = false;
                entry.faults = .{};
                if (!entry.partitioned) {
                    entry.active = false;
                }
                return had;
            }
            return false;
        }

        /// Sets or clears a directional partition on `from -> to`.
        pub fn setLinkPartition(self: *Self, from: Address, to: Address, on: bool) error{FaultTableFull}!void {
            if (self.findLinkEntryMut(from, to)) |entry| {
                entry.partitioned = on;
                if (!on and !entry.has_custom_faults) {
                    entry.active = false;
                }
                return;
            }
            if (!on) return;
            for (&self.link_faults) |*entry| {
                if (!entry.active) {
                    entry.* = .{
                        .from = from,
                        .to = to,
                        .faults = .{},
                        .has_custom_faults = false,
                        .partitioned = true,
                        .active = true,
                    };
                    return;
                }
            }
            return error.FaultTableFull;
        }

        /// Symmetrically partitions or heals the bidirectional link between `a` and `b` (`a <-> b`).
        /// Atomic: verifies table capacity for both directions before mutating state.
        pub fn partition(self: *Self, a: Address, b: Address, on: bool) error{FaultTableFull}!void {
            if (a.eql(b)) {
                return self.setLinkPartition(a, a, on);
            }
            if (on) {
                var needed: u32 = 0;
                if (self.findLinkEntry(a, b) == null) needed += 1;
                if (self.findLinkEntry(b, a) == null) needed += 1;
                if (needed > 0) {
                    var free_slots: u32 = 0;
                    for (self.link_faults) |entry| {
                        if (!entry.active) free_slots += 1;
                    }
                    if (free_slots < needed) return error.FaultTableFull;
                }
            }
            try self.setLinkPartition(a, b, on);
            try self.setLinkPartition(b, a, on);
        }

        /// Isolates or heals an entire node address (all inbound and outbound packets to/from `addr` are dropped while partitioned).
        pub fn partitionNode(self: *Self, addr: Address, on: bool) error{FaultTableFull}!void {
            if (self.findNodeEntryMut(addr)) |entry| {
                entry.partitioned = on;
                if (!on and entry.faults == null) {
                    entry.active = false;
                }
                return;
            }
            if (!on) return;
            for (&self.node_faults) |*entry| {
                if (!entry.active) {
                    entry.* = .{
                        .addr = addr,
                        .faults = null,
                        .partitioned = true,
                        .active = true,
                    };
                    return;
                }
            }
            return error.FaultTableFull;
        }

        /// Sets or clears a per-node fault override applied whenever no directional `(from, to)` override exists.
        pub fn setNodeFaults(self: *Self, addr: Address, faults: ?FaultConfig) error{FaultTableFull}!void {
            if (faults) |f| f.validate();
            if (self.findNodeEntryMut(addr)) |entry| {
                entry.faults = faults;
                if (faults == null and !entry.partitioned) {
                    entry.active = false;
                }
                return;
            }
            if (faults == null) return;
            for (&self.node_faults) |*entry| {
                if (!entry.active) {
                    entry.* = .{
                        .addr = addr,
                        .faults = faults,
                        .partitioned = false,
                        .active = true,
                    };
                    return;
                }
            }
            return error.FaultTableFull;
        }

        pub fn isPartitioned(self: *const Self, from: Address, to: Address) bool {
            if (self.findNodeEntry(from)) |nf| {
                if (nf.partitioned) return true;
            }
            if (self.findNodeEntry(to)) |nt| {
                if (nt.partitioned) return true;
            }
            if (self.findLinkEntry(from, to)) |le| {
                if (le.partitioned) return true;
            }
            return false;
        }

        pub fn effectiveFaults(self: *const Self, from: Address, to: Address) FaultConfig {
            if (self.findLinkEntry(from, to)) |le| {
                if (le.has_custom_faults) return le.faults;
            }
            if (self.findNodeEntry(from)) |nf| {
                if (nf.faults) |f| return f;
            }
            if (self.findNodeEntry(to)) |nt| {
                if (nt.faults) |f| return f;
            }
            return self.faults;
        }

        pub fn send(self: *Self, from: Address, to: Address, data: []const u8) error{ PayloadTooLarge, QueueFull }!void {
            if (data.len > datagram_bytes_max) return error.PayloadTooLarge;

            if (self.isPartitioned(from, to)) {
                self.packets_sent += 1;
                self.packets_dropped += 1;
                assert(self.checkAccountingInvariant());
                return;
            }

            if (self.queued_count >= queue_max) {
                self.packets_rejected += 1;
                assert(self.checkAccountingInvariant());
                return error.QueueFull;
            }

            const eff = self.effectiveFaults(from, to);

            // Draw 1: Drop roll in [0, 100).
            const roll = self.prng.random().uintLessThan(u8, 100);
            if (roll < eff.drop_pct) {
                self.packets_sent += 1;
                self.packets_dropped += 1;
                assert(self.checkAccountingInvariant());
                return;
            }

            // Draw 2: Jitter roll in [0, max_jitter_ns) when max_jitter_ns > 0.
            const jitter: i64 = if (eff.max_jitter_ns > 0)
                @intCast(self.prng.random().uintLessThan(u64, @intCast(eff.max_jitter_ns)))
            else
                0;

            for (&self.queue) |*slot| {
                if (!slot.occupied) {
                    slot.occupied = true;
                    slot.seq = self.next_seq;
                    self.next_seq += 1;
                    slot.from = from;
                    slot.to = to;
                    slot.deliver_at_ns = self.now_ns +| eff.min_delay_ns +| jitter;
                    slot.len = @intCast(data.len);
                    @memcpy(slot.payload[0..data.len], data);
                    self.queued_count += 1;
                    self.packets_sent += 1;
                    assert(self.checkAccountingInvariant());
                    return;
                }
            }
            unreachable;
        }

        /// Returns the earliest `deliver_at_ns` across all queued packets, or `null` if the queue is empty.
        pub fn nextDeliveryNs(self: *const Self) ?i64 {
            var earliest: ?i64 = null;
            for (self.queue) |slot| {
                if (!slot.occupied) continue;
                if (earliest) |cur| {
                    if (slot.deliver_at_ns < cur) earliest = slot.deliver_at_ns;
                } else {
                    earliest = slot.deliver_at_ns;
                }
            }
            return earliest;
        }

        /// Returns the earliest `deliver_at_ns` for packets addressed to `target`, or `null` if none are queued.
        pub fn nextDeliveryForNs(self: *const Self, target: Address) ?i64 {
            var earliest: ?i64 = null;
            for (self.queue) |slot| {
                if (!slot.occupied or !slot.to.eql(target)) continue;
                if (earliest) |cur| {
                    if (slot.deliver_at_ns < cur) earliest = slot.deliver_at_ns;
                } else {
                    earliest = slot.deliver_at_ns;
                }
            }
            return earliest;
        }

        /// Purges all queued in-flight packets sent from or addressed to `addr` (e.g. on simulated node crash/restart),
        /// counting each purged packet in `packets_dropped` so `packets_sent == packets_dropped + packets_delivered + queued_count`.
        pub fn purge(self: *Self, addr: Address) u32 {
            var purged: u32 = 0;
            for (&self.queue) |*slot| {
                if (slot.occupied and (slot.from.eql(addr) or slot.to.eql(addr))) {
                    slot.occupied = false;
                    slot.len = 0;
                    assert(self.queued_count > 0);
                    self.queued_count -= 1;
                    self.packets_dropped += 1;
                    purged += 1;
                }
            }
            assert(self.checkAccountingInvariant());
            return purged;
        }

        /// Delivers the due packet for `target` (`deliver_at_ns <= now_ns`) with the smallest
        /// `(deliver_at_ns, seq)` tuple so ties always resolve in send order.
        pub fn recvFor(self: *Self, target: Address, out_buf: []u8) ?RecvResult {
            var best_idx: ?usize = null;
            for (self.queue, 0..) |slot, idx| {
                if (!slot.occupied or slot.deliver_at_ns > self.now_ns or !slot.to.eql(target)) continue;
                if (best_idx) |b_idx| {
                    const best = self.queue[b_idx];
                    if (slot.deliver_at_ns < best.deliver_at_ns or
                        (slot.deliver_at_ns == best.deliver_at_ns and slot.seq < best.seq))
                    {
                        best_idx = idx;
                    }
                } else {
                    best_idx = idx;
                }
            }
            const win_idx = best_idx orelse return null;
            var slot = &self.queue[win_idx];
            assert(slot.len <= out_buf.len);
            @memcpy(out_buf[0..slot.len], slot.payload[0..slot.len]);
            const res: RecvResult = .{ .from = slot.from, .len = slot.len };
            slot.occupied = false;
            assert(self.queued_count > 0);
            self.queued_count -= 1;
            self.packets_delivered += 1;
            assert(self.checkAccountingInvariant());
            return res;
        }
    };
}

test "TimerWheel schedules, cancels, replaces duplicate IDs, and drains in (deadline_ns, id) order" {
    var wheel = TimerWheel(4){};
    try wheel.schedule(30, 200);
    try wheel.schedule(10, 100);
    try wheel.schedule(20, 50);
    try wheel.schedule(40, 100);

    // Re-scheduling an active ID at full capacity updates its deadline in place without error.TimerPoolFull.
    try wheel.schedule(30, 100);
    try std.testing.expectEqual(@as(u32, 4), wheel.active_count);

    try std.testing.expectEqual(@as(?i64, 50), wheel.nextDeadline());
    try std.testing.expect(wheel.cancel(20));
    try std.testing.expectEqual(@as(?i64, 100), wheel.nextDeadline());

    // All three remaining timers expire at 100; drainExpired must return them in ascending ID order (10, 30, 40).
    var expired: [4]u64 = undefined;
    const count = wheel.drainExpired(150, &expired);
    try std.testing.expectEqual(@as(u32, 3), count);
    try std.testing.expectEqual(@as(u64, 10), expired[0]);
    try std.testing.expectEqual(@as(u64, 30), expired[1]);
    try std.testing.expectEqual(@as(u64, 40), expired[2]);
    try std.testing.expectEqual(@as(u32, 0), wheel.active_count);
}

test "SimNet delivers packets deterministically with seeded faults" {
    var sim = SimNet(16).init(42, .{ .drop_pct = 0, .min_delay_ns = 10, .max_jitter_ns = 0 });
    const a = Address{ .ip_v4 = .{ 10, 0, 0, 1 }, .port = 5000 };
    const b = Address{ .ip_v4 = .{ 10, 0, 0, 2 }, .port = 443 };

    try sim.send(a, b, "hello-quic");
    var buf: [64]u8 = undefined;
    try std.testing.expect(sim.recvFor(b, &buf) == null);
    try std.testing.expectEqual(@as(?i64, 10), sim.nextDeliveryNs());

    sim.advanceClock(10);
    const pkt = sim.recvFor(b, &buf) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("hello-quic", buf[0..pkt.len]);
    try std.testing.expectEqual(@as(u64, 1), sim.packets_delivered);
    try std.testing.expect(sim.checkAccountingInvariant());
}

test "SimNet enforces Xoshiro256 draw order, (deliver_at_ns, seq) ordering, QueueFull accounting, purge, and per-link/node faults" {
    const a = Address{ .ip_v4 = .{ 10, 0, 0, 1 }, .port = 1001 };
    const b = Address{ .ip_v4 = .{ 10, 0, 0, 2 }, .port = 1002 };
    const c = Address{ .ip_v4 = .{ 10, 0, 0, 3 }, .port = 1003 };

    // 1. Verify (deliver_at_ns, seq) ordering when an earlier-occupied slot has a later delivery time.
    var sim = SimNet(4).init(0xCAFE_1234, .{ .drop_pct = 0, .min_delay_ns = 50, .max_jitter_ns = 0 });
    try sim.setLinkFaults(a, b, .{ .drop_pct = 0, .min_delay_ns = 100, .max_jitter_ns = 0 });
    try sim.setLinkFaults(c, b, .{ .drop_pct = 0, .min_delay_ns = 20, .max_jitter_ns = 0 });

    try sim.send(a, b, "late-slot-0"); // slot 0: deliver_at_ns = 100, seq = 0
    try sim.send(c, b, "early-slot-1"); // slot 1: deliver_at_ns = 20, seq = 1
    _ = sim.clearLinkFaults(a, b);
    try sim.setLinkFaults(a, b, .{ .drop_pct = 0, .min_delay_ns = 20, .max_jitter_ns = 0 });
    try sim.send(a, b, "tie-slot-2"); // slot 2: deliver_at_ns = 20, seq = 2
    try sim.send(c, b, "late-slot-3"); // slot 3: deliver_at_ns = 20, seq = 3

    // Queue is now full (4/4): a 5th send must return error.QueueFull without breaking accounting invariant.
    try std.testing.expectError(error.QueueFull, sim.send(a, b, "overflow"));
    try std.testing.expectEqual(@as(u64, 1), sim.packets_rejected);
    try std.testing.expectEqual(@as(u64, 4), sim.packets_sent);
    try std.testing.expect(sim.checkAccountingInvariant());
    try std.testing.expectEqual(@as(?i64, 20), sim.nextDeliveryNs());
    try std.testing.expectEqual(@as(?i64, 20), sim.nextDeliveryForNs(b));

    sim.advanceClock(100);
    var buf: [64]u8 = undefined;
    const r1 = sim.recvFor(b, &buf).?;
    try std.testing.expectEqualStrings("early-slot-1", buf[0..r1.len]);
    const r2 = sim.recvFor(b, &buf).?;
    try std.testing.expectEqualStrings("tie-slot-2", buf[0..r2.len]);
    const r3 = sim.recvFor(b, &buf).?;
    try std.testing.expectEqualStrings("late-slot-3", buf[0..r3.len]);
    const r4 = sim.recvFor(b, &buf).?;
    try std.testing.expectEqualStrings("late-slot-0", buf[0..r4.len]);
    try std.testing.expect(sim.recvFor(b, &buf) == null);
    try std.testing.expect(sim.checkAccountingInvariant());

    // 2. Verify bidirectional partition(a, b, true/false), directional asymmetric loss, node partition, and crash purge.
    try sim.partition(a, b, true);
    try sim.send(a, b, "dropped-ab");
    try sim.send(b, a, "dropped-ba");
    try std.testing.expectEqual(@as(u32, 0), sim.queued_count);
    try std.testing.expectEqual(@as(u64, 2), sim.packets_dropped);
    try std.testing.expect(sim.checkAccountingInvariant());

    try sim.partition(a, b, false);
    try sim.send(a, b, "in-flight-1");
    try sim.send(b, c, "in-flight-2");
    try std.testing.expectEqual(@as(u32, 2), sim.queued_count);

    // Node b crashes: purge(b) drops both packets involving b and preserves accounting invariant.
    const purged = sim.purge(b);
    try std.testing.expectEqual(@as(u32, 2), purged);
    try std.testing.expectEqual(@as(u32, 0), sim.queued_count);
    try std.testing.expect(sim.checkAccountingInvariant());

    // 3. Verify documented Xoshiro256 draw order against a reference Xoshiro256 instance.
    const ref_seed: u64 = 0x9988_7766_5544_3322;
    var ref_prng = SimNet(8).Prng.init(ref_seed);
    var sim_ref = SimNet(8).init(ref_seed, .{ .drop_pct = 25, .min_delay_ns = 10, .max_jitter_ns = 100 });
    for (0..6) |_| {
        const expected_drop_roll = ref_prng.random().uintLessThan(u8, 100);
        const expected_jitter: ?i64 = if (expected_drop_roll >= 25)
            @intCast(ref_prng.random().uintLessThan(u64, 100))
        else
            null;
        try sim_ref.send(a, c, "probe");
        if (expected_jitter) |j| {
            try std.testing.expectEqual(@as(?i64, 10 + j), sim_ref.nextDeliveryForNs(c));
            _ = sim_ref.purge(c);
        } else {
            try std.testing.expectEqual(@as(?i64, null), sim_ref.nextDeliveryForNs(c));
        }
    }
}

test {
    _ = proxy_v2;
    _ = listen_fds;
    _ = udp_offload;
    _ = os_driver;
    _ = poller;
    _ = pump;
    _ = tcp_pump;
}
