//! core-io: Batched sans-IO driver contract, fixed-capacity timer wheel,
//! portable POSIX TCP/UDP socket driver, kernel UDP offload / QUIC-CID
//! steering, PROXY v2, LISTEN_FDS, and deterministic simulation harness (SimNet).
//! Zero dynamic memory allocation on the hot path; all bounds explicit.

const std = @import("std");
pub const proxy_v1 = @import("proxy_v1.zig");
pub const proxy_v2 = @import("proxy_v2.zig");
pub const listen_fds = @import("listen_fds.zig");
pub const udp_offload = @import("udp_offload.zig");
pub const os_driver = @import("os_driver.zig");
pub const unix_listener = @import("unix_listener.zig");
pub const poller = @import("poller.zig");
pub const nb_connect = @import("nb_connect.zig");
pub const admission = @import("admission.zig");
pub const Poller = poller.Poller;
pub const AcceptError = poller.AcceptError;
pub const AcceptOutcome = poller.AcceptOutcome;
pub const AcceptPeerOutcome = poller.AcceptPeerOutcome;
pub const CancelToken = poller.CancelToken;
pub const pump = @import("pump.zig");
pub const SimStreamPair = @import("sim_stream.zig").SimStreamPair;
pub const sim_stream_net = @import("sim_stream_net.zig");
pub const SimStream = sim_stream_net.SimStream;
pub const SimStreamConfig = sim_stream_net.Config;
pub const SimStreamFaultKnobs = sim_stream_net.FaultKnobs;
pub const tcp_pump = @import("tcp_pump.zig");
pub const TcpPump = tcp_pump.TcpPump;
const assert = std.debug.assert;

pub const datagram_batch_max: u32 = 64;
pub const datagram_bytes_max: u32 = 1500;

pub const Address = struct {
    ip_v4: [4]u8,
    port: u16,

    /// Present for native IPv6. ip_v4 remains the compatibility projection
    /// (127.0.0.1 for ::1, zero otherwise). Mapped peers normalize to IPv4.
    ip_v6: ?[16]u8 = null,
    /// The local interface for scoped IPv6 sockets. Never part of a forwarded IP literal.
    scope_id: u32 = 0,

    pub const IpBuffer = [39]u8;

    pub fn fromPeer(ip: std.Io.net.IpAddress) Address {
        return switch (poller.unwrapIpv4MappedIpAddress(ip)) {
            .ip4 => |v4| .{ .ip_v4 = v4.bytes, .port = v4.port },
            .ip6 => |v6| .{
                .ip_v4 = if (isV6Loopback(v6.bytes)) .{ 127, 0, 0, 1 } else @splat(0),
                .ip_v6 = v6.bytes,
                .scope_id = v6.interface.index,
                .port = v6.port,
            },
        };
    }

    fn isV6Loopback(bytes: [16]u8) bool {
        return std.mem.allEqual(u8, bytes[0..15], 0) and bytes[15] == 1;
    }

    pub fn isLoopback(self: Address) bool {
        return if (self.ip_v6) |bytes| isV6Loopback(bytes) else self.ip_v4[0] == 127;
    }

    /// Bare IP literal for forwarding headers, without a port or scope.
    pub fn formatIp(self: Address, buf: *IpBuffer) []const u8 {
        if (self.ip_v6) |bytes| {
            const ip = std.Io.net.Ip6Address.Unresolved{ .bytes = bytes, .interface_name = null };
            return std.fmt.bufPrint(buf, "{f}", .{ip}) catch unreachable;
        }
        const v = self.ip_v4;
        return std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{ v[0], v[1], v[2], v[3] }) catch unreachable;
    }

    pub fn eql(a: Address, b: Address) bool {
        if (a.port != b.port) return false;
        if (a.ip_v6) |ip| return b.ip_v6 != null and a.scope_id == b.scope_id and std.mem.eql(u8, &ip, &b.ip_v6.?);
        return b.ip_v6 == null and std.mem.eql(u8, &a.ip_v4, &b.ip_v4);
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

fn timerEntryLessThan(_: void, a: TimerEntry, b: TimerEntry) bool {
    if (a.deadline_ns != b.deadline_ns) return a.deadline_ns < b.deadline_ns;
    return a.id < b.id;
}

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

            var first_free: ?*TimerEntry = null;
            for (&self.entries) |*entry| {
                if (entry.active) {
                    if (entry.id == id) {
                        entry.deadline_ns = deadline_ns;
                        return;
                    }
                } else if (first_free == null) {
                    first_free = entry;
                }
            }

            const slot = first_free orelse return error.TimerPoolFull;
            slot.* = .{
                .id = id,
                .deadline_ns = deadline_ns,
                .active = true,
            };
            self.active_count += 1;
        }

        pub fn cancel(self: *Self, id: u64) bool {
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
            for (&self.entries) |*entry| {
                if (!entry.active) continue;
                if (earliest) |cur| {
                    if (entry.deadline_ns < cur) earliest = entry.deadline_ns;
                } else {
                    earliest = entry.deadline_ns;
                }
            }
            return earliest;
        }

        /// Pops expired timer entries (`deadline_ns <= now_ns`) into `out_entries`
        /// in ascending `(deadline_ns, id)` order and returns the count popped.
        /// Uses a single table scan + bounded top-K insertion / pdqsort so draining
        /// a full `TimerWheel(65_536)` takes O(N log K) rather than O(N^2) and never
        /// copies `self.entries` onto the stack.
        pub fn drainExpiredEntries(self: *Self, now_ns: i64, out_entries: []TimerEntry) u32 {
            assert(now_ns >= 0);
            if (out_entries.len == 0 or self.active_count == 0) return 0;

            var count: usize = 0;
            var heap_built = false;

            for (&self.entries) |*entry| {
                if (!entry.active or entry.deadline_ns > now_ns) continue;
                const candidate = entry.*;
                if (count < out_entries.len) {
                    out_entries[count] = candidate;
                    count += 1;
                } else {
                    if (!heap_built) {
                        var i: usize = count / 2;
                        while (i > 0) {
                            i -= 1;
                            siftDownMaxTimer(out_entries[0..count], i);
                        }
                        heap_built = true;
                    }
                    if (timerEntryLessThan({}, candidate, out_entries[0])) {
                        out_entries[0] = candidate;
                        siftDownMaxTimer(out_entries[0..count], 0);
                    }
                }
            }

            if (count == 0) return 0;
            std.mem.sort(TimerEntry, out_entries[0..count], {}, timerEntryLessThan);

            // Deactivate the exact `count` selected entries in a single pointer pass.
            const last_picked = out_entries[count - 1];
            var remaining_to_clear: usize = count;
            for (&self.entries) |*entry| {
                if (!entry.active or entry.deadline_ns > now_ns) continue;
                if (!timerEntryLessThan({}, last_picked, entry.*)) {
                    entry.active = false;
                    assert(self.active_count > 0);
                    self.active_count -= 1;
                    remaining_to_clear -= 1;
                    if (remaining_to_clear == 0) break;
                }
            }
            return @intCast(count);
        }

        /// Pops expired timer IDs (`deadline_ns <= now_ns`) into `out_ids`
        /// in ascending `(deadline_ns, id)` order and returns the count popped.
        pub fn drainExpired(self: *Self, now_ns: i64, out_ids: []u64) u32 {
            assert(now_ns >= 0);
            if (out_ids.len == 0 or self.active_count == 0) return 0;

            var count: usize = 0;
            var heap_built = false;

            for (&self.entries, 0..) |*entry, idx| {
                if (!entry.active or entry.deadline_ns > now_ns) continue;
                if (count < out_ids.len) {
                    out_ids[count] = @intCast(idx);
                    count += 1;
                } else {
                    if (!heap_built) {
                        var i: usize = count / 2;
                        while (i > 0) {
                            i -= 1;
                            self.siftDownMaxIdx(out_ids[0..count], i);
                        }
                        heap_built = true;
                    }
                    const worst_idx: usize = @intCast(out_ids[0]);
                    if (timerEntryLessThan({}, entry.*, self.entries[worst_idx])) {
                        out_ids[0] = @intCast(idx);
                        self.siftDownMaxIdx(out_ids[0..count], 0);
                    }
                }
            }

            if (count == 0) return 0;

            const IdxSortCtx = struct {
                entries: *const [capacity_max]TimerEntry,
                pub fn lessThan(ctx: @This(), a_idx: u64, b_idx: u64) bool {
                    return timerEntryLessThan({}, ctx.entries[@intCast(a_idx)], ctx.entries[@intCast(b_idx)]);
                }
            };
            std.mem.sort(u64, out_ids[0..count], IdxSortCtx{ .entries = &self.entries }, IdxSortCtx.lessThan);

            for (out_ids[0..count]) |*slot_id| {
                const e_idx: usize = @intCast(slot_id.*);
                slot_id.* = self.entries[e_idx].id;
                self.entries[e_idx].active = false;
                assert(self.active_count > 0);
                self.active_count -= 1;
            }
            return @intCast(count);
        }

        fn siftDownMaxIdx(self: *const Self, heap: []u64, start: usize) void {
            var root = start;
            while (root * 2 + 1 < heap.len) {
                const left = root * 2 + 1;
                const right = left + 1;
                var largest = root;
                if (timerEntryLessThan({}, self.entries[@intCast(heap[largest])], self.entries[@intCast(heap[left])])) {
                    largest = left;
                }
                if (right < heap.len and timerEntryLessThan({}, self.entries[@intCast(heap[largest])], self.entries[@intCast(heap[right])])) {
                    largest = right;
                }
                if (largest == root) break;
                std.mem.swap(u64, &heap[root], &heap[largest]);
                root = largest;
            }
        }
    };
}

fn siftDownMaxTimer(heap: []TimerEntry, start: usize) void {
    var root = start;
    while (root * 2 + 1 < heap.len) {
        const left = root * 2 + 1;
        const right = left + 1;
        var largest = root;
        if (timerEntryLessThan({}, heap[largest], heap[left])) {
            largest = left;
        }
        if (right < heap.len and timerEntryLessThan({}, heap[largest], heap[right])) {
            largest = right;
        }
        if (largest == root) break;
        std.mem.swap(TimerEntry, &heap[root], &heap[largest]);
        root = largest;
    }
}

/// Deterministic virtual network & clock for in-memory simulation.
///
/// ### Reproducible PRNG & Draw Order Specification
/// - **PRNG Algorithm:** `std.Random.Xoshiro256` (`Xoshiro256++`, `SimNet.Prng`), seeded via
///   `SplitMix64(seed)` into 4 x `u64` state words (`s[0..4]`) with output scrambler
///   `rotl(s[0] +% s[3], 23) +% s[0]`.
/// - **Per-`send(from, to, data)` Draw Order:**
///   1. Payload size check (`data.len > datagram_bytes_max` -> `error.PayloadTooLarge`, 0 draws).
///   2. Partition check (`isPartitioned(from, to)`): if the link or either endpoint node is
///      partitioned, increments `packets_sent` and `packets_dropped` immediately with **0 PRNG draws**.
///   3. Queue capacity check (`queued_count >= queue_max` -> increments `packets_rejected` and
///      returns `error.QueueFull` with **0 PRNG draws**; `packets_sent` is not incremented).
///   4. Consume a pending directional burst drop if present. Otherwise drop payloads over the effective MTU.
///      Either loss counts as a sent and dropped packet with **0 PRNG draws**.
///   5. **Draw 1 (Drop Roll):** Always draws `prng.random().uintLessThan(u8, 100)`. If the roll is
///      strictly less than `effectiveFaults(from, to).drop_pct`, increments `packets_sent` and
///      `packets_dropped` and returns without performing a jitter draw.
///   6. **Draw 2 (Jitter Roll):** If `effectiveFaults(from, to).max_jitter_ns > 0`, draws
///      `prng.random().uintLessThan(u64, @intCast(max_jitter_ns))`; when `max_jitter_ns == 0`,
///      performs **0 draws** (`jitter = 0`).
///   7. If `dup_pct > 0`, a final `uintLessThan(u8, 100)` roll below `dup_pct` requests one copy
///      with the same deadline and next sequence number. If only the original fits, increment
///      `duplicates_suppressed` and keep the original.
/// - **Delivery Order:** Deadlines saturate at `maxInt(i64)` on the global clock.
///   `recvFor(target, out_buf)` delivers due packets (`deliver_at_ns <= now_ns`)
///   ordered by smallest `(deliver_at_ns, seq)`, breaking ties by monotonic send sequence `seq`.
///   If a link or endpoint node becomes partitioned while a packet is in flight, `recvFor` drops
///   that due packet on sight (incrementing `packets_dropped`) rather than delivering across an active partition.
/// - **Packet Accounting Invariant:** `packets_sent + packets_duplicated == packets_dropped + packets_delivered + queued_count`
///   holds across all sends, drops, full-queue rejections, deliveries, and node crash purges.
pub fn SimNet(comptime queue_max: u32) type {
    comptime {
        assert(queue_max > 0);
        assert(queue_max <= 4096);
    }

    return struct {
        const Self = @This();

        /// Explicit, cross-language reproducible PRNG engine (`Xoshiro256++`).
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
            dup_pct: u8 = 0,
            /// Inclusive payload limit. The absolute datagram size check always applies first.
            mtu_bytes: u16 = datagram_bytes_max,

            pub fn validate(self: FaultConfig) void {
                assert(self.drop_pct <= 100);
                assert(self.dup_pct <= 100);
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
            drops_remaining: u32 = 0,
            active: bool = false,

            fn inUse(self: *const LinkFaultEntry) bool {
                return self.has_custom_faults or self.partitioned or self.drops_remaining != 0;
            }
        };

        pub const NodeFaultEntry = struct {
            addr: Address = .{ .ip_v4 = .{ 0, 0, 0, 0 }, .port = 0 },
            faults: ?FaultConfig = null,
            partitioned: bool = false,
            clock_offset_ns: i64 = 0,
            active: bool = false,

            fn inUse(self: *const NodeFaultEntry) bool {
                return self.faults != null or self.partitioned or self.clock_offset_ns != 0;
            }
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
        packets_duplicated: u64 = 0,
        duplicates_suppressed: u64 = 0,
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

        pub fn checkAccountingInvariant(self: *const Self) bool {
            return self.packets_sent + self.packets_duplicated ==
                self.packets_dropped + self.packets_delivered + self.queued_count;
        }

        /// Linear scan for simulation tests. The send and receive paths only check accounting.
        pub fn assertInvariants(self: *const Self) void {
            assert(self.checkAccountingInvariant());
            assert(self.packets_duplicated + self.duplicates_suppressed <= self.packets_sent);
            assert(self.queued_count <= queue_max);
            assert(self.next_seq >= self.packets_delivered + self.queued_count);
            assert(self.next_seq <= self.packets_sent + self.packets_duplicated);
            var occupied: u32 = 0;
            for (&self.queue) |*slot| {
                if (!slot.occupied) continue;
                assert(slot.len <= datagram_bytes_max);
                assert(slot.seq < self.next_seq);
                occupied += 1;
            }
            assert(occupied == self.queued_count);
            self.faults.validate();
            for (&self.link_faults) |*entry| {
                assert(entry.active == entry.inUse());
                if (entry.has_custom_faults) entry.faults.validate();
            }
            for (&self.node_faults) |*entry| {
                assert(entry.active == entry.inUse());
                if (entry.faults) |faults| faults.validate();
            }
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

        /// Clears only the directional fault override, preserving any partition or burst.
        pub fn clearLinkFaults(self: *Self, from: Address, to: Address) bool {
            if (self.findLinkEntryMut(from, to)) |entry| {
                const had = entry.has_custom_faults;
                entry.has_custom_faults = false;
                entry.faults = .{};
                entry.active = entry.inUse();
                return had;
            }
            return false;
        }

        /// Replaces the number of admitted, nonpartitioned sends to lose on this link. Zero cancels.
        pub fn dropNext(self: *Self, from: Address, to: Address, count: u32) error{FaultTableFull}!void {
            if (self.findLinkEntryMut(from, to)) |entry| {
                entry.drops_remaining = count;
                entry.active = entry.inUse();
                return;
            }
            if (count == 0) return;
            for (&self.link_faults) |*entry| {
                if (!entry.active) {
                    entry.* = .{ .from = from, .to = to, .drops_remaining = count, .active = true };
                    return;
                }
            }
            return error.FaultTableFull;
        }

        /// Sets or clears a directional partition on `from -> to`.
        pub fn setLinkPartition(self: *Self, from: Address, to: Address, on: bool) error{FaultTableFull}!void {
            if (self.findLinkEntryMut(from, to)) |entry| {
                entry.partitioned = on;
                entry.active = entry.inUse();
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
                    for (&self.link_faults) |*entry| {
                        if (!entry.active) free_slots += 1;
                    }
                    if (free_slots < needed) return error.FaultTableFull;
                }
            }
            try self.setLinkPartition(a, b, on);
            try self.setLinkPartition(b, a, on);
        }

        /// Isolates or heals an entire node address (all inbound and outbound packets to/from `addr`
        /// — including packets already in flight when the partition takes effect — are dropped while partitioned).
        pub fn partitionNode(self: *Self, addr: Address, on: bool) error{FaultTableFull}!void {
            if (self.findNodeEntryMut(addr)) |entry| {
                entry.partitioned = on;
                entry.active = entry.inUse();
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
                entry.active = entry.inUse();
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

        /// Replaces the node's clock offset. Zero clears the offset without changing other faults.
        pub fn setNodeClockOffset(self: *Self, addr: Address, offset_ns: i64) error{FaultTableFull}!void {
            if (self.findNodeEntryMut(addr)) |entry| {
                entry.clock_offset_ns = offset_ns;
                entry.active = entry.inUse();
                return;
            }
            if (offset_ns == 0) return;
            for (&self.node_faults) |*entry| {
                if (!entry.active) {
                    entry.* = .{ .addr = addr, .clock_offset_ns = offset_ns, .active = true };
                    return;
                }
            }
            return error.FaultTableFull;
        }

        /// A local view that may move backward. Delivery always uses the global clock.
        pub fn nodeNowNs(self: *const Self, addr: Address) i64 {
            const entry = self.findNodeEntry(addr) orelse return self.now_ns;
            return self.now_ns +| entry.clock_offset_ns;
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

        /// Selects one complete configuration in link, sender, receiver, then default order.
        pub fn effectiveFaults(self: *const Self, from: Address, to: Address) FaultConfig {
            return self.resolveFaults(from, to, self.findLinkEntry(from, to));
        }

        fn resolveFaults(self: *const Self, from: Address, to: Address, link: ?*const LinkFaultEntry) FaultConfig {
            if (link) |le| {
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

        fn dropSend(self: *Self) void {
            self.packets_sent += 1;
            self.packets_dropped += 1;
            assert(self.checkAccountingInvariant());
        }

        pub fn send(self: *Self, from: Address, to: Address, data: []const u8) error{ PayloadTooLarge, QueueFull }!void {
            if (data.len > datagram_bytes_max) return error.PayloadTooLarge;
            if (self.isPartitioned(from, to)) return self.dropSend();

            if (self.queued_count >= queue_max) {
                self.packets_rejected += 1;
                assert(self.checkAccountingInvariant());
                return error.QueueFull;
            }

            const link = self.findLinkEntryMut(from, to);
            if (link) |entry| {
                if (entry.drops_remaining > 0) {
                    entry.drops_remaining -= 1;
                    entry.active = entry.inUse();
                    return self.dropSend();
                }
            }
            const eff = self.resolveFaults(from, to, link);
            if (data.len > eff.mtu_bytes) return self.dropSend();
            if (self.prng.random().uintLessThan(u8, 100) < eff.drop_pct) return self.dropSend();

            const jitter: i64 = if (eff.max_jitter_ns > 0)
                @intCast(self.prng.random().uintLessThan(u64, @intCast(eff.max_jitter_ns)))
            else
                0;
            const deliver_at = self.now_ns +| eff.min_delay_ns +| jitter;

            self.packets_sent += 1;
            var remaining: u32 = 1;
            if (eff.dup_pct > 0 and self.prng.random().uintLessThan(u8, 100) < eff.dup_pct) {
                if (self.queued_count + 1 == queue_max) {
                    self.duplicates_suppressed += 1;
                } else {
                    self.packets_duplicated += 1;
                    remaining += 1;
                }
            }

            for (&self.queue) |*slot| {
                if (!slot.occupied) {
                    slot.occupied = true;
                    slot.seq = self.next_seq;
                    self.next_seq += 1;
                    slot.from = from;
                    slot.to = to;
                    slot.deliver_at_ns = deliver_at;
                    slot.len = @intCast(data.len);
                    @memcpy(slot.payload[0..data.len], data);
                    self.queued_count += 1;
                    remaining -= 1;
                    if (remaining != 0) continue;
                    assert(self.checkAccountingInvariant());
                    return;
                }
            }
            unreachable;
        }

        /// Returns the earliest `deliver_at_ns` across all queued packets, or `null` if the queue is empty.
        pub fn nextDeliveryNs(self: *const Self) ?i64 {
            var earliest: ?i64 = null;
            for (&self.queue) |*slot| {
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
            for (&self.queue) |*slot| {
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
        /// counting each purged packet, including copies, in `packets_dropped`.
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

        fn matchAny(_: void, _: Address, _: []const u8) bool {
            return true;
        }

        /// Delivers the due packet for `target` (`deliver_at_ns <= now_ns`) with the smallest
        /// `(deliver_at_ns, seq)` tuple so ties always resolve in send order.
        /// Any due packet whose link or endpoint node is currently partitioned is dropped in place.
        pub fn recvFor(self: *Self, target: Address, out_buf: []u8) ?RecvResult {
            return self.recvForMatching(target, out_buf, {}, matchAny);
        }

        /// Like `recvFor`, but only considers due packets for `target` accepted by `match_fn`.
        /// Non-matching packets (for example sibling connections multiplexed on the same address)
        /// remain queued in `SimNet` untouched.
        pub fn recvForMatching(
            self: *Self,
            target: Address,
            out_buf: []u8,
            ctx: anytype,
            comptime match_fn: fn (@TypeOf(ctx), Address, []const u8) bool,
        ) ?RecvResult {
            while (true) {
                var best_slot: ?*Packet = null;
                for (&self.queue) |*slot| {
                    if (!slot.occupied or slot.deliver_at_ns > self.now_ns or !slot.to.eql(target)) continue;
                    if (!match_fn(ctx, slot.from, slot.payload[0..slot.len])) continue;
                    if (best_slot) |best| {
                        if (slot.deliver_at_ns < best.deliver_at_ns or
                            (slot.deliver_at_ns == best.deliver_at_ns and slot.seq < best.seq))
                        {
                            best_slot = slot;
                        }
                    } else {
                        best_slot = slot;
                    }
                }
                const win = best_slot orelse return null;
                if (self.isPartitioned(win.from, win.to)) {
                    win.occupied = false;
                    win.len = 0;
                    assert(self.queued_count > 0);
                    self.queued_count -= 1;
                    self.packets_dropped += 1;
                    assert(self.checkAccountingInvariant());
                    continue;
                }
                assert(win.len <= out_buf.len);
                @memcpy(out_buf[0..win.len], win.payload[0..win.len]);
                const res: RecvResult = .{ .from = win.from, .len = win.len };
                win.occupied = false;
                assert(self.queued_count > 0);
                self.queued_count -= 1;
                self.packets_delivered += 1;
                assert(self.checkAccountingInvariant());
                return res;
            }
        }
    };
}

test "TimerWheel schedules, cancels, replaces duplicate IDs, and drains in (deadline_ns, id) order" {
    var wheel = TimerWheel(8){};
    try wheel.schedule(30, 200);
    try wheel.schedule(10, 100);
    try wheel.schedule(20, 50);
    try wheel.schedule(40, 100);
    try wheel.schedule(5, 120);
    try wheel.schedule(15, 80);
    try wheel.schedule(25, 100);
    try wheel.schedule(35, 90);

    // Re-scheduling an active ID at full capacity updates its deadline in place without error.TimerPoolFull.
    try wheel.schedule(30, 100);
    try std.testing.expectEqual(@as(u32, 8), wheel.active_count);
    try std.testing.expectError(error.TimerPoolFull, wheel.schedule(99, 100));

    try std.testing.expectEqual(@as(?i64, 50), wheel.nextDeadline());
    try std.testing.expect(wheel.cancel(20));
    try std.testing.expectEqual(@as(?i64, 80), wheel.nextDeadline());

    // Drain first 2 expired entries via drainExpiredEntries across mixed deadlines (80, 90).
    var entry_batch: [2]TimerEntry = undefined;
    const e_count = wheel.drainExpiredEntries(150, &entry_batch);
    try std.testing.expectEqual(@as(u32, 2), e_count);
    try std.testing.expectEqual(@as(u64, 15), entry_batch[0].id);
    try std.testing.expectEqual(@as(i64, 80), entry_batch[0].deadline_ns);
    try std.testing.expectEqual(@as(u64, 35), entry_batch[1].id);
    try std.testing.expectEqual(@as(i64, 90), entry_batch[1].deadline_ns);

    // Remaining 5 timers expire at 100 (ids 10, 25, 30, 40) and 120 (id 5).
    var expired: [8]u64 = undefined;
    const count = wheel.drainExpired(150, &expired);
    try std.testing.expectEqual(@as(u32, 5), count);
    try std.testing.expectEqualSlices(u64, &.{ 10, 25, 30, 40, 5 }, expired[0..count]);
    try std.testing.expectEqual(@as(u32, 0), wheel.active_count);
}

test "SimNet delivers packets deterministically with seeded faults" {
    const a = Address{ .ip_v4 = .{ 10, 0, 0, 1 }, .port = 4433 };
    const b = Address{ .ip_v4 = .{ 10, 0, 0, 2 }, .port = 50000 };

    var sim = SimNet(16).init(0x5101CE, .{ .drop_pct = 0, .min_delay_ns = 10, .max_jitter_ns = 0 });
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

test "SimNet enforces Xoshiro256++ draw order, (deliver_at_ns, seq) ordering, QueueFull accounting, purge, and per-link/node faults" {
    const a = Address{ .ip_v4 = .{ 10, 0, 0, 1 }, .port = 1001 };
    const b = Address{ .ip_v4 = .{ 10, 0, 0, 2 }, .port = 1002 };
    const c = Address{ .ip_v4 = .{ 10, 0, 0, 3 }, .port = 1003 };
    const d = Address{ .ip_v4 = .{ 10, 0, 0, 4 }, .port = 1004 };

    // 1. Verify (deliver_at_ns, seq) ordering when an earlier-occupied slot has a later delivery time
    // and when a freed slot 0 is reused by a newer equal-timestamp send.
    var sim = SimNet(4).init(0xCAFE_1234, .{ .drop_pct = 0, .min_delay_ns = 50, .max_jitter_ns = 0 });
    try sim.setLinkFaults(a, b, .{ .drop_pct = 0, .min_delay_ns = 10, .max_jitter_ns = 0 });
    try sim.setLinkFaults(c, b, .{ .drop_pct = 0, .min_delay_ns = 20, .max_jitter_ns = 0 });

    try sim.send(a, b, "first-slot-0"); // slot 0: deliver_at_ns = 10, seq = 0
    try sim.send(c, b, "tie-slot-1"); // slot 1: deliver_at_ns = 20, seq = 1
    sim.advanceClock(10);
    var buf: [64]u8 = undefined;
    const r0 = sim.recvFor(b, &buf).?; // frees slot 0!
    try std.testing.expectEqualStrings("first-slot-0", buf[0..r0.len]);

    // Now at t=10, send from a->b with delay 10 -> lands in freed slot 0 with deliver_at_ns = 20, seq = 2!
    // Slot 1 has deliver_at_ns = 20, seq = 1, so slot 1 MUST deliver before slot 0!
    try sim.send(a, b, "reused-slot-0-seq-2");
    try sim.setLinkFaults(a, b, .{ .drop_pct = 0, .min_delay_ns = 90, .max_jitter_ns = 0 });
    try sim.send(a, b, "late-slot-2"); // slot 2: deliver_at_ns = 100, seq = 3
    try sim.send(c, b, "tie-slot-3"); // slot 3: deliver_at_ns = 30, seq = 4

    // Queue is now full (4/4): a 5th send must return error.QueueFull without breaking accounting invariant.
    try std.testing.expectError(error.QueueFull, sim.send(a, b, "overflow"));
    try std.testing.expectEqual(@as(u64, 1), sim.packets_rejected);
    try std.testing.expectEqual(@as(u64, 5), sim.packets_sent);
    try std.testing.expect(sim.checkAccountingInvariant());
    try std.testing.expectEqual(@as(?i64, 20), sim.nextDeliveryNs());
    try std.testing.expectEqual(@as(?i64, 20), sim.nextDeliveryForNs(b));

    sim.advanceClock(90); // now_ns = 100
    const r1 = sim.recvFor(b, &buf).?;
    try std.testing.expectEqualStrings("tie-slot-1", buf[0..r1.len]);
    const r2 = sim.recvFor(b, &buf).?;
    try std.testing.expectEqualStrings("reused-slot-0-seq-2", buf[0..r2.len]);
    const r3 = sim.recvFor(b, &buf).?;
    try std.testing.expectEqualStrings("tie-slot-3", buf[0..r3.len]);
    const r4 = sim.recvFor(b, &buf).?;
    try std.testing.expectEqualStrings("late-slot-2", buf[0..r4.len]);
    try std.testing.expect(sim.recvFor(b, &buf) == null);
    try std.testing.expect(sim.checkAccountingInvariant());

    // 2. Verify fault precedence (link > source node > destination node > default) and preservation rules.
    try sim.setNodeFaults(a, .{ .drop_pct = 0, .min_delay_ns = 300, .max_jitter_ns = 0 });
    try sim.setNodeFaults(d, .{ .drop_pct = 0, .min_delay_ns = 400, .max_jitter_ns = 0 });
    try std.testing.expectEqual(@as(i64, 90), sim.effectiveFaults(a, b).min_delay_ns);
    try std.testing.expectEqual(@as(i64, 300), sim.effectiveFaults(a, d).min_delay_ns);
    try std.testing.expectEqual(@as(i64, 400), sim.effectiveFaults(b, d).min_delay_ns);
    try sim.setNodeFaults(a, null);
    try sim.setNodeFaults(d, null);

    // 3. Verify preservation: partition preserves custom faults on heal; clearLinkFaults preserves active partition.
    try sim.partition(a, b, true);
    try std.testing.expect(sim.isPartitioned(a, b));
    try sim.partition(a, b, false);
    try std.testing.expectEqual(@as(i64, 90), sim.effectiveFaults(a, b).min_delay_ns);
    try sim.setLinkPartition(a, b, true);
    try std.testing.expect(sim.clearLinkFaults(a, b));
    try std.testing.expect(sim.isPartitioned(a, b));
    try sim.setLinkPartition(a, b, false);
    _ = sim.clearLinkFaults(c, b);

    // 4. Verify in-flight packets are dropped if a node or link is partitioned before delivery, plus crash purge.
    try sim.send(a, b, "in-flight-partitioned");
    try sim.partitionNode(b, true);
    sim.advanceClock(100);
    try std.testing.expect(sim.recvFor(b, &buf) == null);
    try std.testing.expectEqual(@as(u32, 0), sim.queued_count);
    try std.testing.expect(sim.checkAccountingInvariant());
    try sim.partitionNode(b, false);

    try sim.send(a, b, "in-flight-1");
    try sim.send(b, c, "in-flight-2");
    try std.testing.expectEqual(@as(u32, 2), sim.queued_count);
    const purged = sim.purge(b);
    try std.testing.expectEqual(@as(u32, 2), purged);
    try std.testing.expectEqual(@as(u32, 0), sim.queued_count);
    try std.testing.expect(sim.checkAccountingInvariant());

    // 5. Fill link_faults_max (32) and node_faults_max (16), verify FaultTableFull, then reclaim and reuse a slot.
    var table_sim = SimNet(4).init(1, .{});
    var idx: u16 = 0;
    while (idx < SimNet(4).link_faults_max) : (idx += 1) {
        const src = Address{ .ip_v4 = .{ 10, 1, 0, 1 }, .port = idx + 1 };
        try table_sim.setLinkFaults(src, b, .{ .drop_pct = 5, .min_delay_ns = 10, .max_jitter_ns = 0 });
    }
    try std.testing.expectError(
        error.FaultTableFull,
        table_sim.setLinkFaults(.{ .ip_v4 = .{ 10, 1, 0, 1 }, .port = 999 }, b, .{}),
    );
    try std.testing.expect(table_sim.clearLinkFaults(.{ .ip_v4 = .{ 10, 1, 0, 1 }, .port = 1 }, b));
    try table_sim.setLinkFaults(.{ .ip_v4 = .{ 10, 1, 0, 1 }, .port = 999 }, b, .{});

    idx = 0;
    while (idx < SimNet(4).node_faults_max) : (idx += 1) {
        const node = Address{ .ip_v4 = .{ 10, 2, 0, 1 }, .port = idx + 1 };
        try table_sim.partitionNode(node, true);
    }
    try std.testing.expectError(
        error.FaultTableFull,
        table_sim.partitionNode(.{ .ip_v4 = .{ 10, 2, 0, 1 }, .port = 999 }, true),
    );
    try table_sim.partitionNode(.{ .ip_v4 = .{ 10, 2, 0, 1 }, .port = 1 }, false);
    try table_sim.partitionNode(.{ .ip_v4 = .{ 10, 2, 0, 1 }, .port = 999 }, true);

    // 6. Verify fixed golden Xoshiro256++ sequence at seed 0 (first drop roll = 2 < 25 -> dropped).
    var golden_sim = SimNet(8).init(0, .{ .drop_pct = 25, .min_delay_ns = 10, .max_jitter_ns = 100 });
    try golden_sim.send(a, c, "seed0-pkt0");
    try std.testing.expectEqual(@as(u64, 1), golden_sim.packets_dropped);
    try std.testing.expectEqual(@as(?i64, null), golden_sim.nextDeliveryForNs(c));
    try golden_sim.send(a, c, "seed0-pkt1");
    try std.testing.expectEqual(@as(?i64, 11), golden_sim.nextDeliveryForNs(c));
}

test {
    _ = @import("sim_faults_test.zig");
    _ = proxy_v1;
    _ = proxy_v2;
    _ = listen_fds;
    _ = udp_offload;
    _ = os_driver;
    _ = poller;
    _ = nb_connect;
    _ = admission;
    _ = pump;
    _ = tcp_pump;
    _ = SimStreamPair;
    _ = sim_stream_net;
}
