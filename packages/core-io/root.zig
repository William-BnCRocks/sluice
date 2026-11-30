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

        pub fn schedule(self: *Self, id: u64, deadline_ns: i64) error{TimerPoolFull}!void {
            assert(id > 0);
            assert(deadline_ns >= 0);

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

        /// Pops all expired timer IDs into `out_ids` and returns the count popped.
        pub fn drainExpired(self: *Self, now_ns: i64, out_ids: []u64) u32 {
            assert(now_ns >= 0);
            var popped: u32 = 0;
            for (&self.entries) |*entry| {
                if (popped >= out_ids.len) break;
                if (entry.active and entry.deadline_ns <= now_ns) {
                    out_ids[popped] = entry.id;
                    entry.active = false;
                    assert(self.active_count > 0);
                    self.active_count -= 1;
                    popped += 1;
                }
            }
            return popped;
        }
    };
}

/// Deterministic virtual network & clock for in-memory simulation.
pub fn SimNet(comptime queue_max: u32) type {
    comptime {
        assert(queue_max > 0);
        assert(queue_max <= 4096);
    }

    return struct {
        const Self = @This();

        pub const Packet = struct {
            deliver_at_ns: i64,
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
        };

        now_ns: i64 = 0,
        prng: std.Random.DefaultPrng,
        faults: FaultConfig,
        queue: [queue_max]Packet = undefined,
        queued_count: u32 = 0,
        packets_sent: u64 = 0,
        packets_dropped: u64 = 0,
        packets_delivered: u64 = 0,

        pub fn init(seed: u64, faults: FaultConfig) Self {
            assert(faults.drop_pct <= 100);
            assert(faults.min_delay_ns >= 0);
            assert(faults.max_jitter_ns >= 0);

            var sim = Self{
                .prng = std.Random.DefaultPrng.init(seed),
                .faults = faults,
            };
            for (&sim.queue) |*slot| {
                slot.occupied = false;
                slot.len = 0;
                slot.deliver_at_ns = 0;
            }
            return sim;
        }

        pub fn advanceClock(self: *Self, delta_ns: i64) void {
            assert(delta_ns >= 0);
            self.now_ns += delta_ns;
        }

        pub fn send(self: *Self, from: Address, to: Address, data: []const u8) error{ PayloadTooLarge, QueueFull }!void {
            if (data.len > datagram_bytes_max) return error.PayloadTooLarge;
            self.packets_sent += 1;

            const roll = self.prng.random().uintLessThan(u8, 100);
            if (roll < self.faults.drop_pct) {
                self.packets_dropped += 1;
                return;
            }

            if (self.queued_count >= queue_max) return error.QueueFull;

            const jitter: i64 = if (self.faults.max_jitter_ns > 0)
                @intCast(self.prng.random().uintLessThan(u64, @intCast(self.faults.max_jitter_ns)))
            else
                0;

            for (&self.queue) |*slot| {
                if (!slot.occupied) {
                    slot.occupied = true;
                    slot.from = from;
                    slot.to = to;
                    slot.deliver_at_ns = self.now_ns + self.faults.min_delay_ns + jitter;
                    slot.len = @intCast(data.len);
                    @memcpy(slot.payload[0..data.len], data);
                    self.queued_count += 1;
                    return;
                }
            }
            unreachable;
        }

        pub fn recvFor(self: *Self, target: Address, out_buf: []u8) ?RecvResult {
            for (&self.queue) |*slot| {
                if (slot.occupied and slot.deliver_at_ns <= self.now_ns and slot.to.eql(target)) {
                    assert(slot.len <= out_buf.len);
                    @memcpy(out_buf[0..slot.len], slot.payload[0..slot.len]);
                    const res: RecvResult = .{ .from = slot.from, .len = slot.len };
                    slot.occupied = false;
                    assert(self.queued_count > 0);
                    self.queued_count -= 1;
                    self.packets_delivered += 1;
                    return res;
                }
            }
            return null;
        }
    };
}

test "TimerWheel schedules, cancels, and drains deterministically" {
    var wheel = TimerWheel(8){};
    try wheel.schedule(1, 100);
    try wheel.schedule(2, 50);
    try wheel.schedule(3, 200);

    try std.testing.expectEqual(@as(?i64, 50), wheel.nextDeadline());
    try std.testing.expect(wheel.cancel(2));
    try std.testing.expectEqual(@as(?i64, 100), wheel.nextDeadline());

    var expired: [4]u64 = undefined;
    const count = wheel.drainExpired(150, &expired);
    try std.testing.expectEqual(@as(u32, 1), count);
    try std.testing.expectEqual(@as(u64, 1), expired[0]);
    try std.testing.expectEqual(@as(u32, 1), wheel.active_count);
}

test "SimNet delivers packets deterministically with seeded faults" {
    var sim = SimNet(16).init(42, .{ .drop_pct = 0, .min_delay_ns = 10, .max_jitter_ns = 0 });
    const a = Address{ .ip_v4 = .{ 10, 0, 0, 1 }, .port = 5000 };
    const b = Address{ .ip_v4 = .{ 10, 0, 0, 2 }, .port = 443 };

    try sim.send(a, b, "hello-quic");
    var buf: [64]u8 = undefined;
    try std.testing.expect(sim.recvFor(b, &buf) == null);

    sim.advanceClock(10);
    const pkt = sim.recvFor(b, &buf) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("hello-quic", buf[0..pkt.len]);
    try std.testing.expectEqual(@as(u64, 1), sim.packets_delivered);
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
