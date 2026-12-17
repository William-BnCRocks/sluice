//! core-io/pump: Single-threaded, pull-based deterministic packet/frame pump
//! (`SluicePump`) backed by both `SimNet` (for bit-identical seeded multiplayer
//! replay with packet loss/jitter) and non-blocking OS UDP sockets (`poll`).
//! Zero heap allocations, zero mutexes, caller owns the tick clock.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const core_io = @import("root.zig");
const poller = @import("poller.zig");
const os_driver = core_io.os_driver;

pub const PeerId = u32;
pub const peers_max_cap: u32 = 256;
pub const events_max_cap: u32 = 512;

pub const PacketEvent = struct {
    peer_id: PeerId,
    addr: core_io.Address,
    len: u16,
    data: [core_io.datagram_bytes_max]u8,

    pub fn slice(self: *const PacketEvent) []const u8 {
        return self.data[0..self.len];
    }
};

pub const PumpEvent = union(enum) {
    peer_joined: struct { peer_id: PeerId, addr: core_io.Address },
    packet: PacketEvent,
    peer_timed_out: struct { peer_id: PeerId, addr: core_io.Address },
    tick: struct { tick_num: u64, now_ns: i64 },
};

pub fn SluicePump(comptime max_peers: u32, comptime max_events: u32) type {
    comptime {
        assert(max_peers > 0 and max_peers <= peers_max_cap);
        assert(max_events > 0 and max_events <= events_max_cap);
    }

    return struct {
        const Self = @This();

        pub const PeerSlot = struct {
            id: PeerId = 0,
            addr: core_io.Address = .{ .ip_v4 = .{ 0, 0, 0, 0 }, .port = 0 },
            last_seen_ns: i64 = 0,
            active: bool = false,
        };

        local_addr: core_io.Address,
        tick_interval_ns: i64,
        idle_timeout_ns: i64,
        next_tick_ns: i64 = 0,
        tick_count: u64 = 0,
        next_peer_id: PeerId = 1,

        peers: [max_peers]PeerSlot = @splat(.{}),
        active_peers: u32 = 0,

        events: [max_events]PumpEvent = undefined,
        ev_head: u32 = 0,
        ev_count: u32 = 0,
        events_dropped: u64 = 0,

        pub fn init(local_addr: core_io.Address, tick_interval_ns: i64, idle_timeout_ns: i64) Self {
            assert(tick_interval_ns > 0);
            assert(idle_timeout_ns > 0);
            return .{
                .local_addr = local_addr,
                .tick_interval_ns = tick_interval_ns,
                .idle_timeout_ns = idle_timeout_ns,
                .next_tick_ns = tick_interval_ns,
            };
        }

        pub fn peerCount(self: *const Self) u32 {
            return self.active_peers;
        }

        fn pushEvent(self: *Self, ev: PumpEvent) void {
            if (self.ev_count >= max_events) {
                self.events_dropped += 1;
                return;
            }
            const idx = (self.ev_head + self.ev_count) % max_events;
            self.events[idx] = ev;
            self.ev_count += 1;
        }

        pub fn pollEvent(self: *Self) ?PumpEvent {
            if (self.ev_count == 0) return null;
            const ev = self.events[self.ev_head];
            self.ev_head = (self.ev_head + 1) % max_events;
            self.ev_count -= 1;
            return ev;
        }

        fn findOrRegisterPeer(self: *Self, addr: core_io.Address, now_ns: i64) ?PeerId {
            for (&self.peers) |*slot| {
                if (slot.active and slot.addr.eql(addr)) {
                    slot.last_seen_ns = now_ns;
                    return slot.id;
                }
            }
            if (self.active_peers >= max_peers) return null;
            for (&self.peers) |*slot| {
                if (!slot.active) {
                    const id = self.next_peer_id;
                    self.next_peer_id += 1;
                    slot.* = .{
                        .id = id,
                        .addr = addr,
                        .last_seen_ns = now_ns,
                        .active = true,
                    };
                    self.active_peers += 1;
                    self.pushEvent(.{ .peer_joined = .{ .peer_id = id, .addr = addr } });
                    return id;
                }
            }
            return null;
        }

        fn findPeerAddr(self: *const Self, peer_id: PeerId) ?core_io.Address {
            for (self.peers) |slot| {
                if (slot.active and slot.id == peer_id) return slot.addr;
            }
            return null;
        }

        fn advanceTimers(self: *Self, now_ns: i64) void {
            // Expire idle peers deterministically.
            for (&self.peers) |*slot| {
                if (slot.active and (now_ns - slot.last_seen_ns) >= self.idle_timeout_ns) {
                    const id = slot.id;
                    const addr = slot.addr;
                    slot.active = false;
                    assert(self.active_peers > 0);
                    self.active_peers -= 1;
                    self.pushEvent(.{ .peer_timed_out = .{ .peer_id = id, .addr = addr } });
                }
            }
            // Emit fixed-timestep ticks up to now_ns (bounded per step to prevent spiral of death).
            var ticks_this_step: u32 = 0;
            while (now_ns >= self.next_tick_ns and ticks_this_step < 8) : (ticks_this_step += 1) {
                self.tick_count += 1;
                self.pushEvent(.{ .tick = .{ .tick_num = self.tick_count, .now_ns = self.next_tick_ns } });
                self.next_tick_ns += self.tick_interval_ns;
            }
        }

        /// Pumps all ready packets from a `SimNet` at `now_ns` and advances peer timeouts + ticks.
        pub fn stepSim(self: *Self, sim: anytype, now_ns: i64) void {
            assert(now_ns >= 0);
            var rx_buf: [core_io.datagram_bytes_max]u8 = undefined;
            for (0..64) |_| {
                const pkt = sim.recvFor(self.local_addr, &rx_buf) orelse break;
                const peer_id = self.findOrRegisterPeer(pkt.from, now_ns) orelse continue;
                var ev = PacketEvent{
                    .peer_id = peer_id,
                    .addr = pkt.from,
                    .len = pkt.len,
                    .data = undefined,
                };
                @memcpy(ev.data[0..pkt.len], rx_buf[0..pkt.len]);
                self.pushEvent(.{ .packet = ev });
            }
            self.advanceTimers(now_ns);
        }

        /// Sends a packet to a single peer over `SimNet`.
        pub fn sendSim(self: *const Self, sim: anytype, peer_id: PeerId, data: []const u8) !void {
            const dst = self.findPeerAddr(peer_id) orelse return error.UnknownPeer;
            try sim.send(self.local_addr, dst, data);
        }

        /// Broadcasts a packet to all active peers (optionally excluding `except_peer`) over `SimNet`.
        pub fn broadcastSim(self: *const Self, sim: anytype, except_peer: ?PeerId, data: []const u8) !u32 {
            var sent: u32 = 0;
            for (self.peers) |slot| {
                if (!slot.active) continue;
                if (except_peer) |ex| {
                    if (slot.id == ex) continue;
                }
                try sim.send(self.local_addr, slot.addr, data);
                sent += 1;
            }
            return sent;
        }

        /// Non-blocking cross-platform OS UDP pump using `core_io.Poller` (caller passes `poll_timeout_ms = 0` inside a game tick loop).
        pub fn stepUdp(self: *Self, io: std.Io, sock: *const os_driver.UdpSocket, now_ns: i64, poll_timeout_ms: i32) void {
            assert(now_ns >= 0);
            var p = poller.Poller(1){};
            var rx_buf: [core_io.datagram_bytes_max]u8 = undefined;
            var timeout = poll_timeout_ms;
            for (0..64) |_| {
                p.clear();
                if (!p.add(sock.socket.handle, 0, true, false)) break;
                if (p.wait(timeout) == 0 or !p.entry(0).readable) break;
                timeout = 0;
                const pkt = sock.receiveOne(io, &rx_buf) catch break;
                const peer_id = self.findOrRegisterPeer(pkt.peer, now_ns) orelse continue;
                var ev = PacketEvent{
                    .peer_id = peer_id,
                    .addr = pkt.peer,
                    .len = @intCast(pkt.len),
                    .data = undefined,
                };
                @memcpy(ev.data[0..pkt.len], rx_buf[0..pkt.len]);
                self.pushEvent(.{ .packet = ev });
            }
            self.advanceTimers(now_ns);
        }

        /// Sends a datagram to a single peer over a live OS `UdpSocket`.
        pub fn sendUdp(self: *const Self, io: std.Io, sock: *const os_driver.UdpSocket, peer_id: PeerId, data: []const u8) !void {
            const dst = self.findPeerAddr(peer_id) orelse return error.UnknownPeer;
            const batch = [_]core_io.Datagram{.{ .peer = dst, .data = data }};
            _ = try sock.sendBatch(io, &batch);
        }

        /// Broadcasts a datagram to all active peers in bounded `datagram_batch_max` batches.
        pub fn broadcastUdp(self: *const Self, io: std.Io, sock: *const os_driver.UdpSocket, except_peer: ?PeerId, data: []const u8) !u32 {
            var batch: [core_io.datagram_batch_max]core_io.Datagram = undefined;
            var count: usize = 0;
            var total_sent: u32 = 0;
            for (self.peers) |slot| {
                if (!slot.active) continue;
                if (except_peer) |ex| {
                    if (slot.id == ex) continue;
                }
                batch[count] = .{ .peer = slot.addr, .data = data };
                count += 1;
                if (count == batch.len) {
                    total_sent += try sock.sendBatch(io, batch[0..count]);
                    count = 0;
                }
            }
            if (count > 0) {
                total_sent += try sock.sendBatch(io, batch[0..count]);
            }
            return total_sent;
        }
    };
}

fn runSimulatedMatch(seed: u64) !struct { state_hash: u64, ticks: u64, broadcasts: u64, timeouts: u32 } {
    const srv_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 1 }, .port = 7777 };
    const clients = [_]core_io.Address{
        .{ .ip_v4 = .{ 10, 0, 0, 11 }, .port = 5001 },
        .{ .ip_v4 = .{ 10, 0, 0, 12 }, .port = 5002 },
        .{ .ip_v4 = .{ 10, 0, 0, 13 }, .port = 5003 },
        .{ .ip_v4 = .{ 10, 0, 0, 14 }, .port = 5004 },
    };

    var sim = core_io.SimNet(256).init(seed, .{
        .drop_pct = 10,
        .min_delay_ns = 10_000_000,
        .max_jitter_ns = 15_000_000,
    });
    // 20 Hz tick (50 ms), 400 ms idle timeout.
    var pump = SluicePump(16, 128).init(srv_addr, 50_000_000, 400_000_000);

    var state_hash: u64 = 14695981039346656037;
    var broadcasts: u64 = 0;
    var timeouts: u32 = 0;

    // Simulate 40 ticks (2.0 seconds); client 3 goes silent after tick 10 so it deterministically times out.
    for (0..40) |step| {
        for (clients, 0..) |caddr, idx| {
            if (idx == 3 and step >= 10) continue;
            var msg: [16]u8 = undefined;
            const payload = std.fmt.bufPrint(&msg, "p{d}:t{d}", .{ idx, step }) catch unreachable;
            try sim.send(caddr, srv_addr, payload);
        }

        sim.advanceClock(50_000_000);
        pump.stepSim(&sim, sim.now_ns);

        while (pump.pollEvent()) |ev| {
            switch (ev) {
                .peer_joined => |j| {
                    state_hash = (state_hash ^ j.peer_id) *% 1099511628211;
                },
                .packet => |p| {
                    for (p.slice()) |b| state_hash = (state_hash ^ b) *% 1099511628211;
                    broadcasts += try pump.broadcastSim(&sim, p.peer_id, p.slice());
                },
                .peer_timed_out => |t| {
                    timeouts += 1;
                    state_hash = (state_hash ^ (t.peer_id *% 31)) *% 1099511628211;
                },
                .tick => |tk| {
                    state_hash = (state_hash ^ tk.tick_num) *% 1099511628211;
                },
            }
        }

        // Drain server broadcasts delivered to clients so SimNet queue stays clean.
        var cbuf: [core_io.datagram_bytes_max]u8 = undefined;
        for (clients) |caddr| {
            while (sim.recvFor(caddr, &cbuf) != null) {}
        }
    }

    return .{
        .state_hash = state_hash,
        .ticks = pump.tick_count,
        .broadcasts = broadcasts,
        .timeouts = timeouts,
    };
}

test "SluicePump deterministic 4-player 20Hz SimNet replay is bit-identical across runs" {
    const r1 = try runSimulatedMatch(0x51C3_0037);
    const r2 = try runSimulatedMatch(0x51C3_0037);

    try std.testing.expectEqual(@as(u64, 40), r1.ticks);
    try std.testing.expect(r1.broadcasts > 100);
    try std.testing.expect(r1.timeouts >= 1);
    try std.testing.expectEqual(r1.state_hash, r2.state_hash);
    try std.testing.expectEqual(r1.broadcasts, r2.broadcasts);
    try std.testing.expectEqual(r1.timeouts, r2.timeouts);
}

test "SluicePump live non-blocking OS UDP poll receives peers and broadcasts via sendMany" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;

    var srv = try os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer srv.close(io);
    var c1 = try os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer c1.close(io);
    var c2 = try os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer c2.close(io);

    var pump = SluicePump(8, 32).init(srv.bound_addr, 50_000_000, 1_000_000_000);

    _ = try c1.sendBatch(io, &.{.{ .peer = srv.bound_addr, .data = "join-1" }});
    _ = try c2.sendBatch(io, &.{.{ .peer = srv.bound_addr, .data = "join-2" }});

    // stepUdp waits for the first datagram, then drains only those already
    // readable. The second peer's datagram can arrive on the next poll.
    for (0..2) |_| {
        pump.stepUdp(io, &srv, 50_000_000, 100);
        if (pump.peerCount() == 2) break;
    }
    try std.testing.expectEqual(@as(u32, 2), pump.peerCount());

    var saw_packets: u32 = 0;
    while (pump.pollEvent()) |ev| {
        if (ev == .packet) saw_packets += 1;
    }
    try std.testing.expectEqual(@as(u32, 2), saw_packets);

    const fanned = try pump.broadcastUdp(io, &srv, null, "state-snap-1");
    try std.testing.expectEqual(@as(u32, 2), fanned);

    var rx1: [64]u8 = undefined;
    var rx2: [64]u8 = undefined;
    const p1 = try c1.receiveOne(io, &rx1);
    const p2 = try c2.receiveOne(io, &rx2);
    try std.testing.expectEqualStrings("state-snap-1", rx1[0..p1.len]);
    try std.testing.expectEqualStrings("state-snap-1", rx2[0..p2.len]);
}

test "SluicePump broadcastUdp fans out across more than datagram_batch_max peers" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;
    var srv = try os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer srv.close(io);

    var sink_peer = try os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer sink_peer.close(io);

    var tail_peer = try os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer tail_peer.close(io);

    const peer_count = core_io.datagram_batch_max + 5;
    var pump = SluicePump(peer_count, 8).init(srv.bound_addr, 50_000_000, 1_000_000_000);
    for (0..peer_count) |i| {
        const addr = if (i == peer_count - 1) tail_peer.bound_addr else sink_peer.bound_addr;
        pump.peers[i] = .{
            .id = @intCast(i + 1),
            .addr = addr,
            .last_seen_ns = 0,
            .active = true,
        };
    }

    const fanned = try pump.broadcastUdp(io, &srv, null, "wide-fanout");
    try std.testing.expectEqual(@as(u32, peer_count), fanned);

    var rx: [64]u8 = undefined;
    const got = try tail_peer.receiveListener(io, &rx, .{ .duration = .{ .raw = .fromMilliseconds(1_000), .clock = .awake } });
    try std.testing.expectEqualStrings("wide-fanout", rx[0..got.len]);
}
