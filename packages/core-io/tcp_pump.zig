//! tcp_pump: Single-threaded, pull-based, pure-Zig plain TCP event pump
//! (`TcpPump`) with zero C dependencies and zero mutexes. Supports both
//! zero-socket deterministic `SimNet` replay and live non-blocking POSIX
//! `poll()` over a `TcpListener` with fixed connection slabs, bounded TX
//! buffers, idle timeout eviction, and `secureZero` wiping on close.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const core_io = @import("root.zig");
const os_driver = @import("os_driver.zig");
const poller = @import("poller.zig");

pub const ConnId = u32;
pub const conns_max_cap: u32 = 256;
pub const events_max_cap: u32 = 512;
pub const tcp_chunk_bytes_max: u32 = 4096;
pub const tx_buf_bytes: u32 = 16 * 1024;

pub const TcpPumpConfig = struct {
    idle_timeout_ns: i64 = 5_000_000_000,
};

pub const CloseReason = enum(u8) {
    peer_eof = 0,
    idle_timeout = 1,
    app_closed = 2,
    tx_overflow = 3,
};

pub const TcpDataEvent = struct {
    conn_id: ConnId,
    len: u16,
    data: [tcp_chunk_bytes_max]u8,

    pub fn slice(self: *const TcpDataEvent) []const u8 {
        return self.data[0..self.len];
    }
};

pub const TcpPumpEvent = union(enum) {
    connected: struct { conn_id: ConnId, now_ns: i64 },
    data: TcpDataEvent,
    closed: struct { conn_id: ConnId, reason: CloseReason },
};

pub fn TcpPump(comptime max_conns: u32, comptime max_events: u32) type {
    comptime {
        assert(max_conns > 0 and max_conns <= conns_max_cap);
        assert(max_events > 0 and max_events <= events_max_cap);
    }

    return struct {
        const Self = @This();

        pub const ConnSlot = struct {
            active: bool = false,
            conn_id: ConnId = 0,
            fd: poller.SocketHandle = poller.invalid_socket,
            close_after_flush: bool = false,
            close_reason: CloseReason = .app_closed,
            last_activity_ns: i64 = 0,
            tx_buf: [tx_buf_bytes]u8 = @splat(0),
            tx_off: u32 = 0,
            tx_len: u32 = 0,

            fn hasPendingTx(self: *const ConnSlot) bool {
                return self.tx_off < self.tx_len;
            }
        };

        cfg: TcpPumpConfig,
        slots: [max_conns]ConnSlot = @splat(.{}),
        active_conns: u32 = 0,
        next_conn_id: ConnId = 1,

        events: [max_events]TcpPumpEvent = undefined,
        ev_head: u32 = 0,
        ev_count: u32 = 0,
        events_dropped: u64 = 0,

        pub fn init(cfg: TcpPumpConfig) Self {
            assert(cfg.idle_timeout_ns > 0);
            return .{ .cfg = cfg };
        }

        pub fn deinit(self: *Self) void {
            for (&self.slots) |*slot| {
                if (slot.active) {
                    self.releaseSlot(slot, false, .app_closed);
                }
            }
        }

        pub fn activeCount(self: *const Self) u32 {
            return self.active_conns;
        }

        pub fn pollEvent(self: *Self) ?TcpPumpEvent {
            if (self.ev_count == 0) return null;
            const ev = self.events[self.ev_head];
            self.ev_head = (self.ev_head + 1) % max_events;
            self.ev_count -= 1;
            return ev;
        }

        pub fn hasEventCapacity(self: *const Self, needed: u32) bool {
            return (max_events - self.ev_count) >= needed;
        }

        fn tryPushEvent(self: *Self, ev: TcpPumpEvent) bool {
            if (self.ev_count >= max_events) return false;
            const tail = (self.ev_head + self.ev_count) % max_events;
            self.events[tail] = ev;
            self.ev_count += 1;
            return true;
        }

        fn pushEvent(self: *Self, ev: TcpPumpEvent) void {
            if (!self.tryPushEvent(ev)) {
                self.events_dropped += 1;
            }
        }

        fn findSlotIndex(self: *const Self, conn_id: ConnId) ?usize {
            for (&self.slots, 0..) |*slot, idx| {
                if (slot.active and slot.conn_id == conn_id) return idx;
            }
            return null;
        }

        fn releaseSlot(self: *Self, slot: *ConnSlot, emit_event: bool, reason: CloseReason) void {
            const cid = slot.conn_id;
            if (poller.isValid(slot.fd)) {
                poller.closeSocket(slot.fd);
                slot.fd = poller.invalid_socket;
            }
            std.crypto.secureZero(u8, &slot.tx_buf);
            slot.tx_off = 0;
            slot.tx_len = 0;
            slot.close_after_flush = false;
            slot.active = false;
            if (self.active_conns > 0) self.active_conns -= 1;
            if (emit_event) {
                self.pushEvent(.{ .closed = .{ .conn_id = cid, .reason = reason } });
            }
        }

        /// Opens a new sans-IO / `SimNet` TCP slot (`fd = invalid_socket`).
        pub fn openConn(self: *Self, now_ns: i64) !ConnId {
            return self.openConnWithFd(poller.invalid_socket, now_ns);
        }

        fn openConnWithFd(self: *Self, fd: poller.SocketHandle, now_ns: i64) !ConnId {
            if (self.ev_count >= max_events) return error.EventQueueFull;
            for (&self.slots) |*slot| {
                if (slot.active) continue;
                const cid = self.next_conn_id;
                self.next_conn_id +%= 1;
                if (self.next_conn_id == 0) self.next_conn_id = 1;
                slot.* = .{
                    .active = true,
                    .conn_id = cid,
                    .fd = fd,
                    .last_activity_ns = now_ns,
                };
                self.active_conns += 1;
                self.pushEvent(.{ .connected = .{ .conn_id = cid, .now_ns = now_ns } });
                return cid;
            }
            return error.ConnectionPoolFull;
        }

        pub fn closeConn(self: *Self, conn_id: ConnId) void {
            const idx = self.findSlotIndex(conn_id) orelse return;
            self.releaseSlot(&self.slots[idx], true, .app_closed);
        }

        /// Feeds inbound bytes into a connection slot and emits bounded `data` events.
        /// Applies backpressure when the event ring is full, stopping before dropping data
        /// and returning only the exact byte count accepted into the event queue.
        pub fn feedBytes(self: *Self, conn_id: ConnId, bytes: []const u8, now_ns: i64) !usize {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];

            var off: usize = 0;
            while (off < bytes.len) {
                if (self.ev_count >= max_events) break;
                const n = @min(bytes.len - off, tcp_chunk_bytes_max);
                var ev = TcpDataEvent{
                    .conn_id = conn_id,
                    .len = @intCast(n),
                    .data = undefined,
                };
                @memcpy(ev.data[0..n], bytes[off .. off + n]);
                const pushed = self.tryPushEvent(.{ .data = ev });
                assert(pushed);
                off += n;
            }
            if (off > 0 or bytes.len == 0) {
                slot.last_activity_ns = now_ns;
            }
            return off;
        }

        /// Queues outbound bytes into a connection's bounded TX buffer.
        pub fn send(self: *Self, conn_id: ConnId, data: []const u8) !void {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (slot.tx_off == slot.tx_len) {
                slot.tx_off = 0;
                slot.tx_len = 0;
            } else if (slot.tx_off > 0 and slot.tx_len + data.len > slot.tx_buf.len) {
                const rem = slot.tx_len - slot.tx_off;
                std.mem.copyForwards(u8, slot.tx_buf[0..rem], slot.tx_buf[slot.tx_off..slot.tx_len]);
                slot.tx_off = 0;
                slot.tx_len = rem;
            }
            if (slot.tx_len + data.len > slot.tx_buf.len) return error.TxBufferFull;
            @memcpy(slot.tx_buf[slot.tx_len .. slot.tx_len + data.len], data);
            slot.tx_len += @intCast(data.len);
        }

        /// Drains outbound bytes for sans-IO / `SimNet` callers.
        pub fn drainBytes(self: *Self, conn_id: ConnId, out_buf: []u8) usize {
            const idx = self.findSlotIndex(conn_id) orelse return 0;
            const slot = &self.slots[idx];
            if (slot.tx_off >= slot.tx_len) return 0;
            const avail = slot.tx_len - slot.tx_off;
            const n = @min(avail, out_buf.len);
            @memcpy(out_buf[0..n], slot.tx_buf[slot.tx_off .. slot.tx_off + n]);
            slot.tx_off += @intCast(n);
            if (slot.tx_off == slot.tx_len) {
                slot.tx_off = 0;
                slot.tx_len = 0;
            }
            return n;
        }

        fn flushPendingCloses(self: *Self) void {
            for (&self.slots) |*slot| {
                if (self.ev_count >= max_events) break;
                if (slot.active and slot.close_after_flush and !slot.hasPendingTx()) {
                    self.releaseSlot(slot, true, slot.close_reason);
                }
            }
        }

        /// Evicts connections idle longer than `idle_timeout_ns` when event capacity is available.
        pub fn tick(self: *Self, now_ns: i64) u32 {
            self.flushPendingCloses();
            var evicted: u32 = 0;
            for (&self.slots) |*slot| {
                if (self.ev_count >= max_events) break;
                if (!slot.active) continue;
                if (now_ns - slot.last_activity_ns >= self.cfg.idle_timeout_ns) {
                    self.releaseSlot(slot, true, .idle_timeout);
                    evicted += 1;
                }
            }
            return evicted;
        }

        /// Runs one non-blocking cross-platform `Poller` step over `listener` and all active TCP slots.
        pub fn stepPoll(
            self: *Self,
            io: std.Io,
            listener: *os_driver.TcpListener,
            poll_timeout_ms: i32,
            now_ns: i64,
        ) void {
            self.flushPendingCloses();

            var p = poller.Poller(max_conns + 1){};
            const can_accept = self.active_conns < max_conns and self.ev_count < max_events;
            if (can_accept) {
                _ = p.add(listener.handle(), std.math.maxInt(usize), true, false);
            }

            const want_read_all = self.ev_count < max_events;
            for (&self.slots, 0..) |*slot, idx| {
                if (!slot.active or !poller.isValid(slot.fd)) continue;
                const want_write = slot.hasPendingTx();
                if (!want_read_all and !want_write) continue;
                _ = p.add(slot.fd, idx, want_read_all, want_write);
            }

            _ = io;
            if (p.len > 0) {
                const ready = p.wait(poll_timeout_ms);
                if (ready > 0) {
                    var start_idx: usize = 0;
                    if (can_accept) {
                        const l_ev = p.entry(0);
                        start_idx = 1;
                        if (l_ev.readable and self.active_conns < max_conns and self.ev_count < max_events) {
                            switch (poller.acceptNonBlocking(listener.handle())) {
                                .accepted => |fd| {
                                    _ = self.openConnWithFd(fd, now_ns) catch {
                                        poller.closeSocket(fd);
                                    };
                                },
                                .would_block, .err => {},
                            }
                        }
                    }

                    var rx_buf: [tcp_chunk_bytes_max]u8 = undefined;
                    for (start_idx..p.len) |fi| {
                        const ev = p.entry(fi);
                        if (!ev.readable and !ev.writable and !ev.err) continue;
                        const slot = &self.slots[ev.token];
                        if (!slot.active or !poller.isValid(slot.fd)) continue;

                        if (ev.err) {
                            if (self.ev_count < max_events) {
                                self.releaseSlot(slot, true, .peer_eof);
                            } else {
                                poller.closeSocket(slot.fd);
                                slot.fd = poller.invalid_socket;
                                slot.tx_off = 0;
                                slot.tx_len = 0;
                                slot.close_after_flush = true;
                                slot.close_reason = .peer_eof;
                            }
                            continue;
                        }

                        if (ev.readable and self.ev_count < max_events) {
                            switch (poller.recvNonBlocking(slot.fd, &rx_buf)) {
                                .bytes => |n| {
                                    const accepted = self.feedBytes(slot.conn_id, rx_buf[0..n], now_ns) catch 0;
                                    assert(accepted == n);
                                },
                                .eof, .err => {
                                    if (self.ev_count < max_events) {
                                        self.releaseSlot(slot, true, .peer_eof);
                                    } else {
                                        poller.closeSocket(slot.fd);
                                        slot.fd = poller.invalid_socket;
                                        slot.tx_off = 0;
                                        slot.tx_len = 0;
                                        slot.close_after_flush = true;
                                        slot.close_reason = .peer_eof;
                                    }
                                    continue;
                                },
                                .would_block => {},
                            }
                        }

                        if (slot.active and slot.tx_off < slot.tx_len) {
                            const rem = slot.tx_len - slot.tx_off;
                            switch (poller.sendNonBlocking(slot.fd, slot.tx_buf[slot.tx_off .. slot.tx_off + rem])) {
                                .bytes => |wn| {
                                    slot.tx_off += @intCast(wn);
                                    slot.last_activity_ns = now_ns;
                                    if (slot.tx_off == slot.tx_len) {
                                        slot.tx_off = 0;
                                        slot.tx_len = 0;
                                    }
                                },
                                .would_block, .err => {},
                            }
                        }

                        if (slot.active and slot.close_after_flush and !slot.hasPendingTx() and self.ev_count < max_events) {
                            self.releaseSlot(slot, true, slot.close_reason);
                        }
                    }
                }
            }

            _ = self.tick(now_ns);
        }
    };
}

test "TcpPump echoes bytes deterministically over SimNet and evicts idle peers (zero C deps)" {
    var pump = TcpPump(4, 16).init(.{ .idle_timeout_ns = 100 });
    defer pump.deinit();

    const cid = try pump.openConn(0);
    try std.testing.expectEqual(@as(u32, 1), pump.activeCount());

    _ = try pump.feedBytes(cid, "hello-tcp", 10);
    var saw_data = false;
    while (pump.pollEvent()) |ev| {
        switch (ev) {
            .data => |d| {
                try std.testing.expectEqualStrings("hello-tcp", d.slice());
                try pump.send(d.conn_id, "echo:hello-tcp");
                saw_data = true;
            },
            else => {},
        }
    }
    try std.testing.expect(saw_data);

    var out: [64]u8 = undefined;
    const n = pump.drainBytes(cid, &out);
    try std.testing.expectEqualStrings("echo:hello-tcp", out[0..n]);

    // Idle eviction at t = 110 (>= 10 + 100).
    try std.testing.expectEqual(@as(u32, 1), pump.tick(110));
    try std.testing.expectEqual(@as(u32, 0), pump.activeCount());
}

test "TcpPump stepPoll serves live TCP loopback alongside a stalled slowloris peer" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;

    var listener = try os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    var done = std.atomic.Value(bool).init(false);
    const Args = struct {
        io: std.Io,
        listener: *os_driver.TcpListener,
        done: *std.atomic.Value(bool),
    };
    const srv_thread = try std.Thread.spawn(.{}, struct {
        fn run(args: Args) void {
            var pump = TcpPump(8, 32).init(.{ .idle_timeout_ns = 3_000_000_000 });
            defer pump.deinit();
            var iters: u32 = 0;
            while (!args.done.load(.acquire) and iters < 300) : (iters += 1) {
                const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(args.io).nanoseconds));
                pump.stepPoll(args.io, args.listener, 10, now_ns);
                while (pump.pollEvent()) |ev| {
                    switch (ev) {
                        .data => |d| pump.send(d.conn_id, d.slice()) catch {},
                        else => {},
                    }
                }
            }
        }
    }.run, .{Args{ .io = io, .listener = &listener, .done = &done }});
    defer {
        done.store(true, .release);
        srv_thread.join();
    }

    var slow = try os_driver.TcpStream.connect(io, listener.bound_addr);
    defer slow.close(io);

    var cli = try os_driver.TcpStream.connect(io, listener.bound_addr);
    defer cli.close(io);
    cli.setTimeouts(3_000, 3_000);
    try cli.writeAll(io, "ping-plain-tcp");
    var buf: [64]u8 = undefined;
    const n = try cli.read(io, &buf);
    try std.testing.expectEqualStrings("ping-plain-tcp", buf[0..n]);
}

test "TcpPump applies backpressure when bounded event queue fills without dropping bytes" {
    var pump = TcpPump(4, 3).init(.{ .idle_timeout_ns = 10_000_000_000 });
    defer pump.deinit();

    // openConn uses 1 of 3 event slots, leaving 2 free data-event slots (2 * 4096 = 8192 bytes).
    const cid = try pump.openConn(100);
    var payload: [tcp_chunk_bytes_max * 2 + 1]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @intCast((i * 31 + 7) & 0xFF);

    const accepted1 = try pump.feedBytes(cid, &payload, 200);
    try std.testing.expectEqual(@as(usize, tcp_chunk_bytes_max * 2), accepted1);
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);

    // Queue is now full; openConn returns EventQueueFull and tick does not drop .closed events.
    try std.testing.expectError(error.EventQueueFull, pump.openConn(210));
    try std.testing.expectEqual(@as(u32, 0), pump.tick(20_000_000_000));
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);

    // Queue is now full; another feed must accept 0 bytes without dropping.
    const accepted_full = try pump.feedBytes(cid, payload[accepted1..], 250);
    try std.testing.expectEqual(@as(usize, 0), accepted_full);
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);

    // Drain the queued events and verify exact byte order.
    const ev0 = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(ev0 == .connected);

    var received: [tcp_chunk_bytes_max * 2 + 1]u8 = undefined;
    var rx_len: usize = 0;
    while (pump.pollEvent()) |ev| {
        switch (ev) {
            .data => |d| {
                @memcpy(received[rx_len .. rx_len + d.len], d.slice());
                rx_len += d.len;
            },
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expectEqual(@as(usize, tcp_chunk_bytes_max * 2), rx_len);

    // Retry the remaining tail byte once capacity returns.
    const accepted2 = try pump.feedBytes(cid, payload[accepted1..], 300);
    try std.testing.expectEqual(@as(usize, 1), accepted2);
    const tail_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(tail_ev == .data);
    @memcpy(received[rx_len .. rx_len + tail_ev.data.len], tail_ev.data.slice());
    rx_len += tail_ev.data.len;

    try std.testing.expectEqual(payload.len, rx_len);
    try std.testing.expectEqualSlices(u8, &payload, &received);
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);
}
