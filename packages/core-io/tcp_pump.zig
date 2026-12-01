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
            peer_read_eof: bool = false,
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
        rr_cursor: u32 = 0,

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

        fn hasQueuedReadEvents(self: *const Self, conn_id: ConnId) bool {
            var i: u32 = 0;
            while (i < self.ev_count) : (i += 1) {
                const idx = (self.ev_head + i) % max_events;
                switch (self.events[idx]) {
                    .connected => |c| if (c.conn_id == conn_id) return true,
                    .data => |d| if (d.conn_id == conn_id) return true,
                    .closed => {},
                }
            }
            return false;
        }

        fn deferSlotClose(slot: *ConnSlot, reason: CloseReason) void {
            if (poller.isValid(slot.fd)) {
                poller.closeSocket(slot.fd);
                slot.fd = poller.invalid_socket;
            }
            std.crypto.secureZero(u8, &slot.tx_buf);
            slot.tx_off = 0;
            slot.tx_len = 0;
            slot.close_after_flush = true;
            slot.peer_read_eof = false;
            slot.close_reason = reason;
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
            slot.peer_read_eof = false;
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
                const pushed = self.tryPushEvent(.{ .connected = .{ .conn_id = cid, .now_ns = now_ns } });
                assert(pushed);
                return cid;
            }
            return error.ConnectionPoolFull;
        }

        /// Closes a connection immediately when event capacity is available, or closes the
        /// socket, clears pending TX, and defers `.closed` emission until event capacity
        /// returns so `.closed` events are never dropped.
        pub fn closeConn(self: *Self, conn_id: ConnId) void {
            const idx = self.findSlotIndex(conn_id) orelse return;
            const slot = &self.slots[idx];
            if (self.ev_count < max_events) {
                self.releaseSlot(slot, true, .app_closed);
            } else {
                deferSlotClose(slot, .app_closed);
            }
        }

        /// Feeds inbound bytes into a connection slot and emits bounded `data` events.
        /// Applies backpressure when the event ring is full, stopping before dropping data
        /// and returning only the exact byte count accepted into the event queue.
        pub fn feedBytes(self: *Self, conn_id: ConnId, bytes: []const u8, now_ns: i64) !usize {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (slot.close_after_flush or slot.peer_read_eof) return error.ConnClosing;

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
            if (slot.close_after_flush) return error.ConnClosing;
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
            const start: usize = self.rr_cursor;
            for (0..max_conns) |offset| {
                const idx: usize = (start + offset) % max_conns;
                const slot = &self.slots[idx];
                if (!slot.active) continue;
                const ready_to_close = (slot.close_after_flush and (!slot.hasPendingTx() or !poller.isValid(slot.fd))) or
                    (slot.peer_read_eof and !slot.hasPendingTx() and !self.hasQueuedReadEvents(slot.conn_id));
                if (!ready_to_close) continue;
                const reason: CloseReason = if (slot.close_after_flush) slot.close_reason else .peer_eof;
                if (self.ev_count < max_events) {
                    self.releaseSlot(slot, true, reason);
                    self.rr_cursor = @intCast((idx + 1) % max_conns);
                } else if (poller.isValid(slot.fd)) {
                    deferSlotClose(slot, reason);
                }
            }
        }

        /// Evicts connections idle longer than `idle_timeout_ns` when event capacity is available.
        pub fn tick(self: *Self, now_ns: i64) u32 {
            self.flushPendingCloses();
            var evicted: u32 = 0;
            const start: usize = self.rr_cursor;
            for (0..max_conns) |offset| {
                if (self.ev_count >= max_events) break;
                const idx: usize = (start + offset) % max_conns;
                const slot = &self.slots[idx];
                if (!slot.active) continue;
                if (now_ns - slot.last_activity_ns >= self.cfg.idle_timeout_ns) {
                    const reason = if (slot.close_after_flush) slot.close_reason else .idle_timeout;
                    self.releaseSlot(slot, true, reason);
                    self.rr_cursor = @intCast((idx + 1) % max_conns);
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

            const start_cursor: usize = self.rr_cursor;
            const want_read_all = self.ev_count < max_events;
            for (0..max_conns) |offset| {
                const idx: usize = (start_cursor + offset) % max_conns;
                const slot = &self.slots[idx];
                if (!slot.active or !poller.isValid(slot.fd)) continue;
                const want_write = slot.hasPendingTx();
                const want_read = want_read_all and !slot.close_after_flush and !slot.peer_read_eof;
                if (!want_read and !want_write) continue;
                _ = p.add(slot.fd, idx, want_read, want_write);
            }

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
                                self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                            } else {
                                deferSlotClose(slot, .peer_eof);
                            }
                            continue;
                        }

                        if (ev.readable and !slot.close_after_flush and !slot.peer_read_eof and self.ev_count < max_events) {
                            switch (poller.recvNonBlocking(slot.fd, &rx_buf)) {
                                .bytes => |n| {
                                    const accepted = self.feedBytes(slot.conn_id, rx_buf[0..n], now_ns) catch 0;
                                    assert(accepted == n);
                                    self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                                },
                                .eof => {
                                    slot.peer_read_eof = true;
                                    if (!slot.hasPendingTx() and !self.hasQueuedReadEvents(slot.conn_id)) {
                                        self.releaseSlot(slot, true, .peer_eof);
                                        self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                                        continue;
                                    }
                                },
                                .err => {
                                    self.releaseSlot(slot, true, .peer_eof);
                                    self.rr_cursor = @intCast((ev.token + 1) % max_conns);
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
                                .would_block => {},
                                .err => {
                                    const reason: CloseReason = if (slot.close_after_flush) slot.close_reason else .peer_eof;
                                    if (self.ev_count < max_events) {
                                        self.releaseSlot(slot, true, reason);
                                        self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                                    } else {
                                        deferSlotClose(slot, reason);
                                    }
                                    continue;
                                },
                            }
                        }

                        if (slot.active and !slot.hasPendingTx() and (slot.close_after_flush or (slot.peer_read_eof and !self.hasQueuedReadEvents(slot.conn_id)))) {
                            const reason: CloseReason = if (slot.close_after_flush) slot.close_reason else .peer_eof;
                            if (self.ev_count < max_events) {
                                self.releaseSlot(slot, true, reason);
                                self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                            } else {
                                deferSlotClose(slot, reason);
                            }
                        }
                    }
                }
            } else if (poll_timeout_ms > 0) {
                io.sleep(std.Io.Duration.fromMilliseconds(@intCast(poll_timeout_ms)), .awake) catch {};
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

    try std.testing.expect(pump.hasEventCapacity(3));

    // openConn uses 1 of 3 event slots, leaving 2 free data-event slots (2 * 4096 = 8192 bytes).
    const cid = try pump.openConn(100);
    try std.testing.expect(pump.hasEventCapacity(2));
    try std.testing.expect(!pump.hasEventCapacity(3));

    var payload: [tcp_chunk_bytes_max * 2 + 1]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @intCast((i * 31 + 7) & 0xFF);

    const accepted1 = try pump.feedBytes(cid, &payload, 200);
    try std.testing.expectEqual(@as(usize, tcp_chunk_bytes_max * 2), accepted1);
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);
    try std.testing.expect(!pump.hasEventCapacity(1));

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

    // Closing a connection while the event ring is full defers .closed instead of dropping it,
    // rejects follow-up send/feedBytes with error.ConnClosing, and emits .app_closed once drained.
    _ = try pump.feedBytes(cid, "fill1", 310);
    _ = try pump.feedBytes(cid, "fill2", 320);
    _ = try pump.feedBytes(cid, "fill3", 330);
    try std.testing.expect(!pump.hasEventCapacity(1));
    pump.closeConn(cid);
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);
    try std.testing.expectError(error.ConnClosing, pump.send(cid, "late"));
    try std.testing.expectError(error.ConnClosing, pump.feedBytes(cid, "late", 340));

    // Drain queued data events, then tick() flushes the deferred close with .app_closed.
    _ = pump.pollEvent();
    _ = pump.pollEvent();
    _ = pump.pollEvent();
    _ = pump.tick(350);
    const close_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(close_ev == .closed);
    try std.testing.expectEqual(cid, close_ev.closed.conn_id);
    try std.testing.expectEqual(CloseReason.app_closed, close_ev.closed.reason);
    try std.testing.expectEqual(@as(u32, 0), pump.activeCount());
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);
}

test "TcpPump stepPoll pauses reads while flushing TX on full queue and rotates sparse-table slot fairness" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;

    var listener = try os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    // Sparse slot table (64 slots) with event capacity = 1 so 2 ready connections contend for the single slot.
    var pump = TcpPump(64, 1).init(.{ .idle_timeout_ns = 10_000_000_000 });
    defer pump.deinit();

    var cli1 = try os_driver.TcpStream.connect(io, listener.bound_addr);
    defer cli1.close(io);
    cli1.setTimeouts(3_000, 3_000);

    var cli2 = try os_driver.TcpStream.connect(io, listener.bound_addr);
    defer cli2.close(io);
    cli2.setTimeouts(3_000, 3_000);

    // Accept both connections across stepPoll calls while draining the 1-slot event ring.
    var cid1: ConnId = 0;
    var cid2: ConnId = 0;
    for (0..30) |_| {
        pump.stepPoll(io, &listener, 5, 1_000);
        while (pump.pollEvent()) |ev| {
            if (ev == .connected) {
                if (cid1 == 0) cid1 = ev.connected.conn_id else cid2 = ev.connected.conn_id;
            }
        }
        if (cid1 != 0 and cid2 != 0) break;
    }
    try std.testing.expect(cid1 != 0 and cid2 != 0);

    // Both clients send multiple chunks while max_events = 1, forcing real contention on a sparse 64-slot table.
    try cli1.writeAll(io, "c1-msg");
    try cli2.writeAll(io, "c2-msg");
    for (0..20) |_| {
        pump.stepPoll(io, &listener, 5, 2_000);
        if (!pump.hasEventCapacity(1)) break;
    }
    try std.testing.expect(!pump.hasEventCapacity(1));
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);

    // Calling stepPoll while the queue is full and no TX is pending exercises the idle sleep path.
    pump.stepPoll(io, &listener, 1, 2_500);

    // While the event queue is completely full, send outbound TX to cli1 and verify stepPoll
    // flushes it over the live socket without dropping any unread inbound bytes.
    try pump.send(cid1, "reply-while-full");
    for (0..10) |_| {
        pump.stepPoll(io, &listener, 5, 3_000);
    }
    var rx1: [32]u8 = undefined;
    const rn1 = try cli1.read(io, &rx1);
    try std.testing.expectEqualStrings("reply-while-full", rx1[0..rn1]);

    // Drain 1 event per stepPoll and verify that even while cli1 keeps sending new bytes,
    // slot 1 (cli2) is serviced immediately on the very next poll step rather than starved across 62 empty slots.
    var saw_c1 = false;
    var saw_c2 = false;
    const first_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(first_ev == .data);
    if (first_ev.data.conn_id == cid1) {
        saw_c1 = true;
        try cli1.writeAll(io, "c1-again");
    } else {
        saw_c2 = true;
        try cli2.writeAll(io, "c2-again");
    }

    for (0..20) |_| {
        pump.stepPoll(io, &listener, 5, 4_000);
        if (!pump.hasEventCapacity(1)) break;
    }
    const second_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(second_ev == .data);
    if (second_ev.data.conn_id == cid1) saw_c1 = true else saw_c2 = true;
    try std.testing.expect(saw_c1 and saw_c2);
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);
}

test "TcpPump stepPoll flushes queued responses after peer write half-close across delayed drains and bounded queues" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;

    var listener = try os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    var pump = TcpPump(4, 2).init(.{ .idle_timeout_ns = 10_000_000_000 });
    defer pump.deinit();

    var expected_reply: [tx_buf_bytes]u8 = undefined;
    for (&expected_reply, 0..) |*b, i| b.* = @intCast((i * 17 + 3) & 0xFF);

    // Part A: Client sends a request, immediately shuts down its write side (SHUT_WR),
    // and delays reading until after the server observes read EOF while a full 16 KiB reply is queued.
    var cli_a = try os_driver.TcpStream.connect(io, listener.bound_addr);
    defer cli_a.close(io);
    cli_a.setTimeouts(3_000, 3_000);
    try cli_a.writeAll(io, "req-half-close-a");
    try cli_a.stream.shutdown(io, .send);

    var queued_a = false;
    var closed_a: ?CloseReason = null;
    var rx_a: [tx_buf_bytes]u8 = undefined;
    var rx_a_len: usize = 0;

    for (0..120) |step_i| {
        pump.stepPoll(io, &listener, 5, 1_000_000 + @as(i64, @intCast(step_i)) * 1_000_000);
        while (pump.pollEvent()) |ev| {
            switch (ev) {
                .data => |d| {
                    try std.testing.expectEqualStrings("req-half-close-a", d.slice());
                    try pump.send(d.conn_id, &expected_reply);
                    queued_a = true;
                },
                .closed => |ce| closed_a = ce.reason,
                else => {},
            }
        }
        // Delay reading for several poll ticks after queuing so stepPoll observes peer_read_eof while TX is pending.
        if (queued_a and step_i >= 4 and rx_a_len < rx_a.len) {
            var chunk: [2048]u8 = undefined;
            switch (poller.recvNonBlocking(cli_a.handle(), &chunk)) {
                .bytes => |n| {
                    @memcpy(rx_a[rx_a_len .. rx_a_len + n], chunk[0..n]);
                    rx_a_len += n;
                },
                else => {},
            }
        }
        if (closed_a != null and rx_a_len == rx_a.len) break;
    }
    while (rx_a_len < rx_a.len) {
        const n = cli_a.read(io, rx_a[rx_a_len..]) catch 0;
        if (n == 0) break;
        rx_a_len += n;
    }
    var eof_probe: [8]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), try cli_a.read(io, &eof_probe));
    try std.testing.expect(queued_a);
    try std.testing.expectEqual(expected_reply.len, rx_a_len);
    try std.testing.expectEqualSlices(u8, &expected_reply, &rx_a);
    try std.testing.expectEqual(@as(?CloseReason, .peer_eof), closed_a);
    try std.testing.expectEqual(@as(u32, 0), pump.activeCount());

    // Part B: Peer write half-close (EOF) is observed by stepPoll BEFORE the caller drains
    // the queued .data event and calls pump.send(); slot must stay open so send() succeeds and flushes.
    var cli_b = try os_driver.TcpStream.connect(io, listener.bound_addr);
    defer cli_b.close(io);
    cli_b.setTimeouts(3_000, 3_000);
    try cli_b.writeAll(io, "req-half-close-b");
    try cli_b.stream.shutdown(io, .send);

    // Step 1: accept connection and drain only .connected so the event ring has space for .data + EOF check.
    for (0..20) |step_i| {
        pump.stepPoll(io, &listener, 5, 200_000_000 + @as(i64, @intCast(step_i)) * 1_000_000);
        if (pump.pollEvent()) |ev| {
            try std.testing.expect(ev == .connected);
            break;
        }
    }
    // Step 2: run two stepPoll ticks without calling pollEvent(), so tick 1 reads "req-half-close-b"
    // into the event ring and tick 2 observes socket read EOF while .data is still unconsumed.
    pump.stepPoll(io, &listener, 5, 250_000_000);
    pump.stepPoll(io, &listener, 5, 251_000_000);
    try std.testing.expectEqual(@as(u32, 1), pump.activeCount());

    const data_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(data_ev == .data);
    try std.testing.expectEqualStrings("req-half-close-b", data_ev.data.slice());
    try pump.send(data_ev.data.conn_id, "reply-after-pre-send-eof");

    var closed_b: ?CloseReason = null;
    for (0..30) |step_i| {
        pump.stepPoll(io, &listener, 5, 260_000_000 + @as(i64, @intCast(step_i)) * 1_000_000);
        while (pump.pollEvent()) |ev| {
            if (ev == .closed) closed_b = ev.closed.reason;
        }
        if (closed_b != null) break;
    }
    var rx_b: [64]u8 = undefined;
    const rn_b = try cli_b.read(io, &rx_b);
    try std.testing.expectEqualStrings("reply-after-pre-send-eof", rx_b[0..rn_b]);
    try std.testing.expectEqual(@as(usize, 0), try cli_b.read(io, &eof_probe));
    try std.testing.expectEqual(@as(?CloseReason, .peer_eof), closed_b);
    try std.testing.expectEqual(@as(u32, 0), pump.activeCount());

    // Part C: Final TX flush after peer write half-close finishes while the event queue is full;
    // socket closes immediately (delivering EOF to peer) and .closed is deferred with 0 drops.
    var cli_c = try os_driver.TcpStream.connect(io, listener.bound_addr);
    defer cli_c.close(io);
    cli_c.setTimeouts(3_000, 3_000);
    try cli_c.writeAll(io, "req-half-close-c");
    try cli_c.stream.shutdown(io, .send);

    var cid_c: ConnId = 0;
    for (0..20) |step_i| {
        pump.stepPoll(io, &listener, 5, 300_000_000 + @as(i64, @intCast(step_i)) * 1_000_000);
        if (pump.pollEvent()) |ev| {
            try std.testing.expect(ev == .connected);
            cid_c = ev.connected.conn_id;
            break;
        }
    }
    try std.testing.expect(cid_c != 0);

    // Tick 1 enqueues .data; tick 2 observes socket .eof while .data is still unconsumed, setting peer_read_eof.
    pump.stepPoll(io, &listener, 5, 305_000_000);
    pump.stepPoll(io, &listener, 5, 306_000_000);
    const data_ev_c = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(data_ev_c == .data);
    try std.testing.expectEqualStrings("req-half-close-c", data_ev_c.data.slice());
    try pump.send(cid_c, "reply-full-queue");

    // Fill both slots of the 2-event ring so ev_count == max_events during the final TX flush.
    const aux_cid = try pump.openConn(310_000_000);
    _ = try pump.feedBytes(aux_cid, "fill-second-slot", 310_000_000);
    try std.testing.expect(!pump.hasEventCapacity(1));

    // stepPoll flushes "reply-full-queue" and enters deferSlotClose (closing socket immediately, deferring .closed).
    pump.stepPoll(io, &listener, 5, 315_000_000);
    var rx_c: [64]u8 = undefined;
    const rn_c = try cli_c.read(io, &rx_c);
    try std.testing.expectEqualStrings("reply-full-queue", rx_c[0..rn_c]);
    try std.testing.expectEqual(@as(usize, 0), try cli_c.read(io, &eof_probe));
    try std.testing.expectEqual(@as(u32, 2), pump.activeCount());
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);

    // Drain the 2 auxiliary events (neither is .closed for cid_c), then tick() emits the deferred .closed(.peer_eof).
    const aux_ev0 = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(aux_ev0 == .connected and aux_ev0.connected.conn_id == aux_cid);
    const aux_ev1 = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(aux_ev1 == .data and aux_ev1.data.conn_id == aux_cid);
    _ = pump.tick(320_000_000);
    const closed_ev_c = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(closed_ev_c == .closed);
    try std.testing.expectEqual(cid_c, closed_ev_c.closed.conn_id);
    try std.testing.expectEqual(CloseReason.peer_eof, closed_ev_c.closed.reason);

    pump.closeConn(aux_cid);
    _ = pump.pollEvent();
    try std.testing.expectEqual(@as(u32, 0), pump.activeCount());
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);
}
