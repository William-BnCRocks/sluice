//! tcp_pump: Single-threaded, pull-based, pure-Zig plain TCP event pump
//! (`TcpPump`) with zero C dependencies and zero mutexes. Supports both
//! zero-socket deterministic `SimNet` replay and live non-blocking
//! `poll()` / `WSAPoll()` over a `TcpListener` with fixed connection slabs, bounded TX
//! buffers, idle timeout eviction, and `secureZero` wiping on close.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const core_io = @import("root.zig");
const os_driver = @import("os_driver.zig");
const poller = @import("poller.zig");

pub const ConnId = u32;
pub const conns_max_cap: u32 = 1024;
pub const events_max_cap: u32 = 2048;
pub const tcp_chunk_bytes_max: u32 = 4096;
pub const tx_buf_bytes: u32 = 16 * 1024;

pub const TcpPumpConfig = struct {
    idle_timeout_ns: i64 = 5_000_000_000,
    /// Absolute connection lifetime ceiling in nanoseconds (`0` disables, default).
    /// When positive, evicts slow-drip peers even when bytes keep arriving within `idle_timeout_ns`.
    max_conn_lifetime_ns: i64 = 0,
};

pub const CloseReason = enum(u8) {
    peer_eof = 0,
    idle_timeout = 1,
    app_closed = 2,
    tx_overflow = 3,
    deadline_exceeded = 4,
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
    /// Peer closed its write side (`SHUT_WR` / FIN). Outbound `send` remains valid
    /// until the caller calls `closeAfterFlush` / `closeConn`, a write fails, or idle timeout fires.
    peer_eof: struct { conn_id: ConnId },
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
            opened_ns: i64 = 0,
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
        accept_backoff_until_ns: i64 = 0,
        last_accept_error: ?poller.AcceptError = null,
        invalid_listener_fd: poller.SocketHandle = poller.invalid_socket,
        invalid_listener_generation: u64 = 0,

        pub const accept_resource_backoff_ns: i64 = 10 * std.time.ns_per_ms;

        pub fn initInPlace(self: *Self, cfg: TcpPumpConfig) void {
            assert(cfg.idle_timeout_ns > 0);
            assert(cfg.max_conn_lifetime_ns >= 0);
            self.cfg = cfg;
            for (&self.slots) |*slot| {
                slot.active = false;
                slot.conn_id = 0;
                slot.fd = poller.invalid_socket;
                slot.close_after_flush = false;
                slot.peer_read_eof = false;
                slot.close_reason = .app_closed;
                slot.opened_ns = 0;
                slot.last_activity_ns = 0;
                slot.tx_off = 0;
                slot.tx_len = 0;
            }
            self.active_conns = 0;
            self.next_conn_id = 1;
            self.rr_cursor = 0;
            self.ev_head = 0;
            self.ev_count = 0;
            self.events_dropped = 0;
            self.accept_backoff_until_ns = 0;
            self.last_accept_error = null;
            self.invalid_listener_fd = poller.invalid_socket;
            self.invalid_listener_generation = 0;
        }

        pub fn init(cfg: TcpPumpConfig) Self {
            assert(cfg.idle_timeout_ns > 0);
            assert(cfg.max_conn_lifetime_ns >= 0);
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

        pub fn lastAcceptError(self: *const Self) ?poller.AcceptError {
            return self.last_accept_error;
        }

        pub fn isListenerInvalid(self: *const Self) bool {
            return self.invalid_listener_fd != poller.invalid_socket or self.last_accept_error == .listener_invalid;
        }

        pub fn clearAcceptError(self: *Self) void {
            self.accept_backoff_until_ns = 0;
            self.last_accept_error = null;
            self.invalid_listener_fd = poller.invalid_socket;
            self.invalid_listener_generation = 0;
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
                self.accept_backoff_until_ns = 0;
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
                    .opened_ns = now_ns,
                    .last_activity_ns = now_ns,
                };
                self.active_conns += 1;
                const pushed = self.tryPushEvent(.{ .connected = .{ .conn_id = cid, .now_ns = now_ns } });
                assert(pushed);
                return cid;
            }
            return error.ConnectionPoolFull;
        }

        /// Returns true if the peer has closed its write side (`SHUT_WR` / FIN) on `conn_id`.
        pub fn isPeerReadClosed(self: *const Self, conn_id: ConnId) bool {
            const idx = self.findSlotIndex(conn_id) orelse return false;
            return self.slots[idx].peer_read_eof;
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

        /// Marks `conn_id` to close once all queued outbound TX bytes finish flushing.
        /// If TX is already empty (or the connection is sans-IO), closes immediately
        /// (or defers `.closed` emission if the event queue is currently full).
        pub fn closeAfterFlush(self: *Self, conn_id: ConnId) void {
            const idx = self.findSlotIndex(conn_id) orelse return;
            const slot = &self.slots[idx];
            const reason: CloseReason = if (slot.peer_read_eof) .peer_eof else .app_closed;
            slot.close_after_flush = true;
            slot.close_reason = reason;
            if (!slot.hasPendingTx() or !poller.isValid(slot.fd)) {
                if (self.ev_count < max_events) {
                    self.releaseSlot(slot, true, reason);
                } else {
                    deferSlotClose(slot, reason);
                }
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
                const ready_to_close = slot.close_after_flush and (!slot.hasPendingTx() or !poller.isValid(slot.fd));
                if (!ready_to_close) continue;
                const reason: CloseReason = slot.close_reason;
                if (self.ev_count < max_events) {
                    self.releaseSlot(slot, true, reason);
                    self.rr_cursor = @intCast((idx + 1) % max_conns);
                } else if (poller.isValid(slot.fd)) {
                    deferSlotClose(slot, reason);
                }
            }
        }

        /// Evicts connections idle longer than `idle_timeout_ns` or exceeding
        /// `max_conn_lifetime_ns` when event capacity is available. When the event
        /// ring is full, `stepPoll` suppresses socket reads on expired connections
        /// so a readable peer cannot refill the ring before `tick` evicts it.
        pub fn tick(self: *Self, now_ns: i64) u32 {
            self.flushPendingCloses();
            var evicted: u32 = 0;
            const start: usize = self.rr_cursor;
            for (0..max_conns) |offset| {
                if (self.ev_count >= max_events) break;
                const idx: usize = (start + offset) % max_conns;
                const slot = &self.slots[idx];
                if (!slot.active) continue;
                if ((now_ns -| slot.last_activity_ns) >= self.cfg.idle_timeout_ns) {
                    const reason = if (slot.close_after_flush) slot.close_reason else .idle_timeout;
                    self.releaseSlot(slot, true, reason);
                    self.rr_cursor = @intCast((idx + 1) % max_conns);
                    evicted += 1;
                } else if (self.cfg.max_conn_lifetime_ns > 0 and (now_ns -| slot.opened_ns) >= self.cfg.max_conn_lifetime_ns) {
                    const reason = if (slot.close_after_flush) slot.close_reason else .deadline_exceeded;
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

            const listen_fd = listener.handle();
            const listen_gen = listener.generation;
            if (self.isListenerInvalid() and poller.isValid(listen_fd) and (listen_fd != self.invalid_listener_fd or listen_gen != self.invalid_listener_generation)) {
                self.clearAcceptError();
            }
            if (!poller.isValid(listen_fd)) {
                self.last_accept_error = .listener_invalid;
                self.invalid_listener_fd = listen_fd;
                self.invalid_listener_generation = listen_gen;
            }

            const listener_token = std.math.maxInt(usize);
            var p = poller.Poller(max_conns + 1){};
            const in_backoff = now_ns < self.accept_backoff_until_ns;
            const can_accept = !self.isListenerInvalid() and !in_backoff and self.active_conns < max_conns and self.ev_count < max_events and poller.isValid(listen_fd);
            if (can_accept) {
                _ = p.add(listen_fd, listener_token, true, false);
            }

            const effective_timeout_ms: i32 = if (in_backoff and poll_timeout_ms > 0) blk: {
                const rem_ns = self.accept_backoff_until_ns - now_ns;
                const rem_ms = @divTrunc(rem_ns + std.time.ns_per_ms - 1, std.time.ns_per_ms);
                break :blk @intCast(@max(@as(i64, 1), @min(@as(i64, poll_timeout_ms), rem_ms)));
            } else poll_timeout_ms;

            const start_cursor: usize = self.rr_cursor;
            const want_read_all = self.ev_count < max_events;
            for (0..max_conns) |offset| {
                const idx: usize = (start_cursor + offset) % max_conns;
                const slot = &self.slots[idx];
                if (!slot.active or !poller.isValid(slot.fd)) continue;
                const lifetime_expired = self.cfg.max_conn_lifetime_ns > 0 and (now_ns -| slot.opened_ns) >= self.cfg.max_conn_lifetime_ns;
                if (lifetime_expired) continue;
                const want_write = slot.hasPendingTx();
                const want_read = want_read_all and !slot.close_after_flush and !slot.peer_read_eof;
                if (!want_read and !want_write) continue;
                _ = p.add(slot.fd, idx, want_read, want_write);
            }

            if (p.len > 0) {
                const ready = p.wait(effective_timeout_ms);
                if (ready > 0) {
                    var made_progress = false;
                    var rx_buf: [tcp_chunk_bytes_max]u8 = undefined;
                    for (0..p.len) |fi| {
                        const ev = p.entry(fi);
                        if (ev.token == listener_token) {
                            if ((ev.readable or ev.err) and self.active_conns < max_conns and self.ev_count < max_events) {
                                switch (poller.acceptNonBlocking(listen_fd)) {
                                    .accepted => |fd| {
                                        made_progress = true;
                                        self.clearAcceptError();
                                        _ = self.openConnWithFd(fd, now_ns) catch {
                                            poller.closeSocket(fd);
                                        };
                                    },
                                    .would_block => {},
                                    .err => |kind| {
                                        self.last_accept_error = kind;
                                        switch (kind) {
                                            .resource_exhausted => {
                                                self.accept_backoff_until_ns = now_ns + accept_resource_backoff_ns;
                                            },
                                            .listener_invalid => {
                                                made_progress = true;
                                                self.invalid_listener_fd = listen_fd;
                                                self.invalid_listener_generation = listen_gen;
                                            },
                                        }
                                    },
                                }
                            }
                            continue;
                        }
                        if (!ev.readable and !ev.writable and !ev.err) continue;
                        const slot = &self.slots[ev.token];
                        if (!slot.active or !poller.isValid(slot.fd)) continue;

                        if (ev.err) {
                            made_progress = true;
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
                                    made_progress = true;
                                    const accepted = self.feedBytes(slot.conn_id, rx_buf[0..n], now_ns) catch 0;
                                    assert(accepted == n);
                                    self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                                },
                                .eof => {
                                    made_progress = true;
                                    slot.peer_read_eof = true;
                                    const pushed = self.tryPushEvent(.{ .peer_eof = .{ .conn_id = slot.conn_id } });
                                    assert(pushed);
                                    self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                                },
                                .err => {
                                    made_progress = true;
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
                                    made_progress = true;
                                    slot.tx_off += @intCast(wn);
                                    slot.last_activity_ns = now_ns;
                                    if (slot.tx_off == slot.tx_len) {
                                        slot.tx_off = 0;
                                        slot.tx_len = 0;
                                    }
                                },
                                .would_block => {},
                                .err => {
                                    made_progress = true;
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

                        if (slot.active and slot.close_after_flush and !slot.hasPendingTx()) {
                            made_progress = true;
                            const reason: CloseReason = slot.close_reason;
                            if (self.ev_count < max_events) {
                                self.releaseSlot(slot, true, reason);
                                self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                            } else {
                                deferSlotClose(slot, reason);
                            }
                        }
                    }

                    // Guard against spurious readiness wakeups (e.g. Windows WSAPoll reporting POLLHUP
                    // on a half-closed slot while TX is backpressured) spinning without waiting.
                    if (!made_progress and effective_timeout_ms > 0) {
                        io.sleep(std.Io.Duration.fromMilliseconds(@intCast(@min(effective_timeout_ms, 5))), .awake) catch {};
                    }
                }
            } else if (effective_timeout_ms > 0) {
                io.sleep(std.Io.Duration.fromMilliseconds(@intCast(effective_timeout_ms)), .awake) catch {};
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

fn connectTestPeer(io: std.Io, addr: core_io.Address) !os_driver.TcpStream {
    const deadline = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    const peer = try os_driver.TcpStream.connectBounded(io, addr, deadline, null);
    peer.setTimeouts(3_000, 3_000);
    return peer;
}

fn expectTestReply(io: std.Io, peer: *const os_driver.TcpStream, comptime expected: []const u8) !void {
    var buf: [expected.len]u8 = undefined;
    var len: usize = 0;
    while (len < buf.len) {
        const n = try peer.read(io, buf[len..]);
        if (n == 0) break;
        len += n;
    }
    try std.testing.expectEqualStrings(expected, buf[0..len]);
}

test "TcpPump stepPoll serves live TCP loopback alongside a stalled slowloris peer" {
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

    var slow = try connectTestPeer(io, listener.bound_addr);
    defer slow.close(io);

    var cli = try connectTestPeer(io, listener.bound_addr);
    defer cli.close(io);
    try cli.writeAll(io, "ping-plain-tcp");
    try expectTestReply(io, &cli, "ping-plain-tcp");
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

fn expectTestReadable(fd: poller.SocketHandle) !void {
    var ready = poller.Poller(1){};
    try std.testing.expect(ready.add(fd, 0, true, false));
    try std.testing.expect(ready.wait(3000) == 1 and ready.entry(0).readable);
}

test "TcpPump stepPoll pauses reads while flushing TX on full queue and rotates sparse-table slot fairness" {
    const io = std.testing.io;

    var listener = try os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    // Sparse slot table (64 slots) with event capacity = 1 so 2 ready connections contend for the single slot.
    // The sparse slab alone exceeds a 1 MiB thread stack.
    const pump = try std.testing.allocator.create(TcpPump(64, 1));
    defer std.testing.allocator.destroy(pump);
    pump.initInPlace(.{ .idle_timeout_ns = 10_000_000_000 });
    defer pump.deinit();

    var cli1 = try connectTestPeer(io, listener.bound_addr);
    defer cli1.close(io);

    var cli2 = try connectTestPeer(io, listener.bound_addr);
    defer cli2.close(io);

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

    // Wait for both sockets without consuming bytes, so the race is between ready slots,
    // not between network deliveries. A single byte cannot split across events.
    try cli1.writeAll(io, "1");
    try cli2.writeAll(io, "2");
    for ([_]ConnId{ cid1, cid2 }) |cid| {
        const idx = pump.findSlotIndex(cid) orelse return error.TestUnexpectedResult;
        try expectTestReadable(pump.slots[idx].fd);
    }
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
    try expectTestReply(io, &cli1, "reply-while-full");

    // Drain 1 event per stepPoll and verify that even while cli1 keeps sending new bytes,
    // slot 1 (cli2) is serviced immediately on the very next poll step rather than starved across 62 empty slots.
    const first_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(first_ev == .data);
    if (first_ev.data.conn_id == cid1) {
        try std.testing.expectEqualStrings("1", first_ev.data.slice());
        try cli1.writeAll(io, "c1-again");
    } else {
        try std.testing.expectEqual(cid2, first_ev.data.conn_id);
        try std.testing.expectEqualStrings("2", first_ev.data.slice());
        try cli2.writeAll(io, "c2-again");
    }

    const first_idx = pump.findSlotIndex(first_ev.data.conn_id) orelse return error.TestUnexpectedResult;
    try expectTestReadable(pump.slots[first_idx].fd);
    pump.stepPoll(io, &listener, 5, 4_000);
    const second_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(second_ev == .data);
    const first_was_c1 = first_ev.data.conn_id == cid1;
    try std.testing.expectEqual(if (first_was_c1) cid2 else cid1, second_ev.data.conn_id);
    try std.testing.expectEqualStrings(if (first_was_c1) "2" else "1", second_ev.data.slice());
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);
}

// Restrict socket tuning to tests. Winsock's LINGER fields are 16-bit, unlike POSIX.
fn setTestSocketOption(fd: poller.SocketHandle, comptime option: enum { small_rx, small_tx, reset_on_close }) !void {
    const Field = if (builtin.os.tag == .windows) u16 else c_int;
    const Linger = extern struct { l_onoff: Field, l_linger: Field };
    const value = switch (option) {
        .small_rx, .small_tx => std.mem.toBytes(@as(c_int, 4096)),
        .reset_on_close => std.mem.toBytes(Linger{ .l_onoff = 1, .l_linger = 0 }),
    };
    if (comptime builtin.os.tag == .windows) {
        const Winsock = struct {
            extern "ws2_32" fn setsockopt(s: poller.SocketHandle, level: i32, optname: i32, optval: [*]const u8, optlen: i32) callconv(.winapi) i32;
        };
        const sol_socket = 0xffff;
        const name = switch (option) {
            .small_rx => 0x1002, // SO_RCVBUF
            .small_tx => 0x1001, // SO_SNDBUF
            .reset_on_close => 0x0080, // SO_LINGER
        };
        try std.testing.expect(Winsock.setsockopt(fd, sol_socket, name, &value, value.len) == 0);
    } else {
        const name = switch (option) {
            .small_rx => std.posix.SO.RCVBUF,
            .small_tx => std.posix.SO.SNDBUF,
            .reset_on_close => std.posix.SO.LINGER,
        };
        try std.posix.setsockopt(fd, std.posix.SOL.SOCKET, name, &value);
    }
}

test "TcpPump stepPoll flushes queued responses after peer write half-close across delayed drains, short writes, resets, and bounded queues" {
    const io = std.testing.io;

    var listener = try os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    var pump = TcpPump(4, 2).init(.{ .idle_timeout_ns = 10_000_000_000 });
    defer pump.deinit();

    // Part A: Deferred reply queued multiple ticks AFTER peer_eof is observed and drained.
    // The slot must stay open (and expose isPeerReadClosed == true + .peer_eof event) until closeAfterFlush().
    var cli_a = try connectTestPeer(io, listener.bound_addr);
    defer cli_a.close(io);
    const request_a = "req-deferred-a";
    try cli_a.writeAll(io, request_a);
    poller.shutdownWrite(cli_a.handle());

    var cid_a: ConnId = 0;
    var received_a: usize = 0;
    var saw_peer_eof_a = false;
    for (0..30) |step_i| {
        pump.stepPoll(io, &listener, 5, 1_000_000 + @as(i64, @intCast(step_i)) * 1_000_000);
        while (pump.pollEvent()) |ev| {
            switch (ev) {
                .connected => |c| cid_a = c.conn_id,
                .data => |d| {
                    try std.testing.expectEqual(cid_a, d.conn_id);
                    try std.testing.expect(received_a + d.len <= request_a.len);
                    try std.testing.expectEqualStrings(request_a[received_a..][0..d.len], d.slice());
                    received_a += d.len;
                },
                .peer_eof => |pe| {
                    try std.testing.expectEqual(cid_a, pe.conn_id);
                    saw_peer_eof_a = true;
                },
                .closed => return error.TestUnexpectedResult,
            }
        }
        if (saw_peer_eof_a) break;
    }
    try std.testing.expectEqual(request_a.len, received_a);
    try std.testing.expect(saw_peer_eof_a);
    try std.testing.expect(pump.isPeerReadClosed(cid_a));

    // Run extra stepPoll + tick cycles with empty TX and empty event queue; slot must remain open.
    pump.stepPoll(io, &listener, 5, 40_000_000);
    pump.stepPoll(io, &listener, 5, 45_000_000);
    try std.testing.expectEqual(@as(u32, 1), pump.activeCount());
    try std.testing.expect(pump.pollEvent() == null);

    try pump.send(cid_a, "reply-after-multiple-ticks");
    pump.closeAfterFlush(cid_a);

    var closed_a: ?CloseReason = null;
    for (0..30) |step_i| {
        pump.stepPoll(io, &listener, 5, 50_000_000 + @as(i64, @intCast(step_i)) * 1_000_000);
        while (pump.pollEvent()) |ev| {
            if (ev == .closed) closed_a = ev.closed.reason;
        }
        if (closed_a != null) break;
    }
    try expectTestReply(io, &cli_a, "reply-after-multiple-ticks");
    var eof_probe: [8]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), try cli_a.read(io, &eof_probe));
    try std.testing.expectEqual(@as(?CloseReason, .peer_eof), closed_a);
    try std.testing.expectEqual(@as(u32, 0), pump.activeCount());

    // Part B: Multi-tick short-write TX flush after peer write half-close.
    // Shrink SO_SNDBUF / SO_RCVBUF so the kernel socket buffer cannot absorb 16 KiB in a single stepPoll.
    var expected_reply: [tx_buf_bytes]u8 = undefined;
    for (&expected_reply, 0..) |*b, i| b.* = @intCast((i * 17 + 3) & 0xFF);

    var cli_b = try connectTestPeer(io, listener.bound_addr);
    defer cli_b.close(io);
    try setTestSocketOption(cli_b.handle(), .small_rx);
    try cli_b.writeAll(io, "req-short-write");
    poller.shutdownWrite(cli_b.handle());

    var cid_b: ConnId = 0;
    var saw_eof_b = false;
    for (0..30) |step_i| {
        pump.stepPoll(io, &listener, 5, 100_000_000 + @as(i64, @intCast(step_i)) * 1_000_000);
        while (pump.pollEvent()) |ev| {
            switch (ev) {
                .connected => |c| {
                    cid_b = c.conn_id;
                    const sidx = pump.findSlotIndex(cid_b) orelse return error.TestUnexpectedResult;
                    try setTestSocketOption(pump.slots[sidx].fd, .small_tx);
                },
                .peer_eof => saw_eof_b = true,
                else => {},
            }
        }
        if (cid_b != 0 and saw_eof_b) break;
    }
    try std.testing.expect(cid_b != 0 and saw_eof_b);

    // Fill kernel buffer with pre-fill chunks while client is not reading so the final 16 KiB reply
    // deterministically hits EAGAIN / short-write and requires multiple stepPoll ticks to flush.
    const sidx_b = pump.findSlotIndex(cid_b) orelse return error.TestUnexpectedResult;
    var prefill_bytes: usize = 0;
    var short_write_observed = false;
    for (0..64) |chunk_i| {
        try pump.send(cid_b, &expected_reply);
        pump.stepPoll(io, &listener, 2, 150_000_000 + @as(i64, @intCast(chunk_i)) * 1_000_000);
        if (pump.slots[sidx_b].hasPendingTx()) {
            short_write_observed = true;
            prefill_bytes += expected_reply.len;
            break;
        }
        prefill_bytes += expected_reply.len;
    }
    try std.testing.expect(short_write_observed);
    pump.closeAfterFlush(cid_b);
    try std.testing.expect(cli_b.setNonBlocking());

    // Drain from cli_b in small reads while stepping the pump until close completes.
    var total_rx_b: usize = 0;
    var closed_b: ?CloseReason = null;
    var drain_chunk: [2048]u8 = undefined;
    const drain_start = std.Io.Clock.awake.now(io).nanoseconds;
    var saw_reply_eof = false;
    while (closed_b == null or !saw_reply_eof) {
        const elapsed = std.Io.Clock.awake.now(io).nanoseconds - drain_start;
        if (elapsed >= 5 * std.time.ns_per_s) return error.ReadTimeout;
        pump.stepPoll(io, &listener, 2, 250_000_000 + @as(i64, @intCast(elapsed)));
        while (pump.pollEvent()) |ev| {
            if (ev == .closed) closed_b = ev.closed.reason;
        }
        while (!saw_reply_eof) {
            switch (poller.recvNonBlocking(cli_b.handle(), &drain_chunk)) {
                .bytes => |n| {
                    try std.testing.expect(total_rx_b + n <= prefill_bytes);
                    for (0..n) |bi| {
                        const expected_byte = expected_reply[(total_rx_b + bi) % expected_reply.len];
                        try std.testing.expectEqual(expected_byte, drain_chunk[bi]);
                    }
                    total_rx_b += n;
                },
                .would_block => break,
                .eof => saw_reply_eof = true,
                .err => return error.TestUnexpectedResult,
            }
        }
    }
    try std.testing.expectEqual(prefill_bytes, total_rx_b);
    try std.testing.expectEqual(@as(?CloseReason, .peer_eof), closed_b);
    try std.testing.expectEqual(@as(u32, 0), pump.activeCount());

    // Part C: Peer RST during queued TX exercises the send-error / ev.err teardown path cleanly.
    var cli_c = try connectTestPeer(io, listener.bound_addr);
    var cli_c_open = true;
    defer if (cli_c_open) cli_c.close(io);
    try cli_c.writeAll(io, "req-rst");
    poller.shutdownWrite(cli_c.handle());

    var cid_c: ConnId = 0;
    var saw_eof_c = false;
    for (0..30) |step_i| {
        pump.stepPoll(io, &listener, 5, 800_000_000 + @as(i64, @intCast(step_i)) * 1_000_000);
        while (pump.pollEvent()) |ev| {
            switch (ev) {
                .connected => |c| cid_c = c.conn_id,
                .peer_eof => saw_eof_c = true,
                else => {},
            }
        }
        if (cid_c != 0 and saw_eof_c) break;
    }
    try std.testing.expect(cid_c != 0 and saw_eof_c);

    // Send TCP RST by enabling SO_LINGER with timeout 0 and closing cli_c.
    try setTestSocketOption(cli_c.handle(), .reset_on_close);
    cli_c.close(io);
    cli_c_open = false;

    var closed_c: ?CloseReason = null;
    // A writable socket can return immediately on every poll before the
    // loopback stack delivers the RST. Bound the wait by real elapsed time.
    const reset_start = std.Io.Clock.awake.now(io).nanoseconds;
    while (std.Io.Clock.awake.now(io).nanoseconds - reset_start < std.time.ns_per_s) {
        try pump.send(cid_c, "write-into-rst");
        pump.stepPoll(io, &listener, 5, 850_000_000);
        while (pump.pollEvent()) |ev| {
            if (ev == .closed) closed_c = ev.closed.reason;
        }
        if (closed_c != null) break;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    try std.testing.expectEqual(@as(?CloseReason, .peer_eof), closed_c);
    try std.testing.expectEqual(@as(u32, 0), pump.activeCount());

    // Part D: Final TX flush under closeAfterFlush completes while the bounded event queue is full;
    // socket closes immediately (delivering EOF to peer) and .closed is deferred with 0 dropped events.
    var cli_d = try connectTestPeer(io, listener.bound_addr);
    defer cli_d.close(io);
    try cli_d.writeAll(io, "req-full-q");
    poller.shutdownWrite(cli_d.handle());

    var cid_d: ConnId = 0;
    var saw_eof_d = false;
    for (0..30) |step_i| {
        pump.stepPoll(io, &listener, 5, 900_000_000 + @as(i64, @intCast(step_i)) * 1_000_000);
        while (pump.pollEvent()) |ev| {
            switch (ev) {
                .connected => |c| cid_d = c.conn_id,
                .peer_eof => saw_eof_d = true,
                else => {},
            }
        }
        if (cid_d != 0 and saw_eof_d) break;
    }
    try std.testing.expect(cid_d != 0 and saw_eof_d);

    try pump.send(cid_d, "flush-with-full-queue");
    pump.closeAfterFlush(cid_d);
    // Fill the 2-slot event ring with two auxiliary sans-IO connections so .closed must be deferred.
    const aux1 = try pump.openConn(950_000_000);
    const aux2 = try pump.openConn(950_000_000);
    try std.testing.expect(!pump.hasEventCapacity(1));

    pump.stepPoll(io, &listener, 5, 955_000_000);
    try expectTestReply(io, &cli_d, "flush-with-full-queue");
    try std.testing.expectEqual(@as(usize, 0), try cli_d.read(io, &eof_probe));
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);

    _ = pump.pollEvent();
    _ = pump.pollEvent();
    _ = pump.tick(960_000_000);
    const closed_ev_d = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(closed_ev_d == .closed);
    try std.testing.expectEqual(cid_d, closed_ev_d.closed.conn_id);
    try std.testing.expectEqual(CloseReason.peer_eof, closed_ev_d.closed.reason);
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);

    pump.closeConn(aux1);
    pump.closeConn(aux2);
    try std.testing.expectEqual(@as(u32, 0), pump.activeCount());
}

test "TcpPump stepPoll backs off on EMFILE resource_exhausted and exposes listener_invalid" {
    const io = std.testing.io;
    var pump = TcpPump(4, 16).init(.{ .idle_timeout_ns = 100 * std.time.ns_per_s });
    defer pump.deinit();

    var listener = try os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    var listener_open = true;
    defer if (listener_open) listener.close(io);

    if (comptime @import("builtin").os.tag != .windows) {
        var orig_rlim: std.posix.rlimit = undefined;
        if (std.posix.errno(std.posix.system.getrlimit(.NOFILE, &orig_rlim)) != .SUCCESS or orig_rlim.cur == 0) {
            return error.SkipZigTest;
        }
        var cli1 = try os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli1.close(io);

        var p = poller.Poller(2){};
        try std.testing.expect(p.add(listener.handle(), 1, true, false));
        try std.testing.expect(p.wait(1000) >= 1);

        // Fill any low descriptor gaps up to a small cap >= 1 so poll(nfds=1) succeeds
        // (Linux poll returns EINVAL when nfds > RLIMIT_NOFILE) while accept hits EMFILE.
        var filler_fds: [64]poller.SocketHandle = undefined;
        var filler_len: usize = 0;
        var max_seen_fd: poller.SocketHandle = listener.handle();
        defer for (filler_fds[0..filler_len]) |ffd| poller.closeSocket(ffd);
        while (filler_len < filler_fds.len) {
            const d_rc = std.posix.system.dup(listener.handle());
            if (std.posix.errno(d_rc) != .SUCCESS) break;
            const dfd: poller.SocketHandle = @intCast(d_rc);
            filler_fds[filler_len] = dfd;
            filler_len += 1;
            if (dfd > max_seen_fd) {
                max_seen_fd = dfd;
                break;
            }
        }
        const cap_cur: std.posix.rlim_t = @intCast(max_seen_fd + 1);
        if (cap_cur > orig_rlim.max) return error.SkipZigTest;
        const capped_lim = std.posix.rlimit{ .cur = cap_cur, .max = orig_rlim.max };
        if (std.posix.errno(std.posix.system.setrlimit(.NOFILE, &capped_lim)) != .SUCCESS) {
            return error.SkipZigTest;
        }
        {
            defer _ = std.posix.system.setrlimit(.NOFILE, &orig_rlim);
            pump.stepPoll(io, &listener, 0, 1000);
        }
        try std.testing.expectEqual(@as(?poller.AcceptError, .resource_exhausted), pump.lastAcceptError());
        try std.testing.expect(!pump.isListenerInvalid());
        try std.testing.expectEqual(@as(i64, 1000 + TcpPump(4, 16).accept_resource_backoff_ns), pump.accept_backoff_until_ns);
        try std.testing.expectEqual(@as(u32, 0), pump.activeCount());

        // Stepping before accept_backoff_until_ns skips polling the listener rather than spinning.
        pump.stepPoll(io, &listener, 0, 1001);
        try std.testing.expectEqual(@as(u32, 0), pump.activeCount());
    }

    var cli2 = try os_driver.TcpStream.connect(io, listener.bound_addr);
    defer cli2.close(io);

    const retry_now = 1000 + TcpPump(4, 16).accept_resource_backoff_ns;
    for (0..20) |i| {
        pump.stepPoll(io, &listener, 10, retry_now + @as(i64, @intCast(i)) * std.time.ns_per_ms);
        if (pump.activeCount() >= 1) break;
    }
    try std.testing.expect(pump.activeCount() >= 1);
    try std.testing.expectEqual(@as(?poller.AcceptError, null), pump.lastAcceptError());

    listener.close(io);
    listener_open = false;
    var stale_listener = listener;
    stale_listener.server.socket.handle = poller.invalid_socket;
    pump.stepPoll(io, &stale_listener, 0, retry_now + 1000);
    try std.testing.expect(pump.isListenerInvalid());
    try std.testing.expectEqual(@as(?poller.AcceptError, .listener_invalid), pump.lastAcceptError());

    // Passing a valid replacement listener clears `.listener_invalid` even when the prior
    // invalid handle was `invalid_socket` or when the replacement reuses the same numeric descriptor.
    var replacement = try os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer replacement.close(io);
    pump.stepPoll(io, &replacement, 0, retry_now + 2000);
    try std.testing.expect(!pump.isListenerInvalid());
    try std.testing.expectEqual(@as(?poller.AcceptError, null), pump.lastAcceptError());

    // Simulate an accept-time `.listener_invalid` recording the exact same numeric descriptor
    // as `replacement.handle()` on an older listener generation, and verify `replacement` clears it.
    pump.last_accept_error = .listener_invalid;
    pump.invalid_listener_fd = replacement.handle();
    pump.invalid_listener_generation = replacement.generation - 1;
    try std.testing.expect(pump.isListenerInvalid());
    pump.stepPoll(io, &replacement, 0, retry_now + 3000);
    try std.testing.expect(!pump.isListenerInvalid());
    try std.testing.expectEqual(@as(?poller.AcceptError, null), pump.lastAcceptError());
}

test "TcpPump enforces absolute connection lifetime deadline against slow-drip peer with fake clock" {
    var pump = TcpPump(2, 16).init(.{
        .idle_timeout_ns = 100,
        .max_conn_lifetime_ns = 250,
    });
    defer pump.deinit();

    const slow_id = try pump.openConn(0);
    _ = pump.pollEvent(); // .connected

    // Drip 1 byte every 50ns (< idle_timeout_ns = 100) so idle timeout never fires.
    for ([_]i64{ 50, 100, 150, 200 }) |t| {
        _ = try pump.feedBytes(slow_id, "x", t);
        while (pump.pollEvent()) |_| {}
        try std.testing.expectEqual(@as(u32, 0), pump.tick(t));
    }

    // Open a healthy peer at t = 180 (filling the 2-slot pool; stays well within idle_timeout_ns at t = 250).
    const ok_id = try pump.openConn(180);
    _ = pump.pollEvent(); // .connected
    try std.testing.expectEqual(@as(u32, 2), pump.activeCount());

    // At t = 250, slow_id hits max_conn_lifetime_ns (250 - 0 >= 250) even though last activity was 50ns ago.
    try std.testing.expectEqual(@as(u32, 1), pump.tick(250));
    try std.testing.expectEqual(@as(u32, 1), pump.activeCount());

    const ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(ev == .closed);
    try std.testing.expectEqual(slow_id, ev.closed.conn_id);
    try std.testing.expectEqual(CloseReason.deadline_exceeded, ev.closed.reason);

    // Released slot is immediately reusable and healthy peer continues serving.
    const fresh_id = try pump.openConn(250);
    _ = pump.pollEvent();
    try std.testing.expectEqual(@as(u32, 2), pump.activeCount());

    _ = try pump.feedBytes(ok_id, "ping", 260);
    const data_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(data_ev == .data);
    try std.testing.expectEqual(ok_id, data_ev.data.conn_id);
    try std.testing.expectEqualStrings("ping", data_ev.data.slice());
    pump.closeConn(fresh_id);
    pump.closeConn(ok_id);
}

test "TcpPump stepPoll suppresses reads on expired peer so TcpPump(1, 1) evicts on tick" {
    const io = std.testing.io;
    var listener = try os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    var pump = TcpPump(1, 1).init(.{
        .idle_timeout_ns = 100,
        .max_conn_lifetime_ns = 250,
    });
    defer pump.deinit();

    var cli = try os_driver.TcpStream.connect(io, listener.bound_addr);
    defer cli.close(io);

    // Accept connection at t = 0 and drain .connected so the 1-slot event ring has capacity.
    pump.stepPoll(io, &listener, 10, 0);
    const conn_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(conn_ev == .connected);
    const cid = conn_ev.connected.conn_id;

    // Peer sends readable data within idle_timeout_ns (t = 70), then stepPoll + tick run at t = 250
    // (after intermediate activity at t = 160 keeps last_activity_ns within idle_timeout_ns = 100).
    // At t = 250, lifetime is expired (250 - 0 >= 250), so stepPoll must NOT read from the socket
    // and fill the 1-slot ring before tick evicts it with .deadline_exceeded.
    pump.slots[0].last_activity_ns = 180;
    try cli.writeAll(io, "hello");
    pump.stepPoll(io, &listener, 0, 250);
    try std.testing.expectEqual(@as(u32, 0), pump.activeCount());

    const close_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(close_ev == .closed);
    try std.testing.expectEqual(cid, close_ev.closed.conn_id);
    try std.testing.expectEqual(CloseReason.deadline_exceeded, close_ev.closed.reason);
}

test "TcpPumpConfig disables max_conn_lifetime_ns by default so active TCP streams are not dropped" {
    var pump = TcpPump(2, 16).init(.{
        .idle_timeout_ns = 10_000_000_000,
    });
    defer pump.deinit();

    try std.testing.expectEqual(@as(i64, 0), pump.cfg.max_conn_lifetime_ns);
    const cid = try pump.openConn(0);
    _ = pump.pollEvent(); // .connected

    // Keep sending bytes every 5s well past 60s (120s total): connection must remain open.
    var t: i64 = 5_000_000_000;
    while (t <= 120_000_000_000) : (t += 5_000_000_000) {
        _ = try pump.feedBytes(cid, "ping", t);
        _ = pump.pollEvent(); // .data
        try std.testing.expectEqual(@as(u32, 0), pump.tick(t));
    }
    try std.testing.expectEqual(@as(u32, 1), pump.activeCount());
}

test "TcpPump.initInPlace initializes 1024-connection pump on a normal thread stack without overflow" {
    const Pump1024 = TcpPump(1024, 2048);
    const Worker = struct {
        fn run() !void {
            const alloc = std.testing.allocator;
            const pump = try alloc.create(Pump1024);
            defer alloc.destroy(pump);

            pump.initInPlace(.{ .idle_timeout_ns = 5 * std.time.ns_per_s });
            defer pump.deinit();

            var last_cid: ConnId = 0;
            for (0..300) |i| {
                last_cid = try pump.openConn(@intCast(1000 + i));
            }
            try std.testing.expectEqual(@as(u32, 300), pump.activeCount());

            while (pump.pollEvent() != null) {}

            const accepted = try pump.feedBytes(last_cid, "cap-1024-ok", 2000);
            try std.testing.expectEqual(@as(usize, "cap-1024-ok".len), accepted);
            const ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
            switch (ev) {
                .data => |d| {
                    try std.testing.expectEqual(last_cid, d.conn_id);
                    try std.testing.expectEqualStrings("cap-1024-ok", d.slice());
                },
                else => return error.TestUnexpectedResult,
            }
        }
    };
    var worker_err: ?anyerror = null;
    const t = try std.Thread.spawn(.{}, struct {
        fn entry(err_out: *?anyerror) void {
            Worker.run() catch |e| {
                err_out.* = e;
            };
        }
    }.entry, .{&worker_err});
    t.join();
    if (worker_err) |e| return e;
}
