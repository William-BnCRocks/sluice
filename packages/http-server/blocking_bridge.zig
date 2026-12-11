//! blocking_bridge: Bounded reactor-to-worker Ticketed Slab bridge over `HttpPump`
//! for synchronous handlers that block on external I/O (databases, object storage,
//! identity providers). Keeps `/livez` and `/readyz` inline on the reactor thread,
//! collects fixed-length and chunked request bodies incrementally up to a hard cap,
//! enforces queued-job expiry on the reactor, and pins response buffers through the
//! final socket flush via `respondRawOwned`.

const std = @import("std");
const assert = std.debug.assert;
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const http_server = @import("root.zig");
const stream_pump = @import("stream_pump.zig");
const serve = @import("serve.zig");

pub const ConnId = stream_pump.ConnId;

pub const BridgeLimits = struct {
    max_conns: u32 = 32,
    max_events: u32 = 64,
    max_slots: u32 = 16,
    max_workers: u32 = 4,
    max_req_head_bytes: u32 = http_wire.header_bytes_max,
    max_req_body_bytes: u32 = 128 * 1024,
    max_resp_bytes: u32 = 256 * 1024,
};

pub const RouteClass = enum(u8) {
    inline_fast = 0,
    offload = 1,
};

pub const SlotState = enum(u8) {
    free = 0,
    collecting_body = 1,
    queued = 2,
    running = 3,
    orphaned_running = 4,
    responding = 5,
};

pub const JobTicket = struct {
    slot_idx: u16,
    generation: u64,
};

pub const RequestView = struct {
    head: []const u8,
    parsed: http_wire.ParsedRequest,
    body: []const u8,
    peer_addr: core_io.Address,
    enqueued_ns: i64,
    deadline_ns: i64,
};

pub const BridgeConfig = struct {
    /// Maximum wall-clock time a job may wait in the worker queue before the
    /// reactor expires it with `504 Gateway Timeout`.
    queue_timeout_ns: i64 = 5 * std.time.ns_per_s,
    /// Number of worker threads spawned by `serveListener` (clamped to `max_workers`).
    worker_count: u32 = 4,
    /// Graceful drain window for in-flight jobs on shutdown.
    drain_grace_ms: u32 = 5_000,
    /// Stop after serving this many requests (`0` = unlimited).
    max_requests: u32 = 0,
    /// Poll timeout per reactor tick in milliseconds.
    poll_timeout_ms: i32 = 5,
    /// Idle connection timeout for the underlying `HttpPump`.
    idle_timeout_ns: i64 = 10 * std.time.ns_per_s,
    /// Per-phase request read timeout for the underlying `HttpPump`.
    request_timeout_ns: i64 = 30 * std.time.ns_per_s,
};

pub const BridgeStats = struct {
    inline_served: u64 = 0,
    offload_admitted: u64 = 0,
    offload_completed: u64 = 0,
    rejected_overloaded: u64 = 0,
    rejected_draining: u64 = 0,
    rejected_too_large: u64 = 0,
    expired_queued: u64 = 0,
    orphaned_dropped: u64 = 0,
    slots_released: u64 = 0,
};

pub const ClassifyFn = *const fn (ctx: ?*anyopaque, parsed: *const http_wire.ParsedRequest) RouteClass;
pub const InlineHandlerFn = *const fn (
    ctx: ?*anyopaque,
    parsed: *const http_wire.ParsedRequest,
    is_draining: bool,
    out_buf: []u8,
) []const u8;
pub const WorkerHandlerFn = *const fn (
    ctx: ?*anyopaque,
    req: *const RequestView,
    out_wire_buf: []u8,
) usize;

/// Formats a complete HTTP/1.1 `Connection: close` response into `out_buf`.
/// Returns the formatted slice length, or `0` if `out_buf` is too small.
pub fn formatWireResponse(
    out_buf: []u8,
    status: u16,
    content_type: []const u8,
    body: []const u8,
) usize {
    const resp = http_server.Response{
        .status = status,
        .content_type = content_type,
        .body = .{ .slice = body },
    };
    const wire = serve.formatHttp1Response(&resp, out_buf) catch return 0;
    return wire.len;
}

const wire_503_overloaded =
    "HTTP/1.1 503 Service Unavailable\r\n" ++
    "Content-Type: text/plain\r\n" ++
    "Retry-After: 1\r\n" ++
    "Content-Length: 10\r\n" ++
    "Connection: close\r\n\r\n" ++
    "overloaded";

const wire_503_draining =
    "HTTP/1.1 503 Service Unavailable\r\n" ++
    "Content-Type: text/plain\r\n" ++
    "Retry-After: 1\r\n" ++
    "Content-Length: 8\r\n" ++
    "Connection: close\r\n\r\n" ++
    "draining";

const wire_504_expired =
    "HTTP/1.1 504 Gateway Timeout\r\n" ++
    "Content-Type: text/plain\r\n" ++
    "Content-Length: 13\r\n" ++
    "Connection: close\r\n\r\n" ++
    "queue expired";

const wire_413_too_large =
    "HTTP/1.1 413 Payload Too Large\r\n" ++
    "Content-Type: text/plain\r\n" ++
    "Content-Length: 17\r\n" ++
    "Connection: close\r\n\r\n" ++
    "payload too large";

const wire_400_bad_request =
    "HTTP/1.1 400 Bad Request\r\n" ++
    "Content-Type: text/plain\r\n" ++
    "Content-Length: 11\r\n" ++
    "Connection: close\r\n\r\n" ++
    "bad request";

const wire_500_internal =
    "HTTP/1.1 500 Internal Server Error\r\n" ++
    "Content-Type: text/plain\r\n" ++
    "Content-Length: 14\r\n" ++
    "Connection: close\r\n\r\n" ++
    "internal error";

pub fn BlockingBridge(comptime limits: BridgeLimits) type {
    comptime {
        assert(limits.max_conns > 0 and limits.max_conns <= stream_pump.conns_max_cap);
        assert(limits.max_events > 0 and limits.max_events <= stream_pump.events_max_cap);
        assert(limits.max_slots > 0 and limits.max_slots <= 256);
        assert(limits.max_workers > 0 and limits.max_workers <= 64);
        assert(limits.max_req_head_bytes >= 512);
        assert(limits.max_req_body_bytes > 0);
        assert(limits.max_resp_bytes >= 256);
    }

    const queue_cap: usize = limits.max_slots * 2;

    return struct {
        const Self = @This();
        pub const PumpType = stream_pump.HttpPump(limits.max_conns, limits.max_events);
        pub const limits_cfg = limits;

        pub const ReleaseCtx = struct {
            bridge: *Self,
            io: std.Io,
            slot_idx: u16,
            generation: u64,
        };

        pub const JobSlot = struct {
            state: SlotState = .free,
            generation: u64 = 1,
            conn_id: ConnId = 0,
            peer_addr: core_io.Address = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 },
            enqueued_ns: i64 = 0,
            deadline_ns: i64 = 0,
            head_len: u32 = 0,
            body_len: u32 = 0,
            resp_len: u32 = 0,
            parsed: http_wire.ParsedRequest = undefined,
            release_ctx: ReleaseCtx = undefined,
            head_buf: [limits.max_req_head_bytes]u8 = @splat(0),
            body_buf: [limits.max_req_body_bytes]u8 = @splat(0),
            resp_buf: [limits.max_resp_bytes]u8 = @splat(0),
        };

        pub const Completion = struct {
            slot_idx: u16,
            generation: u64,
            resp_len: u32,
        };

        cfg: BridgeConfig = .{},
        classify_fn: ClassifyFn,
        inline_handler_fn: InlineHandlerFn,
        worker_handler_fn: WorkerHandlerFn,
        app_ctx: ?*anyopaque = null,

        draining: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        stopping: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        stats: BridgeStats = .{},

        mu: std.Io.Mutex = .init,
        work_cond: std.Io.Condition = .init,

        pending_q: [queue_cap]JobTicket = undefined,
        pending_head: usize = 0,
        pending_count: usize = 0,

        done_q: [queue_cap]Completion = undefined,
        done_head: usize = 0,
        done_count: usize = 0,

        slots: [limits.max_slots]JobSlot = @splat(.{}),

        pub fn initInPlace(
            self: *Self,
            cfg: BridgeConfig,
            classify_fn: ClassifyFn,
            inline_handler_fn: InlineHandlerFn,
            worker_handler_fn: WorkerHandlerFn,
            app_ctx: ?*anyopaque,
        ) void {
            self.cfg = cfg;
            self.classify_fn = classify_fn;
            self.inline_handler_fn = inline_handler_fn;
            self.worker_handler_fn = worker_handler_fn;
            self.app_ctx = app_ctx;
            self.draining = std.atomic.Value(bool).init(false);
            self.stopping = std.atomic.Value(bool).init(false);
            self.stats = .{};
            self.mu = .init;
            self.work_cond = .init;
            self.pending_head = 0;
            self.pending_count = 0;
            self.done_head = 0;
            self.done_count = 0;
            for (&self.slots) |*slot| {
                slot.state = .free;
                slot.generation = 1;
                slot.conn_id = 0;
                slot.head_len = 0;
                slot.body_len = 0;
                slot.resp_len = 0;
            }
        }

        pub fn beginDrain(self: *Self) void {
            self.draining.store(true, .release);
        }

        pub fn isDraining(self: *const Self) bool {
            return self.draining.load(.acquire);
        }

        pub fn signalStop(self: *Self, io: std.Io) void {
            self.mu.lockUncancelable(io);
            self.stopping.store(true, .release);
            self.pending_head = 0;
            self.pending_count = 0;
            self.work_cond.broadcast(io);
            self.mu.unlock(io);
        }

        pub fn activeSlotCount(self: *Self, io: std.Io) u32 {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            var count: u32 = 0;
            for (&self.slots) |*slot| {
                if (slot.state != .free) count += 1;
            }
            return count;
        }

        pub fn slotState(self: *Self, io: std.Io, idx: usize) SlotState {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            return self.slots[idx].state;
        }

        pub fn slotGeneration(self: *Self, io: std.Io, idx: usize) u64 {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            return self.slots[idx].generation;
        }

        fn findFreeSlotLocked(self: *Self) ?u16 {
            for (&self.slots, 0..) |*slot, idx| {
                if (slot.state == .free) return @intCast(idx);
            }
            return null;
        }

        fn findSlotByConnLocked(self: *Self, conn_id: ConnId) ?u16 {
            for (&self.slots, 0..) |*slot, idx| {
                if (slot.state != .free and slot.state != .orphaned_running and slot.conn_id == conn_id) {
                    return @intCast(idx);
                }
            }
            return null;
        }

        fn freeSlotLocked(self: *Self, slot_idx: u16) void {
            const slot = &self.slots[slot_idx];
            std.crypto.secureZero(u8, slot.head_buf[0..slot.head_len]);
            std.crypto.secureZero(u8, slot.body_buf[0..slot.body_len]);
            std.crypto.secureZero(u8, slot.resp_buf[0..slot.resp_len]);
            slot.head_len = 0;
            slot.body_len = 0;
            slot.resp_len = 0;
            slot.conn_id = 0;
            slot.generation +%= 1;
            if (slot.generation == 0) slot.generation = 1;
            slot.state = .free;
            self.stats.slots_released += 1;
        }

        fn freeSlot(self: *Self, io: std.Io, slot_idx: u16) void {
            self.mu.lockUncancelable(io);
            self.freeSlotLocked(slot_idx);
            self.mu.unlock(io);
        }

        fn releaseSlotCb(raw_ctx: *anyopaque) void {
            const ctx: *ReleaseCtx = @ptrCast(@alignCast(raw_ctx));
            const self = ctx.bridge;
            self.mu.lockUncancelable(ctx.io);
            const slot = &self.slots[ctx.slot_idx];
            if (slot.state == .responding and slot.generation == ctx.generation) {
                self.freeSlotLocked(ctx.slot_idx);
            }
            self.mu.unlock(ctx.io);
        }

        fn compactPendingLocked(self: *Self) void {
            var live: [limits.max_slots]JobTicket = undefined;
            var live_count: usize = 0;
            for (0..self.pending_count) |i| {
                const idx = (self.pending_head + i) % queue_cap;
                const ticket = self.pending_q[idx];
                const slot = &self.slots[ticket.slot_idx];
                if (slot.state == .queued and slot.generation == ticket.generation) {
                    live[live_count] = ticket;
                    live_count += 1;
                }
            }
            for (0..live_count) |i| {
                self.pending_q[i] = live[i];
            }
            self.pending_head = 0;
            self.pending_count = live_count;
        }

        fn pushPendingLocked(self: *Self, ticket: JobTicket) bool {
            if (self.pending_count >= queue_cap) {
                self.compactPendingLocked();
            }
            if (self.pending_count >= queue_cap) return false;
            const tail = (self.pending_head + self.pending_count) % queue_cap;
            self.pending_q[tail] = ticket;
            self.pending_count += 1;
            return true;
        }

        fn popPendingLocked(self: *Self) ?JobTicket {
            while (self.pending_count > 0) {
                const ticket = self.pending_q[self.pending_head];
                self.pending_head = (self.pending_head + 1) % queue_cap;
                self.pending_count -= 1;
                const slot = &self.slots[ticket.slot_idx];
                if (slot.state == .queued and slot.generation == ticket.generation) {
                    slot.state = .running;
                    return ticket;
                }
            }
            return null;
        }

        fn pushDoneLocked(self: *Self, comp: Completion) void {
            assert(self.done_count < queue_cap);
            const tail = (self.done_head + self.done_count) % queue_cap;
            self.done_q[tail] = comp;
            self.done_count += 1;
        }

        fn popDoneLocked(self: *Self) ?Completion {
            if (self.done_count == 0) return null;
            const comp = self.done_q[self.done_head];
            self.done_head = (self.done_head + 1) % queue_cap;
            self.done_count -= 1;
            return comp;
        }

        /// Non-blocking pop for deterministic tests and single-threaded stepping.
        pub fn tryPopJob(self: *Self, io: std.Io) ?JobTicket {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            if (self.stopping.load(.acquire)) return null;
            return self.popPendingLocked();
        }

        /// Blocking pop for OS worker threads; returns `null` immediately once stopped.
        pub fn waitPopJob(self: *Self, io: std.Io) ?JobTicket {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            while (true) {
                if (self.stopping.load(.acquire)) return null;
                if (self.popPendingLocked()) |ticket| return ticket;
                self.work_cond.waitUncancelable(io, &self.mu);
            }
        }

        /// Executes the configured worker handler for `ticket` and publishes its
        /// completion back to the reactor. Workers never touch `StreamPump` or slot lifecycles.
        pub fn runJob(self: *Self, io: std.Io, ticket: JobTicket) void {
            const slot = &self.slots[ticket.slot_idx];
            const view = RequestView{
                .head = slot.head_buf[0..slot.head_len],
                .parsed = slot.parsed,
                .body = slot.body_buf[0..slot.body_len],
                .peer_addr = slot.peer_addr,
                .enqueued_ns = slot.enqueued_ns,
                .deadline_ns = slot.deadline_ns,
            };
            var written = self.worker_handler_fn(self.app_ctx, &view, &slot.resp_buf);
            if (written == 0 or written > slot.resp_buf.len) {
                @memcpy(slot.resp_buf[0..wire_500_internal.len], wire_500_internal);
                written = wire_500_internal.len;
            }
            self.completeJob(io, ticket, @intCast(written));
        }

        /// Publishes a completed job's formatted response length back to the reactor.
        pub fn completeJob(self: *Self, io: std.Io, ticket: JobTicket, resp_len: u32) void {
            assert(resp_len <= limits.max_resp_bytes);
            self.mu.lockUncancelable(io);
            self.pushDoneLocked(.{
                .slot_idx = ticket.slot_idx,
                .generation = ticket.generation,
                .resp_len = resp_len,
            });
            self.mu.unlock(io);
        }

        fn enqueueSlot(self: *Self, io: std.Io, slot_idx: u16, now_ns: i64) void {
            self.mu.lockUncancelable(io);
            const slot = &self.slots[slot_idx];
            slot.enqueued_ns = now_ns;
            slot.deadline_ns = now_ns +| self.cfg.queue_timeout_ns;
            slot.state = .queued;
            const pushed = self.pushPendingLocked(.{
                .slot_idx = slot_idx,
                .generation = slot.generation,
            });
            assert(pushed);
            self.work_cond.signal(io);
            self.mu.unlock(io);
        }

        fn handleRequestEvent(self: *Self, io: std.Io, pump: *PumpType, ev: stream_pump.HttpRequestEvent, now_ns: i64) void {
            const raw = pump.requestBytes(ev) orelse {
                pump.respondRaw(ev.conn_id, wire_400_bad_request) catch pump.closeConn(ev.conn_id);
                return;
            };
            const head_end = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse {
                pump.respondRaw(ev.conn_id, wire_400_bad_request) catch pump.closeConn(ev.conn_id);
                return;
            };
            const head_slice = raw[0 .. head_end + 4];
            const inline_body = raw[head_end + 4 ..];
            const parsed = http_wire.parseHttp1Head(head_slice) catch {
                pump.respondRaw(ev.conn_id, wire_400_bad_request) catch pump.closeConn(ev.conn_id);
                return;
            };

            switch (self.classify_fn(self.app_ctx, &parsed)) {
                .inline_fast => {
                    var fast_buf: [4096]u8 = undefined;
                    const wire = self.inline_handler_fn(self.app_ctx, &parsed, self.isDraining(), &fast_buf);
                    if (ev.body_streaming) pump.abortRequestBody(ev.conn_id, ev.stream_id);
                    pump.respondRaw(ev.conn_id, wire) catch pump.closeConn(ev.conn_id);
                    self.stats.inline_served += 1;
                    return;
                },
                .offload => {},
            }

            if (self.isDraining()) {
                if (ev.body_streaming) pump.abortRequestBody(ev.conn_id, ev.stream_id);
                pump.respondRaw(ev.conn_id, wire_503_draining) catch pump.closeConn(ev.conn_id);
                self.stats.rejected_draining += 1;
                return;
            }

            if (head_slice.len > limits.max_req_head_bytes) {
                if (ev.body_streaming) pump.abortRequestBody(ev.conn_id, ev.stream_id);
                pump.respondRaw(ev.conn_id, wire_413_too_large) catch pump.closeConn(ev.conn_id);
                self.stats.rejected_too_large += 1;
                return;
            }

            if (ev.content_length) |cl| {
                if (cl > limits.max_req_body_bytes) {
                    if (ev.body_streaming) pump.abortRequestBody(ev.conn_id, ev.stream_id);
                    pump.respondRaw(ev.conn_id, wire_413_too_large) catch pump.closeConn(ev.conn_id);
                    self.stats.rejected_too_large += 1;
                    return;
                }
            }
            if (!ev.body_streaming and inline_body.len > limits.max_req_body_bytes) {
                pump.respondRaw(ev.conn_id, wire_413_too_large) catch pump.closeConn(ev.conn_id);
                self.stats.rejected_too_large += 1;
                return;
            }

            // Reserve a free slot under `self.mu` before mutating slot fields.
            self.mu.lockUncancelable(io);
            const slot_idx_opt = self.findFreeSlotLocked();
            if (slot_idx_opt == null) {
                self.mu.unlock(io);
                if (ev.body_streaming) pump.abortRequestBody(ev.conn_id, ev.stream_id);
                pump.respondRaw(ev.conn_id, wire_503_overloaded) catch pump.closeConn(ev.conn_id);
                self.stats.rejected_overloaded += 1;
                return;
            }
            const slot_idx = slot_idx_opt.?;
            const slot = &self.slots[slot_idx];
            slot.state = .collecting_body;
            slot.conn_id = ev.conn_id;
            slot.peer_addr = ev.peer_addr;
            self.mu.unlock(io);

            @memcpy(slot.head_buf[0..head_slice.len], head_slice);
            slot.head_len = @intCast(head_slice.len);
            // Reparse against slot-owned head_buf so every slice inside `slot.parsed` stays valid.
            slot.parsed = http_wire.parseHttp1Head(slot.head_buf[0..slot.head_len]) catch {
                self.freeSlot(io, slot_idx);
                pump.respondRaw(ev.conn_id, wire_400_bad_request) catch pump.closeConn(ev.conn_id);
                return;
            };
            slot.body_len = 0;
            slot.resp_len = 0;
            self.stats.offload_admitted += 1;

            if (ev.body_streaming) {
                if (slot.parsed.getHeader("Expect")) |exp_val| {
                    if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, exp_val, " \t"), "100-continue")) {
                        pump.sendInterimContinue(ev.conn_id, ev.stream_id);
                    }
                }
                self.drainCollectingSlot(io, pump, slot_idx, now_ns);
            } else {
                if (inline_body.len > 0) {
                    @memcpy(slot.body_buf[0..inline_body.len], inline_body);
                    slot.body_len = @intCast(inline_body.len);
                }
                self.enqueueSlot(io, slot_idx, now_ns);
            }
        }

        fn drainCollectingSlot(self: *Self, io: std.Io, pump: *PumpType, slot_idx: u16, now_ns: i64) void {
            const slot = &self.slots[slot_idx];

            var steps: u32 = 0;
            while (steps < 64) : (steps += 1) {
                if (slot.body_len < limits.max_req_body_bytes) {
                    const dst = slot.body_buf[slot.body_len..limits.max_req_body_bytes];
                    switch (pump.readRequestBody(slot.conn_id, 0, dst)) {
                        .bytes => |n| {
                            slot.body_len += @intCast(n);
                        },
                        .would_block => return,
                        .eof => {
                            self.enqueueSlot(io, slot_idx, now_ns);
                            return;
                        },
                        .err => {
                            const cid = slot.conn_id;
                            self.freeSlot(io, slot_idx);
                            pump.respondRaw(cid, wire_400_bad_request) catch pump.closeConn(cid);
                            return;
                        },
                    }
                } else {
                    // At exact capacity: probe 1 extra byte to distinguish EOF from decoded-size overflow.
                    var overflow_probe: [1]u8 = undefined;
                    switch (pump.readRequestBody(slot.conn_id, 0, &overflow_probe)) {
                        .bytes => {
                            const cid = slot.conn_id;
                            pump.abortRequestBody(cid, 0);
                            self.freeSlot(io, slot_idx);
                            pump.respondRaw(cid, wire_413_too_large) catch pump.closeConn(cid);
                            self.stats.rejected_too_large += 1;
                            return;
                        },
                        .would_block => return,
                        .eof => {
                            self.enqueueSlot(io, slot_idx, now_ns);
                            return;
                        },
                        .err => {
                            const cid = slot.conn_id;
                            self.freeSlot(io, slot_idx);
                            pump.respondRaw(cid, wire_400_bad_request) catch pump.closeConn(cid);
                            return;
                        },
                    }
                }
            }
        }

        fn handleConnClosed(self: *Self, io: std.Io, conn_id: ConnId) void {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);

            const slot_idx = self.findSlotByConnLocked(conn_id) orelse return;
            const slot = &self.slots[slot_idx];
            switch (slot.state) {
                .free, .orphaned_running => {},
                .collecting_body, .queued => {
                    self.freeSlotLocked(slot_idx);
                },
                .running => {
                    // Worker holds a reference to slot buffers; fence via generation and wait for completion.
                    slot.conn_id = 0;
                    slot.generation +%= 1;
                    if (slot.generation == 0) slot.generation = 1;
                    slot.state = .orphaned_running;
                },
                .responding => {
                    // `respondRawOwned` invokes `releaseSlotCb` when StreamPump releases the slot.
                },
            }
        }

        fn expireQueuedJobs(self: *Self, io: std.Io, pump: *PumpType, now_ns: i64) void {
            var expired_conns: [limits.max_slots]ConnId = undefined;
            var expired_count: usize = 0;

            self.mu.lockUncancelable(io);
            for (&self.slots, 0..) |*slot, idx| {
                if (slot.state == .queued and now_ns >= slot.deadline_ns) {
                    expired_conns[expired_count] = slot.conn_id;
                    expired_count += 1;
                    self.freeSlotLocked(@intCast(idx));
                    self.stats.expired_queued += 1;
                }
            }
            self.mu.unlock(io);

            for (expired_conns[0..expired_count]) |cid| {
                pump.respondRaw(cid, wire_504_expired) catch pump.closeConn(cid);
            }
        }

        fn drainCompletions(self: *Self, io: std.Io, pump: *PumpType) void {
            var drained: usize = 0;
            while (drained < queue_cap) : (drained += 1) {
                self.mu.lockUncancelable(io);
                const comp_opt = self.popDoneLocked();
                if (comp_opt == null) {
                    self.mu.unlock(io);
                    return;
                }
                const comp = comp_opt.?;
                const slot = &self.slots[comp.slot_idx];
                if (slot.state == .orphaned_running or slot.generation != comp.generation or slot.state != .running) {
                    if (slot.state == .orphaned_running) {
                        self.freeSlotLocked(comp.slot_idx);
                    }
                    self.stats.orphaned_dropped += 1;
                    self.mu.unlock(io);
                    continue;
                }
                const cid = slot.conn_id;
                slot.resp_len = comp.resp_len;
                slot.state = .responding;
                slot.release_ctx = .{
                    .bridge = self,
                    .io = io,
                    .slot_idx = comp.slot_idx,
                    .generation = slot.generation,
                };
                self.mu.unlock(io);

                pump.respondRawOwned(
                    cid,
                    slot.resp_buf[0..slot.resp_len],
                    @ptrCast(&slot.release_ctx),
                    releaseSlotCb,
                ) catch {
                    // Connection already closed before respondRawOwned took ownership.
                    self.freeSlot(io, comp.slot_idx);
                    self.stats.orphaned_dropped += 1;
                    continue;
                };
                self.stats.offload_completed += 1;
            }
        }

        /// Runs one deterministic reactor step: drains `StreamPump` events, advances
        /// incremental request-body collection, expires timed-out queued jobs, and
        /// attaches completed worker responses via `respondRawOwned`.
        pub fn stepReactor(self: *Self, io: std.Io, pump: *PumpType, now_ns: i64) void {
            while (pump.pollEvent()) |ev| {
                switch (ev) {
                    .http_request => |req_ev| self.handleRequestEvent(io, pump, req_ev, now_ns),
                    .closed => |cl| self.handleConnClosed(io, cl.conn_id),
                    else => {},
                }
            }

            var collecting: [limits.max_slots]u16 = undefined;
            var collecting_count: usize = 0;
            self.mu.lockUncancelable(io);
            for (&self.slots, 0..) |*slot, idx| {
                if (slot.state == .collecting_body) {
                    collecting[collecting_count] = @intCast(idx);
                    collecting_count += 1;
                }
            }
            self.mu.unlock(io);

            for (collecting[0..collecting_count]) |slot_idx| {
                self.drainCollectingSlot(io, pump, slot_idx, now_ns);
            }

            self.expireQueuedJobs(io, pump, now_ns);
            self.drainCompletions(io, pump);
        }

        fn workerMain(self: *Self, io: std.Io) void {
            while (self.waitPopJob(io)) |ticket| {
                self.runJob(io, ticket);
            }
        }

        /// Runs the bounded reactor + worker pool on an already-bound `TcpListener`.
        /// Spawns `min(cfg.worker_count, limits.max_workers)` OS worker threads and
        /// joins them cleanly before returning.
        pub fn serveListener(
            self: *Self,
            io: std.Io,
            listener: *core_io.os_driver.TcpListener,
        ) !void {
            const pump = try std.heap.page_allocator.create(PumpType);
            defer std.heap.page_allocator.destroy(pump);
            try pump.initInPlace(io, .{
                .idle_timeout_ns = self.cfg.idle_timeout_ns,
                .request_timeout_ns = self.cfg.request_timeout_ns,
                .max_body_bytes = @min(limits.max_req_body_bytes, stream_pump.req_buf_bytes),
            });
            defer pump.deinit();
            pump.setStreamRequestBodies(true);

            const n_workers = std.math.clamp(self.cfg.worker_count, 1, limits.max_workers);
            var threads: [limits.max_workers]?std.Thread = @splat(null);
            var spawned: usize = 0;
            errdefer {
                self.signalStop(io);
                for (threads[0..spawned]) |maybe_t| {
                    if (maybe_t) |t| t.join();
                }
            }
            for (0..n_workers) |i| {
                threads[i] = try std.Thread.spawn(.{}, workerMain, .{ self, io });
                spawned += 1;
            }
            defer {
                self.signalStop(io);
                for (threads[0..spawned]) |maybe_t| {
                    if (maybe_t) |t| t.join();
                }
            }

            const grace_ns: i64 = @as(i64, self.cfg.drain_grace_ms) * 1_000_000;
            var drain_deadline_ns: ?i64 = null;

            while (true) {
                const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
                const served_total = self.stats.inline_served + self.stats.offload_completed;
                const hit_max = self.cfg.max_requests > 0 and served_total >= self.cfg.max_requests;
                if (hit_max) self.beginDrain();

                if (self.isDraining()) {
                    if (drain_deadline_ns == null) {
                        pump.beginDrain();
                        drain_deadline_ns = now_ns +| grace_ns;
                    }
                    if ((pump.activeCount() == 0 and self.activeSlotCount(io) == 0) or now_ns >= drain_deadline_ns.?) {
                        break;
                    }
                }

                pump.stepPoll(io, listener, self.cfg.poll_timeout_ms, now_ns);
                self.stepReactor(io, pump, now_ns);
            }
        }
    };
}

test {
    _ = @import("blocking_bridge_test.zig");
}
