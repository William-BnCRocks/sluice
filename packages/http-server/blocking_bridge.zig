//! blocking_bridge: Bounded reactor-to-worker Ticketed Slab bridge over `HttpPump`
//! for synchronous handlers that block on external I/O (databases, object storage,
//! identity providers). Keeps `/livez` and `/readyz` inline on the reactor thread,
//! collects fixed-length and chunked request bodies incrementally up to a hard cap
//! with a total body-collection deadline, enforces queued-job expiry on the reactor
//! and worker pop path, and pins response buffers via `respondRawOwned` until
//! `StreamPump` finishes handing off the final chunk or closes the connection.
//! `RouteClass.stream` routes instead read and write bodies of any length in pieces
//! (`StreamExchange`), using the same slot memory.

const std = @import("std");
const assert = std.debug.assert;
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const http_server = @import("root.zig");
const stream_pump = @import("stream_pump.zig");
const serve = @import("serve.zig");
const bridge_stream = @import("bridge_stream.zig");

pub const ConnId = stream_pump.ConnId;
pub const StreamExchange = bridge_stream.StreamExchange;
pub const StreamResponse = bridge_stream.StreamResponse;
pub const StreamError = bridge_stream.StreamError;
pub const StreamHandlerFn = bridge_stream.StreamHandlerFn;

pub const BridgeLimits = struct {
    max_conns: u32 = 32,
    max_events: u32 = 64,
    max_slots: u32 = 16,
    max_workers: u32 = 4,
    /// Capacity of each slot's stored request head buffer. `HttpPump` enforces
    /// `http_wire.header_bytes_max` on raw wire headers prior to dispatch.
    max_req_head_bytes: u32 = http_wire.header_bytes_max,
    /// Largest buffered request body, and the read window of a streamed one.
    max_req_body_bytes: u32 = 128 * 1024,
    /// Largest buffered response, and the write window of a streamed one.
    max_resp_bytes: u32 = 256 * 1024,
};

pub const RouteClass = enum(u8) {
    inline_fast = 0,
    /// The worker handler gets the whole request body and returns a whole response.
    offload = 1,
    /// The handler from `setStreamHandler` reads and writes bodies of any length in pieces.
    stream = 2,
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
    stopping: *const std.atomic.Value(bool),
    /// The client wants another response on this connection and the bridge allows it.
    keep_alive: bool = false,

    /// Returns true once the bridge has been asked to stop. Blocking handlers
    /// should observe this (along with their own external I/O deadlines) so
    /// worker threads exit within `drain_grace_ms`.
    pub fn isStopping(self: *const RequestView) bool {
        return self.stopping.load(.acquire);
    }

    /// Formats a complete response that keeps the connection open when `keep_alive` allows
    /// it, without a body for HEAD. Returns its length, or `0` if `out_buf` is too small.
    pub fn formatResponse(self: *const RequestView, out_buf: []u8, status: u16, content_type: []const u8, body: []const u8) usize {
        const len = formatWireResponseKeepAlive(out_buf, self.keep_alive, status, content_type, body);
        return if (len > 0 and self.parsed.method == .HEAD) len - body.len else len;
    }
};

pub const BridgeConfig = struct {
    /// Maximum wall-clock time a job may wait in the worker queue before the
    /// reactor expires it with `504 Gateway Timeout`.
    queue_timeout_ns: i64 = 5 * std.time.ns_per_s,
    /// Number of worker threads spawned by `serveListener` (clamped to `max_workers`).
    worker_count: u32 = 4,
    /// Graceful drain window for the reactor loop on shutdown. Note: `serveListener`
    /// joins all worker threads before returning, so blocking handlers must set
    /// their own external I/O deadlines or poll `req.isStopping()` to bound exit.
    drain_grace_ms: u32 = 5_000,
    /// Stop after serving this many requests (`0` = unlimited).
    max_requests: u32 = 0,
    /// Poll timeout per reactor tick in milliseconds.
    poll_timeout_ms: i32 = 5,
    /// Idle connection timeout for the underlying `HttpPump`.
    idle_timeout_ns: i64 = 10 * std.time.ns_per_s,
    /// Total request-head and streamed request-body collection deadline.
    request_timeout_ns: i64 = 30 * std.time.ns_per_s,
    /// Serve further requests on a connection when the client asks for it and the response
    /// allows it: `Connection` must not say `close`, and `Content-Length` must match the body.
    keep_alive: bool = true,
    /// Longest streamed request body. The rest of a longer one is refused with 413.
    max_stream_body_bytes: u64 = 64 * 1024 * 1024,
    /// Total time for a streamed exchange, from its request head to its last response byte
    /// (`0` = unlimited). `idle_timeout_ns` still ends one whose connection stays silent.
    stream_timeout_ns: i64 = 10 * std.time.ns_per_min,
};

pub const BridgeStats = struct {
    inline_served: u64 = 0,
    offload_admitted: u64 = 0,
    offload_completed: u64 = 0,
    rejected_overloaded: u64 = 0,
    rejected_draining: u64 = 0,
    rejected_too_large: u64 = 0,
    expired_body: u64 = 0,
    expired_queued: u64 = 0,
    expired_stream: u64 = 0,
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

/// Like `formatWireResponse` for a connection that stays open when `keep_alive` is set. Pass
/// `RequestView.keep_alive`, or `parsed.wantsKeepAlive()` from an inline handler.
pub fn formatWireResponseKeepAlive(
    out_buf: []u8,
    keep_alive: bool,
    status: u16,
    content_type: []const u8,
    body: []const u8,
) usize {
    const no_body = http_wire.isBodylessStatus(status);
    if (no_body and body.len > 0) return 0;
    const head = http_wire.encodeHttp1ResponseHead(.{
        .status = status,
        .framing = if (no_body) .none else .{ .content_length = body.len },
        .keep_alive = keep_alive,
        .headers = &.{.{ .name = "Content-Type", .value = content_type }},
    }, out_buf) catch return 0;
    if (body.len > out_buf.len - head.len) return 0;
    @memcpy(out_buf[head.len..][0..body.len], body);
    return head.len + body.len;
}

/// Whether another response may follow `wire` on the connection: its head says so and it
/// is exactly as long as its framing. An HTTP/1.0 client needs an explicit `keep-alive`.
fn permitsKeepAlive(wire: []const u8, parsed: *const http_wire.ParsedRequest) bool {
    const resp = http_wire.parseHttp1ResponseHead(wire) catch return false;
    if (resp.status < 200) return false;
    const minor = @min(resp.http_minor, parsed.minor_version);
    if (!http_wire.connectionPersists(minor, resp.headers[0..resp.header_count])) return false;
    const no_body = parsed.method == .HEAD or http_wire.isBodylessStatus(resp.status);
    const body_len = if (no_body) 0 else resp.content_length orelse return false;
    return wire.len - resp.body_offset == body_len;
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

const wire_408_timeout =
    "HTTP/1.1 408 Request Timeout\r\n" ++
    "Content-Type: text/plain\r\n" ++
    "Content-Length: 15\r\n" ++
    "Connection: close\r\n\r\n" ++
    "request timeout";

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

fn wireForMethod(method: ?http_wire.Method, raw_wire: []const u8) []const u8 {
    if (method != .HEAD) return raw_wire;
    const head_end = std.mem.indexOf(u8, raw_wire, "\r\n\r\n") orelse return raw_wire;
    return raw_wire[0 .. head_end + 4];
}

fn respondWireForMethod(pump: anytype, conn_id: ConnId, method: ?http_wire.Method, raw_wire: []const u8) void {
    pump.respondRaw(conn_id, wireForMethod(method, raw_wire)) catch pump.closeConn(conn_id);
}

fn expectsContinue(parsed: *const http_wire.ParsedRequest) bool {
    const value = parsed.getHeader("Expect") orelse return false;
    return std.ascii.eqlIgnoreCase(std.mem.trim(u8, value, " \t"), "100-continue");
}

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
            method: http_wire.Method = .GET,
            peer_addr: core_io.Address = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 },
            enqueued_ns: i64 = 0,
            deadline_ns: i64 = 0,
            head_len: u32 = 0,
            body_len: u32 = 0,
            resp_len: u32 = 0,
            parsed: http_wire.ParsedRequest = undefined,
            release_ctx: ReleaseCtx = undefined,
            streaming: bool = false,
            channel: bridge_stream.Channel = .{},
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
        stream_handler_fn: ?StreamHandlerFn = null,
        /// A streamed exchange is in progress, so the reactor must not sleep for long.
        streaming: bool = false,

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
            self.stream_handler_fn = null;
            self.streaming = false;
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
                slot.method = .GET;
                slot.head_len = 0;
                slot.body_len = 0;
                slot.resp_len = 0;
                slot.streaming = false;
                slot.channel = .{};
                @memset(&slot.head_buf, 0);
                @memset(&slot.body_buf, 0);
                @memset(&slot.resp_buf, 0);
            }
        }

        /// Sets the handler for `RouteClass.stream`. Call after `initInPlace` and before serving.
        pub fn setStreamHandler(self: *Self, handler: StreamHandlerFn) void {
            self.stream_handler_fn = handler;
        }

        pub fn beginDrain(self: *Self) void {
            self.draining.store(true, .release);
        }

        pub fn isDraining(self: *const Self) bool {
            return self.draining.load(.acquire);
        }

        pub fn signalStop(self: *Self, io: std.Io) void {
            self.mu.lockUncancelable(io);
            self.draining.store(true, .release);
            self.stopping.store(true, .release);
            self.pending_head = 0;
            self.pending_count = 0;
            self.work_cond.broadcast(io);
            for (&self.slots) |*slot| {
                if (slot.streaming) slot.channel.changed.broadcast(io);
            }
            self.mu.unlock(io);
        }

        fn resetLifecycleState(self: *Self, io: std.Io, clear_flags: bool) void {
            self.mu.lockUncancelable(io);
            if (clear_flags) {
                self.draining.store(false, .release);
                self.stopping.store(false, .release);
            }
            self.pending_head = 0;
            self.pending_count = 0;
            self.done_head = 0;
            self.done_count = 0;
            for (&self.slots, 0..) |*slot, idx| {
                if (slot.state != .free) {
                    if (slot.state == .running or slot.state == .orphaned_running) {
                        slot.resp_len = limits.max_resp_bytes;
                    }
                    self.freeSlotLocked(@intCast(idx));
                }
            }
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
            if (slot.streaming) {
                slot.body_len = @intCast(slot.channel.body.high);
                slot.resp_len = @intCast(slot.channel.resp.high);
                slot.streaming = false;
                slot.channel = .{};
            }
            const head_n = @min(slot.head_len, limits.max_req_head_bytes);
            const body_n = @min(slot.body_len, limits.max_req_body_bytes);
            const resp_n = @min(slot.resp_len, limits.max_resp_bytes);
            std.crypto.secureZero(u8, slot.head_buf[0..head_n]);
            std.crypto.secureZero(u8, slot.body_buf[0..body_n]);
            std.crypto.secureZero(u8, slot.resp_buf[0..resp_n]);
            slot.head_len = 0;
            slot.body_len = 0;
            slot.resp_len = 0;
            slot.conn_id = 0;
            slot.method = .GET;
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
                if (ticket.slot_idx >= limits.max_slots) continue;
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

        fn popPendingLocked(self: *Self, now_ns: i64) ?JobTicket {
            while (self.pending_count > 0) {
                const ticket = self.pending_q[self.pending_head];
                self.pending_head = (self.pending_head + 1) % queue_cap;
                self.pending_count -= 1;
                if (ticket.slot_idx >= limits.max_slots) continue;
                const slot = &self.slots[ticket.slot_idx];
                if (slot.state == .queued and slot.generation == ticket.generation) {
                    if (now_ns >= slot.deadline_ns) {
                        // Leave slot `.queued` so `expireQueuedJobs` returns 504 and frees it.
                        continue;
                    }
                    slot.state = .running;
                    return ticket;
                }
            }
            return null;
        }

        fn pushDoneLocked(self: *Self, comp: Completion) void {
            if (self.done_count >= queue_cap) return;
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
        /// Pass the same `now_ns` clock used by `stepReactor` so expired queued
        /// jobs are skipped and left for `expireQueuedJobs` to return `504`.
        pub fn tryPopJob(self: *Self, io: std.Io, now_ns: i64) ?JobTicket {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            if (self.stopping.load(.acquire)) return null;
            return self.popPendingLocked(now_ns);
        }

        /// Blocking pop for OS worker threads; returns `null` immediately once stopped.
        pub fn waitPopJob(self: *Self, io: std.Io) ?JobTicket {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            while (true) {
                if (self.stopping.load(.acquire)) return null;
                const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
                if (self.popPendingLocked(now_ns)) |ticket| return ticket;
                self.work_cond.waitUncancelable(io, &self.mu);
            }
        }

        /// Executes the configured worker handler for `ticket` and publishes its
        /// completion back to the reactor. Workers never touch `StreamPump` or slot lifecycles.
        pub fn runJob(self: *Self, io: std.Io, ticket: JobTicket) void {
            if (ticket.slot_idx >= limits.max_slots) return;
            const slot = &self.slots[ticket.slot_idx];
            if (slot.streaming) {
                var exchange = StreamExchange{
                    .head = slot.head_buf[0..slot.head_len],
                    .parsed = &slot.parsed,
                    .peer_addr = slot.peer_addr,
                    .io = io,
                    .mu = &self.mu,
                    .channel = &slot.channel,
                    .stopping = &self.stopping,
                };
                const succeeded = if (self.stream_handler_fn.?(self.app_ctx, &exchange)) |_| true else |_| false;
                exchange.end(succeeded);
                return self.completeJob(io, ticket, 0);
            }
            const view = RequestView{
                .head = slot.head_buf[0..slot.head_len],
                .parsed = slot.parsed,
                .body = slot.body_buf[0..slot.body_len],
                .peer_addr = slot.peer_addr,
                .enqueued_ns = slot.enqueued_ns,
                .deadline_ns = slot.deadline_ns,
                .stopping = &self.stopping,
                .keep_alive = self.cfg.keep_alive and !self.isDraining() and slot.parsed.wantsKeepAlive(),
            };
            var written = self.worker_handler_fn(self.app_ctx, &view, &slot.resp_buf);
            if (written == 0 or written > slot.resp_buf.len) {
                @memcpy(slot.resp_buf[0..wire_500_internal.len], wire_500_internal);
                written = wire_500_internal.len;
            }
            self.completeJob(io, ticket, @intCast(written));
        }

        /// Publishes a completed job's formatted response length back to the reactor.
        /// Validates `ticket` and `resp_len` unconditionally (including in ReleaseFast).
        pub fn completeJob(self: *Self, io: std.Io, ticket: JobTicket, resp_len: u32) void {
            if (ticket.slot_idx >= limits.max_slots) return;
            self.mu.lockUncancelable(io);
            const slot = &self.slots[ticket.slot_idx];
            if ((slot.state == .running or slot.state == .orphaned_running) and slot.generation == ticket.generation) {
                self.pushDoneLocked(.{
                    .slot_idx = ticket.slot_idx,
                    .generation = ticket.generation,
                    .resp_len = resp_len,
                });
            }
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
                respondWireForMethod(pump, ev.conn_id, null, wire_400_bad_request);
                return;
            };
            const head_end = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse {
                respondWireForMethod(pump, ev.conn_id, null, wire_400_bad_request);
                return;
            };
            const head_slice = raw[0 .. head_end + 4];
            const inline_body = raw[head_end + 4 ..];
            const parsed = http_wire.parseHttp1Head(head_slice) catch {
                respondWireForMethod(pump, ev.conn_id, null, wire_400_bad_request);
                return;
            };

            const route = self.classify_fn(self.app_ctx, &parsed);
            switch (route) {
                .inline_fast => {
                    var fast_buf: [4096]u8 = undefined;
                    const wire = self.inline_handler_fn(self.app_ctx, &parsed, self.isDraining(), &fast_buf);
                    if (ev.body_streaming) pump.abortRequestBody(ev.conn_id, ev.stream_id);
                    if (wire.len == 0 or wire.len > stream_pump.tx_buf_bytes) {
                        respondWireForMethod(pump, ev.conn_id, parsed.method, wire_500_internal);
                        return;
                    }
                    const reply = wireForMethod(parsed.method, wire);
                    if (pump.canKeepAliveHttp1(ev.conn_id) and permitsKeepAlive(reply, &parsed)) {
                        pump.respondRawKeepAlive(ev.conn_id, reply) catch pump.closeConn(ev.conn_id);
                    } else {
                        respondWireForMethod(pump, ev.conn_id, parsed.method, reply);
                    }
                    self.stats.inline_served += 1;
                    return;
                },
                .offload => {},
                .stream => if (self.stream_handler_fn == null) {
                    if (ev.body_streaming) pump.abortRequestBody(ev.conn_id, ev.stream_id);
                    respondWireForMethod(pump, ev.conn_id, parsed.method, wire_500_internal);
                    return;
                },
            }

            if (self.isDraining()) {
                if (ev.body_streaming) pump.abortRequestBody(ev.conn_id, ev.stream_id);
                respondWireForMethod(pump, ev.conn_id, parsed.method, wire_503_draining);
                self.stats.rejected_draining += 1;
                return;
            }

            if (head_slice.len > limits.max_req_head_bytes) {
                if (ev.body_streaming) pump.abortRequestBody(ev.conn_id, ev.stream_id);
                respondWireForMethod(pump, ev.conn_id, parsed.method, wire_413_too_large);
                self.stats.rejected_too_large += 1;
                return;
            }

            const max_body: u64 = if (route == .stream) self.cfg.max_stream_body_bytes else limits.max_req_body_bytes;
            if (ev.content_length) |cl| {
                if (cl > max_body) {
                    if (ev.body_streaming) pump.abortRequestBody(ev.conn_id, ev.stream_id);
                    respondWireForMethod(pump, ev.conn_id, parsed.method, wire_413_too_large);
                    self.stats.rejected_too_large += 1;
                    return;
                }
            }
            if (!ev.body_streaming and inline_body.len > @min(max_body, limits.max_req_body_bytes)) {
                respondWireForMethod(pump, ev.conn_id, parsed.method, wire_413_too_large);
                self.stats.rejected_too_large += 1;
                return;
            }

            var body_deadline_ns: i64 = 0;
            if (route != .stream and ev.body_streaming and self.cfg.request_timeout_ns > 0) {
                body_deadline_ns = pump.applicationRequestStartedNs(ev) +| self.cfg.request_timeout_ns;
                if (now_ns >= body_deadline_ns) {
                    pump.abortRequestBody(ev.conn_id, ev.stream_id);
                    respondWireForMethod(pump, ev.conn_id, parsed.method, wire_408_timeout);
                    self.stats.expired_body += 1;
                    return;
                }
            }

            // Reserve a free slot under `self.mu` before mutating slot fields.
            self.mu.lockUncancelable(io);
            const slot_idx_opt = self.findFreeSlotLocked();
            if (slot_idx_opt == null) {
                self.mu.unlock(io);
                if (ev.body_streaming) pump.abortRequestBody(ev.conn_id, ev.stream_id);
                respondWireForMethod(pump, ev.conn_id, parsed.method, wire_503_overloaded);
                self.stats.rejected_overloaded += 1;
                return;
            }
            const slot_idx = slot_idx_opt.?;
            const slot = &self.slots[slot_idx];
            slot.state = .collecting_body;
            slot.conn_id = ev.conn_id;
            slot.method = parsed.method;
            slot.peer_addr = ev.peer_addr;
            slot.deadline_ns = body_deadline_ns;
            self.mu.unlock(io);

            @memcpy(slot.head_buf[0..head_slice.len], head_slice);
            slot.head_len = @intCast(head_slice.len);
            // Reparse against slot-owned head_buf so every slice inside `slot.parsed` stays valid.
            slot.parsed = http_wire.parseHttp1Head(slot.head_buf[0..slot.head_len]) catch {
                self.freeSlot(io, slot_idx);
                respondWireForMethod(pump, ev.conn_id, parsed.method, wire_400_bad_request);
                return;
            };
            slot.body_len = 0;
            slot.resp_len = 0;
            self.stats.offload_admitted += 1;

            if (route == .stream) {
                slot.channel = .{
                    .body = .{ .buf = &slot.body_buf },
                    .resp = .{ .buf = &slot.resp_buf },
                    .keep_alive = self.cfg.keep_alive and slot.parsed.wantsKeepAlive(),
                    .continue_pending = ev.body_streaming and expectsContinue(&slot.parsed),
                    .deadline_ns = if (self.cfg.stream_timeout_ns > 0) now_ns +| self.cfg.stream_timeout_ns else std.math.maxInt(i64),
                };
                if (!ev.body_streaming) {
                    @memcpy(slot.body_buf[0..inline_body.len], inline_body);
                    slot.channel.body.commit(inline_body.len);
                    slot.channel.body_state = .complete;
                }
                slot.streaming = true;
                self.enqueueSlot(io, slot_idx, now_ns);
                return;
            }

            if (ev.body_streaming) {
                if (expectsContinue(&slot.parsed)) pump.sendInterimContinue(ev.conn_id, ev.stream_id);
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
                            const method = slot.method;
                            self.freeSlot(io, slot_idx);
                            respondWireForMethod(pump, cid, method, wire_400_bad_request);
                            return;
                        },
                    }
                } else {
                    // At exact capacity: probe 1 extra byte to distinguish EOF from decoded-size overflow.
                    var overflow_probe: [1]u8 = undefined;
                    switch (pump.readRequestBody(slot.conn_id, 0, &overflow_probe)) {
                        .bytes => {
                            const cid = slot.conn_id;
                            const method = slot.method;
                            pump.abortRequestBody(cid, 0);
                            self.freeSlot(io, slot_idx);
                            respondWireForMethod(pump, cid, method, wire_413_too_large);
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
                            const method = slot.method;
                            self.freeSlot(io, slot_idx);
                            respondWireForMethod(pump, cid, method, wire_400_bad_request);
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
            if (slot.streaming) return self.detachStreamLocked(io, slot_idx);
            switch (slot.state) {
                .free, .orphaned_running => {},
                .collecting_body, .queued => {
                    self.freeSlotLocked(slot_idx);
                },
                .running => {
                    // Worker holds a reference to slot buffers; keep generation intact so
                    // `drainCompletions` matches only this in-flight worker before freeing
                    // and bumping generation, while `.orphaned_running` blocks slot reuse.
                    slot.conn_id = 0;
                    slot.state = .orphaned_running;
                },
                .responding => {
                    // `respondRawOwned` invokes `releaseSlotCb` when StreamPump releases the slot.
                },
            }
        }

        fn expireCollectingJobs(self: *Self, io: std.Io, pump: *PumpType, now_ns: i64) void {
            if (self.cfg.request_timeout_ns == 0) return;

            const Expired = struct { cid: ConnId, method: http_wire.Method };
            var expired: [limits.max_slots]Expired = undefined;
            var expired_count: usize = 0;

            self.mu.lockUncancelable(io);
            for (&self.slots, 0..) |*slot, idx| {
                if (slot.state == .collecting_body and now_ns >= slot.deadline_ns) {
                    expired[expired_count] = .{ .cid = slot.conn_id, .method = slot.method };
                    expired_count += 1;
                    self.freeSlotLocked(@intCast(idx));
                    self.stats.expired_body += 1;
                }
            }
            self.mu.unlock(io);

            for (expired[0..expired_count]) |item| {
                pump.abortRequestBody(item.cid, 0);
                respondWireForMethod(pump, item.cid, item.method, wire_408_timeout);
            }
        }

        fn expireQueuedJobs(self: *Self, io: std.Io, pump: *PumpType, now_ns: i64) void {
            const Expired = struct { cid: ConnId, method: http_wire.Method };
            var expired: [limits.max_slots]Expired = undefined;
            var expired_count: usize = 0;

            self.mu.lockUncancelable(io);
            for (&self.slots, 0..) |*slot, idx| {
                if (slot.state == .queued and now_ns >= slot.deadline_ns) {
                    expired[expired_count] = .{ .cid = slot.conn_id, .method = slot.method };
                    expired_count += 1;
                    self.freeSlotLocked(@intCast(idx));
                    self.stats.expired_queued += 1;
                }
            }
            self.mu.unlock(io);

            for (expired[0..expired_count]) |item| {
                respondWireForMethod(pump, item.cid, item.method, wire_504_expired);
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
                if (comp.slot_idx >= limits.max_slots) {
                    self.stats.orphaned_dropped += 1;
                    self.mu.unlock(io);
                    continue;
                }
                const slot = &self.slots[comp.slot_idx];
                if (slot.state == .orphaned_running) {
                    if (slot.generation == comp.generation) {
                        // Record written response span so `freeSlotLocked` calls `secureZero` over it.
                        slot.resp_len = @min(comp.resp_len, limits.max_resp_bytes);
                        self.freeSlotLocked(comp.slot_idx);
                    }
                    self.stats.orphaned_dropped += 1;
                    self.mu.unlock(io);
                    continue;
                }
                if (slot.state != .running or slot.generation != comp.generation) {
                    self.stats.orphaned_dropped += 1;
                    self.mu.unlock(io);
                    continue;
                }

                if (slot.streaming) {
                    // The worker is done with the slot. `advanceStream` sends what is left.
                    slot.state = .responding;
                    self.mu.unlock(io);
                    continue;
                }

                const cid = slot.conn_id;
                if (comp.resp_len == 0 or comp.resp_len > limits.max_resp_bytes) {
                    @memcpy(slot.resp_buf[0..wire_500_internal.len], wire_500_internal);
                    slot.resp_len = wire_500_internal.len;
                } else {
                    slot.resp_len = comp.resp_len;
                }
                slot.state = .responding;
                slot.release_ctx = .{
                    .bridge = self,
                    .io = io,
                    .slot_idx = comp.slot_idx,
                    .generation = slot.generation,
                };
                self.mu.unlock(io);

                const wire = slot.resp_buf[0..slot.resp_len];
                const release_ctx: *anyopaque = @ptrCast(&slot.release_ctx);
                const responded = if (pump.canKeepAliveHttp1(cid) and permitsKeepAlive(wire, &slot.parsed))
                    pump.respondRawOwnedKeepAlive(cid, wire, release_ctx, releaseSlotCb)
                else
                    pump.respondRawOwned(cid, wire, release_ctx, releaseSlotCb);
                responded catch {
                    // Connection already closed before respondRawOwned took ownership.
                    self.freeSlot(io, comp.slot_idx);
                    self.stats.orphaned_dropped += 1;
                    continue;
                };
                self.stats.offload_completed += 1;
            }
        }

        /// Moves bytes between one streamed exchange and its connection, and retires it once
        /// its worker has returned and the response is flushed. Reactor only.
        fn advanceStream(self: *Self, io: std.Io, pump: *PumpType, slot_idx: u16, now_ns: i64) void {
            const slot = &self.slots[slot_idx];
            const ch = &slot.channel;
            const cid = slot.conn_id;
            if (now_ns >= ch.deadline_ns) {
                if (ch.head_sent) {
                    pump.closeConn(cid);
                } else {
                    pump.abortRequestBody(cid, 0);
                    respondWireForMethod(pump, cid, slot.method, wire_408_timeout);
                }
                self.stats.expired_stream += 1;
                return self.detachStream(io, slot_idx);
            }

            self.mu.lockUncancelable(io);
            const started = ch.head != null;
            const wants_body = ch.wants_body;
            // Only `drainCompletions` enters this state, after the worker let go of the slot.
            const finished = slot.state == .responding;
            const whole = finished and ch.complete;
            self.mu.unlock(io);
            if (!started) {
                if (wants_body and ch.continue_pending) {
                    ch.continue_pending = false;
                    pump.sendInterimContinue(cid, 0);
                }
                self.receiveStreamBody(io, pump, slot);
            } else if (!ch.head_sent) {
                const head = ch.head.?;
                const raw = ch.resp.buf[0..head.len];
                const reusable = head.keep_alive and pump.canKeepAliveHttp1(cid);
                // Until the handler succeeds, the client must not get a whole response: the
                // handler may still fail, and a client may send its next request at once. So the
                // end of a response whose length is known waits for the step that finishes it.
                if (head.body_len == 0 and !whole) {
                    if (!finished) return;
                    pump.closeConn(cid);
                    self.stats.offload_completed += 1;
                    return self.freeSlot(io, slot_idx);
                }
                const begun = if (reusable)
                    pump.beginReusablePushResponseHead(cid, raw, head.chunked, head.bodyless)
                else
                    pump.beginPushResponseHead(cid, raw, head.chunked, head.bodyless);
                begun catch {
                    pump.closeConn(cid);
                    return self.detachStream(io, slot_idx);
                };
                ch.head_sent = true;
                ch.unsent = head.body_len;
                self.consumeResponse(io, ch, head.len);
            }

            while (ch.head_sent) {
                self.mu.lockUncancelable(io);
                var bytes: []const u8 = ch.resp.readable();
                self.mu.unlock(io);
                if (ch.unsent) |unsent| {
                    if (!whole) bytes = bytes[0..@min(bytes.len, unsent - 1)];
                }
                if (bytes.len == 0) break;
                const n = pump.pushResponseBytes(cid, 0, bytes) catch {
                    pump.closeConn(cid);
                    return self.detachStream(io, slot_idx);
                };
                if (n == 0) return;
                if (ch.unsent) |*unsent| unsent.* -= n;
                self.consumeResponse(io, ch, n);
            }

            if (!finished) return;
            // The slot is free from here on, so the pump enforces what is left of the time limit.
            pump.setResponseDeadline(cid, ch.deadline_ns);
            if (!ch.head_sent) {
                if (ch.body_state != .complete) pump.abortRequestBody(cid, 0);
                respondWireForMethod(pump, cid, slot.method, switch (ch.body_state) {
                    .invalid => wire_400_bad_request,
                    .too_large => wire_413_too_large,
                    .open, .complete => wire_500_internal,
                });
            } else if (ch.complete) {
                pump.finishPushResponse(cid, 0) catch pump.closeConn(cid);
            } else {
                // Not a clean end: the client must not take the response for a whole one.
                pump.closeConn(cid);
            }
            self.stats.offload_completed += 1;
            self.freeSlot(io, slot_idx);
        }

        fn consumeResponse(self: *Self, io: std.Io, ch: *bridge_stream.Channel, n: usize) void {
            self.mu.lockUncancelable(io);
            ch.resp.consume(n);
            ch.changed.broadcast(io);
            self.mu.unlock(io);
        }

        fn receiveStreamBody(self: *Self, io: std.Io, pump: *PumpType, slot: *JobSlot) void {
            const ch = &slot.channel;
            for (0..64) |_| {
                self.mu.lockUncancelable(io);
                const open = ch.body_state == .open;
                const space = ch.body.writable();
                self.mu.unlock(io);
                // A full ring leaves the rest to TCP flow control.
                if (!open or space.len == 0) return;
                const result = pump.readRequestBody(slot.conn_id, 0, space);
                if (result == .would_block) return;

                self.mu.lockUncancelable(io);
                switch (result) {
                    .bytes => |n| {
                        ch.body_received += n;
                        if (ch.body_received > self.cfg.max_stream_body_bytes) {
                            // Never committed, so `freeSlotLocked` would leave these bytes behind.
                            std.crypto.secureZero(u8, space[0..n]);
                            ch.body_state = .too_large;
                        } else {
                            ch.body.commit(n);
                            if (slot.parsed.content_length == ch.body_received) ch.body_state = .complete;
                        }
                    },
                    .eof => ch.body_state = .complete,
                    .err => ch.body_state = .invalid,
                    .would_block => unreachable,
                }
                ch.changed.broadcast(io);
                self.mu.unlock(io);
            }
        }

        /// Gives up on a stream whose connection is finished. The slot is reused only after a
        /// worker still inside the handler has returned.
        fn detachStream(self: *Self, io: std.Io, slot_idx: u16) void {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            self.detachStreamLocked(io, slot_idx);
        }

        fn detachStreamLocked(self: *Self, io: std.Io, slot_idx: u16) void {
            const slot = &self.slots[slot_idx];
            if (slot.state != .running) return self.freeSlotLocked(slot_idx);
            slot.channel.closed = true;
            slot.channel.changed.broadcast(io);
            slot.conn_id = 0;
            slot.state = .orphaned_running;
        }

        fn advanceStreams(self: *Self, io: std.Io, pump: *PumpType, now_ns: i64) void {
            var active: [limits.max_slots]u16 = undefined;
            var count: usize = 0;
            self.mu.lockUncancelable(io);
            for (&self.slots, 0..) |*slot, idx| {
                if (!slot.streaming or slot.state == .free or slot.state == .orphaned_running) continue;
                active[count] = @intCast(idx);
                count += 1;
            }
            self.mu.unlock(io);
            self.streaming = count > 0;
            for (active[0..count]) |slot_idx| self.advanceStream(io, pump, slot_idx, now_ns);
        }

        /// Runs one deterministic reactor step: drains `StreamPump` events, expires
        /// slow streamed bodies (`408`), advances incremental request-body collection,
        /// expires timed-out queued jobs (`504`), attaches completed worker
        /// responses via `respondRawOwned`, and moves the bytes of streamed exchanges.
        ///
        /// From the first step onward, the bridge owns the pump's streamed HTTP/1
        /// body deadlines after request dispatch. When polling manually, keep
        /// stepping the bridge on the same clock as `pump.tick`, even without I/O.
        pub fn stepReactor(self: *Self, io: std.Io, pump: *PumpType, now_ns: i64) void {
            pump.delegateHttp1StreamedBodyDeadline();
            while (pump.pollEvent()) |ev| {
                switch (ev) {
                    .http_request => |req_ev| self.handleRequestEvent(io, pump, req_ev, now_ns),
                    .closed => |cl| self.handleConnClosed(io, cl.conn_id),
                    else => {},
                }
            }

            self.expireCollectingJobs(io, pump, now_ns);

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
            self.advanceStreams(io, pump, now_ns);
        }

        fn workerMain(self: *Self, io: std.Io) void {
            while (self.waitPopJob(io)) |ticket| {
                self.runJob(io, ticket);
            }
        }

        /// Runs the bounded reactor + worker pool on an already-bound `TcpListener`.
        /// Spawns `min(cfg.worker_count, limits.max_workers)` OS worker threads,
        /// closes the pump before joining workers, and resets slab/queue state cleanly
        /// across runs. Returns `error.AcceptFailed` if the listener becomes invalid.
        /// Note: blocking handlers must set their own external I/O deadlines or observe
        /// `req.isStopping()` so worker joins complete within `drain_grace_ms`.
        pub fn serveListener(
            self: *Self,
            io: std.Io,
            listener: *core_io.os_driver.TcpListener,
        ) !void {
            self.resetLifecycleState(io, true);

            var threads: [limits.max_workers]?std.Thread = @splat(null);
            var spawned: usize = 0;
            // Register worker stop/join BEFORE creating `pump` so `pump.deinit()` runs
            // first and closes client connections immediately when the reactor exits.
            defer {
                self.signalStop(io);
                for (threads[0..spawned]) |maybe_t| {
                    if (maybe_t) |t| t.join();
                }
                self.resetLifecycleState(io, false);
            }

            const pump = try std.heap.page_allocator.create(PumpType);
            defer std.heap.page_allocator.destroy(pump);
            try pump.initInPlace(io, .{
                .idle_timeout_ns = self.cfg.idle_timeout_ns,
                .request_timeout_ns = self.cfg.request_timeout_ns,
                .max_body_bytes = @min(limits.max_req_body_bytes, stream_pump.req_buf_bytes),
            });
            defer pump.deinit();
            pump.setHttp1KeepAlive(self.cfg.keep_alive);
            pump.setStreamRequestBodies(true);
            pump.delegateHttp1StreamedBodyDeadline();

            const n_workers = std.math.clamp(self.cfg.worker_count, 1, limits.max_workers);
            for (0..n_workers) |i| {
                threads[i] = try std.Thread.spawn(.{}, workerMain, .{ self, io });
                spawned += 1;
            }

            const grace_ns: i64 = @as(i64, self.cfg.drain_grace_ms) * 1_000_000;
            var drain_deadline_ns: ?i64 = null;
            var accept_failed = false;

            while (true) {
                const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
                const served_total = self.stats.inline_served + self.stats.offload_completed;
                const hit_max = self.cfg.max_requests > 0 and served_total >= self.cfg.max_requests;
                if (hit_max or self.stopping.load(.acquire)) self.beginDrain();

                if (self.isDraining()) {
                    if (drain_deadline_ns == null) {
                        pump.beginDrain();
                        drain_deadline_ns = now_ns +| grace_ns;
                    }
                    if ((pump.activeCount() == 0 and self.activeSlotCount(io) == 0) or now_ns >= drain_deadline_ns.?) {
                        break;
                    }
                }

                const listener_poll = @import("stream_pump_io.zig").ListenerPoll(PumpType){ .pump = pump, .partial = null };
                // Workers cannot wake the poll, so a stream is revisited every millisecond.
                const poll_ms = if (self.streaming) @min(1, self.cfg.poll_timeout_ms) else self.cfg.poll_timeout_ms;
                _ = listener_poll.poll(io, listener, poll_ms, now_ns, 0, &.{});
                if (pump.isListenerInvalid()) {
                    accept_failed = true;
                    self.beginDrain();
                }
                // Start queue deadlines after processing the ready sockets and ticking the pump.
                const reactor_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
                self.stepReactor(io, pump, reactor_ns);
            }

            if (accept_failed) return error.AcceptFailed;
        }
    };
}

test {
    _ = @import("blocking_bridge_test.zig");
    _ = @import("bridge_stream_test.zig");
}
