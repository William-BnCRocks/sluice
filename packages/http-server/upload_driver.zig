const std = @import("std");
const core_io = @import("core_io");
const http = @import("root.zig");
const upload = http.upload;
const transport = http.stream_pump;
const Event = transport.HttpRequestEvent;
const assert = std.debug.assert;

fn now(io: std.Io) i64 {
    return @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
}

const Slot = struct {
    ev: Event,
    sink: upload.Sink,
    trace: ?@import("telemetry").TraceContext,
    start: i64,
    deadline: i64,
    ingress_deadline: ?i64 = null,
    remaining: u64,
    phase: enum { reading, awaiting_body, finishing } = .reading,
    wait: ?upload.Wait = null,
    quiet: bool = true,
    termination: enum { none, invalid_body, timeout } = .none,

    fn expires(self: *const Slot) i64 {
        return @min(self.deadline, self.ingress_deadline orelse self.deadline);
    }

    fn ready(self: *const Slot, ns: i64) bool {
        const wait = self.wait orelse return true;
        return switch (wait) {
            .until_ns => |at| ns >= at,
            .readable, .writable => !self.quiet,
        };
    }
};

/// Armed by an upload driver while it owns requests, and disarmed when its
/// last upload retires. The pump never reaches application code through it.
pub const UploadNotice = struct {
    driver: *anyopaque,
    /// Only for a local length mismatch, which the HTTP/2 session reports as a close.
    invalid_body: *const fn (driver: *anyopaque, conn_id: transport.ConnId, stream_id: i32) void,
    /// A dispatched upload request ended outside the driver's turn.
    ended: bool = false,
    slots: []?Slot = &.{},

    // Check liveness before connection teardown. A reset stream can still
    // occupy a driver slot until the next turn.
    pub fn markTimeout(self: *UploadNotice, pump: anytype, conn_id: transport.ConnId) void {
        for (self.slots) |*entry| {
            if (entry.*) |*s| {
                if (s.ev.conn_id == conn_id and s.termination == .none and pump.isRequestLive(s.ev))
                    s.termination = .timeout;
            }
        }
    }
};

// Terminal responses must be fully encoded before the sink runs again, because
// sink storage may disappear on abort or once another upload claims it. The pump
// keeps stream and file bodies, and slices past these limits, for later writes.
fn encodable(ev: Event, response: *const http.Response) bool {
    const len = switch (response.body) {
        .empty => return true,
        .stream, .file_region => return false,
        .slice => |s| s.len,
    };
    if (ev.stream_id > 0) return len <= transport.h2_resp_buf_bytes;
    if (len > 8192) return false;
    var buf: [transport.h1_resp_head_bytes]u8 = undefined;
    const head = @import("stream_pump_wire.zig").formatResponseHead(response, &buf) catch return false;
    return head.len + len <= buf.len;
}

fn respond(pump: anytype, ev: Event, response: *const http.Response, discard: bool) u16 {
    const inline_body = encodable(ev, response);
    if (!inline_body) @import("serve_wire.zig").releaseResponseBodyIfStream(response);
    if (!pump.isRequestLive(ev)) return 499;
    if (discard and ev.body_streaming) pump.abortRequestBody(ev.conn_id, ev.stream_id);
    const resp = if (inline_body) response else &http.Response{ .status = 500 };
    return pump.respondStreamWithStatus(ev.conn_id, ev.stream_id, resp) catch {
        if (pump.isRequestLive(ev)) {
            if (ev.stream_id > 0) pump.abortPushResponse(ev.conn_id, ev.stream_id) else pump.closeConn(ev.conn_id);
        }
        return 500;
    };
}

pub fn Driver(comptime capacity: usize) type {
    assert(capacity > 0);
    return struct {
        const Self = @This();
        slots: [capacity]?Slot = @splat(null),
        wakes: [capacity]transport.WakeInterest = undefined,
        active: usize = 0,
        cursor: usize = 0,
        runnable: bool = false,
        drain_deadline_ns: ?i64 = null,
        stop: ?struct {
            app: *anyopaque,
            handle_signals: bool,
            requested: *const fn (*anyopaque, bool) bool,
            grace_ns: i64,
        } = null,
        // Points into the pump only while this driver owns its notice and an upload is active.
        notice: ?*?transport.UploadNotice = null,

        pub fn initInPlace(self: *Self) void {
            @memset(&self.slots, null);
            self.active = 0;
            self.cursor = 0;
            self.drain_deadline_ns = null;
            self.stop = null;
            self.runnable = false;
            self.notice = null;
        }

        pub fn retainedBuffered(self: *const Self, pump: anytype, comptime App: type, io: std.Io, ev: Event) bool {
            if (ev.stream_id != 0 or ev.body_streaming) return false;
            const view = pump.requestView(ev) orelse return false;
            // A bodyless upload has no streaming body flag.
            return !App.wantsStream(view.head.methodToken(), view.head.path) and !self.graceExpired(now(io));
        }

        // Only latch the cutoff here. Draining the transport can close slots
        // and must wait until the listener has finished the current event.
        pub fn observeDrain(self: *Self, io: std.Io, sample: ?i64) void {
            if (self.drain_deadline_ns != null) return;
            const stop = self.stop orelse return;
            if (stop.requested(stop.app, stop.handle_signals))
                self.drain_deadline_ns = (sample orelse now(io)) +| stop.grace_ns;
        }

        pub fn prepareDispatch(self: *Self, pump: anytype, app: anytype, io: std.Io) void {
            // Resuming input in pollEvent can end requests after advance.
            if (self.active == capacity and self.takeEnded()) {
                for (&self.slots) |*entry| {
                    if (!pump.isRequestLive(entry.*.?.ev)) _ = self.canProceed(entry, pump, app, io, now(io), false);
                }
            }
            self.observeDrain(io, null);
        }

        pub fn dispatch(self: *Self, pump: anytype, app: anytype, io: std.Io, ctx: ?*anyopaque, ev: Event, scratch: []u8, timeout: i64, stopping: bool) void {
            self.prepareDispatch(pump, app, io);
            self.dispatchPrepared(pump, app, io, ctx, ev, scratch, timeout, stopping);
        }

        pub fn dispatchPrepared(self: *Self, pump: anytype, app: anytype, io: std.Io, ctx: ?*anyopaque, ev: Event, scratch: []u8, timeout: i64, stopping: bool) void {
            if (!pump.isRequestLive(ev)) return;
            const raw = pump.requestBytes(ev) orelse return;
            const start = pump.applicationRequestStartedNs(ev);
            const deadline = if (timeout > 0) start +| timeout else std.math.maxInt(i64);
            const ns = now(io);
            if (self.graceExpired(ns)) return;
            if (stopping or self.drain_deadline_ns != null) {
                _ = respond(pump, ev, &http.draining_response, true);
                return;
            }
            if (ev.body_streaming and ns >= deadline) {
                _ = respond(pump, ev, &.{ .status = 408 }, true);
                return;
            }
            var cn: [128]u8 = undefined;
            var san: [256]u8 = undefined;
            const peer = pump.extractPeerCert(ev.conn_id, &cn, &san);
            const available = self.active < capacity;
            const cert = if (peer) |*p| p else null;
            const admission = if (@hasDecl(@TypeOf(app.*), "openUploadWithDeadline") and timeout > 0)
                app.openUploadWithDeadline(raw, cert, ns, ctx, scratch, ev.content_length, available, deadline)
            else
                app.openUpload(raw, cert, ns, ctx, scratch, ev.content_length, available);
            self.observeDrain(io, null);
            // dispatchApp clears scratch itself.
            if (admission == .buffered and !ev.body_streaming and self.drain_deadline_ns == null)
                return pump.dispatchApp(@TypeOf(app.*), app, ctx, ev, scratch) catch {};
            defer std.crypto.secureZero(u8, scratch);
            switch (admission) {
                .buffered => {
                    if (self.drain_deadline_ns == null) {
                        _ = respond(pump, ev, &.{ .status = 500 }, true);
                    } else if (!self.graceExpired(now(io))) {
                        _ = respond(pump, ev, &http.draining_response, true);
                    }
                },
                .reject => |r| {
                    const status = respond(pump, ev, &r.response, true);
                    if (r.trace) |trace| app.recordUpload(trace, start, now(io), status);
                },
                .accepted => |a| {
                    assert(available);
                    for (&self.slots) |*entry| {
                        if (entry.* != null) continue;
                        entry.* = .{
                            .ev = ev,
                            .sink = a.sink,
                            .trace = a.trace,
                            .start = start,
                            .deadline = deadline,
                            .remaining = a.max_body_bytes,
                        };
                        self.active += 1;
                        if (comptime @hasField(@TypeOf(pump.*), "upload_notice")) self.arm(&pump.upload_notice);
                        if (!ev.body_streaming) return self.turn(entry, pump, app, io);
                        if (a.expect_continue or self.drain_deadline_ns != null) {
                            const at = now(io);
                            self.observeDrain(io, at);
                            if (self.graceExpired(at)) return self.cancel(entry, app, io, at);
                            if (a.expect_continue and at < deadline and pump.isRequestLive(ev))
                                pump.sendInterimContinue(ev.conn_id, ev.stream_id);
                        }
                        self.runnable = true;
                        return;
                    }
                    unreachable;
                },
            }
        }

        pub fn poll(self: *Self, pump: anytype, io: std.Io, listener: *core_io.os_driver.TcpListener, ns: i64) void {
            const wakes = &self.wakes;
            var count: usize = 0;
            var until = if (self.runnable) ns else ns +| 10 * std.time.ns_per_ms;
            if (self.drain_deadline_ns) |deadline| until = @min(until, deadline);
            for (&self.slots) |*entry| {
                if (entry.* == null) continue;
                const s = &entry.*.?;
                // The driver owns ingress idle while this request is live.
                if (!pump.touchRequestIfLive(s.ev, ns)) {
                    until = ns;
                    continue;
                }
                until = @min(until, s.expires());
                const wait = s.wait orelse continue;
                switch (wait) {
                    .until_ns => |at| until = @min(until, at),
                    .readable, .writable => |fd| {
                        s.quiet = true;
                        wakes[count] = .{ .fd = fd, .read = wait == .readable, .write = wait == .writable, .quiet = &s.quiet };
                        count += 1;
                    },
                }
            }
            const ms = @divTrunc(@max(0, until -| ns) + std.time.ns_per_ms - 1, std.time.ns_per_ms);
            _ = pump.stepPollWithWake(io, listener, @intCast(ms), ns, capacity, wakes[0..count]);
        }

        pub fn advance(self: *Self, pump: anytype, app: anytype, io: std.Io) void {
            self.runnable = false;
            // Every turn below rechecks liveness.
            _ = self.takeEnded();
            for (0..capacity) |offset| {
                const entry = &self.slots[(self.cursor + offset) % capacity];
                if (entry.* == null) continue;
                self.turn(entry, pump, app, io);
            }
            self.cursor = (self.cursor + 1) % capacity;
        }

        // Without its own notice, the driver assumes any parked request may have ended.
        fn takeEnded(self: *Self) bool {
            const armed = self.notice orelse return true;
            const notice = if (armed.*) |*live| live else return true;
            defer notice.ended = false;
            return notice.ended;
        }

        fn arm(self: *Self, notice: *?transport.UploadNotice) void {
            if (self.notice != null or notice.* != null) return;
            notice.* = .{ .driver = self, .invalid_body = markInvalidBody, .ended = self.active > 1, .slots = &self.slots };
            self.notice = notice;
        }

        // The HTTP/2 session can discard the stream and reuse its storage before the next driver turn.
        fn markInvalidBody(driver: *anyopaque, conn_id: transport.ConnId, stream_id: i32) void {
            const self: *Self = @ptrCast(@alignCast(driver));
            for (&self.slots) |*entry| {
                if (entry.*) |*s| {
                    if (s.ev.conn_id != conn_id or s.ev.stream_id != stream_id) continue;
                    if (s.termination == .none) s.termination = .invalid_body;
                    return;
                }
            }
        }

        fn graceExpired(self: *const Self, ns: i64) bool {
            const deadline = self.drain_deadline_ns orelse return false;
            return ns >= deadline;
        }

        fn canProceed(self: *Self, entry: *?Slot, pump: anytype, app: anytype, io: std.Io, ns: i64, granted: bool) bool {
            self.observeDrain(io, ns);
            const s = &entry.*.?;
            const live = pump.isRequestLive(s.ev);
            const timed_out = ns >= s.expires();
            const expired = self.graceExpired(ns);
            if (live and !timed_out and !expired) return true;

            if (granted) {
                s.sink.return_grant(s.sink.context, 0);
                self.observeDrain(io, null);
            }
            if (expired) {
                self.cancel(entry, app, io, ns);
            } else if (timed_out and !live) {
                self.retire(entry, app, io, .timeout, 408);
            } else if (timed_out) {
                self.fail(entry, pump, app, io, .timeout, .{ .status = 408 });
            } else {
                self.retire(entry, app, io, .disconnected, 499);
            }
            return false;
        }

        fn turn(self: *Self, entry: *?Slot, pump: anytype, app: anytype, io: std.Io) void {
            const s = &entry.*.?;
            const ev = s.ev;
            const sink = s.sink;
            var budget: usize = 32 * 1024;
            for (0..8) |_| {
                const ns = now(io);
                if (!self.canProceed(entry, pump, app, io, ns, false)) return;
                switch (s.phase) {
                    .reading => {},
                    .awaiting_body => {
                        if (!pump.requestBodyReady(ev)) return;
                        s.phase = .reading;
                    },
                    .finishing => {
                        if (!s.ready(ns)) return;
                        s.wait = null;
                        const check = sink.poll_finish orelse return self.fail(entry, pump, app, io, .destination, .{ .status = 500 });
                        return self.complete(entry, pump, app, io, check(sink.context));
                    },
                }
                if (budget == 0) break;
                var consumed = false;
                const framing: ?transport.RequestBodyRead = if (!ev.body_streaming)
                    .eof
                else if (@hasDecl(@TypeOf(pump.*), "advanceRequestFramingWithProgress"))
                    pump.advanceRequestFramingWithProgress(ev, &consumed)
                else if (@hasDecl(@TypeOf(pump.*), "advanceRequestFraming"))
                    pump.advanceRequestFraming(ev)
                else
                    null;
                if (consumed) s.ingress_deadline = null;
                // A framing stall cannot start ingress idle until the woken sink offers space.
                const retry_reserve = s.wait != null and (framing == null or framing.? == .would_block);
                if (retry_reserve and !s.ready(ns)) return;
                s.wait = null;
                var probe: [1]u8 = undefined;
                const limit: usize = @intCast(@min(budget, s.remaining));
                const read = if (framing != null and !retry_reserve)
                    framing.?
                else if (limit == 0)
                    pump.readRequestBody(ev.conn_id, ev.stream_id, &probe)
                else switch (sink.reserve(sink.context, limit)) {
                    .wait => |wait| return self.park(entry, pump, app, io, wait),
                    .failed => |resp| return self.fail(entry, pump, app, io, .destination, resp),
                    .granted => |grant| blk: {
                        if (!self.canProceed(entry, pump, app, io, now(io), true)) return;
                        if (grant.len == 0) {
                            sink.return_grant(sink.context, 0);
                            return self.fail(entry, pump, app, io, .destination, .{ .status = 500 });
                        }
                        // A sink may lend a larger buffer. Only the requested prefix is writable.
                        const result = framing orelse pump.readRequestBody(ev.conn_id, ev.stream_id, grant[0..@min(limit, grant.len)]);
                        sink.return_grant(sink.context, if (result == .bytes) result.bytes else 0);
                        self.observeDrain(io, null);
                        break :blk result;
                    },
                };
                switch (read) {
                    .bytes => |n| {
                        if (limit == 0) return self.fail(entry, pump, app, io, .too_large, .{ .status = 413 });
                        assert(n > 0 and n <= limit);
                        s.ingress_deadline = null;
                        budget -= n;
                        s.remaining -= n;
                    },
                    .would_block => {
                        if (s.ingress_deadline == null) s.ingress_deadline = now(io) +| pump.cfg.idle_timeout_ns;
                        s.phase = .awaiting_body;
                        return;
                    },
                    .err => {
                        if (!pump.isRequestLive(ev)) return self.retire(entry, app, io, .disconnected, 499);
                        return self.fail(entry, pump, app, io, .invalid_body, .{ .status = 400 });
                    },
                    .eof => {
                        if (!self.canProceed(entry, pump, app, io, now(io), false)) return;
                        s.ingress_deadline = null;
                        s.phase = .finishing;
                        return self.complete(entry, pump, app, io, sink.finish(sink.context));
                    },
                }
            }
            self.runnable = true;
        }

        fn park(self: *Self, entry: *?Slot, pump: anytype, app: anytype, io: std.Io, wait: upload.Wait) void {
            self.observeDrain(io, null);
            if (self.drain_deadline_ns != null) {
                const ns = now(io);
                if (self.graceExpired(ns)) return self.cancel(entry, app, io, ns);
            }
            const s = &entry.*.?;
            const valid = switch (wait) {
                .until_ns => true,
                .readable, .writable => |fd| core_io.poller.isValid(fd),
            };
            if (!valid or (s.phase == .finishing and s.sink.poll_finish == null))
                return self.fail(entry, pump, app, io, .destination, .{ .status = 500 });
            s.ingress_deadline = null;
            s.wait = wait;
            s.quiet = true;
        }

        fn complete(self: *Self, entry: *?Slot, pump: anytype, app: anytype, io: std.Io, result: upload.Completion) void {
            switch (result) {
                .wait => |wait| self.park(entry, pump, app, io, wait),
                .failed => |resp| self.fail(entry, pump, app, io, .destination, resp),
                .done => |resp| {
                    self.observeDrain(io, null);
                    self.retire(entry, app, io, null, respond(pump, entry.*.?.ev, &resp, false));
                },
            }
        }

        fn fail(self: *Self, entry: *?Slot, pump: anytype, app: anytype, io: std.Io, reason: upload.AbortReason, response: http.Response) void {
            self.observeDrain(io, null);
            const s = &entry.*.?;
            const status = respond(pump, s.ev, &response, s.phase != .finishing);
            self.retire(entry, app, io, reason, status);
        }

        fn retire(self: *Self, entry: *?Slot, app: anytype, io: std.Io, reason: ?upload.AbortReason, status: u16) void {
            const s = entry.*.?;
            assert(self.active > 0 and self.active <= capacity);
            assert(reason != null or s.phase == .finishing);
            entry.* = null;
            self.active -= 1;
            if (self.active == 0) {
                if (self.notice) |notice| notice.* = null;
                self.notice = null;
            }
            const cause: ?upload.AbortReason, const code: u16 = switch (s.termination) {
                .none => .{ reason, status },
                .invalid_body => .{ .invalid_body, 400 },
                .timeout => .{ .timeout, 408 },
            };
            // A completed sink has already released its state, even if
            // encoding the response also ended the transport request.
            if (reason != null) s.sink.abort(s.sink.context, cause.?);
            const end = now(io);
            self.observeDrain(io, end);
            app.recordUpload(s.trace, s.start, end, code);
            self.observeDrain(io, null);
        }

        fn cancel(self: *Self, entry: *?Slot, app: anytype, io: std.Io, ns: i64) void {
            const expiry = entry.*.?.expires();
            if (self.drain_deadline_ns) |deadline| {
                if (expiry < deadline and ns >= expiry) return self.retire(entry, app, io, .timeout, 408);
            }
            self.retire(entry, app, io, .draining, 503);
        }

        pub fn cancelAll(self: *Self, app: anytype, io: std.Io) void {
            for (&self.slots) |*entry| {
                if (entry.* != null) self.cancel(entry, app, io, now(io));
            }
        }
    };
}
