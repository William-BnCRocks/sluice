//! tls_stream_pump: Nonblocking full-duplex TLS-terminating TCP pump for
//! non-HTTP protocols. Each session completes the TLS handshake with its
//! client, dials one fixed origin without waiting for client application data,
//! then forwards bytes verbatim in both directions (including server-first
//! greetings) through fixed per-session buffers. All sockets are owned and
//! driven through `core_io`; nothing is allocated per event.

const std = @import("std");
const assert = std.debug.assert;
const build_options = @import("build_options");
const core_io = @import("core_io");
const http_server = @import("http_server");

const poller = core_io.poller;
const nb_connect = core_io.nb_connect;
const tls_filter = http_server.tls_filter;
const SocketHandle = poller.SocketHandle;
const ConnState = tls_filter.Tls13BioFilter.ConnState;

pub const Context = tls_filter.Tls13BioFilter.Context;

/// Plaintext bytes buffered from client to origin per session.
pub const up_buf_bytes: usize = 16 * 1024;
/// TLS records buffered toward the client per session (beyond the BIO pair).
pub const down_buf_bytes: usize = 16 * 1024;
/// Largest plaintext sealed into one TLS record.
pub const record_plain_bytes_max: usize = 16 * 1024;
/// Ciphertext headroom reserved per sealed record (matches `ConnState.tryWriteRecord`).
const record_overhead_bytes: usize = 256;
/// Transfer rounds per session per `step`; work left over keeps the next poll non-blocking.
pub const rounds_per_step_max: u8 = 4;
/// TLS reads per transfer round.
const decrypt_reads_max: u8 = 8;
/// New connections accepted per `step`.
pub const accepts_per_step_max: usize = 16;
/// Pause after descriptor or buffer exhaustion before accepting again.
pub const accept_backoff_ms: u32 = 100;

const ns_per_ms: i64 = std.time.ns_per_ms;

pub const Timeouts = struct {
    handshake_ms: u32 = 10000,
    connect_ms: u32 = 1000,
    idle_ms: u32 = 300000,
    /// After queued writes drain, wait for peer close_notify or, when
    /// discarding the response, for origin EOF.
    shutdown_ms: u32 = 10000,
};

/// Saturating counts for one listener generation. Each accepted socket has
/// exactly one terminal outcome once drained. Accept backoffs count attempts
/// that produced no socket. After a verified client close_notify, client
/// and TLS failures replace completion only if the origin drains cleanly.
pub const Stats = struct {
    accepted: u64 = 0,
    completed: u64 = 0,
    tls_failures: u64 = 0,
    client_errors: u64 = 0,
    origin_errors: u64 = 0,
    connect_failures: u64 = 0,
    handshake_timeouts: u64 = 0,
    connect_timeouts: u64 = 0,
    idle_timeouts: u64 = 0,
    shutdown_timeouts: u64 = 0,
    forced_drain: u64 = 0,
    accept_backoffs: u64 = 0,
};

/// The caller supplies the sample used for calculating the poll deadline.
/// Replay fixes all samples after the wait at `after_ns`.
pub const StepTime = struct {
    before_ns: i64,
    after_ns: ?i64 = null,
    drain_deadline_ns: ?i64 = null,

    fn sample(self: StepTime, io: std.Io) i64 {
        return self.after_ns orelse @intCast(std.Io.Clock.awake.now(io).nanoseconds);
    }
};

/// Each active round shares one sample for progress and deadline checks.
/// The poll wake time is only for expiring existing deadlines.
const BatchTime = struct {
    io: std.Io,
    step: StepTime,
    timeouts: Timeouts,

    fn checkedSample(self: *const BatchTime) error{DrainDue}!i64 {
        const now_ns = self.step.sample(self.io);
        if (self.step.drain_deadline_ns) |stop| {
            if (now_ns >= stop) return error.DrainDue;
        }
        return now_ns;
    }
};

pub const StepError = error{ListenerInvalid};

const SessionError = error{ ClientFailed, OriginFailed, TlsFailed, ConnectFailed };

/// Poll errors supersede a pending alert retry. After client release, retain
/// only the outcome to charge if the origin finishes cleanly.
const ClientIo = enum(u8) { normal, poll_error, retry_close, client_failed, tls_failed };

const Phase = enum(u8) {
    free,
    /// TLS handshake with the client; bounded by `handshake_ms` from accept.
    handshake,
    /// Origin dial in progress; bounded by `connect_ms` from dial start.
    connecting,
    /// Forwarding is bounded by `idle_ms`. Only a quiet half-close also
    /// observes `shutdown_ms`.
    open,
};

const Deadline = struct {
    ns: i64,
    kind: enum { handshake, connect, idle, shutdown },
};

const Session = struct {
    phase: Phase,
    tls: ConnState,
    client: SocketHandle,
    origin: SocketHandle,
    phase_start_ns: i64,
    last_activity_ns: i64,
    shutdown_start_ns: i64,

    // Readiness for the current step.
    wake: bool,
    again: bool,
    client_want_rd: bool,
    client_rd: bool,
    origin_want_rd: bool,
    origin_rd: bool,
    origin_wr: bool,
    origin_err: bool,
    // Persistent direction state.
    client_wr_blocked: bool,
    origin_wr_blocked: bool,
    client_tcp_eof: bool,
    /// A verified close_notify. Only TLS 1.2 client-first ends output early.
    client_close: enum(u8) { none, received, tls12_first },
    client_io: ClientIo,
    origin_wr_shut: bool,
    origin_eof: bool,

    up_off: usize,
    up_len: usize,
    down_off: usize,
    down_len: usize,
    up: [up_buf_bytes]u8,
    down: [down_buf_bytes]u8,

    fn reset(self: *Session) void {
        self.phase = .free;
        self.tls = .{};
        self.client = poller.invalid_socket;
        self.origin = poller.invalid_socket;
        self.phase_start_ns = 0;
        self.last_activity_ns = 0;
        self.shutdown_start_ns = 0;
        self.wake = false;
        self.again = false;
        self.client_want_rd = false;
        self.client_rd = false;
        self.origin_want_rd = false;
        self.origin_rd = false;
        self.origin_wr = false;
        self.origin_err = false;
        self.client_wr_blocked = false;
        self.origin_wr_blocked = false;
        self.client_tcp_eof = false;
        self.client_close = .none;
        self.client_io = .normal;
        self.origin_wr_shut = false;
        self.origin_eof = false;
        self.up_off = 0;
        self.up_len = 0;
        self.down_off = 0;
        self.down_len = 0;
    }

    fn deadline(self: *const Session, t: Timeouts) Deadline {
        return switch (self.phase) {
            .free => unreachable,
            .handshake => .{ .ns = self.phase_start_ns +| msToNs(t.handshake_ms), .kind = .handshake },
            .connecting => .{ .ns = self.phase_start_ns +| msToNs(t.connect_ms), .kind = .connect },
            .open => blk: {
                const idle = self.last_activity_ns +| msToNs(t.idle_ms);
                if (self.responseEnded() and !self.upPending() and !self.downPending()) {
                    const shutdown = self.shutdown_start_ns +| msToNs(t.shutdown_ms);
                    if (shutdown < idle) break :blk .{ .ns = shutdown, .kind = .shutdown };
                }
                break :blk .{ .ns = idle, .kind = .idle };
            },
        };
    }

    fn downPending(self: *const Session) bool {
        return poller.isValid(self.client) and (self.down_off < self.down_len or self.tls.pendingRawBytes() > 0);
    }

    fn upPending(self: *const Session) bool {
        return self.up_off < self.up_len;
    }

    /// TLS 1.2 ends output at a client-first close. TLS 1.3 can still
    /// deliver the response unless client I/O has failed.
    fn discardResponse(self: *const Session) bool {
        return self.client_close == .tls12_first or !poller.isValid(self.client);
    }

    /// Discards need only scratch space. Otherwise reserve room to seal the
    /// entire read without risking a WANT_* replay.
    fn originReadRoom(self: *const Session) usize {
        if (self.discardResponse()) return record_plain_bytes_max;
        const used = self.tls.pendingRawBytes() + record_overhead_bytes;
        if (used >= tls_filter.bio_buf_bytes) return 0;
        return @min(tls_filter.bio_buf_bytes - used, record_plain_bytes_max);
    }

    fn clientWantRead(self: *const Session) bool {
        return !self.discardResponse() and !self.client_tcp_eof and self.tls.availableFeedBytes() > 0;
    }

    fn originWantRead(self: *const Session) bool {
        return self.phase == .open and !self.origin_eof and self.originReadRoom() > 0;
    }

    fn originWantWrite(self: *const Session) bool {
        return switch (self.phase) {
            .connecting => true,
            .open => self.upPending(),
            else => false,
        };
    }

    /// Origin EOF and write shutdown, with client output delivered or retired.
    fn finished(self: *const Session) bool {
        return self.origin_eof and self.origin_wr_shut and !self.downPending();
    }

    fn compactUp(self: *Session) void {
        if (self.up_off == self.up_len) {
            self.up_off = 0;
            self.up_len = 0;
        } else if (self.up_len == self.up.len and self.up_off > 0) {
            const n = self.up_len - self.up_off;
            std.mem.copyForwards(u8, self.up[0..n], self.up[self.up_off..self.up_len]);
            self.up_off = 0;
            self.up_len = n;
        }
    }

    /// BIO pair -> plaintext toward origin. `.failed` is a broken or truncated
    /// client stream; `.eof` is a verified close_notify.
    fn decrypt(self: *Session, now_ns: i64) SessionError!bool {
        if (comptime !build_options.enable_tls) return error.TlsFailed;
        if (self.client_close != .none) return false;
        var moved = false;
        var reads: u8 = 0;
        while (reads < decrypt_reads_max) : (reads += 1) {
            self.compactUp();
            if (self.up_len == self.up.len) break;
            switch (self.tls.pipe.readPlain(self.up[self.up_len..])) {
                .bytes => |n| {
                    if (n == 0) break;
                    self.up_len += n;
                    moved = true;
                },
                .eof => {
                    self.client_close = .received;
                    if (!self.origin_eof and self.tls.mustAnswerCloseNotify()) {
                        self.client_close = .tls12_first;
                        self.client_want_rd = false;
                        self.client_rd = false;
                        self.shutdown_start_ns = now_ns;
                    }
                    // Origin-first may already have queued our alert. Check
                    // it once the peer close is verified, in either order.
                    if (self.responseEnded()) self.answerCloseNotify(now_ns);
                    return true;
                },
                .want_read, .want_write => break,
                .failed => return error.TlsFailed,
            }
        }
        return moved;
    }

    fn responseEnded(self: *const Session) bool {
        return self.origin_eof or self.discardResponse();
    }

    /// Retry only after making room in the BIO. Without queued ciphertext
    /// there is no write progress that could unblock a WANT_WRITE.
    fn answerCloseNotify(self: *Session, now_ns: i64) void {
        switch (self.tls.shutdownChecked()) {
            .sent => self.client_io = .normal,
            .want_write => {
                if (self.tls.pendingRawBytes() == 0) return self.releaseClient(.tls_failed, now_ns);
                self.client_io = .retry_close;
            },
            .failed => self.releaseClient(.tls_failed, now_ns),
        }
    }

    /// Abort unverified uploads. After verification, retiring the client
    /// counts as progress and the origin can still fail or time out.
    fn clientFailed(self: *Session, err: error{ ClientFailed, TlsFailed }, now_ns: i64) SessionError!bool {
        if (self.client_close == .none) return err;
        self.releaseClient(switch (err) {
            error.ClientFailed => .client_failed,
            error.TlsFailed => .tls_failed,
        }, now_ns);
        return true;
    }

    /// The upload is already verified. Drop both ciphertext queues and any
    /// stale readiness, leaving origin delivery, FIN and discard independent.
    fn releaseClient(self: *Session, outcome: ClientIo, now_ns: i64) void {
        assert(self.client_close != .none and poller.isValid(self.client));
        poller.closeSocket(self.client);
        self.client = poller.invalid_socket;
        self.client_rd = false;
        self.client_want_rd = false;
        self.client_wr_blocked = false;
        self.client_io = outcome;
        self.down_off = 0;
        self.down_len = 0;
        self.tls.deinit();
        // Dropping pending output can start the quiet wait. Idle still
        // runs from the last activity, and queued upload defers shutdown.
        self.shutdown_start_ns = now_ns;
    }

    // Only delivered bytes restart the shutdown wait.
    fn wroteBytes(self: *Session, now_ns: i64) void {
        self.last_activity_ns = now_ns;
        if (self.responseEnded()) self.shutdown_start_ns = now_ns;
    }

    fn sendOrigin(self: *Session, now_ns: i64) SessionError!bool {
        var moved = false;
        if (self.upPending() and !self.origin_wr_blocked) {
            switch (poller.sendNonBlocking(self.origin, self.up[self.up_off..self.up_len])) {
                .bytes => |n| {
                    self.up_off += n;
                    self.wroteBytes(now_ns);
                    moved = true;
                },
                .would_block => self.origin_wr_blocked = true,
                .err => return error.OriginFailed,
            }
            if (self.up_off == self.up_len) {
                self.up_off = 0;
                self.up_len = 0;
            }
        }
        if (self.client_close != .none and !self.upPending() and !self.origin_wr_shut) {
            if (!poller.shutdownWriteChecked(self.origin)) return error.OriginFailed;
            self.origin_wr_shut = true;
            // The client may have been released while still connecting.
            if (self.discardResponse()) self.shutdown_start_ns = now_ns;
            moved = true;
        }
        return moved;
    }

    /// BIO pair -> `down` -> client socket.
    fn sendClient(self: *Session, now_ns: i64) SessionError!bool {
        if (!poller.isValid(self.client)) return false;
        var moved = false;
        if (self.down_off == self.down_len and self.tls.pendingRawBytes() > 0) {
            self.down_off = 0;
            self.down_len = self.tls.drainRaw(&self.down);
            if (self.down_len == 0) return self.clientFailed(error.TlsFailed, now_ns);
            moved = true;
            if (self.client_io == .retry_close) {
                self.answerCloseNotify(now_ns);
                if (!poller.isValid(self.client)) return true;
            }
        }
        if (self.down_off < self.down_len and !self.client_wr_blocked) {
            switch (poller.sendNonBlocking(self.client, self.down[self.down_off..self.down_len])) {
                .bytes => |n| {
                    self.down_off += n;
                    self.wroteBytes(now_ns);
                    moved = true;
                },
                .would_block => self.client_wr_blocked = true,
                .err => return self.clientFailed(error.ClientFailed, now_ns),
            }
        }
        if (self.client_close == .tls12_first and !self.downPending()) self.releaseClient(.normal, now_ns);
        return moved;
    }

    /// Hands any queued records (such as a fatal alert) to the kernel once, without waiting.
    fn flushBestEffort(self: *Session) void {
        if (self.down_off == self.down_len) {
            self.down_off = 0;
            self.down_len = self.tls.drainRaw(&self.down);
        }
        if (self.down_off < self.down_len and !self.client_wr_blocked) {
            _ = poller.sendNonBlocking(self.client, self.down[self.down_off..self.down_len]);
        }
    }

    fn dial(self: *Session, upstream: std.Io.net.IpAddress, now_ns: i64) SessionError!void {
        switch (nb_connect.startConnectNonBlocking(upstream)) {
            .connected => |sock| {
                self.origin = sock;
                self.openOrigin(now_ns);
            },
            .in_progress => |sock| {
                self.origin = sock;
                self.phase = .connecting;
                self.phase_start_ns = now_ns;
            },
            .err => return error.ConnectFailed,
        }
    }

    fn openOrigin(self: *Session, now_ns: i64) void {
        self.phase = .open;
        self.last_activity_ns = now_ns;
        self.origin_rd = false;
        self.origin_wr_blocked = false;
    }
};

fn msToNs(ms: u32) i64 {
    return @as(i64, ms) * ns_per_ms;
}

fn nsToWaitMs(ns: i64) i64 {
    if (ns <= 0) return 0;
    return @divFloor(ns + ns_per_ms - 1, ns_per_ms);
}

/// Fixed-capacity pump. Each session holds at most one client and one
/// origin socket. Single-thread owned; not movable after `initInPlace`.
pub fn Pump(comptime capacity: usize) type {
    comptime {
        assert(capacity > 0 and capacity * 2 + 1 <= poller.max_fds_cap);
    }

    return struct {
        const Self = @This();
        const PollSet = poller.Poller(capacity * 2 + 1);
        const listener_token: usize = capacity * 2;

        sessions: [capacity]Session,
        active: usize,
        totals: Stats,
        accept_resume_ns: ?i64,
        poll: PollSet,
        scratch: [record_plain_bytes_max]u8,

        pub fn initInPlace(self: *Self) void {
            for (&self.sessions) |*s| s.reset();
            self.active = 0;
            self.totals = .{};
            self.accept_resume_ns = null;
            self.poll = .{};
        }

        /// Closes every live session (both sockets and TLS state).
        pub fn deinit(self: *Self) void {
            self.forceDrain();
        }

        /// The owner can still inspect final counts before destroying the listener.
        pub fn forceDrain(self: *Self) void {
            self.totals.forced_drain +|= self.active;
            for (&self.sessions) |*s| {
                if (s.phase != .free) self.closeSession(s);
            }
            std.crypto.secureZero(u8, &self.scratch);
            assert(self.active == 0);
        }

        pub fn activeCount(self: *const Self) usize {
            return self.active;
        }

        pub fn stats(self: *const Self) Stats {
            return self.totals;
        }

        /// Expires sessions past their deadline, waits up to
        /// `wait_ms` (negative waits until readiness or the nearest deadline),
        /// moves bounded work for every ready session, then accepts from
        /// `listener` when non-null and a slot is free. Per-session failures
        /// close only that session; `error.ListenerInvalid` reports a broken
        /// listener after existing sessions were serviced.
        pub fn step(
            self: *Self,
            io: std.Io,
            listener: ?*core_io.os_driver.TcpListener,
            ctx: *Context,
            upstream: std.Io.net.IpAddress,
            timeouts: Timeouts,
            time: StepTime,
            wait_ms: i32,
        ) StepError!void {
            const now_ns = time.before_ns;
            if (time.drain_deadline_ns) |stop| {
                assert(listener == null);
                if (now_ns >= stop) return self.forceDrain();
            }
            self.expire(timeouts, now_ns);
            if (time.drain_deadline_ns != null and self.active == 0) return;
            if (self.accept_resume_ns) |resume_ns| {
                if (now_ns >= resume_ns) self.accept_resume_ns = null;
            }
            const accepting = listener != null and self.active < capacity and self.accept_resume_ns == null;

            self.poll.clear();
            if (accepting) _ = self.poll.add(listener.?.handle(), listener_token, true, false);
            for (&self.sessions, 0..) |*s, i| {
                if (s.phase == .free) continue;
                self.register(s, i);
            }

            const timeout = self.waitBudget(timeouts, time, wait_ms);
            var ready: usize = 0;
            if (self.poll.len == 0) {
                if (timeout > 0) io.sleep(std.Io.Duration.fromMilliseconds(timeout), .awake) catch {};
            } else {
                ready = self.poll.wait(timeout);
            }

            // Even a zero-budget poll can cross a deadline. Drain wins over readiness.
            const batch: BatchTime = .{ .io = io, .step = time, .timeouts = timeouts };
            const ready_ns = batch.checkedSample() catch return self.forceDrain();
            if (ready_ns > now_ns) self.expire(timeouts, ready_ns);
            var listener_ready = false;
            if (ready > 0) {
                for (0..self.poll.len) |idx| {
                    const ev = self.poll.entry(idx);
                    if (!ev.readable and !ev.writable and !ev.err) continue;
                    if (ev.token == listener_token) {
                        listener_ready = true;
                        continue;
                    }
                    const s = &self.sessions[ev.token / 2];
                    if (s.phase == .free) continue;
                    s.wake = true;
                    if (ev.token % 2 == 0) {
                        s.client_rd = ev.readable and s.client_want_rd;
                        // Readable without read interest is a hangup: let the pending write surface it.
                        if (ev.writable or (ev.readable and !s.client_want_rd)) s.client_wr_blocked = false;
                        if (ev.err) s.client_io = .poll_error;
                    } else {
                        s.origin_rd = ev.readable and s.origin_want_rd;
                        s.origin_wr = ev.writable;
                        if (ev.writable or (ev.readable and !s.origin_want_rd)) s.origin_wr_blocked = false;
                        s.origin_err = ev.err;
                    }
                }
            }

            for (&self.sessions) |*s| {
                if (s.phase == .free or !s.wake) continue;
                self.service(s, upstream, &batch) catch return self.forceDrain();
            }

            // The last service can cross the drain deadline while other slots sleep.
            if (time.drain_deadline_ns != null and self.active != 0) {
                _ = batch.checkedSample() catch return self.forceDrain();
            }
            if (listener_ready and accepting) try self.acceptReady(listener.?, ctx, &batch);
        }

        fn register(self: *Self, s: *Session, index: usize) void {
            s.wake = s.again;
            s.again = false;
            s.client_rd = false;
            s.origin_rd = false;
            s.origin_wr = false;
            s.origin_err = false;

            s.client_want_rd = s.clientWantRead();
            const client_want_wr = s.downPending();
            if (s.client_want_rd or client_want_wr) {
                _ = self.poll.add(s.client, index * 2, s.client_want_rd, client_want_wr);
            }
            if (s.phase == .connecting or s.phase == .open) {
                s.origin_want_rd = s.originWantRead();
                const origin_want_wr = s.originWantWrite();
                if (s.origin_want_rd or origin_want_wr) {
                    _ = self.poll.add(s.origin, index * 2 + 1, s.origin_want_rd, origin_want_wr);
                }
            } else {
                s.origin_want_rd = false;
            }
        }

        fn waitBudget(self: *const Self, timeouts: Timeouts, time: StepTime, wait_ms: i32) i32 {
            const now_ns = time.before_ns;
            var budget: i64 = if (wait_ms < 0) std.math.maxInt(i64) else wait_ms;
            if (time.drain_deadline_ns) |stop| budget = @min(budget, nsToWaitMs(stop - now_ns));
            for (&self.sessions) |*s| {
                if (s.phase == .free) continue;
                // Sessions that hit the round limit continue without waiting.
                if (s.wake) budget = 0;
                budget = @min(budget, nsToWaitMs(s.deadline(timeouts).ns - now_ns));
            }
            if (self.accept_resume_ns) |resume_ns| budget = @min(budget, nsToWaitMs(resume_ns - now_ns));
            if (budget == std.math.maxInt(i64)) return -1;
            return @intCast(@min(budget, std.math.maxInt(i32)));
        }

        fn expire(self: *Self, timeouts: Timeouts, now_ns: i64) void {
            for (&self.sessions) |*s| {
                if (s.phase == .free) continue;
                _ = self.expireSession(s, timeouts, now_ns);
            }
        }

        fn expireSession(self: *Self, s: *Session, timeouts: Timeouts, now_ns: i64) bool {
            const limit = s.deadline(timeouts);
            if (now_ns < limit.ns) return false;
            switch (limit.kind) {
                .handshake => self.totals.handshake_timeouts +|= 1,
                .connect => self.totals.connect_timeouts +|= 1,
                .idle => self.totals.idle_timeouts +|= 1,
                .shutdown => self.totals.shutdown_timeouts +|= 1,
            }
            self.closeSession(s);
            return true;
        }

        /// Drain wins ties. A null sample means the session was already closed.
        fn sessionSample(self: *Self, s: *Session, batch: *const BatchTime) error{DrainDue}!?i64 {
            const now_ns = try batch.checkedSample();
            if (self.expireSession(s, batch.timeouts, now_ns)) return null;
            return now_ns;
        }

        fn service(self: *Self, s: *Session, upstream: std.Io.net.IpAddress, batch: *const BatchTime) error{DrainDue}!void {
            const done = self.drive(s, upstream, batch) catch |err| {
                switch (err) {
                    error.DrainDue => return error.DrainDue,
                    error.TlsFailed => {
                        self.totals.tls_failures +|= 1;
                        s.flushBestEffort();
                    },
                    error.ClientFailed => self.totals.client_errors +|= 1,
                    error.OriginFailed => self.totals.origin_errors +|= 1,
                    error.ConnectFailed => self.totals.connect_failures +|= 1,
                }
                self.closeSession(s);
                return;
            };
            if (done) {
                switch (s.client_io) {
                    .normal => self.totals.completed +|= 1,
                    .client_failed => self.totals.client_errors +|= 1,
                    .tls_failed => self.totals.tls_failures +|= 1,
                    .poll_error, .retry_close => unreachable,
                }
                self.closeSession(s);
            }
        }

        /// Moves bounded work for one session. Returns true once both directions completed.
        fn drive(self: *Self, s: *Session, upstream: std.Io.net.IpAddress, batch: *const BatchTime) (SessionError || error{DrainDue})!bool {
            var now_ns = try self.sessionSample(s, batch) orelse return false;
            if (s.client_io == .poll_error) _ = try s.clientFailed(error.ClientFailed, now_ns);
            if (s.phase == .connecting) {
                if (s.origin_wr or s.origin_err) switch (nb_connect.pollConnectNonBlocking(s.origin)) {
                    .connected => s.openOrigin(now_ns),
                    .in_progress => {},
                    .err => return error.ConnectFailed,
                };
            } else if (s.origin_err) return error.OriginFailed;

            var round: u8 = 0;
            while (round < rounds_per_step_max) : (round += 1) {
                if (round != 0) now_ns = try self.sessionSample(s, batch) orelse return false;
                var moved = try self.readClient(s, now_ns);
                if (s.phase == .handshake) {
                    switch (s.tls.stepHandshake()) {
                        .ready => {
                            // Handshaking can cross a deadline. Keep the
                            // dial sample for all subsequent work in this round.
                            now_ns = try self.sessionSample(s, batch) orelse return false;
                            try s.dial(upstream, now_ns);
                            moved = true;
                        },
                        .want_io => if (s.client_tcp_eof) return error.ClientFailed,
                        .err => return error.TlsFailed,
                    }
                }
                if (s.phase != .handshake) {
                    if (try s.decrypt(now_ns)) moved = true;
                }
                if (s.phase == .open) {
                    if (try s.sendOrigin(now_ns)) moved = true;
                    if (try self.readOrigin(s, now_ns)) moved = true;
                }
                if (try s.sendClient(now_ns)) moved = true;
                if (s.finished()) return true;
                if (!moved) break;
            } else {
                s.again = true;
            }
            return false;
        }

        /// Client socket -> BIO pair, never more than the pair accepts at once.
        fn readClient(self: *Self, s: *Session, now_ns: i64) SessionError!bool {
            if (comptime !build_options.enable_tls) return error.TlsFailed;
            if (!s.client_rd or s.client_tcp_eof) return false;
            const room = s.tls.availableFeedBytes();
            if (room == 0) return false;
            const buf = self.scratch[0..@min(room, self.scratch.len)];
            switch (poller.recvNonBlocking(s.client, buf)) {
                .bytes => |n| {
                    if (s.tls.feedRaw(buf[0..n]) != n) return s.clientFailed(error.TlsFailed, now_ns);
                    // No input after close_notify can advance the upload.
                    if (s.client_close == .none) s.last_activity_ns = now_ns;
                    return true;
                },
                .would_block => {
                    s.client_rd = false;
                    return false;
                },
                .eof => {
                    s.client_tcp_eof = true;
                    s.client_rd = false;
                    s.tls.pipe.eofCiphertext();
                    return true;
                },
                .err => return s.clientFailed(error.ClientFailed, now_ns),
            }
        }

        /// Read at most one record per round. If delivery has ended, drain
        /// without sealing or refreshing deadlines. Closing with unread data
        /// could reset the origin while the upload is still in flight.
        fn readOrigin(self: *Self, s: *Session, now_ns: i64) SessionError!bool {
            if (!s.origin_rd or s.origin_eof) return false;
            const room = s.originReadRoom();
            if (room == 0) return false;
            const buf = self.scratch[0..room];
            const discard = s.discardResponse();
            switch (poller.recvNonBlocking(s.origin, buf)) {
                .bytes => |n| {
                    if (discard) return true;
                    const sealed = s.tls.tryWriteRecord(buf[0..n]) catch false;
                    if (!sealed) return s.clientFailed(error.TlsFailed, now_ns);
                    s.last_activity_ns = now_ns;
                    return true;
                },
                .would_block => {
                    s.origin_rd = false;
                    return false;
                },
                .eof => {
                    s.origin_rd = false;
                    s.origin_eof = true;
                    if (discard) return true;
                    s.shutdown_start_ns = now_ns;
                    if (s.client_close == .none) {
                        s.tls.shutdown();
                    } else {
                        s.answerCloseNotify(now_ns);
                    }
                    return true;
                },
                .err => return error.OriginFailed,
            }
        }

        fn acceptReady(self: *Self, listener: *core_io.os_driver.TcpListener, ctx: *Context, batch: *const BatchTime) StepError!void {
            var accepted: usize = 0;
            while (accepted < accepts_per_step_max and self.active < capacity) : (accepted += 1) {
                switch (poller.acceptPeerNonBlocking(listener.handle())) {
                    .accepted => |peer| self.openSession(peer.handle, ctx, batch.step.sample(batch.io)),
                    .would_block => return,
                    .err => |kind| switch (kind) {
                        .resource_exhausted => {
                            self.totals.accept_backoffs +|= 1;
                            self.accept_resume_ns = batch.step.sample(batch.io) +| msToNs(accept_backoff_ms);
                            return;
                        },
                        .listener_invalid => return error.ListenerInvalid,
                    },
                }
            }
        }

        fn openSession(self: *Self, client: SocketHandle, ctx: *Context, now_ns: i64) void {
            self.totals.accepted +|= 1;
            if (!poller.restoreStreamDefaults(client)) {
                self.totals.client_errors +|= 1;
                poller.closeSocket(client);
                return;
            }
            const s = for (&self.sessions) |*slot| {
                if (slot.phase == .free) break slot;
            } else unreachable; // acceptReady checks capacity before every accept.
            const tls = ConnState.init(ctx) catch {
                self.totals.tls_failures +|= 1;
                poller.closeSocket(client);
                return;
            };
            s.reset();
            s.tls = tls;
            s.client = client;
            s.phase = .handshake;
            s.phase_start_ns = now_ns;
            s.last_activity_ns = now_ns;
            self.active += 1;
        }

        fn closeSession(self: *Self, s: *Session) void {
            assert(s.phase != .free);
            if (poller.isValid(s.client)) {
                poller.closeSocket(s.client);
                s.tls.deinit();
            }
            if (poller.isValid(s.origin)) {
                // Only a forwarded close_notify makes EOF safe for the plaintext origin.
                if (!s.origin_wr_shut) poller.setResetOnClose(s.origin);
                nb_connect.closeNonBlockingSocket(s.origin);
            }
            std.crypto.secureZero(u8, &s.up);
            s.reset();
            self.active -= 1;
        }
    };
}

test {
    _ = @import("tls_stream_pump_test.zig");
}
