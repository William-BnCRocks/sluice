//! Opt-in OTLP/HTTP JSON span push. Request completion copies a `SpanRecord`
//! into a fixed-capacity export queue; one background worker drains it in
//! batches and POSTs them to a plain-HTTP collector with bounded attempts.
//!
//! Overload behavior: the queue drops the newest span when full (counted as
//! `dropped_queue_full`). A batch that the collector keeps failing is dropped
//! after `retry_max` retries (counted as `dropped_export_failed`). Producers
//! never block and never perform network I/O.

const std = @import("std");
const telemetry = @import("root.zig");
const assert = std.debug.assert;
const SpanRecord = telemetry.SpanRecord;

/// Collector address parsed from `http://HOST[:PORT][/PATH]`.
///
/// HOST is an IPv4 literal, a bracketed IPv6 literal, or `localhost`
/// (127.0.0.1). Host names are not resolved and `https` is not supported.
/// PORT defaults to 4318 and PATH defaults to `/v1/traces`.
pub const Endpoint = struct {
    pub const default_port: u16 = 4318;
    pub const default_path = "/v1/traces";
    pub const authority_bytes_max = 64;
    pub const path_bytes_max = 256;

    address: std.Io.net.IpAddress,
    authority_buf: [authority_bytes_max]u8 = undefined,
    authority_len: u8 = 0,
    path_buf: [path_bytes_max]u8 = undefined,
    path_len: u16 = 0,

    pub fn authority(self: *const Endpoint) []const u8 {
        return self.authority_buf[0..self.authority_len];
    }

    pub fn path(self: *const Endpoint) []const u8 {
        return self.path_buf[0..self.path_len];
    }

    pub fn parse(text: []const u8) error{InvalidOtlpEndpoint}!Endpoint {
        const scheme = "http://";
        if (text.len < scheme.len or !std.ascii.eqlIgnoreCase(text[0..scheme.len], scheme)) return error.InvalidOtlpEndpoint;
        const rest = text[scheme.len..];
        const slash = std.mem.indexOfScalar(u8, rest, '/') orelse rest.len;
        const auth = rest[0..slash];
        const target = if (slash == rest.len) default_path else rest[slash..];
        if (auth.len == 0 or auth.len > authority_bytes_max) return error.InvalidOtlpEndpoint;
        if (target.len > path_bytes_max) return error.InvalidOtlpEndpoint;
        for (target) |ch| if (ch <= 0x20 or ch >= 0x7f or ch == '#') return error.InvalidOtlpEndpoint;

        var host: []const u8 = auth;
        var port_text: ?[]const u8 = null;
        if (auth[0] == '[') {
            const close = std.mem.indexOfScalar(u8, auth, ']') orelse return error.InvalidOtlpEndpoint;
            host = auth[1..close];
            const after = auth[close + 1 ..];
            if (after.len != 0) {
                if (after[0] != ':') return error.InvalidOtlpEndpoint;
                port_text = after[1..];
            }
        } else if (std.mem.indexOfScalar(u8, auth, ':')) |colon| {
            host = auth[0..colon];
            port_text = auth[colon + 1 ..];
        }
        const port = if (port_text) |p|
            std.fmt.parseInt(u16, p, 10) catch return error.InvalidOtlpEndpoint
        else
            default_port;
        if (port == 0) return error.InvalidOtlpEndpoint;

        const address: std.Io.net.IpAddress = if (std.ascii.eqlIgnoreCase(host, "localhost"))
            .{ .ip4 = .loopback(port) }
        else if (auth[0] == '[')
            std.Io.net.IpAddress.parseIp6(host, port) catch return error.InvalidOtlpEndpoint
        else
            std.Io.net.IpAddress.parseIp4(host, port) catch return error.InvalidOtlpEndpoint;

        var out: Endpoint = .{ .address = address };
        @memcpy(out.authority_buf[0..auth.len], auth);
        out.authority_len = @intCast(auth.len);
        @memcpy(out.path_buf[0..target.len], target);
        out.path_len = @intCast(target.len);
        return out;
    }
};

pub const Options = struct {
    /// `service.name` resource attribute: 1-128 visible ASCII bytes without `"` or `\`.
    service_name: []const u8 = "sluice-server",
    /// Longest wait for a partial batch after the queue becomes nonempty.
    flush_interval_ms: u32 = 1_000,
    /// Bounds connect, request write and status-line read for one POST.
    attempt_timeout_ms: u32 = 2_000,
    /// Retries per batch after the first attempt before the batch is dropped.
    retry_max: u8 = 2,
    /// Delay after a failed attempt; doubles per failure up to `backoff_max_ms`
    /// and resets after a successful delivery.
    backoff_initial_ms: u32 = 250,
    backoff_max_ms: u32 = 5_000,
    /// Longest time `shutdown` waits for a final flush before canceling the worker.
    shutdown_timeout_ms: u32 = 2_000,
};

/// Snapshot of export accounting. Every accepted span ends up in exactly one of
/// `queued`, `in_flight`, `exported` or `dropped_export_failed`.
pub const Stats = struct {
    accepted: u64 = 0,
    exported: u64 = 0,
    /// Rejected at enqueue because the queue was full or already stopped.
    dropped_queue_full: u64 = 0,
    /// Dropped after a rejected POST, exhausted retries or shutdown.
    dropped_export_failed: u64 = 0,
    failed_attempts: u64 = 0,
    queued: u32 = 0,
    in_flight: u32 = 0,
};

/// Writes Prometheus exposition lines for `stats`.
pub fn formatMetrics(stats: Stats, w: *std.Io.Writer) std.Io.Writer.Error!void {
    try w.print(
        "# TYPE sluice_otlp_export_spans_total counter\n" ++
            "sluice_otlp_export_spans_total{{outcome=\"exported\"}} {d}\n" ++
            "sluice_otlp_export_spans_total{{outcome=\"dropped_queue_full\"}} {d}\n" ++
            "sluice_otlp_export_spans_total{{outcome=\"dropped_export_failed\"}} {d}\n" ++
            "# TYPE sluice_otlp_export_failed_attempts_total counter\n" ++
            "sluice_otlp_export_failed_attempts_total {d}\n" ++
            "# TYPE sluice_otlp_export_queue_spans gauge\n" ++
            "sluice_otlp_export_queue_spans {d}\n",
        .{ stats.exported, stats.dropped_queue_full, stats.dropped_export_failed, stats.failed_attempts, stats.queued + stats.in_flight },
    );
}

const service_name_bytes_max = 128;
// Fixed JSON around the spans, excluding the service name.
const batch_frame_bytes_max = 160;
// Largest `formatOtlpJsonBatch` span object plus its separator.
const span_json_bytes_max = 304;

const Outcome = enum { delivered, rejected, retry };

fn ms(n: u32) std.Io.Timeout {
    return .{ .duration = .{ .raw = .fromMilliseconds(n), .clock = .awake } };
}

/// Fixed-capacity export queue plus the state of its single delivery worker.
/// Keep at a stable address: `run` and `offer` share it across threads.
pub fn SpanExporter(comptime queue_capacity: u32, comptime batch_max: u32) type {
    comptime {
        assert(queue_capacity > 0 and std.math.isPowerOfTwo(queue_capacity));
        assert(batch_max > 0 and batch_max <= queue_capacity);
    }

    return struct {
        const Self = @This();
        const mask: u32 = queue_capacity - 1;
        pub const body_bytes_max = batch_frame_bytes_max + service_name_bytes_max + batch_max * span_json_bytes_max;

        // Shared with producers; guarded by `lock`.
        lock: std.atomic.Value(u32) = .init(0),
        items: [queue_capacity]SpanRecord = undefined,
        head: u32 = 0,
        tail: u32 = 0,
        stopping: bool = false,
        counts: Stats = .{},
        /// Futex word bumped whenever the worker should re-examine the queue.
        wake: std.atomic.Value(u32) = .init(0),
        finished: std.Io.Event = .unset,

        // Worker-owned after `configure`.
        endpoint: Endpoint,
        options: Options,
        batch: [batch_max]SpanRecord = undefined,
        body: [body_bytes_max]u8 = undefined,
        backoff_ms: u32 = 0,

        pub fn configure(self: *Self, endpoint: Endpoint, options: Options) error{InvalidServiceName}!void {
            const name = options.service_name;
            if (name.len == 0 or name.len > service_name_bytes_max) return error.InvalidServiceName;
            for (name) |ch| if (ch <= 0x20 or ch >= 0x7f or ch == '"' or ch == '\\') return error.InvalidServiceName;
            self.* = .{ .endpoint = endpoint, .options = options };
        }

        fn acquire(self: *Self) void {
            while (self.lock.cmpxchgWeak(0, 1, .acquire, .monotonic) != null) std.atomic.spinLoopHint();
        }

        fn release(self: *Self) void {
            self.lock.store(0, .release);
        }

        fn signal(self: *Self, io: std.Io) void {
            _ = self.wake.fetchAdd(1, .release);
            io.futexWake(u32, &self.wake.raw, 1);
        }

        /// Copies `rec` into the export queue. Never blocks on the worker or the
        /// network; returns false when the span was dropped.
        pub fn offer(self: *Self, io: std.Io, rec: SpanRecord) bool {
            self.acquire();
            const depth = self.tail -% self.head;
            if (self.stopping or depth >= queue_capacity) {
                self.counts.dropped_queue_full += 1;
                self.release();
                return false;
            }
            self.items[self.tail & mask] = rec;
            self.tail +%= 1;
            self.counts.accepted += 1;
            self.release();
            // Wake only to start the flush timer or to send a full batch.
            if (depth == 0 or depth + 1 == batch_max) self.signal(io);
            return true;
        }

        pub fn stats(self: *Self) Stats {
            self.acquire();
            defer self.release();
            var out = self.counts;
            out.queued = self.tail -% self.head;
            return out;
        }

        /// Worker body. Returns after `stop` once the queue is flushed or
        /// abandoned, or when canceled; spans it still holds are counted as dropped.
        pub fn run(self: *Self, io: std.Io) void {
            defer self.finished.set(io);
            self.loop(io) catch |err| switch (err) {
                error.Canceled => {},
            };
            self.acquire();
            defer self.release();
            self.stopping = true;
            const left = (self.tail -% self.head) + self.counts.in_flight;
            self.head = self.tail;
            self.counts.in_flight = 0;
            self.counts.dropped_export_failed += left;
        }

        /// Requests a final flush and refuses further spans.
        pub fn stop(self: *Self, io: std.Io) void {
            self.acquire();
            self.stopping = true;
            self.release();
            self.signal(io);
        }

        /// Stops the worker and waits at most `shutdown_timeout_ms` for its final
        /// flush before canceling any in-flight delivery.
        pub fn shutdown(self: *Self, io: std.Io, worker: *std.Io.Future(void)) void {
            self.stop(io);
            self.finished.waitTimeout(io, ms(self.options.shutdown_timeout_ms)) catch {};
            worker.cancel(io);
        }

        fn loop(self: *Self, io: std.Io) std.Io.Cancelable!void {
            var flush_at: ?std.Io.Clock.Timestamp = null;
            while (true) {
                const seen = self.wake.load(.acquire);
                self.acquire();
                const depth = self.tail -% self.head;
                const stopping = self.stopping;
                self.release();
                if (depth == 0) {
                    if (stopping) return;
                    flush_at = null;
                    try io.futexWait(u32, &self.wake.raw, seen);
                    continue;
                }
                if (depth < batch_max and !stopping) {
                    const deadline = flush_at orelse std.Io.Clock.Timestamp.fromNow(io, ms(self.options.flush_interval_ms).duration);
                    flush_at = deadline;
                    if (deadline.durationFromNow(io).raw.nanoseconds > 0) {
                        try io.futexWaitTimeout(u32, &self.wake.raw, seen, .{ .deadline = deadline });
                        continue;
                    }
                }
                flush_at = null;
                // An unhealthy collector gets no further attempts during shutdown.
                if (stopping and self.backoff_ms != 0) return;
                try self.deliver(io, self.take());
            }
        }

        fn take(self: *Self) u32 {
            self.acquire();
            defer self.release();
            const n = @min(self.tail -% self.head, batch_max);
            for (self.batch[0..n]) |*slot| {
                slot.* = self.items[self.head & mask];
                self.head +%= 1;
            }
            self.counts.in_flight = n;
            return n;
        }

        fn settle(self: *Self, n: u32, delivered: bool) void {
            self.acquire();
            defer self.release();
            if (delivered) self.counts.exported += n else self.counts.dropped_export_failed += n;
            self.counts.in_flight = 0;
        }

        fn isStopping(self: *Self) bool {
            self.acquire();
            defer self.release();
            return self.stopping;
        }

        fn deliver(self: *Self, io: std.Io, n: u32) std.Io.Cancelable!void {
            const body = telemetry.formatOtlpJsonBatch(self.options.service_name, self.batch[0..n], &self.body) catch unreachable;
            var attempt: u32 = 0;
            while (true) : (attempt += 1) {
                if (self.backoff_ms != 0) {
                    try self.pause(io, self.backoff_ms);
                    if (self.isStopping()) return self.settle(n, false);
                }
                const outcome = try self.post(io, body);
                if (outcome == .delivered) {
                    self.backoff_ms = 0;
                    return self.settle(n, true);
                }
                self.acquire();
                self.counts.failed_attempts += 1;
                self.release();
                if (outcome == .rejected) return self.settle(n, false);
                self.backoff_ms = if (self.backoff_ms == 0)
                    self.options.backoff_initial_ms
                else
                    @min(self.backoff_ms *| 2, self.options.backoff_max_ms);
                if (attempt >= self.options.retry_max or self.isStopping()) return self.settle(n, false);
            }
        }

        /// Sleeps for `delay_ms` unless `stop` is requested first.
        fn pause(self: *Self, io: std.Io, delay_ms: u32) std.Io.Cancelable!void {
            const deadline = std.Io.Clock.Timestamp.fromNow(io, ms(delay_ms).duration);
            while (deadline.durationFromNow(io).raw.nanoseconds > 0) {
                const seen = self.wake.load(.acquire);
                if (self.isStopping()) return;
                try io.futexWaitTimeout(u32, &self.wake.raw, seen, .{ .deadline = deadline });
            }
        }

        /// One POST bounded by `attempt_timeout_ms`; the exchange runs as a
        /// separate task so a stalled connect, write or read is canceled.
        fn post(self: *Self, io: std.Io, body: []const u8) std.Io.Cancelable!Outcome {
            var done: std.Io.Event = .unset;
            var task = io.concurrent(attemptTask, .{ self, io, body, &done }) catch return .retry;
            done.waitTimeout(io, ms(self.options.attempt_timeout_ms)) catch |err| {
                _ = task.cancel(io);
                return switch (err) {
                    error.Timeout => .retry,
                    error.Canceled => error.Canceled,
                };
            };
            return task.await(io);
        }

        fn attemptTask(self: *Self, io: std.Io, body: []const u8, done: *std.Io.Event) Outcome {
            defer done.set(io);
            return exchange(io, &self.endpoint, body) catch .retry;
        }
    };
}

fn exchange(io: std.Io, endpoint: *const Endpoint, body: []const u8) !Outcome {
    const stream = try endpoint.address.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var head_buf: [512]u8 = undefined;
    const head = try std.fmt.bufPrint(
        &head_buf,
        "POST {s} HTTP/1.1\r\nHost: {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
        .{ endpoint.path(), endpoint.authority(), body.len },
    );
    var writer = stream.writer(io, &.{});
    var parts = [_][]const u8{ head, body };
    try writer.interface.writeVecAll(&parts);

    var buf: [128]u8 = undefined;
    var len: usize = 0;
    while (std.mem.indexOf(u8, buf[0..len], "\r\n") == null) {
        if (len == buf.len) return error.InvalidResponse;
        var vec = [_][]u8{buf[len..]};
        const got = try stream.read(io, &vec);
        if (got == 0) return error.InvalidResponse;
        len += got;
    }
    return classify(parseStatus(buf[0..len]) orelse return error.InvalidResponse);
}

fn parseStatus(line: []const u8) ?u16 {
    if (line.len < 12 or !std.mem.startsWith(u8, line, "HTTP/1.") or line[8] != ' ') return null;
    if (line.len > 12 and line[12] != ' ' and line[12] != '\r') return null;
    return std.fmt.parseInt(u16, line[9..12], 10) catch null;
}

fn classify(status: u16) Outcome {
    return switch (status) {
        200...299 => .delivered,
        408, 429, 500...599 => .retry,
        else => .rejected,
    };
}

test "Endpoint accepts literal collector URLs and rejects unsupported syntax" {
    const e = try Endpoint.parse("http://127.0.0.1:4318/v1/traces");
    try std.testing.expectEqualStrings("127.0.0.1:4318", e.authority());
    try std.testing.expectEqualStrings("/v1/traces", e.path());
    try std.testing.expectEqual(@as(u16, 4318), e.address.getPort());

    const d = try Endpoint.parse("HTTP://localhost");
    try std.testing.expectEqual(Endpoint.default_port, d.address.getPort());
    try std.testing.expectEqualStrings(Endpoint.default_path, d.path());
    try std.testing.expect(d.address == .ip4);

    const v6 = try Endpoint.parse("http://[::1]:9000/otlp/v1/traces");
    try std.testing.expect(v6.address == .ip6);
    try std.testing.expectEqual(@as(u16, 9000), v6.address.getPort());
    try std.testing.expectEqualStrings("[::1]:9000", v6.authority());

    for ([_][]const u8{
        "https://127.0.0.1:4318/v1/traces",
        "127.0.0.1:4318",
        "http://collector.internal:4318/v1/traces",
        "http://user@127.0.0.1/v1/traces",
        "http://127.0.0.1:0/",
        "http://127.0.0.1:65536/",
        "http://::1/v1/traces",
        "http://[::1]x/v1/traces",
        "http:///v1/traces",
        "http://127.0.0.1/v1/traces#frag",
        "http://127.0.0.1/v1 traces",
    }) |bad| {
        try std.testing.expectError(error.InvalidOtlpEndpoint, Endpoint.parse(bad));
    }
}

test "the largest span fits the reserved batch body" {
    const rec = SpanRecord{
        .trace_id = @splat(0xff),
        .span_id = @splat(0xff),
        .parent_span_id = @splat(0xff),
        .start_ns = std.math.minInt(i64),
        .duration_ns = std.math.maxInt(u64),
        .status_code = std.math.maxInt(u16),
    };
    const name: [service_name_bytes_max]u8 = @splat('s');
    var buf: [4096]u8 = undefined;
    const one = try telemetry.formatOtlpJsonBatch(&name, &.{rec}, &buf);
    const two = try telemetry.formatOtlpJsonBatch(&name, &.{ rec, rec }, &buf);
    try std.testing.expect(one.len <= batch_frame_bytes_max + name.len + span_json_bytes_max);
    try std.testing.expect(two.len - one.len <= span_json_bytes_max);
}

test "offer drops the newest span when the export queue is full" {
    const Exporter = SpanExporter(4, 2);
    const exporter = try std.testing.allocator.create(Exporter);
    defer std.testing.allocator.destroy(exporter);
    try exporter.configure(try Endpoint.parse("http://127.0.0.1:9/"), .{});
    try std.testing.expectError(error.InvalidServiceName, exporter.configure(exporter.endpoint, .{ .service_name = "a\"b" }));

    var rec = SpanRecord{ .trace_id = @splat(1), .span_id = @splat(2), .start_ns = 10, .duration_ns = 5, .status_code = 200 };
    for (0..6) |i| {
        rec.span_id[0] = @intCast(i);
        try std.testing.expectEqual(i < 4, exporter.offer(std.testing.io, rec));
    }
    const s = exporter.stats();
    try std.testing.expectEqual(@as(u64, 4), s.accepted);
    try std.testing.expectEqual(@as(u64, 2), s.dropped_queue_full);
    try std.testing.expectEqual(@as(u32, 4), s.queued);
    // The oldest accepted spans stay queued in order.
    try std.testing.expectEqual(@as(u32, 2), exporter.take());
    try std.testing.expectEqual(@as(u8, 0), exporter.batch[0].span_id[0]);
    try std.testing.expectEqual(@as(u8, 1), exporter.batch[1].span_id[0]);

    exporter.stop(std.testing.io);
    try std.testing.expect(!exporter.offer(std.testing.io, rec));
    try std.testing.expectEqual(@as(u64, 3), exporter.stats().dropped_queue_full);
}

test "parseStatus and classify map collector replies" {
    try std.testing.expectEqual(@as(?u16, 200), parseStatus("HTTP/1.1 200 OK\r\n"));
    try std.testing.expectEqual(@as(?u16, 503), parseStatus("HTTP/1.0 503\r\n"));
    try std.testing.expectEqual(@as(?u16, null), parseStatus("HTTP/2 200\r\n"));
    try std.testing.expectEqual(@as(?u16, null), parseStatus("HTTP/1.1 2000\r\n"));
    try std.testing.expectEqual(Outcome.delivered, classify(204));
    try std.testing.expectEqual(Outcome.retry, classify(429));
    try std.testing.expectEqual(Outcome.retry, classify(503));
    try std.testing.expectEqual(Outcome.rejected, classify(400));
    try std.testing.expectEqual(Outcome.rejected, classify(301));
}

/// Loopback collector for the delivery tests. `mode` is read per connection.
const Collector = struct {
    const Mode = enum(u8) { ok, stall, unavailable };

    server: std.Io.net.Server,
    mode: std.atomic.Value(Mode) = .init(.ok),
    posts: std.atomic.Value(u32) = .init(0),
    last: [8192]u8 = undefined,
    last_len: usize = 0,
    last_lock: std.Io.Mutex = .init,

    fn port(self: *const Collector) u16 {
        return self.server.socket.address.getPort();
    }

    fn serve(self: *Collector, io: std.Io) void {
        while (true) {
            const conn = self.server.accept(io) catch return;
            self.handle(io, conn) catch |err| switch (err) {
                error.Canceled => {
                    conn.close(io);
                    return;
                },
                else => {},
            };
            conn.close(io);
        }
    }

    fn handle(self: *Collector, io: std.Io, conn: std.Io.net.Stream) !void {
        switch (self.mode.load(.acquire)) {
            .unavailable => return,
            // Hold the connection open without replying until the client gives up.
            .stall => {
                var scratch: [1024]u8 = undefined;
                while (true) {
                    var vec = [_][]u8{&scratch};
                    if (try conn.read(io, &vec) == 0) return;
                }
            },
            .ok => {},
        }
        var buf: [8192]u8 = undefined;
        var len: usize = 0;
        while (true) {
            var vec = [_][]u8{buf[len..]};
            const got = try conn.read(io, &vec);
            if (got == 0) return error.EndOfStream;
            len += got;
            const end = std.mem.indexOf(u8, buf[0..len], "\r\n\r\n") orelse continue;
            const cl_at = std.mem.indexOf(u8, buf[0..end], "Content-Length: ") orelse return error.MissingLength;
            const cl_end = std.mem.indexOfScalarPos(u8, buf[0..end], cl_at, '\r') orelse end;
            const cl = try std.fmt.parseInt(usize, buf[cl_at + "Content-Length: ".len .. cl_end], 10);
            if (len >= end + 4 + cl) break;
        }
        try self.last_lock.lock(io);
        @memcpy(self.last[0..len], buf[0..len]);
        self.last_len = len;
        self.last_lock.unlock(io);
        _ = self.posts.fetchAdd(1, .release);
        var w = conn.writer(io, &.{});
        try w.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
    }
};

fn waitFor(io: std.Io, value: *std.atomic.Value(u32), want: u32) !void {
    for (0..500) |_| {
        if (value.load(.acquire) >= want) return;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    return error.Timeout;
}

fn waitStats(io: std.Io, exporter: anytype, comptime field: []const u8, want: u64) !void {
    for (0..500) |_| {
        if (@field(exporter.stats(), field) >= want) return;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    return error.Timeout;
}

test "worker POSTs OTLP batches, survives a stalled and unavailable collector, then recovers" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    const collector = try gpa.create(Collector);
    defer gpa.destroy(collector);
    const any: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    collector.* = .{ .server = try any.listen(io, .{}) };
    defer collector.server.deinit(io);
    var collector_task = try io.concurrent(Collector.serve, .{ collector, io });
    defer collector_task.cancel(io);

    const Exporter = SpanExporter(8, 4);
    const exporter = try gpa.create(Exporter);
    defer gpa.destroy(exporter);
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/v1/traces", .{collector.port()});
    try exporter.configure(try Endpoint.parse(url), .{
        .service_name = "fixture",
        .flush_interval_ms = 20,
        .attempt_timeout_ms = 150,
        .retry_max = 1,
        .backoff_initial_ms = 20,
        .backoff_max_ms = 40,
        .shutdown_timeout_ms = 300,
    });
    var worker = try io.concurrent(Exporter.run, .{ exporter, io });
    var worker_live = true;
    defer if (worker_live) exporter.shutdown(io, &worker);

    // A partial batch is sent after the flush interval with caller trace context.
    const traced = SpanRecord{
        .trace_id = .{ 0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa3, 0xce, 0x92, 0x9d, 0x0e, 0x0e, 0x47, 0x36 },
        .span_id = .{ 0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7 },
        .parent_span_id = .{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 },
        .start_ns = 1_700_000_000_000_000_000,
        .duration_ns = 1_500,
        .status_code = 201,
    };
    try std.testing.expect(exporter.offer(io, traced));
    try std.testing.expect(exporter.offer(io, .{ .trace_id = @splat(7), .span_id = @splat(8), .start_ns = 5, .duration_ns = 1, .status_code = 200 }));
    try waitFor(io, &collector.posts, 1);
    try waitStats(io, exporter, "exported", 2);
    {
        try collector.last_lock.lock(io);
        defer collector.last_lock.unlock(io);
        const req = collector.last[0..collector.last_len];
        try std.testing.expect(std.mem.startsWith(u8, req, "POST /v1/traces HTTP/1.1\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, req, "\r\nContent-Type: application/json\r\n") != null);
        const body = req[std.mem.indexOf(u8, req, "\r\n\r\n").? + 4 ..];
        const Span = struct { traceId: []const u8, spanId: []const u8, parentSpanId: ?[]const u8 = null, startTimeUnixNano: []const u8, endTimeUnixNano: []const u8 };
        const Doc = struct { resourceSpans: []const struct { scopeSpans: []const struct { spans: []const Span } } };
        var parsed = try std.json.parseFromSlice(Doc, gpa, body, .{ .ignore_unknown_fields = true });
        defer parsed.deinit();
        const spans = parsed.value.resourceSpans[0].scopeSpans[0].spans;
        try std.testing.expectEqual(@as(usize, 2), spans.len);
        try std.testing.expectEqualStrings("4bf92f3577b34da6a3ce929d0e0e4736", spans[0].traceId);
        try std.testing.expectEqualStrings("00f067aa0ba902b7", spans[0].spanId);
        try std.testing.expectEqualStrings("1122334455667788", spans[0].parentSpanId.?);
        try std.testing.expectEqualStrings("1700000000000000000", spans[0].startTimeUnixNano);
        try std.testing.expectEqualStrings("1700000000000001500", spans[0].endTimeUnixNano);
        try std.testing.expect(spans[1].parentSpanId == null);
    }

    // A stalled collector times out each attempt; the batch is dropped after one retry.
    collector.mode.store(.stall, .release);
    try std.testing.expect(exporter.offer(io, traced));
    try waitStats(io, exporter, "dropped_export_failed", 1);
    try std.testing.expectEqual(@as(u64, 2), exporter.stats().failed_attempts);

    // An unavailable collector also fails boundedly while the queue overflows.
    collector.mode.store(.unavailable, .release);
    for (0..20) |_| _ = exporter.offer(io, traced);
    try waitStats(io, exporter, "failed_attempts", 4);
    var s = exporter.stats();
    try std.testing.expect(s.dropped_queue_full >= 1);
    try std.testing.expectEqual(s.accepted, s.exported + s.dropped_export_failed + s.queued + s.in_flight);

    // Delivery resumes after recovery.
    collector.mode.store(.ok, .release);
    const posts_before = collector.posts.load(.acquire);
    try std.testing.expect(exporter.offer(io, traced));
    try waitFor(io, &collector.posts, posts_before + 1);
    try waitStats(io, exporter, "exported", 3);
    s = exporter.stats();
    try std.testing.expectEqual(@as(u64, 24), s.accepted + s.dropped_queue_full);
    try std.testing.expectEqual(s.accepted, s.exported + s.dropped_export_failed + s.queued + s.in_flight);

    worker_live = false;
    exporter.shutdown(io, &worker);
}

test "shutdown cancels a stalled delivery within its budget" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    const collector = try gpa.create(Collector);
    defer gpa.destroy(collector);
    const any: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    collector.* = .{ .server = try any.listen(io, .{}), .mode = .init(.stall) };
    defer collector.server.deinit(io);
    var collector_task = try io.concurrent(Collector.serve, .{ collector, io });
    defer collector_task.cancel(io);

    const Exporter = SpanExporter(8, 2);
    const exporter = try gpa.create(Exporter);
    defer gpa.destroy(exporter);
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}", .{collector.port()});
    try exporter.configure(try Endpoint.parse(url), .{ .attempt_timeout_ms = 30_000, .shutdown_timeout_ms = 200 });
    var worker = try io.concurrent(Exporter.run, .{ exporter, io });

    const rec = SpanRecord{ .trace_id = @splat(1), .span_id = @splat(2), .start_ns = 1, .duration_ns = 1, .status_code = 200 };
    for (0..3) |_| try std.testing.expect(exporter.offer(io, rec));
    try waitStats(io, exporter, "in_flight", 2);
    const started = std.Io.Clock.awake.now(io);
    exporter.shutdown(io, &worker);
    const elapsed = started.durationTo(std.Io.Clock.awake.now(io));
    try std.testing.expect(elapsed.toMilliseconds() < 2_000);
    const s = exporter.stats();
    try std.testing.expectEqual(@as(u64, 3), s.dropped_export_failed);
    try std.testing.expectEqual(@as(u32, 0), s.queued + s.in_flight);
    try std.testing.expect(!exporter.offer(io, rec));
}
