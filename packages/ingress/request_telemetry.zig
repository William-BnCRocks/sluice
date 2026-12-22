//! Request counters, route meters, and spans owned by one server.
const std = @import("std");
const telemetry = @import("telemetry");
const meters = @import("request_metrics.zig");
const http_wire = @import("http_wire");

pub const SpanExporter = telemetry.otlp_export.SpanExporter(1024, 64);

/// Why the transport refused a response. A closed connection or stream is
/// ordinary client behavior; the other reasons point at the server.
pub const ResponseFailure = enum {
    client_gone,
    not_ready,
    submit_failed,
    unsupported_body,
    write_failed,

    pub fn fromError(err: anyerror) ResponseFailure {
        return switch (err) {
            error.UnknownConn, error.UnknownStream => .client_gone,
            error.HandshakeIncomplete, error.InvalidConnMode, error.H2Disabled => .not_ready,
            error.H2SubmitFailed => .submit_failed,
            error.UnsupportedBodySource => .unsupported_body,
            else => .write_failed,
        };
    }
};

pub const Traffic = struct {
    hist: telemetry.LatencyHistogram = .{},
    meters: meters.Registry = .{},
    spans: telemetry.SpanRing(64) = .{},
    // The caller attaches and detaches the exporter while workers are stopped.
    span_exporter: ?*SpanExporter = null,
    requests_total: std.atomic.Value(u32) = .init(0),
    inflight_conns: std.atomic.Value(u32) = .init(0),
    proxy_forwarded: std.atomic.Value(u64) = .init(0),
    /// Guarded by `state_lock`.
    response_failures: std.enums.EnumArray(ResponseFailure, u64) = .initFill(0),
    // A retained scrape releases its own server's reservation, even across a counter reset.
    live_scrapes: std.atomic.Value(u32) = .init(0),
    run_epoch: std.atomic.Value(u64) = .init(0),
    state_lock: std.atomic.Value(u32) = .init(0),

    pub fn lock(self: *Traffic) void {
        while (self.state_lock.cmpxchgWeak(0, 1, .acquire, .monotonic) != null) {
            std.atomic.spinLoopHint();
        }
    }

    pub fn unlock(self: *Traffic) void {
        self.state_lock.store(0, .release);
    }

    /// Between runs. Standalone handlers can still hold routes and scrapes.
    pub fn reset(self: *Traffic) void {
        self.lock();
        defer self.unlock();
        self.requests_total.store(0, .release);
        self.inflight_conns.store(0, .release);
        self.proxy_forwarded.store(0, .release);
        self.response_failures = .initFill(0);
        self.hist = .{};
        self.meters.reset();
        self.spans = .{};
        _ = self.run_epoch.fetchAdd(1, .release);
    }

    /// `run_epoch` comes from the request's admission, so a refusal that
    /// outlives a reset is not charged to the next run.
    pub fn responseFailed(self: *Traffic, run_epoch: u64, err: anyerror) void {
        self.lock();
        defer self.unlock();
        if (run_epoch != self.run_epoch.load(.monotonic)) return;
        self.response_failures.getPtr(.fromError(err)).* += 1;
    }

    pub fn admit(self: *const Traffic, io: std.Io) meters.Admission {
        return .{
            .run_epoch = self.run_epoch.load(.acquire),
            .started = std.Io.Clock.awake.now(io),
            .epoch_ns = @intCast(std.Io.Clock.real.now(io).nanoseconds),
        };
    }

    pub fn install(self: *Traffic, keys: []const meters.Key) void {
        self.lock();
        defer self.unlock();
        self.meters.install(keys);
    }

    pub fn borrow(self: *Traffic, route_index: usize, run_epoch: u64) meters.Route {
        self.lock();
        defer self.unlock();
        if (run_epoch != self.run_epoch.load(.monotonic)) return .{ .local = .unmatched };
        return self.meters.borrow(route_index);
    }

    pub fn buildMetricsScrape(self: *Traffic) !*meters.Scrape {
        const result = try meters.Scrape.createFor(&self.live_scrapes);
        errdefer meters.Scrape.release(result);
        const snapshot = try std.heap.page_allocator.create(meters.Registry);
        defer std.heap.page_allocator.destroy(snapshot);
        self.lock();
        snapshot.* = self.meters;
        const aggregate = self.hist;
        const dropped = self.spans.dropped;
        const response_failures = self.response_failures;
        const active = self.inflight_conns.load(.acquire);
        self.unlock();
        try snapshot.format(&aggregate, dropped, active, &result.bytes.writer);
        try result.bytes.writer.writeAll("# TYPE sluice_response_failures_total counter\n");
        for (std.enums.values(ResponseFailure)) |reason| {
            try result.bytes.writer.print("sluice_response_failures_total{{reason=\"{t}\"}} {d}\n", .{ reason, response_failures.get(reason) });
        }
        if (self.span_exporter) |exporter| try telemetry.otlp_export.formatMetrics(exporter.stats(), &result.bytes.writer);
        return result;
    }

    fn spanName(method: ?http_wire.Method, route: meters.Route) telemetry.SpanName {
        const parsed = method orelse return .{};
        const label: ?[]const u8 = switch (route) {
            .local => |local| if (std.mem.startsWith(u8, local.label(), "/")) local.label() else null,
            .proxy => null,
        };
        return .init(@tagName(parsed), label);
    }

    pub fn finish(self: *Traffic, io: std.Io, admission: meters.Admission, method: ?http_wire.Method, status: ?u16) void {
        const elapsed: u64 = @intCast(@max(0, admission.started.durationTo(std.Io.Clock.awake.now(io)).nanoseconds));
        const completed: ?telemetry.SpanRecord = if (status) |code| blk: {
            var span_id: [8]u8 = undefined;
            var trace_id: [16]u8 = undefined;
            io.random(&span_id);
            if (std.mem.allEqual(u8, &span_id, 0)) span_id[7] = 1;
            if (admission.parent) |p| {
                trace_id = p.trace_id;
            } else {
                io.random(&trace_id);
                if (std.mem.allEqual(u8, &trace_id, 0)) trace_id[15] = 1;
            }
            break :blk .{
                .trace_id = trace_id,
                .span_id = span_id,
                .parent_span_id = if (admission.parent) |p| p.span_id else null,
                .name = spanName(method, admission.route),
                .start_ns = admission.epoch_ns,
                .duration_ns = elapsed,
                .status_code = code,
            };
        } else null;
        const rec = blk: {
            self.lock();
            defer self.unlock();
            if (admission.run_epoch != self.run_epoch.load(.monotonic)) {
                self.meters.releaseRetired(admission.route);
                return;
            }
            self.meters.finish(admission.route, elapsed, status == null);
            const span = completed orelse return;
            self.hist.record(elapsed);
            _ = self.spans.push(span);
            break :blk span;
        };
        if (self.span_exporter) |exporter| _ = exporter.offer(io, rec);
    }
};

fn testTraffic() !*Traffic {
    const traffic = try std.testing.allocator.create(Traffic);
    traffic.* = .{};
    return traffic;
}

test "Traffic isolates completions, cancellations, and span export by owner" {
    const a = try testTraffic();
    defer std.testing.allocator.destroy(a);
    const b = try testTraffic();
    defer std.testing.allocator.destroy(b);
    const exporter = try std.testing.allocator.create(SpanExporter);
    defer std.testing.allocator.destroy(exporter);
    try exporter.configure(std.testing.allocator, try telemetry.otlp_export.Endpoint.parse("http://127.0.0.1:9"), .{});
    a.span_exporter = exporter;
    defer a.span_exporter = null;

    // The failing I/O clock and random source both return zero.
    const parent: telemetry.TraceContext = .{ .trace_id = @splat(2), .span_id = @splat(3), .flags = 1 };
    const admission: meters.Admission = .{
        .started = .fromNanoseconds(-42),
        .epoch_ns = 123,
        .route = .{ .local = .health },
        .parent = parent,
    };
    a.finish(std.Io.failing, admission, .GET, 200);
    a.finish(std.Io.failing, admission, .GET, null);
    b.finish(std.Io.failing, .{ .started = .zero, .epoch_ns = 456 }, null, 400);

    try std.testing.expectEqual(1, a.hist.total_count);
    try std.testing.expectEqual(42, a.hist.sum_ns);
    try std.testing.expectEqual(1, b.hist.total_count);
    try std.testing.expectEqual(0, b.hist.sum_ns);
    const span = a.spans.pop().?;
    try std.testing.expectEqualStrings("GET /healthz", span.name.slice());
    try std.testing.expectEqual(parent.trace_id, span.trace_id);
    try std.testing.expectEqual(parent.span_id, span.parent_span_id.?);
    try std.testing.expectEqual(1, span.span_id[7]);
    try std.testing.expectEqual(123, span.start_ns);
    try std.testing.expectEqual(42, span.duration_ns);
    try std.testing.expectEqual(1, exporter.stats().queued);
    try std.testing.expectEqualDeep(span, exporter.items[0]);
    try std.testing.expectEqual(null, a.spans.pop());
    const rejected = b.spans.pop().?;
    try std.testing.expectEqualStrings("HTTP", rejected.name.slice());
    try std.testing.expectEqual(1, rejected.trace_id[15]);
    try std.testing.expectEqual(400, rejected.status_code);
    try std.testing.expectEqual(null, b.spans.pop());

    const first = try a.buildMetricsScrape();
    defer meters.Scrape.release(first);
    const second = try b.buildMetricsScrape();
    defer meters.Scrape.release(second);
    const canceled = "sluice_route_requests_canceled_total{route=\"/healthz\",host=\"\",upstream=\"\"} 1\n";
    try std.testing.expect(std.mem.indexOf(u8, first.bytes.written(), canceled) != null);
    try std.testing.expect(std.mem.indexOf(u8, first.bytes.written(), "sluice_otlp_export_queue_spans 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, second.bytes.written(), "/healthz") == null);
    try std.testing.expect(std.mem.indexOf(u8, second.bytes.written(), "sluice_otlp_export_") == null);
}

test "Traffic reset clears counters and preserves a held scrape" {
    const traffic = try testTraffic();
    defer std.testing.allocator.destroy(traffic);
    traffic.requests_total.store(7, .release);
    traffic.inflight_conns.store(2, .release);
    traffic.proxy_forwarded.store(3, .release);
    traffic.spans.dropped = 4;
    traffic.responseFailed(0, error.H2SubmitFailed);
    traffic.finish(std.Io.failing, .{ .started = .zero, .epoch_ns = 1, .route = .{ .local = .ready } }, .GET, 200);
    const held = try traffic.buildMetricsScrape();
    defer meters.Scrape.release(held);

    traffic.reset();
    try std.testing.expectEqual(0, traffic.requests_total.load(.acquire));
    try std.testing.expectEqual(0, traffic.inflight_conns.load(.acquire));
    try std.testing.expectEqual(0, traffic.proxy_forwarded.load(.acquire));
    try std.testing.expectEqual(0, traffic.spans.dropped);
    try std.testing.expectEqual(0, traffic.spans.len());
    try std.testing.expectEqual(0, traffic.hist.total_count);
    const fresh = try traffic.buildMetricsScrape();
    defer meters.Scrape.release(fresh);
    try std.testing.expect(std.mem.indexOf(u8, fresh.bytes.written(), "/readyz") == null);
    try std.testing.expect(std.mem.indexOf(u8, fresh.bytes.written(), "sluice_response_failures_total{reason=\"submit_failed\"} 0\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, held.bytes.written(), "sluice_response_failures_total{reason=\"submit_failed\"} 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, held.bytes.written(), "/readyz") != null);
    try std.testing.expect(std.mem.indexOf(u8, held.bytes.written(), "sluice_tcp_connections_active 2\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, held.bytes.written(), "sluice_spans_dropped_total 4\n") != null);
}

test "Traffic reset excludes stale local completions and cancellations" {
    const traffic = try testTraffic();
    defer std.testing.allocator.destroy(traffic);
    var stale = traffic.admit(std.Io.failing);
    stale.route = .{ .local = .health };
    traffic.reset();
    traffic.finish(std.Io.failing, stale, .GET, 200);
    traffic.finish(std.Io.failing, stale, .GET, null);
    try std.testing.expectEqual(0, traffic.hist.total_count);
    try std.testing.expectEqual(0, traffic.spans.len());
    const health = &traffic.meters.locals[@backingInt(meters.Local.health)];
    try std.testing.expectEqual(0, health.hist.total_count);
    try std.testing.expectEqual(0, health.canceled);
    var fresh = traffic.admit(std.Io.failing);
    fresh.route = .{ .local = .health };
    traffic.finish(std.Io.failing, fresh, .GET, 200);
    try std.testing.expectEqual(1, health.hist.total_count);
    try std.testing.expectEqual(1, traffic.hist.total_count);
    try std.testing.expectEqual(1, traffic.spans.len());
}

test "Traffic reset hides old borrows across identical route installs" {
    const traffic = try testTraffic();
    defer std.testing.allocator.destroy(traffic);
    const key = meters.Key.init("app.example", "/api", "same", 80);
    traffic.install(&.{key});
    var held = traffic.admit(std.Io.failing);
    held.route = traffic.borrow(0, held.run_epoch);
    var other = traffic.admit(std.Io.failing);
    other.route = traffic.borrow(0, other.run_epoch);

    traffic.reset();
    const retired = &traffic.meters.slots[held.route.proxy];
    try std.testing.expectEqual(2, retired.users);
    try std.testing.expect(!retired.occupied);
    try std.testing.expect(traffic.borrow(0, held.run_epoch) == .local);
    traffic.finish(std.Io.failing, other, .GET, null);
    try std.testing.expectEqual(1, retired.users);
    traffic.install(&.{key});
    var current = traffic.admit(std.Io.failing);
    current.route = traffic.borrow(0, current.run_epoch);
    try std.testing.expect(held.route.proxy != current.route.proxy);
    const scrape = try traffic.buildMetricsScrape();
    defer meters.Scrape.release(scrape);
    const series = "sluice_route_request_duration_seconds_count{route=\"/api\",host=\"app.example\",upstream=\"same:80\"}";
    try std.testing.expectEqual(1, std.mem.count(u8, scrape.bytes.written(), series));
    traffic.finish(std.Io.failing, held, .GET, 200);
    try std.testing.expectEqual(0, retired.users);
    try std.testing.expectEqual(0, retired.counts.hist.total_count);
    try std.testing.expectEqual(0, retired.counts.canceled);
    try std.testing.expectEqual(0, traffic.hist.total_count);
    try std.testing.expectEqual(0, traffic.spans.len());
    traffic.finish(std.Io.failing, current, .GET, 200);
    try std.testing.expectEqual(1, traffic.meters.slots[current.route.proxy].counts.hist.total_count);
    try std.testing.expectEqual(1, traffic.hist.total_count);
    try std.testing.expectEqual(1, traffic.spans.len());
}

test "Traffic credits delayed completion to the route borrowed before reload" {
    const traffic = try testTraffic();
    defer std.testing.allocator.destroy(traffic);
    traffic.install(&.{meters.Key.init("app.example", "/api", "old", 80)});
    const held = traffic.borrow(0, 0);
    traffic.install(&.{meters.Key.init("app.example", "/api", "new", 80)});
    const current = traffic.borrow(0, 0);
    traffic.finish(std.Io.failing, .{ .started = .zero, .epoch_ns = 2, .route = current }, .POST, null);
    traffic.finish(std.Io.failing, .{ .started = .fromNanoseconds(-99), .epoch_ns = 1, .route = held }, .POST, 202);

    try std.testing.expectEqual(0, traffic.meters.slots[held.proxy].users);
    try std.testing.expectEqual(0, traffic.meters.slots[current.proxy].users);
    try std.testing.expectEqual(99, traffic.meters.slots[held.proxy].counts.hist.sum_ns);
    try std.testing.expectEqual(0, traffic.meters.slots[current.proxy].counts.hist.total_count);
    try std.testing.expectEqual(1, traffic.meters.slots[current.proxy].counts.canceled);
    try std.testing.expectEqualStrings("POST", traffic.spans.pop().?.name.slice());
    try std.testing.expectEqual(0, traffic.spans.len());
}
