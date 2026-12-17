//! Bounded route meters, owned admission metadata, and Prometheus exposition.
const std = @import("std");
const http = @import("http_server");
const telemetry = @import("telemetry");
const snap = http.snapshot;

pub const max_routes = snap.exact_routes_max + 1;
pub const Local = enum(u8) {
    unmatched,
    rejected,
    health,
    ready,
    metrics,
    spans,
    admin,
    routes,
    sni,
    jobs,
    acme,
    turn,
    static,
    websocket,
    sse,
    whip,
    multipart,

    pub fn label(self: Local) []const u8 {
        return switch (self) {
            .unmatched => "unmatched",
            .rejected => "rejected",
            .health => "/healthz",
            .ready => "/readyz",
            .metrics => "/metrics",
            .spans => "/admin/spans",
            .admin => "/admin/*",
            .routes => "/admin/routes",
            .sni => "/admin/sni",
            .jobs => "/api/jobs/:id",
            .acme => "/.well-known/acme-challenge/:token",
            .turn => "/webrtc/turn-credentials",
            .static => "static",
            .websocket => "websocket",
            .sse => "sse",
            .whip => "whip",
            .multipart => "multipart",
        };
    }
};
const local_count = @typeInfo(Local).@"enum".field_names.len;

pub const Key = struct {
    host: snap.BoundedBytes(snap.host_bytes_max) = .{},
    path: snap.BoundedBytes(snap.path_bytes_max) = .{},
    upstream: snap.BoundedBytes(snap.upstream_host_bytes_max) = .{},
    port: u16 = 0,

    pub fn initManaged(route: *const snap.IngressRoute) Key {
        const host = route.host.slice();
        const path = route.path_prefix.slice();
        if (route.is_static) return initStatic(host, path, route.static_dir.slice());
        // Slot identity follows exported labels across admission target rotations.
        if (route.admission_target != null) return init(host, path, "admission", 0);
        return init(host, path, route.upstream_host.slice(), route.upstream_port);
    }

    pub fn init(host: []const u8, path: []const u8, upstream: []const u8, port: u16) Key {
        var key: Key = .{ .port = port };
        key.host.setLower(host) catch unreachable;
        key.path.set(path) catch unreachable;
        key.upstream.setLower(upstream) catch unreachable;
        return key;
    }

    pub fn initStatic(host: []const u8, path: []const u8, static_dir: []const u8) Key {
        var key: Key = .{ .port = 0 };
        key.host.setLower(host) catch unreachable;
        key.path.set(path) catch unreachable;
        key.upstream.set(static_dir) catch unreachable;
        return key;
    }

    fn eql(a: *const Key, b: *const Key) bool {
        return a.port == b.port and std.mem.eql(u8, a.host.slice(), b.host.slice()) and
            std.mem.eql(u8, a.path.slice(), b.path.slice()) and std.mem.eql(u8, a.upstream.slice(), b.upstream.slice());
    }
};

// The caller snapshots the counters under the server lock. The transport owns
// the serialized body until it has finished sending or canceled the response.
pub const Scrape = struct {
    bytes: std.Io.Writer.Allocating,
    off: usize = 0,
    live: *std.atomic.Value(u32),
    const allocator = std.heap.page_allocator;

    var standalone_live: std.atomic.Value(u32) = .init(0);

    pub fn create() !*Scrape {
        return createFor(&standalone_live);
    }

    /// The reservation counter must outlive the transport's release callback.
    pub fn createFor(live: *std.atomic.Value(u32)) !*Scrape {
        if (live.fetchAdd(1, .acq_rel) >= 2) {
            _ = live.fetchSub(1, .acq_rel);
            return error.ScrapesBusy;
        }
        errdefer _ = live.fetchSub(1, .acq_rel);
        const ptr = try allocator.create(Scrape);
        ptr.* = .{ .bytes = .init(allocator), .live = live };
        return ptr;
    }

    pub fn next(ctx: *anyopaque, dst: []u8) !?u32 {
        const self: *Scrape = @ptrCast(@alignCast(ctx));
        const body = self.bytes.written();
        if (self.off == body.len) return null;
        const n = @min(dst.len, body.len - self.off);
        @memcpy(dst[0..n], body[self.off..][0..n]);
        self.off += n;
        return @intCast(n);
    }

    pub fn release(ctx: *anyopaque) void {
        const self: *Scrape = @ptrCast(@alignCast(ctx));
        const live = self.live;
        self.bytes.deinit();
        allocator.destroy(self);
        _ = live.fetchSub(1, .acq_rel);
    }
};

const Counts = struct { hist: telemetry.LatencyHistogram = .{}, canceled: u64 = 0 };
const Slot = struct {
    key: Key = .{},
    counts: Counts = .{},
    occupied: bool = false,
    active: bool = false,
    users: u32 = 0,
    generation: u64 = 0,
};
pub const Route = union(enum) { local: Local, proxy: u16 };

/// Owned by the dispatcher until submission succeeds, then by the queued job.
pub const Admission = struct {
    started: std.Io.Timestamp,
    epoch_ns: i64,
    run_epoch: u64 = 0,
    route: Route = .{ .local = .rejected },
    parent: ?telemetry.TraceContext = null,
};

pub const Registry = struct {
    // One full cutover can retain both sets. Pinned retired slots survive further
    // cutovers. Current CLI admission is serial on TCP; the extra slots also
    // cover the maximum number of requests held by the opt-in queue prototype.
    slots: [2 * max_routes + 64]Slot = @splat(.{}),
    locals: [local_count]Counts = @splat(.{}),
    current: [max_routes]u16 = undefined,
    generation: u64 = 0,

    /// Erase all series, retaining only outstanding reservations. A slot with
    /// users but no key is invisible to both install's key lookup and scrapes.
    pub fn reset(self: *Registry) void {
        self.locals = @splat(.{});
        self.current = undefined;
        self.generation = 0;
        for (&self.slots) |*slot| {
            const users = slot.users;
            slot.* = .{ .users = users };
        }
    }

    pub fn releaseRetired(self: *Registry, route: Route) void {
        if (route != .proxy) return;
        const slot = &self.slots[route.proxy];
        std.debug.assert(!slot.occupied and slot.users > 0);
        slot.users -= 1;
    }

    pub fn install(self: *Registry, keys: []const Key) void {
        std.debug.assert(keys.len <= max_routes);
        self.generation += 1;
        for (&self.slots) |*slot| slot.active = false;
        // Reserve surviving identities before assigning new ones, even when the
        // configuration reordered routes.
        for (keys, 0..) |*key, i| {
            self.current[i] = std.math.maxInt(u16);
            for (&self.slots, 0..) |*slot, idx| {
                if (!slot.occupied or !slot.key.eql(key)) continue;
                slot.active = true;
                slot.generation = self.generation;
                self.current[i] = @intCast(idx);
                break;
            }
        }
        for (keys, 0..) |key, i| {
            if (self.current[i] != std.math.maxInt(u16)) continue;
            // Legacy configuration permits duplicate route identities. Emit a
            // single Prometheus series for indistinguishable label sets.
            for (self.current[0..i]) |previous| {
                if (self.slots[previous].key.eql(&key)) {
                    self.current[i] = previous;
                    break;
                }
            }
            if (self.current[i] != std.math.maxInt(u16)) continue;
            var oldest: ?usize = null;
            for (&self.slots, 0..) |*slot, idx| {
                if (slot.users != 0) continue;
                if (!slot.occupied) {
                    oldest = idx;
                    break;
                }
                if (!slot.active and (oldest == null or slot.generation < self.slots[oldest.?].generation)) oldest = idx;
            }
            const idx = oldest.?;
            self.slots[idx] = .{ .occupied = true, .active = true, .generation = self.generation, .key = key };
            self.current[i] = @intCast(idx);
        }
    }

    pub fn borrow(self: *Registry, route_index: usize) Route {
        const idx = self.current[route_index];
        self.slots[idx].users += 1;
        return .{ .proxy = idx };
    }

    pub fn finish(self: *Registry, route: Route, duration_ns: u64, canceled: bool) void {
        const counts = switch (route) {
            .local => |local| &self.locals[@backingInt(local)],
            .proxy => |idx| blk: {
                const slot = &self.slots[idx];
                std.debug.assert(slot.users > 0);
                slot.users -= 1;
                break :blk &slot.counts;
            },
        };
        if (canceled) counts.canceled += 1 else counts.hist.record(duration_ns);
    }

    pub fn format(self: *const Registry, aggregate: *const telemetry.LatencyHistogram, dropped: u64, connections: u32, writer: *std.Io.Writer) !void {
        var aggregate_buf: [3072]u8 = undefined;
        const global = try telemetry.formatPrometheusWithMetrics(aggregate, dropped, &.{.{ .name = "sluice_tcp_connections_active", .kind = .gauge, .value = connections }}, &aggregate_buf);
        try writer.writeAll(global);
        try writer.writeAll("# TYPE sluice_route_request_duration_seconds histogram\n");
        for (&self.locals, 0..) |*counts, i| {
            if (counts.hist.total_count == 0 and counts.canceled == 0) continue;
            const local: Local = @fromBackingInt(@intCast(i));
            try writeHistogram(writer, &Key.init("", local.label(), "", 0), &counts.hist);
        }
        for (&self.slots) |*slot| {
            if (slot.occupied and (slot.active or slot.users != 0 or slot.counts.hist.total_count != 0))
                try writeHistogram(writer, &slot.key, &slot.counts.hist);
        }
        try writer.writeAll("# TYPE sluice_route_requests_canceled_total counter\n");
        for (&self.locals, 0..) |*counts, i| {
            if (counts.canceled == 0) continue;
            const local: Local = @fromBackingInt(@intCast(i));
            try writeCanceled(writer, &Key.init("", local.label(), "", 0), counts.canceled);
        }
        for (&self.slots) |*slot| {
            if (slot.occupied and slot.counts.canceled != 0) try writeCanceled(writer, &slot.key, slot.counts.canceled);
        }
    }
};

fn labelValue(w: *std.Io.Writer, value: []const u8) !void {
    for (value) |ch| switch (ch) {
        '\\' => try w.writeAll("\\\\"),
        '"' => try w.writeAll("\\\""),
        '\n' => try w.writeAll("\\n"),
        else => try w.writeByte(ch),
    };
}

fn labels(key: *const Key, buf: []u8) ![]const u8 {
    var w = std.Io.Writer.fixed(buf);
    try w.writeAll("route=\"");
    try labelValue(&w, key.path.slice());
    try w.writeAll("\",host=\"");
    try labelValue(&w, key.host.slice());
    try w.writeAll("\",upstream=\"");
    const ipv6 = key.port != 0 and std.mem.indexOfScalar(u8, key.upstream.slice(), ':') != null;
    if (ipv6) try w.writeByte('[');
    try labelValue(&w, key.upstream.slice());
    if (ipv6) try w.writeByte(']');
    if (key.port != 0) try w.print(":{d}", .{key.port});
    try w.writeByte('"');
    return w.buffered();
}

test "IPv6 metrics distinguish the upstream address from its port" {
    var buf: [1200]u8 = undefined;
    const key = Key.init("app.test", "/", "::1", 8080);
    try std.testing.expectEqualStrings("route=\"/\",host=\"app.test\",upstream=\"[::1]:8080\"", try labels(&key, &buf));
}

fn writeHistogram(w: *std.Io.Writer, key: *const Key, hist: *const telemetry.LatencyHistogram) !void {
    var buf: [1200]u8 = undefined;
    const lbl = try labels(key, &buf);
    const family = "sluice_route_request_duration_seconds";
    var cumulative: u64 = 0;
    for (telemetry.LatencyHistogram.bucket_labels, 0..) |le, i| {
        cumulative += hist.counts[i];
        try w.print(family ++ "_bucket{{{s},le=\"{s}\"}} {d}\n", .{ lbl, le, cumulative });
    }
    try w.print(family ++ "_bucket{{{s},le=\"+Inf\"}} {d}\n" ++ family ++ "_sum{{{s}}} {d}.{d:0>9}\n" ++ family ++ "_count{{{s}}} {d}\n", .{ lbl, hist.total_count, lbl, hist.sum_ns / std.time.ns_per_s, hist.sum_ns % std.time.ns_per_s, lbl, hist.total_count });
}

fn writeCanceled(w: *std.Io.Writer, key: *const Key, n: u64) !void {
    var buf: [1200]u8 = undefined;
    try w.print("sluice_route_requests_canceled_total{{{s}}} {d}\n", .{ try labels(key, &buf), n });
}

test "a held request retains its route meter across replacement and reordering" {
    const registry = try std.testing.allocator.create(Registry);
    defer std.testing.allocator.destroy(registry);
    registry.* = .{};
    const a = Key.init("*.example", "/api", "localhost", 101);
    const b = Key.init("*.example", "/api", "localhost", 202);
    registry.install(&.{ a, a });
    try std.testing.expectEqual(registry.current[0], registry.current[1]);
    const held = registry.borrow(0);
    registry.install(&.{b});
    const quick = registry.borrow(0);
    registry.finish(quick, 1_000_000, false);
    registry.finish(held, 450_000_000, false);
    registry.install(&.{ b, a });
    try std.testing.expectEqual(held.proxy, registry.current[1]);
    try std.testing.expectEqual(quick.proxy, registry.current[0]);
    try std.testing.expectEqual(@as(u64, 450_000_000), registry.slots[held.proxy].counts.hist.sum_ns);
    try std.testing.expectEqual(@as(u64, 1_000_000), registry.slots[quick.proxy].counts.hist.sum_ns);
    const aborted = registry.borrow(0);
    registry.finish(aborted, 5, true);
    try std.testing.expectEqual(@as(u64, 1), registry.slots[quick.proxy].counts.canceled);
    try std.testing.expectEqual(@as(u64, 1), registry.slots[quick.proxy].counts.hist.total_count);
}

test "admission target replacement keeps one cumulative series including late completions" {
    const registry = try std.testing.allocator.create(Registry);
    defer std.testing.allocator.destroy(registry);
    registry.* = .{};
    var route: snap.IngressRoute = .{ .admission_target = @as([16]u8, @splat(1)) };
    try route.host.set("app.example");
    try route.path_prefix.set("/api");
    registry.install(&.{Key.initManaged(&route)});
    registry.finish(registry.borrow(0), 1, false);
    registry.finish(registry.borrow(0), 0, true);
    const held = registry.borrow(0);

    route.admission_target = @as([16]u8, @splat(2));
    registry.install(&.{Key.initManaged(&route)});
    try std.testing.expectEqual(held.proxy, registry.current[0]);
    registry.finish(registry.borrow(0), 2, false);
    registry.finish(registry.borrow(0), 0, true);
    registry.finish(held, 4, false);

    var output = std.Io.Writer.Allocating.init(std.testing.allocator);
    defer output.deinit();
    try registry.format(&.{}, 0, 0, &output.writer);
    const body = output.written();
    const series = "{route=\"/api\",host=\"app.example\",upstream=\"admission\"}";
    const count = "sluice_route_request_duration_seconds_count" ++ series;
    const canceled = "sluice_route_requests_canceled_total" ++ series;
    try std.testing.expectEqual(1, std.mem.count(u8, body, count));
    try std.testing.expectEqual(1, std.mem.count(u8, body, canceled));
    try std.testing.expect(std.mem.indexOf(u8, body, count ++ " 3\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, canceled ++ " 2\n") != null);
}

test "Key.initStatic preserves directory case while lowercasing host" {
    const a = Key.initStatic("App.Example", "/docs", "Sites/App");
    const b = Key.initStatic("app.example", "/docs", "sites/app");
    try std.testing.expectEqualStrings("app.example", a.host.slice());
    try std.testing.expectEqualStrings("Sites/App", a.upstream.slice());
    try std.testing.expect(!a.eql(&b));
}
