const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const client = @import("client");
const http_wire = @import("http_wire");
const ingress = @import("root.zig");
const testing = std.testing;

const Run = struct {
    server: *ingress.Server,
    token: []const u8,
    https: std.atomic.Value(u16) = .init(0),
    http: std.atomic.Value(u16) = .init(0),
    admin: std.atomic.Value(u16) = .init(0),
    stop: std.atomic.Value(bool) = .init(false),
    done: std.atomic.Value(bool) = .init(false),
    result: anyerror!void = undefined,
    thread: ?std.Thread = null,

    fn serve(self: *Run) void {
        self.result = self.server.run(testing.allocator, testing.io, .{
            .port = 0,
            .bound_port = &self.https,
            .http_listen = "127.0.0.1:0",
            .http_bound_port = &self.http,
            .admin_listen = "127.0.0.1:0",
            .admin_bound_port = &self.admin,
            .admin_token = self.token,
            .stop_requested = &self.stop,
        });
        self.done.store(true, .release);
    }

    fn start(self: *Run) !void {
        self.thread = try std.Thread.spawn(.{}, serve, .{self});
        errdefer self.deinit();
        for (0..400) |_| {
            if (self.done.load(.acquire)) {
                try self.join();
                return error.ServerExitedEarly;
            }
            if (self.https.load(.acquire) != 0 and self.http.load(.acquire) != 0 and
                self.admin.load(.acquire) != 0) return;
            try testing.io.sleep(.fromMilliseconds(5), .awake);
        }
        return error.ServerStartTimeout;
    }

    fn join(self: *Run) !void {
        for (0..400) |_| {
            if (self.done.load(.acquire)) {
                self.thread.?.join();
                self.thread = null;
                return self.result;
            }
            try testing.io.sleep(.fromMilliseconds(5), .awake);
        }
        return error.ServerDrainTimeout;
    }

    fn deinit(self: *Run) void {
        if (self.thread == null) return;
        // The thread may still be starting when a test fails.
        self.stop.store(true, .release);
        self.server.beginDrain();
        self.join() catch |err| {
            if (self.thread != null) @panic(@errorName(err));
        };
    }

    fn requestAdmin(
        self: *const Run,
        method: http_wire.Method,
        path: []const u8,
        token: []const u8,
        status: u16,
        buf: []u8,
    ) ![]const u8 {
        var auth: [64]u8 = undefined;
        const bearer = try std.fmt.bufPrint(&auth, "Bearer {s}", .{token});
        var wire: [1024]u8 = undefined;
        const response = try client.requestHttp1Loopback(testing.io, self.admin.load(.acquire), .{
            .method = method,
            .path = path,
            .headers = &.{.{ .name = "Authorization", .value = bearer }},
            .total_timeout_ms = 2_000,
        }, &wire, buf);
        try testing.expectEqual(status, response.status);
        return response.body;
    }

    fn expectServing(self: *const Run) !void {
        var wire: [1024]u8 = undefined;
        var buf: [4096]u8 = undefined;
        const port = self.https.load(.acquire);
        const redirect = try client.requestHttp1Loopback(testing.io, self.http.load(.acquire), .{
            .path = "/healthz",
            .total_timeout_ms = 2_000,
        }, &wire, &buf);
        try testing.expectEqual(308, redirect.status);
        var location: [64]u8 = undefined;
        const expected: []const u8 = if (port == 443)
            "https://localhost/healthz"
        else
            try std.fmt.bufPrint(&location, "https://localhost:{d}/healthz", .{port});
        try testing.expectEqualStrings(expected, redirect.getHeader("Location") orelse return error.MissingLocation);

        const health = try client.requestTls13(testing.io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port }, .{
            .request = .{ .path = "/healthz", .ssrf_policy = .{ .allow_loopback = true }, .total_timeout_ms = 2_000 },
            .verify_peer = false,
        }, &wire, &buf);
        try testing.expectEqual(200, health.status);
        try testing.expectEqualStrings("ok", health.body);
        const admin_health = try self.requestAdmin(.GET, "/admin/health", self.token, 200, &buf);
        try testing.expectEqualStrings("{\"status\":\"ok\"}", admin_health);
    }

    fn expectCount(self: *const Run, count: u64) !void {
        var buf: [4096]u8 = undefined;
        const body = try self.requestAdmin(.GET, "/admin/metrics", self.token, 200, &buf);
        var lines = std.mem.tokenizeScalar(u8, body, '\n');
        while (lines.next()) |line| {
            const value = std.mem.cutPrefix(u8, line, "sluice_http_request_duration_seconds_count ") orelse continue;
            return testing.expectEqual(count, try std.fmt.parseInt(u64, value, 10));
        }
        return error.MissingRequestCount;
    }
};

test "ingress.Server isolates live listeners, traffic and drain across restart" {
    if (!build_options.enable_tls or builtin.os.tag == .windows) return error.SkipZigTest;
    const a = try testing.allocator.create(ingress.Server);
    defer testing.allocator.destroy(a);
    a.init();
    const b = try testing.allocator.create(ingress.Server);
    defer testing.allocator.destroy(b);
    b.init();

    var first = Run{ .server = a, .token = "fixture-token-a" };
    try first.start();
    defer first.deinit();
    var second = Run{ .server = b, .token = "fixture-token-b" };
    try second.start();
    defer second.deinit();
    try testing.expect(first.https.load(.acquire) != second.https.load(.acquire));
    try first.expectServing();
    try second.expectServing();
    try testing.expectError(error.AlreadyRunning, a.run(testing.allocator, testing.io, .{
        .port = 0,
        .cors_origin = "",
    }));

    var buf: [1024]u8 = undefined;
    _ = try first.requestAdmin(.POST, "/admin/drain", second.token, 401, &buf);
    // Only completed TLS and admin requests contribute to the histogram.
    try first.expectCount(3);
    try second.expectCount(2);
    const drain = try first.requestAdmin(.POST, "/admin/drain", first.token, 200, &buf);
    try testing.expectEqualStrings("{\"draining\":true}", drain);
    try first.join();
    _ = try second.requestAdmin(.POST, "/admin/drain", first.token, 401, &buf);
    try second.expectServing();

    var restarted = Run{ .server = a, .token = first.token };
    try restarted.start();
    defer restarted.deinit();
    try restarted.expectCount(0);
    try restarted.expectServing();
    try second.expectCount(6);
    a.beginDrain();
    try restarted.join();
    try second.expectServing();
    b.beginDrain();
    try second.join();
}
