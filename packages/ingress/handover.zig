//! Generation fence for an isolated admin listener on the owning dispatcher.
const std = @import("std");
const state = @import("server_state.zig");
const Method = @import("http_wire").Method;
const Reply = state.routes.Reply;

// Do not let the JSON integer decoder coerce strings into preconditions.
const Number = struct {
    value: u64,

    pub fn jsonParse(_: std.mem.Allocator, source: anytype, _: std.json.ParseOptions) !Number {
        const token = try source.next();
        if (token != .number) return error.UnexpectedToken;
        return .{ .value = try std.fmt.parseInt(u64, token.number, 10) };
    }
};

const Expected = struct {
    routes_generation: []const u8,
    sni_generation: Number,
    min_sni_hosts: Number,
};

pub const Snapshot = struct {
    // The internal ETag already includes the JSON quotes around the hex ID.
    tag: ?[34]u8 = null,
    routes_applied: bool = false,
    route_count: u32 = 0,
    sni_generation: u64,
    sni_host_count: usize,

    pub fn capture(table: *const state.Routing, pump: *const state.ServerPump) Snapshot {
        var snapshot = Snapshot{
            .sni_generation = pump.filter_ctx.cert_generation,
            .sni_host_count = pump.filter_ctx.sniHostCount(),
        };
        if (table.managed_routes) |*routes| {
            const active = routes.active.table;
            snapshot.tag = routes.tag;
            snapshot.route_count = active.exact_count + @as(u32, @intFromBool(active.has_wildcard));
            snapshot.routes_applied = routes.operation_len != 0;
        }
        return snapshot;
    }

    pub fn handle(self: *const Snapshot, control: *state.Control, activate: bool, method: Method, body: []const u8, scratch: *[512]u8) Reply {
        if ((activate and method != .POST) or (!activate and method != .GET))
            return .{ .status = 405, .body = "{\"error\":\"method_not_allowed\"}" };
        if (activate) {
            const invalid = Reply{ .status = 400, .body = "{\"error\":\"invalid_activation\"}" };
            var memory: [2048]u8 = undefined;
            var fba = std.heap.FixedBufferAllocator.init(&memory);
            const expected = std.json.parseFromSliceLeaky(Expected, fba.allocator(), body, .{}) catch return invalid;
            if (expected.min_sni_hosts.value == 0 or expected.routes_generation.len != 32) return invalid;
            for (expected.routes_generation) |ch| {
                if (!std.ascii.isDigit(ch) and !(ch >= 'a' and ch <= 'f')) return invalid;
            }
            if (!control.isPaused()) return .{ .status = 409, .body = "{\"error\":\"already_active\"}" };
            if (!self.routes_applied or self.route_count == 0 or self.sni_host_count < expected.min_sni_hosts.value)
                return .{ .status = 412, .body = "{\"error\":\"publication_incomplete\"}" };
            if (self.tag == null or !std.mem.eql(u8, expected.routes_generation, self.tag.?[1..33]) or
                self.sni_generation != expected.sni_generation.value)
                return .{ .status = 412, .body = "{\"error\":\"stale_generation\"}" };
            if (control.isDraining()) return .{ .status = 503, .body = "{\"error\":\"draining\"}" };
            control.setPaused(false);
        }
        const tag: []const u8 = if (self.tag) |*value| value else "null";
        const json = std.fmt.bufPrint(
            scratch,
            "{{\"paused\":{any},\"draining\":{any},\"routes_generation\":{s},\"routes_applied\":{any},\"route_count\":{d},\"sni_generation\":{d},\"sni_host_count\":{d}}}",
            .{ control.isPaused(), control.isDraining(), tag, self.routes_applied, self.route_count, self.sni_generation, self.sni_host_count },
        ) catch unreachable;
        return .{ .status = 200, .body = json };
    }
};

test "activation is a single transition fenced by live publications and drain" {
    const t = std.testing;
    var control = state.Control{};
    control.setPaused(true);
    var scratch: [512]u8 = undefined;
    const tag = "\"0123456789abcdef0123456789abcdef\"";
    const prefix = "{\"routes_generation\":" ++ tag ++ ",\"sni_generation\":7,\"min_sni_hosts\":";
    const body = prefix ++ "1}";
    var snapshot = Snapshot{ .tag = tag.*, .sni_generation = 7, .sni_host_count = 1, .route_count = 1 };
    for ([_][]const u8{ "", "{}", prefix ++ "0}", prefix ++ "\"1\"}", prefix ++ "1,\"min_sni_hosts\":1}", prefix ++ "1,\"extra\":1}" }) |bad| {
        try t.expectEqual(400, snapshot.handle(&control, true, .POST, bad, &scratch).status);
    }
    try t.expectEqual(405, snapshot.handle(&control, true, .GET, body, &scratch).status);
    try t.expectEqual(405, snapshot.handle(&control, false, .POST, body, &scratch).status);
    try t.expectEqual(412, snapshot.handle(&control, true, .POST, body, &scratch).status);
    snapshot.routes_applied = true;
    snapshot.route_count = 0;
    try t.expectEqual(412, snapshot.handle(&control, true, .POST, body, &scratch).status);
    snapshot.route_count = 1;
    snapshot.sni_host_count = 0;
    try t.expectEqual(412, snapshot.handle(&control, true, .POST, body, &scratch).status);
    snapshot.sni_host_count = 1;
    try t.expectEqual(412, snapshot.handle(&control, true, .POST, prefix ++ "2}", &scratch).status);
    snapshot.sni_generation += 1;
    try t.expectEqual(412, snapshot.handle(&control, true, .POST, body, &scratch).status);
    snapshot.sni_generation -= 1;
    snapshot.tag.?[1] = 'b';
    try t.expectEqual(412, snapshot.handle(&control, true, .POST, body, &scratch).status);
    snapshot.tag = tag.*;
    control.draining.store(true, .release);
    try t.expectEqual(503, snapshot.handle(&control, true, .POST, body, &scratch).status);
    try t.expect(control.isPaused());
    control.draining.store(false, .release);
    const result = snapshot.handle(&control, true, .POST, body, &scratch);
    try t.expectEqual(200, result.status);
    try t.expect(std.mem.indexOf(u8, result.body, "\"paused\":false") != null);
    try t.expect(!control.isPaused());
    try t.expectEqual(409, snapshot.handle(&control, true, .POST, body, &scratch).status);
}
