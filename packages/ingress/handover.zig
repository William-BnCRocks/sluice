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

// Optional JSON u64 precondition that rejects explicit `null` when the key is present.
const OptionalNumber = union(enum) {
    omitted,
    present: u64,

    pub fn jsonParse(_: std.mem.Allocator, source: anytype, _: std.json.ParseOptions) !OptionalNumber {
        const token = try source.next();
        if (token != .number) return error.UnexpectedToken;
        return .{ .present = try std.fmt.parseInt(u64, token.number, 10) };
    }
};

// Require an actual JSON string token; std.json's `[]const u8` decoder also accepts byte arrays.
fn parseJsonString(allocator: std.mem.Allocator, source: anytype, options: std.json.ParseOptions) ![]const u8 {
    if (try source.peekNextTokenType() != .string) return error.UnexpectedToken;
    return switch (try source.nextAllocMax(
        allocator,
        options.allocate orelse .alloc_if_needed,
        options.max_value_len orelse std.json.default_max_value_len,
    )) {
        inline .string, .allocated_string => |slice| slice,
        else => unreachable,
    };
}

// Required JSON string precondition that rejects numeric byte arrays and non-string tokens.
const JsonString = struct {
    value: []const u8,

    pub fn jsonParse(allocator: std.mem.Allocator, source: anytype, options: std.json.ParseOptions) !JsonString {
        return .{ .value = try parseJsonString(allocator, source, options) };
    }
};

// Optional JSON 64-char lowercase hex SHA-256 precondition that rejects explicit `null`.
const OptionalHexDigest = union(enum) {
    omitted,
    present: [32]u8,

    pub fn jsonParse(allocator: std.mem.Allocator, source: anytype, options: std.json.ParseOptions) !OptionalHexDigest {
        const raw = try parseJsonString(allocator, source, options);
        return .{ .present = parseLowerHexDigest(raw) catch return error.UnexpectedToken };
    }
};

const Expected = struct {
    routes_generation: JsonString,
    sni_generation: Number,
    min_sni_hosts: Number,
    identity_sha256: OptionalHexDigest = .omitted,
    revocation_version: OptionalNumber = .omitted,
};

fn isLowerHex(ch: u8) bool {
    return std.ascii.isDigit(ch) or (ch >= 'a' and ch <= 'f');
}

fn hexNibble(ch: u8) error{InvalidHex}!u8 {
    return switch (ch) {
        '0'...'9' => ch - '0',
        'a'...'f' => ch - 'a' + 10,
        else => error.InvalidHex,
    };
}

fn parseLowerHexDigest(text: []const u8) error{InvalidHex}![32]u8 {
    if (text.len != 64) return error.InvalidHex;
    var out: [32]u8 = undefined;
    for (&out, 0..) |*byte, i| {
        const hi = try hexNibble(text[i * 2]);
        const lo = try hexNibble(text[i * 2 + 1]);
        byte.* = (hi << 4) | lo;
    }
    return out;
}

pub const Preconditions = struct {
    /// Unquoted 32-byte lowercase hexadecimal route generation ID.
    routes_generation: [32]u8,
    sni_generation: u64,
    min_sni_hosts: usize,
    identity_sha256: ?[32]u8 = null,
    revocation_version: ?u64 = null,
};

pub const Snapshot = struct {
    // The internal ETag already includes the JSON quotes around the hex ID.
    tag: ?[34]u8 = null,
    routes_applied: bool = false,
    route_count: u32 = 0,
    sni_generation: u64,
    sni_host_count: usize,
    identity_sha256: ?[32]u8 = null,

    pub fn capture(table: *const state.Routing, pump: *const state.ServerPump) Snapshot {
        var snapshot = Snapshot{
            .sni_generation = pump.filter_ctx.cert_generation,
            .sni_host_count = pump.filter_ctx.sniHostCount(),
            .identity_sha256 = pump.filter_ctx.measurePublicIdentity() catch null,
        };
        if (table.managed_routes) |*routes| {
            const active = routes.active.table;
            snapshot.tag = routes.tag;
            snapshot.route_count = active.exact_count + @as(u32, @intFromBool(active.has_wildcard));
            snapshot.routes_applied = routes.operation_len != 0;
        }
        return snapshot;
    }

    pub fn activate(
        self: *const Snapshot,
        control: *state.Control,
        expected: Preconditions,
    ) error{ InvalidActivation, AlreadyActive, PublicationIncomplete, StaleGeneration, Draining }!void {
        if (expected.min_sni_hosts == 0) return error.InvalidActivation;
        for (expected.routes_generation) |ch| {
            if (!isLowerHex(ch)) return error.InvalidActivation;
        }

        control.lockState();
        defer control.unlockState();

        if (!control.isPaused()) return error.AlreadyActive;
        if (!self.routes_applied or self.route_count == 0 or self.sni_host_count < expected.min_sni_hosts)
            return error.PublicationIncomplete;
        if (expected.identity_sha256 != null and self.identity_sha256 == null)
            return error.PublicationIncomplete;
        if (self.tag == null or !std.mem.eql(u8, &expected.routes_generation, self.tag.?[1..33]) or
            self.sni_generation != expected.sni_generation)
            return error.StaleGeneration;
        if (expected.identity_sha256) |expected_id| {
            if (!std.crypto.timing_safe.eql([32]u8, self.identity_sha256.?, expected_id))
                return error.StaleGeneration;
        }
        if (expected.revocation_version) |expected_rev| {
            if (control.revocation_sync.applied_version != expected_rev)
                return error.StaleGeneration;
        }
        if (control.isDraining()) return error.Draining;
        if (control.paused.cmpxchgStrong(true, false, .acq_rel, .acquire) != null)
            return error.AlreadyActive;
        if (control.isDraining()) {
            control.setPaused(true);
            return error.Draining;
        }
    }

    pub fn handle(self: *const Snapshot, control: *state.Control, do_activate: bool, method: Method, body: []const u8, scratch: *[512]u8) Reply {
        if ((do_activate and method != .POST) or (!do_activate and method != .GET))
            return .{ .status = 405, .body = "{\"error\":\"method_not_allowed\"}" };
        if (do_activate) {
            const invalid = Reply{ .status = 400, .body = "{\"error\":\"invalid_activation\"}" };
            var memory: [2048]u8 = undefined;
            var fba = std.heap.FixedBufferAllocator.init(&memory);
            const expected = std.json.parseFromSliceLeaky(Expected, fba.allocator(), body, .{}) catch return invalid;
            if (expected.routes_generation.value.len != 32) return invalid;
            const min_sni_hosts = std.math.cast(usize, expected.min_sni_hosts.value) orelse return invalid;
            var routes_gen: [32]u8 = undefined;
            @memcpy(&routes_gen, expected.routes_generation.value);
            const preconditions = Preconditions{
                .routes_generation = routes_gen,
                .sni_generation = expected.sni_generation.value,
                .min_sni_hosts = min_sni_hosts,
                .identity_sha256 = switch (expected.identity_sha256) {
                    .omitted => null,
                    .present => |digest| digest,
                },
                .revocation_version = switch (expected.revocation_version) {
                    .omitted => null,
                    .present => |version| version,
                },
            };
            self.activate(control, preconditions) catch |err| return switch (err) {
                error.InvalidActivation => invalid,
                error.AlreadyActive => .{ .status = 409, .body = "{\"error\":\"already_active\"}" },
                error.PublicationIncomplete => .{ .status = 412, .body = "{\"error\":\"publication_incomplete\"}" },
                error.StaleGeneration => .{ .status = 412, .body = "{\"error\":\"stale_generation\"}" },
                error.Draining => .{ .status = 503, .body = "{\"error\":\"draining\"}" },
            };
        }

        control.lockState();
        const paused = control.isPaused();
        const draining = control.isDraining();
        const revocation_version = control.revocation_sync.applied_version;
        control.unlockState();

        const tag: []const u8 = if (self.tag) |*value| value else "null";
        var id_buf: [66]u8 = undefined;
        const identity_json: []const u8 = if (self.identity_sha256) |digest| blk: {
            id_buf[0] = '"';
            id_buf[1..65].* = std.fmt.bytesToHex(digest, .lower);
            id_buf[65] = '"';
            break :blk &id_buf;
        } else "null";
        const json = std.fmt.bufPrint(
            scratch,
            "{{\"paused\":{any},\"draining\":{any},\"routes_generation\":{s},\"routes_applied\":{any},\"route_count\":{d},\"sni_generation\":{d},\"sni_host_count\":{d},\"identity_sha256\":{s},\"revocation_version\":{d}}}",
            .{ paused, draining, tag, self.routes_applied, self.route_count, self.sni_generation, self.sni_host_count, identity_json, revocation_version },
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

test "typed activate validates identity_sha256, revocation_version, drain, and replay atomically" {
    const t = std.testing;
    const routes_gen = "0123456789abcdef0123456789abcdef".*;
    const tag = "\"" ++ routes_gen ++ "\"";
    const id_a: [32]u8 = @splat(0xab);
    const id_b: [32]u8 = @splat(0xcd);

    var control = state.Control{};
    control.setPaused(true);
    _ = try control.revocation_sync.applyCheckedDelta(.{ .version = 1, .serials = &.{42} }, &control.revocations);
    _ = try control.revocation_sync.applyCheckedDelta(.{ .version = 2, .serials = &.{43} }, &control.revocations);

    var snapshot = Snapshot{
        .tag = tag.*,
        .routes_applied = true,
        .route_count = 1,
        .sni_generation = 7,
        .sni_host_count = 1,
        .identity_sha256 = null,
    };

    // Malformed Preconditions rejected before inspecting control.
    var upper_gen = routes_gen;
    upper_gen[0] = 'A';
    try t.expectError(error.InvalidActivation, snapshot.activate(&control, .{
        .routes_generation = upper_gen,
        .sni_generation = 7,
        .min_sni_hosts = 1,
    }));
    try t.expectError(error.InvalidActivation, snapshot.activate(&control, .{
        .routes_generation = routes_gen,
        .sni_generation = 7,
        .min_sni_hosts = 0,
    }));
    try t.expect(control.isPaused());

    // Requesting identity_sha256 when snapshot cannot measure it fails closed.
    try t.expectError(error.PublicationIncomplete, snapshot.activate(&control, .{
        .routes_generation = routes_gen,
        .sni_generation = 7,
        .min_sni_hosts = 1,
        .identity_sha256 = id_a,
    }));
    try t.expect(control.isPaused());

    snapshot.identity_sha256 = id_a;

    // Mismatched identity or stale/ahead revocation_version fails with StaleGeneration.
    try t.expectError(error.StaleGeneration, snapshot.activate(&control, .{
        .routes_generation = routes_gen,
        .sni_generation = 7,
        .min_sni_hosts = 1,
        .identity_sha256 = id_b,
        .revocation_version = 2,
    }));
    try t.expectError(error.StaleGeneration, snapshot.activate(&control, .{
        .routes_generation = routes_gen,
        .sni_generation = 7,
        .min_sni_hosts = 1,
        .identity_sha256 = id_a,
        .revocation_version = 1,
    }));
    try t.expectError(error.StaleGeneration, snapshot.activate(&control, .{
        .routes_generation = routes_gen,
        .sni_generation = 7,
        .min_sni_hosts = 1,
        .identity_sha256 = id_a,
        .revocation_version = 3,
    }));
    try t.expect(control.isPaused());

    // Lifecycle cross-thread drain blocks activation and keeps paused true.
    try control.lifecycle.enter();
    control.lifecycle.requestDrain();
    try t.expectError(error.Draining, snapshot.activate(&control, .{
        .routes_generation = routes_gen,
        .sni_generation = 7,
        .min_sni_hosts = 1,
        .identity_sha256 = id_a,
        .revocation_version = 2,
    }));
    try t.expect(control.isPaused());
    control.lifecycle.leave();

    // Exact preconditions activate once; immediate replay returns AlreadyActive.
    const good = Preconditions{
        .routes_generation = routes_gen,
        .sni_generation = 7,
        .min_sni_hosts = 1,
        .identity_sha256 = id_a,
        .revocation_version = 2,
    };
    try snapshot.activate(&control, good);
    try t.expect(!control.isPaused());
    try t.expectError(error.AlreadyActive, snapshot.activate(&control, good));
}

test "HTTP adapter reports identity_sha256 and revocation_version, rejects malformed inputs, and preserves legacy requests" {
    const t = std.testing;
    var control = state.Control{};
    control.setPaused(true);
    var scratch: [512]u8 = undefined;

    const routes_gen = "0123456789abcdef0123456789abcdef";
    const tag = "\"" ++ routes_gen ++ "\"";
    const id_bytes: [32]u8 = blk: {
        var b: [32]u8 = undefined;
        for (&b, 0..) |*slot, i| slot.* = @intCast(i);
        break :blk b;
    };
    const id_hex = std.fmt.bytesToHex(id_bytes, .lower);
    const wrong_id_hex = std.fmt.bytesToHex(@as([32]u8, @splat(0xff)), .lower);

    var snapshot = Snapshot{
        .tag = tag.*,
        .routes_applied = true,
        .route_count = 3,
        .sni_generation = 11,
        .sni_host_count = 2,
        .identity_sha256 = null,
    };

    // GET /admin/handover with null identity_sha256 and revocation_version 0.
    const get_null = snapshot.handle(&control, false, .GET, "", &scratch);
    try t.expectEqual(@as(u16, 200), get_null.status);
    try t.expect(std.mem.indexOf(u8, get_null.body, "\"identity_sha256\":null") != null);
    try t.expect(std.mem.indexOf(u8, get_null.body, "\"revocation_version\":0") != null);

    // Worst-case response bounds stay strictly inside 512 bytes.
    const max_snapshot = Snapshot{
        .tag = tag.*,
        .routes_applied = false,
        .route_count = std.math.maxInt(u32),
        .sni_generation = std.math.maxInt(u64),
        .sni_host_count = std.math.maxInt(usize),
        .identity_sha256 = id_bytes,
    };
    control.revocation_sync.applied_version = std.math.maxInt(u64);
    const get_max = max_snapshot.handle(&control, false, .GET, "", &scratch);
    try t.expectEqual(@as(u16, 200), get_max.status);
    try t.expect(get_max.body.len <= 512);
    control.revocation_sync.applied_version = 0;

    // Requesting identity_sha256 over HTTP when server identity is null fails with 412.
    var req_buf: [512]u8 = undefined;
    const req_with_id = try std.fmt.bufPrint(
        &req_buf,
        "{{\"routes_generation\":{s},\"sni_generation\":11,\"min_sni_hosts\":2,\"identity_sha256\":\"{s}\"}}",
        .{ tag, &id_hex },
    );
    try t.expectEqual(@as(u16, 412), snapshot.handle(&control, true, .POST, req_with_id, &scratch).status);
    try t.expect(control.isPaused());

    // Populate measured identity and advance revocations to version 1.
    snapshot.identity_sha256 = id_bytes;
    _ = try control.revocation_sync.applyCheckedDelta(.{ .version = 1, .serials = &.{99} }, &control.revocations);

    const get_full = snapshot.handle(&control, false, .GET, "", &scratch);
    try t.expectEqual(@as(u16, 200), get_full.status);
    var expected_id_field: [96]u8 = undefined;
    const id_kv = try std.fmt.bufPrint(&expected_id_field, "\"identity_sha256\":\"{s}\"", .{&id_hex});
    try t.expect(std.mem.indexOf(u8, get_full.body, id_kv) != null);
    try t.expect(std.mem.indexOf(u8, get_full.body, "\"revocation_version\":1") != null);

    // Strictly reject malformed optional fields with 400 and unchanged paused state.
    const prefix = "{\"routes_generation\":" ++ tag ++ ",\"sni_generation\":11,\"min_sni_hosts\":2,";
    const bad_requests = [_][]const u8{
        "{\"routes_generation\":null,\"sni_generation\":11,\"min_sni_hosts\":2}",
        "{\"routes_generation\":123,\"sni_generation\":11,\"min_sni_hosts\":2}",
        "{\"routes_generation\":[],\"sni_generation\":11,\"min_sni_hosts\":2}",
        "{\"routes_generation\":\"\\u0041123456789abcdef0123456789abcdef\",\"sni_generation\":11,\"min_sni_hosts\":2}",
        prefix ++ "\"identity_sha256\":null}",
        prefix ++ "\"revocation_version\":null}",
        prefix ++ "\"identity_sha256\":null,\"revocation_version\":null}",
        prefix ++ "\"identity_sha256\":123}",
        prefix ++ "\"identity_sha256\":\"\"}",
        prefix ++ "\"identity_sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde\"}",
        prefix ++ "\"identity_sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0\"}",
        prefix ++ "\"identity_sha256\":\"0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef\"}",
        prefix ++ "\"identity_sha256\":\"\\u0041123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"}",
        prefix ++ "\"identity_sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg\"}",
        prefix ++ "\"identity_sha256\":\"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"}",
        prefix ++ "\"revocation_version\":\"1\"}",
        prefix ++ "\"revocation_version\":-1}",
        prefix ++ "\"revocation_version\":1.5}",
        prefix ++ "\"revocation_version\":true}",
        prefix ++ "\"revocation_version\":18446744073709551616}",
        prefix ++ "\"revocation_version\":1,\"revocation_version\":1}",
        prefix ++ "\"identity_sha256\":\"" ++ id_hex ++ "\",\"identity_sha256\":\"" ++ id_hex ++ "\"}",
    };
    for (bad_requests) |bad| {
        try t.expectEqual(@as(u16, 400), snapshot.handle(&control, true, .POST, bad, &scratch).status);
        try t.expect(control.isPaused());
    }

    // Matching ASCII byte arrays must be rejected as non-string tokens with 400 and unchanged paused state.
    const AsciiArray = struct {
        fn format(buf: []u8, text: []const u8) ![]const u8 {
            var pos: usize = 0;
            buf[pos] = '[';
            pos += 1;
            for (text, 0..) |ch, i| {
                if (i != 0) {
                    buf[pos] = ',';
                    pos += 1;
                }
                const num = try std.fmt.bufPrint(buf[pos..], "{d}", .{ch});
                pos += num.len;
            }
            buf[pos] = ']';
            pos += 1;
            return buf[0..pos];
        }
    };
    var routes_arr_buf: [256]u8 = undefined;
    const routes_ascii_arr = try AsciiArray.format(&routes_arr_buf, routes_gen);
    var id_arr_buf: [512]u8 = undefined;
    const id_ascii_arr = try AsciiArray.format(&id_arr_buf, &id_hex);
    var arr_req_buf: [1024]u8 = undefined;

    const routes_arr_req = try std.fmt.bufPrint(
        &arr_req_buf,
        "{{\"routes_generation\":{s},\"sni_generation\":11,\"min_sni_hosts\":2,\"identity_sha256\":\"{s}\",\"revocation_version\":1}}",
        .{ routes_ascii_arr, &id_hex },
    );
    try t.expectEqual(@as(u16, 400), snapshot.handle(&control, true, .POST, routes_arr_req, &scratch).status);
    try t.expect(control.isPaused());

    const id_arr_req = try std.fmt.bufPrint(
        &arr_req_buf,
        "{{\"routes_generation\":{s},\"sni_generation\":11,\"min_sni_hosts\":2,\"identity_sha256\":{s},\"revocation_version\":1}}",
        .{ tag, id_ascii_arr },
    );
    try t.expectEqual(@as(u16, 400), snapshot.handle(&control, true, .POST, id_arr_req, &scratch).status);
    try t.expect(control.isPaused());

    const both_arr_req = try std.fmt.bufPrint(
        &arr_req_buf,
        "{{\"routes_generation\":{s},\"sni_generation\":11,\"min_sni_hosts\":2,\"identity_sha256\":{s},\"revocation_version\":1}}",
        .{ routes_ascii_arr, id_ascii_arr },
    );
    try t.expectEqual(@as(u16, 400), snapshot.handle(&control, true, .POST, both_arr_req, &scratch).status);
    try t.expect(control.isPaused());

    // Mismatched identity_sha256 or revocation_version rejected with 412 and unchanged paused state.
    const mismatch_id = try std.fmt.bufPrint(
        &req_buf,
        "{{\"routes_generation\":{s},\"sni_generation\":11,\"min_sni_hosts\":2,\"identity_sha256\":\"{s}\",\"revocation_version\":1}}",
        .{ tag, &wrong_id_hex },
    );
    try t.expectEqual(@as(u16, 412), snapshot.handle(&control, true, .POST, mismatch_id, &scratch).status);
    try t.expect(control.isPaused());

    const mismatch_rev = try std.fmt.bufPrint(
        &req_buf,
        "{{\"routes_generation\":{s},\"sni_generation\":11,\"min_sni_hosts\":2,\"identity_sha256\":\"{s}\",\"revocation_version\":0}}",
        .{ tag, &id_hex },
    );
    try t.expectEqual(@as(u16, 412), snapshot.handle(&control, true, .POST, mismatch_rev, &scratch).status);
    try t.expect(control.isPaused());

    // Exact identity_sha256 and revocation_version succeed with 200.
    const exact_req = try std.fmt.bufPrint(
        &req_buf,
        "{{\"routes_generation\":{s},\"sni_generation\":11,\"min_sni_hosts\":2,\"identity_sha256\":\"{s}\",\"revocation_version\":1}}",
        .{ tag, &id_hex },
    );
    const ok = snapshot.handle(&control, true, .POST, exact_req, &scratch);
    try t.expectEqual(@as(u16, 200), ok.status);
    try t.expect(std.mem.indexOf(u8, ok.body, "\"paused\":false") != null);
    try t.expect(std.mem.indexOf(u8, ok.body, id_kv) != null);
    try t.expect(std.mem.indexOf(u8, ok.body, "\"revocation_version\":1") != null);
    try t.expect(!control.isPaused());

    // Replay returns 409.
    try t.expectEqual(@as(u16, 409), snapshot.handle(&control, true, .POST, exact_req, &scratch).status);

    // Valid JSON string escapes remain accepted for both routes_generation and identity_sha256.
    control.setPaused(true);
    const escaped_req = try std.fmt.bufPrint(
        &req_buf,
        "{{\"routes_generation\":\"\\u0030123456789\\u0061bcdef0123456789abcdef\",\"sni_generation\":11,\"min_sni_hosts\":2,\"identity_sha256\":\"\\u0030{s}\\u0066\",\"revocation_version\":1}}",
        .{id_hex[1 .. id_hex.len - 1]},
    );
    const escaped_ok = snapshot.handle(&control, true, .POST, escaped_req, &scratch);
    try t.expectEqual(@as(u16, 200), escaped_ok.status);
    try t.expect(std.mem.indexOf(u8, escaped_ok.body, "\"paused\":false") != null);
    try t.expect(!control.isPaused());
    try t.expectEqual(@as(u16, 409), snapshot.handle(&control, true, .POST, escaped_req, &scratch).status);

    // Legacy request (omitting identity_sha256 and revocation_version) still succeeds when paused.
    control.setPaused(true);
    const legacy_req = "{\"routes_generation\":" ++ tag ++ ",\"sni_generation\":11,\"min_sni_hosts\":2}";
    const legacy_ok = snapshot.handle(&control, true, .POST, legacy_req, &scratch);
    try t.expectEqual(@as(u16, 200), legacy_ok.status);
    try t.expect(!control.isPaused());
}

test "Snapshot.capture measures live TLS identity and rejects stale activation after same-host cert swap" {
    const build_options = @import("build_options");
    if (comptime !build_options.enable_tls) return;
    const pki = @import("pki");
    const t = std.testing;
    const now = std.Io.Clock.real.now(t.io).toSeconds();

    var control = state.Control{};
    control.setPaused(true);
    var table = state.Routing{};
    const seed = "{\"routes\":[{\"host\":\"svc.example\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":8042}]}";
    var why: ?@import("http_server").route_preview.Diagnostic = null;
    table.managed_routes = try state.routes.Control.init(t.allocator, t.io, "", seed, &why);
    defer table.managed_routes.?.deinit();
    var diag: [192]u8 = undefined;
    const initial_tag = table.managed_routes.?.tag;
    const apply_reply = table.managed_routes.?.handle(t.io, "POST", "/admin/routes/apply", seed, .{
        .file_digest = null,
        .base = &initial_tag,
        .operation_id = "handover-identity-test",
    }, &diag);
    try t.expectEqual(@as(u16, 200), apply_reply.status);

    const pump = try t.allocator.create(state.ServerPump);
    defer t.allocator.destroy(pump);
    pump.filter_ctx = try @import("http_server").tls_filter.Tls13BioFilter.Context.init(t.io, .{
        .enable_h2 = false,
        .unknown_sni = .reject_uncovered,
    });
    defer pump.filter_ctx.deinit();

    const Helpers = struct {
        fn issuePem(cn: [*:0]const u8, san: [*:0]const u8, serial: c_long, cert_buf: *[4096]u8, key_buf: *[4096]u8) !struct { cert: []const u8, key: []const u8 } {
            var leaf = try pki.x509.issueLeaf(null, cn, san, .server_auth, serial, 3600);
            defer leaf.deinit();
            return .{
                .cert = try pki.x509.exportCertPem(leaf.cert, cert_buf),
                .key = try pki.x509.exportKeyPem(leaf.pkey, key_buf),
            };
        }
    };

    var cert1_buf: [4096]u8 = undefined;
    var key1_buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &key1_buf);
    const pem1 = try Helpers.issuePem("svc.example", "DNS:svc.example", 501, &cert1_buf, &key1_buf);

    var cert2_buf: [4096]u8 = undefined;
    var key2_buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &key2_buf);
    const pem2 = try Helpers.issuePem("svc.example", "DNS:svc.example", 502, &cert2_buf, &key2_buf);

    _ = try pump.filter_ctx.setSniPem("svc.example", pem1.cert, pem1.key, now);
    const snap1 = Snapshot.capture(&table, pump);
    try t.expect(snap1.identity_sha256 != null);

    // Swap certificate for the same host; identity_sha256 changes even with same hostname.
    _ = try pump.filter_ctx.setSniPem("svc.example", pem2.cert, pem2.key, now);
    const snap2 = Snapshot.capture(&table, pump);
    try t.expect(snap2.identity_sha256 != null);
    try t.expect(!std.mem.eql(u8, &snap1.identity_sha256.?, &snap2.identity_sha256.?));

    // Replaying snap1's identity_sha256 against snap2 (even with updated sni_generation)
    // fails both typed activate() and HTTP handle() without unpausing.
    try t.expectError(error.StaleGeneration, snap2.activate(&control, .{
        .routes_generation = snap2.tag.?[1..33].*,
        .sni_generation = snap2.sni_generation,
        .min_sni_hosts = 1,
        .identity_sha256 = snap1.identity_sha256.?,
        .revocation_version = 0,
    }));
    try t.expect(control.isPaused());

    var scratch: [512]u8 = undefined;
    var req_buf: [512]u8 = undefined;
    const stale_id_hex = std.fmt.bytesToHex(snap1.identity_sha256.?, .lower);
    const stale_body = try std.fmt.bufPrint(
        &req_buf,
        "{{\"routes_generation\":{s},\"sni_generation\":{d},\"min_sni_hosts\":1,\"identity_sha256\":\"{s}\",\"revocation_version\":0}}",
        .{ &snap2.tag.?, snap2.sni_generation, &stale_id_hex },
    );
    try t.expectEqual(@as(u16, 412), snap2.handle(&control, true, .POST, stale_body, &scratch).status);
    try t.expect(control.isPaused());

    // Current measured identity_sha256 activates cleanly.
    const live_id_hex = std.fmt.bytesToHex(snap2.identity_sha256.?, .lower);
    const live_body = try std.fmt.bufPrint(
        &req_buf,
        "{{\"routes_generation\":{s},\"sni_generation\":{d},\"min_sni_hosts\":1,\"identity_sha256\":\"{s}\",\"revocation_version\":0}}",
        .{ &snap2.tag.?, snap2.sni_generation, &live_id_hex },
    );
    try t.expectEqual(@as(u16, 200), snap2.handle(&control, true, .POST, live_body, &scratch).status);
    try t.expect(!control.isPaused());
}

test "activate serializes concurrent callers, revocation updates, and drain transitions" {
    const t = std.testing;
    const routes_gen = "0123456789abcdef0123456789abcdef".*;
    const tag = "\"" ++ routes_gen ++ "\"";
    const id_a: [32]u8 = @splat(0x42);
    const snapshot = Snapshot{
        .tag = tag.*,
        .routes_applied = true,
        .route_count = 1,
        .sni_generation = 3,
        .sni_host_count = 1,
        .identity_sha256 = id_a,
    };

    // 1. Two concurrent activate callers: exactly one wins, the other gets AlreadyActive.
    for (0..32) |_| {
        var control = state.Control{};
        control.setPaused(true);
        var start = std.atomic.Value(bool).init(false);
        var worker_ok = std.atomic.Value(u32).init(0);
        var worker_already = std.atomic.Value(u32).init(0);

        const Worker = struct {
            fn run(
                snap: *const Snapshot,
                ctrl: *state.Control,
                go: *const std.atomic.Value(bool),
                ok_out: *std.atomic.Value(u32),
                already_out: *std.atomic.Value(u32),
            ) void {
                while (!go.load(.acquire)) std.atomic.spinLoopHint();
                if (snap.activate(ctrl, .{
                    .routes_generation = routes_gen,
                    .sni_generation = 3,
                    .min_sni_hosts = 1,
                    .identity_sha256 = id_a,
                    .revocation_version = 0,
                })) |_| {
                    _ = ok_out.fetchAdd(1, .acq_rel);
                } else |err| {
                    if (err == error.AlreadyActive) _ = already_out.fetchAdd(1, .acq_rel);
                }
            }
        };

        const main_res = blk: {
            var thr = try std.Thread.spawn(.{}, Worker.run, .{ &snapshot, &control, &start, &worker_ok, &worker_already });
            defer thr.join();
            defer start.store(true, .release);
            start.store(true, .release);
            break :blk snapshot.activate(&control, .{
                .routes_generation = routes_gen,
                .sni_generation = 3,
                .min_sni_hosts = 1,
                .identity_sha256 = id_a,
                .revocation_version = 0,
            });
        };
        var main_ok: u32 = 0;
        var main_already: u32 = 0;
        if (main_res) |_| {
            main_ok = 1;
        } else |err| {
            try t.expectEqual(error.AlreadyActive, err);
            main_already = 1;
        }
        try t.expectEqual(@as(u32, 1), main_ok + worker_ok.load(.acquire));
        try t.expectEqual(@as(u32, 1), main_already + worker_already.load(.acquire));
        try t.expect(!control.isPaused());
    }

    // 2. Revocation update under state_lock racing with activate expecting version 0:
    // either activation happened before version 1 (paused=false when worker took lock)
    // or activation saw version 1 and failed with StaleGeneration (paused=true).
    for (0..32) |_| {
        var control = state.Control{};
        control.setPaused(true);
        var start = std.atomic.Value(bool).init(false);
        var saw_paused_before_rev1 = std.atomic.Value(bool).init(false);

        const RevWorker = struct {
            fn run(ctrl: *state.Control, go: *const std.atomic.Value(bool), paused_out: *std.atomic.Value(bool)) void {
                while (!go.load(.acquire)) std.atomic.spinLoopHint();
                ctrl.lockState();
                defer ctrl.unlockState();
                paused_out.store(ctrl.isPaused(), .release);
                _ = ctrl.revocation_sync.applyCheckedDelta(.{ .version = 1, .serials = &.{77} }, &ctrl.revocations) catch unreachable;
            }
        };

        const main_res = blk: {
            var thr = try std.Thread.spawn(.{}, RevWorker.run, .{ &control, &start, &saw_paused_before_rev1 });
            defer thr.join();
            defer start.store(true, .release);
            start.store(true, .release);
            break :blk snapshot.activate(&control, .{
                .routes_generation = routes_gen,
                .sni_generation = 3,
                .min_sni_hosts = 1,
                .identity_sha256 = id_a,
                .revocation_version = 0,
            });
        };
        const activated = if (main_res) |_| true else |err| blk: {
            try t.expectEqual(error.StaleGeneration, err);
            break :blk false;
        };
        if (activated) {
            try t.expect(!saw_paused_before_rev1.load(.acquire));
            try t.expect(!control.isPaused());
        } else {
            try t.expect(saw_paused_before_rev1.load(.acquire));
            try t.expect(control.isPaused());
        }
    }

    // 3. Cross-thread lifecycle.requestDrain racing with activate never leaves
    // paused=false when Draining is returned.
    for (0..32) |_| {
        var control = state.Control{};
        control.setPaused(true);
        try control.lifecycle.enter();
        defer control.lifecycle.leave();
        var start = std.atomic.Value(bool).init(false);

        const DrainWorker = struct {
            fn run(ctrl: *state.Control, go: *const std.atomic.Value(bool)) void {
                while (!go.load(.acquire)) std.atomic.spinLoopHint();
                ctrl.lifecycle.requestDrain();
            }
        };

        const res = blk: {
            var thr = try std.Thread.spawn(.{}, DrainWorker.run, .{ &control, &start });
            defer thr.join();
            defer start.store(true, .release);
            start.store(true, .release);
            break :blk snapshot.activate(&control, .{
                .routes_generation = routes_gen,
                .sni_generation = 3,
                .min_sni_hosts = 1,
                .identity_sha256 = id_a,
                .revocation_version = 0,
            });
        };
        if (res) |_| {
            try t.expect(!control.isPaused());
        } else |err| {
            try t.expectEqual(error.Draining, err);
            try t.expect(control.isPaused());
        }
    }
}
