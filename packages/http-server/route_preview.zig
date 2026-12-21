//! Offline comparison of the managed HTTP proxy's upstream selection.
const std = @import("std");
const snap = @import("snapshot.zig");
const Allocator = std.mem.Allocator;
const Table = snap.IngressSnapshot;

pub const document_bytes_max = 48 * 1024;
pub const Diagnostic = struct { route_index: usize, reason: []const u8 };

pub const CompileOptions = struct {
    /// Permit per-route `static_dir` targets (must be true only when an operator
    /// `--static-root` jail is configured, or during offline `routes diff`).
    allow_static_routes: bool = false,
    /// Enable only with a configured admission dialer or during offline diff.
    allow_admission_routes: bool = false,
};

// Explicit null must never silently select a TCP binding.
const AdmissionTarget = struct {
    hex: ?[]const u8 = null,

    pub fn jsonParse(_: Allocator, source: anytype, _: std.json.ParseOptions) !AdmissionTarget {
        const token = try source.next();
        if (token != .string) return error.UnexpectedToken;
        return .{ .hex = token.string };
    }

    fn decode(hex: []const u8) ?[16]u8 {
        if (hex.len != 32) return null;
        var target: [16]u8 = undefined;
        _ = std.fmt.hexToBytes(&target, hex) catch return null;
        if (!std.mem.eql(u8, hex, &std.fmt.bytesToHex(target, .lower))) return null;
        return target;
    }
};

// A missing budget is distinct from an explicit null. Only accept integer
// JSON tokens, since the default integer decoder also accepts quoted numbers.
fn Budget(comptime T: type) type {
    return struct {
        value: ?T = null,

        pub fn jsonParse(_: Allocator, source: anytype, _: std.json.ParseOptions) !@This() {
            const token = try source.next();
            if (token != .number) return error.UnexpectedToken;
            return .{ .value = try std.fmt.parseInt(T, token.number, 10) };
        }
    };
}

const Timeout = Budget(u32);

const Binding = struct {
    host: []const u8,
    path_prefix: []const u8 = "/",
    upstream_host: ?[]const u8 = null,
    upstream_port: ?u16 = null,
    admission_target: AdmissionTarget = .{},
    static_dir: ?[]const u8 = null,
    spa_fallback: bool = false,
    strip_prefix: bool = false,
    preserve_host: bool = true,
    drop_underscore_headers: bool = false,
    allow_websocket: bool = false,
    upgrade_protocol: ?[]const u8 = null,
    upstream_h2c: bool = false,
    streaming: bool = false,
    max_body_bytes: Budget(u64) = .{},
    queue_timeout_ms: Timeout = .{},
    timeout_ms: Timeout = .{},
    connect_timeout_ms: Timeout = .{},
    idle_timeout_ms: Timeout = .{},
};

/// Only accepts bindings the managed HTTP dispatcher can actually serve.
pub fn compile(gpa: Allocator, raw: []const u8, table: *Table, diagnostic: *?Diagnostic) !void {
    return compileWithOptions(gpa, raw, table, diagnostic, .{});
}

pub fn compileWithOptions(
    gpa: Allocator,
    raw: []const u8,
    table: *Table,
    diagnostic: *?Diagnostic,
    options: CompileOptions,
) !void {
    diagnostic.* = null;
    if (raw.len > document_bytes_max) return error.DocumentTooLarge;
    const doc = try std.json.parseFromSlice(struct { routes: []const Binding }, gpa, raw, .{});
    defer doc.deinit();
    if (doc.value.routes.len > snap.exact_routes_max + 1) return error.TooManyRoutes;
    const specs = try gpa.alloc(snap.RouteSpec, doc.value.routes.len);
    defer gpa.free(specs);
    for (doc.value.routes, specs, 0..) |r, *spec, i| {
        for (r.path_prefix) |ch| {
            if (ch < 0x21 or ch > 0x7e or ch == '?' or ch == '#') {
                diagnostic.* = .{ .route_index = i, .reason = "invalid_path_prefix" };
                return error.InvalidRoute;
            }
        }
        if (isBuiltinSubtree(r.path_prefix)) {
            diagnostic.* = .{ .route_index = i, .reason = "reserved_builtin_path_prefix" };
            return error.InvalidRoute;
        }
        const has_static = r.static_dir != null;
        const has_upstream = r.upstream_host != null or r.upstream_port != null;
        if ((has_static and has_upstream) or (r.admission_target.hex != null and (has_static or has_upstream))) {
            diagnostic.* = .{ .route_index = i, .reason = "conflicting_route_target" };
            return error.InvalidRoute;
        }
        spec.* = .{
            .host = r.host,
            .path_prefix = r.path_prefix,
            .static_dir = r.static_dir,
            .spa_fallback = r.spa_fallback,
            .strip_prefix = r.strip_prefix,
            .preserve_host = r.preserve_host,
            .drop_underscore_headers = r.drop_underscore_headers,
            .allow_websocket = r.allow_websocket,
            .upgrade_protocol = r.upgrade_protocol,
            .upstream_h2c = r.upstream_h2c,
            .streaming = r.streaming,
            .queue_timeout_ms = r.queue_timeout_ms.value,
            .max_body_bytes = r.max_body_bytes.value,
        };
        if (r.admission_target.hex) |hex| {
            if (!options.allow_admission_routes) {
                diagnostic.* = .{ .route_index = i, .reason = "admission_not_configured" };
                return error.InvalidRoute;
            }
            spec.admission_target = AdmissionTarget.decode(hex) orelse {
                diagnostic.* = .{ .route_index = i, .reason = "invalid_admission_target" };
                return error.InvalidRoute;
            };
        } else if (has_static) {
            if (!options.allow_static_routes) {
                diagnostic.* = .{ .route_index = i, .reason = "static_root_not_configured" };
                return error.InvalidRoute;
            }
        } else {
            if (r.spa_fallback) {
                diagnostic.* = .{ .route_index = i, .reason = "conflicting_route_target" };
                return error.InvalidRoute;
            }
            const up_host = r.upstream_host orelse {
                diagnostic.* = .{ .route_index = i, .reason = "missing_route_target" };
                return error.InvalidRoute;
            };
            const up_port = r.upstream_port orelse {
                diagnostic.* = .{ .route_index = i, .reason = "missing_route_target" };
                return error.InvalidRoute;
            };
            _ = @import("proxy.zig").parseEndpoint(up_host, up_port) catch {
                diagnostic.* = .{ .route_index = i, .reason = if (up_port == 0) "invalid_upstream_port" else "expected_ip_or_localhost" };
                return error.InvalidRoute;
            };
            spec.upstream_host = up_host;
            spec.upstream_port = up_port;
        }
        if (r.timeout_ms.value) |ms| {
            spec.route_timeout_ms = ms;
            spec.enforce_route_timeout = true;
        }
        if (r.connect_timeout_ms.value) |ms| {
            spec.connect_timeout_ms = ms;
            spec.override_connect_timeout = true;
        }
        if (r.idle_timeout_ms.value) |ms| {
            spec.idle_timeout_ms = ms;
            spec.override_idle_timeout = true;
        }
    }
    switch (table.buildFromSpecs(0, specs, .off, .overwrite_and_strip)) {
        .applied => {},
        .refused => |cause| {
            diagnostic.* = .{ .route_index = cause.route_index, .reason = @tagName(cause.reason) };
            return error.InvalidRoute;
        },
    }
}

pub fn pathWithoutQuery(target: []const u8) []const u8 {
    return target[0 .. std.mem.indexOfScalar(u8, target, '?') orelse target.len];
}

fn isBuiltinSubtree(path: []const u8) bool {
    return std.mem.startsWith(u8, path, "/admin/") or std.mem.startsWith(u8, path, "/.well-known/acme-challenge/");
}

pub fn isBuiltinPath(path: []const u8) bool {
    return std.mem.eql(u8, path, "/healthz") or std.mem.eql(u8, path, "/readyz") or
        std.mem.eql(u8, path, "/metrics") or isBuiltinSubtree(path);
}

const Strings = std.StringArrayHashMapUnmanaged(void);
fn add(strings: *Strings, gpa: Allocator, value: []const u8) !void {
    try strings.put(gpa, value, {});
}

fn sortStrings(strings: *Strings) void {
    const Order = struct {
        keys: []const []const u8,
        pub fn lessThan(ctx: @This(), a: usize, b: usize) bool {
            return std.mem.order(u8, ctx.keys[a], ctx.keys[b]) == .lt;
        }
    };
    strings.sort(Order{ .keys = strings.keys() });
}

const Destination = union(enum) {
    upstream: struct { host: []const u8, port: u16 },
    admission: [16]u8,
    static: struct { path_prefix: []const u8, static_dir: []const u8, spa_fallback: bool },

    pub fn jsonStringify(self: Destination, jw: anytype) !void {
        switch (self) {
            .upstream => |u| try jw.write(u),
            .admission => |target| {
                const hex = std.fmt.bytesToHex(target, .lower);
                try jw.write(.{ .admission_target = @as([]const u8, &hex) });
            },
            .static => |st| try jw.write(st),
        }
    }
};

fn destination(route: ?*const snap.IngressRoute) ?Destination {
    const r = route orelse return null;
    if (r.admission_target) |target| return .{ .admission = target };
    if (r.is_static) {
        return .{ .static = .{ .path_prefix = r.path_prefix.slice(), .static_dir = r.static_dir.slice(), .spa_fallback = r.spa_fallback } };
    }
    const host = r.upstream_host.slice();
    return .{ .upstream = .{ .host = if (std.mem.eql(u8, host, "localhost")) "127.0.0.1" else host, .port = r.upstream_port } };
}

fn same(a: ?Destination, b: ?Destination) bool {
    if (a == null or b == null) return a == null and b == null;
    return switch (a.?) {
        .upstream => |ua| switch (b.?) {
            .upstream => |ub| blk: {
                if (ua.port != ub.port) break :blk false;
                if (std.mem.eql(u8, ua.host, ub.host)) break :blk true;
                const left = std.Io.net.Ip6Address.parse(ua.host, ua.port) catch break :blk false;
                const right = std.Io.net.Ip6Address.parse(ub.host, ub.port) catch break :blk false;
                break :blk std.mem.eql(u8, &left.bytes, &right.bytes);
            },
            else => false,
        },
        .admission => |target| b.? == .admission and std.mem.eql(u8, &target, &b.?.admission),
        .static => |sa| switch (b.?) {
            .static => |sb| sa.spa_fallback == sb.spa_fallback and
                std.mem.eql(u8, sa.path_prefix, sb.path_prefix) and
                std.mem.eql(u8, sa.static_dir, sb.static_dir),
            else => false,
        },
    };
}

/// Each exact name and each wildcard's otherwise-unmatched label form host
/// classes. Within one class, match results can change only at a route prefix.
pub fn diff(gpa: Allocator, old: *const Table, new: *const Table, out: *std.Io.Writer) !void {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const alloc = arena.allocator();
    const tables = [2]*const Table{ old, new };
    var hosts: Strings = .empty;
    var suffixes: Strings = .empty;
    for (tables) |table| {
        for (table.exact_routes[0..table.exact_count]) |*r| try add(&hosts, alloc, r.host.slice());
        if (table.has_wildcard) try add(&suffixes, alloc, table.wildcard_route.host.slice()[1..]);
    }
    for (suffixes.keys()) |suffix| {
        var i: usize = 0;
        while (true) : (i += 1) {
            const candidate = try std.fmt.allocPrint(alloc, "{d}{s}", .{ i, suffix });
            if (!hosts.contains(candidate)) {
                try add(&hosts, alloc, candidate);
                break;
            }
        }
    }
    sortStrings(&hosts);
    try out.writeAll("{\"scope\":\"http_proxy_upstream_selection\"}\n");
    for (hosts.keys()) |host| {
        var paths: Strings = .empty;
        try add(&paths, alloc, "/");
        for (tables) |table| {
            for (table.exact_routes[0..table.exact_count]) |*r| {
                if (std.mem.eql(u8, host, r.host.slice())) try add(&paths, alloc, r.path_prefix.slice());
            }
            if (table.has_wildcard and snap.matchesOneLabelWildcard(table.wildcard_route.host.slice(), host))
                try add(&paths, alloc, table.wildcard_route.path_prefix.slice());
        }
        // These reserved exact paths still allow proxying below the next slash.
        for ([_][]const u8{ "/healthz/", "/readyz/", "/metrics/" }) |child| {
            if (paths.contains(child[0 .. child.len - 1])) try add(&paths, alloc, child);
        }
        sortStrings(&paths);
        var lookup_buf: [snap.host_bytes_max + 2]u8 = undefined;
        const lookup_host = if (snap.isValidBareIpv6(host))
            std.fmt.bufPrint(&lookup_buf, "[{s}]", .{host}) catch continue
        else
            host;
        for (paths.keys()) |path| {
            if (isBuiltinPath(path)) continue;
            const before = destination(old.matchHttp(lookup_host, path));
            const after = destination(new.matchHttp(lookup_host, path));
            if (same(before, after)) continue;
            try std.json.Stringify.value(.{ .host = host, .path = path, .before = before, .after = after }, .{}, out);
            try out.writeByte('\n');
        }
    }
}

test "admission requires canonical hex and a single destination with preserved authority" {
    const gpa = std.testing.allocator;
    const table = try gpa.create(Table);
    defer gpa.destroy(table);
    table.* = .{};
    const opts = CompileOptions{ .allow_admission_routes = true, .allow_static_routes = true };
    const prefix = "{\"routes\":[{\"host\":\"app.test\",\"admission_target\":";
    const valid = "\"00112233445566778899aabbccddeeff\"";
    const suffix = "}]}";
    var why: ?Diagnostic = null;
    inline for (.{ "\"\"", "\"00112233445566778899aabbccddeef\"", "\"00112233445566778899aabbccddeeff0\"", "\"00112233445566778899AABBCCDDEEFF\"", "\"00112233445566778899aabbccddeefg\"" }) |invalid| {
        try std.testing.expectError(error.InvalidRoute, compileWithOptions(gpa, prefix ++ invalid ++ suffix, table, &why, opts));
        try std.testing.expectEqualStrings("invalid_admission_target", why.?.reason);
    }
    inline for (.{ "\"upstream_host\":\"127.0.0.1\"", "\"upstream_port\":0", "\"static_dir\":\"app\"", "\"spa_fallback\":true", "\"preserve_host\":false" }) |field| {
        try std.testing.expectError(error.InvalidRoute, compileWithOptions(gpa, prefix ++ valid ++ "," ++ field ++ suffix, table, &why, opts));
        try std.testing.expectEqualStrings("conflicting_route_target", why.?.reason);
    }
    try std.testing.expectError(error.UnexpectedToken, compileWithOptions(gpa, prefix ++ "null,\"upstream_host\":\"127.0.0.1\",\"upstream_port\":80" ++ suffix, table, &why, opts));
}

test "offline diff compares admission identities and emits their canonical form" {
    const gpa = std.testing.allocator;
    const old = try gpa.create(Table);
    defer gpa.destroy(old);
    const new = try gpa.create(Table);
    defer gpa.destroy(new);
    old.* = .{};
    new.* = .{};
    var why: ?Diagnostic = null;
    const opts = CompileOptions{ .allow_admission_routes = true };
    const first =
        \\{"routes":[{"host":"app.test","admission_target":"00112233445566778899aabbccddeeff"}]}
    ;
    const second =
        \\{"routes":[{"host":"app.test","admission_target":"00112233445566778899aabbccddeefe"}]}
    ;
    try compileWithOptions(gpa, first, old, &why, opts);
    try compileWithOptions(gpa, second, new, &why, opts);
    var buf: [1024]u8 = undefined;
    var out = std.Io.Writer.fixed(&buf);
    try diff(gpa, old, new, &out);
    try std.testing.expect(std.mem.indexOf(u8, out.buffered(), "\"before\":{\"admission_target\":\"00112233445566778899aabbccddeeff\"}") != null);
    try std.testing.expect(std.mem.indexOf(u8, out.buffered(), "\"after\":{\"admission_target\":\"00112233445566778899aabbccddeefe\"}") != null);
    out = std.Io.Writer.fixed(&buf);
    try diff(gpa, old, old, &out);
    try std.testing.expectEqualStrings("{\"scope\":\"http_proxy_upstream_selection\"}\n", out.buffered());
}

test "exact prefix shadows the wildcard outside its own path and reordering changes nothing" {
    const gpa = std.testing.allocator;
    const old = try gpa.create(Table);
    defer gpa.destroy(old);
    const new = try gpa.create(Table);
    defer gpa.destroy(new);
    old.* = .{};
    new.* = .{};
    const wc =
        \\{"host":"*.example.test","upstream_host":"127.0.0.1","upstream_port":9001}
    ;
    const exact =
        \\{"host":"app.example.test","path_prefix":"/api","upstream_host":"127.0.0.1","upstream_port":9002}
    ;
    var why: ?Diagnostic = null;
    try compile(gpa, "{\"routes\":[" ++ wc ++ "]}", old, &why);
    try compile(gpa, "{\"routes\":[" ++ wc ++ "," ++ exact ++ "]}", new, &why);
    var buf: [2048]u8 = undefined;
    var out = std.Io.Writer.fixed(&buf);
    try diff(gpa, old, new, &out);
    const expected =
        \\{"scope":"http_proxy_upstream_selection"}
        \\{"host":"app.example.test","path":"/","before":{"host":"127.0.0.1","port":9001},"after":null}
        \\{"host":"app.example.test","path":"/api","before":{"host":"127.0.0.1","port":9001},"after":{"host":"127.0.0.1","port":9002}}
        \\
    ;
    try std.testing.expectEqualStrings(expected, out.buffered());
    try compile(gpa, "{\"routes\":[" ++ exact ++ "," ++ wc ++ "]}", old, &why);
    out = std.Io.Writer.fixed(&buf);
    try diff(gpa, old, new, &out);
    try std.testing.expectEqualStrings("{\"scope\":\"http_proxy_upstream_selection\"}\n", out.buffered());
}

test "route_preview compares IPv6 origins by address and port" {
    const a = Destination{ .upstream = .{ .host = "::1", .port = 9000 } };
    try std.testing.expect(same(a, .{ .upstream = .{ .host = "0:0:0:0:0:0:0:1", .port = 9000 } }));
    try std.testing.expect(!same(a, .{ .upstream = .{ .host = "::1", .port = 9001 } }));
    try std.testing.expect(!same(a, .{ .upstream = .{ .host = "127.0.0.1", .port = 9000 } }));
}

test "route_preview.diff reports IPv6 route upstream changes" {
    const gpa = std.testing.allocator;
    const old = try gpa.create(Table);
    defer gpa.destroy(old);
    const new = try gpa.create(Table);
    defer gpa.destroy(new);
    old.* = .{};
    new.* = .{};
    var why: ?Diagnostic = null;
    try compile(gpa, "{\"routes\":[{\"host\":\"::1\",\"path_prefix\":\"/api\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":9006}]}", old, &why);
    try compile(gpa, "{\"routes\":[{\"host\":\"::1\",\"path_prefix\":\"/api\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":9007}]}", new, &why);
    var buf: [1024]u8 = undefined;
    var out = std.Io.Writer.fixed(&buf);
    try diff(gpa, old, new, &out);
    const text = out.buffered();
    try std.testing.expect(std.mem.indexOf(u8, text, "\"host\":\"::1\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "9006") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "9007") != null);
}

test "route_preview compiles static_dir routes, enforces allow_static_routes, and diffs targets" {
    const gpa = std.testing.allocator;
    const old = try gpa.create(Table);
    defer gpa.destroy(old);
    const new = try gpa.create(Table);
    defer gpa.destroy(new);
    old.* = .{};
    new.* = .{};

    var why: ?Diagnostic = null;
    const static_doc =
        \\{"routes":[{"host":"app.example.test","path_prefix":"/","static_dir":"sites/app","spa_fallback":true}]}
    ;
    // Default compile fails closed when allow_static_routes is not opted in.
    try std.testing.expectError(error.InvalidRoute, compile(gpa, static_doc, old, &why));
    try std.testing.expectEqualStrings("static_root_not_configured", why.?.reason);

    // Reject conflicting upstream + static_dir and strip_prefix on static_dir.
    const both_doc =
        \\{"routes":[{"host":"app.example.test","upstream_host":"127.0.0.1","upstream_port":9001,"static_dir":"sites/app"}]}
    ;
    try std.testing.expectError(error.InvalidRoute, compileWithOptions(gpa, both_doc, old, &why, .{ .allow_static_routes = true }));
    try std.testing.expectEqualStrings("conflicting_route_target", why.?.reason);

    const strip_static_doc =
        \\{"routes":[{"host":"app.example.test","path_prefix":"/docs","static_dir":"sites/app","strip_prefix":true}]}
    ;
    try std.testing.expectError(error.InvalidRoute, compileWithOptions(gpa, strip_static_doc, old, &why, .{ .allow_static_routes = true }));
    try std.testing.expectEqualStrings("conflicting_route_target", why.?.reason);

    // Diff upstream -> static_dir change.
    const up_doc =
        \\{"routes":[{"host":"app.example.test","path_prefix":"/","upstream_host":"127.0.0.1","upstream_port":9001}]}
    ;
    try compile(gpa, up_doc, old, &why);
    try compileWithOptions(gpa, static_doc, new, &why, .{ .allow_static_routes = true });
    var buf: [1024]u8 = undefined;
    var out = std.Io.Writer.fixed(&buf);
    try diff(gpa, old, new, &out);
    const text = out.buffered();
    try std.testing.expect(std.mem.indexOf(u8, text, "\"static_dir\":\"sites/app\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"spa_fallback\":true") != null);

    // Diff static route adding a narrower path_prefix pointing at the same static_dir emits a change row.
    const static_with_guide =
        \\{"routes":[{"host":"app.example.test","path_prefix":"/","static_dir":"sites/app","spa_fallback":true},{"host":"app.example.test","path_prefix":"/guide","static_dir":"sites/app","spa_fallback":true}]}
    ;
    try compileWithOptions(gpa, static_doc, old, &why, .{ .allow_static_routes = true });
    try compileWithOptions(gpa, static_with_guide, new, &why, .{ .allow_static_routes = true });
    var buf2: [1024]u8 = undefined;
    var out2 = std.Io.Writer.fixed(&buf2);
    try diff(gpa, old, new, &out2);
    const text2 = out2.buffered();
    try std.testing.expect(std.mem.indexOf(u8, text2, "\"path\":\"/guide\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text2, "\"path_prefix\":\"/guide\"") != null);
}

test "route_preview compiles allow_websocket on upstream routes and rejects it on static routes" {
    const gpa = std.testing.allocator;
    var table = Table{};
    var diag: ?Diagnostic = null;

    const ok_json =
        \\{"routes":[{"host":"ws.example.com","path_prefix":"/ws","upstream_host":"127.0.0.1","upstream_port":9010,"allow_websocket":true}]}
    ;
    try compile(gpa, ok_json, &table, &diag);
    try std.testing.expect(diag == null);
    const matched = table.matchHttp("ws.example.com", "/ws/stream").?;
    try std.testing.expect(matched.allow_websocket);

    const bad_json =
        \\{"routes":[{"host":"static.example.com","path_prefix":"/","static_dir":"site","allow_websocket":true}]}
    ;
    try std.testing.expectError(error.InvalidRoute, compileWithOptions(gpa, bad_json, &table, &diag, .{ .allow_static_routes = true }));
    try std.testing.expect(diag != null);
    try std.testing.expectEqualStrings("conflicting_route_target", diag.?.reason);
}

test "route_preview compiles upstream_h2c on upstream routes and rejects it on static routes" {
    var table = Table{};
    var diag: ?Diagnostic = null;
    try compile(
        std.testing.allocator,
        \\{"routes":[{"host":"grpc.example.com","path_prefix":"/api","upstream_host":"127.0.0.1","upstream_port":9020,"upstream_h2c":true}]}
    ,
        &table,
        &diag,
    );
    const matched = table.matchHttp("grpc.example.com", "/api/v1") orelse return error.TestUnexpectedResult;
    try std.testing.expect(matched.upstream_h2c);
    try std.testing.expectError(error.InvalidRoute, compileWithOptions(
        std.testing.allocator,
        \\{"routes":[{"host":"static.example.com","path_prefix":"/","static_dir":"site","upstream_h2c":true}]}
    ,
        &table,
        &diag,
        .{ .allow_static_routes = true },
    ));
    try std.testing.expectEqualStrings("conflicting_route_target", diag.?.reason);
}

test "managed upstream body ceilings accept integer bytes beyond 4 GiB and reject ambiguous input" {
    const t = std.testing;
    var table = Table{};
    var diag: ?Diagnostic = null;
    const prefix =
        \\{"routes":[{"host":"api.test","upstream_host":"localhost","upstream_port":9001,"max_body_bytes":
    ;
    try compile(t.allocator, prefix ++ "8589934592}]}", &table, &diag);
    try t.expectEqual(8589934592, table.matchHttp("api.test", "/").?.max_body_bytes.?);
    try compile(t.allocator, prefix ++ "0}]}", &table, &diag);
    try t.expectEqual(0, table.matchHttp("api.test", "/").?.max_body_bytes.?);
    inline for (.{ "null", "\"123\"", "true" }) |value| {
        try t.expectError(error.UnexpectedToken, compile(t.allocator, prefix ++ value ++ "}]}", &table, &diag));
    }
    try t.expectError(error.Overflow, compile(t.allocator, prefix ++ "18446744073709551616}]}", &table, &diag));
    try t.expectError(error.InvalidCharacter, compile(t.allocator, prefix ++ "1.5}]}", &table, &diag));
    try t.expectError(error.Overflow, compile(t.allocator, prefix ++ "-1}]}", &table, &diag));
}

test "managed scheduling policy preserves defaults and requires a bounded integer queue timeout" {
    const t = std.testing;
    var table = Table{};
    var diag: ?Diagnostic = null;
    const prefix =
        \\{"routes":[{"host":"api.test","upstream_host":"localhost","upstream_port":9001
    ;
    try compile(t.allocator, prefix ++ "}]}", &table, &diag);
    const legacy = table.matchHttp("api.test", "/").?;
    try t.expect(!legacy.streaming and legacy.queue_timeout_ms == null);
    try t.expectEqual(null, legacy.max_body_bytes);

    for ([_]u32{ 1000, 300000 }) |ms| {
        var buf: [256]u8 = undefined;
        const doc = try std.fmt.bufPrint(&buf, "{s},\"streaming\":true,\"upstream_h2c\":true,\"queue_timeout_ms\":{d}}}]}}", .{ prefix, ms });
        try compile(t.allocator, doc, &table, &diag);
        const route = table.matchHttp("api.test", "/").?;
        try t.expect(route.streaming and route.upstream_h2c);
        try t.expectEqual(ms, route.queue_timeout_ms.?);
        try t.expect(!route.enforce_route_timeout and !route.override_idle_timeout);
    }
    inline for (.{ "0", "999", "300001" }) |value| {
        const doc = prefix ++ ",\"queue_timeout_ms\":" ++ value ++ "}]}";
        try t.expectError(error.InvalidRoute, compile(t.allocator, doc, &table, &diag));
        try t.expectEqualStrings("invalid_timeout", diag.?.reason);
    }
    inline for (.{ "\"queue_timeout_ms\":null", "\"queue_timeout_ms\":\"1000\"", "\"streaming\":1", "\"streaming\":\"true\"" }) |field| {
        try t.expectError(error.UnexpectedToken, compile(t.allocator, prefix ++ "," ++ field ++ "}]}", &table, &diag));
    }
    inline for (.{ "\"streaming\":true", "\"queue_timeout_ms\":1000", "\"max_body_bytes\":0" }) |field| {
        const doc = "{\"routes\":[{\"host\":\"docs.test\",\"static_dir\":\"site\"," ++ field ++ "}]}";
        try t.expectError(error.InvalidRoute, compileWithOptions(t.allocator, doc, &table, &diag, .{ .allow_static_routes = true }));
        try t.expectEqualStrings("conflicting_route_target", diag.?.reason);
    }
}

test "managed timeouts are bounded integer budgets for upstream routes only" {
    const gpa = std.testing.allocator;
    var table = Table{};
    var diag: ?Diagnostic = null;
    const prefix =
        \\{"routes":[{"host":"api.test","upstream_host":"localhost","upstream_port":9001,"timeout_ms":
    ;
    const Case = struct { total: u32, connect: u32, idle: u32, valid: bool = false };
    for ([_]Case{
        .{ .total = 1000, .connect = 50, .idle = 3600000, .valid = true },
        .{ .total = 300000, .connect = 60000, .idle = 1000, .valid = true },
        .{ .total = 0, .connect = 50, .idle = 1000 },
        .{ .total = 999, .connect = 50, .idle = 1000 },
        .{ .total = 300001, .connect = 50, .idle = 1000 },
        .{ .total = 1000, .connect = 49, .idle = 1000 },
        .{ .total = 1000, .connect = 60001, .idle = 1000 },
        .{ .total = 1000, .connect = 50, .idle = 999 },
        .{ .total = 1000, .connect = 50, .idle = 3600001 },
    }) |case| {
        var buf: [256]u8 = undefined;
        const doc = try std.fmt.bufPrint(&buf, "{s}{d},\"connect_timeout_ms\":{d},\"idle_timeout_ms\":{d}}}]}}", .{ prefix, case.total, case.connect, case.idle });
        if (!case.valid) {
            try std.testing.expectError(error.InvalidRoute, compile(gpa, doc, &table, &diag));
            try std.testing.expectEqualStrings("invalid_timeout", diag.?.reason);
            continue;
        }
        try compile(gpa, doc, &table, &diag);
        const route = table.matchHttp("api.test", "/").?;
        try std.testing.expect(route.enforce_route_timeout and route.override_connect_timeout and route.override_idle_timeout);
        try std.testing.expectEqual(case.total, route.route_timeout_ms);
        try std.testing.expectEqual(case.connect, route.connect_timeout_ms);
        try std.testing.expectEqual(case.idle, route.idle_timeout_ms);
    }
    inline for (.{ "null", "\"1000\"" }) |value| {
        try std.testing.expectError(error.UnexpectedToken, compile(gpa, prefix ++ value ++ "}]}", &table, &diag));
    }
    const static_doc =
        \\{"routes":[{"host":"docs.test","static_dir":"site","timeout_ms":1000}]}
    ;
    try std.testing.expectError(error.InvalidRoute, compileWithOptions(gpa, static_doc, &table, &diag, .{ .allow_static_routes = true }));
    try std.testing.expectEqualStrings("conflicting_route_target", diag.?.reason);
}
