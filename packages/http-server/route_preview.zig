//! Offline comparison of the managed HTTP proxy's upstream selection.
const std = @import("std");
const snap = @import("snapshot.zig");
const Allocator = std.mem.Allocator;
const Table = snap.IngressSnapshot;

pub const document_bytes_max = 48 * 1024;
pub const Diagnostic = struct { route_index: usize, reason: []const u8 };

const Binding = struct {
    host: []const u8,
    path_prefix: []const u8 = "/",
    upstream_host: []const u8,
    upstream_port: u16,
    strip_prefix: bool = false,
    preserve_host: bool = true,
};

/// Only accepts bindings the managed HTTP dispatcher can actually serve.
pub fn compile(gpa: Allocator, raw: []const u8, table: *Table, diagnostic: *?Diagnostic) !void {
    diagnostic.* = null;
    if (raw.len > document_bytes_max) return error.DocumentTooLarge;
    const doc = try std.json.parseFromSlice(struct { routes: []const Binding }, gpa, raw, .{});
    defer doc.deinit();
    if (doc.value.routes.len > snap.exact_routes_max + 1) return error.TooManyRoutes;
    const specs = try gpa.alloc(snap.RouteSpec, doc.value.routes.len);
    defer gpa.free(specs);
    for (doc.value.routes, specs, 0..) |r, *spec, i| {
        if (!std.mem.eql(u8, r.upstream_host, "localhost")) {
            _ = std.Io.net.Ip4Address.parse(r.upstream_host, r.upstream_port) catch {
                diagnostic.* = .{ .route_index = i, .reason = "expected_ipv4_or_localhost" };
                return error.InvalidRoute;
            };
        }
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
        spec.* = .{ .host = r.host, .path_prefix = r.path_prefix, .upstream_host = r.upstream_host, .upstream_port = r.upstream_port, .strip_prefix = r.strip_prefix, .preserve_host = r.preserve_host };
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

const Destination = struct { host: []const u8, port: u16 };
fn destination(route: ?*const snap.IngressRoute) ?Destination {
    const r = route orelse return null;
    const host = r.upstream_host.slice();
    return .{ .host = if (std.mem.eql(u8, host, "localhost")) "127.0.0.1" else host, .port = r.upstream_port };
}

fn same(a: ?Destination, b: ?Destination) bool {
    if (a == null or b == null) return a == null and b == null;
    return a.?.port == b.?.port and std.mem.eql(u8, a.?.host, b.?.host);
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
