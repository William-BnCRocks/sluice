//! Single-dispatcher publication of managed HTTP routing tables.
const std = @import("std");
const http = @import("http_server");
const preview = http.route_preview;
const Table = http.snapshot.IngressSnapshot;
const Allocator = std.mem.Allocator;

const Tag = [34]u8;
fn freshTag(io: std.Io) !Tag {
    var random: [16]u8 = undefined;
    try io.randomSecure(&random);
    var tag: Tag = undefined;
    tag[0] = '"';
    tag[1..33].* = std.fmt.bytesToHex(random, .lower);
    tag[33] = '"';
    return tag;
}

pub const InitOptions = struct {
    /// Permit per-route `static_dir` targets (must only be enabled when the
    /// operator configures `--static-root` / `Config.static_root`).
    allow_static_routes: bool = false,
};

pub const StaticRoute = struct {
    path_prefix: http.snapshot.BoundedBytes(http.snapshot.path_bytes_max) = .{},
    static_dir: http.snapshot.BoundedBytes(http.snapshot.static_dir_bytes_max) = .{},
    spa_fallback: bool = false,
};

pub const MatchedRoute = union(enum) {
    proxy: http.proxy.ProxyRoute,
    static: StaticRoute,
};

const Prepared = struct {
    table: *Table,
    raw: []u8,

    fn init(gpa: Allocator, raw: []const u8, diagnostic: *?preview.Diagnostic, options: preview.CompileOptions) !Prepared {
        const table = try gpa.create(Table);
        errdefer gpa.destroy(table);
        table.* = .{};
        try preview.compileWithOptions(gpa, raw, table, diagnostic, options);
        return .{ .table = table, .raw = try gpa.dupe(u8, raw) };
    }

    fn deinit(self: Prepared, gpa: Allocator) void {
        gpa.destroy(self.table);
        gpa.free(self.raw);
    }
};

pub const Reply = struct {
    status: u16,
    body: []const u8,
};

pub const PublicationHeaders = struct {
    file_digest: ?[]const u8,
    base: ?[]const u8,
    operation_id: ?[]const u8,
};

pub const Control = struct {
    gpa: Allocator,
    startup_path: []const u8,
    allow_static_routes: bool = false,
    active: Prepared,
    tag: Tag,
    previous: ?Tag = null,
    last_operation: [64]u8 = undefined,
    operation_len: usize = 0,

    pub fn init(gpa: Allocator, io: std.Io, startup_path: []const u8, raw: []const u8, why: *?preview.Diagnostic) !Control {
        return initWithOptions(gpa, io, startup_path, raw, why, .{});
    }

    pub fn initWithOptions(
        gpa: Allocator,
        io: std.Io,
        startup_path: []const u8,
        raw: []const u8,
        why: *?preview.Diagnostic,
        options: InitOptions,
    ) !Control {
        const tag = try freshTag(io);
        return .{
            .gpa = gpa,
            .startup_path = startup_path,
            .allow_static_routes = options.allow_static_routes,
            .active = try Prepared.init(gpa, raw, why, .{ .allow_static_routes = options.allow_static_routes }),
            .tag = tag,
        };
    }

    pub fn deinit(self: *Control) void {
        self.active.deinit(self.gpa);
    }

    pub fn operation(self: *const Control) []const u8 {
        return self.last_operation[0..self.operation_len];
    }

    // Requests are dispatched serially on the TCP pump. The relay takes a
    // value copy before any further dispatch, so it never borrows a retired table.
    pub fn match(self: *const Control, host: ?[]const u8, path: []const u8) ?http.proxy.ProxyRoute {
        var route_index: usize = undefined;
        return self.matchWithIndex(host, path, &route_index);
    }

    pub fn matchWithIndex(self: *const Control, host: ?[]const u8, path: []const u8, index: *usize) ?http.proxy.ProxyRoute {
        return switch (self.matchTargetWithIndex(host, path, index) orelse return null) {
            .proxy => |p| p,
            .static => null,
        };
    }

    pub fn matchTarget(self: *const Control, host: ?[]const u8, path: []const u8) ?MatchedRoute {
        var route_index: usize = undefined;
        return self.matchTargetWithIndex(host, path, &route_index);
    }

    pub fn matchTargetWithIndex(self: *const Control, host: ?[]const u8, path: []const u8, index: *usize) ?MatchedRoute {
        const table = self.active.table;
        const route = table.matchHttp(host orelse return null, path) orelse return null;
        index.* = if (route == &table.wildcard_route) table.exact_count else (@intFromPtr(route) - @intFromPtr(&table.exact_routes[0])) / @sizeOf(http.snapshot.IngressRoute);
        if (route.is_static) {
            var st = StaticRoute{ .spa_fallback = route.spa_fallback };
            st.path_prefix.set(route.path_prefix.slice()) catch unreachable;
            st.static_dir.set(route.static_dir.slice()) catch unreachable;
            return .{ .static = st };
        }
        var result = http.proxy.ProxyRoute{
            .upstream_port = route.upstream_port,
            .strip_prefix = route.strip_prefix,
            .preserve_host = route.preserve_host,
            .allow_websocket = route.allow_websocket,
            .upstream_h2c = route.upstream_h2c,
            .timeout_ms = if (route.enforce_route_timeout) route.route_timeout_ms else null,
            .connect_timeout_ms = if (route.override_connect_timeout) route.connect_timeout_ms else null,
            .idle_timeout_ms = if (route.override_idle_timeout) route.idle_timeout_ms else null,
        };
        result.upstream_host.set(route.upstream_host.slice()) catch unreachable;
        result.path_prefix.set(route.path_prefix.slice()) catch unreachable;
        return .{ .proxy = result };
    }

    pub fn handle(self: *Control, io: std.Io, method: []const u8, path: []const u8, body: []const u8, headers: PublicationHeaders, scratch: []u8) Reply {
        const file_digest = headers.file_digest;
        if (std.mem.eql(u8, path, "/admin/routes") and std.mem.eql(u8, method, "GET"))
            return .{ .status = 200, .body = self.active.raw };
        const apply = std.mem.eql(u8, path, "/admin/routes/apply");
        if ((!apply and !std.mem.eql(u8, path, "/admin/routes/validate")) or !std.mem.eql(u8, method, "POST"))
            return .{ .status = 404, .body = "{\"error\":\"unknown_route_operation\"}" };
        if (file_digest) |digest| {
            if (body.len != 0 or !validStagedDigest(digest))
                return .{ .status = 400, .body = "{\"error\":\"invalid_staged_digest\"}" };
        }
        const key = headers.operation_id orelse "";
        if (apply) {
            const expected = headers.base orelse return .{ .status = 428, .body = "{\"error\":\"if_match_required\"}" };
            if (key.len == 0 or key.len > self.last_operation.len)
                return .{ .status = 400, .body = "{\"error\":\"invalid_idempotency_key\"}" };
            for (key) |ch| {
                if (!std.ascii.isAlphanumeric(ch) and ch != '-' and ch != '_' and ch != '.')
                    return .{ .status = 400, .body = "{\"error\":\"invalid_idempotency_key\"}" };
            }
            if (std.mem.eql(u8, key, self.operation())) {
                if (self.previous != null and std.mem.eql(u8, expected, &self.previous.?) and
                    (if (file_digest) |digest| digestMatches(self.active.raw, digest) else std.mem.eql(u8, body, self.active.raw)))
                    return .{ .status = 200, .body = "{\"result\":\"confirmed\"}" };
                return .{ .status = 409, .body = "{\"error\":\"operation_conflict\"}" };
            }
            if (!std.mem.eql(u8, expected, &self.tag))
                return .{ .status = 412, .body = "{\"error\":\"stale_generation\"}" };
        }
        // Read only the configured startup file. The digest binds both this read
        // and any later retry to the exact bytes the controller previewed.
        var staged: ?[]u8 = null;
        defer if (staged) |bytes| self.gpa.free(bytes);
        if (file_digest) |digest| {
            staged = readDocument(self.gpa, io, self.startup_path) catch
                return .{ .status = 400, .body = "{\"error\":\"cannot_read_staged_table\"}" };
            if (!digestMatches(staged.?, digest))
                return .{ .status = 409, .body = "{\"error\":\"staged_content_changed\"}" };
        }
        const raw = staged orelse body;
        var why: ?preview.Diagnostic = null;
        const next = Prepared.init(self.gpa, raw, &why, .{ .allow_static_routes = self.allow_static_routes }) catch |err| {
            const detail = if (why) |v| std.fmt.bufPrint(scratch, "{{\"route_index\":{d},\"error\":\"{s}\"}}", .{ v.route_index, v.reason }) catch unreachable else std.fmt.bufPrint(scratch, "{{\"error\":\"{s}\"}}", .{@errorName(err)}) catch unreachable;
            return .{ .status = if (err == error.OutOfMemory) 503 else 400, .body = detail };
        };
        if (!apply) {
            next.deinit(self.gpa);
            return .{ .status = 200, .body = "{\"result\":\"valid\"}" };
        }
        const tag = freshTag(io) catch {
            next.deinit(self.gpa);
            return .{ .status = 503, .body = "{\"error\":\"generation_unavailable\"}" };
        };
        self.active.deinit(self.gpa);
        self.active = next;
        self.previous = self.tag;
        self.tag = tag;
        @memcpy(self.last_operation[0..key.len], key);
        self.operation_len = key.len;
        return .{ .status = 200, .body = "{\"result\":\"confirmed\"}" };
    }
};

test "control validation and publication preserve the confirmed generation across errors and retries" {
    const io = std.testing.io;
    const empty = "{\"routes\":[]}";
    const candidate = "{\"routes\":[{\"host\":\"test.example\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":8042}]}";
    var why: ?preview.Diagnostic = null;
    var control = try Control.init(std.testing.allocator, io, "", empty, &why);
    defer control.deinit();
    const base = control.tag;
    var scratch: [192]u8 = undefined;
    const headers: PublicationHeaders = .{ .file_digest = null, .base = &base, .operation_id = "first" };
    const validate = control.handle(io, "POST", "/admin/routes/validate", candidate, headers, &scratch);
    try std.testing.expectEqual(@as(u16, 200), validate.status);
    try std.testing.expectEqual(base, control.tag);
    try std.testing.expectEqualStrings(empty, control.active.raw);
    const invalid = control.handle(io, "POST", "/admin/routes/apply", "{}", headers, &scratch);
    try std.testing.expectEqual(@as(u16, 400), invalid.status);
    try std.testing.expectEqual(base, control.tag);
    const apply = control.handle(io, "POST", "/admin/routes/apply", candidate, headers, &scratch);
    try std.testing.expectEqual(@as(u16, 200), apply.status);
    const confirmed = control.tag;
    try std.testing.expect(!std.mem.eql(u8, &base, &confirmed));
    const retry = control.handle(io, "POST", "/admin/routes/apply", candidate, headers, &scratch);
    try std.testing.expectEqual(@as(u16, 200), retry.status);
    const conflict = control.handle(io, "POST", "/admin/routes/apply", empty, headers, &scratch);
    try std.testing.expectEqual(@as(u16, 409), conflict.status);
    const readback = control.handle(io, "GET", "/admin/routes", "", headers, &scratch);
    try std.testing.expectEqualStrings(candidate, readback.body);
    try std.testing.expectEqual(confirmed, control.tag);
}

fn validStagedDigest(digest: []const u8) bool {
    if (digest.len != 64) return false;
    for (digest) |ch| {
        if (!std.ascii.isDigit(ch) and (ch < 'a' or ch > 'f')) return false;
    }
    return true;
}

fn digestMatches(raw: []const u8, expected: []const u8) bool {
    var hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(raw, &hash, .{});
    return std.mem.eql(u8, expected, &std.fmt.bytesToHex(hash, .lower));
}

pub fn readDocument(gpa: Allocator, io: std.Io, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(preview.document_bytes_max + 1));
}

pub fn offlineDiff(init: std.process.Init, old_path: []const u8, new_path: []const u8) !void {
    const gpa = init.gpa;
    var tables: [2]*Table = undefined;
    var count: usize = 0;
    defer for (tables[0..count]) |t| gpa.destroy(t);
    for ([2][]const u8{ old_path, new_path }, 0..) |path, i| {
        const raw = try readDocument(gpa, init.io, path);
        defer gpa.free(raw);
        const table = try gpa.create(Table);
        tables[i] = table;
        count += 1;
        table.* = .{};
        var why: ?preview.Diagnostic = null;
        preview.compileWithOptions(gpa, raw, table, &why, .{ .allow_static_routes = true }) catch |err| {
            if (why) |v| std.debug.print("{s}: route {d}: {s}\n", .{ path, v.route_index, v.reason });
            return err;
        };
    }
    var buffer: [4096]u8 = undefined;
    var writer = std.Io.File.stdout().writer(init.io, &buffer);
    try preview.diff(gpa, tables[0], tables[1], &writer.interface);
    try writer.interface.flush();
}

test "control fails closed on static_dir without static_root and allows it when enabled" {
    const io = std.testing.io;
    const empty = "{\"routes\":[]}";
    const static_candidate = "{\"routes\":[{\"host\":\"docs.example\",\"path_prefix\":\"/docs\",\"static_dir\":\"sites/docs\",\"spa_fallback\":true}]}";

    // Default Control.init fails closed on static_dir.
    var why: ?preview.Diagnostic = null;
    try std.testing.expectError(error.InvalidRoute, Control.init(std.testing.allocator, io, "", static_candidate, &why));
    try std.testing.expectEqualStrings("static_root_not_configured", why.?.reason);

    var closed = try Control.init(std.testing.allocator, io, "", empty, &why);
    defer closed.deinit();
    var scratch: [192]u8 = undefined;
    const base_closed = closed.tag;
    const hdrs_closed: PublicationHeaders = .{ .file_digest = null, .base = &base_closed, .operation_id = "op-static-denied" };
    const denied = closed.handle(io, "POST", "/admin/routes/apply", static_candidate, hdrs_closed, &scratch);
    try std.testing.expectEqual(@as(u16, 400), denied.status);
    try std.testing.expect(std.mem.indexOf(u8, denied.body, "static_root_not_configured") != null);

    // Enabled Control accepts static_dir and matches it as .static.
    var open = try Control.initWithOptions(std.testing.allocator, io, "", empty, &why, .{ .allow_static_routes = true });
    defer open.deinit();
    const base_open = open.tag;
    const hdrs_open: PublicationHeaders = .{ .file_digest = null, .base = &base_open, .operation_id = "op-static-ok" };
    const applied = open.handle(io, "POST", "/admin/routes/apply", static_candidate, hdrs_open, &scratch);
    try std.testing.expectEqual(@as(u16, 200), applied.status);

    var idx: usize = 99;
    const matched = open.matchTargetWithIndex("docs.example", "/docs/guide", &idx).?;
    try std.testing.expectEqual(@as(usize, 0), idx);
    try std.testing.expect(matched == .static);
    try std.testing.expectEqualStrings("/docs", matched.static.path_prefix.slice());
    try std.testing.expectEqualStrings("sites/docs", matched.static.static_dir.slice());
    try std.testing.expect(matched.static.spa_fallback);
    // Proxy-only matcher returns null for static routes.
    try std.testing.expect(open.match("docs.example", "/docs/guide") == null);
}
