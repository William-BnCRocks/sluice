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

pub const InitOptions = preview.CompileOptions;
pub const operation_id_bytes_max: usize = 64;

/// Input source for route validation or publication.
pub const Source = union(enum) {
    /// Inline JSON route table document.
    document: []const u8,
    /// Expected SHA-256 digest of the configured startup routes file
    /// (`Control.startup_path`), verified atomically before compilation.
    staged_file_sha256: [32]u8,
};

pub const CompileDiagnostic = struct {
    error_name: []const u8 = "",
    route: ?preview.Diagnostic = null,
};

pub const ValidationError = error{
    DocumentTooLarge,
    CannotReadStagedTable,
    StagedContentChanged,
    InvalidRoute,
    OutOfMemory,
};

pub const PublicationError = ValidationError || error{
    InvalidOperationId,
    OperationConflict,
    StaleGeneration,
    GenerationUnavailable,
};

pub const Publication = struct {
    /// Unquoted 32-byte lowercase hex route generation identifier.
    generation: [32]u8,
    route_count: u32,
    /// True when this call published a new generation; false on an idempotent replay.
    changed: bool,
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
        diagnostic.* = null;
        if (raw.len > preview.document_bytes_max) return error.DocumentTooLarge;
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
    options: InitOptions,
    active: Prepared,
    tag: Tag,
    previous: ?Tag = null,
    last_operation: [operation_id_bytes_max]u8 = undefined,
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
            .options = options,
            .active = try Prepared.init(gpa, raw, why, options),
            .tag = tag,
        };
    }

    pub fn deinit(self: *Control) void {
        self.active.deinit(self.gpa);
    }

    pub fn operation(self: *const Control) []const u8 {
        return self.last_operation[0..self.operation_len];
    }

    pub fn activeDocument(self: *const Control) []const u8 {
        return self.active.raw;
    }

    pub fn generation(self: *const Control) [32]u8 {
        return self.tag[1..33].*;
    }

    pub fn routeCount(self: *const Control) u32 {
        const active = self.active.table;
        return active.exact_count + @as(u32, @intFromBool(active.has_wildcard));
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
            .admission_target = route.admission_target,
            .strip_prefix = route.strip_prefix,
            .preserve_host = route.preserve_host,
            .drop_underscore_headers = route.drop_underscore_headers,
            .allow_websocket = route.allow_websocket,
            .upgrade_protocol = route.upgrade_protocol,
            .upstream_h2c = route.upstream_h2c,
            .streaming = route.streaming,
            .queue_timeout_ms = route.queue_timeout_ms,
            .max_body_bytes = route.max_body_bytes,
            .timeout_ms = if (route.enforce_route_timeout) route.route_timeout_ms else null,
            .connect_timeout_ms = if (route.override_connect_timeout) route.connect_timeout_ms else null,
            .idle_timeout_ms = if (route.override_idle_timeout) route.idle_timeout_ms else null,
        };
        result.upstream_host.set(route.upstream_host.slice()) catch unreachable;
        result.path_prefix.set(route.path_prefix.slice()) catch unreachable;
        return .{ .proxy = result };
    }

    pub fn validate(
        self: *const Control,
        io: std.Io,
        source: Source,
        diagnostic: ?*CompileDiagnostic,
    ) ValidationError!void {
        const next = try self.prepareSource(io, source, diagnostic);
        next.deinit(self.gpa);
    }

    /// Validates and atomically publishes a managed route table. Idempotent
    /// replay on matching `(expected_generation, operation_id, source)` works
    /// only for the latest publication; once a newer publication succeeds,
    /// retrying an earlier operation returns `error.StaleGeneration`.
    pub fn apply(
        self: *Control,
        io: std.Io,
        expected_generation: [32]u8,
        operation_id: []const u8,
        source: Source,
        diagnostic: ?*CompileDiagnostic,
    ) PublicationError!Publication {
        if (!validOperationId(operation_id)) return error.InvalidOperationId;
        if (std.mem.eql(u8, operation_id, self.operation())) {
            if (self.previous != null and
                std.mem.eql(u8, &expected_generation, self.previous.?[1..33]) and
                sourceMatchesRaw(source, self.active.raw))
            {
                return .{
                    .generation = self.generation(),
                    .route_count = self.routeCount(),
                    .changed = false,
                };
            }
            return error.OperationConflict;
        }
        if (!std.mem.eql(u8, &expected_generation, self.tag[1..33]))
            return error.StaleGeneration;

        // Stage the bounded operation ID before freeing `self.active` or
        // writing `self.last_operation`, so callers may borrow it from
        // `activeDocument()` or an overlapping slice of `operation()`.
        var staged_operation: [operation_id_bytes_max]u8 = undefined;
        const staged_operation_len = operation_id.len;
        @memcpy(staged_operation[0..staged_operation_len], operation_id);

        const next = try self.prepareSource(io, source, diagnostic);
        const tag = freshTag(io) catch {
            next.deinit(self.gpa);
            return error.GenerationUnavailable;
        };
        self.active.deinit(self.gpa);
        self.active = next;
        self.previous = self.tag;
        self.tag = tag;
        @memcpy(self.last_operation[0..staged_operation_len], staged_operation[0..staged_operation_len]);
        self.operation_len = staged_operation_len;
        return .{
            .generation = self.generation(),
            .route_count = self.routeCount(),
            .changed = true,
        };
    }

    pub fn handle(self: *Control, io: std.Io, method: []const u8, path: []const u8, body: []const u8, headers: PublicationHeaders, scratch: []u8) Reply {
        if (std.mem.eql(u8, path, "/admin/routes") and std.mem.eql(u8, method, "GET"))
            return .{ .status = 200, .body = self.activeDocument() };
        const do_apply = std.mem.eql(u8, path, "/admin/routes/apply");
        if ((!do_apply and !std.mem.eql(u8, path, "/admin/routes/validate")) or !std.mem.eql(u8, method, "POST"))
            return .{ .status = 404, .body = "{\"error\":\"unknown_route_operation\"}" };
        const source: Source = if (headers.file_digest) |digest_hex| blk: {
            if (body.len != 0)
                return .{ .status = 400, .body = "{\"error\":\"invalid_staged_digest\"}" };
            const digest = parseStagedDigest(digest_hex) orelse
                return .{ .status = 400, .body = "{\"error\":\"invalid_staged_digest\"}" };
            break :blk .{ .staged_file_sha256 = digest };
        } else .{ .document = body };

        var diagnostic: CompileDiagnostic = .{};
        if (!do_apply) {
            self.validate(io, source, &diagnostic) catch |err| return errorReply(err, diagnostic, scratch);
            return .{ .status = 200, .body = "{\"result\":\"valid\"}" };
        }
        const expected = headers.base orelse return .{ .status = 428, .body = "{\"error\":\"if_match_required\"}" };
        const expected_generation = parseQuotedTag(expected) orelse @as([32]u8, @splat(0));
        _ = self.apply(io, expected_generation, headers.operation_id orelse "", source, &diagnostic) catch |err|
            return errorReply(err, diagnostic, scratch);
        return .{ .status = 200, .body = "{\"result\":\"confirmed\"}" };
    }

    fn prepareSource(
        self: *const Control,
        io: std.Io,
        source: Source,
        diagnostic: ?*CompileDiagnostic,
    ) ValidationError!Prepared {
        if (diagnostic) |out| out.* = .{};
        var staged: ?[]u8 = null;
        defer if (staged) |bytes| self.gpa.free(bytes);
        const raw: []const u8 = switch (source) {
            .document => |doc| doc,
            .staged_file_sha256 => |digest| blk: {
                // Read only the configured startup file. The digest binds both this read
                // and any later retry to the exact bytes the controller previewed.
                staged = readDocument(self.gpa, io, self.startup_path) catch
                    return error.CannotReadStagedTable;
                if (!digestMatches(staged.?, digest))
                    return error.StagedContentChanged;
                break :blk staged.?;
            },
        };
        var why: ?preview.Diagnostic = null;
        return Prepared.init(self.gpa, raw, &why, self.options) catch |err| {
            if (diagnostic) |out| {
                out.* = .{
                    .error_name = @errorName(err),
                    .route = why,
                };
            }
            return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                error.DocumentTooLarge => error.DocumentTooLarge,
                else => error.InvalidRoute,
            };
        };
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

fn validOperationId(key: []const u8) bool {
    if (key.len == 0 or key.len > operation_id_bytes_max) return false;
    for (key) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and ch != '-' and ch != '_' and ch != '.') return false;
    }
    return true;
}

fn parseQuotedTag(raw: []const u8) ?[32]u8 {
    if (raw.len != 34 or raw[0] != '"' or raw[33] != '"') return null;
    return raw[1..33].*;
}

fn validStagedDigest(digest: []const u8) bool {
    if (digest.len != 64) return false;
    for (digest) |ch| {
        if (!std.ascii.isDigit(ch) and (ch < 'a' or ch > 'f')) return false;
    }
    return true;
}

fn parseStagedDigest(digest_hex: []const u8) ?[32]u8 {
    if (!validStagedDigest(digest_hex)) return null;
    var out: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, digest_hex) catch return null;
    return out;
}

fn digestMatches(raw: []const u8, expected: [32]u8) bool {
    var hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(raw, &hash, .{});
    return std.mem.eql(u8, &expected, &hash);
}

fn sourceMatchesRaw(source: Source, raw: []const u8) bool {
    return switch (source) {
        .document => |doc| std.mem.eql(u8, doc, raw),
        .staged_file_sha256 => |digest| digestMatches(raw, digest),
    };
}

fn errorReply(err: PublicationError, diagnostic: CompileDiagnostic, scratch: []u8) Reply {
    return switch (err) {
        error.InvalidOperationId => .{ .status = 400, .body = "{\"error\":\"invalid_idempotency_key\"}" },
        error.OperationConflict => .{ .status = 409, .body = "{\"error\":\"operation_conflict\"}" },
        error.StaleGeneration => .{ .status = 412, .body = "{\"error\":\"stale_generation\"}" },
        error.CannotReadStagedTable => .{ .status = 400, .body = "{\"error\":\"cannot_read_staged_table\"}" },
        error.StagedContentChanged => .{ .status = 409, .body = "{\"error\":\"staged_content_changed\"}" },
        error.GenerationUnavailable => .{ .status = 503, .body = "{\"error\":\"generation_unavailable\"}" },
        error.DocumentTooLarge, error.InvalidRoute, error.OutOfMemory => .{
            .status = if (err == error.OutOfMemory) 503 else 400,
            .body = formatCompileDiagnostic(diagnostic, err, scratch),
        },
    };
}

fn formatCompileDiagnostic(diagnostic: CompileDiagnostic, err: PublicationError, scratch: []u8) []const u8 {
    if (diagnostic.route) |v| {
        return std.fmt.bufPrint(scratch, "{{\"route_index\":{d},\"error\":\"{s}\"}}", .{ v.route_index, v.reason }) catch unreachable;
    }
    const name = if (diagnostic.error_name.len != 0) diagnostic.error_name else @errorName(err);
    return std.fmt.bufPrint(scratch, "{{\"error\":\"{s}\"}}", .{name}) catch unreachable;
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
        preview.compileWithOptions(gpa, raw, table, &why, .{ .allow_static_routes = true, .allow_admission_routes = true }) catch |err| {
            if (why) |v| std.debug.print("{s}: route {d}: {s}\n", .{ path, v.route_index, v.reason });
            return err;
        };
    }
    var buffer: [4096]u8 = undefined;
    var writer = std.Io.File.stdout().writer(init.io, &buffer);
    try preview.diff(gpa, tables[0], tables[1], &writer.interface);
    try writer.interface.flush();
}

test "managed upgrade policy survives rejected updates and can be removed" {
    const t = std.testing;
    const prefix = "{\"routes\":[{\"host\":\"edge.example\",\"path_prefix\":\"/derp\",";
    const tcp = prefix ++ "\"upstream_host\":\"127.0.0.1\",\"upstream_port\":8080";
    const plain = tcp ++ "}]}";
    const enabled = tcp ++ ",\"upgrade_protocol\":\"DERP\"}]}";
    var why: ?preview.Diagnostic = null;
    var control = try Control.initWithOptions(t.allocator, t.io, "", enabled, &why, .{ .allow_admission_routes = true });
    defer control.deinit();
    const base = control.tag;
    const headers = PublicationHeaders{ .base = &base, .operation_id = "replace", .file_digest = null };
    var scratch: [512]u8 = undefined;
    for ([_][]const u8{
        tcp ++ ",\"upgrade_protocol\":\"websocket\"}]}",
        tcp ++ ",\"upgrade_protocol\":\"DERP\",\"upstream_h2c\":true}]}",
        prefix ++ "\"admission_target\":\"00112233445566778899aabbccddeeff\",\"upgrade_protocol\":\"DERP\"}]}",
    }) |invalid| {
        try t.expectEqual(400, control.handle(t.io, "POST", "/admin/routes/apply", invalid, headers, &scratch).status);
        try t.expectEqual(base, control.tag);
        const route = control.match("edge.example", "/derp").?;
        try t.expectEqualStrings("DERP", route.upgrade_protocol.slice());
    }
    try t.expectEqual(200, control.handle(t.io, "POST", "/admin/routes/apply", plain, headers, &scratch).status);
    const route = control.match("edge.example", "/derp").?;
    try t.expectEqualStrings("", route.upgrade_protocol.slice());
}

test "admission opt-in survives publication and matching copies only the opaque target" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    const candidate =
        \\{"routes":[{"host":"*.example.test","path_prefix":"/api","admission_target":"00112233445566778899aabbccddeeff","strip_prefix":true,"drop_underscore_headers":true,"timeout_ms":2000,"streaming":true,"queue_timeout_ms":1000,"max_body_bytes":8589934592}]}
    ;
    const empty = "{\"routes\":[]}";
    var why: ?preview.Diagnostic = null;
    try std.testing.expectError(error.InvalidRoute, Control.init(gpa, io, "", candidate, &why));
    try std.testing.expectEqualStrings("admission_not_configured", why.?.reason);
    var scratch: [192]u8 = undefined;
    for ([_]bool{ false, true }) |enabled| {
        var control = try Control.initWithOptions(gpa, io, "", empty, &why, .{ .allow_admission_routes = enabled });
        defer control.deinit();
        const base = control.tag;
        const headers = PublicationHeaders{ .base = &base, .operation_id = "apply1", .file_digest = null };
        const expected: u16 = if (enabled) 200 else 400;
        try std.testing.expectEqual(expected, control.handle(io, "POST", "/admin/routes/validate", candidate, headers, &scratch).status);
        try std.testing.expectEqual(base, control.tag);
        try std.testing.expectEqual(expected, control.handle(io, "POST", "/admin/routes/apply", candidate, headers, &scratch).status);
        const raw = control.handle(io, "GET", "/admin/routes", "", headers, &scratch).body;
        if (!enabled) {
            try std.testing.expectEqual(base, control.tag);
            try std.testing.expectEqualStrings(empty, raw);
            continue;
        }
        try std.testing.expectEqualStrings(candidate, raw);
        const route = control.match("app.example.test:443", "/api/path").?;
        try std.testing.expectEqualStrings("00112233445566778899aabbccddeeff", &std.fmt.bytesToHex(route.admission_target.?, .lower));
        try std.testing.expectEqualStrings("", route.upstream_host.slice());
        try std.testing.expectEqual(@as(u16, 0), route.upstream_port);
        try std.testing.expectEqual(@as(u32, 2000), route.timeout_ms.?);
        try std.testing.expect(route.streaming);
        try std.testing.expect(route.drop_underscore_headers);
        try std.testing.expectEqual(1000, route.queue_timeout_ms.?);
        try std.testing.expectEqual(8589934592, route.max_body_bytes.?);
        var output: [1024]u8 = undefined;
        const request = "GET /api/path HTTP/1.1\r\nHost: app.example.test:443\r\nX_Client: test\r\n\r\n";
        const forwarded = try http.proxy.formatUpstreamRequest(request, &route, "127.0.0.1", &output);
        try std.testing.expect(std.mem.indexOf(u8, forwarded, "X_Client:") == null);
        try std.testing.expect(std.mem.startsWith(u8, forwarded, "GET /path HTTP/1.1\r\nHost: app.example.test:443\r\n"));
        var invalid = route;
        invalid.preserve_host = false;
        try std.testing.expectError(error.InvalidRequest, http.proxy.formatUpstreamRequest(request, &invalid, "127.0.0.1", &output));
    }
}

test "control fails closed on static_dir without static_root and allows it when enabled" {
    const io = std.testing.io;
    const empty = "{\"routes\":[]}";
    const static_candidate =
        \\{"routes":[{"host":"docs.example","path_prefix":"/docs","static_dir":"sites/docs","spa_fallback":true,"drop_underscore_headers":false}]}
    ;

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
    const conflicting =
        \\{"routes":[{"host":"docs.example","static_dir":"sites/docs","drop_underscore_headers":true}]}
    ;
    const rejected = open.handle(io, "POST", "/admin/routes/apply", conflicting, hdrs_open, &scratch);
    try std.testing.expectEqual(@as(u16, 400), rejected.status);
    try std.testing.expect(std.mem.indexOf(u8, rejected.body, "conflicting_route_target") != null);
    try std.testing.expectEqual(base_open, open.tag);
    try std.testing.expectEqualStrings(empty, open.activeDocument());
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

fn failingEntropyIo(base: std.Io, storage: *std.Io.VTable) std.Io {
    storage.* = base.vtable.*;
    storage.randomSecure = struct {
        fn fail(_: ?*anyopaque, _: []u8) std.Io.RandomSecureError!void {
            return error.EntropyUnavailable;
        }
    }.fail;
    return .{ .userdata = base.userdata, .vtable = storage };
}

test "typed validate and apply enforce precise errors, idempotent replay, and unchanged generation" {
    const t = std.testing;
    const io = t.io;
    const empty = "{\"routes\":[]}";
    const candidate = "{\"routes\":[{\"host\":\"typed.example\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":8042}]}";
    const staged_doc = "{\"routes\":[{\"host\":\"staged.example\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":8043}]}";
    const forbidden_static = "{\"routes\":[{\"host\":\"docs.example\",\"path_prefix\":\"/docs\",\"static_dir\":\"sites/docs\"}]}";

    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "routes.json", .data = staged_doc });
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const staged_path = path_buf[0..try tmp.dir.realPathFile(io, "routes.json", &path_buf)];

    var failing = t.FailingAllocator.init(t.allocator, .{});
    var why: ?preview.Diagnostic = null;
    var control = try Control.init(failing.allocator(), io, staged_path, empty, &why);
    defer control.deinit();

    const gen0 = control.generation();
    var diag: CompileDiagnostic = .{};

    // Oversized inline document and oversized staged file both return DocumentTooLarge.
    const oversized = try t.allocator.alloc(u8, preview.document_bytes_max + 1);
    defer t.allocator.free(oversized);
    @memset(oversized, ' ');
    try t.expectError(error.DocumentTooLarge, control.validate(io, .{ .document = oversized }, &diag));
    try t.expectEqualStrings("DocumentTooLarge", diag.error_name);
    try t.expect(diag.route == null);
    try t.expectError(error.DocumentTooLarge, control.apply(io, gen0, "op-big", .{ .document = oversized }, &diag));
    try t.expectEqual(gen0, control.generation());

    // Exact diagnostic propagation on invalid JSON vs invalid route rule.
    try t.expectError(error.InvalidRoute, control.validate(io, .{ .document = "{}" }, &diag));
    try t.expectEqualStrings("MissingField", diag.error_name);
    try t.expect(diag.route == null);
    try t.expectError(error.InvalidRoute, control.validate(io, .{ .document = forbidden_static }, &diag));
    try t.expectEqual(@as(usize, 0), diag.route.?.route_index);
    try t.expectEqualStrings("static_root_not_configured", diag.route.?.reason);

    // Staged file errors: mismatched digest, oversized staged file (bounded read), and missing file.
    var staged_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(staged_doc, &staged_digest, .{});
    var wrong_digest = staged_digest;
    wrong_digest[0] ^= 0xff;
    try t.expectError(error.StagedContentChanged, control.validate(io, .{ .staged_file_sha256 = wrong_digest }, &diag));
    try t.expectError(error.StagedContentChanged, control.apply(io, gen0, "op-bad-digest", .{ .staged_file_sha256 = wrong_digest }, &diag));

    try tmp.dir.writeFile(io, .{ .sub_path = "routes.json", .data = oversized });
    var oversized_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(oversized, &oversized_digest, .{});
    try t.expectError(error.CannotReadStagedTable, control.validate(io, .{ .staged_file_sha256 = oversized_digest }, &diag));
    try tmp.dir.writeFile(io, .{ .sub_path = "routes.json", .data = staged_doc });

    {
        var missing_ctrl = try Control.init(t.allocator, io, "/nonexistent-sluice-route-table.json", empty, &why);
        defer missing_ctrl.deinit();
        const missing_gen = missing_ctrl.generation();
        try t.expectError(error.CannotReadStagedTable, missing_ctrl.validate(io, .{ .staged_file_sha256 = staged_digest }, &diag));
        try t.expectError(error.CannotReadStagedTable, missing_ctrl.apply(io, missing_gen, "op-missing", .{ .staged_file_sha256 = staged_digest }, &diag));
        try t.expectEqual(missing_gen, missing_ctrl.generation());
    }

    // Operation ID and stale generation rejections leave generation unchanged.
    const too_long_id: [operation_id_bytes_max + 1]u8 = @splat('a');
    try t.expectError(error.InvalidOperationId, control.apply(io, gen0, "", .{ .document = candidate }, &diag));
    try t.expectError(error.InvalidOperationId, control.apply(io, gen0, &too_long_id, .{ .document = candidate }, &diag));
    try t.expectError(error.InvalidOperationId, control.apply(io, gen0, "bad/id", .{ .document = candidate }, &diag));
    const wrong_gen: [32]u8 = @splat('0');
    try t.expectError(error.StaleGeneration, control.apply(io, wrong_gen, "op-stale", .{ .document = candidate }, &diag));

    // OOM and entropy failures reject atomically without mutating state.
    failing.fail_index = failing.alloc_index;
    try t.expectError(error.OutOfMemory, control.validate(io, .{ .document = candidate }, &diag));
    try t.expectEqualStrings("OutOfMemory", diag.error_name);
    failing.fail_index = failing.alloc_index;
    try t.expectError(error.OutOfMemory, control.apply(io, gen0, "op-oom", .{ .document = candidate }, &diag));
    failing.fail_index = std.math.maxInt(usize);

    var bad_vtable: std.Io.VTable = undefined;
    const bad_io = failingEntropyIo(io, &bad_vtable);
    try t.expectError(error.GenerationUnavailable, control.apply(bad_io, gen0, "op-entropy", .{ .document = candidate }, &diag));

    try t.expectEqual(gen0, control.generation());
    try t.expectEqualStrings(empty, control.activeDocument());
    try t.expectEqualStrings("", control.operation());
    try t.expectEqual(@as(u32, 0), control.routeCount());

    // Inline apply, idempotent replay, and conflicting replay.
    const pub1 = try control.apply(io, gen0, "op-1", .{ .document = candidate }, &diag);
    try t.expect(pub1.changed);
    try t.expect(!std.mem.eql(u8, &gen0, &pub1.generation));
    try t.expectEqual(@as(u32, 1), pub1.route_count);
    try t.expectEqualStrings(candidate, control.activeDocument());

    const replay1 = try control.apply(io, gen0, "op-1", .{ .document = candidate }, &diag);
    try t.expect(!replay1.changed);
    try t.expectEqual(pub1.generation, replay1.generation);
    try t.expectEqual(@as(u32, 1), replay1.route_count);

    try t.expectError(error.OperationConflict, control.apply(io, pub1.generation, "op-1", .{ .document = candidate }, &diag));
    try t.expectError(error.OperationConflict, control.apply(io, gen0, "op-1", .{ .document = empty }, &diag));
    try t.expectEqual(pub1.generation, control.generation());

    // Staged file apply and idempotent replay even after disk content changes.
    try control.validate(io, .{ .staged_file_sha256 = staged_digest }, &diag);
    const pub2 = try control.apply(io, pub1.generation, "op-2", .{ .staged_file_sha256 = staged_digest }, &diag);
    try t.expect(pub2.changed);
    try t.expect(!std.mem.eql(u8, &pub1.generation, &pub2.generation));
    try t.expectEqualStrings(staged_doc, control.activeDocument());

    try tmp.dir.writeFile(io, .{ .sub_path = "routes.json", .data = empty });
    const replay2 = try control.apply(io, pub1.generation, "op-2", .{ .staged_file_sha256 = staged_digest }, &diag);
    try t.expect(!replay2.changed);
    try t.expectEqual(pub2.generation, replay2.generation);
    try t.expectError(error.OperationConflict, control.apply(io, pub1.generation, "op-2", .{ .staged_file_sha256 = wrong_digest }, &diag));
    try t.expectEqual(pub2.generation, control.generation());
}

test "Control.handle preserves exact HTTP status codes and response bodies across adapters" {
    const t = std.testing;
    const io = t.io;
    const empty = "{\"routes\":[]}";
    const candidate = "{\"routes\":[{\"host\":\"http.example\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":8042}]}";
    const forbidden_static = "{\"routes\":[{\"host\":\"docs.example\",\"path_prefix\":\"/docs\",\"static_dir\":\"sites/docs\"}]}";

    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "routes.json", .data = candidate });
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const staged_path = path_buf[0..try tmp.dir.realPathFile(io, "routes.json", &path_buf)];

    var failing = t.FailingAllocator.init(t.allocator, .{});
    var why: ?preview.Diagnostic = null;
    var control = try Control.init(failing.allocator(), io, staged_path, empty, &why);
    defer control.deinit();

    const base = control.tag;
    var scratch: [192]u8 = undefined;
    var digest_bytes: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(candidate, &digest_bytes, .{});
    const digest_hex = std.fmt.bytesToHex(digest_bytes, .lower);
    const upper_digest = std.fmt.bytesToHex(digest_bytes, .upper);

    // 404 unknown operation
    const unknown = control.handle(io, "DELETE", "/admin/routes", "", .{ .file_digest = null, .base = null, .operation_id = null }, &scratch);
    try t.expectEqual(@as(u16, 404), unknown.status);
    try t.expectEqualStrings("{\"error\":\"unknown_route_operation\"}", unknown.body);

    // 400 invalid staged digest (uppercase, short, or non-empty body)
    for ([_]struct { body: []const u8, digest: []const u8 }{
        .{ .body = "", .digest = "abcd" },
        .{ .body = "", .digest = &upper_digest },
        .{ .body = "{}", .digest = &digest_hex },
    }) |case| {
        const r = control.handle(io, "POST", "/admin/routes/validate", case.body, .{ .file_digest = case.digest, .base = null, .operation_id = null }, &scratch);
        try t.expectEqual(@as(u16, 400), r.status);
        try t.expectEqualStrings("{\"error\":\"invalid_staged_digest\"}", r.body);
    }

    // 428 missing If-Match
    const no_base = control.handle(io, "POST", "/admin/routes/apply", candidate, .{ .file_digest = null, .base = null, .operation_id = "op-1" }, &scratch);
    try t.expectEqual(@as(u16, 428), no_base.status);
    try t.expectEqualStrings("{\"error\":\"if_match_required\"}", no_base.body);

    // 400 invalid idempotency key takes precedence even when If-Match is malformed
    const bad_key = control.handle(io, "POST", "/admin/routes/apply", candidate, .{ .file_digest = null, .base = "malformed", .operation_id = "" }, &scratch);
    try t.expectEqual(@as(u16, 400), bad_key.status);
    try t.expectEqualStrings("{\"error\":\"invalid_idempotency_key\"}", bad_key.body);

    // 412 stale generation for both malformed and wrong-tag If-Match
    for ([_][]const u8{ "malformed", "\"00000000000000000000000000000000\"" }) |bad_base| {
        const stale = control.handle(io, "POST", "/admin/routes/apply", candidate, .{ .file_digest = null, .base = bad_base, .operation_id = "op-stale" }, &scratch);
        try t.expectEqual(@as(u16, 412), stale.status);
        try t.expectEqualStrings("{\"error\":\"stale_generation\"}", stale.body);
    }

    // 400 compile diagnostics preserve exact JSON body
    const missing_field = control.handle(io, "POST", "/admin/routes/validate", "{}", .{ .file_digest = null, .base = null, .operation_id = null }, &scratch);
    try t.expectEqual(@as(u16, 400), missing_field.status);
    try t.expectEqualStrings("{\"error\":\"MissingField\"}", missing_field.body);

    const static_denied = control.handle(io, "POST", "/admin/routes/validate", forbidden_static, .{ .file_digest = null, .base = null, .operation_id = null }, &scratch);
    try t.expectEqual(@as(u16, 400), static_denied.status);
    try t.expectEqualStrings("{\"route_index\":0,\"error\":\"static_root_not_configured\"}", static_denied.body);

    const oversized = try t.allocator.alloc(u8, preview.document_bytes_max + 1);
    defer t.allocator.free(oversized);
    @memset(oversized, ' ');
    const too_large = control.handle(io, "POST", "/admin/routes/validate", oversized, .{ .file_digest = null, .base = null, .operation_id = null }, &scratch);
    try t.expectEqual(@as(u16, 400), too_large.status);
    try t.expectEqualStrings("{\"error\":\"DocumentTooLarge\"}", too_large.body);

    // 409 staged content changed & 400 cannot read staged table
    var wrong_hex = digest_hex;
    wrong_hex[0] = if (wrong_hex[0] == 'a') 'b' else 'a';
    const changed = control.handle(io, "POST", "/admin/routes/validate", "", .{ .file_digest = &wrong_hex, .base = null, .operation_id = null }, &scratch);
    try t.expectEqual(@as(u16, 409), changed.status);
    try t.expectEqualStrings("{\"error\":\"staged_content_changed\"}", changed.body);

    {
        var missing_ctrl = try Control.init(t.allocator, io, "/nonexistent-sluice-route-table.json", empty, &why);
        defer missing_ctrl.deinit();
        const unread = missing_ctrl.handle(io, "POST", "/admin/routes/validate", "", .{ .file_digest = &digest_hex, .base = null, .operation_id = null }, &scratch);
        try t.expectEqual(@as(u16, 400), unread.status);
        try t.expectEqualStrings("{\"error\":\"cannot_read_staged_table\"}", unread.body);
    }

    // 503 OutOfMemory and 503 generation_unavailable
    failing.fail_index = failing.alloc_index;
    const oom = control.handle(io, "POST", "/admin/routes/validate", candidate, .{ .file_digest = null, .base = null, .operation_id = null }, &scratch);
    failing.fail_index = std.math.maxInt(usize);
    try t.expectEqual(@as(u16, 503), oom.status);
    try t.expectEqualStrings("{\"error\":\"OutOfMemory\"}", oom.body);

    var bad_vtable: std.Io.VTable = undefined;
    const bad_io = failingEntropyIo(io, &bad_vtable);
    const no_gen = control.handle(bad_io, "POST", "/admin/routes/apply", candidate, .{ .file_digest = null, .base = &base, .operation_id = "op-1" }, &scratch);
    try t.expectEqual(@as(u16, 503), no_gen.status);
    try t.expectEqualStrings("{\"error\":\"generation_unavailable\"}", no_gen.body);
    try t.expectEqual(base, control.tag);

    // 200 validate, 200 apply, 200 replay, 409 conflict (including malformed If-Match)
    const valid = control.handle(io, "POST", "/admin/routes/validate", "", .{ .file_digest = &digest_hex, .base = null, .operation_id = null }, &scratch);
    try t.expectEqual(@as(u16, 200), valid.status);
    try t.expectEqualStrings("{\"result\":\"valid\"}", valid.body);

    const applied = control.handle(io, "POST", "/admin/routes/apply", "", .{ .file_digest = &digest_hex, .base = &base, .operation_id = "op-http" }, &scratch);
    try t.expectEqual(@as(u16, 200), applied.status);
    try t.expectEqualStrings("{\"result\":\"confirmed\"}", applied.body);
    const confirmed = control.tag;

    const replayed = control.handle(io, "POST", "/admin/routes/apply", "", .{ .file_digest = &digest_hex, .base = &base, .operation_id = "op-http" }, &scratch);
    try t.expectEqual(@as(u16, 200), replayed.status);
    try t.expectEqualStrings("{\"result\":\"confirmed\"}", replayed.body);
    try t.expectEqual(confirmed, control.tag);

    const conflict = control.handle(io, "POST", "/admin/routes/apply", candidate, .{ .file_digest = null, .base = "malformed", .operation_id = "op-http" }, &scratch);
    try t.expectEqual(@as(u16, 409), conflict.status);
    try t.expectEqualStrings("{\"error\":\"operation_conflict\"}", conflict.body);
    try t.expectEqual(confirmed, control.tag);
}

test "Control.apply stages borrowed operation_id before freeing active document or mutating operation buffer" {
    const t = std.testing;
    const io = t.io;
    const initial = "{\"routes\":[{\"host\":\"op-borrowed.example\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":8041}]}";
    const next_doc = "{\"routes\":[{\"host\":\"next-op.example\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":8042}]}";
    const final_doc = "{\"routes\":[{\"host\":\"final.example\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":8043}]}";

    var why: ?preview.Diagnostic = null;
    var control = try Control.init(t.allocator, io, "", initial, &why);
    defer control.deinit();

    // 1. Borrow operation_id directly from activeDocument(), which apply frees.
    const gen0 = control.generation();
    const active0 = control.activeDocument();
    const id1_start = std.mem.indexOf(u8, active0, "op-borrowed.example").?;
    const borrowed_from_doc = active0[id1_start .. id1_start + "op-borrowed.example".len];
    const pub1 = try control.apply(io, gen0, borrowed_from_doc, .{ .document = next_doc }, null);
    try t.expect(pub1.changed);
    try t.expectEqualStrings("op-borrowed.example", control.operation());
    try t.expectEqualStrings(next_doc, control.activeDocument());

    const replay1 = try control.apply(io, gen0, "op-borrowed.example", .{ .document = next_doc }, null);
    try t.expect(!replay1.changed);
    try t.expectEqual(pub1.generation, replay1.generation);

    // 2. Borrow operation_id as an overlapping subslice of control.operation().
    const overlapping_id = control.operation()[3..]; // "borrowed.example"
    const pub2 = try control.apply(io, pub1.generation, overlapping_id, .{ .document = final_doc }, null);
    try t.expect(pub2.changed);
    try t.expectEqualStrings("borrowed.example", control.operation());
    try t.expectEqualStrings(final_doc, control.activeDocument());

    // 3. Borrow both source.document and operation_id from activeDocument().
    const active2 = control.activeDocument();
    const id3_start = std.mem.indexOf(u8, active2, "final.example").?;
    const borrowed_id3 = active2[id3_start .. id3_start + "final.example".len];
    const pub3 = try control.apply(io, pub2.generation, borrowed_id3, .{ .document = active2 }, null);
    try t.expect(pub3.changed);
    try t.expectEqualStrings("final.example", control.operation());
    try t.expectEqualStrings(final_doc, control.activeDocument());

    // Latest publication replays idempotently; superseded operations return StaleGeneration.
    const replay3 = try control.apply(io, pub2.generation, "final.example", .{ .document = final_doc }, null);
    try t.expect(!replay3.changed);
    try t.expectEqual(pub3.generation, replay3.generation);
    try t.expectError(error.StaleGeneration, control.apply(io, gen0, "op-borrowed.example", .{ .document = next_doc }, null));
    try t.expectError(error.StaleGeneration, control.apply(io, pub1.generation, "borrowed.example", .{ .document = final_doc }, null));
    try t.expectEqual(pub3.generation, control.generation());
}
