//! Route-control inline-reply and buffer-pressure dispatch tests.

const std = @import("std");
const build_options = @import("build_options");
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const http_server = @import("http_server");
const client = @import("client");

const state = @import("server_state.zig");
const admin_handlers = @import("admin_handlers.zig");
const dispatch = @import("dispatch.zig");
const endpoints = @import("endpoints.zig");

test "routeControlInlineLimit preserves inline headroom for HTTP/1.1 CORS and HTTP/2" {
    const t = std.testing;
    try t.expectEqual(@as(usize, 8192), endpoints.routeControlInlineLimit(0, null));
    try t.expectEqual(@as(usize, 8192), endpoints.routeControlInlineLimit(0, "https://console.example.test"));
    var max_origin: [endpoints.h1_cors_origin_bytes_max]u8 = @splat('a');
    try t.expect(endpoints.routeControlInlineLimit(0, &max_origin) >= 192);
    var oversized_origin: [http_server.stream_pump.h1_resp_head_bytes]u8 = @splat('a');
    try t.expectEqual(@as(usize, 0), endpoints.routeControlInlineLimit(0, &oversized_origin));
    try t.expectEqual(@as(usize, http_server.stream_pump.h2_resp_buf_bytes), endpoints.routeControlInlineLimit(1, null));
    try t.expectEqual(@as(usize, http_server.stream_pump.h2_resp_buf_bytes), endpoints.routeControlInlineLimit(3, &oversized_origin));
}

fn buildLargeRouteTable(buf: []u8, count: usize) ![]const u8 {
    var w: std.Io.Writer = .fixed(buf);
    try w.writeAll("{\"routes\":[");
    for (0..count) |i| {
        if (i != 0) try w.writeByte(',');
        try w.print(
            "{{\"host\":\"svc{d}.example.test\",\"path_prefix\":\"/api\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":18080}}",
            .{i},
        );
    }
    try w.writeAll("]}");
    return w.buffered();
}

test "dispatch /admin/routes keeps small replies available under buffer pressure with delayed reads, concurrent apply, and CORS on HTTP/1.1" {
    if (!build_options.enable_tls) return;
    const t = std.testing;
    const io = t.io;

    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const initial =
        "{\"routes\":[{\"host\":\"app.example.test\",\"path_prefix\":\"/\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":18080}]}";
    const updated =
        "{\"routes\":[{\"host\":\"app.example.test\",\"path_prefix\":\"/v2\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":18081}]}";
    try tmp.dir.writeFile(io, .{ .sub_path = "routes.json", .data = initial });
    var routes_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const routes_path_len = try tmp.dir.realPathFile(io, "routes.json", &routes_path_buf);
    const routes_path = routes_path_buf[0..routes_path_len];

    var why: ?http_server.route_preview.Diagnostic = null;
    const prev_managed = state.default_routing.managed_routes;
    const prev_isolated = state.default_control.admin_isolated.swap(false, .acq_rel);
    state.default_routing.managed_routes = try state.routes.Control.init(t.allocator, io, routes_path, initial, &why);
    state.default_routing.installRouteMeters(&state.default_traffic);
    defer {
        if (state.default_routing.managed_routes) |*ctrl| ctrl.deinit();
        state.default_routing.managed_routes = prev_managed;
        state.default_control.admin_isolated.store(prev_isolated, .release);
        state.default_routing.installRouteMeters(&state.default_traffic);
    }

    var release_slot_req = std.atomic.Value(bool).init(false);
    var release_slot_ack = std.atomic.Value(bool).init(false);
    var held_slots: [state.default_responses.slots.len]?*state.StaticBufSlot = @splat(null);
    defer for (&held_slots, 0..) |*slot_opt, idx| {
        if (idx == 0 and release_slot_ack.load(.acquire)) {
            slot_opt.* = null;
            continue;
        }
        if (slot_opt.*) |s| {
            state.StaticBufSlot.releaseFn(s);
            slot_opt.* = null;
        }
    };
    for (&held_slots) |*slot_opt| {
        slot_opt.* = state.default_responses.acquire() orelse return error.ExpectedSlot;
    }
    try t.expect(state.default_responses.acquire() == null);

    const pump = try t.allocator.create(state.ServerPump);
    defer t.allocator.destroy(pump);
    try pump.initInPlace(io, .{
        .idle_timeout_ns = 3_000_000_000,
        .max_body_bytes = 12 * 1024,
        .enable_h2 = false,
    });
    defer pump.deinit();

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
    defer listener.close(io);
    const addr = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = listener.bound_addr.port };

    const origin = "https://console.example.test";
    const token = "route-control-secret";
    var done = std.atomic.Value(bool).init(false);
    var dispatched_count = std.atomic.Value(u32).init(0);
    var use_oversized_origin = std.atomic.Value(bool).init(false);

    const LoopCtx = struct {
        io: std.Io,
        pump: *state.ServerPump,
        listener: *core_io.os_driver.TcpListener,
        done: *std.atomic.Value(bool),
        dispatched_count: *std.atomic.Value(u32),
        use_oversized_origin: *std.atomic.Value(bool),
        release_slot_req: *std.atomic.Value(bool),
        release_slot_ack: *std.atomic.Value(bool),
        slot_to_release: *state.StaticBufSlot,

        fn run(ctx: @This()) void {
            var app: admin_handlers.AppServer = .{};
            var giant_origin: [11200]u8 = @splat('a');
            while (!ctx.done.load(.acquire)) {
                if (ctx.release_slot_req.swap(false, .acq_rel)) {
                    state.StaticBufSlot.releaseFn(ctx.slot_to_release);
                    ctx.release_slot_ack.store(true, .release);
                }
                const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(ctx.io).nanoseconds));
                ctx.pump.stepPoll(ctx.io, ctx.listener, 5, now_ns);
                while (ctx.pump.pollEvent()) |ev| {
                    switch (ev) {
                        .http_request => |req_ev| {
                            const cors: []const u8 = if (ctx.use_oversized_origin.load(.acquire)) &giant_origin else origin;
                            dispatch.dispatchPumpRequest(ctx.io, ctx.pump, &app, req_ev, null, cors, token, false, 2_000);
                            _ = ctx.dispatched_count.fetchAdd(1, .acq_rel);
                        },
                        else => {},
                    }
                }
                _ = ctx.pump.tick(now_ns);
            }
        }
    };

    const server_thread = try std.Thread.spawn(.{}, LoopCtx.run, .{LoopCtx{
        .io = io,
        .pump = pump,
        .listener = &listener,
        .done = &done,
        .dispatched_count = &dispatched_count,
        .use_oversized_origin = &use_oversized_origin,
        .release_slot_req = &release_slot_req,
        .release_slot_ack = &release_slot_ack,
        .slot_to_release = held_slots[0].?,
    }});
    defer {
        done.store(true, .release);
        server_thread.join();
    }

    const H1Helper = struct {
        fn sendRaw(io_val: std.Io, target: core_io.Address, req: []const u8) !client.TlsClientConnection {
            var tls_ctx = try client.TlsClientContext.init(io_val, .{ .verify_peer = false });
            defer tls_ctx.deinit();
            var conn = try client.TlsClientConnection.connect(io_val, &tls_ctx, target, .{
                .server_name = "localhost",
                .ssrf_policy = .{ .allow_loopback = true },
                .read_timeout_ms = 2_000,
                .write_timeout_ms = 2_000,
            });
            errdefer conn.deinit();
            const deadline_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io_val).nanoseconds) + 3 * std.time.ns_per_s);
            var off: usize = 0;
            while (off < req.len) {
                switch (conn.pipe.writePlain(req[off..])) {
                    .wrote => |w| {
                        off += w;
                        try flush(&conn, io_val, deadline_ns);
                    },
                    .want_write => try flush(&conn, io_val, deadline_ns),
                    else => return error.TlsWriteFailed,
                }
            }
            try flush(&conn, io_val, deadline_ns);
            return conn;
        }

        fn flush(c: *client.TlsClientConnection, io_val: std.Io, deadline_ns: i64) !void {
            var wire: [4096]u8 = undefined;
            while (true) {
                const n = c.pipe.drainCiphertext(&wire);
                if (n == 0) break;
                var off: usize = 0;
                while (off < n) {
                    const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io_val).nanoseconds));
                    if (now_ns >= deadline_ns) return error.TlsWriteTimeout;
                    switch (c.stream.sendNonBlocking(wire[off..n])) {
                        .bytes => |w| off += w,
                        .would_block => io_val.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {},
                        .err => return error.TlsWriteFailed,
                    }
                }
            }
        }

        fn readAll(c: *client.TlsClientConnection, io_val: std.Io, out: []u8) ![]const u8 {
            var raw: [4096]u8 = undefined;
            var len: usize = 0;
            var attempts: usize = 0;
            while (attempts < 4000 and len < out.len) : (attempts += 1) {
                switch (c.pipe.readPlain(out[len..])) {
                    .bytes => |n| len += n,
                    .eof => break,
                    .want_write => {
                        const deadline_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io_val).nanoseconds) + 2 * std.time.ns_per_s);
                        try flush(c, io_val, deadline_ns);
                    },
                    .want_read => {
                        switch (c.stream.recvNonBlocking(&raw)) {
                            .bytes => |got| _ = try c.pipe.feedCiphertext(raw[0..got]),
                            .would_block => io_val.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {},
                            .eof => {
                                c.pipe.eofCiphertext();
                                break;
                            },
                            .err => return error.TlsReadFailed,
                        }
                    },
                    .failed => return error.TlsReadFailed,
                }
            }
            return out[0..len];
        }

        fn exchange(io_val: std.Io, target: core_io.Address, req: []const u8, out: []u8) ![]const u8 {
            var conn = try sendRaw(io_val, target, req);
            defer conn.deinit();
            return try readAll(&conn, io_val, out);
        }
    };

    var req_buf: [20480]u8 = undefined;
    var resp_buf: [20480]u8 = undefined;

    // 1. Delayed read on small GET /admin/routes while all 16 StaticBufSlots are held,
    //    interleaved with a concurrent POST /admin/routes/apply that mutates control.active.raw.
    const get_req =
        "GET /admin/routes HTTP/1.1\r\n" ++
        "Host: localhost\r\n" ++
        "Authorization: Bearer " ++ token ++ "\r\n" ++
        "Origin: " ++ origin ++ "\r\n\r\n";
    var delayed_conn = try H1Helper.sendRaw(io, addr, get_req);
    defer delayed_conn.deinit();
    var wait_spins: usize = 0;
    while (dispatched_count.load(.acquire) < 1 and wait_spins < 2000) : (wait_spins += 1) {
        io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    try t.expect(dispatched_count.load(.acquire) >= 1);

    // Grab the initial ETag before applying, via a second small GET under full pool saturation.
    const get2_raw = try H1Helper.exchange(io, addr, get_req, &resp_buf);
    try t.expect(std.mem.startsWith(u8, get2_raw, "HTTP/1.1 200 OK\r\n"));
    try t.expect(std.mem.indexOf(u8, get2_raw, "Access-Control-Allow-Origin: " ++ origin ++ "\r\n") != null);
    try t.expect(std.mem.indexOf(u8, get2_raw, "Access-Control-Expose-Headers: ETag, Idempotency-Key\r\n") != null);
    const initial_etag = endpoints.findHeaderValue(get2_raw, "ETag") orelse return error.MissingEtag;
    var etag_copy: [64]u8 = undefined;
    @memcpy(etag_copy[0..initial_etag.len], initial_etag);
    const etag_slice = etag_copy[0..initial_etag.len];

    // 2. Validate and apply while all 16 slots are still held.
    const val_req = try std.fmt.bufPrint(
        &req_buf,
        "POST /admin/routes/validate HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nOrigin: {s}\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ token, origin, updated.len, updated },
    );
    const val_raw = try H1Helper.exchange(io, addr, val_req, &resp_buf);
    try t.expect(std.mem.startsWith(u8, val_raw, "HTTP/1.1 200 OK\r\n"));
    try t.expect(std.mem.endsWith(u8, val_raw, "{\"result\":\"valid\"}"));
    try t.expect(std.mem.indexOf(u8, val_raw, "Access-Control-Allow-Origin: " ++ origin ++ "\r\n") != null);

    // Error reply (412 ETag mismatch) also succeeds under pool saturation.
    const bad_etag_req = try std.fmt.bufPrint(
        &req_buf,
        "POST /admin/routes/apply HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nOrigin: {s}\r\nIf-Match: \"00000000000000000000000000000000\"\r\nIdempotency-Key: op-bad\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ token, origin, updated.len, updated },
    );
    const bad_etag_raw = try H1Helper.exchange(io, addr, bad_etag_req, &resp_buf);
    try t.expect(std.mem.startsWith(u8, bad_etag_raw, "HTTP/1.1 412 "));
    try t.expect(std.mem.indexOf(u8, bad_etag_raw, "Access-Control-Allow-Origin: " ++ origin ++ "\r\n") != null);

    // Concurrent apply updates control.active.raw while delayed_conn has not been read yet.
    const apply_req = try std.fmt.bufPrint(
        &req_buf,
        "POST /admin/routes/apply HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nOrigin: {s}\r\nIf-Match: {s}\r\nIdempotency-Key: op-1\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ token, origin, etag_slice, updated.len, updated },
    );
    const apply_raw = try H1Helper.exchange(io, addr, apply_req, &resp_buf);
    try t.expect(std.mem.startsWith(u8, apply_raw, "HTTP/1.1 200 OK\r\n"));
    try t.expect(std.mem.endsWith(u8, apply_raw, "{\"result\":\"confirmed\"}"));
    try t.expect(std.mem.indexOf(u8, apply_raw, "Access-Control-Allow-Origin: " ++ origin ++ "\r\n") != null);
    const new_etag = endpoints.findHeaderValue(apply_raw, "ETag") orelse return error.MissingEtag;
    var etag2_copy: [64]u8 = undefined;
    @memcpy(etag2_copy[0..new_etag.len], new_etag);
    const etag2_slice = etag2_copy[0..new_etag.len];

    // Now drain the delayed GET response: it MUST still contain the original `initial` table intact.
    var delayed_resp_buf: [4096]u8 = undefined;
    const delayed_raw = try H1Helper.readAll(&delayed_conn, io, &delayed_resp_buf);
    try t.expect(std.mem.startsWith(u8, delayed_raw, "HTTP/1.1 200 OK\r\n"));
    try t.expect(std.mem.endsWith(u8, delayed_raw, initial));

    // 3. Apply a large table (> 8192 bytes) under full pool saturation: POST still succeeds!
    var large_buf: [16384]u8 = undefined;
    const large = try buildLargeRouteTable(&large_buf, 110);
    try t.expect(large.len > 8192);
    const apply_large_req = try std.fmt.bufPrint(
        &req_buf,
        "POST /admin/routes/apply HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nOrigin: {s}\r\nIf-Match: {s}\r\nIdempotency-Key: op-large\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ token, origin, etag2_slice, large.len, large },
    );
    const apply_large_raw = try H1Helper.exchange(io, addr, apply_large_req, &resp_buf);
    try t.expect(std.mem.startsWith(u8, apply_large_raw, "HTTP/1.1 200 OK\r\n"));
    try t.expect(std.mem.endsWith(u8, apply_large_raw, "{\"result\":\"confirmed\"}"));

    // Large GET /admin/routes (> 8192 bytes) while all 16 slots are held returns 503 with CORS.
    const busy_raw = try H1Helper.exchange(io, addr, get_req, &resp_buf);
    try t.expect(std.mem.startsWith(u8, busy_raw, "HTTP/1.1 503 "));
    try t.expect(std.mem.indexOf(u8, busy_raw, "Access-Control-Allow-Origin: " ++ origin ++ "\r\n") != null);
    try t.expect(std.mem.indexOf(u8, busy_raw, "Access-Control-Expose-Headers: ETag, Idempotency-Key\r\n") != null);
    try t.expect(std.mem.indexOf(u8, busy_raw, "Cache-Control: no-store\r\n") != null);

    // 4. Reservation-before-publication invariant: when inline_limit < diagnostic.len and pool is full,
    //    POST /admin/routes/apply returns 503 without mutating control.tag.
    const tag_before_busy = state.default_routing.managed_routes.?.tag;
    var synthetic_origin: [11200]u8 = @splat('a');
    use_oversized_origin.store(true, .release);
    const apply_blocked_req = try std.fmt.bufPrint(
        &req_buf,
        "POST /admin/routes/apply HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nOrigin: {s}\r\nIf-Match: {s}\r\nIdempotency-Key: op-blocked\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ token, &synthetic_origin, &tag_before_busy, initial.len, initial },
    );
    const blocked_raw = try H1Helper.exchange(io, addr, apply_blocked_req, &resp_buf);
    use_oversized_origin.store(false, .release);
    try t.expect(std.mem.startsWith(u8, blocked_raw, "HTTP/1.1 503 "));
    try t.expectEqualSlices(u8, &tag_before_busy, &state.default_routing.managed_routes.?.tag);

    // 5. Release one slot on the pump thread: large GET /admin/routes now succeeds with the full large table.
    release_slot_req.store(true, .release);
    var ack_spins: usize = 0;
    while (!release_slot_ack.load(.acquire) and ack_spins < 2000) : (ack_spins += 1) {
        io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    try t.expect(release_slot_ack.load(.acquire));
    held_slots[0] = null;
    const large_ok_raw = try H1Helper.exchange(io, addr, get_req, &resp_buf);
    try t.expect(std.mem.startsWith(u8, large_ok_raw, "HTTP/1.1 200 OK\r\n"));
    const head_sep = std.mem.indexOf(u8, large_ok_raw, "\r\n\r\n") orelse return error.MalformedResponse;
    const raw_body = large_ok_raw[head_sep + 4 ..];
    var decoded_buf: [16384]u8 = undefined;
    var decoded_len: usize = 0;
    var pos: usize = 0;
    var saw_end_chunk = false;
    while (pos < raw_body.len) {
        const line_end = std.mem.indexOfPos(u8, raw_body, pos, "\r\n") orelse return error.MalformedChunk;
        const sz = try std.fmt.parseInt(usize, raw_body[pos..line_end], 16);
        pos = line_end + 2;
        if (sz == 0) {
            try t.expect(pos + 2 <= raw_body.len);
            try t.expectEqualStrings("\r\n", raw_body[pos .. pos + 2]);
            pos += 2;
            saw_end_chunk = true;
            break;
        }
        try t.expect(pos + sz + 2 <= raw_body.len);
        @memcpy(decoded_buf[decoded_len .. decoded_len + sz], raw_body[pos .. pos + sz]);
        decoded_len += sz;
        try t.expectEqualStrings("\r\n", raw_body[pos + sz .. pos + sz + 2]);
        pos += sz + 2;
    }
    try t.expect(saw_end_chunk);
    try t.expectEqual(raw_body.len, pos);
    try t.expectEqualStrings(large, decoded_buf[0..decoded_len]);
}

test "dispatch /admin/routes keeps small replies available under buffer pressure with delayed reads, concurrent apply, and CORS on HTTP/2" {
    if (!build_options.enable_h2) return;
    if (comptime build_options.enable_h2) {
        const c = http_wire.c_cores.c;
        const t = std.testing;
        const io = t.io;

        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        const initial =
            "{\"routes\":[{\"host\":\"h2.example.test\",\"path_prefix\":\"/\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":18080}]}";
        const updated =
            "{\"routes\":[{\"host\":\"h2.example.test\",\"path_prefix\":\"/v2\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":18081}]}";
        try tmp.dir.writeFile(io, .{ .sub_path = "routes_h2.json", .data = initial });
        var routes_path_buf: [std.fs.max_path_bytes]u8 = undefined;
        const routes_path_len = try tmp.dir.realPathFile(io, "routes_h2.json", &routes_path_buf);
        const routes_path = routes_path_buf[0..routes_path_len];

        var why: ?http_server.route_preview.Diagnostic = null;
        const prev_managed = state.default_routing.managed_routes;
        const prev_isolated = state.default_control.admin_isolated.swap(false, .acq_rel);
        state.default_routing.managed_routes = try state.routes.Control.init(t.allocator, io, routes_path, initial, &why);
        state.default_routing.installRouteMeters(&state.default_traffic);
        defer {
            if (state.default_routing.managed_routes) |*ctrl| ctrl.deinit();
            state.default_routing.managed_routes = prev_managed;
            state.default_control.admin_isolated.store(prev_isolated, .release);
            state.default_routing.installRouteMeters(&state.default_traffic);
        }

        var release_slot_req = std.atomic.Value(bool).init(false);
        var release_slot_ack = std.atomic.Value(bool).init(false);
        var held_slots: [state.default_responses.slots.len]?*state.StaticBufSlot = @splat(null);
        defer for (&held_slots, 0..) |*slot_opt, idx| {
            if (idx == 0 and release_slot_ack.load(.acquire)) {
                slot_opt.* = null;
                continue;
            }
            if (slot_opt.*) |s| {
                state.StaticBufSlot.releaseFn(s);
                slot_opt.* = null;
            }
        };
        for (&held_slots) |*slot_opt| {
            slot_opt.* = state.default_responses.acquire() orelse return error.ExpectedSlot;
        }

        const pump = try t.allocator.create(state.ServerPump);
        defer t.allocator.destroy(pump);
        try pump.initInPlace(io, .{
            .idle_timeout_ns = 3_000_000_000,
            .max_body_bytes = 12 * 1024,
            .enable_h2 = true,
        });
        defer pump.deinit();

        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
        defer listener.close(io);
        const addr = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = listener.bound_addr.port };

        const origin = "https://console.example.test";
        const token = "route-control-h2-secret";
        var done = std.atomic.Value(bool).init(false);

        const LoopCtx = struct {
            io: std.Io,
            pump: *state.ServerPump,
            listener: *core_io.os_driver.TcpListener,
            done: *std.atomic.Value(bool),
            release_slot_req: *std.atomic.Value(bool),
            release_slot_ack: *std.atomic.Value(bool),
            slot_to_release: *state.StaticBufSlot,

            fn run(ctx: @This()) void {
                var app: admin_handlers.AppServer = .{};
                while (!ctx.done.load(.acquire)) {
                    if (ctx.release_slot_req.swap(false, .acq_rel)) {
                        state.StaticBufSlot.releaseFn(ctx.slot_to_release);
                        ctx.release_slot_ack.store(true, .release);
                    }
                    const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(ctx.io).nanoseconds));
                    ctx.pump.stepPoll(ctx.io, ctx.listener, 5, now_ns);
                    while (ctx.pump.pollEvent()) |ev| {
                        switch (ev) {
                            .http_request => |req_ev| {
                                dispatch.dispatchPumpRequest(ctx.io, ctx.pump, &app, req_ev, null, origin, token, false, 2_000);
                            },
                            else => {},
                        }
                    }
                    _ = ctx.pump.tick(now_ns);
                }
            }
        };

        const server_thread = try std.Thread.spawn(.{}, LoopCtx.run, .{LoopCtx{
            .io = io,
            .pump = pump,
            .listener = &listener,
            .done = &done,
            .release_slot_req = &release_slot_req,
            .release_slot_ack = &release_slot_ack,
            .slot_to_release = held_slots[0].?,
        }});
        defer {
            done.store(true, .release);
            server_thread.join();
        }

        const H2Resp = struct {
            status: u16 = 0,
            acao: [64]u8 = undefined,
            acao_len: usize = 0,
            aceh: [64]u8 = undefined,
            aceh_len: usize = 0,
            etag: [64]u8 = undefined,
            etag_len: usize = 0,
            body: [16384]u8 = undefined,
            body_len: usize = 0,
            closed: bool = false,
            req_body: []const u8 = "",
            req_off: usize = 0,

            fn dataReadCb(
                _: ?*c.nghttp2_session,
                _: i32,
                buf: [*c]u8,
                length: usize,
                data_flags: [*c]u32,
                source: [*c]c.nghttp2_data_source,
                _: ?*anyopaque,
            ) callconv(.c) isize {
                const self: *@This() = @ptrCast(@alignCast(source.*.ptr));
                const rem = self.req_body.len - self.req_off;
                const n = @min(rem, length);
                if (n > 0) {
                    @memcpy(buf[0..n], self.req_body[self.req_off .. self.req_off + n]);
                    self.req_off += n;
                }
                if (self.req_off >= self.req_body.len) data_flags.* |= c.NGHTTP2_DATA_FLAG_EOF;
                return @intCast(n);
            }
        };

        const H2Session = struct {
            const max_streams = 8;
            stream: core_io.os_driver.TcpStream,
            ssl_ctx: *c.SSL_CTX,
            ssl: *c.SSL,
            net_bio: *c.BIO,
            sess: *c.nghttp2_session,
            ids: [max_streams]i32 = @splat(0),
            resps: [max_streams]H2Resp = @splat(.{}),

            fn find(self: *@This(), sid: i32) ?*H2Resp {
                for (&self.ids, 0..) |id, idx| {
                    if (id == sid) return &self.resps[idx];
                }
                return null;
            }

            fn onHeader(
                _: ?*c.nghttp2_session,
                frame: [*c]const c.nghttp2_frame,
                name_ptr: [*c]const u8,
                namelen: usize,
                val_ptr: [*c]const u8,
                valuelen: usize,
                _: u8,
                ud: ?*anyopaque,
            ) callconv(.c) c_int {
                const self: *@This() = @ptrCast(@alignCast(ud));
                const r = self.find(frame.*.hd.stream_id) orelse return 0;
                const name = name_ptr[0..namelen];
                const val = val_ptr[0..valuelen];
                if (std.mem.eql(u8, name, ":status")) {
                    r.status = std.fmt.parseInt(u16, val, 10) catch 0;
                } else if (std.mem.eql(u8, name, "access-control-allow-origin") and val.len <= r.acao.len) {
                    @memcpy(r.acao[0..val.len], val);
                    r.acao_len = val.len;
                } else if (std.mem.eql(u8, name, "access-control-expose-headers") and val.len <= r.aceh.len) {
                    @memcpy(r.aceh[0..val.len], val);
                    r.aceh_len = val.len;
                } else if (std.mem.eql(u8, name, "etag") and val.len <= r.etag.len) {
                    @memcpy(r.etag[0..val.len], val);
                    r.etag_len = val.len;
                }
                return 0;
            }

            fn onData(
                _: ?*c.nghttp2_session,
                _: u8,
                stream_id: i32,
                data: [*c]const u8,
                len: usize,
                ud: ?*anyopaque,
            ) callconv(.c) c_int {
                const self: *@This() = @ptrCast(@alignCast(ud));
                const r = self.find(stream_id) orelse return 0;
                const take = @min(len, r.body.len - r.body_len);
                if (take > 0) {
                    @memcpy(r.body[r.body_len .. r.body_len + take], data[0..take]);
                    r.body_len += take;
                }
                return 0;
            }

            fn onClose(_: ?*c.nghttp2_session, stream_id: i32, _: u32, ud: ?*anyopaque) callconv(.c) c_int {
                const self: *@This() = @ptrCast(@alignCast(ud));
                if (self.find(stream_id)) |r| r.closed = true;
                return 0;
            }

            fn nv(name: []const u8, value: []const u8) c.nghttp2_nv {
                return .{
                    .name = @constCast(name.ptr),
                    .value = @constCast(value.ptr),
                    .namelen = name.len,
                    .valuelen = value.len,
                    .flags = c.NGHTTP2_NV_FLAG_NONE,
                };
            }

            fn drainCipher(self: *@This(), io_val: std.Io) !void {
                var wire: [4096]u8 = undefined;
                while (true) {
                    const n = c.BIO_read(self.net_bio, &wire, @intCast(wire.len));
                    if (n <= 0) break;
                    var off: usize = 0;
                    const total: usize = @intCast(n);
                    while (off < total) {
                        switch (self.stream.sendNonBlocking(wire[off..total])) {
                            .bytes => |w| off += w,
                            .would_block => io_val.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {},
                            .err => return error.TlsWriteFailed,
                        }
                    }
                }
            }

            fn feedSocket(self: *@This(), io_val: std.Io) !bool {
                var raw: [4096]u8 = undefined;
                switch (self.stream.recvNonBlocking(&raw)) {
                    .bytes => |got| {
                        var off: usize = 0;
                        while (off < got) {
                            const w = c.BIO_write(self.net_bio, raw[off..got].ptr, @intCast(got - off));
                            if (w <= 0) break;
                            off += @intCast(w);
                        }
                        return true;
                    },
                    .would_block => {
                        io_val.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
                        return true;
                    },
                    .eof => return false,
                    .err => return error.TlsReadFailed,
                }
            }

            fn handshake(self: *@This(), io_val: std.Io) !void {
                var attempts: usize = 0;
                while (attempts < 4000) : (attempts += 1) {
                    const rc = c.SSL_do_handshake(self.ssl);
                    try self.drainCipher(io_val);
                    if (rc == 1) return;
                    const err = c.SSL_get_error(self.ssl, rc);
                    if (err == c.SSL_ERROR_WANT_READ or err == c.SSL_ERROR_WANT_WRITE) {
                        if (!try self.feedSocket(io_val)) return error.TlsHandshakeFailed;
                    } else return error.TlsHandshakeFailed;
                }
                return error.TlsHandshakeTimeout;
            }

            fn flushAll(self: *@This(), io_val: std.Io) !void {
                while (true) {
                    var out_ptr: [*c]const u8 = null;
                    const sn = c.nghttp2_session_mem_send2(self.sess, &out_ptr);
                    if (sn < 0) return error.H2SendFailed;
                    if (sn == 0) break;
                    const slice = out_ptr[0..@intCast(sn)];
                    var off: usize = 0;
                    while (off < slice.len) {
                        const w = c.SSL_write(self.ssl, slice[off..].ptr, @intCast(slice.len - off));
                        if (w > 0) {
                            off += @intCast(w);
                            try self.drainCipher(io_val);
                        } else {
                            try self.drainCipher(io_val);
                            _ = try self.feedSocket(io_val);
                        }
                    }
                }
                try self.drainCipher(io_val);
            }

            fn pumpUntil(self: *@This(), io_val: std.Io, target: *const H2Resp) !void {
                var plain: [4096]u8 = undefined;
                var attempts: usize = 0;
                while (!target.closed and attempts < 4000) : (attempts += 1) {
                    try self.flushAll(io_val);
                    const n = c.SSL_read(self.ssl, &plain, @intCast(plain.len));
                    if (n > 0) {
                        const rn = c.nghttp2_session_mem_recv2(self.sess, &plain, @intCast(n));
                        if (rn < 0) return error.H2RecvFailed;
                    } else {
                        try self.drainCipher(io_val);
                        const err = c.SSL_get_error(self.ssl, n);
                        if (err == c.SSL_ERROR_WANT_READ or err == c.SSL_ERROR_WANT_WRITE) {
                            if (!try self.feedSocket(io_val)) break;
                        } else break;
                    }
                }
                try t.expect(target.closed);
            }

            fn submit(
                self: *@This(),
                slot_idx: usize,
                method: []const u8,
                path: []const u8,
                if_match: ?[]const u8,
                idem: ?[]const u8,
                body: []const u8,
            ) !*H2Resp {
                const r = &self.resps[slot_idx];
                r.* = .{ .req_body = body };
                var nvs: [10]c.nghttp2_nv = undefined;
                var cnt: usize = 0;
                nvs[cnt] = nv(":method", method);
                cnt += 1;
                nvs[cnt] = nv(":path", path);
                cnt += 1;
                nvs[cnt] = nv(":scheme", "https");
                cnt += 1;
                nvs[cnt] = nv(":authority", "localhost");
                cnt += 1;
                nvs[cnt] = nv("authorization", "Bearer " ++ token);
                cnt += 1;
                nvs[cnt] = nv("origin", origin);
                cnt += 1;
                if (if_match) |im| {
                    nvs[cnt] = nv("if-match", im);
                    cnt += 1;
                }
                if (idem) |ik| {
                    nvs[cnt] = nv("idempotency-key", ik);
                    cnt += 1;
                }
                var prd = c.nghttp2_data_provider2{
                    .source = .{ .ptr = r },
                    .read_callback = H2Resp.dataReadCb,
                };
                const prd_ptr: [*c]const c.nghttp2_data_provider2 = if (body.len > 0) &prd else null;
                const sid = c.nghttp2_submit_request2(self.sess, null, &nvs, cnt, prd_ptr, null);
                try t.expect(sid > 0);
                self.ids[slot_idx] = sid;
                return r;
            }
        };

        var h2_owned = false;
        var tcp = try core_io.os_driver.TcpStream.connect(io, addr);
        errdefer if (!h2_owned) tcp.close(io);
        const ssl_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
        errdefer if (!h2_owned) c.SSL_CTX_free(ssl_ctx);
        const ssl = c.SSL_new(ssl_ctx) orelse return error.SslInitFailed;
        errdefer if (!h2_owned) c.SSL_free(ssl);
        const h2_alpn = "\x02h2";
        try t.expectEqual(@as(c_int, 0), c.SSL_set_alpn_protos(ssl, h2_alpn.ptr, h2_alpn.len));
        var int_bio: ?*c.BIO = null;
        var net_bio: ?*c.BIO = null;
        try t.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&int_bio, 65536, &net_bio, 65536));
        errdefer if (!h2_owned) {
            _ = c.BIO_free(net_bio);
        };
        c.SSL_set_bio(ssl, int_bio, int_bio);
        c.SSL_set_connect_state(ssl);

        var cbs: ?*c.nghttp2_session_callbacks = null;
        try t.expectEqual(@as(c_int, 0), c.nghttp2_session_callbacks_new(&cbs));
        defer c.nghttp2_session_callbacks_del(cbs);
        c.nghttp2_session_callbacks_set_on_header_callback(cbs, H2Session.onHeader);
        c.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, H2Session.onData);
        c.nghttp2_session_callbacks_set_on_stream_close_callback(cbs, H2Session.onClose);

        const h2 = try t.allocator.create(H2Session);
        defer t.allocator.destroy(h2);
        var sess_ptr: ?*c.nghttp2_session = null;
        try t.expectEqual(@as(c_int, 0), c.nghttp2_session_client_new(&sess_ptr, cbs, h2));
        h2.* = .{
            .stream = tcp,
            .ssl_ctx = ssl_ctx,
            .ssl = ssl,
            .net_bio = net_bio.?,
            .sess = sess_ptr.?,
        };
        h2_owned = true;
        defer {
            c.nghttp2_session_del(h2.sess);
            c.SSL_free(h2.ssl);
            _ = c.BIO_free(h2.net_bio);
            c.SSL_CTX_free(h2.ssl_ctx);
            h2.stream.close(io);
        }
        try h2.handshake(io);
        try t.expectEqual(@as(c_int, 0), c.nghttp2_submit_settings(h2.sess, c.NGHTTP2_FLAG_NONE, null, 0));
        try h2.flushAll(io);

        // 1. Small GET /admin/routes under full pool saturation succeeds with CORS headers.
        const r0 = try h2.submit(0, "GET", "/admin/routes", null, null, "");
        try h2.pumpUntil(io, r0);
        try t.expectEqual(@as(u16, 200), r0.status);
        try t.expectEqualStrings(initial, r0.body[0..r0.body_len]);
        try t.expectEqualStrings(origin, r0.acao[0..r0.acao_len]);
        try t.expectEqualStrings("ETag, Idempotency-Key", r0.aceh[0..r0.aceh_len]);
        const etag0 = r0.etag[0..r0.etag_len];

        // 2. Pipeline GET /admin/routes (stream A) + POST /admin/routes/apply (stream B) back-to-back
        //    under full pool saturation: both succeed, and stream A retains its own copy cleanly.
        const r_get = try h2.submit(1, "GET", "/admin/routes", null, null, "");
        const r_apply = try h2.submit(2, "POST", "/admin/routes/apply", etag0, "h2-op-1", updated);
        try h2.pumpUntil(io, r_get);
        try h2.pumpUntil(io, r_apply);
        try t.expectEqual(@as(u16, 200), r_get.status);
        try t.expectEqualStrings(initial, r_get.body[0..r_get.body_len]);
        try t.expectEqual(@as(u16, 200), r_apply.status);
        try t.expectEqualStrings("{\"result\":\"confirmed\"}", r_apply.body[0..r_apply.body_len]);
        try t.expectEqualStrings(origin, r_apply.acao[0..r_apply.acao_len]);
        const etag1 = r_apply.etag[0..r_apply.etag_len];

        // 3. Apply a table > h2_resp_buf_bytes (4096 bytes) under full pool saturation: POST succeeds!
        var large_buf: [8192]u8 = undefined;
        const large_h2 = try buildLargeRouteTable(&large_buf, 60);
        try t.expect(large_h2.len > http_server.stream_pump.h2_resp_buf_bytes);
        const r_apply_large = try h2.submit(3, "POST", "/admin/routes/apply", etag1, "h2-op-large", large_h2);
        try h2.pumpUntil(io, r_apply_large);
        try t.expectEqual(@as(u16, 200), r_apply_large.status);
        try t.expectEqualStrings("{\"result\":\"confirmed\"}", r_apply_large.body[0..r_apply_large.body_len]);

        // 4. Large GET /admin/routes (> 4096 bytes) while all 16 slots are held returns 503 with CORS.
        const r_busy = try h2.submit(4, "GET", "/admin/routes", null, null, "");
        try h2.pumpUntil(io, r_busy);
        try t.expectEqual(@as(u16, 503), r_busy.status);
        try t.expectEqualStrings(origin, r_busy.acao[0..r_busy.acao_len]);
        try t.expectEqualStrings("ETag, Idempotency-Key", r_busy.aceh[0..r_busy.aceh_len]);

        // 5. Release one slot on the pump thread: large GET /admin/routes now succeeds with the full table.
        release_slot_req.store(true, .release);
        var ack_spins: usize = 0;
        while (!release_slot_ack.load(.acquire) and ack_spins < 2000) : (ack_spins += 1) {
            io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
        }
        try t.expect(release_slot_ack.load(.acquire));
        held_slots[0] = null;
        const r_large_ok = try h2.submit(5, "GET", "/admin/routes", null, null, "");
        try h2.pumpUntil(io, r_large_ok);
        try t.expectEqual(@as(u16, 200), r_large_ok.status);
        try t.expectEqualStrings(large_h2, r_large_ok.body[0..r_large_ok.body_len]);
    }
}
