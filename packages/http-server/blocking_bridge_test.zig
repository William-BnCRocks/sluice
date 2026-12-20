const std = @import("std");
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const bb = @import("blocking_bridge.zig");
const ListenerPoll = @import("stream_pump_io.zig").ListenerPoll;

fn testClassify(_: ?*anyopaque, parsed: *const http_wire.ParsedRequest) bb.RouteClass {
    if (std.mem.eql(u8, parsed.path, "/livez") or std.mem.eql(u8, parsed.path, "/readyz")) {
        return .inline_fast;
    }
    return .offload;
}

fn testInlineHandler(_: ?*anyopaque, parsed: *const http_wire.ParsedRequest, is_draining: bool, out_buf: []u8) []const u8 {
    if (std.mem.eql(u8, parsed.path, "/readyz") and is_draining) {
        const len = bb.formatWireResponse(out_buf, 503, "text/plain", "draining");
        return out_buf[0..len];
    }
    const body = if (std.mem.eql(u8, parsed.path, "/livez")) "ok" else "ready";
    const len = bb.formatWireResponse(out_buf, 200, "text/plain", body);
    return out_buf[0..len];
}

fn emptyInlineHandler(_: ?*anyopaque, _: *const http_wire.ParsedRequest, _: bool, out_buf: []u8) []const u8 {
    return out_buf[0..0];
}

fn largeMetadataWorker(_: ?*anyopaque, req: *const bb.RequestView, out_wire_buf: []u8) usize {
    var checksum: u64 = 0;
    for (req.body) |b| checksum +%= b;

    const payload_len: usize = 160 * 1024;
    var hdr_buf: [256]u8 = undefined;
    const hdr = std.fmt.bufPrint(
        &hdr_buf,
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Body-Len: {d}\r\nX-Body-Sum: {d}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
        .{ req.body.len, checksum, payload_len },
    ) catch return 0;
    if (hdr.len + payload_len > out_wire_buf.len) return 0;
    @memcpy(out_wire_buf[0..hdr.len], hdr);
    @memset(out_wire_buf[hdr.len .. hdr.len + payload_len], 'M');
    return hdr.len + payload_len;
}

fn echoWorker(_: ?*anyopaque, req: *const bb.RequestView, out_wire_buf: []u8) usize {
    var msg_buf: [128]u8 = undefined;
    const msg = std.fmt.bufPrint(&msg_buf, "path={s} body_len={d}", .{ req.parsed.path, req.body.len }) catch return 0;
    return bb.formatWireResponse(out_wire_buf, 200, "text/plain", msg);
}

fn drainAllWire(pump: anytype, conn_id: bb.ConnId, out: []u8) usize {
    var total: usize = 0;
    var guard: usize = 0;
    while (guard < 512) : (guard += 1) {
        const n = pump.drainRaw(conn_id, out[total..]);
        if (n == 0) break;
        total += n;
        if (total >= out.len) break;
    }
    return total;
}

test "BlockingBridge collects 128 KiB chunked request incrementally and pins 160 KiB response until final write" {
    const io = std.testing.io;
    const Bridge = bb.BlockingBridge(.{
        .max_conns = 8,
        .max_events = 16,
        .max_slots = 2,
        .max_workers = 2,
        .max_req_body_bytes = 128 * 1024,
        .max_resp_bytes = 192 * 1024,
    });

    // Create bridge before pump so pump.deinit() runs while bridge is still alive.
    const bridge = try std.heap.page_allocator.create(Bridge);
    defer std.heap.page_allocator.destroy(bridge);
    bridge.initInPlace(.{}, testClassify, testInlineHandler, largeMetadataWorker, null);

    const pump = try std.heap.page_allocator.create(Bridge.PumpType);
    defer std.heap.page_allocator.destroy(pump);
    try pump.initInPlace(io, .{ .idle_timeout_ns = 30 * std.time.ns_per_s });
    defer pump.deinit();
    pump.setStreamRequestBodies(true);

    const cid = try pump.openConn(1000);
    const req_head = "POST /upload HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n";
    _ = try pump.feedRaw(cid, req_head, 1000);
    bridge.stepReactor(io, pump, 1000);

    // Feed 128 KiB in 256 chunks of 512 bytes each.
    var chunk_wire: [600]u8 = undefined;
    var chunk_payload: [512]u8 = undefined;
    @memset(&chunk_payload, 0x41);
    const chunk_frame = try std.fmt.bufPrint(&chunk_wire, "200\r\n{s}\r\n", .{&chunk_payload});

    for (0..256) |i| {
        const now_ns: i64 = 1000 + @as(i64, @intCast(i + 1)) * 1000;
        _ = try pump.feedRaw(cid, chunk_frame, now_ns);
        bridge.stepReactor(io, pump, now_ns);
    }
    try std.testing.expectEqual(bb.SlotState.collecting_body, bridge.slotState(io, 0));

    // Feed terminating zero-length chunk.
    _ = try pump.feedRaw(cid, "0\r\n\r\n", 500_000);
    bridge.stepReactor(io, pump, 500_000);
    try std.testing.expectEqual(bb.SlotState.queued, bridge.slotState(io, 0));

    const ticket = bridge.tryPopJob(io, 500_500) orelse return error.MissingJob;
    try std.testing.expectEqual(bb.SlotState.running, bridge.slotState(io, ticket.slot_idx));
    bridge.runJob(io, ticket);

    bridge.stepReactor(io, pump, 501_000);
    try std.testing.expectEqual(bb.SlotState.responding, bridge.slotState(io, ticket.slot_idx));
    try std.testing.expectEqual(@as(u64, 0), bridge.stats.slots_released);

    const resp_buf = try std.heap.page_allocator.alloc(u8, 192 * 1024);
    defer std.heap.page_allocator.free(resp_buf);
    var total_read: usize = 0;
    var small: [1024]u8 = undefined;
    var saw_pinned_midway = false;
    var steps: usize = 0;
    while (steps < 512) : (steps += 1) {
        const n = pump.drainRaw(cid, &small);
        if (n == 0) break;
        @memcpy(resp_buf[total_read .. total_read + n], small[0..n]);
        total_read += n;
        if (total_read < 100 * 1024 and bridge.slotState(io, ticket.slot_idx) == .responding) {
            saw_pinned_midway = true;
        }
    }

    try std.testing.expect(saw_pinned_midway);
    const wire = resp_buf[0..total_read];
    const hdr_end = std.mem.indexOf(u8, wire, "\r\n\r\n") orelse return error.MissingHeaders;
    const hdrs = wire[0 .. hdr_end + 4];
    const body = wire[hdr_end + 4 ..];
    try std.testing.expect(std.mem.startsWith(u8, hdrs, "HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, hdrs, "X-Body-Len: 131072\r\n") != null);
    try std.testing.expectEqual(@as(usize, 160 * 1024), body.len);
    for (body) |b| try std.testing.expectEqual(@as(u8, 'M'), b);
    try std.testing.expectEqual(bb.SlotState.free, bridge.slotState(io, ticket.slot_idx));
    try std.testing.expectEqual(@as(u32, 0), bridge.activeSlotCount(io));
    try std.testing.expectEqual(@as(u64, 1), bridge.stats.slots_released);
}

test "BlockingBridge collects 128 KiB fixed-length body with Expect 100-continue and rejects 128 KiB + 1 immediately" {
    const io = std.testing.io;
    const Bridge = bb.BlockingBridge(.{
        .max_conns = 4,
        .max_events = 16,
        .max_slots = 2,
        .max_workers = 1,
        .max_req_body_bytes = 128 * 1024,
        .max_resp_bytes = 4096,
    });

    const bridge = try std.heap.page_allocator.create(Bridge);
    defer std.heap.page_allocator.destroy(bridge);
    bridge.initInPlace(.{}, testClassify, testInlineHandler, echoWorker, null);

    const pump = try std.heap.page_allocator.create(Bridge.PumpType);
    defer std.heap.page_allocator.destroy(pump);
    try pump.initInPlace(io, .{ .idle_timeout_ns = 30 * std.time.ns_per_s });
    defer pump.deinit();
    pump.setStreamRequestBodies(true);

    // 1. Oversized Content-Length (128 KiB + 1) must be rejected immediately with 413 without allocating a slot.
    const c_over = try pump.openConn(1000);
    _ = try pump.feedRaw(c_over, "POST /fixed HTTP/1.1\r\nHost: localhost\r\nContent-Length: 131073\r\n\r\n", 1000);
    bridge.stepReactor(io, pump, 1000);
    var out_over: [512]u8 = undefined;
    const n_over = drainAllWire(pump, c_over, &out_over);
    try std.testing.expect(std.mem.startsWith(u8, out_over[0..n_over], "HTTP/1.1 413 Payload Too Large\r\n"));
    try std.testing.expectEqual(@as(u32, 0), bridge.activeSlotCount(io));

    // 2. Exact 128 KiB fixed-length body with Expect: 100-continue gets 100 Continue and streams cleanly.
    const c_ok = try pump.openConn(2000);
    _ = try pump.feedRaw(c_ok, "POST /fixed HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 131072\r\n\r\n", 2000);
    bridge.stepReactor(io, pump, 2000);
    var interim: [128]u8 = undefined;
    const n_interim = drainAllWire(pump, c_ok, &interim);
    try std.testing.expectEqualStrings("HTTP/1.1 100 Continue\r\n\r\n", interim[0..n_interim]);

    var block: [4096]u8 = undefined;
    @memset(&block, 'B');
    for (0..32) |i| {
        const ts: i64 = 3000 + @as(i64, @intCast(i)) * 100;
        _ = try pump.feedRaw(c_ok, &block, ts);
        bridge.stepReactor(io, pump, ts);
    }
    try std.testing.expectEqual(bb.SlotState.queued, bridge.slotState(io, 0));
    const ticket = bridge.tryPopJob(io, 7000) orelse return error.MissingJob;
    bridge.runJob(io, ticket);
    bridge.stepReactor(io, pump, 10_000);

    var out_ok: [512]u8 = undefined;
    const n_ok = drainAllWire(pump, c_ok, &out_ok);
    try std.testing.expect(std.mem.startsWith(u8, out_ok[0..n_ok], "HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, out_ok[0..n_ok], "body_len=131072") != null);
    try std.testing.expectEqual(@as(u32, 0), bridge.activeSlotCount(io));
}

const PollClock = struct {
    ns: i64,
    samples: usize = 0,

    fn now(ctx: ?*anyopaque, clock: std.Io.Clock) std.Io.Timestamp {
        std.debug.assert(clock == .awake);
        const self: *PollClock = @ptrCast(@alignCast(ctx.?));
        self.samples += 1;
        return .{ .nanoseconds = self.ns };
    }

    fn io(self: *PollClock) std.Io {
        const table = comptime blk: {
            var v = std.Io.failing.vtable.*;
            v.now = now;
            break :blk v;
        };
        return .{ .userdata = self, .vtable = &table };
    }
};

test "BlockingBridge excludes the wait for the first read and counts subsequent body fragments" {
    const t = std.testing;
    const ms = std.time.ns_per_ms;
    const Bridge = bb.BlockingBridge(.{ .max_conns = 1, .max_events = 2, .max_slots = 1, .max_workers = 1 });
    const bridge = try t.allocator.create(Bridge);
    defer t.allocator.destroy(bridge);
    const pump = try t.allocator.create(Bridge.PumpType);
    defer t.allocator.destroy(pump);
    var listener = try core_io.os_driver.TcpListener.bind(t.io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(t.io);

    for ([_]bool{ false, true }) |late| {
        bridge.initInPlace(.{ .request_timeout_ns = 300 * ms, .queue_timeout_ns = ms }, testClassify, testInlineHandler, echoWorker, null);
        try pump.initInPlace(t.io, .{ .request_timeout_ns = bridge.cfg.request_timeout_ns });
        defer pump.deinit();
        pump.setStreamRequestBodies(true);
        pump.delegateHttp1StreamedBodyDeadline();
        const listener_poll = ListenerPoll(Bridge.PumpType){ .pump = pump, .partial = null };
        var client = try core_io.os_driver.TcpStream.connect(t.io, listener.bound_addr);
        defer client.close(t.io);
        pump.stepPoll(t.io, &listener, 500, 0);
        const cid = pump.pollEvent().?.connected.conn_id;

        // Simulate 2 ms of batch processing, longer than the worker queue timeout.
        var clock = PollClock{ .ns = 200 * ms };
        try client.writeAll(t.io, "POST /query HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n");
        const head = listener_poll.poll(clock.io(), &listener, 500, 0, 0, &.{});
        clock.ns += 2 * ms;
        bridge.stepReactor(t.io, pump, clock.ns);
        var out: [512]u8 = undefined;
        try t.expectEqualStrings("HTTP/1.1 100 Continue\r\n\r\n", out[0..drainAllWire(pump, cid, &out)]);

        clock.ns = 400 * ms;
        try client.writeAll(t.io, if (late) "he" else "hello");
        const body = listener_poll.poll(clock.io(), &listener, 500, head.now_ns, 0, &.{});
        try t.expectEqual(400 * ms, body.now_ns);
        clock.ns += 2 * ms;
        bridge.stepReactor(t.io, pump, clock.ns);
        try t.expectEqual(2, clock.samples);
        if (late) {
            try t.expectEqual(bb.SlotState.collecting_body, bridge.slotState(t.io, 0));
            try t.expectEqual(2, bridge.slots[0].body_len);
            clock.ns = 500 * ms;
            try client.writeAll(t.io, "llo");
            const last = listener_poll.poll(clock.io(), &listener, 500, body.now_ns, 0, &.{});
            bridge.stepReactor(t.io, pump, last.now_ns);
            try t.expect(bridge.tryPopJob(t.io, clock.ns) == null);
            try t.expectEqual(1, bridge.stats.expired_body);
            try t.expect(std.mem.startsWith(u8, out[0..drainAllWire(pump, cid, &out)], "HTTP/1.1 408 Request Timeout\r\n"));
        } else {
            const ticket = bridge.tryPopJob(t.io, clock.ns) orelse return error.MissingJob;
            try t.expectEqual(clock.ns, bridge.slots[ticket.slot_idx].enqueued_ns);
            try t.expectEqual(403 * ms, bridge.slots[ticket.slot_idx].deadline_ns);
            bridge.runJob(t.io, ticket);
            bridge.stepReactor(t.io, pump, clock.ns);
            const response = out[0..drainAllWire(pump, cid, &out)];
            try t.expect(std.mem.startsWith(u8, response, "HTTP/1.1 200 OK\r\n"));
            try t.expect(std.mem.endsWith(u8, response, "path=/query body_len=5"));
        }
    }
}

test "ListenerPoll timestamps the first upload fragment while public polls retain caller time" {
    const t = std.testing;
    const Pump = @import("stream_pump.zig").HttpPump(1, 2);
    const pump = try t.allocator.create(Pump);
    defer t.allocator.destroy(pump);
    var listener = try core_io.os_driver.TcpListener.bind(t.io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(t.io);

    for ([_]bool{ false, true }) |integrated| {
        try pump.initInPlace(t.io, .{});
        defer pump.deinit();
        pump.setApplicationBodyPolicy(struct {
            fn select(_: []const u8, _: []const u8) bool {
                return true;
            }
        }.select);
        var client = try core_io.os_driver.TcpStream.connect(t.io, listener.bound_addr);
        defer client.close(t.io);
        var clock = PollClock{ .ns = 200 };
        pump.stepPoll(clock.io(), &listener, 500, 1);
        try t.expectEqual(1, pump.pollEvent().?.connected.now_ns);
        try t.expectEqual(0, clock.samples);

        var partial: std.StaticBitSet(1) = undefined;
        var poll = ListenerPoll(Pump){ .pump = pump, .partial = &partial };
        try client.writeAll(t.io, "POST /query HTTP/1.1\r\n");
        if (integrated) {
            _ = poll.stepPollWithWake(clock.io(), &listener, 500, 10, 1, &.{});
            try t.expect(!partial.isSet(0));
        } else {
            _ = pump.stepPollWithWake(clock.io(), &listener, 500, 10, 1, &.{});
        }
        try t.expectEqual(@as(usize, @intFromBool(integrated)), clock.samples);
        clock.ns = 250;
        try client.writeAll(t.io, "Host: x\r\nContent-Length: 5\r\n\r\n");
        _ = poll.stepPollWithWake(clock.io(), &listener, 500, 200, 1, &.{});
        try t.expect(partial.isSet(0));
        const ev = pump.pollEvent().?.http_request;
        try t.expect(ev.body_streaming);
        try t.expectEqual(250, ev.now_ns);
        try t.expectEqual(@as(i64, if (integrated) 200 else 10), pump.applicationRequestStartedNs(ev));
    }
}

test "BlockingBridge counts fragmented head and event queue time toward streamed body expiry" {
    const t = std.testing;
    const Bridge = bb.BlockingBridge(.{ .max_conns = 1, .max_events = 1, .max_slots = 1, .max_workers = 1 });
    const bridge = try t.allocator.create(Bridge);
    defer t.allocator.destroy(bridge);
    const pump = try t.allocator.create(Bridge.PumpType);
    defer t.allocator.destroy(pump);

    for ([_]enum { at_admission, collecting, disabled }{ .at_admission, .collecting, .disabled }) |case| {
        const timeout: i64 = if (case == .disabled) 0 else 100;
        bridge.initInPlace(.{ .request_timeout_ns = timeout }, testClassify, testInlineHandler, echoWorker, null);
        try pump.initInPlace(t.io, .{ .request_timeout_ns = timeout });
        defer pump.deinit();
        pump.setStreamRequestBodies(true);

        const cid = try pump.openConn(0);
        const start = if (case == .at_admission) "HEAD / HTTP/1.1\r\n" else "POST / HTTP/1.1\r\n";
        _ = try pump.feedRaw(cid, start, 10);
        _ = try pump.feedRaw(cid, "Host: x\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n", 50);
        try t.expectEqual(cid, pump.pollEvent().?.connected.conn_id);
        try t.expect(!pump.hasEventCapacity(1));

        var out: [512]u8 = undefined;
        if (case != .at_admission) {
            bridge.stepReactor(t.io, pump, 109);
            const n = drainAllWire(pump, cid, &out);
            try t.expectEqualStrings("HTTP/1.1 100 Continue\r\n\r\n", out[0..n]);
            try t.expectEqual(bb.SlotState.collecting_body, bridge.slotState(t.io, 0));
        }
        bridge.stepReactor(t.io, pump, 110);
        if (case == .disabled) {
            _ = try pump.feedRaw(cid, "ok", 200);
            bridge.stepReactor(t.io, pump, 200);
            try t.expectEqual(bb.SlotState.queued, bridge.slotState(t.io, 0));
            try t.expectEqual(0, bridge.stats.expired_body);
            continue;
        }

        const n = drainAllWire(pump, cid, &out);
        try t.expect(std.mem.startsWith(u8, out[0..n], "HTTP/1.1 408 Request Timeout\r\n"));
        if (case == .at_admission) {
            try t.expect(std.mem.endsWith(u8, out[0..n], "\r\n\r\n"));
            try t.expectEqual(0, bridge.stats.offload_admitted);
        }
        try t.expectEqual(1, bridge.stats.expired_body);
        try t.expectEqual(0, bridge.activeSlotCount(t.io));
        try t.expect(bridge.tryPopJob(t.io, 110) == null);
    }
}

test "BlockingBridge rejects 128 KiB + 1 byte chunked overflow with 413 and expires slow body with 408" {
    const io = std.testing.io;
    const Bridge = bb.BlockingBridge(.{
        .max_conns = 4,
        .max_events = 16,
        .max_slots = 2,
        .max_workers = 1,
        .max_req_body_bytes = 128 * 1024,
        .max_resp_bytes = 4096,
    });

    const bridge = try std.heap.page_allocator.create(Bridge);
    defer std.heap.page_allocator.destroy(bridge);
    bridge.initInPlace(.{ .request_timeout_ns = 100_000 }, testClassify, testInlineHandler, echoWorker, null);

    const pump = try std.heap.page_allocator.create(Bridge.PumpType);
    defer std.heap.page_allocator.destroy(pump);
    try pump.initInPlace(io, .{ .idle_timeout_ns = 30 * std.time.ns_per_s, .request_timeout_ns = 100_000 });
    defer pump.deinit();
    pump.setStreamRequestBodies(true);

    // 1. 128 KiB + 1 byte chunked overflow -> 413.
    const cid = try pump.openConn(1000);
    _ = try pump.feedRaw(cid, "POST /upload HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n", 1000);
    bridge.stepReactor(io, pump, 1000);

    var chunk_wire: [1100]u8 = undefined;
    var chunk_payload: [1024]u8 = undefined;
    @memset(&chunk_payload, 'X');
    const chunk_frame = try std.fmt.bufPrint(&chunk_wire, "400\r\n{s}\r\n", .{&chunk_payload});

    for (0..128) |i| {
        const now_ns: i64 = 2000 + @as(i64, @intCast(i)) * 100;
        _ = try pump.feedRaw(cid, chunk_frame, now_ns);
        bridge.stepReactor(io, pump, now_ns);
    }
    _ = try pump.feedRaw(cid, "1\r\nZ\r\n0\r\n\r\n", 50_000);
    bridge.stepReactor(io, pump, 50_000);

    var out: [512]u8 = undefined;
    const n = drainAllWire(pump, cid, &out);
    try std.testing.expect(std.mem.startsWith(u8, out[0..n], "HTTP/1.1 413 Payload Too Large\r\n"));
    try std.testing.expectEqual(@as(u32, 0), bridge.activeSlotCount(io));
    try std.testing.expectEqual(@as(u64, 1), bridge.stats.rejected_too_large);

    // 2. Slow-trickle streamed body exceeding request_timeout_ns -> 408 and slot freed.
    const c_slow = try pump.openConn(200_000);
    _ = try pump.feedRaw(c_slow, "POST /slow-body HTTP/1.1\r\nHost: localhost\r\nContent-Length: 131072\r\n\r\n", 200_000);
    bridge.stepReactor(io, pump, 200_000);
    try std.testing.expectEqual(bb.SlotState.collecting_body, bridge.slotState(io, 0));

    _ = try pump.feedRaw(c_slow, "a", 250_000);
    bridge.stepReactor(io, pump, 250_000);
    try std.testing.expectEqual(bb.SlotState.collecting_body, bridge.slotState(io, 0));

    // Past deadline (200_000 + 100_000 = 300_000).
    _ = pump.tick(305_000);
    bridge.stepReactor(io, pump, 305_000);
    var out_slow: [512]u8 = undefined;
    const n_slow = drainAllWire(pump, c_slow, &out_slow);
    try std.testing.expect(std.mem.startsWith(u8, out_slow[0..n_slow], "HTTP/1.1 408 Request Timeout\r\n"));
    try std.testing.expectEqual(@as(u32, 0), bridge.activeSlotCount(io));
    try std.testing.expectEqual(@as(u64, 1), bridge.stats.expired_body);
}

test "BlockingBridge keeps /livez and /readyz instant, omits HEAD error bodies, and guards empty inline responses" {
    const io = std.testing.io;
    const Bridge = bb.BlockingBridge(.{
        .max_conns = 8,
        .max_events = 16,
        .max_slots = 2,
        .max_workers = 1,
        .max_req_body_bytes = 4096,
        .max_resp_bytes = 4096,
    });

    const bridge = try std.heap.page_allocator.create(Bridge);
    defer std.heap.page_allocator.destroy(bridge);
    bridge.initInPlace(.{}, testClassify, testInlineHandler, echoWorker, null);

    const pump = try std.heap.page_allocator.create(Bridge.PumpType);
    defer std.heap.page_allocator.destroy(pump);
    try pump.initInPlace(io, .{ .idle_timeout_ns = 30 * std.time.ns_per_s });
    defer pump.deinit();
    pump.setStreamRequestBodies(true);

    const c1 = try pump.openConn(1000);
    const c2 = try pump.openConn(1000);
    _ = try pump.feedRaw(c1, "GET /slow1 HTTP/1.1\r\nHost: localhost\r\n\r\n", 1000);
    _ = try pump.feedRaw(c2, "GET /slow2 HTTP/1.1\r\nHost: localhost\r\n\r\n", 1000);
    bridge.stepReactor(io, pump, 1000);
    try std.testing.expectEqual(@as(u32, 2), bridge.activeSlotCount(io));

    // Saturated GET sheds 503 with body.
    const c3 = try pump.openConn(1100);
    _ = try pump.feedRaw(c3, "GET /slow3 HTTP/1.1\r\nHost: localhost\r\n\r\n", 1100);
    bridge.stepReactor(io, pump, 1100);
    var out3: [512]u8 = undefined;
    const n3 = drainAllWire(pump, c3, &out3);
    try std.testing.expect(std.mem.startsWith(u8, out3[0..n3], "HTTP/1.1 503 Service Unavailable\r\n"));
    try std.testing.expect(std.mem.endsWith(u8, out3[0..n3], "\r\n\r\noverloaded"));

    // Saturated HEAD sheds 503 headers only (no body).
    const c_head = try pump.openConn(1150);
    _ = try pump.feedRaw(c_head, "HEAD /slow4 HTTP/1.1\r\nHost: localhost\r\n\r\n", 1150);
    bridge.stepReactor(io, pump, 1150);
    var out_head: [512]u8 = undefined;
    const n_head = drainAllWire(pump, c_head, &out_head);
    try std.testing.expect(std.mem.startsWith(u8, out_head[0..n_head], "HTTP/1.1 503 Service Unavailable\r\n"));
    try std.testing.expect(std.mem.endsWith(u8, out_head[0..n_head], "\r\n\r\n"));
    try std.testing.expectEqual(@as(u64, 2), bridge.stats.rejected_overloaded);

    const c_live = try pump.openConn(1200);
    _ = try pump.feedRaw(c_live, "GET /livez HTTP/1.1\r\nHost: localhost\r\n\r\n", 1200);
    const c_ready = try pump.openConn(1200);
    _ = try pump.feedRaw(c_ready, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n", 1200);
    bridge.stepReactor(io, pump, 1200);

    var out_live: [512]u8 = undefined;
    const n_live = drainAllWire(pump, c_live, &out_live);
    try std.testing.expect(std.mem.startsWith(u8, out_live[0..n_live], "HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(std.mem.endsWith(u8, out_live[0..n_live], "ok"));

    var out_ready: [512]u8 = undefined;
    const n_ready = drainAllWire(pump, c_ready, &out_ready);
    try std.testing.expect(std.mem.startsWith(u8, out_ready[0..n_ready], "HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(std.mem.endsWith(u8, out_ready[0..n_ready], "ready"));
    try std.testing.expectEqual(@as(u64, 2), bridge.stats.inline_served);

    // Empty inline handler return falls back to 500 without incrementing inline_served.
    bridge.inline_handler_fn = emptyInlineHandler;
    const c_empty = try pump.openConn(1300);
    _ = try pump.feedRaw(c_empty, "GET /livez HTTP/1.1\r\nHost: localhost\r\n\r\n", 1300);
    bridge.stepReactor(io, pump, 1300);
    var out_empty: [512]u8 = undefined;
    const n_empty = drainAllWire(pump, c_empty, &out_empty);
    try std.testing.expect(std.mem.startsWith(u8, out_empty[0..n_empty], "HTTP/1.1 500 Internal Server Error\r\n"));
    try std.testing.expectEqual(@as(u64, 2), bridge.stats.inline_served);
}

test "BlockingBridge skips expired jobs on worker pop, returns 504, and compacts stale tickets" {
    const io = std.testing.io;
    const Bridge = bb.BlockingBridge(.{
        .max_conns = 8,
        .max_events = 16,
        .max_slots = 2,
        .max_workers = 1,
        .max_req_body_bytes = 4096,
        .max_resp_bytes = 4096,
    });

    const bridge = try std.heap.page_allocator.create(Bridge);
    defer std.heap.page_allocator.destroy(bridge);
    bridge.initInPlace(.{ .queue_timeout_ns = 500_000 }, testClassify, testInlineHandler, echoWorker, null);

    const pump = try std.heap.page_allocator.create(Bridge.PumpType);
    defer std.heap.page_allocator.destroy(pump);
    try pump.initInPlace(io, .{ .idle_timeout_ns = 30 * std.time.ns_per_s });
    defer pump.deinit();
    pump.setStreamRequestBodies(true);

    // Run 8 consecutive enqueue + expire cycles (> 2 * max_slots).
    // On the first cycle, attempt a worker pop after deadline_ns to confirm workers
    // skip expired jobs and leave them for expireQueuedJobs to send 504.
    var clock_ns: i64 = 1_000_000;
    for (0..8) |i| {
        const cid = try pump.openConn(clock_ns);
        _ = try pump.feedRaw(cid, "GET /queued HTTP/1.1\r\nHost: localhost\r\n\r\n", clock_ns);
        bridge.stepReactor(io, pump, clock_ns);
        try std.testing.expectEqual(bb.SlotState.queued, bridge.slotState(io, 0));

        clock_ns += 600_000;
        if (i == 0) {
            try std.testing.expect(bridge.tryPopJob(io, clock_ns) == null);
            try std.testing.expectEqual(bb.SlotState.queued, bridge.slotState(io, 0));
        }
        bridge.stepReactor(io, pump, clock_ns);
        var out: [512]u8 = undefined;
        const n = drainAllWire(pump, cid, &out);
        try std.testing.expect(std.mem.startsWith(u8, out[0..n], "HTTP/1.1 504 Gateway Timeout\r\n"));
        try std.testing.expectEqual(bb.SlotState.free, bridge.slotState(io, 0));
        clock_ns += 100_000;
    }

    try std.testing.expectEqual(@as(u64, 8), bridge.stats.expired_queued);
    try std.testing.expect(bridge.tryPopJob(io, clock_ns) == null);
}

test "BlockingBridge generation fence prevents slot reuse, zeroes orphaned output, and bounds completeJob" {
    const io = std.testing.io;
    const Bridge = bb.BlockingBridge(.{
        .max_conns = 4,
        .max_events = 16,
        .max_slots = 1,
        .max_workers = 1,
        .max_req_body_bytes = 4096,
        .max_resp_bytes = 4096,
    });

    const bridge = try std.heap.page_allocator.create(Bridge);
    defer std.heap.page_allocator.destroy(bridge);
    bridge.initInPlace(.{}, testClassify, testInlineHandler, echoWorker, null);

    const pump = try std.heap.page_allocator.create(Bridge.PumpType);
    defer std.heap.page_allocator.destroy(pump);
    try pump.initInPlace(io, .{ .idle_timeout_ns = 30 * std.time.ns_per_s });
    defer pump.deinit();
    pump.setStreamRequestBodies(true);

    // Invalid completeJob inputs must be ignored safely without UB.
    bridge.completeJob(io, .{ .slot_idx = 99, .generation = 1 }, 999_999);

    const c1 = try pump.openConn(1000);
    _ = try pump.feedRaw(c1, "GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n", 1000);
    bridge.stepReactor(io, pump, 1000);

    const ticket = bridge.tryPopJob(io, 1500) orelse return error.MissingJob;
    const orig_gen = ticket.generation;
    try std.testing.expectEqual(bb.SlotState.running, bridge.slotState(io, 0));

    pump.closeConn(c1);
    bridge.stepReactor(io, pump, 2000);
    try std.testing.expectEqual(bb.SlotState.orphaned_running, bridge.slotState(io, 0));

    // A stale ticket for another generation cannot free the orphaned slot.
    bridge.completeJob(io, .{ .slot_idx = 0, .generation = orig_gen + 99 }, 16);
    bridge.stepReactor(io, pump, 2050);
    try std.testing.expectEqual(bb.SlotState.orphaned_running, bridge.slotState(io, 0));

    const c2 = try pump.openConn(2100);
    _ = try pump.feedRaw(c2, "GET /during-orphan HTTP/1.1\r\nHost: localhost\r\n\r\n", 2100);
    bridge.stepReactor(io, pump, 2100);
    var out2: [512]u8 = undefined;
    const n2 = drainAllWire(pump, c2, &out2);
    try std.testing.expect(std.mem.startsWith(u8, out2[0..n2], "HTTP/1.1 503 Service Unavailable\r\n"));

    // Worker finishes the orphaned job; reactor drops response, secureZeroes resp_buf, and bumps generation.
    bridge.runJob(io, ticket);
    bridge.stepReactor(io, pump, 3000);
    try std.testing.expectEqual(bb.SlotState.free, bridge.slotState(io, 0));
    try std.testing.expect(bridge.slotGeneration(io, 0) != orig_gen);
    try std.testing.expectEqual(@as(u64, 1), bridge.stats.orphaned_dropped);
    try std.testing.expectEqual(@as(u64, 1), bridge.stats.slots_released);
    for (bridge.slots[0].resp_buf[0..128]) |b| try std.testing.expectEqual(@as(u8, 0), b);
}

test "BlockingBridge serveListener serves /livez while a blocking worker is gated over loopback" {
    const io = std.testing.io;
    const Bridge = bb.BlockingBridge(.{
        .max_conns = 8,
        .max_events = 16,
        .max_slots = 4,
        .max_workers = 2,
        .max_req_body_bytes = 8192,
        .max_resp_bytes = 8192,
    });

    const Gate = struct {
        io: std.Io,
        mu: std.Io.Mutex = .init,
        cond: std.Io.Condition = .init,
        entered: bool = false,
        released: bool = false,

        fn worker(ctx_raw: ?*anyopaque, req: *const bb.RequestView, out_wire_buf: []u8) usize {
            const g: *@This() = @ptrCast(@alignCast(ctx_raw.?));
            g.mu.lockUncancelable(g.io);
            g.entered = true;
            g.cond.broadcast(g.io);
            while (!g.released and !req.isStopping()) {
                g.cond.waitUncancelable(g.io, &g.mu);
            }
            g.mu.unlock(g.io);
            return echoWorker(null, req, out_wire_buf);
        }

        fn waitEntered(g: *@This()) void {
            g.mu.lockUncancelable(g.io);
            while (!g.entered) {
                g.cond.waitUncancelable(g.io, &g.mu);
            }
            g.mu.unlock(g.io);
        }

        fn release(g: *@This()) void {
            g.mu.lockUncancelable(g.io);
            g.released = true;
            g.cond.broadcast(g.io);
            g.mu.unlock(g.io);
        }
    };

    var gate = Gate{ .io = io };
    defer gate.release();

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
    defer listener.close(io);
    const port = listener.boundIp().getPort();

    const bridge = try std.heap.page_allocator.create(Bridge);
    defer std.heap.page_allocator.destroy(bridge);
    bridge.initInPlace(.{
        .worker_count = 2,
        .max_requests = 2,
        .poll_timeout_ms = 2,
        .drain_grace_ms = 2000,
    }, testClassify, testInlineHandler, Gate.worker, &gate);

    const Srv = struct {
        fn run(b: *Bridge, srv_io: std.Io, l: *core_io.os_driver.TcpListener) void {
            b.serveListener(srv_io, l) catch {};
        }
    };
    const thr = try std.Thread.spawn(.{}, Srv.run, .{ bridge, io, &listener });
    defer {
        gate.release();
        bridge.beginDrain();
        thr.join();
    }

    // 1. Start the blocking worker request first and wait until the worker is actively blocked.
    var s_block = try core_io.os_driver.TcpStream.connect(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port });
    defer s_block.close(io);
    s_block.setTimeouts(3000, 3000);
    try s_block.writeAll(io, "POST /query HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");
    gate.waitEntered();

    // 2. While the worker is blocked on the gate, /livez must respond immediately.
    {
        var s = try core_io.os_driver.TcpStream.connect(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port });
        defer s.close(io);
        s.setTimeouts(3000, 3000);
        try s.writeAll(io, "GET /livez HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        var resp: [512]u8 = undefined;
        var got: usize = 0;
        while (got < resp.len) {
            const n = s.read(io, resp[got..]) catch break;
            if (n == 0) break;
            got += n;
        }
        try std.testing.expect(std.mem.startsWith(u8, resp[0..got], "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.endsWith(u8, resp[0..got], "ok"));
    }

    // 3. Release the gate and confirm the blocked request completes cleanly.
    gate.release();
    var resp_block: [512]u8 = undefined;
    var got_block: usize = 0;
    while (got_block < resp_block.len) {
        const n = s_block.read(io, resp_block[got_block..]) catch break;
        if (n == 0) break;
        got_block += n;
    }
    try std.testing.expect(std.mem.startsWith(u8, resp_block[0..got_block], "HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, resp_block[0..got_block], "path=/query body_len=5") != null);
}
