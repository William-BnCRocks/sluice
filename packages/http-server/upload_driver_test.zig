const std = @import("std");
const http = @import("root.zig");
const upload = http.upload;
const transport = http.stream_pump;
const Event = transport.HttpRequestEvent;
const Driver = @import("upload_driver.zig").Driver;
const assert = std.debug.assert;
const t = std.testing;

const GrantLog = struct {
    sizes: [8]usize = undefined,
    bytes: [64]u8 = @splat('z'),
    aborts: usize = 0,
};

const Model = struct {
    cfg: transport.PassThroughFilter.Config = .{},
    live: bool = true,
    input: []const u8 = "",
    end: transport.RequestBodyRead = .eof,
    received: [64]u8 = undefined,
    used: usize = 0,
    limit: u64 = std.math.maxInt(u64),
    offers: usize = 0,
    oversized: bool = false,
    grants: usize = 0,
    grant_log: ?*GrantLog = null,
    advance_on_grant: ?*Clock = null,
    advance_on_finish: ?*Clock = null,
    returns: usize = 0,
    finishes: usize = 0,
    polls: usize = 0,
    reason: ?upload.AbortReason = null,
    pause: ?upload.Wait = null,
    pending: bool = false,
    finish_at: i64 = 0,
    fail: bool = false,
    delivery_error: bool = false,
    status: ?u16 = null,
    interim: usize = 0,
    wake: bool = false,
    stream_id: i32 = 0,
    asked: usize = 0,
    granted: usize = 0,
    terminal: ?http.Response = null,
    refuse: bool = false,
    trace: ?@import("telemetry").TraceContext = null,
    deny: bool = false,
    drop: bool = false,
    buffered: bool = false,
    dispatched: usize = 0,
    releases: usize = 0,
    sent: ?u16 = null,
    scratch: [8]u8 = @splat(0),

    fn get(ctx: *anyopaque) *Model {
        return @ptrCast(@alignCast(ctx));
    }

    fn reserve(ctx: *anyopaque, max: usize) upload.Reservation {
        const m = get(ctx);
        m.assertInvariants();
        assert(m.finishes == 0 and max > 0);
        m.offers += 1;
        m.asked = max;
        if (m.deny) {
            m.lose();
            return .{ .failed = m.terminal.? };
        }
        if (m.pause) |wait| return .{ .wait = wait };
        m.grants += 1;
        if (m.advance_on_grant) |clock| clock.ns += 1;
        const grant = if (m.oversized) m.received[m.used..] else m.received[m.used..][0..1];
        m.granted = grant.len;
        return .{ .granted = grant };
    }

    fn giveBack(ctx: *anyopaque, n: usize) void {
        const m = get(ctx);
        assert(m.grants == m.returns + 1 and n <= @min(m.asked, m.granted));
        if (m.grant_log) |log| {
            // Observe the grant before the sink reuses or clears its storage.
            log.sizes[m.returns] = n;
            log.bytes = m.received;
        }
        m.returns += 1;
        m.used += n;
        // The whole grant is the sink's again: reuse what the driver did not fill.
        if (m.oversized) @memset(m.received[m.used..], 'z');
    }

    fn finish(ctx: *anyopaque) upload.Completion {
        const m = get(ctx);
        m.assertInvariants();
        m.finishes += 1;
        if (m.advance_on_finish) |clock| clock.ns += 1;
        if (m.pending) return .{ .wait = .{ .until_ns = m.finish_at } };
        m.lose();
        if (m.fail) return .{ .failed = m.terminal orelse .{ .status = 409, .body = .{ .slice = m.received[0..m.used] } } };
        return .{ .done = m.terminal orelse .{ .status = 201 } };
    }

    fn check(ctx: *anyopaque) upload.Completion {
        const m = get(ctx);
        assert(m.finishes == 1);
        m.polls += 1;
        m.lose();
        return .{ .done = m.terminal orelse .{ .status = 204 } };
    }

    fn lose(m: *Model) void {
        if (m.drop) m.live = false;
    }

    fn next(_: *anyopaque, _: []u8) anyerror!?u32 {
        unreachable;
    }

    fn release(ctx: *anyopaque) void {
        const m = get(ctx);
        assert(m.reason == null and m.releases == 0);
        m.releases += 1;
    }

    fn streamBody(m: *Model) http.BodySource {
        return .{ .stream = .{ .ctx = m, .nextFn = next, .releaseFn = release } };
    }

    fn abort(ctx: *anyopaque, reason: upload.AbortReason) void {
        const m = get(ctx);
        m.assertInvariants();
        assert(m.reason == null);
        if (m.grant_log) |log| log.aborts += 1;
        m.reason = reason;
        @memset(&m.received, 0);
    }

    fn assertInvariants(m: *const Model) void {
        assert(m.used <= m.limit and m.grants == m.returns);
        assert(m.finishes <= 1 and m.polls <= m.finishes);
    }

    pub fn openUpload(m: *Model, _: []const u8, _: ?*const @import("tls").PeerCert, _: i64, _: ?*anyopaque, scratch: []u8, _: ?u64, available: bool) upload.Admission {
        if (m.buffered) return .buffered;
        if (!available) return .{ .reject = .{ .response = .{ .status = 503 } } };
        if (m.refuse) {
            m.lose();
            @memcpy(scratch[0..6], "denied");
            return .{ .reject = .{
                .response = m.terminal orelse .{ .status = 403, .body = .{ .slice = scratch[0..6] } },
                .trace = m.trace,
            } };
        }
        return .{ .accepted = .{
            .sink = .{ .context = m, .reserve = reserve, .return_grant = giveBack, .finish = finish, .poll_finish = check, .abort = abort },
            .max_body_bytes = m.limit,
            .expect_continue = true,
        } };
    }

    pub fn recordUpload(m: *Model, _: ?@import("telemetry").TraceContext, start: i64, _: i64, status: u16) void {
        assert(start == 1 and m.status == null);
        m.status = status;
    }

    pub fn touchRequestIfLive(m: *Model, _: Event, _: i64) bool {
        return m.live;
    }
    pub fn isRequestLive(m: *Model, _: Event) bool {
        return m.live;
    }
    pub fn requestBytes(_: *Model, _: Event) ?[]const u8 {
        return "";
    }
    pub fn applicationRequestStartedNs(_: *Model, _: Event) i64 {
        return 1;
    }
    pub fn extractPeerCert(_: *Model, _: u32, _: []u8, _: []u8) ?@import("tls").PeerCert {
        return null;
    }
    pub fn dispatchApp(m: *Model, comptime _: type, _: *Model, _: ?*anyopaque, _: Event, _: []u8) !void {
        assert(m.buffered and m.sent == null);
        m.dispatched += 1;
    }
    pub fn sendInterimContinue(m: *Model, _: u32, _: i32) void {
        m.interim += 1;
    }
    pub fn requestBodyReady(m: *Model, _: Event) bool {
        return m.input.len != 0 or m.end != .would_block;
    }
    pub fn readRequestBody(m: *Model, _: u32, _: i32, dst: []u8) transport.RequestBodyRead {
        if (m.grants > m.returns) assert(dst.len == @min(m.asked, m.granted));
        if (m.input.len == 0) return m.end;
        const n = @min(dst.len, m.input.len);
        @memcpy(dst[0..n], m.input[0..n]);
        m.input = m.input[n..];
        return .{ .bytes = n };
    }
    pub fn abortRequestBody(_: *Model, _: u32, _: i32) void {}
    pub fn respondStreamWithStatus(m: *Model, _: u32, _: i32, resp: *const http.Response) !u16 {
        assert(m.live and m.reason == null and m.sent == null);
        assert(resp.body == .empty or resp.body == .slice);
        if (resp.status == 409) assert(std.mem.eql(u8, resp.body.slice, "abc"));
        if (resp.status == 403) assert(std.mem.eql(u8, resp.body.slice, "denied"));
        m.sent = resp.status;
        if (m.delivery_error) return error.WriteFailed;
        return resp.status;
    }
    pub fn abortPushResponse(m: *Model, _: u32, _: i32) void {
        m.live = false;
    }
    pub fn dispatchRawWithContext(_: *Model, _: []const u8, _: ?*const @import("tls").PeerCert, _: i64, _: ?*anyopaque, _: []u8) http.Response {
        unreachable;
    }
    pub fn closeConn(m: *Model, _: u32) void {
        m.live = false;
    }
    pub fn stepPollWithWake(m: *Model, _: std.Io, _: anytype, _: i32, _: i64, comptime _: usize, wakes: []const transport.WakeInterest) bool {
        assert(wakes.len == 1 and wakes[0].read);
        wakes[0].quiet.?.* = !m.wake;
        return m.wake;
    }
    fn open(m: *Model, d: anytype, body: bool) void {
        m.openAt(d, t.io, body, 0, false);
    }
    fn openAt(m: *Model, d: anytype, io: std.Io, body: bool, timeout: i64, stopping: bool) void {
        d.dispatch(m, m, io, null, .{ .conn_id = 1, .slot_idx = 0, .stream_id = m.stream_id, .raw_len = 0, .now_ns = 2, .body_streaming = body }, &m.scratch, timeout, stopping);
    }
};

const Gate = struct {
    pub const wantsStream = uploadsOnly;

    opens: usize = 0,
    handled: usize = 0,

    pub fn openUpload(self: *Gate, _: []const u8, _: ?*const @import("tls").PeerCert, _: i64, _: ?*anyopaque, _: []u8, _: ?u64, available: bool) upload.Admission {
        assert(!available);
        self.opens += 1;
        return .buffered;
    }
    pub fn dispatchRawWithContext(self: *Gate, _: []const u8, _: ?*const @import("tls").PeerCert, _: i64, _: ?*anyopaque, _: []u8) http.Response {
        self.handled += 1;
        return .{ .status = 204 };
    }
    pub fn recordUpload(_: *Gate, _: ?@import("telemetry").TraceContext, _: i64, _: i64, _: u16) void {
        unreachable;
    }
};

test "stopping refuses buffered and streaming requests before any handler" {
    for ([_]bool{ false, true }) |body| {
        var d: Driver(1) = .{};
        var m: Model = .{ .buffered = true };
        m.openAt(&d, t.io, body, 0, true);
        try t.expectEqual(@as(?u16, 503), m.sent);
        try t.expect(m.dispatched == 0 and m.interim == 0 and m.status == null and d.active == 0);
    }
}

test "HTTP/2 drain refuses a new GET while a parked upload still finishes" {
    if (comptime !@import("build_options").enable_h2) return error.SkipZigTest;
    const Pump = transport.StreamPump(H2Filter, 1, 4);
    const pump = try t.allocator.create(Pump);
    defer t.allocator.destroy(pump);
    try pump.initInPlace(t.io, .{ .enable_h2 = true });
    defer pump.deinit();
    pump.setApplicationBodyPolicy(uploadsOnly);
    const conn = try pump.openConn(1);
    _ = pump.pollEvent();
    pump.slots[0].handshake_done = true;
    try t.expect(Pump.h2_ops.initSlotH2(pump, 0, 1));
    const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    const post = "\x00\x00\x06\x01\x04\x00\x00\x00\x01\x83\x87\x84\x01\x01x";
    _ = try pump.feedRaw(conn, preface ++ post, 1);
    const ev = pump.pollEvent().?.http_request;
    var d: Driver(1) = .{};
    var m: Model = .{ .limit = 1, .pause = .{ .until_ns = 0 } };
    d.dispatch(pump, &m, t.io, null, ev, &.{}, 0, false);
    d.advance(pump, &m, t.io);
    try t.expect(d.active == 1 and m.status == null);
    var gate: Gate = .{};
    for ([_]u8{ 3, 5 }) |id| {
        var get = "\x00\x00\x06\x01\x05\x00\x00\x00\x03\x82\x87\x84\x01\x01x".*;
        get[8] = id;
        _ = try pump.feedRaw(conn, &get, 2);
        const sibling = pump.pollEvent().?.http_request;
        try t.expect(sibling.stream_id == id and !sibling.body_streaming);
        if (id == 5) try t.expect(!d.retainedBuffered(pump, Gate, t.io, sibling));
        d.dispatch(pump, &gate, t.io, null, sibling, &.{}, 0, id == 5);
        try t.expect(!pump.isRequestLive(sibling));
        try t.expect(gate.opens == 1 and gate.handled == 1);
    }
    pump.beginDrain();
    m.pause = null;
    _ = try pump.feedRaw(conn, "\x00\x00\x01\x00\x01\x00\x00\x00\x01x", 3);
    try t.expect(pump.isRequestLive(ev) and pump.pollEvent() == null);
    d.advance(pump, &m, t.io);
    try t.expectEqual(201, m.status.?);
    try t.expect(m.reason == null and m.used == 1 and d.active == 0);
    try t.expect(!pump.isRequestLive(ev) and pump.upload_notice == null);
    try t.expect(!drained(pump, conn, &refusedFrame(1)));
    try t.expectEqual(0, pump.activeCount());
}

test "upload continuation answers only a streaming body" {
    for ([_]bool{ false, true }) |body| {
        var d: Driver(1) = .{};
        var m: Model = .{};
        m.open(&d, body);
        try t.expectEqual(@intFromBool(body), m.interim);
    }
}

test "upload split reads return every grant and probe at the exact ceiling" {
    for (0..5) |split| {
        for (0..5) |limit| {
            var d: Driver(1) = .{};
            var m: Model = .{ .limit = limit, .input = "abcd"[0..split], .end = .would_block };
            m.open(&d, true);
            d.advance(&m, &m, t.io);
            m.assertInvariants();
            try t.expect(!d.runnable);
            m.input = "abcd"[split..];
            m.end = .eof;
            d.advance(&m, &m, t.io);
            m.assertInvariants();
            try t.expectEqual(0, d.active);
            try t.expectEqual(1, m.interim);
            try t.expectEqual(limit, m.used);
            if (limit == 4) {
                try t.expectEqualStrings("abcd", m.received[0..m.used]);
                try t.expectEqual(201, m.status.?);
            } else {
                try t.expectEqual(.too_large, m.reason.?);
                try t.expectEqual(413, m.status.?);
                try t.expectEqual(0, m.finishes);
            }
        }
    }
}

test "upload EOF, deferred finish, terminal delivery and failure ownership" {
    var d: Driver(1) = .{};
    var m: Model = .{ .pending = true, .delivery_error = true };
    m.open(&d, false);
    try t.expect(m.finishes == 1 and m.polls == 0 and m.grants == 0);
    d.advance(&m, &m, t.io);
    try t.expect(m.polls == 1 and !m.live and m.reason == null and d.active == 0);
    m = .{ .input = "abc", .fail = true };
    m.open(&d, true);
    d.advance(&m, &m, t.io);
    try t.expectEqual(.destination, m.reason.?);
    try t.expectEqual(409, m.status.?);
    m = .{ .end = .err };
    m.open(&d, true);
    d.advance(&m, &m, t.io);
    try t.expectEqual(.invalid_body, m.reason.?);
    try t.expectEqual(1, m.returns);
}

test "upload readiness dies with its request and cancellation is final" {
    if (@import("builtin").os.tag == .windows) return;
    var listener: @import("core_io").os_driver.TcpListener = undefined;
    var d: Driver(1) = .{};
    var m: Model = .{ .pause = .{ .readable = 3 }, .wake = true };
    m.open(&d, true);
    d.advance(&m, &m, t.io);
    d.poll(&m, t.io, &listener, 1);
    m.live = false;
    d.advance(&m, &m, t.io);
    try t.expectEqual(.disconnected, m.reason.?);
    m = .{ .pause = .{ .readable = 3 } };
    m.open(&d, true);
    d.advance(&m, &m, t.io);
    m.pause = null;
    d.poll(&m, t.io, &listener, 2);
    d.advance(&m, &m, t.io);
    try t.expectEqual(0, m.grants);
    m.wake = true;
    d.poll(&m, t.io, &listener, 3);
    d.advance(&m, &m, t.io);
    try t.expectEqual(201, m.status.?);
    m = .{ .pause = .{ .until_ns = std.math.maxInt(i64) } };
    m.open(&d, true);
    d.advance(&m, &m, t.io);
    d.slots[0].?.deadline = 1;
    d.advance(&m, &m, t.io);
    try t.expectEqual(.timeout, m.reason.?);
    m = .{ .pending = true };
    m.open(&d, false);
    d.cancelAll(&m, t.io);
    d.cancelAll(&m, t.io);
    try t.expectEqual(.draining, m.reason.?);
    try t.expectEqual(0, m.polls);
}

test "upload pump continues once and yields a long sequence of tiny grants" {
    const Pump = http.HttpPump(1, 2);
    const pump = try t.allocator.create(Pump);
    defer t.allocator.destroy(pump);
    try pump.initInPlace(t.io, .{ .max_body_bytes = 1 });
    defer pump.deinit();
    pump.setApplicationBodyPolicy(struct {
        fn select(method: []const u8, path: []const u8) bool {
            return std.mem.eql(u8, method, "PUT") and std.mem.eql(u8, path, "/x");
        }
    }.select);
    const conn = try pump.openConn(1);
    try t.expect(pump.pollEvent().? == .connected);
    const head = "PUT /x HTTP/1.1\r\nHost: test\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n";
    try t.expectEqual(head.len, try pump.feedRaw(conn, head, 1));
    const ev = pump.pollEvent().?.http_request;
    try t.expect(ev.body_streaming);
    var d: Driver(1) = .{};
    var m: Model = .{ .limit = 10 };
    d.dispatch(pump, &m, t.io, null, ev, &.{}, 0, false);
    var out: [1024]u8 = undefined;
    try t.expectEqualStrings("HTTP/1.1 100 Continue\r\n\r\n", out[0..pump.drainRaw(conn, &out)]);
    const body = "A\r\n0123456789\r\n0\r\n\r\n";
    try t.expectEqual(body.len, try pump.feedRaw(conn, body, 2));
    d.advance(pump, &m, t.io);
    try t.expect(d.runnable and m.used == 8 and m.status == null);
    d.advance(pump, &m, t.io);
    try t.expectEqualStrings("0123456789", m.received[0..m.used]);
    try t.expectEqual(201, m.status.?);
    try t.expect(std.mem.startsWith(u8, out[0..pump.drainRaw(conn, &out)], "HTTP/1.1 201"));
}

test "upload admission and cancellation under fragmented input" {
    var random = std.Random.DefaultPrng.init(0x2b7c);
    var d: Driver(1) = .{};
    for (0..128) |_| {
        var m: Model = .{ .end = .would_block };
        m.open(&d, true);
        var other: Model = .{};
        other.open(&d, true);
        try t.expect(other.interim == 0 and d.active == 1);
        for (0..16) |_| {
            switch (random.random().uintLessThan(u8, 6)) {
                0 => m.live = false,
                1 => m.end = .err,
                2 => m.end = .eof,
                3 => m.pause = .{ .until_ns = 0 },
                else => m.input = "xyz",
            }
            d.advance(&m, &m, t.io);
            m.assertInvariants();
            if (d.active == 0) break;
            m.pause = null;
        }
        d.cancelAll(&m, t.io);
        try t.expect(m.status != null and (m.reason == null) == (m.finishes == 1));
    }
}

test "upload waits for its own HTTP/1 input across unrelated requests and fragmented chunks" {
    const Pump = http.HttpPump(2, 4);
    const pump = try t.allocator.create(Pump);
    defer t.allocator.destroy(pump);
    try pump.initInPlace(t.io, .{});
    defer pump.deinit();
    pump.setApplicationBodyPolicy(struct {
        fn select(method: []const u8, _: []const u8) bool {
            return std.mem.eql(u8, method, "PUT");
        }
    }.select);
    const conn = try pump.openConn(1);
    _ = pump.pollEvent();
    _ = try pump.feedRaw(conn, "PUT / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n", 1);
    const ev = pump.pollEvent().?.http_request;
    var d: Driver(1) = .{};
    var m: Model = .{ .limit = 1 };
    d.dispatch(pump, &m, t.io, null, ev, &.{}, 0, false);
    d.advance(pump, &m, t.io);
    try t.expect(m.offers == 1 and m.returns == 1 and m.used == 0);
    for (0..100) |_| {
        const other = try pump.openConn(2);
        _ = pump.pollEvent();
        _ = try pump.feedRaw(other, "GET / HTTP/1.1\r\nHost: test\r\n\r\n", 2);
        try t.expectEqual(other, pump.pollEvent().?.http_request.conn_id);
        d.advance(pump, &m, t.io);
        _ = try pump.respondStreamWithStatus(other, 0, &.{ .status = 204 });
        pump.closeConn(other);
        _ = pump.pollEvent();
        d.advance(pump, &m, t.io);
        try t.expect(!d.runnable and m.offers == 1);
    }
    for ("1\r\nx\r\n0\r\n\r\n") |byte| {
        _ = try pump.feedRaw(conn, &.{byte}, 3);
        d.advance(pump, &m, t.io);
        const offers = m.offers;
        d.advance(pump, &m, t.io);
        try t.expectEqual(offers, m.offers);
    }
    try t.expectEqualStrings("x", m.received[0..m.used]);
    try t.expectEqual(201, m.status.?);
}

const H2Filter = struct {
    pub const Config = transport.PassThroughFilter.Config;
    pub const Context = transport.PassThroughFilter.Context;
    pub const ConnState = transport.PassThroughFilter.ConnState;
};

test "upload HTTP/2 sibling DATA and partial frame headers leave a blocked stream asleep" {
    if (comptime !@import("build_options").enable_h2) return error.SkipZigTest;
    const Pump = transport.StreamPump(H2Filter, 1, 2);
    const pump = try t.allocator.create(Pump);
    defer t.allocator.destroy(pump);
    try pump.initInPlace(t.io, .{ .enable_h2 = true });
    defer pump.deinit();
    pump.setApplicationBodyPolicy(struct {
        fn select(_: []const u8, _: []const u8) bool {
            return true;
        }
    }.select);
    const conn = try pump.openConn(1);
    _ = pump.pollEvent();
    pump.slots[0].handshake_done = true;
    try t.expect(Pump.h2_ops.initSlotH2(pump, 0, 1));
    const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    const headers = "\x00\x00\x06\x01\x04\x00\x00\x00";
    const post = "\x83\x87\x84\x01\x01x";
    _ = try pump.feedRaw(conn, preface ++ headers ++ "\x01" ++ post, 1);
    const ev = pump.pollEvent().?.http_request;
    var d: Driver(1) = .{};
    var m: Model = .{ .limit = 1 };
    d.dispatch(pump, &m, t.io, null, ev, &.{}, 0, false);
    d.advance(pump, &m, t.io);
    const sibling = "\x00\x28\x00\x00\x01\x00\x00\x00\x03" ++ @as([10240]u8, @splat('y'));
    const partial = "\x00\x00\x01\x00\x00\x00\x00\x00";
    _ = try pump.feedRaw(conn, headers ++ "\x03" ++ post ++ sibling ++ partial, 2);
    try t.expect(pump.slots[0].h2_cb_ctx.early_index != null);
    try t.expectEqual(3, pump.pollEvent().?.http_request.stream_id);
    for (0..100) |_| d.advance(pump, &m, t.io);
    try t.expect(!d.runnable and m.offers == 1 and m.returns == 1);
    _ = try pump.feedRaw(conn, "\x01x", 3);
    d.advance(pump, &m, t.io);
    try t.expectEqualStrings("x", m.received[0..m.used]);
    try t.expect(!d.runnable and m.status == null);
    const end = "\x00\x00\x00\x00\x01\x00\x00\x00\x01";
    try t.expectEqual(end.len, pump.slots[0].filter.feedRaw(end));
    d.advance(pump, &m, t.io);
    try t.expectEqual(2, m.offers);
    try t.expectEqual(201, m.status.?);
}

test "upload network progress cannot wake a sink and oversized grants expose only the requested prefix" {
    var d: Driver(1) = .{};
    var m: Model = .{ .limit = 1, .oversized = true, .end = .would_block };
    m.open(&d, true);
    d.advance(&m, &m, t.io);
    m.input = "x";
    m.pause = .{ .until_ns = std.math.maxInt(i64) };
    d.advance(&m, &m, t.io);
    m.pause = null;
    m.end = .eof;
    for (0..100) |_| d.advance(&m, &m, t.io);
    try t.expect(m.offers == 2 and m.grants == 1 and !d.runnable);
    d.slots[0].?.wait = .{ .until_ns = 0 };
    d.advance(&m, &m, t.io);
    try t.expect(m.used == 1 and m.returns == 2 and m.status == 201);
    m.assertInvariants();
}

test "upload timeout and disconnect retire a network wait without reserving again" {
    for ([_]bool{ false, true }) |timeout| {
        var d: Driver(1) = .{};
        var m: Model = .{ .end = .would_block };
        m.open(&d, true);
        d.advance(&m, &m, t.io);
        if (timeout) d.slots[0].?.deadline = 1 else m.live = false;
        d.advance(&m, &m, t.io);
        try t.expectEqual(if (timeout) upload.AbortReason.timeout else .disconnected, m.reason.?);
        try t.expect(d.active == 0 and m.offers == 1 and m.returns == 1);
    }
}

const Clock = struct {
    ns: i64 = 1,

    fn now(ctx: ?*anyopaque, _: std.Io.Clock) std.Io.Timestamp {
        const clock: *Clock = @ptrCast(@alignCast(ctx.?));
        return .{ .nanoseconds = clock.ns };
    }

    fn io(self: *Clock) std.Io {
        const table = comptime blk: {
            var v = std.Io.failing.vtable.*;
            v.now = now;
            break :blk v;
        };
        return .{ .userdata = self, .vtable = &table };
    }

    fn step(self: *Clock, ns: i64, d: anytype, pump: anytype, m: *Model) void {
        self.ns = ns;
        self.poll(d, pump);
        d.advance(pump, m, self.io());
    }

    fn poll(self: *Clock, d: anytype, pump: anytype) void {
        var listener: @import("core_io").os_driver.TcpListener = undefined;
        listener.server.socket.handle = @import("core_io").poller.invalid_socket;
        listener.generation = 0;
        pump.stopAccepting();
        d.poll(pump, t.io, &listener, self.ns);
    }
};

fn uploadsOnly(method: []const u8, _: []const u8) bool {
    return std.mem.eql(u8, method, "POST");
}

const WaitPhase = enum {
    ingress,
    reserve,
    finish,

    fn model(self: WaitPhase, at: i64) Model {
        return .{
            .limit = 1,
            .pending = self == .finish,
            .finish_at = at,
            .pause = if (self == .reserve) .{ .until_ns = at } else null,
        };
    }

    fn expectCompletion(self: WaitPhase, clock: *Clock, d: *Driver(1), pump: anytype, m: *Model) !void {
        try t.expect(m.status == null and m.offers == 1 and m.polls == 0);
        m.pause = null;
        clock.step(m.finish_at, d, pump, m);
        try t.expectEqual(@as(u16, if (self == .reserve) 201 else 204), m.status.?);
        try t.expect(m.reason == null and m.used == 1 and m.finishes == 1);
    }
};

test "HTTP/1 upload idle applies to input and total includes the partial head and sink waits" {
    const Pump = http.HttpPump(2, 4);
    const pump = try t.allocator.create(Pump);
    defer t.allocator.destroy(pump);
    const ms = std.time.ns_per_ms;
    for ([_]WaitPhase{ .ingress, .reserve, .finish }) |phase| {
        for ([_]i64{ 4000 * ms, 1000 * ms, 0 }) |total| {
            try pump.initInPlace(t.io, .{ .idle_timeout_ns = 1000 * ms, .request_timeout_ns = total });
            defer pump.deinit();
            pump.setApplicationBodyPolicy(uploadsOnly);
            const conn = try pump.openConn(1);
            _ = pump.pollEvent();
            const other = try pump.openConn(1);
            _ = pump.pollEvent();
            _ = try pump.feedRaw(other, "GET /", 1);
            _ = try pump.feedRaw(conn, "POST / HTTP/1.1\r\n", 1);
            var clock: Clock = .{ .ns = 1 + 450 * ms };
            _ = try pump.feedRaw(conn, "Host: test\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\n", clock.ns);
            const ev = pump.pollEvent().?.http_request;
            const at = clock.ns + 1520 * ms;
            var m = phase.model(at);
            var d: Driver(1) = .{};
            d.dispatch(pump, &m, clock.io(), null, ev, &.{}, total, false);
            var out: [512]u8 = undefined;
            try t.expectEqualStrings("HTTP/1.1 100 Continue\r\n\r\n", out[0..pump.drainRaw(conn, &out)]);
            if (phase != .ingress) _ = try pump.feedRaw(conn, "x", clock.ns);
            d.advance(pump, &m, clock.io());
            try t.expect(!d.runnable and d.active == 1);
            const expiry = if (total == 1000 * ms) total + 1 else clock.ns + 1000 * ms;
            clock.step(expiry - 1, &d, pump, &m);
            try t.expect(m.status == null and !d.runnable);
            clock.step(expiry, &d, pump, &m);
            try t.expectEqual(other, pump.pollEvent().?.closed.conn_id);
            if (phase == .ingress or total == 1000 * ms) {
                try t.expectEqual(.timeout, m.reason.?);
                try t.expectEqual(408, m.status.?);
                try t.expect(std.mem.startsWith(u8, out[0..pump.drainRaw(conn, &out)], "HTTP/1.1 408"));
                try t.expect(m.polls == 0 and m.offers == 1);
            } else {
                try phase.expectCompletion(&clock, &d, pump, &m);
            }
            try t.expectEqual(0, d.active);
        }
    }
}

test "HTTP/2 sibling GETs neither renew ingress idle nor wake a parked sink" {
    if (comptime !@import("build_options").enable_h2) return error.SkipZigTest;
    const Pump = transport.StreamPump(H2Filter, 1, 2);
    const pump = try t.allocator.create(Pump);
    defer t.allocator.destroy(pump);
    const ms = std.time.ns_per_ms;
    for ([_]WaitPhase{ .ingress, .reserve, .finish }) |phase| {
        try pump.initInPlace(t.io, .{ .enable_h2 = true, .idle_timeout_ns = 1000 * ms, .request_timeout_ns = 4000 * ms });
        defer pump.deinit();
        pump.setApplicationBodyPolicy(uploadsOnly);
        const conn = try pump.openConn(1);
        _ = pump.pollEvent();
        pump.slots[0].handshake_done = true;
        try t.expect(Pump.h2_ops.initSlotH2(pump, 0, 1));
        const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
        const ack = "\x00\x00\x00\x04\x01\x00\x00\x00\x00";
        const post = "\x00\x00\x06\x01\x04\x00\x00\x00\x01\x83\x87\x84\x01\x01x";
        const data = "\x00\x00\x01\x00\x01\x00\x00\x00\x01x";
        _ = try pump.feedRaw(conn, preface ++ ack ++ post, 1);
        const ev = pump.pollEvent().?.http_request;
        var clock: Clock = .{};
        const at = 1 + 1520 * ms;
        var m = phase.model(at);
        var d: Driver(1) = .{};
        d.dispatch(pump, &m, clock.io(), null, ev, &.{}, 4000 * ms, false);
        if (phase != .ingress) _ = try pump.feedRaw(conn, data, 1);
        d.advance(pump, &m, clock.io());
        if (phase != .ingress) clock.step(1 + 1000 * ms, &d, pump, &m);
        for ([_]u8{ 3, 5 }) |id| {
            var get = "\x00\x00\x06\x01\x05\x00\x00\x00\x03\x82\x87\x84\x01\x01x".*;
            get[8] = id;
            const ns: i64 = if (id == 5) 1200 * ms else if (phase == .ingress) 999 * ms else 1100 * ms;
            _ = try pump.feedRaw(conn, &get, ns);
            const sibling = pump.pollEvent().?.http_request;
            try t.expectEqual(id, sibling.stream_id);
            try t.expect(!sibling.body_streaming);
            try t.expectEqual(204, try pump.respondStreamWithStatus(conn, id, &.{ .status = 204 }));
            clock.step(ns, &d, pump, &m);
            try t.expect(!d.runnable and m.offers == 1 and m.polls == 0);
            if (id == 3 and phase == .ingress) {
                try t.expect(m.status == null);
                clock.step(1 + 1000 * ms, &d, pump, &m);
            }
        }
        if (phase == .ingress) {
            try t.expectEqual(.timeout, m.reason.?);
            try t.expectEqual(408, m.status.?);
        } else {
            try phase.expectCompletion(&clock, &d, pump, &m);
        }
        try t.expectEqual(0, d.active);
    }
}

test "only body progress renews a blocked upload's idle deadline" {
    var d: Driver(1) = .{};
    var m: Model = .{ .end = .would_block, .cfg = .{ .idle_timeout_ns = 100 } };
    var clock: Clock = .{};
    m.open(&d, true);
    d.advance(&m, &m, clock.io());
    clock.ns = 100;
    m.input = "x";
    d.advance(&m, &m, clock.io());
    clock.ns = 199;
    d.advance(&m, &m, clock.io());
    try t.expect(m.used == 1 and m.status == null and m.offers == 3);
    clock.ns = 200;
    d.advance(&m, &m, clock.io());
    try t.expectEqual(.timeout, m.reason.?);
    try t.expect(m.status == 408 and m.offers == 3 and d.active == 0);
}

test "upload terminal stream and file bodies become a bare 500 released before abort" {
    const Site = enum { open, reserve, failed, done, poll };
    const Link = enum { live, lost, broken };
    for (std.enums.values(Site)) |site| for (std.enums.values(Link)) |link| for ([_]bool{ false, true }) |stream| {
        var d: Driver(1) = .{};
        var m: Model = .{
            .refuse = site == .open,
            .deny = site == .reserve,
            .fail = site == .failed,
            .pending = site == .poll,
            .drop = link == .lost,
            .delivery_error = link == .broken,
        };
        const status: u16 = if (site == .reserve or site == .failed) 507 else 200;
        m.terminal = .{ .status = status, .body = if (stream) m.streamBody() else .{ .file_region = .{ .fd = undefined, .offset = 0, .len = 1 } } };
        m.open(&d, site == .reserve);
        d.advance(&m, &m, t.io);
        try t.expectEqual(0, d.active);
        try t.expectEqual(@intFromBool(stream), m.releases);
        try t.expectEqual(@as(?u16, if (link == .lost) null else 500), m.sent);
        try t.expectEqual(link == .live, m.live);
        if (site == .open) {
            try t.expect(m.status == null and m.reason == null and m.finishes == 0);
        } else {
            try t.expectEqual(@as(u16, if (link == .lost) 499 else 500), m.status.?);
            const reason: ?upload.AbortReason = if (site == .reserve or site == .failed) .destination else null;
            try t.expectEqual(reason, m.reason);
        }
    };
}

test "upload terminal slices stay within the inline limits and bodyless replies pass" {
    const Case = struct { stream_id: i32 = 0, status: u16 = 201, len: usize, pad: usize = 0, sent: u16 };
    const head_bytes = transport.h1_resp_head_bytes;
    var storage: [head_bytes]u8 = @splat('b');
    var pad: [head_bytes]u8 = @splat('p');
    const fit = blk: {
        var probe: http.Response = .{ .status = 201, .body = .{ .slice = storage[0..8000] } };
        _ = probe.addHeader("x-pad", pad[0..5000]);
        var buf: [head_bytes]u8 = undefined;
        break :blk head_bytes - (try @import("stream_pump_wire.zig").formatResponseHead(&probe, &buf)).len;
    };
    try t.expect(fit < 8192);
    const cases = [_]Case{
        .{ .status = 204, .len = 0, .sent = 204 },
        .{ .status = 304, .len = 0, .sent = 304 },
        .{ .len = 8192, .sent = 201 },
        .{ .len = 8193, .sent = 500 },
        .{ .len = fit, .pad = 5000, .sent = 201 },
        .{ .len = fit + 1, .pad = 5000, .sent = 500 },
        .{ .stream_id = 1, .len = transport.h2_resp_buf_bytes, .sent = 201 },
        .{ .stream_id = 1, .len = transport.h2_resp_buf_bytes + 1, .sent = 500 },
    };
    for (cases) |case| {
        for ([_]bool{ false, true }) |fail| {
            var d: Driver(1) = .{};
            var m: Model = .{ .stream_id = case.stream_id, .fail = fail };
            var resp: http.Response = .{ .status = case.status, .body = if (case.len == 0) .empty else .{ .slice = storage[0..case.len] } };
            if (case.pad > 0) _ = resp.addHeader("x-pad", pad[0..case.pad]);
            m.terminal = resp;
            m.open(&d, false);
            try t.expectEqual(case.sent, m.sent.?);
            try t.expectEqual(case.sent, m.status.?);
            try t.expectEqual(@as(?upload.AbortReason, if (fail) .destination else null), m.reason);
        }
    }
}

test "upload HTTP/1 terminal slice at the inline limit is copied before the sink reuses it" {
    const Pump = http.HttpPump(1, 2);
    const pump = try t.allocator.create(Pump);
    defer t.allocator.destroy(pump);
    for ([_]usize{ 8192, 8193 }) |len| {
        try pump.initInPlace(t.io, .{});
        defer pump.deinit();
        pump.setApplicationBodyPolicy(uploadsOnly);
        const conn = try pump.openConn(1);
        _ = pump.pollEvent();
        _ = try pump.feedRaw(conn, "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 1\r\n\r\nx", 1);
        const ev = pump.pollEvent().?.http_request;
        var storage: [8193]u8 = @splat('b');
        var d: Driver(1) = .{};
        var m: Model = .{ .limit = 1, .terminal = .{ .status = 201, .body = .{ .slice = storage[0..len] } } };
        d.dispatch(pump, &m, t.io, null, ev, &.{}, 0, false);
        d.advance(pump, &m, t.io);
        try t.expectEqual(0, d.active);
        @memset(&storage, 0);
        var out: [transport.h1_resp_head_bytes]u8 = undefined;
        var n: usize = 0;
        while (true) {
            const got = pump.drainRaw(conn, out[n..]);
            if (got == 0) break;
            n += got;
        }
        if (len == 8192) {
            try t.expectEqual(201, m.status.?);
            try t.expect(std.mem.startsWith(u8, out[0..n], "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201"));
            try t.expect(std.mem.endsWith(u8, out[0..n], "\r\n\r\n" ++ @as([8192]u8, @splat('b'))));
        } else {
            try t.expectEqual(500, m.status.?);
            try t.expect(std.mem.startsWith(u8, out[0..n], "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 500"));
        }
    }
}

test "upload scratch is cleared after a rejection that borrowed it" {
    for ([_]bool{ false, true }) |body| {
        var d: Driver(1) = .{};
        var m: Model = .{ .refuse = true };
        m.open(&d, body);
        try t.expectEqual(403, m.sent.?);
        try t.expect(std.mem.allEqual(u8, &m.scratch, 0));
        m = .{ .buffered = true };
        m.scratch = @splat('s');
        m.open(&d, body);
        try t.expectEqual(@intFromBool(!body), m.dispatched);
        try t.expectEqual(@as(?u16, if (body) 500 else null), m.sent);
        if (body) try t.expect(std.mem.allEqual(u8, &m.scratch, 0));
    }
}

test "upload oversized grants receive only the requested prefix and return to the sink" {
    var d: Driver(1) = .{};
    var m: Model = .{ .limit = 3, .oversized = true, .input = "ab", .end = .would_block };
    @memset(&m.received, '.');
    m.open(&d, true);
    d.advance(&m, &m, t.io);
    try t.expect(m.offers == 2 and m.returns == 2 and m.used == 2 and m.status == null);
    try t.expect(std.mem.allEqual(u8, m.received[2..], 'z'));
    m.input = "c";
    m.end = .eof;
    d.advance(&m, &m, t.io);
    try t.expect(m.asked == 1 and m.granted == 62 and m.returns == 3);
    try t.expectEqualStrings("abc", m.received[0..m.used]);
    try t.expect(std.mem.allEqual(u8, m.received[3..], 'z'));
    try t.expectEqual(201, m.status.?);
}

fn checkOpenRejection(body: []const u8, expected: u16) !void {
    const Refusal = struct {
        body: []const u8,

        fn open(ctx: *const http.RequestContext) upload.OpenResult {
            return .{ .reject = .{ .status = 409, .body = .{ .slice = ctx.appState(@This()).?.body } } };
        }
    };
    const Server = http.Server(.{ .routes = &.{
        http.streamRoute(.{ .method = .POST, .path = "/", .max_body_bytes = 1, .open = Refusal.open }),
    } });
    var app: Server = .{};
    var refusal: Refusal = .{ .body = body };
    const pump = try t.allocator.create(http.HttpPump(2, 4));
    defer t.allocator.destroy(pump);
    try pump.initInPlace(t.io, .{});
    defer pump.deinit();
    pump.setApplicationBodyPolicy(Server.wantsStream);
    const conn = try pump.openConn(10);
    _ = pump.pollEvent();
    _ = try pump.feedRaw(conn, "POST / HTTP/1.1\r\nHost: s\r\nContent-Length: 1\r\nExpect: 100-continue\r\n" ++
        "traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n\r\n", 10);
    const ev = pump.pollEvent().?.http_request;
    var clock: Clock = .{ .ns = 75 };
    var d: Driver(1) = .{};
    d.dispatch(pump, &app, clock.io(), &refusal, ev, &.{}, 0, false);
    var out: [512]u8 = undefined;
    const wire = out[0..pump.drainRaw(conn, &out)];
    try t.expect(std.mem.startsWith(u8, wire, "HTTP/1.1 "));
    try t.expectEqual(expected, try std.fmt.parseInt(u16, wire[9..12], 10));
    try t.expectEqual(1, app.spans.len());
    const span = app.spans.pop().?;
    try t.expectEqual(expected, span.status_code);
    try t.expectEqual(10, span.start_ns);
    try t.expectEqual(65, span.duration_ns);
    try t.expectEqual(0xb7, span.span_id[7]);
}

test "HTTP/1 upload open rejection spans include time before dispatch" {
    try checkOpenRejection("exists", 409);
}

test "HTTP/1 upload open rejection spans reflect the non-inline body fallback" {
    try checkOpenRejection(&@as([8193]u8, @splat('x')), 500);
}

test "traced upload refusals record transport failure or disconnect" {
    for ([_]bool{ false, true }) |drop| {
        var d: Driver(1) = .{};
        var m: Model = .{
            .refuse = true,
            .trace = .{ .trace_id = @splat(1), .span_id = @splat(2), .flags = 1 },
            .drop = drop,
            .delivery_error = true,
        };
        m.open(&d, true);
        try t.expectEqual(@as(?u16, if (drop) null else 403), m.sent);
        try t.expectEqual(@as(u16, if (drop) 499 else 500), m.status.?);
        try t.expect(!m.live and m.interim == 0 and d.active == 0);
    }
}

test "upload drain retains only HTTP/1 requests already partial at cutoff" {
    const Pump = http.HttpPump(3, 6);
    const pump = try t.allocator.create(Pump);
    defer t.allocator.destroy(pump);
    try pump.initInPlace(t.io, .{});
    defer pump.deinit();
    pump.setApplicationBodyPolicy(uploadsOnly);
    var clock: Clock = .{};
    const post = try pump.openConn(clock.ns);
    const partial = try pump.openConn(clock.ns);
    const idle = try pump.openConn(clock.ns);
    for (0..3) |_| try t.expect(pump.pollEvent().? == .connected);
    _ = try pump.feedRaw(post, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\n", clock.ns);
    var d: Driver(1) = .{};
    var m: Model = .{ .limit = 1 };
    d.dispatch(pump, &m, clock.io(), null, pump.pollEvent().?.http_request, &.{}, 0, false);
    try t.expectEqual(1, d.active);
    const head = "GET / HTTP/1.1\r\nHost: x\r\n";
    _ = try pump.feedRaw(partial, head, clock.ns);
    clock.ns = 2;
    d.drain_deadline_ns = 4;
    pump.beginUploadDrain();
    try t.expectError(error.UnknownConn, pump.feedRaw(idle, head, clock.ns));
    clock.ns = 3;
    _ = try pump.feedRaw(partial, "\r\n", clock.ns);
    try t.expect(pump.pollEvent().? == .closed);
    const retained = pump.pollEvent().?.http_request;
    try t.expectEqual(partial, retained.conn_id);
    try t.expect(d.retainedBuffered(pump, Gate, clock.io(), retained));
    _ = try pump.feedRaw(post, "x", clock.ns);
    d.advance(pump, &m, clock.io());
    try t.expect(m.status == 201 and m.used == 1 and d.active == 0);
    clock.ns = 4;
    try t.expect(!d.retainedBuffered(pump, Gate, clock.io(), retained));
}

test "HTTP/1 late wake respects drain grace with buffered input and pending finish" {
    const Pump = http.HttpPump(1, 4);
    const pump = try t.allocator.create(Pump);
    defer t.allocator.destroy(pump);
    const ms = std.time.ns_per_ms;
    for ([_]WaitPhase{ .reserve, .finish }) |phase| {
        for ([_]i64{ 899, 900, 1202 }) |wake_ms| {
            try pump.initInPlace(t.io, .{});
            defer pump.deinit();
            pump.setApplicationBodyPolicy(uploadsOnly);
            var clock: Clock = .{};
            const conn = try pump.openConn(clock.ns);
            _ = pump.pollEvent();
            _ = try pump.feedRaw(conn, "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 1\r\n\r\n", clock.ns);
            const ev = pump.pollEvent().?.http_request;
            var m = phase.model(clock.ns + 800 * ms);
            var d: Driver(1) = .{};
            d.dispatch(pump, &m, clock.io(), null, ev, &.{}, 0, false);
            _ = try pump.feedRaw(conn, "x", clock.ns);
            d.advance(pump, &m, clock.io());
            try t.expect(d.active == 1 and !d.runnable and m.offers == 1);
            d.drain_deadline_ns = clock.ns + 900 * ms;
            const wake = clock.ns + wake_ms * ms;
            clock.ns = m.finish_at - ms;
            clock.poll(&d, pump);
            clock.ns = wake;
            m.pause = null;
            d.advance(pump, &m, clock.io());
            try t.expectEqual(0, d.active);
            if (wake_ms < 900) {
                try t.expect(m.reason == null and m.used == 1 and m.finishes == 1);
                try t.expectEqual(@intFromBool(phase == .finish), m.polls);
            } else {
                try t.expectEqual(@as(?upload.AbortReason, .draining), m.reason);
                try t.expect(m.offers == 1 and m.polls == 0);
                try t.expectEqual(@intFromBool(phase == .finish), m.used);
                try t.expectEqual(m.used, m.finishes);
            }
        }
    }
}

test "upload returns a grant unused when reserve reaches the drain deadline" {
    var clock: Clock = .{};
    var d: Driver(1) = .{};
    var m: Model = .{ .input = "x", .advance_on_grant = &clock };
    m.openAt(&d, clock.io(), true, 0, false);
    d.drain_deadline_ns = clock.ns + 1;
    d.advance(&m, &m, clock.io());
    try t.expectEqual(@as(?upload.AbortReason, .draining), m.reason);
    try t.expect(m.returns == 1 and m.used == 0 and m.finishes == 0);
    try t.expectEqualStrings("x", m.input);
}

test "upload earlier request and ingress timeouts survive a wake past grace" {
    for ([_]i64{ 0, 5, 15 }) |total| {
        var clock: Clock = .{};
        var d: Driver(1) = .{};
        var m: Model = .{ .end = .would_block };
        m.cfg.idle_timeout_ns = if (total == 0) 5 else 30;
        m.openAt(&d, clock.io(), true, total, false);
        d.advance(&m, &m, clock.io());
        d.drain_deadline_ns = 11;
        clock.ns = 25;
        d.advance(&m, &m, clock.io());
        try t.expectEqual(if (total == 15) upload.AbortReason.draining else .timeout, m.reason.?);
    }
}

test "upload completion crossing grace is final and stops the next ready sink" {
    const Pump = http.HttpPump(2, 4);
    const pump = try t.allocator.create(Pump);
    defer t.allocator.destroy(pump);
    try pump.initInPlace(t.io, .{});
    defer pump.deinit();
    pump.setApplicationBodyPolicy(uploadsOnly);
    var clock: Clock = .{};
    var d: Driver(2) = .{};
    var first: Model = .{ .advance_on_finish = &clock };
    var second: Model = .{};
    for ([_]*Model{ &first, &second }) |m| {
        const conn = try pump.openConn(clock.ns);
        _ = pump.pollEvent();
        _ = try pump.feedRaw(conn, "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 1\r\n\r\n", clock.ns);
        const ev = pump.pollEvent().?.http_request;
        d.dispatch(pump, m, clock.io(), null, ev, &.{}, 0, false);
        _ = try pump.feedRaw(conn, "x", clock.ns);
    }
    var records = struct {
        count: usize = 0,
        pub fn recordUpload(self: *@This(), _: ?@import("telemetry").TraceContext, _: i64, _: i64, _: u16) void {
            self.count += 1;
        }
    }{};
    d.drain_deadline_ns = clock.ns + 1;
    d.advance(pump, &records, clock.io());
    d.cancelAll(&records, clock.io());
    try t.expectEqual(2, records.count);
    try t.expect(first.finishes == 1 and first.reason == null);
    try t.expect(second.offers == 0 and second.reason == .draining);
}

test "expired drain skips admission for queued requests" {
    var clock: Clock = .{};
    var d: Driver(1) = .{ .drain_deadline_ns = clock.ns };
    var m: Model = .{};
    m.openAt(&d, clock.io(), true, 0, true);
    try t.expect(m.sent == null and m.interim == 0 and d.active == 0);
}

fn reserveThree(ctx: *anyopaque, max: usize) upload.Reservation {
    const m = Model.get(ctx);
    if (m.used == 3) return .{ .failed = .{ .status = 507 } };
    return Model.reserve(ctx, max);
}

fn exactHttp1(body: []const u8, tail: []const u8) !void {
    const Pump = http.HttpPump(1, 2);
    const pump = try t.allocator.create(Pump);
    defer t.allocator.destroy(pump);
    try pump.initInPlace(t.io, .{});
    defer pump.deinit();
    pump.setApplicationBodyPolicy(uploadsOnly);
    const conn = try pump.openConn(1);
    _ = pump.pollEvent();
    _ = try pump.feedRaw(conn, body, 1);
    var d: Driver(1) = .{};
    var m: Model = .{ .limit = 1024 * 1024 };
    d.dispatch(pump, &m, t.io, null, pump.pollEvent().?.http_request, &.{}, 0, false);
    d.slots[0].?.sink.reserve = reserveThree;
    d.advance(pump, &m, t.io);
    for (tail) |byte| {
        try t.expect(m.status == null and !d.runnable);
        _ = try pump.feedRaw(conn, &.{byte}, 2);
        d.advance(pump, &m, t.io);
    }
    try t.expectEqual(1, m.finishes);
    try t.expectEqualStrings("abc", m.received[0..m.used]);
    try t.expectEqual(201, m.status.?);
}

const postHead = "POST / HTTP/1.1\r\nHost: test\r\n";
const threeChunk = postHead ++ "Transfer-Encoding: chunked\r\n\r\n3\r\nabc";

test "fixed upload finishes with exactly enough sink space" {
    try exactHttp1(postHead ++ "Content-Length: 3\r\n\r\nabc", "");
}

test "chunked upload finishes with exactly enough sink space" {
    try exactHttp1(threeChunk ++ "\r\n0\r\n\r\n", "");
}

test "split chunk terminator and trailers need no sink space" {
    try exactHttp1(threeChunk, "\r\n0\r\nX-End: yes\r\n\r\n");
}

const ChunkGrantCase = struct {
    first: []const u8,
    tail: []const u8 = "",
    one_byte: bool = false,
    limit: u64 = 64,
    sizes: []const usize,
    payload: []const u8 = "abc",
    status: u16 = 400,
};

fn checkChunkGrants(case: ChunkGrantCase) !void {
    const pump = try t.allocator.create(http.HttpPump(1, 2));
    defer t.allocator.destroy(pump);
    try pump.initInPlace(t.io, .{});
    defer pump.deinit();
    pump.setApplicationBodyPolicy(uploadsOnly);
    const conn = try pump.openConn(1);
    _ = pump.pollEvent();
    _ = try pump.feedRaw(conn, postHead ++ "Transfer-Encoding: chunked\r\n\r\n", 1);
    const ev = pump.pollEvent().?.http_request;
    try t.expect(ev.body_streaming);
    var d: Driver(1) = .{};
    var log: GrantLog = .{};
    var m: Model = .{ .limit = case.limit, .oversized = !case.one_byte, .received = @splat('z'), .grant_log = &log };
    var clock: Clock = .{};
    d.dispatch(pump, &m, clock.io(), null, ev, &.{}, 0, false);
    try t.expectEqual(case.first.len, try pump.feedRaw(conn, case.first, clock.ns));
    d.advance(pump, &m, clock.io());
    if (case.tail.len != 0) {
        try t.expect(d.active == 1 and m.status == null and m.grants == m.returns);
        clock.ns += 1;
        try t.expectEqual(case.tail.len, try pump.feedRaw(conn, case.tail, clock.ns));
        d.advance(pump, &m, clock.io());
    }
    try t.expectEqual(0, d.active);
    try t.expectEqual(case.sizes.len, m.grants);
    try t.expectEqual(m.grants, m.returns);
    try t.expectEqualSlices(usize, case.sizes, log.sizes[0..m.returns]);
    try t.expectEqualStrings(case.payload, log.bytes[0..m.used]);
    try t.expect(std.mem.allEqual(u8, log.bytes[m.used..], 'z'));
    try t.expectEqual(case.status, m.status.?);
    const reason: ?upload.AbortReason = switch (case.status) {
        400 => .invalid_body,
        413 => .too_large,
        201 => null,
        else => unreachable,
    };
    try t.expectEqual(reason, m.reason);
    try t.expectEqual(@intFromBool(reason != null), log.aborts);
    try t.expectEqual(@intFromBool(reason == null), m.finishes);
}

test "HTTP/1 upload returns every written byte before aborting malformed chunk framing" {
    try checkChunkGrants(.{ .first = "3\r\nabc!", .one_byte = true, .sizes = &.{ 1, 1, 1 } });
    try checkChunkGrants(.{ .first = "3\r\nabc!", .limit = 3, .sizes = &.{3} });
    try checkChunkGrants(.{ .first = "3\r\na", .tail = "bc\r!", .sizes = &.{ 1, 2 } });
    try checkChunkGrants(.{ .first = "1\r\na\r\n2\r\nbc\r\nG\r\n", .sizes = &.{3} });
    try checkChunkGrants(.{ .first = "3\r\nabc\r\n0\r\nBad Trailer: x\r\n\r\n", .sizes = &.{3} });
    try checkChunkGrants(.{ .first = "3\r\nabc\r\n0\r\nX: y\r", .tail = "!", .sizes = &.{3} });
    try checkChunkGrants(.{ .first = "G\r\n", .sizes = &.{}, .payload = "" });
    try checkChunkGrants(.{ .first = "", .tail = "G\r\n", .sizes = &.{0}, .payload = "" });
}

test "HTTP/1 upload batches valid chunks in a grant and probes beyond the limit separately" {
    try checkChunkGrants(.{ .first = "1\r\na\r\n2\r\nbc\r\n0\r\nX: y\r\n\r\n", .limit = 3, .sizes = &.{3}, .status = 201 });
    try checkChunkGrants(.{ .first = "2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n", .limit = 3, .sizes = &.{3}, .status = 413 });
}

const EndPump = transport.StreamPump(H2Filter, 1, 4);
const postThree = "\x00\x00\x0a\x01\x04\x00\x00\x00\x01\x83\x87\x84\x01\x01x\x0f\x0d\x013";
const postUnknown = "\x00\x00\x06\x01\x04\x00\x00\x00\x01\x83\x87\x84\x01\x01x";
const threeData = "\x00\x00\x03\x00\x00\x00\x00\x00\x01abc";
const finalData = "\x00\x00\x03\x00\x01\x00\x00\x00\x01abc";
const emptyEnd = "\x00\x00\x00\x00\x01\x00\x00\x00\x01";

fn openEndPump(pump: *EndPump, frames: []const u8) !u32 {
    try pump.initInPlace(t.io, .{ .enable_h2 = true, .request_timeout_ns = 0 });
    errdefer pump.deinit();
    pump.setApplicationBodyPolicy(uploadsOnly);
    const conn = try pump.openConn(1);
    _ = pump.pollEvent();
    pump.slots[0].handshake_done = true;
    try t.expect(EndPump.h2_ops.initSlotH2(pump, 0, 1));
    const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    _ = try pump.feedRaw(conn, preface, 1);
    try t.expectEqual(frames.len, try pump.feedRaw(conn, frames, 1));
    return conn;
}

fn exactHttp2(data: []const u8, tail: []const u8) !void {
    if (comptime !@import("build_options").enable_h2) return error.SkipZigTest;
    const pump = try t.allocator.create(EndPump);
    defer t.allocator.destroy(pump);
    const conn = try openEndPump(pump, postThree);
    defer pump.deinit();
    const ev = pump.pollEvent().?.http_request;
    try t.expectEqual(3, ev.content_length.?);
    var d: Driver(1) = .{};
    var m: Model = .{ .limit = 1024 * 1024 };
    d.dispatch(pump, &m, t.io, null, ev, &.{}, 0, false);
    d.slots[0].?.sink.reserve = reserveThree;
    _ = try pump.feedRaw(conn, data, 1);
    d.advance(pump, &m, t.io);
    if (tail.len != 0) {
        try t.expect(m.status == null and !d.runnable);
        try t.expectEqual(tail.len, pump.slots[0].filter.feedRaw(tail));
        d.advance(pump, &m, t.io);
    }
    try t.expectEqual(1, m.finishes);
    try t.expectEqualStrings("abc", m.received[0..m.used]);
    try t.expectEqual(201, m.status.?);
}

test "HTTP/2 final DATA needs no spare grant" {
    try exactHttp2(finalData, "");
}

test "HTTP/2 declared length waits for delayed empty END_STREAM without a grant" {
    try exactHttp2(threeData, emptyEnd);
}

test "HTTP/2 trailing headers finish an exact fit" {
    try exactHttp2(threeData, "\x00\x00\x05\x01\x05\x00\x00\x00\x01\x00\x01x\x01y");
}

test "HTTP/2 empty END_STREAM supersedes a reservation wait" {
    if (comptime !@import("build_options").enable_h2) return error.SkipZigTest;
    const pump = try t.allocator.create(EndPump);
    defer t.allocator.destroy(pump);
    const conn = try openEndPump(pump, postUnknown);
    defer pump.deinit();
    var d: Driver(1) = .{};
    var m: Model = .{ .pause = .{ .until_ns = std.math.maxInt(i64) } };
    d.dispatch(pump, &m, t.io, null, pump.pollEvent().?.http_request, &.{}, 0, false);
    d.advance(pump, &m, t.io);
    try t.expectEqual(1, m.offers);
    _ = try pump.feedRaw(conn, emptyEnd, 2);
    d.advance(pump, &m, t.io);
    try t.expect(m.offers == 1 and m.grants == 0 and m.finishes == 1);
}

test "HTTP/2 sender EOF retires only incomplete uploads while sinks wait" {
    if (comptime !@import("build_options").enable_h2) return error.SkipZigTest;
    const pump = try t.allocator.create(EndPump);
    defer t.allocator.destroy(pump);
    const sibling = "\x00\x00\x06\x01\x04\x00\x00\x00\x03\x83\x87\x84\x01\x01x\x00\x00\x01\x00\x01\x00\x00\x00\x03x";
    _ = try openEndPump(pump, postUnknown ++ threeData ++ sibling);
    defer pump.deinit();
    var d: Driver(1) = .{};
    var m: Model = .{ .pause = .{ .until_ns = std.math.maxInt(i64) } };
    var other: Driver(1) = .{};
    var done: Model = .{ .pending = true, .finish_at = 5 };
    var clock: Clock = .{};
    d.dispatch(pump, &m, clock.io(), null, pump.pollEvent().?.http_request, &.{}, 0, false);
    other.dispatch(pump, &done, clock.io(), null, pump.pollEvent().?.http_request, &.{}, 0, false);
    d.advance(pump, &m, clock.io());
    other.advance(pump, &done, clock.io());
    try t.expect(done.finishes == 1 and m.offers == 1 and m.used == 0);
    pump.slots[0].peer_read_eof = true;
    clock.step(2, &d, pump, &m);
    d.advance(pump, &m, clock.io());
    try t.expect(d.active == 0 and m.reason == .invalid_body and m.status == 400);
    try t.expect(m.offers == 1 and m.grants == 0 and m.finishes == 0);
    clock.step(5, &other, pump, &done);
    try t.expect(done.reason == null and done.status == 204 and done.polls == 1);
}

test "HTTP/2 sender EOF preserves buffered END_STREAM and ungranted DATA" {
    if (comptime !@import("build_options").enable_h2) return error.SkipZigTest;
    const pump = try t.allocator.create(EndPump);
    defer t.allocator.destroy(pump);
    const conn = try openEndPump(pump, postThree ++ threeData);
    defer pump.deinit();
    var d: Driver(1) = .{};
    var m: Model = .{ .pause = .{ .until_ns = 5 } };
    var clock: Clock = .{};
    d.dispatch(pump, &m, clock.io(), null, pump.pollEvent().?.http_request, &.{}, 0, false);
    d.advance(pump, &m, clock.io());
    try t.expectEqual(emptyEnd.len, pump.slots[0].filter.feedRaw(emptyEnd));
    pump.slots[0].peer_read_eof = true;
    d.advance(pump, &m, clock.io());
    const stream = pump.slots[0].findH2Stream(1).?;
    try t.expect(stream.body_eof and !stream.body_started and stream.body_len == 3);
    try t.expect(m.offers == 1 and m.used == 0 and m.status == null);
    try t.expectEqual(transport.RequestBodyRead.would_block, pump.readRequestBody(conn, 1, &.{}));
    m.pause = null;
    clock.step(5, &d, pump, &m);
    try t.expectEqualStrings("abc", m.received[0..m.used]);
    try t.expect(m.reason == null and m.status == 201);
}

test "HTTP/1 parked reservation permits only chunk framing" {
    const Pump = http.HttpPump(1, 2);
    const pump = try t.allocator.create(Pump);
    defer t.allocator.destroy(pump);
    for ([_]bool{ false, true }) |payload| {
        try pump.initInPlace(t.io, .{});
        defer pump.deinit();
        pump.setApplicationBodyPolicy(uploadsOnly);
        const conn = try pump.openConn(1);
        _ = pump.pollEvent();
        _ = try pump.feedRaw(conn, postHead ++ "Transfer-Encoding: chunked\r\n\r\n", 1);
        var d: Driver(1) = .{};
        var m: Model = .{ .pause = .{ .until_ns = 5 } };
        var clock: Clock = .{};
        d.dispatch(pump, &m, clock.io(), null, pump.pollEvent().?.http_request, &.{}, 0, false);
        d.advance(pump, &m, clock.io());
        if (payload) _ = try pump.feedRaw(conn, "1\r\nx\r\n", 2);
        _ = try pump.feedRaw(conn, "0\r\n\r\n", 2);
        try t.expectEqual(transport.RequestBodyRead.would_block, pump.readRequestBody(conn, 0, &.{}));
        try t.expect(!pump.slots[0].req_body_started);
        d.advance(pump, &m, clock.io());
        try t.expect(m.offers == 1 and m.grants == 0);
        if (payload) {
            try t.expect(m.status == null and !d.runnable);
            m.pause = null;
            clock.step(5, &d, pump, &m);
            try t.expectEqualStrings("x", m.received[0..m.used]);
        }
        try t.expect(m.reason == null and m.status == 201);
    }
}

fn partialChunkWake(first: upload.Wait, total: i64) !void {
    const pump = try t.allocator.create(http.HttpPump(1, 2));
    defer t.allocator.destroy(pump);
    try pump.initInPlace(t.io, .{ .idle_timeout_ns = 10, .request_timeout_ns = total });
    defer pump.deinit();
    pump.setApplicationBodyPolicy(uploadsOnly);
    const conn = try pump.openConn(1);
    _ = pump.pollEvent();
    _ = try pump.feedRaw(conn, postHead ++ "Transfer-Encoding: chunked\r\n\r\n", 1);
    var d: Driver(1) = .{};
    var m: Model = .{ .pause = first, .limit = 1 };
    var clock: Clock = .{};
    d.dispatch(pump, &m, clock.io(), null, pump.pollEvent().?.http_request, &.{}, total, false);
    d.advance(pump, &m, clock.io());
    _ = try pump.feedRaw(conn, "1", 3);
    clock.ns = 3;
    d.advance(pump, &m, clock.io());
    try t.expect(m.offers == 1 and m.grants == 0 and !d.runnable);

    m.pause = .{ .until_ns = 25 };
    clock.ns = 5;
    if (first == .readable) {
        var listener: @import("core_io").os_driver.TcpListener = undefined;
        m.wake = true;
        d.poll(&m, t.io, &listener, clock.ns);
    }
    d.advance(pump, &m, clock.io());
    const offers_at_wake = m.offers;
    clock.step(15, &d, pump, &m);
    try t.expectEqual(null, m.status);
    try t.expectEqual(2, offers_at_wake);
    try t.expect(m.offers == 2 and m.grants == 0 and !d.runnable);
    if (total != 0) {
        clock.step(1 + total, &d, pump, &m);
        try t.expectEqual(.timeout, m.reason.?);
        try t.expectEqual(408, m.status.?);
        try t.expect(m.offers == 2 and m.finishes == 0);
        return;
    }

    m.pause = null;
    clock.step(25, &d, pump, &m);
    try t.expect(m.grants == 1 and m.returns == 1 and m.used == 0);
    clock.step(34, &d, pump, &m);
    try t.expect(m.offers == 3 and !d.runnable);
    _ = try pump.feedRaw(conn, "\r\nx\r\n0\r\n\r\n", clock.ns);
    d.advance(pump, &m, clock.io());
    try t.expectEqualStrings("x", m.received[0..m.used]);
    try t.expect(m.grants == 2 and m.returns == 2 and m.finishes == 1);
    try t.expect(m.status == 201 and m.reason == null and d.active == 0);
}

test "HTTP/1 partial chunk size preserves sink wakes and pauses only ingress idle" {
    try partialChunkWake(.{ .until_ns = 5 }, 0);
    try partialChunkWake(.{ .until_ns = 5 }, 20);
    if (@import("builtin").os.tag != .windows) try partialChunkWake(.{ .readable = 3 }, 0);
}

fn pauseAfterByte(ctx: *anyopaque, max: usize) upload.Reservation {
    const m = Model.get(ctx);
    if (m.used == 1) m.pause = .{ .until_ns = 5 };
    return Model.reserve(ctx, max);
}

fn parkedHttp1Eof(chunked: bool, body: []const u8, tail: []const u8, partial: bool, complete: bool) !void {
    const pump = try t.allocator.create(http.HttpPump(1, 2));
    defer t.allocator.destroy(pump);
    try pump.initInPlace(t.io, .{});
    defer pump.deinit();
    pump.setApplicationBodyPolicy(uploadsOnly);
    const conn = try pump.openConn(1);
    _ = pump.pollEvent();
    const head = postHead ++ "Expect: 100-continue\r\n";
    _ = try pump.feedRaw(conn, if (chunked) head ++ "Transfer-Encoding: chunked\r\n\r\n" else head ++ "Content-Length: 3\r\n\r\n", 1);
    var d: Driver(1) = .{};
    var clock: Clock = .{};
    var m: Model = .{ .pending = true, .finish_at = 8 };
    d.dispatch(pump, &m, clock.io(), null, pump.pollEvent().?.http_request, &.{}, 0, false);
    if (partial) {
        d.slots[0].?.sink.reserve = pauseAfterByte;
    } else {
        m.pause = .{ .until_ns = 5 };
        d.advance(pump, &m, clock.io());
    }
    if (body.len != 0) try t.expectEqual(body.len, try pump.feedRaw(conn, body, 2));
    d.advance(pump, &m, clock.io());
    const accepted: usize = @intFromBool(partial);
    try t.expect(m.used == accepted and m.offers == accepted + 1 and m.status == null);
    const slot = &pump.slots[0];
    if (tail.len != 0) try t.expectEqual(tail.len, slot.filter.feedRaw(tail));
    slot.peer_read_eof = true;
    d.advance(pump, &m, clock.io());
    try t.expect(!d.runnable and m.offers == accepted + 1 and m.grants == accepted);
    if (!complete) {
        try t.expect(m.reason == .invalid_body);
        try t.expect(m.status == 400 and d.active == 0 and m.finishes == 0);
        clock.step(9, &d, pump, &m);
        try t.expectEqual(accepted + 1, m.offers);
        return;
    }
    d.advance(pump, &m, clock.io());
    try t.expect(m.reason == null and m.status == null and m.used == accepted);
    d.slots[0].?.sink.reserve = Model.reserve;
    m.pause = null;
    clock.step(5, &d, pump, &m);
    try t.expectEqualStrings("abc", m.received[0..m.used]);
    try t.expect(m.finishes == 1 and m.polls == 0 and m.status == null);
    clock.step(8, &d, pump, &m);
    try t.expect(m.polls == 1 and m.reason == null and m.status == 204);
}

test "HTTP/1 sender EOF aborts a parked short fixed upload" {
    for ([_][]const u8{ "", "ab" }) |body| try parkedHttp1Eof(false, body, "", false, false);
}

test "HTTP/1 sender EOF aborts parked incomplete chunks and trailers" {
    for ([_][]const u8{ "3\r\nab", "3\r\nabc\r\n", "1\r\na\r\n2\r\nbc\r\n0\r\nX-End: yes\r\n" }) |body|
        try parkedHttp1Eof(true, body, "", false, false);
}

test "HTTP/1 sender EOF detects truncation after a partial grant" {
    try parkedHttp1Eof(false, "ab", "", true, false);
    try parkedHttp1Eof(true, "3\r\nab", "", true, false);
}

test "HTTP/1 sender EOF preserves parked payload, filter input and deferred finish" {
    for ([_]bool{ false, true }) |partial| {
        try parkedHttp1Eof(false, "abc", "", partial, true);
        try parkedHttp1Eof(false, "ab", "c", partial, true);
        try parkedHttp1Eof(true, "3\r\nabc\r\n0\r\n\r\n", "", partial, true);
        try parkedHttp1Eof(true, "2\r\nab\r\n1;x=y\r", "\nc\r\n0\r\nX-End: yes\r\n\r\n", partial, true);
    }
}

test "HTTP/1 sender EOF before the first turn needs no reservation" {
    const pump = try t.allocator.create(http.HttpPump(1, 2));
    defer t.allocator.destroy(pump);
    try pump.initInPlace(t.io, .{});
    defer pump.deinit();
    pump.setApplicationBodyPolicy(uploadsOnly);
    const conn = try pump.openConn(1);
    _ = pump.pollEvent();
    _ = try pump.feedRaw(conn, postHead ++ "Content-Length: 3\r\n\r\nab", 1);
    var d: Driver(1) = .{};
    var m: Model = .{};
    d.dispatch(pump, &m, t.io, null, pump.pollEvent().?.http_request, &.{}, 0, false);
    pump.slots[0].peer_read_eof = true;
    d.advance(pump, &m, t.io);
    try t.expect(m.offers == 0 and m.reason == .invalid_body and m.status == 400);
}

test "HTTP/1 sender EOF leaves a full chunk buffered until a grant makes room for its terminator" {
    const pump = try t.allocator.create(http.HttpPump(1, 2));
    defer t.allocator.destroy(pump);
    try pump.initInPlace(t.io, .{});
    defer pump.deinit();
    pump.setApplicationBodyPolicy(uploadsOnly);
    const conn = try pump.openConn(1);
    _ = pump.pollEvent();
    const head = std.fmt.comptimePrint(postHead ++ "Transfer-Encoding: chunked\r\n\r\n{x}\r\n", .{transport.req_buf_bytes});
    _ = try pump.feedRaw(conn, head, 1);
    const ev = pump.pollEvent().?.http_request;
    try t.expect(pump.advanceRequestFraming(ev) == null);
    var payload: [transport.req_buf_bytes]u8 = @splat('a');
    try t.expectEqual(payload.len, try pump.feedRaw(conn, &payload, 2));
    const slot = &pump.slots[0];
    const end = "\r\n0\r\n\r\n";
    try t.expectEqual(end.len, slot.filter.feedRaw(end));
    slot.peer_read_eof = true;
    try t.expect(pump.advanceRequestFraming(ev) == null);
    try t.expectEqual(payload.len, slot.req_body_decoder.chunk_remaining);
    try t.expectEqual(payload.len, pump.readRequestBody(conn, 0, &payload).bytes);
    try t.expectEqual(transport.RequestBodyRead.eof, pump.advanceRequestFraming(ev).?);
}

fn fragmentedUpload(head: []const u8, tail: []const u8, total: i64, gap: bool) !void {
    const pump = try t.allocator.create(http.HttpPump(1, 2));
    defer t.allocator.destroy(pump);
    const ms = std.time.ns_per_ms;
    try pump.initInPlace(t.io, .{ .idle_timeout_ns = 1000 * ms, .request_timeout_ns = total });
    defer pump.deinit();
    pump.setApplicationBodyPolicy(uploadsOnly);
    const conn = try pump.openConn(1);
    _ = pump.pollEvent();
    _ = try pump.feedRaw(conn, head, 1);
    var d: Driver(1) = .{};
    var m: Model = .{};
    var clock: Clock = .{};
    d.dispatch(pump, &m, clock.io(), null, pump.pollEvent().?.http_request, &.{}, total, false);
    d.advance(pump, &m, clock.io());
    for (tail) |byte| {
        clock.ns += 400 * ms;
        _ = try pump.feedRaw(conn, &.{byte}, clock.ns);
        d.advance(pump, &m, clock.io());
        try t.expect(m.reason == null);
    }
    if (gap or total != 0) {
        const expiry = if (gap) clock.ns + 1000 * ms else 1 + total;
        clock.step(expiry - 1, &d, pump, &m);
        try t.expect(m.status == null);
        clock.step(expiry, &d, pump, &m);
        try t.expectEqual(.timeout, m.reason.?);
        try t.expectEqual(408, m.status.?);
        try t.expectEqual(0, m.finishes);
    } else {
        try t.expectEqual(201, m.status.?);
        try t.expectEqual(1, m.finishes);
        try t.expectEqualStrings("abc", m.received[0..m.used]);
    }
    try t.expectEqual(0, d.active);
    m.assertInvariants();
}

test "HTTP/1 upload idle follows consumed trailer bytes" {
    try fragmentedUpload(threeChunk ++ "\r\n0\r\n", "X-End: yes\r\n\r\n", 0, false);
}

test "HTTP/1 partial chunk size renews idle but cannot extend total or hide a gap" {
    const head = postHead ++ "Transfer-Encoding: chunked\r\n\r\n";
    try fragmentedUpload(head, "003\r\nabc\r\n0\r\n\r\n", 0, false);
    try fragmentedUpload(head, "00", 0, true);
    try fragmentedUpload(head, "00", 1100 * std.time.ns_per_ms, false);
}

const AdmissionProbe = struct {
    opens: usize = 0,
    handled: usize = 0,

    fn open(ctx: *const http.RequestContext) upload.OpenResult {
        ctx.appState(@This()).?.opens += 1;
        return .{ .reject = .{ .status = 409 } };
    }

    fn handle(ctx: *const http.RequestContext) http.Response {
        ctx.appState(@This()).?.handled += 1;
        return .{ .status = 204 };
    }

    const Server = http.Server(.{ .routes = &.{
        http.streamRoute(.{ .method = .POST, .path = "/", .max_body_bytes = 1, .open = open }),
        .{ .method = .GET, .path = "/", .handler = handle },
    } });

    fn check(pump: anytype, ns: i64, ordinary: bool) !void {
        var app: Server = .{};
        var probe: AdmissionProbe = .{};
        var clock: Clock = .{ .ns = 9 };
        var d: Driver(1) = .{};
        clock.poll(&d, pump);
        clock.ns = ns;
        const ev = pump.pollEvent().?.http_request;
        try t.expect(!ev.body_streaming);
        try t.expectEqual(1, pump.applicationRequestStartedNs(ev));
        var scratch: [8]u8 = @splat(1);
        d.dispatch(pump, &app, clock.io(), &probe, ev, &scratch, 10, false);
        try t.expectEqual(@as(usize, @intFromBool(!ordinary and ns < 11)), probe.opens);
        try t.expectEqual(@as(usize, @intFromBool(ordinary)), probe.handled);
        try t.expectEqual(0, d.active);
        try t.expect(std.mem.allEqual(u8, &scratch, 0));
        var out: [512]u8 = undefined;
        const wire = out[0..pump.drainRaw(ev.conn_id, &out)];
        if (ev.stream_id == 0) {
            const status: u16 = if (ordinary) 204 else if (ns < 11) 409 else 408;
            try t.expectEqual(status, try std.fmt.parseInt(u16, wire[9..12], 10));
        }
        try t.expect(!pump.isRequestLive(ev));
    }
};

test "HTTP/1 bodyless upload admission respects the original deadline after polling" {
    const pump = try t.allocator.create(http.HttpPump(1, 2));
    defer t.allocator.destroy(pump);
    for ([_][]const u8{ "GET", "POST" }) |method| {
        for ([_]i64{ 10, 11, 12 }) |ns| {
            try pump.initInPlace(t.io, .{ .request_timeout_ns = 10 });
            defer pump.deinit();
            pump.setApplicationBodyPolicy(AdmissionProbe.Server.wantsStream);
            const conn = try pump.openConn(1);
            _ = pump.pollEvent();
            _ = try pump.feedRaw(conn, method, 1);
            _ = try pump.feedRaw(conn, " / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n", 9);
            try AdmissionProbe.check(pump, ns, method[0] == 'G');
        }
    }
}

test "HTTP/2 END_STREAM upload admission respects the original deadline" {
    if (comptime !@import("build_options").enable_h2) return error.SkipZigTest;
    const pump = try t.allocator.create(EndPump);
    defer t.allocator.destroy(pump);
    for ([_]i64{ 10, 11, 12 }) |ns| {
        _ = try openEndPump(pump, "\x00\x00\x06\x01\x05\x00\x00\x00\x01\x83\x87\x84\x01\x01x");
        defer pump.deinit();
        try AdmissionProbe.check(pump, ns, false);
    }
}

const RetirementApp = struct {
    first: Model = .{ .pause = .{ .until_ns = std.math.maxInt(i64) } },
    sibling: Model = .{},
    opens: usize = 0,
    released_before_open: bool = false,
    rejected: ?u16 = null,

    pub fn openUpload(self: *@This(), raw: []const u8, cert: ?*const @import("tls").PeerCert, ns: i64, ctx: ?*anyopaque, scratch: []u8, length: ?u64, available: bool) upload.Admission {
        self.opens += 1;
        if (self.opens == 1) return self.first.openUpload(raw, cert, ns, ctx, scratch, length, available);
        self.released_before_open = self.first.reason != null and self.first.status != null;
        const admission = self.sibling.openUpload(raw, cert, ns, ctx, scratch, length, available);
        if (admission == .reject) self.rejected = admission.reject.response.status;
        return admission;
    }

    pub fn recordUpload(self: *@This(), trace: ?@import("telemetry").TraceContext, start: i64, end: i64, status: u16) void {
        const m = if (self.first.status == null) &self.first else &self.sibling;
        m.recordUpload(trace, start, end, status);
    }

    pub fn dispatchRawWithContext(_: *@This(), _: []const u8, _: ?*const @import("tls").PeerCert, _: i64, _: ?*anyopaque, _: []u8) http.Response {
        unreachable;
    }
};

const shortEnd = "\x00\x00\x01\x00\x01\x00\x00\x00\x01x";
const resetOne = "\x00\x00\x04\x03\x00\x00\x00\x00\x01\x00\x00\x00";

const postEnd = "\x00\x00\x06\x01\x05\x00\x00\x00\x01\x83\x87\x84\x01\x01x";

test "HTTP/2 SETTINGS timeout reaches uploads waiting in reserve and finish" {
    if (comptime !@import("build_options").enable_h2) return error.SkipZigTest;
    const pump = try t.allocator.create(EndPump);
    defer t.allocator.destroy(pump);
    const ms = std.time.ns_per_ms;
    try pump.initInPlace(t.io, .{ .enable_h2 = true, .idle_timeout_ns = 1000 * ms, .request_timeout_ns = 4000 * ms });
    defer pump.deinit();
    pump.setApplicationBodyPolicy(uploadsOnly);
    const conn = try pump.openConn(1);
    _ = pump.pollEvent();
    pump.slots[0].handshake_done = true;
    try t.expect(EndPump.h2_ops.initSlotH2(pump, 0, 1));
    const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    _ = try pump.feedRaw(conn, preface ++ postUnknown ++ shortEnd, 1);
    var sibling = postEnd.*;
    sibling[8] = 3;
    _ = try pump.feedRaw(conn, &sibling, 1);

    var clock: Clock = .{};
    const io = clock.io();
    const at = 1 + 1520 * ms;
    var app: RetirementApp = .{ .first = WaitPhase.reserve.model(at), .sibling = WaitPhase.finish.model(at) };
    var d: Driver(2) = .{};
    for (0..2) |_| d.dispatch(pump, &app, io, null, pump.pollEvent().?.http_request, &.{}, 4000 * ms, false);
    d.advance(pump, &app, io);
    try t.expect(d.active == 2 and app.first.offers == 1 and app.sibling.finishes == 1);

    // Keep connection idle fresh as the driver would, without acknowledging SETTINGS.
    clock.ns = 1 + 1000 * ms;
    pump.touchConn(conn, clock.ns);
    try t.expectEqual(1, pump.tick(clock.ns));
    try t.expectEqual(.request_timeout, pump.pollEvent().?.closed.reason);
    try t.expect(app.first.reason == null and app.sibling.reason == null and app.first.status == null and app.sibling.status == null);
    // A subsequent drain must preserve the transport's earlier decision.
    d.drain_deadline_ns = clock.ns;
    d.advance(pump, &app, io);
    d.cancelAll(&app, io);
    try t.expect(app.first.reason == .timeout and app.first.status == 408 and app.first.offers == 1);
    try t.expect(app.sibling.reason == .timeout and app.sibling.status == 408 and app.sibling.polls == 0);
    try t.expect(d.active == 0 and pump.upload_notice == null);
}

// A bodyless upload has no streaming body left while its sink finishes.
fn checkRetirement(bodyless: bool, tail: []const u8, expected: ?upload.AbortReason, advance_first: bool) !void {
    if (comptime !@import("build_options").enable_h2) return error.SkipZigTest;
    const pump = try t.allocator.create(EndPump);
    defer t.allocator.destroy(pump);
    const conn = try openEndPump(pump, if (bodyless) postEnd else postThree);
    defer pump.deinit();
    var d: Driver(1) = .{};
    var app: RetirementApp = .{};
    if (bodyless) app.first = .{ .pending = true, .finish_at = 80 };
    var clock: Clock = .{};
    const io = clock.io();
    defer d.cancelAll(&app, io);
    const first = pump.pollEvent().?.http_request;
    try t.expectEqual(!bodyless, first.body_streaming);
    d.dispatch(pump, &app, io, null, first, &.{}, 100, false);
    d.advance(pump, &app, io);
    try t.expect(app.first.offers == @intFromBool(!bodyless) and app.first.finishes == @intFromBool(bodyless));
    try t.expect(d.active == 1);
    if (tail.len != 0) try t.expectEqual(tail.len, try pump.feedRaw(conn, tail, 1));
    try t.expectEqual(expected == null, pump.isRequestLive(first));

    const sibling = "\x00\x00\x06\x01\x04\x00\x00\x00\x03\x83\x87\x84\x01\x01x" ++
        "\x00\x00\x01\x00\x01\x00\x00\x00\x03y";
    try t.expectEqual(sibling.len, try pump.feedRaw(conn, sibling, 1));
    // Only the first upload's deadline has passed.
    const late = expected == .timeout;
    if (late) clock.ns = 120;
    const next = pump.pollEvent().?.http_request;
    try t.expect(next.stream_id == 3 and pump.isRequestLive(next));
    if (advance_first) d.advance(pump, &app, io);
    d.dispatch(pump, &app, io, null, next, &.{}, if (late) 200 else 100, false);
    try t.expectEqual(2, app.opens);
    try t.expectEqual(if (expected == null) @as(?u16, 503) else null, app.rejected);
    try t.expectEqual(expected, app.first.reason);
    try t.expectEqual(expected != null, app.released_before_open);
    try t.expectEqual(1, d.active);
    try t.expect(app.first.offers == @intFromBool(!bodyless) and app.first.finishes == @intFromBool(bodyless));
    if (expected == null) {
        try t.expect(pump.isRequestLive(first) and app.first.status == null and !pump.upload_notice.?.ended);
        try t.expectEqual(101, d.slots[0].?.deadline);
        try t.expectEqual(1, d.slots[0].?.ev.stream_id);
        // A completed GET at full capacity leaves the parked upload unswept.
        var gate: Gate = .{};
        _ = try pump.feedRaw(conn, "\x00\x00\x06\x01\x05\x00\x00\x00\x05\x82\x87\x84\x01\x01x", 2);
        const get = pump.pollEvent().?.http_request;
        d.dispatch(pump, &gate, io, null, get, &.{}, 100, false);
        try t.expect(gate.handled == 1 and !pump.isRequestLive(get) and !pump.upload_notice.?.ended);
        return;
    }
    const status: u16 = switch (expected.?) {
        .invalid_body => 400,
        .timeout => 408,
        else => 499,
    };
    try t.expectEqual(status, app.first.status.?);
    d.advance(pump, &app, io);
    d.advance(pump, &app, io);
    try t.expect(d.active == 0 and app.sibling.reason == null);
    try t.expectEqual(201, app.sibling.status.?);
    try t.expectEqualStrings("y", app.sibling.received[0..app.sibling.used]);
    try t.expect(pump.upload_notice == null);
}

test "HTTP/2 admission retires a peer reset before opening a sibling" {
    for ([_]bool{ false, true }) |bodyless| {
        try checkRetirement(bodyless, resetOne ++ "\x08", .disconnected, false);
        try checkRetirement(bodyless, resetOne ++ "\x01", .disconnected, false);
        try checkRetirement(bodyless, resetOne ++ "\x08", .timeout, false);
    }
}

test "HTTP/2 short END_STREAM remains invalid after stream slot reuse" {
    try checkRetirement(false, shortEnd, .invalid_body, true);
    try checkRetirement(false, emptyEnd, .invalid_body, false);
    const trailers = "\x00\x00\x01\x00\x00\x00\x00\x00\x01x\x00\x00\x05\x01\x05\x00\x00\x00\x01\x40\x01a\x01b";
    try checkRetirement(false, trailers, .invalid_body, false);
}

test "HTTP/2 excess DATA and peer PROTOCOL_ERROR differ at the declared length" {
    try checkRetirement(false, threeData ++ shortEnd, .invalid_body, false);
    try checkRetirement(false, threeData ++ resetOne ++ "\x01", .disconnected, false);
}

test "HTTP/2 full admission leaves a live parked upload alone" {
    try checkRetirement(false, "", null, false);
    try checkRetirement(true, "", null, false);
}

fn teardownAtCapacity(comptime h2: bool, bodyless: bool) !void {
    if (h2 and comptime !@import("build_options").enable_h2) return error.SkipZigTest;
    const Pump = if (h2) transport.StreamPump(H2Filter, 2, 4) else http.HttpPump(2, 4);
    const pump = try t.allocator.create(Pump);
    defer t.allocator.destroy(pump);
    try pump.initInPlace(t.io, .{ .enable_h2 = h2, .request_timeout_ns = 0 });
    defer pump.deinit();
    pump.setApplicationBodyPolicy(uploadsOnly);
    var conns: [2]u32 = undefined;
    var events: [2]Event = undefined;
    for (&conns, &events, 0..) |*conn, *ev, i| {
        conn.* = try pump.openConn(1);
        _ = pump.pollEvent();
        if (h2) {
            pump.slots[i].handshake_done = true;
            try t.expect(Pump.h2_ops.initSlotH2(pump, i, 1));
            _ = try pump.feedRaw(conn.*, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00", 1);
            _ = try pump.feedRaw(conn.*, if (bodyless and i == 0) postEnd else postThree, 1);
        } else {
            _ = try pump.feedRaw(conn.*, postHead ++ if (bodyless and i == 0) "Content-Length: 0\r\n\r\n" else "Content-Length: 3\r\n\r\n", 1);
        }
        ev.* = pump.pollEvent().?.http_request;
        try t.expect(ev.body_streaming == !(bodyless and i == 0) and ev.stream_id == @intFromBool(h2));
    }
    var d: Driver(1) = .{};
    var app: RetirementApp = .{};
    if (bodyless) app.first = .{ .pending = true, .finish_at = 80 };
    var clock: Clock = .{};
    const io = clock.io();
    d.dispatch(pump, &app, io, null, events[0], &.{}, 100, false);
    d.advance(pump, &app, io);
    try t.expect(app.first.offers == @intFromBool(!bodyless) and app.first.finishes == @intFromBool(bodyless));
    try t.expect(d.active == 1 and !pump.upload_notice.?.ended);
    pump.closeConn(conns[0]);
    try t.expect(pump.upload_notice.?.ended);
    d.dispatch(pump, &app, io, null, events[1], &.{}, 100, false);
    try t.expect(app.opens == 2 and app.released_before_open and app.rejected == null);
    try t.expect(app.first.reason == .disconnected and app.first.status == 499);
    try t.expect(d.active == 1 and d.slots[0].?.ev.conn_id == conns[1] and !pump.upload_notice.?.ended);
    d.cancelAll(&app, io);
    try t.expect(app.sibling.reason == .draining and app.sibling.status == 503 and pump.upload_notice == null);
}

test "HTTP/1 connection teardown at full capacity retires before a sibling" {
    try teardownAtCapacity(false, false);
    try teardownAtCapacity(false, true);
}

test "HTTP/2 connection teardown at full capacity retires before a same-stream sibling" {
    try teardownAtCapacity(true, false);
    try teardownAtCapacity(true, true);
}

// Pump and application double that counts liveness lookups across parked uploads.
const Census = struct {
    cfg: transport.PassThroughFilter.Config = .{},
    upload_notice: ?transport.UploadNotice = null,
    clock: ?*Clock = null,
    dead: i32 = 0,
    checks: usize = 0,
    opens: usize = 0,
    handled: usize = 0,
    aborts: usize = 0,
    reason: ?upload.AbortReason = null,
    recorded: ?u16 = null,
    sent: ?u16 = null,

    fn reserve(_: *anyopaque, _: usize) upload.Reservation {
        return .{ .wait = .{ .until_ns = std.math.maxInt(i64) } };
    }
    fn giveBack(_: *anyopaque, _: usize) void {
        unreachable;
    }
    fn finish(_: *anyopaque) upload.Completion {
        unreachable;
    }
    fn abort(ctx: *anyopaque, reason: upload.AbortReason) void {
        const c: *Census = @ptrCast(@alignCast(ctx));
        c.aborts += 1;
        c.reason = reason;
        // Cleanup outlasts the next request's deadline.
        if (c.clock) |clock| clock.ns = 200;
    }

    pub fn openUpload(c: *Census, _: []const u8, _: ?*const @import("tls").PeerCert, _: i64, _: ?*anyopaque, _: []u8, length: ?u64, available: bool) upload.Admission {
        if (length == null) return .buffered;
        if (!available) return .{ .reject = .{ .response = .{ .status = 503 } } };
        c.opens += 1;
        return .{ .accepted = .{
            .sink = .{ .context = c, .reserve = reserve, .return_grant = giveBack, .finish = finish, .abort = abort },
            .max_body_bytes = 1,
            .expect_continue = false,
        } };
    }
    pub fn recordUpload(c: *Census, _: ?@import("telemetry").TraceContext, _: i64, _: i64, status: u16) void {
        c.recorded = status;
    }
    pub fn dispatchRawWithContext(_: *Census, _: []const u8, _: ?*const @import("tls").PeerCert, _: i64, _: ?*anyopaque, _: []u8) http.Response {
        unreachable;
    }

    pub fn isRequestLive(c: *Census, ev: Event) bool {
        c.checks += 1;
        return ev.stream_id != c.dead;
    }
    pub fn requestBytes(_: *Census, _: Event) ?[]const u8 {
        return "";
    }
    pub fn applicationRequestStartedNs(_: *Census, _: Event) i64 {
        return 1;
    }
    pub fn extractPeerCert(_: *Census, _: u32, _: []u8, _: []u8) ?@import("tls").PeerCert {
        return null;
    }
    pub fn dispatchApp(c: *Census, comptime _: type, _: *Census, _: ?*anyopaque, _: Event, _: []u8) !void {
        c.handled += 1;
    }
    pub fn sendInterimContinue(_: *Census, _: u32, _: i32) void {
        unreachable;
    }
    pub fn requestBodyReady(_: *Census, _: Event) bool {
        unreachable;
    }
    pub fn readRequestBody(_: *Census, _: u32, _: i32, _: []u8) transport.RequestBodyRead {
        unreachable;
    }
    pub fn abortRequestBody(_: *Census, _: u32, _: i32) void {}
    pub fn respondStreamWithStatus(c: *Census, _: u32, _: i32, resp: *const http.Response) !u16 {
        c.sent = resp.status;
        return resp.status;
    }

    fn request(c: *Census, d: anytype, io: std.Io, stream_id: i32, body: bool) void {
        const ev: Event = .{ .conn_id = 1, .slot_idx = 0, .stream_id = stream_id, .raw_len = 0, .now_ns = 1, .body_streaming = body, .content_length = if (body) 1 else null };
        d.dispatch(c, c, io, null, ev, &.{}, 100, false);
    }

    fn park(c: *Census, d: anytype, io: std.Io) !void {
        for (0..32) |i| c.request(d, io, @intCast(2 * i + 1), true);
        d.advance(c, c, io);
        try t.expect(d.active == 32 and c.opens == 32 and !d.runnable);
        try t.expect(c.upload_notice != null and !c.upload_notice.?.ended);
        c.checks = 0;
    }
};

test "an ordinary request at full upload capacity checks only its own liveness" {
    var d: Driver(32) = .{};
    var c: Census = .{};
    var clock: Clock = .{};
    const io = clock.io();
    try c.park(&d, io);
    for (0..4) |i| c.request(&d, io, @intCast(65 + 2 * i), false);
    try t.expect(c.handled == 4 and c.checks == 4 and c.aborts == 0 and d.active == 32);
    // A refusal checks again before it responds.
    c.request(&d, io, 73, true);
    try t.expect(c.sent == 503 and c.checks == 6 and c.opens == 32);
    d.cancelAll(&c, io);
    try t.expect(c.aborts == 32 and c.upload_notice == null);
}

test "an ended upload at full capacity retires once against a fresh clock" {
    for ([_]bool{ false, true }) |late| {
        var d: Driver(32) = .{};
        var c: Census = .{};
        var clock: Clock = .{};
        const io = clock.io();
        try c.park(&d, io);
        c.dead = 1;
        c.upload_notice.?.ended = true;
        if (late) c.clock = &clock;
        c.request(&d, io, 65, true);
        // The request, each parked upload, the retiring recheck, and a 408 before it responds.
        try t.expectEqual(@as(usize, if (late) 35 else 34), c.checks);
        try t.expect(c.aborts == 1 and c.reason == .disconnected and !c.upload_notice.?.ended);
        try t.expectEqual(if (late) @as(?u16, 408) else null, c.sent);
        try t.expectEqual(@as(usize, if (late) 32 else 33), c.opens);
        try t.expectEqual(@as(usize, if (late) 31 else 32), d.active);
        try t.expectEqual(499, c.recorded.?);
        c.checks = 0;
        c.request(&d, io, 67, false);
        try t.expect(c.checks == 1 and c.aborts == 1 and c.handled == 1);
        c.clock = null;
        d.cancelAll(&c, io);
        try t.expectEqual(@as(usize, if (late) 32 else 33), c.aborts);
        try t.expect(c.upload_notice == null);
    }
}

test "only the arming driver owns and detaches the pump notice" {
    var first: Driver(1) = .{};
    var second: Driver(2) = .{};
    var c: Census = .{};
    var clock: Clock = .{};
    const io = clock.io();
    c.request(&first, io, 1, true);
    c.request(&second, io, 3, true);
    try t.expect(c.upload_notice.?.driver == @as(*anyopaque, &first) and second.notice == null);
    first.cancelAll(&c, io);
    try t.expect(c.upload_notice == null and second.active == 1);
    c.request(&second, io, 5, true);
    // A late owner cannot know what ended before it armed.
    try t.expect(c.upload_notice.?.driver == @as(*anyopaque, &second) and c.upload_notice.?.ended);
    second.cancelAll(&c, io);
    try t.expect(c.aborts == 3 and c.upload_notice == null);
}

// Five sessions with eight streams each outnumber the 32 upload loans.
const LoanPump = transport.StreamPump(H2Filter, 5, 16);
const wide_value: [8192]u8 = @splat('v');

// One application double serves "/b" itself and accepts one-byte uploads elsewhere.
const LoanApp = struct {
    const Sink = struct {
        byte: [1]u8 = undefined,
        used: usize = 0,
        finishes: usize = 0,
        done_at: i64 = std.math.maxInt(i64),
        reason: ?upload.AbortReason = null,

        fn get(ctx: *anyopaque) *Sink {
            return @ptrCast(@alignCast(ctx));
        }
        fn reserve(ctx: *anyopaque, max: usize) upload.Reservation {
            const s = get(ctx);
            assert(s.used == 0 and max == 1);
            return .{ .granted = &s.byte };
        }
        fn giveBack(ctx: *anyopaque, n: usize) void {
            get(ctx).used += n;
        }
        fn finish(ctx: *anyopaque) upload.Completion {
            const s = get(ctx);
            assert(s.used == 1 and s.byte[0] == 'u');
            s.finishes += 1;
            return .{ .wait = .{ .until_ns = s.done_at } };
        }
        fn check(_: *anyopaque) upload.Completion {
            return .{ .done = .{ .status = 201 } };
        }
        fn abort(ctx: *anyopaque, reason: upload.AbortReason) void {
            const s = get(ctx);
            assert(s.reason == null);
            s.reason = reason;
        }
    };

    sinks: [40]Sink = @splat(.{}),
    opens: usize = 0,
    handled: usize = 0,
    wide: usize = 0,
    recorded: [4]usize = @splat(0),

    fn nextSink(self: *LoanApp) upload.Sink {
        const sink = &self.sinks[self.opens];
        self.opens += 1;
        return .{ .context = sink, .reserve = Sink.reserve, .return_grant = Sink.giveBack, .finish = Sink.finish, .poll_finish = Sink.check, .abort = Sink.abort };
    }

    fn open(ctx: *const http.RequestContext) upload.OpenResult {
        return .{ .accept = ctx.appState(LoanApp).?.nextSink() };
    }

    pub fn openUpload(self: *LoanApp, raw: []const u8, _: ?*const @import("tls").PeerCert, _: i64, _: ?*anyopaque, _: []u8, _: ?u64, available: bool) upload.Admission {
        if (std.mem.startsWith(u8, raw, "POST /b ")) return .buffered;
        if (!available) return .{ .reject = .{ .response = .{ .status = 503 } } };
        return .{ .accepted = .{
            .sink = self.nextSink(),
            .max_body_bytes = 1,
            .expect_continue = false,
        } };
    }

    pub fn dispatchRawWithContext(self: *LoanApp, raw: []const u8, _: ?*const @import("tls").PeerCert, _: i64, _: ?*anyopaque, _: []u8) http.Response {
        assert(std.mem.startsWith(u8, raw, "POST /b HTTP/1.1\r\nHost: x\r\n"));
        assert(std.mem.endsWith(u8, raw, "\r\nContent-Length: 1\r\n\r\nb"));
        if (std.mem.indexOf(u8, raw, "\r\nx: " ++ wide_value ++ "\r\n") != null) self.wide += 1;
        self.handled += 1;
        return .{ .status = 200, .body = .{ .slice = "ok" } };
    }

    pub fn recordUpload(self: *LoanApp, _: ?@import("telemetry").TraceContext, _: i64, _: i64, status: u16) void {
        const index: usize = switch (status) {
            201 => 0,
            408 => 1,
            499 => 2,
            503 => 3,
            else => unreachable,
        };
        self.recorded[index] += 1;
    }
};

fn loans(pump: anytype) usize {
    var n: usize = 0;
    for (&pump.h2_uploads) |*block| n += @intFromBool(block.occupied);
    return n;
}

// POST to /u (an application upload) or /b (buffered), optionally with an
// 8 KiB field that leaves no inline room for the receive window.
fn postFrames(buf: []u8, stream_id: u8, path: u8, wide: bool, body: u8) []const u8 {
    const fields = "\x83\x87\x04\x02/" ++ "?" ++ "\x01\x01x";
    const extra = "\x00\x01x\x7f\x81\x3f" ++ wide_value;
    const len = fields.len + if (wide) extra.len else 0;
    buf[0..9].* = .{ 0, @intCast(len >> 8), @intCast(len & 0xff), 1, 4, 0, 0, 0, stream_id };
    @memcpy(buf[9..][0..fields.len], fields);
    buf[9 + 5] = path;
    if (wide) @memcpy(buf[9 + fields.len ..][0..extra.len], extra);
    buf[9 + len ..][0..10].* = .{ 0, 0, 1, 0, 1, 0, 0, 0, stream_id, body };
    return buf[0 .. 9 + len + 10];
}

fn drained(pump: anytype, conn: u32, frame: []const u8) bool {
    var tx: [4096]u8 = undefined;
    const n = pump.drainRaw(conn, &tx);
    assert(n < tx.len);
    return std.mem.indexOf(u8, tx[0..n], frame) != null;
}

fn refusedFrame(stream_id: u8) [13]u8 {
    return .{ 0, 0, 4, 3, 0, 0, 0, 0, stream_id, 0, 0, 0, 7 };
}

fn LoanRun(comptime Pump: type) type {
    return struct {
        pump: *Pump,
        conns: [5]u32 = undefined,
        d: Driver(32) = .{},
        app: LoanApp = .{},
        clock: Clock = .{},
        buf: [9 + 8207 + 10]u8 = undefined,

        fn open(run: *@This(), comptime conns: usize) !void {
            try run.openWithPolicy(conns, struct {
                fn select(_: []const u8, target: []const u8) bool {
                    return std.mem.eql(u8, target, "/u");
                }
            }.select);
        }

        fn openWithPolicy(run: *@This(), comptime conns: usize, select: *const fn ([]const u8, []const u8) bool) !void {
            try run.pump.initInPlace(t.io, .{ .enable_h2 = true, .request_timeout_ns = 0 });
            run.pump.setApplicationBodyPolicy(select);
            for (run.conns[0..conns], 0..) |*conn, i| {
                conn.* = try run.pump.openConn(1);
                _ = run.pump.pollEvent();
                run.pump.slots[i].handshake_done = true;
                try t.expect(Pump.h2_ops.initSlotH2(run.pump, i, 1));
                const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
                _ = try run.pump.feedRaw(conn.*, preface ++ "\x00\x00\x00\x04\x01\x00\x00\x00\x00", 1);
                _ = drained(run.pump, conn.*, "");
            }
        }

        fn receive(run: *@This(), conn: usize, stream_id: u8, path: u8, wide: bool) !?Event {
            const frames = postFrames(&run.buf, stream_id, path, wide, if (path == 'u') 'u' else 'b');
            try t.expectEqual(frames.len, try run.pump.feedRaw(run.conns[conn], frames, 1));
            const ev = (run.pump.pollEvent() orelse return null).http_request;
            try t.expect(ev.conn_id == run.conns[conn] and ev.stream_id == stream_id and ev.body_streaming == (path == 'u'));
            return ev;
        }

        // Returns whether the stream was published, dispatching it at once.
        fn post(run: *@This(), conn: usize, stream_id: u8, path: u8, wide: bool, timeout: i64) !bool {
            const ev = try run.receive(conn, stream_id, path, wide) orelse return false;
            run.d.dispatch(run.pump, &run.app, run.clock.io(), null, ev, &.{}, timeout, false);
            return true;
        }

        fn served(run: *@This(), conn: usize, stream_id: u8, wide: bool) !void {
            const handled = run.app.handled;
            const before = loans(run.pump);
            const ev = try run.receive(conn, stream_id, 'b', wide) orelse return error.RefusedStream;
            const st = run.pump.slots[conn].findH2Stream(stream_id) orelse return error.RefusedStream;
            try t.expectEqual(wide, st.upload != null);
            try t.expectEqual(before + @intFromBool(wide), loans(run.pump));
            run.d.dispatch(run.pump, &run.app, run.clock.io(), null, ev, &.{}, 0, false);
            try t.expectEqual(handled + 1, run.app.handled);
            try t.expect(run.pump.slots[conn].findH2Stream(stream_id) == null);
            try t.expectEqual(before, loans(run.pump));
            try t.expect(drained(run.pump, run.conns[conn], &.{ 0, 0, 2, 0, 1, 0, 0, 0, stream_id, 'o', 'k' }));
        }
    };
}

test "HTTP/2 idle timeout excludes a reset stream and a live peer with the same stream ID" {
    if (comptime !@import("build_options").enable_h2) return error.SkipZigTest;
    const pump = try t.allocator.create(LoanPump);
    defer t.allocator.destroy(pump);
    var run: LoanRun(LoanPump) = .{ .pump = pump };
    try run.open(2);
    defer pump.deinit();
    const io = run.clock.io();
    run.app.sinks[2].done_at = 1 + pump.cfg.idle_timeout_ns;
    try t.expect(try run.post(0, 1, 'u', false, 0));
    try t.expect(try run.post(0, 3, 'u', false, 0));
    try t.expect(try run.post(1, 3, 'u', false, 0));
    run.d.advance(pump, &run.app, io);
    _ = try pump.feedRaw(run.conns[0], resetOne ++ "\x01", 1);
    run.clock.ns = run.app.sinks[2].done_at;
    pump.touchConn(run.conns[1], run.clock.ns);
    try t.expectEqual(1, pump.tick(run.clock.ns));
    try t.expectEqual(.idle_timeout, pump.pollEvent().?.closed.reason);
    run.d.advance(pump, &run.app, io);
    try t.expectEqual(.disconnected, run.app.sinks[0].reason.?);
    try t.expectEqual(.timeout, run.app.sinks[1].reason.?);
    try t.expect(run.app.sinks[2].reason == null and run.d.active == 0);
    try t.expectEqual([4]usize{ 1, 1, 1, 0 }, run.app.recorded);
}

test "HTTP/2 buffered requests keep a loan while wide uploads fill every slot and wait in finish" {
    if (comptime !@import("build_options").enable_h2) return error.SkipZigTest;
    const pump = try t.allocator.create(LoanPump);
    defer t.allocator.destroy(pump);
    var run: LoanRun(LoanPump) = .{ .pump = pump };
    try run.open(5);
    defer pump.deinit();
    const io = run.clock.io();
    run.app.sinks[0].done_at = 10;
    run.app.sinks[1].done_at = 10;
    for (0..4) |conn| {
        for (0..8) |k| {
            const timed = conn == 0 and k == 2;
            _ = try run.post(conn, @intCast(2 * k + 1), 'u', true, if (timed) 20 else 0);
        }
    }
    run.d.advance(pump, &run.app, io);
    for (run.app.sinks[0..run.app.opens]) |*s| try t.expect(s.used == 1 and s.finishes == 1 and s.reason == null);
    try run.served(4, 1, true);

    // Uploads may hold all loans but one, so the last wide upload was
    // refused before admission and can be replayed with an inline head.
    try t.expect(run.app.opens == 31 and run.d.active == 31 and loans(pump) == 31);
    try t.expect(pump.slots[3].findH2Stream(15) == null);
    try t.expect(drained(pump, run.conns[3], &refusedFrame(15)));
    try t.expect(try run.post(3, 17, 'u', false, 0));
    try t.expect(pump.slots[3].findH2Stream(17).?.upload == null);
    run.d.advance(pump, &run.app, io);
    try t.expect(run.app.sinks[31].finishes == 1 and run.d.active == 32 and loans(pump) == 31);

    // Every upload slot now waits in finish. Ordinary bodies are still served.
    try run.served(4, 3, false);
    try run.served(4, 5, true);
    try t.expect(run.app.handled == 3 and run.app.wide == 2);
    try t.expect(!try run.post(4, 7, 'u', true, 0));
    try t.expect(drained(pump, run.conns[4], &refusedFrame(7)));
    try t.expectEqual(31, loans(pump));

    // Finish returns each loan with its response.
    run.clock.ns = 10;
    run.d.advance(pump, &run.app, io);
    try t.expect(run.app.recorded[0] == 2 and run.d.active == 30 and loans(pump) == 29);
    try t.expect(pump.slots[0].findH2Stream(1) == null and pump.slots[0].findH2Stream(3) == null);
    // So does a request timeout while the sink waits.
    run.clock.ns = 21;
    run.d.advance(pump, &run.app, io);
    try t.expect(run.app.recorded[1] == 1 and run.app.sinks[2].reason == .timeout);
    try t.expect(run.d.active == 29 and loans(pump) == 28 and pump.slots[0].findH2Stream(5) == null);
    // A peer reset frees the loan before the driver notices.
    _ = try pump.feedRaw(run.conns[1], "\x00\x00\x04\x03\x00\x00\x00\x00\x01\x00\x00\x00\x08", 2);
    try t.expectEqual(27, loans(pump));
    run.d.advance(pump, &run.app, io);
    try t.expect(run.app.recorded[2] == 1 and run.app.sinks[8].reason == .disconnected and run.d.active == 28);
    // Connection teardown returns all of its loans.
    pump.closeConn(run.conns[2]);
    try t.expectEqual(run.conns[2], pump.pollEvent().?.closed.conn_id);
    try t.expectEqual(19, loans(pump));
    run.d.advance(pump, &run.app, io);
    try t.expect(run.app.recorded[2] == 9 and run.d.active == 20);
    for (run.app.sinks[16..24]) |*s| try t.expectEqual(upload.AbortReason.disconnected, s.reason.?);

    // Recovered loans admit wide uploads again, with one still left over.
    try t.expect(try run.post(0, 17, 'u', true, 0));
    try t.expect(try run.post(4, 9, 'u', true, 0));
    run.d.advance(pump, &run.app, io);
    try t.expect(run.app.opens == 34 and run.d.active == 22 and loans(pump) == 21);
    try t.expect(run.app.sinks[32].finishes == 1 and run.app.sinks[33].finishes == 1);
    try run.served(4, 11, true);

    run.d.cancelAll(&run.app, io);
    try t.expect(run.app.recorded[3] == 22 and run.d.active == 0);
    try t.expect(run.app.recorded[0] + run.app.recorded[1] + run.app.recorded[2] + run.app.recorded[3] == run.app.opens);
    for (run.app.sinks[0..run.app.opens], 0..) |*s, i| {
        const expected: ?upload.AbortReason = switch (i) {
            0, 1 => null,
            2 => .timeout,
            8, 16...23 => .disconnected,
            else => .draining,
        };
        try t.expectEqual(expected, s.reason);
    }
    for ([_]usize{ 0, 1, 3, 4 }) |conn| pump.closeConn(run.conns[conn]);
    try t.expectEqual(0, loans(pump));
}

test "HTTP/2 a server with only a stream route keeps the last loan for unmatched requests" {
    if (comptime !@import("build_options").enable_h2) return error.SkipZigTest;
    const Server = http.Server(.{
        .max_active_uploads = 32,
        .routes = &.{http.streamRoute(.{ .method = .POST, .path = "/u", .max_body_bytes = 1, .open = LoanApp.open })},
    });
    var server: Server = .{};
    const pump = try t.allocator.create(LoanPump);
    defer t.allocator.destroy(pump);
    var run: LoanRun(LoanPump) = .{ .pump = pump };
    try run.openWithPolicy(5, Server.wantsStream);
    defer pump.deinit();
    const io = run.clock.io();
    try t.expectEqual(32, pump.h2_uploads.len);
    for (run.app.sinks[0..32]) |*sink| sink.done_at = 10;
    for (0..31) |i| {
        const ev = try run.receive(i / 8, @intCast(2 * (i % 8) + 1), 'u', true) orelse return error.RefusedStream;
        run.d.dispatch(pump, &server, io, &run.app, ev, &.{}, 0, false);
    }
    run.d.advance(pump, &server, io);
    try t.expect(run.app.opens == 31 and run.d.active == 31 and loans(pump) == 31);
    try t.expect(try run.receive(3, 15, 'u', true) == null);
    try t.expect(pump.slots[3].findH2Stream(15) == null and drained(pump, run.conns[3], &refusedFrame(15)));
    try t.expectEqual(31, run.app.opens);

    const small = try run.receive(3, 17, 'u', false) orelse return error.RefusedStream;
    try t.expect(pump.slots[3].findH2Stream(17).?.upload == null);
    run.d.dispatch(pump, &server, io, &run.app, small, &.{}, 0, false);
    run.d.advance(pump, &server, io);
    try t.expect(run.app.opens == 32 and run.d.active == 32 and loans(pump) == 31);
    for (run.app.sinks[0..32]) |*sink| try t.expect(sink.used == 1 and sink.finishes == 1);

    const missing = try run.receive(4, 1, 'b', true) orelse return error.RefusedStream;
    try t.expect(pump.slots[4].findH2Stream(1).?.upload != null and loans(pump) == 32);
    const raw = pump.requestBytes(missing).?;
    try t.expect(std.mem.indexOf(u8, raw, "\r\nx: " ++ wide_value ++ "\r\n") != null);
    try t.expect(std.mem.endsWith(u8, raw, "\r\nContent-Length: 1\r\n\r\nb"));
    run.d.dispatch(pump, &server, io, &run.app, missing, &.{}, 0, false);
    try t.expect(!pump.isRequestLive(missing) and loans(pump) == 31 and run.d.active == 32);

    var tx: [4096]u8 = undefined;
    var wire = tx[0..pump.drainRaw(run.conns[4], &tx)];
    var saw_404 = false;
    var ended = false;
    while (wire.len != 0) {
        try t.expect(wire.len >= 9);
        const len = std.mem.readInt(u24, wire[0..3], .big);
        try t.expect(len <= wire.len - 9);
        if (std.mem.readInt(u32, wire[5..9], .big) == 1) {
            try t.expect(!ended and wire[3] != 3);
            if (wire[3] == 1) {
                // HPACK static table index 13 encodes :status 404.
                try t.expect(len > 0 and wire[9] == 0x8d);
                saw_404 = true;
            } else if (wire[3] == 0 and wire[4] & 1 != 0) {
                try t.expect(saw_404);
                ended = true;
            }
        }
        wire = wire[9 + len ..];
    }
    try t.expect(ended);

    run.clock.ns = 10;
    run.d.advance(pump, &server, io);
    try t.expect(run.app.opens == 32 and run.d.active == 0 and loans(pump) == 0);
    for (run.app.sinks[0..32]) |*sink| try t.expect(sink.reason == null);
    for (run.conns) |conn| pump.closeConn(conn);
}

test "HTTP/2 uploads may use every loan when each stream can hold one" {
    if (comptime !@import("build_options").enable_h2) return error.SkipZigTest;
    inline for (.{ 1, 4 }) |conns| {
        const Pump = transport.StreamPump(H2Filter, conns, 16);
        const pump = try t.allocator.create(Pump);
        defer t.allocator.destroy(pump);
        try t.expectEqual(conns * 8, pump.h2_uploads.len);
        var run: LoanRun(Pump) = .{ .pump = pump };
        try run.open(conns);
        defer pump.deinit();
        const io = run.clock.io();
        for (0..conns) |conn| {
            for (0..8) |k| try t.expect(try run.post(conn, @intCast(2 * k + 1), 'u', true, 0));
        }
        run.d.advance(pump, &run.app, io);
        try t.expect(run.app.opens == conns * 8 and run.d.active == conns * 8 and loans(pump) == conns * 8);
        for (run.app.sinks[0..run.app.opens]) |*s| try t.expect(s.used == 1 and s.finishes == 1);
        run.d.cancelAll(&run.app, io);
        try t.expectEqual(conns * 8, run.app.recorded[3]);
        for (run.conns[0..conns]) |conn| pump.closeConn(conn);
        try t.expectEqual(0, loans(pump));
    }
}
