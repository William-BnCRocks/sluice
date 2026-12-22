//! Response framing and downstream handoff for queued upstream requests.

const std = @import("std");
const http_wire = @import("http_wire");
const http_server = @import("http_server");
const state = @import("server_state.zig");
const endpoints = @import("endpoints.zig");

pub const default_connect_timeout_ms: u32 = 1_000;
pub const default_io_timeout_ms: u32 = 5_000;

// The scheduler has already validated upstream framing. For HEAD and
// 304 the length describes the selected representation, even with no payload.
fn h2ResponseHead(up_head: []const u8, status: u16, method: http_wire.Method, allow_origin: ?[]const u8, vary_origin: bool) !http_server.Response {
    var resp = http_server.Response{ .status = status };
    var lines = std.mem.splitSequence(u8, up_head, "\r\n");
    _ = lines.next();
    var has_acao = false;
    var has_vary_origin = false;
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.InvalidResponse;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (http_server.proxy.isNamedInAnyConnectionHeader(up_head, name)) continue;
        if (std.ascii.eqlIgnoreCase(name, "Content-Type")) {
            if (resp.content_type == null) resp.content_type = value;
            continue;
        }
        if (std.ascii.eqlIgnoreCase(name, "Content-Length")) {
            if ((method != .HEAD and status != 304) or status < 200 or status == 204) continue;
            resp.representation_length = try std.fmt.parseInt(u64, value, 10);
            continue;
        }
        if (state.isHopByHopHeader(name)) continue;
        // Upstream fields cannot consume the two slots reserved for CORS below.
        if (resp.header_count >= http_server.response_headers_max - 2) return error.InvalidResponse;
        if (!resp.addHeader(name, value)) return error.InvalidResponse;
        if (std.ascii.eqlIgnoreCase(name, "Access-Control-Allow-Origin")) has_acao = true;
        if (std.ascii.eqlIgnoreCase(name, "Vary") and state.origin_queue.varyIncludesOriginOrStar(value)) has_vary_origin = true;
    }
    if (allow_origin) |ao| {
        if (!has_acao and !resp.addHeader("Access-Control-Allow-Origin", ao)) return error.InvalidResponse;
    }
    if (vary_origin and !has_vary_origin and !resp.addHeader("Vary", "Origin")) return error.InvalidResponse;
    return resp;
}

pub fn proxyFailure(observation: *state.Observation, pump: *state.ServerPump, ev: http_server.stream_pump.HttpRequestEvent, method: http_wire.Method, status: u16, message: []const u8) void {
    if (method == .HEAD and ev.stream_id == 0) {
        var buffer: [128]u8 = undefined;
        const code: std.http.Status = @fromBackingInt(@intCast(status));
        const head = std.fmt.bufPrint(&buffer, "HTTP/1.1 {d} {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{ status, code.phrase() orelse "Proxy Error", message.len }) catch unreachable;
        observation.respondRaw(pump, ev, head, status) catch {};
    } else {
        const response = http_server.Response{ .status = status, .body = if (method == .HEAD) .empty else .{ .slice = message } };
        observation.respond(pump, ev, &response) catch {};
    }
}

pub const QueuedProxyHandoff = struct {
    traffic: *state.Traffic = &state.default_traffic,
    io: std.Io,
    pump: *state.ServerPump,
    tick_ns: ?i64 = null,
    routing: ?*const state.Routing = null,

    pub fn replacement(self: QueuedProxyHandoff, ev: http_server.stream_pump.HttpRequestEvent, generation: [34]u8) ?state.origin_queue.Replacement {
        const table = self.routing orelse return null;
        const control = if (table.managed_routes) |*ctrl| ctrl else return null;
        if (!std.mem.eql(u8, &control.tag, &generation)) return null;
        // The forwarded request may have a stripped prefix. Match and format
        // again from the live downstream request, before any body was consumed.
        const request = self.pump.requestView(ev) orelse return null;
        const route = control.match(request.head.authority, request.head.path) orelse return null;
        if (route.admission_target == null) return null;
        return .{ .route = route, .request = request };
    }

    pub fn live(self: QueuedProxyHandoff, ev: http_server.stream_pump.HttpRequestEvent) bool {
        const now_ns = self.tick_ns orelse @as(i64, @intCast(@max(0, std.Io.Clock.awake.now(self.io).nanoseconds)));
        return self.pump.touchRequestIfLive(ev, now_ns);
    }

    pub fn readRequestBody(self: QueuedProxyHandoff, job: *const state.origin_queue.Job, dst: []u8) http_server.stream_pump.RequestBodyRead {
        const touch_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(self.io).nanoseconds));
        self.pump.touchConn(job.ev.conn_id, touch_ns);
        return self.pump.readRequestBody(job.ev.conn_id, job.ev.stream_id, dst);
    }

    pub fn abortRequestBody(self: QueuedProxyHandoff, job: *const state.origin_queue.Job) void {
        self.pump.abortRequestBody(job.ev.conn_id, job.ev.stream_id);
    }

    pub fn sendContinue(self: QueuedProxyHandoff, job: *const state.origin_queue.Job) void {
        const touch_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(self.io).nanoseconds));
        self.pump.touchConn(job.ev.conn_id, touch_ns);
        self.pump.sendInterimContinue(job.ev.conn_id, job.ev.stream_id);
    }

    pub fn beginStream(self: QueuedProxyHandoff, job: *const state.origin_queue.Job, head: state.origin_queue.ResponseHead) !void {
        const touch_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(self.io).nanoseconds));
        self.pump.touchConn(job.ev.conn_id, touch_ns);
        if (job.ev.stream_id == 0) {
            var head_buf: [http_wire.header_bytes_max + endpoints.cors_origin_bytes_max + 512]u8 = undefined;
            const formatted = try state.origin_queue.formatProxyResponseHead(
                head.raw_head,
                job.method,
                job.downstream_http11,
                job.downstream_keep_alive and self.pump.canReuseHttp1(job.ev.conn_id),
                job.allow_origin,
                job.vary_origin,
                &head_buf,
            );
            const sent = if (formatted.keep_alive)
                self.pump.beginReusablePushResponseHead(job.ev.conn_id, formatted.head, formatted.chunked, formatted.bodyless)
            else
                self.pump.beginPushResponseHead(job.ev.conn_id, formatted.head, formatted.chunked, formatted.bodyless);
            return sent catch |err| self.refused(job, err);
        }

        const sep = std.mem.indexOf(u8, head.raw_head, "\r\n\r\n") orelse return error.InvalidResponse;
        const up_head = head.raw_head[0..sep];
        const resp = try h2ResponseHead(up_head, head.status, job.method, job.allow_origin, job.vary_origin);
        self.pump.beginPushH2Response(job.ev.conn_id, job.ev.stream_id, &resp, head.bodyless) catch |err| {
            if (isH2HeadError(err)) return err;
            return self.refused(job, err);
        };
    }

    /// The pump formats HTTP/2 fields itself, so its bad or oversized upstream
    /// fields surface here. They are not transport refusals.
    fn isH2HeadError(err: anyerror) bool {
        return err == error.InvalidHeader or err == error.BufferTooSmall;
    }

    /// Counts a head the transport refused. The scheduler may still answer
    /// with an error response, which is a separate submission with its own count.
    fn refused(self: QueuedProxyHandoff, job: *const state.origin_queue.Job, err: anytype) @TypeOf(err) {
        self.traffic.responseFailed(job.admission.run_epoch, err);
        return err;
    }

    pub fn canPush(self: QueuedProxyHandoff, job: *const state.origin_queue.Job) bool {
        return self.pump.canPushResponse(job.ev.conn_id, job.ev.stream_id);
    }

    pub fn pushBody(self: QueuedProxyHandoff, job: *const state.origin_queue.Job, data: []const u8) !usize {
        const touch_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(self.io).nanoseconds));
        self.pump.touchConn(job.ev.conn_id, touch_ns);
        return self.pump.pushResponseBytes(job.ev.conn_id, job.ev.stream_id, data);
    }

    pub fn finishStream(self: QueuedProxyHandoff, job: *const state.origin_queue.Job) void {
        self.finishStreamWithTrailers(job, "");
    }

    pub fn finishStreamWithTrailers(self: QueuedProxyHandoff, job: *const state.origin_queue.Job, raw_trailers: []const u8) void {
        var observation: state.Observation = .{ .traffic = self.traffic, .admission = job.admission, .method = job.method, .status = job.response_status };
        defer observation.finish(self.io);
        const touch_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(self.io).nanoseconds));
        self.pump.touchConn(job.ev.conn_id, touch_ns);
        self.pump.finishPushResponseWithTrailers(job.ev.conn_id, job.ev.stream_id, raw_trailers) catch {
            self.pump.abortPushResponse(job.ev.conn_id, job.ev.stream_id);
            return;
        };
        _ = self.traffic.proxy_forwarded.fetchAdd(1, .monotonic);
    }

    pub fn abortStream(self: QueuedProxyHandoff, job: *const state.origin_queue.Job) void {
        var observation: state.Observation = .{ .traffic = self.traffic, .admission = job.admission, .method = job.method };
        defer observation.finish(self.io);
        self.pump.abortPushResponse(job.ev.conn_id, job.ev.stream_id);
    }

    pub fn beginTunnel(self: QueuedProxyHandoff, job: *const state.origin_queue.Job, raw_head: []const u8) !void {
        const touch_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(self.io).nanoseconds));
        self.pump.touchConn(job.ev.conn_id, touch_ns);
        var head_buf: [http_wire.header_bytes_max]u8 = undefined;
        const formatted = try http_server.proxy.formatDownstreamUpgradeHead(raw_head, &head_buf);
        self.pump.beginRawTunnel(job.ev.conn_id, formatted) catch |err| return self.refused(job, err);
    }

    pub fn readTunnelBytes(self: QueuedProxyHandoff, job: *const state.origin_queue.Job, dst: []u8) http_server.stream_pump.RequestBodyRead {
        const touch_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(self.io).nanoseconds));
        self.pump.touchConn(job.ev.conn_id, touch_ns);
        return self.pump.readTunnelBytes(job.ev.conn_id, dst);
    }

    pub fn canWriteTunnel(self: QueuedProxyHandoff, job: *const state.origin_queue.Job) bool {
        return self.pump.canWriteTunnel(job.ev.conn_id);
    }

    pub fn writeTunnelBytes(self: QueuedProxyHandoff, job: *const state.origin_queue.Job, data: []const u8) !usize {
        const touch_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(self.io).nanoseconds));
        self.pump.touchConn(job.ev.conn_id, touch_ns);
        return self.pump.writeTunnelBytes(job.ev.conn_id, data);
    }

    pub fn finishTunnel(self: QueuedProxyHandoff, job: *const state.origin_queue.Job) void {
        var observation: state.Observation = .{ .traffic = self.traffic, .admission = job.admission, .method = job.method, .status = job.response_status };
        defer observation.finish(self.io);
        const touch_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(self.io).nanoseconds));
        self.pump.touchConn(job.ev.conn_id, touch_ns);
        self.pump.closeTunnel(job.ev.conn_id);
        _ = self.traffic.proxy_forwarded.fetchAdd(1, .monotonic);
    }

    pub fn abortTunnel(self: QueuedProxyHandoff, job: *const state.origin_queue.Job) void {
        var observation: state.Observation = .{ .traffic = self.traffic, .admission = job.admission, .method = job.method };
        defer observation.finish(self.io);
        self.pump.closeTunnel(job.ev.conn_id);
    }

    pub fn complete(self: QueuedProxyHandoff, job: *const state.origin_queue.Job, result: state.origin_queue.Result) void {
        var observation: state.Observation = .{ .traffic = self.traffic, .admission = job.admission, .method = job.method };
        defer observation.finish(self.io);
        const touch_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(self.io).nanoseconds));
        if (job.req_body_streaming) self.pump.abortRequestBody(job.ev.conn_id, job.ev.stream_id);
        switch (result) {
            .canceled => {},
            .failed => |status| {
                self.pump.touchConn(job.ev.conn_id, touch_ns);
                const msg: []const u8 = switch (status) {
                    504 => "gateway timeout",
                    503 => "service unavailable",
                    413 => "payload too large",
                    400 => "bad request",
                    else => "bad gateway",
                };
                proxyFailure(&observation, self.pump, job.ev, job.method, status, msg);
            },
        }
    }
};

test "H2 relay preserves repeated Set-Cookie and long names with both CORS slots" {
    var buffer: [8192]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    try writer.writeAll("HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2");
    const name: [65]u8 = @splat('X');
    for (2..64) |_| try writer.print("\r\n{s}: v", .{&name});
    const resp = try h2ResponseHead(writer.buffered(), 200, .GET, "https://example.test", true);
    try std.testing.expectEqual(66, resp.header_count);
    try std.testing.expectEqualStrings("a=1", resp.headers[0].value);
    try std.testing.expectEqualStrings("b=2", resp.headers[1].value);
    try std.testing.expectEqualStrings(&name, resp.headers[63].name);
    try std.testing.expectEqualStrings("Access-Control-Allow-Origin", resp.headers[64].name);
    try std.testing.expectEqualStrings("Vary", resp.headers[65].name);
    try writer.writeAll("\r\nX-Extra: rejected");
    try std.testing.expectError(error.InvalidResponse, h2ResponseHead(writer.buffered(), 200, .GET, null, false));
}

test "a proxied head refused by the transport is counted once before any fallback" {
    const t = std.testing;
    const traffic = try t.allocator.create(state.Traffic);
    defer t.allocator.destroy(traffic);
    traffic.* = .{};
    const pump = try t.allocator.create(state.ServerPump);
    defer t.allocator.destroy(pump);
    state.testEmptyConnectionTable(pump);
    const handoff: QueuedProxyHandoff = .{ .traffic = traffic, .io = t.io, .pump = pump };
    var job: state.origin_queue.Job = .{
        .admission = traffic.admit(t.io),
        .ev = .{ .conn_id = 7, .slot_idx = 0, .stream_id = 0, .raw_len = 0, .now_ns = 0 },
        .generation = @splat('a'),
        .allow_origin = null,
        .vary_origin = false,
        .method = .GET,
        .sequence = 1,
        .retry_safe = false,
        .deadline = 0,
        .total_deadline = 0,
        .timeouts = .{ .connect_ns = 1, .idle_ns = 1, .explicit_idle = false },
        .forwarded = "",
    };
    var head: state.origin_queue.ResponseHead = .{
        .status = 200,
        .raw_head = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n",
        .content_length = 2,
        .chunked = false,
        .bodyless = false,
    };

    try t.expectError(error.UnknownConn, handoff.beginStream(&job, head));
    try t.expectEqual(1, traffic.response_failures.get(.client_gone));
    const upgrade = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
    try t.expectError(error.UnknownConn, handoff.beginTunnel(&job, upgrade));
    try t.expectEqual(2, traffic.response_failures.get(.client_gone));
    // The fallback is a submission of its own.
    handoff.complete(&job, .{ .failed = 502 });
    try t.expectEqual(3, traffic.response_failures.get(.client_gone));

    // Core and TLS-only builds refuse every HTTP/2 submission.
    job.ev.stream_id = 1;
    const h2_error = if (@import("build_options").enable_h2) error.UnknownConn else error.H2Disabled;
    const h2_reason: @TypeOf(traffic.response_failures).Key = .fromError(h2_error);
    const before = traffic.response_failures.get(h2_reason);
    try t.expectError(h2_error, handoff.beginStream(&job, head));
    try t.expectEqual(before + 1, traffic.response_failures.get(h2_reason));

    // Formatting errors never reached the transport.
    const counted = traffic.response_failures;
    head.raw_head = "HTTP/1.1 200 OK\r\nno colon\r\n\r\n";
    try t.expectError(error.InvalidResponse, handoff.beginStream(&job, head));
    job.ev.stream_id = 0;
    try t.expect(std.meta.isError(handoff.beginStream(&job, head)));
    try t.expect(std.meta.isError(handoff.beginTunnel(&job, head.raw_head)));
    try t.expect(QueuedProxyHandoff.isH2HeadError(error.InvalidHeader));
    try t.expect(!QueuedProxyHandoff.isH2HeadError(error.H2SubmitFailed));
    try t.expectEqual(counted, traffic.response_failures);

    // A refusal that outlives its run is dropped.
    traffic.reset();
    head.raw_head = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n";
    try t.expectError(error.UnknownConn, handoff.beginStream(&job, head));
    try t.expectEqual(0, traffic.response_failures.get(.client_gone));
}
