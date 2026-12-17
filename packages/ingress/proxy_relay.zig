//! Reverse-proxy forwarding, response re-framing, and queued upstream handoff for sluice-server.

const std = @import("std");
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const http_server = @import("http_server");
const state = @import("server_state.zig");
const endpoints = @import("endpoints.zig");

pub const default_connect_timeout_ms: u32 = 1_000;
pub const default_io_timeout_ms: u32 = 5_000;

fn bufferedDeadlineNs(route: *const http_server.proxy.ProxyRoute, admitted_ns: i64) i64 {
    const deadline = route.deadlineNs(admitted_ns);
    // Only an explicit idle timeout refreshes on progress. The inline pump must
    // still get control back even if the upstream trickles bytes indefinitely.
    if (route.idle_timeout_ms == null) return deadline;
    return @min(deadline, admitted_ns +| 5 * std.time.ns_per_s);
}

test "buffered idle refresh cannot extend the admission cap or a shorter route deadline" {
    const admitted = 3 * std.time.ns_per_s;
    var route = http_server.proxy.ProxyRoute{ .idle_timeout_ms = 60_000 };
    try std.testing.expectEqual(admitted + 5 * std.time.ns_per_s, bufferedDeadlineNs(&route, admitted));
    route.timeout_ms = 1_000;
    try std.testing.expectEqual(admitted + std.time.ns_per_s, bufferedDeadlineNs(&route, admitted));
    route.idle_timeout_ms = null;
    route.timeout_ms = 10_000;
    try std.testing.expectEqual(admitted + 10 * std.time.ns_per_s, bufferedDeadlineNs(&route, admitted));
}

pub const ProxyResult = struct { wire: []const u8, status: u16, valid_upstream: bool };

fn badGateway(message: []const u8) ProxyResult {
    return .{ .wire = message, .status = 502, .valid_upstream = false };
}

fn gatewayTimeout() ProxyResult {
    return .{
        .wire = "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 15\r\nConnection: close\r\n\r\ngateway timeout",
        .status = 504,
        .valid_upstream = false,
    };
}

// Both relay modes have already validated the upstream framing. For HEAD and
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

pub fn relayProxyResult(
    observation: *state.Observation,
    pump: *state.ServerPump,
    ev: http_server.stream_pump.HttpRequestEvent,
    method: http_wire.Method,
    slot: *state.StaticBufSlot,
    raw_buf: []u8,
    res: ProxyResult,
    allow_origin: ?[]const u8,
    vary_origin: bool,
) void {
    if (!res.valid_upstream) {
        state.StaticBufSlot.releaseFn(slot);
        if (ev.stream_id > 0 or method == .HEAD) {
            const sep = std.mem.indexOf(u8, res.wire, "\r\n\r\n");
            const err_body = if (sep) |s| res.wire[s + 4 ..] else "bad gateway";
            proxyFailure(observation, pump, ev, method, res.status, err_body);
        } else {
            observation.respondRaw(pump, ev, res.wire, res.status) catch {};
        }
        return;
    }

    const wire_ptr = @intFromPtr(res.wire.ptr);
    const buf_base = @intFromPtr(raw_buf.ptr);
    const wire_in_buf = (wire_ptr >= buf_base and wire_ptr < buf_base + raw_buf.len);
    const wire_off: usize = if (wire_in_buf) (wire_ptr - buf_base) else 0;
    if (!wire_in_buf or wire_off + res.wire.len > raw_buf.len) {
        state.StaticBufSlot.releaseFn(slot);
        proxyFailure(observation, pump, ev, method, 502, "bad upstream response framing");
        return;
    }

    if (ev.stream_id > 0) {
        const sep = std.mem.indexOf(u8, res.wire, "\r\n\r\n") orelse {
            state.StaticBufSlot.releaseFn(slot);
            proxyFailure(observation, pump, ev, method, 502, "incomplete upstream headers");
            return;
        };
        const up_head = res.wire[0..sep];
        const body_start: usize = sep + 4;
        const raw_body_len: usize = res.wire.len - body_start;
        const buf_body_start: usize = wire_off + body_start;

        const is_bodyless = method == .HEAD or res.status < 200 or res.status == 204 or res.status == 304;
        var resp = h2ResponseHead(up_head, res.status, method, allow_origin, vary_origin) catch {
            state.StaticBufSlot.releaseFn(slot);
            proxyFailure(observation, pump, ev, method, 502, "bad upstream response framing");
            return;
        };
        const is_chunked = endpoints.findHeaderValue(up_head, "Transfer-Encoding") != null;
        var bad_framing = false;
        var decoded_slice: []const u8 = res.wire[body_start..];
        if (is_bodyless) {
            decoded_slice = "";
        } else if (is_chunked) {
            if (raw_body_len > 0 and buf_body_start + raw_body_len <= raw_buf.len) {
                decoded_slice = state.origin_queue.decodeChunkedBodyInPlace(raw_buf[buf_body_start .. buf_body_start + raw_body_len]) catch blk: {
                    bad_framing = true;
                    break :blk "";
                };
            } else {
                bad_framing = true;
            }
        }

        if (bad_framing) {
            state.StaticBufSlot.releaseFn(slot);
            proxyFailure(observation, pump, ev, method, 502, "bad upstream response framing");
            return;
        }
        if (!is_bodyless) resp.body = .{ .slice = decoded_slice };

        const h2_inline_limit: usize = http_server.stream_pump.h2_resp_buf_bytes;
        if (decoded_slice.len > h2_inline_limit) {
            if (decoded_slice.len > slot.data.len) {
                state.StaticBufSlot.releaseFn(slot);
                proxyFailure(observation, pump, ev, method, 502, "upstream response too large");
                return;
            }
            @memcpy(slot.data[0..decoded_slice.len], decoded_slice);
            slot.start = 0;
            slot.len = decoded_slice.len;
            slot.off = 0;
            resp.body = .{ .stream = .{
                .ctx = slot,
                .nextFn = state.StaticBufSlot.nextFn,
                .releaseFn = state.StaticBufSlot.releaseFn,
            } };
            observation.respondOwned(pump, ev, &resp);
        } else {
            observation.respond(pump, ev, &resp) catch {};
            state.StaticBufSlot.releaseFn(slot);
        }
    } else {
        const raw_mut = raw_buf[wire_off .. wire_off + res.wire.len];
        const downstream = state.origin_queue.http1Response(raw_mut, method, allow_origin, vary_origin, &slot.data) catch {
            state.StaticBufSlot.releaseFn(slot);
            proxyFailure(observation, pump, ev, method, 502, "bad upstream response framing");
            return;
        };
        pump.respondRawOwned(ev.conn_id, downstream, slot, state.StaticBufSlot.releaseFn) catch {
            state.StaticBufSlot.releaseFn(slot);
            return;
        };
        observation.status = res.status;
    }
}

pub fn handleReverseProxy(
    io: std.Io,
    route: *const http_server.proxy.ProxyRoute,
    req_slice: []const u8,
    req_method: http_wire.Method,
    client_ip_v4: [4]u8,
    raw_out: []u8,
) ProxyResult {
    return handleReverseProxyWithTimeouts(
        io,
        route,
        req_slice,
        req_method,
        client_ip_v4,
        raw_out,
        default_connect_timeout_ms,
        default_io_timeout_ms,
    );
}

pub fn handleReverseProxyWithTimeouts(
    io: std.Io,
    route: *const http_server.proxy.ProxyRoute,
    req_slice: []const u8,
    req_method: http_wire.Method,
    client_ip_v4: [4]u8,
    raw_out: []u8,
    connect_timeout_ms: u32,
    io_timeout_ms: u32,
) ProxyResult {
    return handleReverseProxyAdmitted(&state.default_traffic, io, route, req_slice, req_method, client_ip_v4, raw_out, connect_timeout_ms, io_timeout_ms, @intCast(std.Io.Clock.awake.now(io).nanoseconds));
}

pub fn handleReverseProxyAdmitted(
    traffic: *state.Traffic,
    io: std.Io,
    route: *const http_server.proxy.ProxyRoute,
    req_slice: []const u8,
    req_method: http_wire.Method,
    client_ip_v4: [4]u8,
    raw_out: []u8,
    connect_timeout_ms: u32,
    io_timeout_ms: u32,
    admitted_ns: i64,
) ProxyResult {
    return handleReverseProxyAdmittedPeer(traffic, io, route, req_slice, req_method, .{ .ip_v4 = client_ip_v4, .port = 0 }, raw_out, connect_timeout_ms, io_timeout_ms, admitted_ns);
}

pub fn handleReverseProxyAdmittedPeer(
    traffic: *state.Traffic,
    io: std.Io,
    route: *const http_server.proxy.ProxyRoute,
    req_slice: []const u8,
    req_method: http_wire.Method,
    client: core_io.Address,
    raw_out: []u8,
    connect_timeout_ms: u32,
    io_timeout_ms: u32,
    admitted_ns: i64,
) ProxyResult {
    var client_ip_buf: core_io.Address.IpBuffer = undefined;
    const client_ip_str = client.formatIp(&client_ip_buf);

    var fwd_buf: [20480]u8 = undefined;
    const wire = http_server.proxy.formatUpstreamRequest(req_slice, route, client_ip_str, &fwd_buf) catch {
        return .{
            .wire = "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request",
            .status = 400,
            .valid_upstream = false,
        };
    };

    const up_ip = http_server.proxy.parseIpv4OrLocalhost(route.upstream_host.slice()) orelse {
        return badGateway("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad gateway");
    };
    const route_deadline = bufferedDeadlineNs(route, admitted_ns);
    const now = std.Io.Clock.awake.now(io).nanoseconds;
    if (now >= route_deadline) return gatewayTimeout();
    const effective_io_ms = if (io_timeout_ms == 0) default_io_timeout_ms else io_timeout_ms;
    const timeouts = route.ioTimeouts(@as(i64, connect_timeout_ms) * std.time.ns_per_ms, @as(i64, effective_io_ms) * std.time.ns_per_ms);
    const connect_deadline_ns = @min(route_deadline, now + timeouts.connect_ns);
    var up_stream = core_io.os_driver.TcpStream.connectBounded(io, .{
        .ip_v4 = up_ip,
        .port = route.upstream_port,
    }, connect_deadline_ns, null) catch |err| {
        if (err == error.ConnectionTimedOut or err == error.Timeout or err == error.ReadTimeout) {
            return gatewayTimeout();
        }
        return badGateway("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad gateway");
    };
    defer up_stream.close(io);
    if (!up_stream.setNonBlocking()) {
        return badGateway("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad gateway");
    }

    // The buffered fallback keeps its historical fixed post-connect budget
    // unless the route explicitly asks for an inactivity timeout.
    var io_deadline: i96 = @min(route_deadline, std.Io.Clock.awake.now(io).nanoseconds + timeouts.idle_ns);

    var sent: usize = 0;
    while (sent < wire.len) {
        const tick = std.Io.Clock.awake.now(io).nanoseconds;
        if (tick >= io_deadline) return gatewayTimeout();
        switch (up_stream.sendNonBlocking(wire[sent..])) {
            .bytes => |n| {
                sent += n;
                if (n > 0 and timeouts.explicit_idle) io_deadline = @min(route_deadline, tick + timeouts.idle_ns);
            },
            .would_block => up_stream.waitReady(io, false, true, io_deadline, null) catch |err| {
                if (err == error.ReadTimeout) return gatewayTimeout();
                return badGateway("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad gateway");
            },
            .err => return badGateway("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad gateway"),
        }
    }

    const too_large = badGateway("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 27\r\nConnection: close\r\n\r\nupstream response too large");
    const invalid_framing = badGateway("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 29\r\nConnection: close\r\n\r\nbad upstream response framing");
    var frame: state.origin_queue.Frame = .{};
    var total: usize = 0;
    var extra: [1]u8 = undefined;
    while (true) {
        const tick = std.Io.Clock.awake.now(io).nanoseconds;
        if (tick >= io_deadline) return gatewayTimeout();
        // At capacity an EOF-delimited response still needs a one-byte overflow probe.
        const dst: []u8 = if (total == raw_out.len) &extra else raw_out[total..];
        var eof = false;
        switch (up_stream.recvNonBlocking(dst)) {
            .bytes => |n| {
                if (n == 0) continue;
                if (total == raw_out.len) return too_large;
                total += n;
                if (timeouts.explicit_idle) io_deadline = @min(route_deadline, tick + timeouts.idle_ns);
            },
            .eof => eof = true,
            .would_block => {
                up_stream.waitReady(io, true, false, io_deadline, null) catch |err| {
                    if (err == error.ReadTimeout) return gatewayTimeout();
                    return badGateway("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad gateway");
                };
                continue;
            },
            .err => return badGateway("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad gateway"),
        }
        if (total == 0) return badGateway("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad gateway");
        const done = frame.bufferedComplete(raw_out[0..total], req_method, raw_out.len, eof) catch |err| {
            if (err == error.ResponseTooLarge) return too_large;
            return invalid_framing;
        };
        if (done) break;
    }

    // A final read can finish after the pre-read deadline check.
    if (std.Io.Clock.awake.now(io).nanoseconds >= io_deadline) return gatewayTimeout();
    _ = traffic.proxy_forwarded.fetchAdd(1, .monotonic);
    return .{ .wire = raw_out[frame.start..total], .status = frame.status, .valid_upstream = true };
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
            if (formatted.keep_alive) {
                try self.pump.beginReusablePushResponseHead(job.ev.conn_id, formatted.head, formatted.chunked, formatted.bodyless);
            } else {
                try self.pump.beginPushResponseHead(job.ev.conn_id, formatted.head, formatted.chunked, formatted.bodyless);
            }
            return;
        }

        const sep = std.mem.indexOf(u8, head.raw_head, "\r\n\r\n") orelse return error.InvalidResponse;
        const up_head = head.raw_head[0..sep];
        const resp = try h2ResponseHead(up_head, head.status, job.method, job.allow_origin, job.vary_origin);
        try self.pump.beginPushH2Response(job.ev.conn_id, job.ev.stream_id, &resp, head.bodyless);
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
        try self.pump.beginRawTunnel(job.ev.conn_id, formatted);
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
                const msg: []const u8 = if (status == 504) "gateway timeout" else if (status == 503) "service unavailable" else if (status == 400) "bad request" else "bad gateway";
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
