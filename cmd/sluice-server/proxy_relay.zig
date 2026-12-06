//! Reverse-proxy forwarding, response re-framing, and queued upstream handoff for sluice-server.

const std = @import("std");
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const http_server = @import("http_server");
const state = @import("server_state.zig");
const endpoints = @import("endpoints.zig");

pub const ProxyResult = struct { wire: []const u8, status: u16, valid_upstream: bool };

pub fn relayProxyResult(observation: *state.Observation, pump: *state.ServerPump, ev: http_server.stream_pump.HttpRequestEvent, method: http_wire.Method, slot: *state.StaticBufSlot, res: ProxyResult, allow_origin: ?[]const u8) void {
    if (!res.valid_upstream) {
        state.StaticBufSlot.releaseFn(slot);
        if (ev.stream_id > 0) {
            const sep = std.mem.indexOf(u8, res.wire, "\r\n\r\n");
            const err_body = if (sep) |s| res.wire[s + 4 ..] else "bad gateway";
            const bad = http_server.Response{ .status = res.status, .body = .{ .slice = err_body } };
            observation.respond(pump, ev, &bad) catch {};
        } else {
            observation.respondRaw(pump, ev, res.wire, res.status) catch {};
        }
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
        const wire_ptr = @intFromPtr(res.wire.ptr);
        const slot_base = @intFromPtr(&slot.data[0]);
        const wire_in_slot = (wire_ptr >= slot_base and wire_ptr < slot_base + slot.data.len);
        const wire_slot_off: usize = if (wire_in_slot) (wire_ptr - slot_base) else 0;
        const slot_body_start: usize = wire_slot_off + body_start;

        var resp = http_server.Response{
            .status = res.status,
            .content_type = if (http_server.proxy.isNamedInAnyConnectionHeader(up_head, "Content-Type")) null else endpoints.findHeaderValue(up_head, "Content-Type"),
        };

        var is_chunked = false;
        var bad_framing = false;

        const first_crlf_opt = std.mem.indexOf(u8, up_head, "\r\n");
        const hdr_section = if (first_crlf_opt) |idx| up_head[idx + 2 ..] else "";
        if (hdr_section.len > 0) {
            var hdr_it = std.mem.splitSequence(u8, hdr_section, "\r\n");
            while (hdr_it.next()) |line| {
                if (line.len == 0) continue;
                const colon = std.mem.indexOfScalar(u8, line, ':') orelse {
                    bad_framing = true;
                    break;
                };
                const hname = std.mem.trim(u8, line[0..colon], " \t");
                const hval = std.mem.trim(u8, line[colon + 1 ..], " \t");
                if (std.ascii.eqlIgnoreCase(hname, "Transfer-Encoding")) {
                    is_chunked = true;
                    continue;
                }
                if (std.ascii.eqlIgnoreCase(hname, "Content-Length")) continue;
                if (state.isHopByHopHeader(hname) or http_server.proxy.isNamedInAnyConnectionHeader(up_head, hname)) continue;
                if (!resp.addHeader(hname, hval)) {
                    bad_framing = true;
                    break;
                }
            }
        }

        const is_bodyless = (method == .HEAD or (res.status >= 100 and res.status < 200) or res.status == 204 or res.status == 304);
        var decoded_slice: []const u8 = res.wire[body_start..];
        if (is_bodyless) {
            decoded_slice = "";
        } else if (!bad_framing and is_chunked) {
            if (wire_in_slot and raw_body_len > 0 and slot_body_start + raw_body_len <= slot.data.len) {
                decoded_slice = state.origin_queue.decodeChunkedBodyInPlace(slot.data[slot_body_start .. slot_body_start + raw_body_len]) catch blk: {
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
        resp.body = .{ .slice = decoded_slice };
        if (allow_origin) |ao| {
            if (endpoints.findHeaderValue(up_head, "Access-Control-Allow-Origin") == null) {
                _ = resp.addHeader("Access-Control-Allow-Origin", ao);
            }
        }

        const h2_inline_limit: usize = http_server.stream_pump.h2_resp_buf_bytes;
        if (wire_in_slot and decoded_slice.len > h2_inline_limit) {
            slot.start = slot_body_start;
            slot.len = decoded_slice.len;
            slot.off = 0;
            resp.body = .{ .stream = .{
                .ctx = slot,
                .nextFn = state.StaticBufSlot.nextFn,
                .releaseFn = state.StaticBufSlot.releaseFn,
            } };
            observation.respond(pump, ev, &resp) catch |err| {
                if (err != error.H2SubmitFailed) state.StaticBufSlot.releaseFn(slot);
            };
        } else {
            observation.respond(pump, ev, &resp) catch {};
            state.StaticBufSlot.releaseFn(slot);
        }
    } else {
        const wire_ptr = @intFromPtr(res.wire.ptr);
        const slot_base = @intFromPtr(&slot.data[0]);
        const wire_in_slot = (wire_ptr >= slot_base and wire_ptr < slot_base + slot.data.len);
        const wire_slot_off: usize = if (wire_in_slot) (wire_ptr - slot_base) else 0;
        if (!wire_in_slot or wire_slot_off + res.wire.len > slot.data.len) {
            state.StaticBufSlot.releaseFn(slot);
            proxyFailure(observation, pump, ev, method, 502, "bad upstream response framing");
            return;
        }
        const out_slot = state.acquireStaticBufSlot() orelse {
            state.StaticBufSlot.releaseFn(slot);
            proxyFailure(observation, pump, ev, method, 503, "proxy buffers busy");
            return;
        };
        const raw_mut = slot.data[wire_slot_off .. wire_slot_off + res.wire.len];
        const downstream = state.origin_queue.http1Response(raw_mut, method, allow_origin, &out_slot.data) catch {
            state.StaticBufSlot.releaseFn(slot);
            state.StaticBufSlot.releaseFn(out_slot);
            proxyFailure(observation, pump, ev, method, 502, "bad upstream response framing");
            return;
        };
        state.StaticBufSlot.releaseFn(slot);
        pump.respondRawOwned(ev.conn_id, downstream, out_slot, state.StaticBufSlot.releaseFn) catch {
            state.StaticBufSlot.releaseFn(out_slot);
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
    var client_ip_buf: [24]u8 = undefined;
    const client_ip_str = std.fmt.bufPrint(
        &client_ip_buf,
        "{d}.{d}.{d}.{d}",
        .{ client_ip_v4[0], client_ip_v4[1], client_ip_v4[2], client_ip_v4[3] },
    ) catch "127.0.0.1";

    var fwd_buf: [20480]u8 = undefined;
    const wire = http_server.proxy.formatUpstreamRequest(req_slice, route, client_ip_str, &fwd_buf) catch {
        return .{
            .wire = "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request",
            .status = 400,
            .valid_upstream = false,
        };
    };

    const up_ip = http_server.proxy.parseIpv4OrLocalhost(route.upstream_host.slice()) orelse {
        return .{
            .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad gateway",
            .status = 502,
            .valid_upstream = false,
        };
    };
    const connect_deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 1_000) * @as(i96, std.time.ns_per_ms);
    var up_stream = core_io.os_driver.TcpStream.connectBounded(io, .{
        .ip_v4 = up_ip,
        .port = route.upstream_port,
    }, connect_deadline_ns, null) catch |err| {
        if (err == error.ReadTimeout or err == error.ConnectTimeout) {
            return .{
                .wire = "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 15\r\nConnection: close\r\n\r\ngateway timeout",
                .status = 504,
                .valid_upstream = false,
            };
        }
        return .{
            .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad gateway",
            .status = 502,
            .valid_upstream = false,
        };
    };
    defer up_stream.close(io);

    const host_hash = std.hash.Wyhash.hash(0, route.upstream_host.slice()) ^ @as(u64, route.upstream_port);
    const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
    state.lockState();
    const conn_id = state.global_proxy_pool.acquire(host_hash, now_ns) orelse (@as(u64, @intCast(@max(1, up_stream.handle()))) + 1);
    state.unlockState();
    defer {
        state.lockState();
        state.global_proxy_pool.release(host_hash, conn_id, now_ns) catch {};
        state.unlockState();
    }

    up_stream.writeAll(io, wire) catch {
        return .{
            .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad gateway",
            .status = 502,
            .valid_upstream = false,
        };
    };

    var total: usize = 0;
    while (total < raw_out.len) {
        const n = up_stream.read(io, raw_out[total..]) catch break;
        if (n == 0) break;
        total += n;
    }
    if (total == raw_out.len) {
        var extra: [1]u8 = undefined;
        const more = up_stream.read(io, &extra) catch 0;
        if (more > 0) {
            return .{
                .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 27\r\nConnection: close\r\n\r\nupstream response too large",
                .status = 502,
                .valid_upstream = false,
            };
        }
    }
    if (total == 0) {
        return .{
            .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad gateway",
            .status = 502,
            .valid_upstream = false,
        };
    }

    // Validate HTTP/1.1 response framing from upstream before relaying (no smuggling in either direction),
    // skipping up to 8 1xx interim response heads (except 101 Switching Protocols).
    var resp_start: usize = 0;
    var parsed_resp: http_wire.ParsedResponse = undefined;
    var interim_seen: u32 = 0;
    while (true) {
        if (resp_start >= total) {
            return .{
                .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 29\r\nConnection: close\r\n\r\nbad upstream response framing",
                .status = 502,
                .valid_upstream = false,
            };
        }
        const rem_len = total - resp_start;
        const head_check = raw_out[resp_start .. resp_start + @min(rem_len, http_wire.header_bytes_max)];
        parsed_resp = http_wire.parseHttp1ResponseHead(head_check) catch {
            return .{
                .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 29\r\nConnection: close\r\n\r\nbad upstream response framing",
                .status = 502,
                .valid_upstream = false,
            };
        };
        if (parsed_resp.status >= 100 and parsed_resp.status < 200 and parsed_resp.status != 101) {
            interim_seen += 1;
            if (interim_seen > 8) {
                return .{
                    .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 29\r\nConnection: close\r\n\r\nbad upstream response framing",
                    .status = 502,
                    .valid_upstream = false,
                };
            }
            resp_start += parsed_resp.body_offset;
            continue;
        }
        break;
    }
    const body_start: usize = resp_start + parsed_resp.body_offset;
    const raw_body_len: usize = total - body_start;
    const is_bodyless = (req_method == .HEAD or (parsed_resp.status >= 100 and parsed_resp.status < 200) or parsed_resp.status == 204 or parsed_resp.status == 304);
    if (is_bodyless) {
        if (raw_body_len != 0) {
            return .{
                .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 29\r\nConnection: close\r\n\r\nbad upstream response framing",
                .status = 502,
                .valid_upstream = false,
            };
        }
    } else if (parsed_resp.chunked) {
        var dec = http_wire.ChunkedDecoder{};
        var tmp: [4096]u8 = undefined;
        var rpos: usize = 0;
        const enc = raw_out[body_start..total];
        while (!dec.isDone()) {
            if (rpos >= enc.len) {
                return .{
                    .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 29\r\nConnection: close\r\n\r\nbad upstream response framing",
                    .status = 502,
                    .valid_upstream = false,
                };
            }
            const step = dec.feed(enc[rpos..], &tmp) catch {
                return .{
                    .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 29\r\nConnection: close\r\n\r\nbad upstream response framing",
                    .status = 502,
                    .valid_upstream = false,
                };
            };
            if (step.consumed == 0 and step.written == 0 and !dec.isDone()) {
                return .{
                    .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 29\r\nConnection: close\r\n\r\nbad upstream response framing",
                    .status = 502,
                    .valid_upstream = false,
                };
            }
            rpos += step.consumed;
        }
        if (rpos != enc.len) {
            return .{
                .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 29\r\nConnection: close\r\n\r\nbad upstream response framing",
                .status = 502,
                .valid_upstream = false,
            };
        }
    } else if (parsed_resp.content_length) |cl| {
        if (raw_body_len != @as(usize, @intCast(cl))) {
            return .{
                .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 29\r\nConnection: close\r\n\r\nbad upstream response framing",
                .status = 502,
                .valid_upstream = false,
            };
        }
    }

    _ = state.global_proxy_forwarded.fetchAdd(1, .monotonic);
    return .{ .wire = raw_out[resp_start..total], .status = parsed_resp.status, .valid_upstream = true };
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
    io: std.Io,
    pump: *state.ServerPump,

    pub fn live(self: QueuedProxyHandoff, ev: http_server.stream_pump.HttpRequestEvent) bool {
        return self.pump.requestBytes(ev) != null;
    }

    pub fn complete(self: QueuedProxyHandoff, job: *const state.origin_queue.Job, result: state.origin_queue.Result) void {
        var observation: state.Observation = .{ .admission = job.admission, .method = job.method };
        defer observation.finish(self.io);
        switch (result) {
            .canceled => {},
            .failed => |status| proxyFailure(&observation, self.pump, job.ev, job.method, status, if (status == 504) "gateway timeout" else "bad gateway"),
            .response => |response| {
                const slot = state.acquireStaticBufSlot() orelse {
                    proxyFailure(&observation, self.pump, job.ev, job.method, 503, "proxy buffers busy");
                    return;
                };
                if (job.ev.stream_id == 0) {
                    const downstream = state.origin_queue.http1Response(response.bytes, job.method, job.allow_origin, &slot.data) catch {
                        state.StaticBufSlot.releaseFn(slot);
                        proxyFailure(&observation, self.pump, job.ev, job.method, 502, "invalid upstream response");
                        return;
                    };
                    self.pump.respondRawOwned(job.ev.conn_id, downstream, slot, state.StaticBufSlot.releaseFn) catch {
                        state.StaticBufSlot.releaseFn(slot);
                        return;
                    };
                    observation.status = response.status;
                } else {
                    @memcpy(slot.data[0..response.bytes.len], response.bytes);
                    relayProxyResult(&observation, self.pump, job.ev, job.method, slot, .{ .wire = slot.data[0..response.bytes.len], .status = response.status, .valid_upstream = true }, job.allow_origin);
                }
                _ = state.global_proxy_forwarded.fetchAdd(1, .monotonic);
            },
        }
    }
};
