//! stream_pump_io: Byte-stream I/O, HTTP/1 framing/response emission, body-stream pumping, and poller loop for `StreamPump`.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const http_server = @import("root.zig");
const wire = @import("stream_pump_wire.zig");

/// Borrowed for one wait. Only the caller consumes I/O on this socket.
pub const WakeInterest = struct {
    fd: core_io.poller.SocketHandle,
    read: bool = false,
    write: bool = false,
    /// Reports no readiness on this wait, including timeout or interruption.
    quiet: ?*bool = null,
};

const ConnId = wire.ConnId;
const RequestBodyRead = wire.RequestBodyRead;
const ConnMode = wire.ConnMode;
const CloseReason = wire.CloseReason;
const req_buf_bytes = wire.req_buf_bytes;
const tx_buf_bytes = wire.tx_buf_bytes;
const h1_resp_head_bytes = wire.h1_resp_head_bytes;
/// Longer `.slice` bodies are borrowed until sent. Shorter ones are copied with the head.
const inline_body_bytes = 8192;
const isHeadRequestBytes = wire.isHeadRequestBytes;
const isBodylessStatus = wire.isBodylessStatus;
const formatResponseHead = wire.formatResponseHead;
const releaseResponseBodyIfStream = wire.releaseResponseBodyIfStream;
const normalizeDechunkedRequest = wire.normalizeDechunkedRequest;

const PollResult = struct {
    woke: bool,
    now_ns: i64,
};

pub fn ListenerPoll(comptime Pump: type) type {
    return struct {
        pump: *Pump,
        partial: ?*std.StaticBitSet(Pump.max_conns_count),

        pub fn touchRequestIfLive(self: *@This(), ev: wire.HttpRequestEvent, ns: i64) bool {
            return self.pump.touchRequestIfLive(ev, ns);
        }

        pub fn stepPollWithWake(self: *@This(), io: std.Io, listener: *core_io.os_driver.TcpListener, ms: i32, ns: i64, comptime capacity: usize, wakes: []const WakeInterest) bool {
            return self.poll(io, listener, ms, ns, capacity, wakes).woke;
        }

        pub fn poll(self: @This(), io: std.Io, listener: *core_io.os_driver.TcpListener, ms: i32, ns: i64, comptime capacity: usize, wakes: []const WakeInterest) PollResult {
            return Ops(Pump).poll(self.pump, io, listener, ms, ns, capacity, wakes, self.partial, .awake);
        }
    };
}

pub fn Ops(comptime Self: type) type {
    const use_h2 = Self.use_h2;
    const max_conns = Self.max_conns_count;
    const ConnSlot = Self.ConnSlot;
    const max_events = Self.max_events_count;

    return struct {
        pub fn feedRaw(self: *Self, conn_id: ConnId, wire_bytes: []const u8, now_ns: i64) !usize {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (wire_bytes.len == 0) return 0;

            var payload = wire_bytes;
            var consumed_total: usize = 0;

            if (!slot.proxy_v2_done) {
                if (!self.isTrustedProxyPeer(slot.peer_addr)) {
                    if (self.proxy_v2_mode.requiredHeader()) {
                        self.releaseSlot(slot, true, .bad_request);
                        return consumed_total;
                    }
                    slot.proxy_v2_done = true;
                }
            }

            if (!slot.proxy_v2_done and self.proxy_v2_mode == .required_v1_or_v2 and
                (if (slot.proxy_v2_len == 0) payload[0] else slot.proxy_v2_buf[0]) == 'P')
            {
                // UNKNOWN is shorter than the fixed v2 prefix. Never consume
                // bytes past the newline, even with a coalesced ClientHello.
                const room = core_io.proxy_v1.header_bytes_max - slot.proxy_v2_len;
                const part = payload[0..@min(room, payload.len)];
                const take = if (std.mem.indexOfScalar(u8, part, '\n')) |end| end + 1 else part.len;
                @memcpy(slot.proxy_v2_buf[slot.proxy_v2_len..][0..take], part[0..take]);
                slot.proxy_v2_len += @intCast(take);
                consumed_total += take;
                payload = payload[take..];
                const hdr = core_io.proxy_v1.parse(slot.proxy_v2_buf[0..slot.proxy_v2_len]) catch |err| switch (err) {
                    error.Incomplete => return consumed_total,
                    else => {
                        self.releaseSlot(slot, true, .bad_request);
                        return consumed_total;
                    },
                };
                slot.applyProxyIdentity(hdr.command, hdr.endpoint);
                slot.last_activity_ns = now_ns;
            }

            if (!slot.proxy_v2_done) {
                if (slot.proxy_v2_len < core_io.proxy_v2.header_fixed_bytes and payload.len > 0) {
                    const need_fixed = @as(usize, core_io.proxy_v2.header_fixed_bytes) - slot.proxy_v2_len;
                    const take_fixed = @min(need_fixed, payload.len);
                    @memcpy(
                        slot.proxy_v2_buf[slot.proxy_v2_len .. slot.proxy_v2_len + take_fixed],
                        payload[0..take_fixed],
                    );
                    slot.proxy_v2_len += @intCast(take_fixed);
                    consumed_total += take_fixed;
                    payload = payload[take_fixed..];
                }

                const fixed_slice = slot.proxy_v2_buf[0..slot.proxy_v2_len];
                const cmp_len = @min(fixed_slice.len, core_io.proxy_v2.signature.len);
                if (!std.mem.eql(u8, fixed_slice[0..cmp_len], core_io.proxy_v2.signature[0..cmp_len])) {
                    if (self.proxy_v2_mode == .optional) {
                        slot.proxy_v2_done = true;
                        const pushed = slot.filter.feedRaw(fixed_slice);
                        slot.last_activity_ns = now_ns;
                        slot.proxy_v2_len = 0;
                        if (pushed < fixed_slice.len) {
                            stepSlot(self, idx, now_ns);
                            return consumed_total;
                        }
                    } else {
                        self.releaseSlot(slot, true, .bad_request);
                        return consumed_total;
                    }
                }

                if (!slot.proxy_v2_done) {
                    if (slot.proxy_v2_len < core_io.proxy_v2.header_fixed_bytes) {
                        return consumed_total;
                    }
                    const declared_payload_len: usize = std.mem.readInt(u16, slot.proxy_v2_buf[14..16], .big);
                    if (declared_payload_len > core_io.proxy_v2.payload_bytes_max) {
                        self.releaseSlot(slot, true, .bad_request);
                        return consumed_total;
                    }
                    const target_len: usize = @as(usize, core_io.proxy_v2.header_fixed_bytes) + declared_payload_len;
                    if (slot.proxy_v2_len < target_len and payload.len > 0) {
                        const need_body = target_len - slot.proxy_v2_len;
                        const take_body = @min(need_body, payload.len);
                        @memcpy(
                            slot.proxy_v2_buf[slot.proxy_v2_len .. slot.proxy_v2_len + take_body],
                            payload[0..take_body],
                        );
                        slot.proxy_v2_len += @intCast(take_body);
                        consumed_total += take_body;
                        payload = payload[take_body..];
                    }
                    const hdr = core_io.proxy_v2.parse(slot.proxy_v2_buf[0..slot.proxy_v2_len]) catch |err| switch (err) {
                        error.Incomplete => return consumed_total,
                        else => {
                            self.releaseSlot(slot, true, .bad_request);
                            return consumed_total;
                        },
                    };
                    assert(hdr.consumed_bytes == target_len);
                    slot.applyProxyIdentity(hdr.command, hdr.endpoint);
                    slot.last_activity_ns = now_ns;
                }
            }

            if (slot.close_after_flush and !slot.handshake_done) return consumed_total;

            if (payload.len > 0) {
                const written = slot.filter.feedRaw(payload);
                consumed_total += written;
                if (written > 0) {
                    if (slot.mode == .http1 and slot.hasPendingH1Request() and (!slot.req_body_streaming or slot.req_body_eof)) {
                        slot.http1_extra_input = true;
                    }
                    // Input after an HTTP/2 connection error is only discarded, and must
                    // not keep a peer alive that never reads our GOAWAY.
                    const failed = if (comptime use_h2) (if (slot.h2_sess) |session| session.hasFailed() else false) else false;
                    if (!failed) slot.last_activity_ns = now_ns;
                    if (comptime use_h2) {
                        if (slot.handshake_done and slot.mode == .http2 and !slot.hasAnyActiveH2Stream() and slot.request_started_ns == null) {
                            slot.request_started_ns = now_ns;
                        }
                    }
                }
            }

            if (consumed_total > 0) {
                stepSlot(self, idx, now_ns);
            }
            return consumed_total;
        }

        /// Alias for `feedRaw` preserving `TlsPump` ergonomics.
        pub fn drainRaw(self: *Self, conn_id: ConnId, out_buf: []u8) usize {
            const idx = self.findSlotIndex(conn_id) orelse return 0;
            const slot = &self.slots[idx];
            if (slot.mode == .http2) Self.h2_ops.flushH2Tx(self, slot);
            if (!slot.active) return 0;
            pumpBodyStream(self, slot);
            if (!slot.active) return 0;
            drainFilterIntoTx(self, slot);
            if (slot.tx_off >= slot.tx_len) {
                if (slot.close_after_flush and !slot.retained_for_drain and !slot.hasPendingH1Request() and !slot.hasDispatchedH2Stream() and !slot.hasPendingTx()) {
                    self.releaseSlot(slot, true, slot.close_reason);
                }
                return 0;
            }
            const avail = slot.tx_len - slot.tx_off;
            const n = @min(avail, out_buf.len);
            @memcpy(out_buf[0..n], slot.tx_buf[slot.tx_off .. slot.tx_off + n]);
            slot.tx_off += @intCast(n);
            if (slot.tx_off == slot.tx_len) {
                slot.tx_off = 0;
                slot.tx_len = 0;
                if (slot.mode == .http2) Self.h2_ops.flushH2Tx(self, slot);
                if (!slot.active) return n;
                pumpBodyStream(self, slot);
                if (!slot.active) return n;
                drainFilterIntoTx(self, slot);
                if (slot.close_after_flush and !slot.retained_for_drain and !slot.hasPendingH1Request() and !slot.hasDispatchedH2Stream() and !slot.hasPendingTx()) {
                    self.releaseSlot(slot, true, slot.close_reason);
                }
            }
            return n;
        }

        /// Formats a head for a connection that stays open, or null when the response needs the
        /// closing path: it is malformed, or a body that must be copied now would not fit.
        fn reusableHead(resp: *const http_server.Response, buf: *[h1_resp_head_bytes]u8) ?[]const u8 {
            if (resp.status < 200) return null;
            const head = wire.formatResponseHeadFor(resp, true, buf) catch return null;
            return switch (resp.body) {
                .slice => |s| if (s.len <= inline_body_bytes and s.len > buf.len - head.len) null else head,
                .file_region => |fr| if (builtin.os.tag == .windows and fr.len > 0) null else head,
                .empty, .stream => head,
            };
        }

        // The request stays dispatched until the last response byte is flushed. Then
        // `drainFilterIntoTx` readies the slot for the next request.
        fn respondKeepAlive(self: *Self, slot: *ConnSlot, resp: *const http_server.Response, buf: []u8, head: []const u8, bodyless: bool) !void {
            slot.http1_reuse = .pushing;
            slot.close_reason = .response_sent;
            var first = head;
            var body: wire.BodyStreamState = .none;
            if (bodyless) {
                releaseResponseBodyIfStream(resp);
            } else switch (resp.body) {
                .empty => {},
                .slice => |s| if (s.len <= inline_body_bytes) {
                    @memcpy(buf[head.len..][0..s.len], s);
                    first = buf[0 .. head.len + s.len];
                } else {
                    body = .{ .slice = .{ .data = s, .off = 0 } };
                },
                .file_region => |fr| body = .{ .file_region = .{ .fd = fr.fd, .offset = fr.offset, .remaining = fr.len } },
                .stream => |st| body = .{ .stream = .{ .ctx = st.ctx, .nextFn = st.nextFn, .releaseFn = st.releaseFn } },
            }
            slot.body_stream = body;
            try writePush(self, slot, first);
            if (body == .none) finishBodyStream(slot);
            pumpBodyStream(self, slot);
            if (slot.active) {
                drainFilterIntoTx(self, slot);
                self.flushPendingEvents();
            }
        }

        /// Alias for `drainRaw` preserving `TlsPump` ergonomics.
        pub fn respondHttp1WithStatus(self: *Self, conn_id: ConnId, resp: *const http_server.Response) !u16 {
            const status = resp.status;
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (!slot.handshake_done) return error.HandshakeIncomplete;

            var head_buf: [h1_resp_head_bytes]u8 = undefined;
            const is_head_req = if (slot.req_spans) |*parsed| parsed.method == .HEAD else isHeadRequestBytes(slot.req_buf[0..slot.req_len]);
            const keep_alive = self.canKeepAliveHttp1(conn_id) and wire.permitsKeepAlive(resp, slot.req_spans.?.minor_version);
            const reusable_head = if (keep_alive) reusableHead(resp, &head_buf) else null;
            if (reusable_head) |head| {
                try respondKeepAlive(self, slot, resp, &head_buf, head, is_head_req or isBodylessStatus(status));
                return status;
            }
            const head = formatResponseHead(resp, &head_buf) catch {
                releaseResponseBodyIfStream(resp);
                const err_500_wire = if (is_head_req)
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\n"
                else
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\ninternal error";
                try self.respondRaw(conn_id, err_500_wire);
                return 500;
            };

            slot.body_stream.clear();
            if (resp.status >= 100 and resp.status < 200) {
                releaseResponseBodyIfStream(resp);
                const err_500_wire = if (is_head_req)
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\n"
                else
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\ninternal error";
                try self.respondRaw(conn_id, err_500_wire);
                return 500;
            }
            if (is_head_req or isBodylessStatus(resp.status)) {
                releaseResponseBodyIfStream(resp);
                slot.filter.writePlain(head);
                slot.filter.shutdown();
                slot.close_after_flush = true;
                slot.close_reason = .response_sent;
            } else switch (resp.body) {
                .empty => {
                    slot.filter.writePlain(head);
                    slot.filter.shutdown();
                    slot.close_after_flush = true;
                    slot.close_reason = .response_sent;
                },
                .slice => |s| {
                    if (s.len <= inline_body_bytes and head.len + s.len <= head_buf.len) {
                        @memcpy(head_buf[head.len .. head.len + s.len], s);
                        slot.filter.writePlain(head_buf[0 .. head.len + s.len]);
                        slot.filter.shutdown();
                        slot.close_after_flush = true;
                        slot.close_reason = .response_sent;
                    } else {
                        slot.filter.writePlain(head);
                        slot.body_stream = .{ .slice = .{ .data = s, .off = 0 } };
                        slot.close_reason = .response_sent;
                    }
                },
                .file_region => |fr| {
                    if (comptime builtin.os.tag == .windows) {
                        if (fr.len > 0) {
                            sendImmediateError(
                                self,
                                slot,
                                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 23\r\nConnection: close\r\n\r\nunsupported body source",
                                .body_stream_error,
                            );
                            return error.UnsupportedBodySource;
                        }
                    }
                    slot.filter.writePlain(head);
                    slot.body_stream = .{ .file_region = .{ .fd = fr.fd, .offset = fr.offset, .remaining = fr.len } };
                    slot.close_reason = .response_sent;
                },
                .stream => |st| {
                    slot.filter.writePlain(head);
                    slot.body_stream = .{ .stream = .{ .ctx = st.ctx, .nextFn = st.nextFn, .releaseFn = st.releaseFn } };
                    slot.close_reason = .response_sent;
                },
            }

            slot.retained_for_drain = false;
            if (slot.body_stream == .none) {
                std.crypto.secureZero(u8, &slot.req_buf);
                slot.req_len = 0;
                slot.expected_req_len = null;
                slot.req_spans = null;
                slot.head_scanner.reset();
                slot.req_chunked = false;
                slot.clearReqBodyStream();
                slot.request_ready = false;
                slot.ready_raw_len = 0;
                slot.request_dispatched = false;
                slot.request_started_ns = null;
            }
            pumpBodyStream(self, slot);
            if (slot.active) {
                drainFilterIntoTx(self, slot);
                self.flushPendingEvents();
            }
            return status;
        }

        /// Transfers ownership on success and releases the buffer after the final write or disconnect.
        pub fn respondRawOwned(self: *Self, conn_id: ConnId, raw_wire: []const u8, ctx: *anyopaque, releaseFn: *const fn (*anyopaque) void) !void {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (!slot.handshake_done) return error.HandshakeIncomplete;
            slot.body_stream.clear();
            slot.body_stream = .{ .slice = .{ .data = raw_wire, .off = 0, .owner = .{ .ctx = ctx, .releaseFn = releaseFn } } };
            slot.close_reason = .response_sent;
            slot.retained_for_drain = false;
            slot.clearReqBodyStream();
            pumpBodyStream(self, slot);
            if (slot.active) drainFilterIntoTx(self, slot);
        }

        pub fn respondRawOwnedKeepAlive(self: *Self, conn_id: ConnId, raw_wire: []const u8, ctx: *anyopaque, releaseFn: *const fn (*anyopaque) void) !void {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            slot.http1_reuse = .pushing;
            slot.close_reason = .response_sent;
            slot.body_stream = .{ .slice = .{ .data = raw_wire, .off = 0, .owner = .{ .ctx = ctx, .releaseFn = releaseFn } } };
            pumpBodyStream(self, slot);
            if (slot.active) drainFilterIntoTx(self, slot);
        }

        pub fn respondRawKeepAlive(self: *Self, conn_id: ConnId, wire_bytes: []const u8) !void {
            if (wire_bytes.len > tx_buf_bytes) return error.BufferTooSmall;
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            slot.http1_reuse = .pushing;
            slot.close_reason = .response_sent;
            try writePush(self, slot, wire_bytes);
            finishBodyStream(slot);
            drainFilterIntoTx(self, slot);
        }

        pub fn respondRaw(self: *Self, conn_id: ConnId, wire_bytes: []const u8) !void {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (!slot.handshake_done) return error.HandshakeIncomplete;
            if (wire_bytes.len > tx_buf_bytes) return error.BufferTooSmall;

            // The caller may lend us bytes from the request itself. Copy them
            // before clearing it, and never publish a partially accepted reply.
            var offset: usize = 0;
            while (offset < wire_bytes.len) {
                drainFilterIntoTx(self, slot);
                const n = slot.filter.writePlainPartial(wire_bytes[offset..]) catch |err| {
                    self.releaseSlot(slot, true, .tls_error);
                    return err;
                };
                if (n == 0) {
                    self.releaseSlot(slot, true, .body_stream_error);
                    return error.WriteStalled;
                }
                offset += n;
            }

            slot.body_stream.clear();
            std.crypto.secureZero(u8, &slot.req_buf);
            slot.req_len = 0;
            slot.expected_req_len = null;
            slot.req_spans = null;
            slot.head_scanner.reset();
            slot.req_chunked = false;
            slot.clearReqBodyStream();
            slot.request_ready = false;
            slot.ready_raw_len = 0;
            slot.request_dispatched = false;
            slot.request_started_ns = null;
            slot.retained_for_drain = false;
            slot.filter.shutdown();
            slot.close_after_flush = true;
            slot.close_reason = .response_sent;
            drainFilterIntoTx(self, slot);
        }

        pub fn beginReusablePushResponseHead(self: *Self, conn_id: ConnId, raw_head: []const u8, chunked: bool, bodyless: bool) !void {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (raw_head.len > tx_buf_bytes) return error.BufferTooSmall;
            slot.http1_reuse = .pushing;
            slot.close_reason = .response_sent;
            slot.body_stream = .{ .push = .{ .chunked = chunked and !bodyless, .eof = bodyless } };
            try writePush(self, slot, raw_head);
            drainFilterIntoTx(self, slot);
        }

        // A short write would shift the next response into the current message body.
        fn writePush(self: *Self, slot: *ConnSlot, bytes: []const u8) !void {
            if (slot.http1_reuse == .disabled) {
                slot.filter.writePlain(bytes);
                return;
            }
            errdefer self.releaseSlot(slot, true, .body_stream_error);
            if (comptime @hasDecl(@TypeOf(slot.filter), "writePlainPartial")) {
                var off: usize = 0;
                while (off < bytes.len) {
                    var n = try slot.filter.writePlainPartial(bytes[off..]);
                    if (n == 0) {
                        drainFilterIntoTx(self, slot);
                        n = try slot.filter.writePlainPartial(bytes[off..]);
                    }
                    if (n == 0) return error.TlsWriteFailed;
                    off += n;
                }
            } else return error.TlsWriteFailed;
        }

        /// Starts a push-based HTTP/1.1 streaming response using a pre-formatted header block.
        pub fn beginPushResponseHead(self: *Self, conn_id: ConnId, raw_head: []const u8, chunked: bool, bodyless: bool) !void {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (!slot.handshake_done) return error.HandshakeIncomplete;
            if (slot.mode != .http1) return error.InvalidConnMode;
            if (raw_head.len > tx_buf_bytes) return error.BufferTooSmall;

            slot.body_stream.clear();
            slot.retained_for_drain = false;
            slot.clearReqBodyStream();
            slot.close_reason = .response_sent;
            slot.filter.writePlain(raw_head);
            if (bodyless) {
                std.crypto.secureZero(u8, &slot.req_buf);
                slot.req_len = 0;
                slot.expected_req_len = null;
                slot.req_spans = null;
                slot.head_scanner.reset();
                slot.req_chunked = false;
                slot.clearReqBodyStream();
                slot.request_ready = false;
                slot.ready_raw_len = 0;
                slot.request_dispatched = false;
                slot.request_started_ns = null;
                slot.filter.shutdown();
                slot.close_after_flush = true;
            } else {
                slot.body_stream = .{ .push = .{ .chunked = chunked, .eof = false } };
            }
            drainFilterIntoTx(self, slot);
        }

        pub fn canPushResponseHttp1(self: *const Self, conn_id: ConnId) bool {
            const idx = self.findSlotIndex(conn_id) orelse return false;
            const slot = &self.slots[idx];
            if (!slot.handshake_done or slot.mode != .http1) return false;
            if (slot.body_stream != .push or slot.body_stream.push.eof) return false;
            const pending_tx: usize = (slot.tx_len - slot.tx_off) + slot.filter.pendingRawBytes();
            return pending_tx <= (tx_buf_bytes / 2);
        }

        /// Pushes body bytes to an active HTTP/1.1 push response. Returns 0 when downstream
        /// backpressure is active; callers should retry after draining.
        pub fn pushResponseBytesHttp1(self: *Self, conn_id: ConnId, data: []const u8) !usize {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (!slot.handshake_done) return error.HandshakeIncomplete;
            if (slot.mode != .http1) return error.InvalidConnMode;
            if (slot.body_stream != .push or slot.body_stream.push.eof) return error.InvalidStreamState;
            if (data.len == 0) return 0;

            drainFilterIntoTx(self, slot);
            const pending_tx: usize = (slot.tx_len - slot.tx_off) + slot.filter.pendingRawBytes();
            if (pending_tx > (tx_buf_bytes / 2)) return 0;

            const n = @min(data.len, 8192);
            if (slot.body_stream.push.chunked) {
                var hdr_buf: [24]u8 = undefined;
                const ch_hdr = std.fmt.bufPrint(&hdr_buf, "{x}\r\n", .{n}) catch return error.BufferTooSmall;
                try writePush(self, slot, ch_hdr);
                try writePush(self, slot, data[0..n]);
                try writePush(self, slot, "\r\n");
            } else {
                try writePush(self, slot, data[0..n]);
            }
            drainFilterIntoTx(self, slot);
            return n;
        }

        pub fn finishPushResponseHttp1(self: *Self, conn_id: ConnId) !void {
            return finishPushResponseWithTrailersHttp1(self, conn_id, "");
        }

        pub fn finishPushResponseWithTrailersHttp1(self: *Self, conn_id: ConnId, raw_trailers: []const u8) !void {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (!slot.handshake_done) return error.HandshakeIncomplete;
            if (slot.mode != .http1) return error.InvalidConnMode;
            if (slot.body_stream == .none and slot.close_after_flush) return;
            if (slot.body_stream != .push) return error.InvalidStreamState;

            if (slot.body_stream.push.chunked) {
                var out: [4096 + 8]u8 = undefined;
                var pos: usize = 0;
                @memcpy(out[0..3], "0\r\n");
                pos = 3;
                if (raw_trailers.len > 0) {
                    var it = std.mem.splitSequence(u8, raw_trailers, "\r\n");
                    while (it.next()) |line| {
                        if (line.len == 0) continue;
                        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
                        const raw_name = std.mem.trim(u8, line[0..colon], " \t");
                        const raw_val = std.mem.trim(u8, line[colon + 1 ..], " \t");
                        if (raw_name.len == 0 or raw_name[0] == ':') continue;
                        if (!http_server.isCleanHeaderToken(raw_name) or !http_server.isCleanHeaderValue(raw_val)) continue;
                        if (wire.isForbiddenTrailer(raw_name)) continue;
                        const need = raw_name.len + 2 + raw_val.len + 2;
                        if (pos + need + 2 > out.len) return error.TrailersTooLarge;
                        @memcpy(out[pos .. pos + raw_name.len], raw_name);
                        pos += raw_name.len;
                        out[pos] = ':';
                        out[pos + 1] = ' ';
                        pos += 2;
                        @memcpy(out[pos .. pos + raw_val.len], raw_val);
                        pos += raw_val.len;
                        out[pos] = '\r';
                        out[pos + 1] = '\n';
                        pos += 2;
                    }
                }
                out[pos] = '\r';
                out[pos + 1] = '\n';
                pos += 2;
                drainFilterIntoTx(self, slot);
                try writePush(self, slot, out[0..pos]);
            }
            finishBodyStream(slot);
            drainFilterIntoTx(self, slot);
        }

        pub fn abortPushResponseHttp1(self: *Self, conn_id: ConnId) void {
            const idx = self.findSlotIndex(conn_id) orelse return;
            const slot = &self.slots[idx];
            if (slot.mode != .http1 or slot.body_stream != .push) return;
            abortBodyStream(self, slot);
            drainFilterIntoTx(self, slot);
        }

        pub fn sendHttp1Continue(self: *Self, conn_id: ConnId) void {
            const idx = self.findSlotIndex(conn_id) orelse return;
            const slot = &self.slots[idx];
            if (!slot.handshake_done or slot.mode != .http1 or slot.body_stream != .none) return;
            slot.filter.writePlain("HTTP/1.1 100 Continue\r\n\r\n");
            drainFilterIntoTx(self, slot);
        }

        pub fn continueAndBufferRequestHttp1(self: *Self, conn_id: ConnId) !void {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (!slot.handshake_done or slot.mode != .http1 or !slot.req_body_streaming or slot.req_head_consumed) {
                return error.InvalidStreamState;
            }
            const body_off = slot.req_body_off;
            const maybe_cl = slot.req_body_content_length;
            if (!slot.req_body_chunked) {
                const cl = maybe_cl orelse 0;
                if (cl > self.cfg.max_body_bytes or @as(u64, body_off) + cl > slot.req_buf.len) {
                    return error.PayloadTooLarge;
                }
                slot.clearReqBodyStream();
                slot.req_local_buffered_only = true;
                slot.expected_req_len = @intCast(@as(u64, body_off) + cl);
            } else {
                slot.clearReqBodyStream();
                slot.req_local_buffered_only = true;
                slot.req_chunked = true;
                slot.req_body_off = body_off;
                slot.expected_req_len = body_off;
            }
            slot.request_ready = false;
            slot.request_dispatched = false;
            slot.ready_raw_len = 0;
            slot.filter.writePlain("HTTP/1.1 100 Continue\r\n\r\n");
            drainFilterIntoTx(self, slot);
            stepSlot(self, idx, slot.last_activity_ns);
        }

        pub fn advanceChunkFraming(slot: *ConnSlot) ?RequestBodyRead {
            return advanceChunkFramingWithProgress(slot, null);
        }

        pub fn advanceChunkFramingWithProgress(slot: *ConnSlot, consumed: ?*bool) ?RequestBodyRead {
            if (slot.req_body_decoder.state == .chunk_data) return null;
            const result = readBody(slot, &.{}, consumed, false);
            if (result == .would_block and slot.req_body_decoder.state == .chunk_data) return null;
            return result;
        }

        pub fn readRequestBodyHttp1(self: *Self, conn_id: ConnId, dst: []u8) RequestBodyRead {
            const idx = self.findSlotIndex(conn_id) orelse return .err;
            const slot = &self.slots[idx];
            if (!slot.handshake_done or slot.mode != .http1 or !slot.req_body_streaming) return .err;
            if (slot.req_body_err) return .err;
            if (dst.len == 0) return .would_block;
            return readBody(slot, dst, null, self.application_body_policy != null);
        }

        pub fn fillBody(slot: *ConnSlot) void {
            // Always drain any plaintext still buffered inside the filter (e.g. TLS records
            // decrypted before socket FIN set peer_read_eof).
            if (!slot.req_body_eof and slot.req_len < slot.req_buf.len) {
                var reads: u32 = 0;
                while (reads < 8 and slot.req_len < slot.req_buf.len) : (reads += 1) {
                    switch (slot.filter.readPlain(slot.req_buf[slot.req_len..])) {
                        .bytes => |n| {
                            slot.req_len += @intCast(n);
                        },
                        .want_io => break,
                        .eof, .err => {
                            slot.peer_read_eof = true;
                            break;
                        },
                    }
                }
            }
        }

        fn feedChunks(slot: *ConnSlot, dst: []u8, grant: bool) usize {
            const decoder = &slot.req_body_decoder;
            var written: usize = 0;
            while (slot.req_body_off < slot.req_len) {
                const input = slot.req_buf[slot.req_body_off..slot.req_len];
                // A failed feed loses its write count. Keep framing out of each
                // payload feed, but batch buffered chunks into the same grant.
                const result = if (!grant)
                    decoder.feed(input, dst)
                else if (decoder.state == .chunk_data)
                    decoder.feed(input[0..@min(input.len, decoder.chunk_remaining)], dst[written..])
                else
                    decoder.feed(input, &.{});
                const step = result catch {
                    slot.req_body_err = true;
                    break;
                };
                slot.req_body_off += @intCast(step.consumed);
                written += step.written;
                if (!grant or step.done or (written == dst.len and decoder.state == .chunk_data)) break;
                assert(step.consumed > 0);
            }
            return written;
        }

        fn readBody(slot: *ConnSlot, dst: []u8, consumed: ?*bool, grant: bool) RequestBodyRead {
            assert(dst.len != 0 or slot.req_body_chunked);
            if (slot.req_body_off > 0 and slot.req_body_off == slot.req_len) {
                slot.req_head_consumed = true;
                slot.req_body_off = 0;
                slot.req_len = 0;
            } else if (slot.req_body_off > 0 and slot.req_len >= slot.req_buf.len) {
                slot.req_head_consumed = true;
                const rem = slot.req_len - slot.req_body_off;
                std.mem.copyForwards(u8, slot.req_buf[0..rem], slot.req_buf[slot.req_body_off..slot.req_len]);
                slot.req_body_off = 0;
                slot.req_len = rem;
            }

            fillBody(slot);

            if (slot.req_body_chunked) {
                if (slot.req_body_eof) return .eof;
                // A refill after framing alone may already contain the next payload.
                while (slot.req_body_off < slot.req_len) {
                    const before = slot.req_body_off;
                    const written = feedChunks(slot, dst, grant);
                    if (slot.req_body_off != before) {
                        slot.req_body_started = true;
                        if (consumed) |progress| progress.* = true;
                    }
                    // Return the grant first. The next framing check sees req_body_err.
                    if (slot.req_body_err) return if (written != 0) .{ .bytes = written } else .err;
                    if (slot.req_body_off == slot.req_len) {
                        slot.req_head_consumed = true;
                        slot.req_body_off = 0;
                        slot.req_len = 0;
                    } else if (slot.req_body_off > 0) {
                        slot.req_head_consumed = true;
                        const rem = slot.req_len - slot.req_body_off;
                        std.mem.copyForwards(u8, slot.req_buf[0..rem], slot.req_buf[slot.req_body_off..slot.req_len]);
                        slot.req_body_off = 0;
                        slot.req_len = rem;
                    }
                    if (!slot.req_body_decoder.isDone() and slot.req_len < slot.req_buf.len) {
                        var refill: u32 = 0;
                        while (refill < 4 and slot.req_len < slot.req_buf.len) : (refill += 1) {
                            switch (slot.filter.readPlain(slot.req_buf[slot.req_len..])) {
                                .bytes => |rn| slot.req_len += @intCast(rn),
                                .want_io => break,
                                .eof, .err => {
                                    slot.peer_read_eof = true;
                                    break;
                                },
                            }
                        }
                    }
                    if (written > 0) {
                        if (slot.req_body_decoder.isDone()) {
                            slot.req_body_eof = true;
                        }
                        return .{ .bytes = written };
                    }
                    if (slot.req_body_decoder.isDone()) {
                        slot.req_body_eof = true;
                        return .eof;
                    }
                    // With no grant the decoder stops before the first payload byte.
                    if (dst.len == 0 and slot.req_body_decoder.state == .chunk_data and slot.req_len != 0) return .would_block;
                }
                if (slot.peer_read_eof) {
                    slot.req_body_err = true;
                    return .err;
                }
                return .would_block;
            }

            if (slot.req_body_remaining == 0) {
                slot.req_body_eof = true;
                return .eof;
            }
            const avail: usize = slot.req_len - slot.req_body_off;
            if (avail > 0) {
                const max_copy: usize = @intCast(@min(slot.req_body_remaining, @as(u64, dst.len)));
                const n = @min(avail, max_copy);
                @memcpy(dst[0..n], slot.req_buf[slot.req_body_off .. slot.req_body_off + n]);
                if (n != 0) slot.req_body_started = true;
                slot.req_body_off += @intCast(n);
                slot.req_body_remaining -= n;
                if (slot.req_body_off == slot.req_len) {
                    slot.req_head_consumed = true;
                    slot.req_body_off = 0;
                    slot.req_len = 0;
                }
                if (slot.req_body_remaining == 0) {
                    slot.req_body_eof = true;
                } else if (slot.req_len < slot.req_buf.len) {
                    var refill: u32 = 0;
                    while (refill < 4 and slot.req_len < slot.req_buf.len) : (refill += 1) {
                        switch (slot.filter.readPlain(slot.req_buf[slot.req_len..])) {
                            .bytes => |rn| slot.req_len += @intCast(rn),
                            .want_io => break,
                            .eof, .err => {
                                slot.peer_read_eof = true;
                                break;
                            },
                        }
                    }
                }
                return .{ .bytes = n };
            }
            if (slot.peer_read_eof) {
                slot.req_body_err = true;
                return .err;
            }
            return .would_block;
        }

        pub fn abortRequestBodyHttp1(self: *Self, conn_id: ConnId) void {
            const idx = self.findSlotIndex(conn_id) orelse return;
            const slot = &self.slots[idx];
            if (slot.mode != .http1) return;
            slot.clearReqBodyStream();
            slot.close_after_flush = true;
        }

        pub fn beginRawTunnel(self: *Self, conn_id: ConnId, response_head: []const u8) !void {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (!slot.handshake_done) return error.HandshakeIncomplete;
            if (slot.mode != .http1) return error.InvalidConnMode;
            if (response_head.len == 0 or response_head.len > http_wire.header_bytes_max) return error.BufferTooSmall;

            drainFilterIntoTx(self, slot);
            const pending_tx: usize = (slot.tx_len - slot.tx_off) + slot.filter.pendingRawBytes();
            if (pending_tx + response_head.len + 512 > tx_buf_bytes) return error.BufferTooSmall;

            var off: usize = 0;
            var iters: u32 = 0;
            while (off < response_head.len and iters < 32) : (iters += 1) {
                const wrote = try slot.filter.writePlainPartial(response_head[off..]);
                drainFilterIntoTx(self, slot);
                if (wrote == 0) return error.BufferTooSmall;
                off += wrote;
            }
            if (off != response_head.len) return error.BufferTooSmall;
            enterTunnel(slot, .tunnel);
        }

        /// Retain plaintext read past the upgrade before reusing the request buffer.
        pub fn enterTunnel(slot: *ConnSlot, mode: ConnMode) void {
            assert(mode == .tunnel or mode == .ws_tunnel);
            var trailing_len: u32 = 0;
            if (slot.expected_req_len) |exp| {
                if (slot.req_len > exp) {
                    const rem: usize = slot.req_len - exp;
                    std.mem.copyForwards(u8, slot.req_buf[0..rem], slot.req_buf[exp..slot.req_len]);
                    trailing_len = @intCast(rem);
                }
            }
            if (trailing_len < slot.req_buf.len) {
                std.crypto.secureZero(u8, slot.req_buf[trailing_len..]);
            }

            slot.body_stream.clear();
            slot.clearReqBodyStream();
            slot.req_len = trailing_len;
            slot.req_body_off = 0;
            slot.expected_req_len = null;
            slot.req_spans = null;
            slot.head_scanner.reset();
            slot.req_chunked = false;
            slot.request_ready = false;
            slot.ready_raw_len = 0;
            slot.request_dispatched = false;
            slot.request_started_ns = null;
            slot.retained_for_drain = false;
            slot.close_after_flush = false;
            slot.mode = mode;
        }

        pub fn readTunnelBytes(self: *Self, conn_id: ConnId, dst: []u8) RequestBodyRead {
            const idx = self.findSlotIndex(conn_id) orelse return .err;
            const slot = &self.slots[idx];
            if (!slot.handshake_done or slot.mode != .tunnel) return .err;
            if (dst.len == 0) return .would_block;

            if (slot.req_body_off < slot.req_len) {
                const avail: usize = slot.req_len - slot.req_body_off;
                const n = @min(avail, dst.len);
                @memcpy(dst[0..n], slot.req_buf[slot.req_body_off .. slot.req_body_off + n]);
                if (n != 0) slot.req_body_started = true;
                slot.req_body_off += @intCast(n);
                if (slot.req_body_off == slot.req_len) {
                    slot.req_body_off = 0;
                    slot.req_len = 0;
                }
                return .{ .bytes = n };
            }

            switch (slot.filter.readPlain(dst)) {
                .bytes => |n| {
                    if (n > 0) return .{ .bytes = n };
                    return if (slot.peer_read_eof) .eof else .would_block;
                },
                .want_io => return if (slot.peer_read_eof) .eof else .would_block,
                .eof => {
                    slot.peer_read_eof = true;
                    return .eof;
                },
                .err => {
                    slot.peer_read_eof = true;
                    return .err;
                },
            }
        }

        pub fn canWriteTunnel(self: *const Self, conn_id: ConnId) bool {
            const idx = self.findSlotIndex(conn_id) orelse return false;
            const slot = &self.slots[idx];
            if (!slot.handshake_done or slot.mode != .tunnel or slot.close_after_flush) return false;
            const pending_tx: usize = (slot.tx_len - slot.tx_off) + slot.filter.pendingRawBytes();
            return pending_tx <= (tx_buf_bytes / 2);
        }

        pub fn writeTunnelBytes(self: *Self, conn_id: ConnId, data: []const u8) !usize {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (!slot.handshake_done) return error.HandshakeIncomplete;
            if (slot.mode != .tunnel) return error.InvalidConnMode;
            if (slot.close_after_flush) return error.ConnectionClosing;
            if (data.len == 0) return 0;

            drainFilterIntoTx(self, slot);
            const pending_tx: usize = (slot.tx_len - slot.tx_off) + slot.filter.pendingRawBytes();
            if (pending_tx > (tx_buf_bytes / 2)) return 0;

            const chunk = data[0..@min(data.len, 8192)];
            const written = try slot.filter.writePlainPartial(chunk);
            drainFilterIntoTx(self, slot);
            return written;
        }

        pub fn closeTunnel(self: *Self, conn_id: ConnId) void {
            const idx = self.findSlotIndex(conn_id) orelse return;
            const slot = &self.slots[idx];
            if (slot.mode != .tunnel) return;
            slot.close_after_flush = true;
            slot.close_reason = .ws_closed;
            slot.filter.shutdown();
            drainFilterIntoTx(self, slot);
            if (!slot.hasPendingTx()) {
                self.releaseSlot(slot, true, .ws_closed);
            }
        }

        fn clearHttp1Request(slot: *ConnSlot) void {
            std.crypto.secureZero(u8, &slot.req_buf);
            slot.req_len = 0;
            slot.expected_req_len = null;
            slot.req_spans = null;
            slot.head_scanner.reset();
            slot.req_chunked = false;
            slot.clearReqBodyStream();
            slot.request_ready = false;
            slot.ready_raw_len = 0;
            slot.ready_now_ns = 0;
            slot.request_dispatched = false;
            slot.request_started_ns = null;
            slot.retained_for_drain = false;
            slot.backpressure_paused = false;
            slot.http1_reuse = .disabled;
            slot.http1_keep_alive = false;
        }

        pub fn finishBodyStream(slot: *ConnSlot) void {
            var bs = slot.body_stream;
            slot.body_stream = .none;
            if (slot.http1_reuse == .pushing) {
                slot.http1_reuse = .flushing;
                bs.clear();
                return;
            }
            clearHttp1Request(slot);
            slot.filter.shutdown();
            slot.close_after_flush = true;
            bs.clear();
        }

        pub fn abortBodyStream(self: *Self, slot: *ConnSlot) void {
            var bs = slot.body_stream;
            slot.body_stream = .none;
            clearHttp1Request(slot);
            self.body_stream_errors +|= 1;
            slot.close_reason = .body_stream_error;
            slot.close_after_flush = true;
            // A close-delimited HTTP/1 response has no other end marker.
            // Flush pending bytes, but never certify an abort with close_notify.
            bs.clear();
        }

        pub fn pumpBodyStream(self: *Self, slot: *ConnSlot) void {
            if (slot.body_stream == .none) return;
            const pending_tx: usize = (slot.tx_len - slot.tx_off) + slot.filter.pendingRawBytes();
            if (pending_tx > (tx_buf_bytes / 2)) return;

            switch (slot.body_stream) {
                .none => {},
                .slice => |*sl| {
                    const rem = sl.data.len - sl.off;
                    if (rem == 0) {
                        finishBodyStream(slot);
                        return;
                    }
                    const n = @min(rem, 4096);
                    writePush(self, slot, sl.data[sl.off .. sl.off + n]) catch return;
                    sl.off += n;
                    if (sl.off >= sl.data.len) {
                        finishBodyStream(slot);
                    }
                },
                .file_region => |*fr| {
                    if (fr.remaining == 0) {
                        finishBodyStream(slot);
                        return;
                    }
                    if (comptime builtin.os.tag == .windows) {
                        abortBodyStream(self, slot);
                        return;
                    }
                    if (fr.offset > std.math.maxInt(i64)) {
                        abortBodyStream(self, slot);
                        return;
                    }
                    var chunk: [4096]u8 = undefined;
                    const want: usize = @intCast(@min(fr.remaining, chunk.len));
                    var r: isize = 0;
                    while (true) {
                        const rc = std.posix.system.pread(fr.fd, &chunk, want, @intCast(fr.offset));
                        r = @bitCast(rc);
                        if (r < 0 and std.posix.errno(rc) == .INTR) continue;
                        break;
                    }
                    if (r <= 0) {
                        abortBodyStream(self, slot);
                        return;
                    }
                    const got: usize = @intCast(r);
                    writePush(self, slot, chunk[0..got]) catch return;
                    fr.offset += got;
                    fr.remaining -= got;
                    if (fr.remaining == 0) {
                        finishBodyStream(slot);
                    }
                },
                .stream => |st| {
                    var payload: [4096]u8 = undefined;
                    const maybe_n = st.nextFn(st.ctx, &payload) catch {
                        abortBodyStream(self, slot);
                        return;
                    };
                    if (maybe_n) |n_u32| {
                        const n: usize = @intCast(n_u32);
                        if (n > payload.len) {
                            abortBodyStream(self, slot);
                            return;
                        }
                        if (n > 0) {
                            var hdr_buf: [24]u8 = undefined;
                            const ch_hdr = std.fmt.bufPrint(&hdr_buf, "{x}\r\n", .{n}) catch {
                                abortBodyStream(self, slot);
                                return;
                            };
                            writePush(self, slot, ch_hdr) catch return;
                            writePush(self, slot, payload[0..n]) catch return;
                            writePush(self, slot, "\r\n") catch return;
                            return;
                        }
                    }
                    writePush(self, slot, "0\r\n\r\n") catch return;
                    finishBodyStream(slot);
                },
                .push => {},
            }
        }

        pub fn drainFilterIntoTx(self: *Self, slot: *ConnSlot) void {
            if (slot.tx_off == slot.tx_len) {
                slot.tx_off = 0;
                slot.tx_len = 0;
            }
            if (slot.tx_len < slot.tx_buf.len) {
                const n = slot.filter.drainRaw(slot.tx_buf[slot.tx_len..]);
                slot.tx_len += @intCast(n);
            }
            if (slot.http1_reuse != .flushing or slot.hasPendingTx()) return;
            assert(slot.request_dispatched and slot.mode == .http1);
            // A filter may hold plaintext beyond the request even when the request buffer was full.
            var probe: [1]u8 = undefined;
            const clean = !slot.http1_extra_input and !slot.peer_read_eof and !slot.close_after_flush and
                !self.draining and !self.upload_draining and !self.handover_draining and slot.filter.readPlain(&probe) == .want_io;
            if (!clean) {
                finishBodyStream(slot);
                return;
            }
            clearHttp1Request(slot);
            slot.response_deadline_ns = null;
            slot.http1_sequence += 1;
        }

        pub fn sendImmediateError(self: *Self, slot: *ConnSlot, raw_wire: []const u8, reason: CloseReason) void {
            var bs = slot.body_stream;
            slot.body_stream = .none;
            std.crypto.secureZero(u8, &slot.req_buf);
            slot.req_len = 0;
            slot.expected_req_len = null;
            slot.req_spans = null;
            slot.head_scanner.reset();
            slot.req_chunked = false;
            slot.clearReqBodyStream();
            slot.request_ready = false;
            slot.ready_raw_len = 0;
            slot.request_dispatched = false;
            slot.request_started_ns = null;
            slot.retained_for_drain = false;
            slot.filter.writePlain(raw_wire);
            slot.filter.shutdown();
            slot.close_after_flush = true;
            slot.close_reason = reason;
            drainFilterIntoTx(self, slot);
            bs.clear();
        }

        fn publishRequest(self: *Self, idx: usize, raw_len: u32, now_ns: i64) void {
            const slot = &self.slots[idx];
            slot.retained_for_drain = false;
            slot.ready_raw_len = raw_len;
            slot.ready_now_ns = now_ns;
            if (!slot.pending_close and !slot.pending_connected and self.tryPushEvent(.{ .http_request = .{
                .http1_sequence = slot.http1_sequence,
                .conn_id = slot.conn_id,
                .slot_idx = @intCast(idx),
                .raw_len = raw_len,
                .now_ns = now_ns,
                .peer_addr = slot.peer_addr,
                .body_streaming = slot.req_body_streaming,
                .content_length = slot.req_body_content_length,
            } })) {
                slot.request_ready = false;
                slot.request_dispatched = true;
            } else {
                self.markPending(&slot.request_ready);
            }
        }

        fn streamRequest(self: *Self, idx: usize, body_off: u32, length: ?u64, now_ns: i64) void {
            const slot = &self.slots[idx];
            slot.req_chunked = false;
            slot.req_body_streaming = true;
            slot.req_body_chunked = length == null;
            slot.req_body_chunks_verified = false;
            slot.req_body_off = body_off;
            slot.req_body_remaining = length orelse 0;
            slot.req_body_content_length = length;
            slot.req_body_decoder = .{};
            slot.expected_req_len = body_off;
            publishRequest(self, idx, body_off, now_ns);
        }

        pub fn stepSlot(self: *Self, idx: usize, now_ns: i64) void {
            const slot = &self.slots[idx];
            if (!slot.active or !slot.proxy_v2_done) return;

            if (!slot.handshake_done) {
                if (slot.close_after_flush) {
                    drainFilterIntoTx(self, slot);
                    return;
                }
                switch (slot.filter.stepHandshake()) {
                    .ready => {
                        slot.handshake_done = true;
                        slot.last_activity_ns = now_ns;
                        if (comptime use_h2) {
                            if (self.cfg.enable_h2 and std.mem.eql(u8, slot.filter.selectedAlpn(), "h2")) {
                                if (!Self.h2_ops.initSlotH2(self, idx, now_ns)) {
                                    self.releaseSlot(slot, true, .tls_error);
                                    return;
                                }
                            }
                        }
                        if (slot.mode == .http1) {
                            slot.request_started_ns = now_ns;
                        }
                    },
                    .want_io => {},
                    .err => {
                        drainFilterIntoTx(self, slot);
                        if (slot.hasPendingTx()) {
                            slot.close_reason = .tls_error;
                            slot.close_after_flush = true;
                        } else {
                            self.releaseSlot(slot, true, .tls_error);
                        }
                        return;
                    },
                }
            }

            if (slot.handshake_done) {
                if (slot.mode == .http2) {
                    if (comptime use_h2) {
                        Self.h2_ops.stepSlotH2(self, idx, now_ns);
                        if (!slot.active) return;
                    }
                } else if (slot.mode == .websocket and !slot.close_after_flush) {
                    Self.rt_ops.stepSlotWebSocket(self, slot, now_ns);
                    if (!slot.active) return;
                } else if (slot.mode == .http1 and slot.req_body_streaming and !slot.req_body_eof and !slot.req_body_err and !slot.close_after_flush) {
                    var reads: u32 = 0;
                    while (reads < 16 and slot.req_len < slot.req_buf.len) : (reads += 1) {
                        switch (slot.filter.readPlain(slot.req_buf[slot.req_len..])) {
                            .bytes => |n| {
                                slot.req_len += @intCast(n);
                                slot.last_activity_ns = now_ns;
                            },
                            .want_io => break,
                            .eof, .err => {
                                slot.peer_read_eof = true;
                                break;
                            },
                        }
                    }
                } else if (slot.mode == .http1 and !slot.hasPendingH1Request() and (!slot.close_after_flush or slot.retained_for_drain)) {
                    var reads: u32 = 0;
                    while (reads < 16 and slot.req_len < slot.req_buf.len) : (reads += 1) {
                        switch (slot.filter.readPlain(slot.req_buf[slot.req_len..])) {
                            .bytes => |n| {
                                if (slot.req_len == 0 and n > 0 and slot.request_started_ns == null) {
                                    slot.request_started_ns = now_ns;
                                }
                                slot.req_len += @intCast(n);
                                slot.last_activity_ns = now_ns;
                            },
                            .want_io => break,
                            .eof, .err => {
                                if (slot.req_len == 0) {
                                    self.releaseSlot(slot, true, .peer_eof);
                                    return;
                                }
                                slot.peer_read_eof = true;
                                break;
                            },
                        }
                    }

                    if (self.draining and slot.req_len == 0) {
                        if (!slot.hasPendingTx()) {
                            self.releaseSlot(slot, true, .app_closed);
                        }
                        return;
                    }

                    if (slot.req_len > 0 and slot.expected_req_len == null) {
                        const head_slice = slot.req_buf[0..slot.req_len];
                        switch (slot.head_scanner.advance(head_slice)) {
                            .incomplete => {
                                drainFilterIntoTx(self, slot);
                                return;
                            },
                            .too_large => {
                                const target_too_long = if (std.mem.indexOfScalar(u8, head_slice, ' ')) |sep| blk: {
                                    const remaining = head_slice[sep + 1 ..];
                                    const target_len = std.mem.indexOfScalar(u8, remaining, ' ') orelse remaining.len;
                                    break :blk target_len > wire.h2_path_bytes;
                                } else false;
                                if (target_too_long) {
                                    sendImmediateError(self, slot, "HTTP/1.1 414 URI Too Long\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", .bad_request);
                                    return;
                                }
                                sendImmediateError(
                                    self,
                                    slot,
                                    "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 17\r\nConnection: close\r\n\r\nheaders too large",
                                    .bad_request,
                                );
                                return;
                            },
                            .ready => {},
                        }
                        slot.req_spans = http_wire.parseHttp1HeadSpans(head_slice) catch |err| switch (err) {
                            error.Incomplete => {
                                drainFilterIntoTx(self, slot);
                                return;
                            },
                            error.HeadersTooLarge, error.TooManyHeaders => {
                                sendImmediateError(
                                    self,
                                    slot,
                                    "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 17\r\nConnection: close\r\n\r\nheaders too large",
                                    .bad_request,
                                );
                                return;
                            },
                            else => {
                                sendImmediateError(
                                    self,
                                    slot,
                                    "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request",
                                    .bad_request,
                                );
                                return;
                            },
                        };

                        const parsed = slot.req_spans.?.materialize(head_slice);
                        slot.http1_keep_alive = parsed.wantsKeepAlive();
                        const expect_continue = if (parsed.getHeader("Expect")) |exp_val|
                            std.ascii.eqlIgnoreCase(std.mem.trim(u8, exp_val, " \t"), "100-continue")
                        else
                            false;
                        const cl = parsed.content_length orelse 0;
                        const oversized = cl > self.cfg.max_body_bytes or cl > slot.req_buf.len - parsed.body_offset;
                        const stream = if (self.application_body_policy) |select|
                            (parsed.chunked or cl != 0) and select(parsed.methodToken(), parsed.path)
                        else
                            self.stream_request_bodies and (expect_continue or oversized) and (parsed.chunked or cl != 0);
                        if (stream) {
                            streamRequest(self, idx, parsed.body_offset, parsed.content_length, now_ns);
                        } else if (parsed.chunked) {
                            slot.req_chunked = true;
                            slot.req_body_off = parsed.body_offset;
                            slot.req_chunk_decoded_len = 0;
                            slot.req_body_decoder = .{};
                            slot.expected_req_len = parsed.body_offset;
                        } else if (oversized) {
                            sendImmediateError(
                                self,
                                slot,
                                "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 17\r\nConnection: close\r\n\r\npayload too large",
                                .payload_too_large,
                            );
                            return;
                        } else {
                            slot.expected_req_len = parsed.body_offset + @as(u32, @intCast(cl));
                        }
                    }

                    if (slot.req_chunked) {
                        const body_off: usize = slot.expected_req_len orelse 0;
                        // Keep the wire bytes intact for possible promotion to streaming.
                        // Only advance through bytes appended since the last pump step.
                        const fresh = slot.req_buf[slot.req_body_off..slot.req_len];
                        const prior = slot.req_chunk_decoded_len;
                        var dec_buf: [req_buf_bytes]u8 = undefined;
                        const dec = &slot.req_body_decoder;
                        const res = dec.feed(fresh, &dec_buf) catch {
                            sendImmediateError(
                                self,
                                slot,
                                "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request",
                                .bad_request,
                            );
                            return;
                        };
                        slot.req_body_off += @intCast(res.consumed);
                        slot.req_chunk_decoded_len += @intCast(res.written);
                        if (slot.req_chunk_decoded_len > self.cfg.max_body_bytes or (!dec.isDone() and slot.req_len >= slot.req_buf.len)) {
                            if (self.application_body_policy != null or !self.stream_request_bodies or slot.req_local_buffered_only) {
                                sendImmediateError(
                                    self,
                                    slot,
                                    "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 17\r\nConnection: close\r\n\r\npayload too large",
                                    .payload_too_large,
                                );
                                return;
                            }
                            streamRequest(self, idx, @intCast(body_off), null, now_ns);
                        } else if (dec.isDone()) {
                            if (slot.req_body_off != slot.req_len) {
                                sendImmediateError(
                                    self,
                                    slot,
                                    "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request",
                                    .bad_request,
                                );
                                return;
                            }
                            // If previous reads produced payload, materialize the validated
                            // body once. A single read already has the whole body in dec_buf.
                            if (prior != 0) {
                                var replay = http_wire.ChunkedDecoder{};
                                _ = replay.feed(slot.req_buf[body_off..slot.req_len], &dec_buf) catch unreachable;
                            }
                            const final_len: u32 = normalizeDechunkedRequest(
                                &slot.req_buf,
                                body_off,
                                dec_buf[0..slot.req_chunk_decoded_len],
                            ) orelse {
                                sendImmediateError(
                                    self,
                                    slot,
                                    "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request",
                                    .bad_request,
                                );
                                return;
                            };
                            // Normalization replaced TE and moved fields. Re-index only this rewritten head.
                            slot.req_spans = http_wire.parseHttp1HeadSpans(slot.req_buf[0..final_len]) catch {
                                sendImmediateError(self, slot, "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", .bad_request);
                                return;
                            };
                            slot.clearReqBodyStream();
                            slot.req_len = final_len;
                            slot.expected_req_len = final_len;
                            slot.req_chunked = false;
                            publishRequest(self, idx, final_len, now_ns);
                        } else if (slot.req_len >= slot.req_buf.len) {
                            sendImmediateError(
                                self,
                                slot,
                                "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 17\r\nConnection: close\r\n\r\npayload too large",
                                .payload_too_large,
                            );
                            return;
                        }
                    } else if (!slot.req_body_streaming and slot.expected_req_len != null) {
                        const exp = slot.expected_req_len.?;
                        if (slot.req_len >= exp) {
                            publishRequest(self, idx, exp, now_ns);
                        }
                    }
                }
            }

            pumpBodyStream(self, slot);
            if (!slot.active) return;
            drainFilterIntoTx(self, slot);
            self.flushPendingEvents();
        }

        pub fn stepPoll(
            self: *Self,
            io: std.Io,
            listener: *core_io.os_driver.TcpListener,
            poll_timeout_ms: i32,
            now_ns: i64,
            comptime wake_capacity: usize,
            wakes: []const WakeInterest,
        ) bool {
            return poll(self, io, listener, poll_timeout_ms, now_ns, wake_capacity, wakes, null, .caller).woke;
        }

        pub fn wantsHttp1BodyRead(self: *const Self, slot: *const ConnSlot) bool {
            if (slot.mode != .http1 or !slot.req_body_streaming or slot.req_body_eof or slot.req_body_err) return false;
            if (self.application_body_policy == null) return slot.req_len < slot.req_buf.len;
            if (!slot.req_body_chunked and slot.req_body_remaining <= slot.req_len - slot.req_body_off) return false;
            // A full upload buffer can hide FIN while the sink waits. Watch
            // once, then leave queued bytes alone until a receive drains them.
            return slot.req_len < slot.req_buf.len or !slot.req_body_read_queued;
        }

        fn poll(
            self: *Self,
            io: std.Io,
            listener: *core_io.os_driver.TcpListener,
            poll_timeout_ms: i32,
            before_wait_ns: i64,
            comptime wake_capacity: usize,
            wakes: []const WakeInterest,
            partial: ?*std.StaticBitSet(max_conns),
            comptime clock: enum { caller, awake },
        ) PollResult {
            assert(wakes.len <= wake_capacity);
            var woke = false;
            self.flushPendingEvents();

            const listen_fd = listener.handle();
            const listen_gen = listener.generation;
            if (self.isListenerInvalid() and core_io.poller.isValid(listen_fd) and (listen_fd != self.invalid_listener_fd or listen_gen != self.invalid_listener_generation)) {
                self.clearAcceptError();
            }
            if (self.accept_enabled and !core_io.poller.isValid(listen_fd)) {
                self.last_accept_error = .listener_invalid;
                self.invalid_listener_fd = listen_fd;
                self.invalid_listener_generation = listen_gen;
            }

            const listener_token = std.math.maxInt(usize);
            var p = core_io.poller.Poller(2 * max_conns + 1 + wake_capacity){};
            const in_backoff = before_wait_ns < self.accept_backoff_until_ns;
            const full = self.active_conns >= max_conns;
            const can_accept = self.accept_enabled and !self.isListenerInvalid() and !in_backoff and
                (!full or (self.http1_keep_alive and self.oldestIdleHttp1() != null)) and self.ev_count < max_events and core_io.poller.isValid(listen_fd);
            const batch_accepts = self.application_body_policy != null;
            // At capacity an accept closes an idle connection. Look for its next request first.
            const accept_last = batch_accepts or full;
            if (can_accept and !accept_last) {
                _ = p.add(listen_fd, listener_token, true, false);
            }

            var effective_timeout_ms: i32 = if (in_backoff and poll_timeout_ms > 0) blk: {
                const rem_ns = self.accept_backoff_until_ns - before_wait_ns;
                const rem_ms = @divTrunc(rem_ns + std.time.ns_per_ms - 1, std.time.ns_per_ms);
                break :blk @intCast(@max(@as(i64, 1), @min(@as(i64, poll_timeout_ms), rem_ms)));
            } else poll_timeout_ms;

            if (partial) |set| set.* = .empty;
            const start_cursor: usize = self.rr_cursor;
            const want_read_all = self.ev_count < max_events;
            for (0..max_conns) |offset| {
                const idx: usize = (start_cursor + offset) % max_conns;
                const slot = &self.slots[idx];
                if (!slot.active or !core_io.poller.isValid(slot.fd)) continue;
                if (partial) |set| {
                    if (slot.mode == .http1 and slot.req_len != 0 and !slot.hasPendingH1Request() and !slot.peer_read_eof) set.set(idx);
                }
                if (slot.mode == .http2) {
                    Self.h2_ops.flushH2Tx(self, slot);
                    if (!slot.active) continue;
                }
                pumpBodyStream(self, slot);
                if (!slot.active) continue;
                drainFilterIntoTx(self, slot);
                if ((slot.close_after_flush or (slot.peer_read_eof and slot.mode != .tunnel)) and !slot.retained_for_drain and !slot.hasPendingH1Request() and !slot.hasDispatchedH2Stream() and !slot.hasPendingTx()) {
                    const reason: CloseReason = if (slot.close_after_flush) slot.close_reason else .peer_eof;
                    self.releaseSlot(slot, true, reason);
                    continue;
                }
                if (core_io.poller.isValid(slot.upstream.fd) and !slot.close_after_flush) {
                    // Tokens [0, max_conns) belong to clients, the next range to origins.
                    Self.tunnel_ops.prepare(self, slot, &p, max_conns + idx, before_wait_ns);
                    if (slot.mode == .http1 and !slot.close_after_flush) {
                        const left = @max(@as(i64, 0), slot.upstream.deadline_ns - before_wait_ns);
                        const ms = @divTrunc(left + std.time.ns_per_ms - 1, std.time.ns_per_ms);
                        if (effective_timeout_ms < 0 or ms < effective_timeout_ms) effective_timeout_ms = @intCast(@min(ms, std.math.maxInt(i32)));
                    }
                }
                const watch_reuse = slot.http1_reuse != .disabled and !slot.http1_extra_input;
                // During an upgrade, keep polling for client EOF. Any early
                // application data remains bounded by the filter's RX capacity.
                const h1_busy = slot.mode == .http1 and slot.hasPendingH1Request() and !wantsHttp1BodyRead(self, slot) and !watch_reuse and !core_io.poller.isValid(slot.upstream.fd);
                const h2_busy = if (comptime use_h2) (slot.mode == .http2 and slot.hasReadyH2Stream()) else false;
                const filter_has_rx_room = if (@hasDecl(@TypeOf(slot.filter), "availableFeedBytes")) slot.filter.availableFeedBytes() > 0 else true;
                const tunnel_busy = slot.mode == .ws_tunnel and slot.req_body_off < slot.req_len;
                // A draining H2 response may still need WINDOW_UPDATE.
                const want_read = !tunnel_busy and want_read_all and filter_has_rx_room and !slot.peer_read_eof and
                    !h1_busy and !h2_busy and (!slot.close_after_flush or slot.retained_for_drain or
                    (use_h2 and self.draining and slot.mode == .http2 and slot.hasDispatchedH2Stream()));
                const want_write = slot.wantsSocketWrite();
                if (!want_read and !want_write) {
                    // A parked upload can still reset. Zero interest reports socket errors
                    // without waking on pipelined bytes or consuming the next request.
                    if (self.application_body_policy == null or slot.poll_hangup) continue;
                    if (!(slot.mode == .http1 and slot.hasPendingH1Request()) and
                        !(slot.mode == .http2 and slot.hasDispatchedH2Stream())) continue;
                }
                _ = p.add(slot.fd, idx, want_read, want_write);
            }

            // Give established sockets first use of the event queue before a batch of connects.
            if (can_accept and accept_last) {
                _ = p.add(listen_fd, listener_token, true, false);
            }
            const pump_fds = p.len;
            for (wakes) |wake| {
                assert(wake.read or wake.write);
                const added = p.add(wake.fd, 0, wake.read, wake.write);
                assert(added);
            }
            if (p.len == 0 and effective_timeout_ms > 0) {
                io.sleep(std.Io.Duration.fromMilliseconds(@intCast(effective_timeout_ms)), .awake) catch {};
            }
            const ready = p.wait(effective_timeout_ms);
            // Charge a new request from the read that starts it. All ready sockets
            // and the ensuing tick share one timestamp, even after a long wait.
            const now_ns: i64 = switch (clock) {
                .caller => before_wait_ns,
                .awake => @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds)),
            };
            if (p.len > 0) {
                if (ready == 0) {
                    for (wakes) |wake| {
                        if (wake.quiet) |result| result.* = true;
                    }
                }
                if (ready > 0) {
                    // Wake sources never enter slot dispatch or the no-progress sleep.
                    for (pump_fds..p.len) |fi| {
                        const ev = p.entry(fi);
                        const signaled = ev.readable or ev.writable or ev.err;
                        if (wakes[fi - pump_fds].quiet) |result| result.* = !signaled;
                        woke = woke or signaled;
                    }
                    var made_progress = woke;
                    var rx_buf: [8192]u8 = undefined;
                    for (0..pump_fds) |fi| {
                        const ev = p.entry(fi);
                        if (ev.token == listener_token) {
                            if (!ev.readable and !ev.err) continue;
                            const limit: usize = if (batch_accepts and !full) 16 else 1;
                            for (0..limit) |_| {
                                if (!self.accept_enabled or self.ev_count >= max_events) break;
                                if (self.active_conns >= max_conns) {
                                    if (!full) break;
                                    self.releaseSlot(self.oldestIdleHttp1() orelse break, true, .idle_timeout);
                                }
                                switch (core_io.poller.acceptPeerNonBlocking(listen_fd)) {
                                    .accepted => |peer| {
                                        made_progress = true;
                                        self.clearAcceptError();
                                        _ = self.openConnWithFdAndPeer(peer.handle, core_io.Address.fromPeer(peer.peer_ip), now_ns) catch {
                                            core_io.poller.closeSocket(peer.handle);
                                            break;
                                        };
                                    },
                                    .would_block => break,
                                    .err => |kind| {
                                        self.last_accept_error = kind;
                                        switch (kind) {
                                            .resource_exhausted => {
                                                self.accept_backoff_until_ns = now_ns + Self.accept_resource_backoff_ns;
                                            },
                                            .listener_invalid => {
                                                made_progress = true;
                                                self.invalid_listener_fd = listen_fd;
                                                self.invalid_listener_generation = listen_gen;
                                            },
                                        }
                                        break;
                                    },
                                }
                            }
                            continue;
                        }
                        // HUP alone can be a half-close. Suppress repeated HUP without
                        // claiming EOF before buffered input has been drained.
                        if (ev.token < max_conns and p.fds[fi].events == 0 and !ev.err) {
                            if (p.fds[fi].revents != 0) self.slots[ev.token].poll_hangup = true;
                            continue;
                        }
                        if (!ev.readable and !ev.writable and !ev.err) continue;
                        if (ev.token >= max_conns) {
                            const idx = ev.token - max_conns;
                            Self.tunnel_ops.ready(self, &self.slots[idx], ev, now_ns);
                            made_progress = true;
                            self.rr_cursor = @intCast((idx + 1) % max_conns);
                            continue;
                        }
                        const slot = &self.slots[ev.token];
                        if (!slot.active or !core_io.poller.isValid(slot.fd)) continue;

                        if (ev.err) {
                            made_progress = true;
                            self.releaseSlot(slot, true, .peer_eof);
                            self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                            continue;
                        }

                        if (ev.readable and self.ev_count < max_events and (!slot.req_body_read_queued or slot.req_len < slot.req_buf.len)) {
                            const max_rx = if (@hasDecl(@TypeOf(slot.filter), "availableFeedBytes"))
                                @min(rx_buf.len, slot.filter.availableFeedBytes())
                            else
                                rx_buf.len;
                            if (max_rx == 0) continue;
                            const probe = self.application_body_policy != null and slot.mode == .http1 and
                                slot.req_body_streaming and slot.req_len == slot.req_buf.len;
                            const result = if (probe) core_io.poller.peekNonBlocking(slot.fd) else core_io.poller.recvNonBlocking(slot.fd, rx_buf[0..max_rx]);
                            switch (result) {
                                .bytes => |n| {
                                    made_progress = true;
                                    slot.req_body_read_queued = probe;
                                    if (!probe) _ = self.feedRaw(slot.conn_id, rx_buf[0..n], now_ns) catch {};
                                    self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                                },
                                .eof => {
                                    made_progress = true;
                                    slot.peer_read_eof = true;
                                    slot.retained_for_drain = false;
                                    if (core_io.poller.isValid(slot.upstream.fd)) {
                                        self.releaseSlot(slot, true, .peer_eof);
                                        self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                                        continue;
                                    }
                                    if (!slot.proxy_v2_done) {
                                        const reason: CloseReason = if (self.proxy_v2_mode.requiredHeader() or slot.proxy_v2_len > 0) .bad_request else .peer_eof;
                                        self.releaseSlot(slot, true, reason);
                                        self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                                        continue;
                                    }
                                    if (slot.mode != .tunnel and !slot.hasPendingTx() and !slot.hasPendingH1Request() and !slot.hasDispatchedH2Stream()) {
                                        const reason: CloseReason = if (slot.close_after_flush) slot.close_reason else .peer_eof;
                                        self.releaseSlot(slot, true, reason);
                                        self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                                        continue;
                                    }
                                },
                                .err => {
                                    made_progress = true;
                                    self.releaseSlot(slot, true, .peer_eof);
                                    self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                                    continue;
                                },
                                .would_block => {},
                            }
                        }

                        if (slot.active) {
                            if (slot.mode == .http2) {
                                Self.h2_ops.flushH2Tx(self, slot);
                                if (!slot.active) continue;
                            }
                            pumpBodyStream(self, slot);
                            if (!slot.active) continue;
                            drainFilterIntoTx(self, slot);
                            if (slot.tx_off < slot.tx_len) {
                                const rem = slot.tx_len - slot.tx_off;
                                switch (core_io.poller.sendNonBlocking(slot.fd, slot.tx_buf[slot.tx_off .. slot.tx_off + rem])) {
                                    .bytes => |wn| {
                                        made_progress = true;
                                        slot.tx_off += @intCast(wn);
                                        slot.last_activity_ns = now_ns;
                                        if (slot.tx_off == slot.tx_len) {
                                            slot.tx_off = 0;
                                            slot.tx_len = 0;
                                            pumpBodyStream(self, slot);
                                            if (!slot.active) continue;
                                            drainFilterIntoTx(self, slot);
                                        }
                                    },
                                    .would_block => {},
                                    .err => {
                                        made_progress = true;
                                        self.releaseSlot(slot, true, .peer_eof);
                                        self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                                        continue;
                                    },
                                }
                            }
                            if ((slot.close_after_flush or (slot.peer_read_eof and slot.mode != .tunnel)) and !slot.retained_for_drain and !slot.hasPendingH1Request() and !slot.hasDispatchedH2Stream() and !slot.hasPendingTx()) {
                                made_progress = true;
                                const reason: CloseReason = if (slot.close_after_flush) slot.close_reason else .peer_eof;
                                self.releaseSlot(slot, true, reason);
                                self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                            }
                        }
                    }

                    if (!made_progress and effective_timeout_ms > 0) {
                        io.sleep(std.Io.Duration.fromMilliseconds(@intCast(@min(effective_timeout_ms, 5))), .awake) catch {};
                    }
                }
            }

            _ = self.tick(now_ns);
            return .{ .woke = woke, .now_ns = now_ns };
        }
    };
}
