//! client_pump: Single-threaded, pull-based, transport-agnostic outbound HTTP/1.1
//! client event pump (`ClientPump(comptime ByteFilter, max_conns, max_events)`).
//!
//! Reuses the exact `ByteFilter` contract (`PassThroughFilter` for zero-C-dep
//! plain TCP / `SimNet`, or `Tls13ClientBioFilter` for AWS-LC TLS 1.3).
//! Enforces strict RFC 9112 response parsing, rejects `Content-Length` +
//! `Transfer-Encoding` response smuggling, decodes bounded chunked bodies,
//! tracks per-slot timeouts, and wipes every closed slot with `secureZero`.

const std = @import("std");
const assert = std.debug.assert;
const build_options = @import("build_options");
const http_wire = @import("http_wire");
const stream_pump = @import("stream_pump.zig");
const tls_filter = @import("tls_filter.zig");

pub const ConnId = stream_pump.ConnId;
pub const conns_max_cap: u32 = stream_pump.conns_max_cap;
pub const events_max_cap: u32 = stream_pump.events_max_cap;
pub const req_buf_bytes: u32 = http_wire.header_bytes_max;
pub const resp_buf_bytes: u32 = 32 * 1024;
pub const resp_headers_max: u32 = 32;

pub const ClientCloseReason = enum(u8) {
    peer_eof = 0,
    tls_error = 1,
    malformed_response = 2,
    response_too_large = 3,
    idle_timeout = 4,
    app_closed = 5,
};

pub const HttpResponseEvent = struct {
    conn_id: ConnId,
    slot_idx: u16,
    status: u16,
    head_len: u32,
    body_off: u32,
    body_len: u32,
    now_ns: i64,
};

pub const ClientPumpEvent = union(enum) {
    connected: struct { conn_id: ConnId, now_ns: i64 },
    http_response: HttpResponseEvent,
    closed: struct { conn_id: ConnId, reason: ClientCloseReason },
};

pub const ParsedResponseHead = struct {
    status: u16,
    head_len: usize,
    content_length: ?usize = null,
    is_chunked: bool = false,
    connection_close: bool = false,
};

/// Strict RFC 9112 HTTP/1.1 response head parser.
/// Rejects malformed status lines, out-of-range status codes, duplicate
/// `Content-Length` values, and `Content-Length` + `Transfer-Encoding` smuggling.
fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (needle.len > haystack.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return true;
    }
    return false;
}

pub fn parseResponseHead(raw: []const u8) error{ Incomplete, MalformedResponse, SmuggledResponse }!ParsedResponseHead {
    const head_end = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return error.Incomplete;
    const head = raw[0..head_end];

    var lines = std.mem.splitSequence(u8, head, "\r\n");
    const status_line = lines.next() orelse return error.MalformedResponse;
    if (!std.mem.startsWith(u8, status_line, "HTTP/1.")) return error.MalformedResponse;
    if (status_line.len < 12) return error.MalformedResponse;
    if (status_line[7] != '0' and status_line[7] != '1') return error.MalformedResponse;
    if (status_line[8] != ' ') return error.MalformedResponse;

    const status = std.fmt.parseInt(u16, status_line[9..12], 10) catch return error.MalformedResponse;
    if (status < 100 or status > 599) return error.MalformedResponse;
    if (status_line.len > 12 and status_line[12] != ' ') return error.MalformedResponse;

    var content_length: ?usize = null;
    var is_chunked = false;
    var connection_close = (status_line[7] == '0');
    var header_count: u32 = 0;

    while (lines.next()) |line| {
        if (line.len == 0) continue;
        header_count += 1;
        if (header_count > resp_headers_max) return error.MalformedResponse;

        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.MalformedResponse;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (name.len == 0) return error.MalformedResponse;

        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            const parsed_cl = std.fmt.parseInt(usize, val, 10) catch return error.MalformedResponse;
            if (content_length != null) return error.SmuggledResponse;
            content_length = parsed_cl;
        } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
            if (containsIgnoreCase(val, "chunked")) {
                is_chunked = true;
            } else {
                return error.MalformedResponse;
            }
        } else if (std.ascii.eqlIgnoreCase(name, "connection")) {
            if (containsIgnoreCase(val, "close")) {
                connection_close = true;
            } else if (containsIgnoreCase(val, "keep-alive")) {
                connection_close = false;
            }
        }
    }

    if (is_chunked and content_length != null) return error.SmuggledResponse;

    return .{
        .status = status,
        .head_len = head_end + 4,
        .content_length = content_length,
        .is_chunked = is_chunked,
        .connection_close = connection_close,
    };
}

/// Decodes a bounded HTTP/1.1 `Transfer-Encoding: chunked` body in place from
/// `encoded` into `decoded_out`. Returns `.incomplete` if more bytes are needed.
pub const ChunkDecodeResult = union(enum) {
    incomplete,
    complete: struct {
        decoded_len: usize,
        consumed_len: usize,
    },
    malformed,
};

pub fn decodeChunkedBody(encoded: []const u8, decoded_out: []u8) ChunkDecodeResult {
    var src_off: usize = 0;
    var dst_off: usize = 0;
    var chunks: u32 = 0;

    while (chunks < 1024) : (chunks += 1) {
        const line_end_rel = std.mem.indexOf(u8, encoded[src_off..], "\r\n") orelse return .incomplete;
        const size_line = encoded[src_off .. src_off + line_end_rel];
        const semi = std.mem.indexOfScalar(u8, size_line, ';') orelse size_line.len;
        const size_str = std.mem.trim(u8, size_line[0..semi], " \t");
        if (size_str.len == 0 or size_str.len > 8) return .malformed;

        const chunk_size = std.fmt.parseInt(usize, size_str, 16) catch return .malformed;
        src_off += line_end_rel + 2;

        if (chunk_size == 0) {
            // Expect trailing CRLF (or empty trailer section ending in CRLF).
            if (encoded.len - src_off < 2) return .incomplete;
            if (encoded[src_off] == '\r' and encoded[src_off + 1] == '\n') {
                return .{ .complete = .{
                    .decoded_len = dst_off,
                    .consumed_len = src_off + 2,
                } };
            }
            const trailer_end = std.mem.indexOf(u8, encoded[src_off..], "\r\n\r\n") orelse return .incomplete;
            return .{ .complete = .{
                .decoded_len = dst_off,
                .consumed_len = src_off + trailer_end + 4,
            } };
        }

        if (chunk_size > decoded_out.len - dst_off) return .malformed;
        if (encoded.len - src_off < chunk_size + 2) return .incomplete;
        @memcpy(decoded_out[dst_off .. dst_off + chunk_size], encoded[src_off .. src_off + chunk_size]);
        src_off += chunk_size;
        if (encoded[src_off] != '\r' or encoded[src_off + 1] != '\n') return .malformed;
        src_off += 2;
        dst_off += chunk_size;
    }
    return .malformed;
}

pub fn ClientPump(comptime ByteFilter: type, comptime max_conns: u32, comptime max_events: u32) type {
    comptime {
        assert(max_conns > 0 and max_conns <= conns_max_cap);
        assert(max_events > 0 and max_events <= events_max_cap);
    }

    return struct {
        const Self = @This();

        const SlotState = enum(u8) {
            free = 0,
            handshaking = 1,
            ready = 2,
            response_ready = 3,
        };

        const Slot = struct {
            state: SlotState = .free,
            conn_id: ConnId = 0,
            last_activity_ns: i64 = 0,
            filter: ByteFilter.ConnState = undefined,
            req_buf: [req_buf_bytes]u8 = @splat(0),
            req_off: u32 = 0,
            req_len: u32 = 0,
            resp_buf: [resp_buf_bytes]u8 = @splat(0),
            resp_len: u32 = 0,
            decoded_body: [resp_buf_bytes]u8 = @splat(0),
            decoded_body_len: u32 = 0,
            response_emitted: bool = false,
            awaiting_eof_body: bool = false,
            eof_head: ParsedResponseHead = .{ .status = 0, .head_len = 0 },
        };

        filter_ctx: ByteFilter.Context,
        idle_timeout_ns: i64,
        max_body_bytes: u32,
        next_conn_id: ConnId = 1,
        slots: [max_conns]Slot = undefined,
        events: [max_events]ClientPumpEvent = undefined,
        ev_head: u32 = 0,
        ev_count: u32 = 0,
        events_dropped: u64 = 0,

        pub fn initInPlace(self: *Self, io: std.Io, cfg: ByteFilter.Config) !void {
            assert(cfg.idle_timeout_ns > 0);
            self.filter_ctx = try ByteFilter.Context.init(io, cfg);
            self.idle_timeout_ns = cfg.idle_timeout_ns;
            self.max_body_bytes = cfg.max_body_bytes;
            self.next_conn_id = 1;
            self.ev_head = 0;
            self.ev_count = 0;
            self.events_dropped = 0;
            for (&self.slots) |*slot| {
                slot.* = .{};
            }
        }

        pub fn init(io: std.Io, cfg: ByteFilter.Config) !Self {
            var self: Self = undefined;
            try self.initInPlace(io, cfg);
            return self;
        }

        pub fn deinit(self: *Self) void {
            for (&self.slots) |*slot| {
                if (slot.state != .free) {
                    slot.filter.deinit();
                    wipeSlot(slot);
                }
            }
            self.filter_ctx.deinit();
        }

        fn wipeSlot(slot: *Slot) void {
            std.crypto.secureZero(u8, &slot.req_buf);
            std.crypto.secureZero(u8, &slot.resp_buf);
            std.crypto.secureZero(u8, &slot.decoded_body);
            slot.state = .free;
            slot.conn_id = 0;
            slot.last_activity_ns = 0;
            slot.req_off = 0;
            slot.req_len = 0;
            slot.resp_len = 0;
            slot.decoded_body_len = 0;
            slot.response_emitted = false;
            slot.awaiting_eof_body = false;
            slot.eof_head = .{ .status = 0, .head_len = 0 };
        }

        pub fn activeCount(self: *const Self) u32 {
            var n: u32 = 0;
            for (&self.slots) |*slot| {
                if (slot.state != .free) n += 1;
            }
            return n;
        }

        fn pushEvent(self: *Self, ev: ClientPumpEvent) void {
            if (self.ev_count >= max_events) {
                self.events_dropped += 1;
                return;
            }
            const idx = (self.ev_head + self.ev_count) % max_events;
            self.events[idx] = ev;
            self.ev_count += 1;
        }

        pub fn pollEvent(self: *Self) ?ClientPumpEvent {
            if (self.ev_count == 0) return null;
            const ev = self.events[self.ev_head];
            self.ev_head = (self.ev_head + 1) % max_events;
            self.ev_count -= 1;
            return ev;
        }

        fn findSlot(self: *Self, conn_id: ConnId) ?u16 {
            if (conn_id == 0) return null;
            for (&self.slots, 0..) |*slot, i| {
                if (slot.state != .free and slot.conn_id == conn_id) return @intCast(i);
            }
            return null;
        }

        /// Returns the raw response head bytes (`HTTP/1.1 ... \r\n\r\n`) for an emitted response event.
        pub fn responseHeadBytes(self: *const Self, ev: HttpResponseEvent) ?[]const u8 {
            if (ev.slot_idx >= max_conns) return null;
            const slot = &self.slots[ev.slot_idx];
            if (slot.state == .free or slot.conn_id != ev.conn_id) return null;
            if (ev.head_len > slot.resp_len) return null;
            return slot.resp_buf[0..ev.head_len];
        }

        /// Returns the decoded response body slice for an emitted response event.
        pub fn responseBodyBytes(self: *const Self, ev: HttpResponseEvent) ?[]const u8 {
            if (ev.slot_idx >= max_conns) return null;
            const slot = &self.slots[ev.slot_idx];
            if (slot.state == .free or slot.conn_id != ev.conn_id) return null;
            if (slot.decoded_body_len > 0) {
                if (ev.body_len > slot.decoded_body_len) return null;
                return slot.decoded_body[0..ev.body_len];
            }
            if (ev.body_off + ev.body_len > slot.resp_len) return null;
            return slot.resp_buf[ev.body_off .. ev.body_off + ev.body_len];
        }

        pub fn openConn(self: *Self, now_ns: i64) !ConnId {
            assert(now_ns >= 0);
            for (&self.slots) |*slot| {
                if (slot.state == .free) {
                    const fs = try ByteFilter.ConnState.init(&self.filter_ctx);
                    const id = self.next_conn_id;
                    self.next_conn_id +%= 1;
                    if (self.next_conn_id == 0) self.next_conn_id = 1;

                    slot.* = .{
                        .state = .handshaking,
                        .conn_id = id,
                        .last_activity_ns = now_ns,
                        .filter = fs,
                    };

                    // Kick off client handshake immediately (generates TLS ClientHello into BIO).
                    switch (slot.filter.stepHandshake()) {
                        .ready => {
                            slot.state = .ready;
                            self.pushEvent(.{ .connected = .{ .conn_id = id, .now_ns = now_ns } });
                        },
                        .want_io => {},
                        .err => {
                            slot.filter.deinit();
                            wipeSlot(slot);
                            return error.HandshakeFailed;
                        },
                    }
                    return id;
                }
            }
            return error.ConnectionPoolFull;
        }

        pub fn closeConn(self: *Self, conn_id: ConnId) void {
            const idx = self.findSlot(conn_id) orelse return;
            self.closeSlotInternal(idx, .app_closed, false);
        }

        fn closeSlotInternal(self: *Self, idx: u16, reason: ClientCloseReason, emit_event: bool) void {
            const slot = &self.slots[idx];
            if (slot.state == .free) return;
            const id = slot.conn_id;
            slot.filter.shutdown();
            slot.filter.deinit();
            wipeSlot(slot);
            if (emit_event) {
                self.pushEvent(.{ .closed = .{ .conn_id = id, .reason = reason } });
            }
        }

        /// Queues an outbound HTTP/1.1 request on `conn_id`. If the TLS handshake
        /// is still in progress, the request is buffered and automatically flushed
        /// as soon as the handshake reaches `.ready`.
        pub fn sendRequest(self: *Self, conn_id: ConnId, raw_req: []const u8, now_ns: i64) !void {
            assert(now_ns >= 0);
            const idx = self.findSlot(conn_id) orelse return error.UnknownConnection;
            const slot = &self.slots[idx];
            if (raw_req.len == 0 or raw_req.len > req_buf_bytes) return error.RequestTooLarge;
            if (slot.req_len > slot.req_off) return error.RequestAlreadyInFlight;

            @memcpy(slot.req_buf[0..raw_req.len], raw_req);
            slot.req_off = 0;
            slot.req_len = @intCast(raw_req.len);
            slot.resp_len = 0;
            slot.decoded_body_len = 0;
            slot.response_emitted = false;
            slot.awaiting_eof_body = false;
            slot.last_activity_ns = now_ns;

            if (slot.state == .ready or slot.state == .response_ready) {
                slot.state = .ready;
                self.flushPendingReq(slot);
            }
        }

        fn flushPendingReq(self: *Self, slot: *Slot) void {
            _ = self;
            var iters: u32 = 0;
            while (slot.req_off < slot.req_len and iters < 32) : (iters += 1) {
                const n = slot.filter.writePlainPartial(slot.req_buf[slot.req_off..slot.req_len]) catch break;
                if (n == 0) break;
                slot.req_off += @intCast(n);
            }
            if (slot.req_off == slot.req_len) {
                slot.req_off = 0;
                slot.req_len = 0;
            }
        }

        pub fn feedRaw(self: *Self, conn_id: ConnId, wire_bytes: []const u8, now_ns: i64) !usize {
            assert(now_ns >= 0);
            const idx = self.findSlot(conn_id) orelse return error.UnknownConnection;
            const slot = &self.slots[idx];
            slot.last_activity_ns = now_ns;

            var total_fed: usize = 0;
            var outer_iters: u32 = 0;
            while (outer_iters < 64) : (outer_iters += 1) {
                if (total_fed < wire_bytes.len) {
                    const n = slot.filter.feedRaw(wire_bytes[total_fed..]);
                    total_fed += n;
                }

                if (slot.state == .handshaking) {
                    switch (slot.filter.stepHandshake()) {
                        .ready => {
                            slot.state = .ready;
                            self.pushEvent(.{ .connected = .{ .conn_id = conn_id, .now_ns = now_ns } });
                            self.flushPendingReq(slot);
                        },
                        .want_io => {
                            if (total_fed >= wire_bytes.len) break;
                            continue;
                        },
                        .err => {
                            self.closeSlotInternal(idx, .tls_error, true);
                            return total_fed;
                        },
                    }
                }

                // Flush any remaining outbound request bytes if BIO space freed up.
                if (slot.req_off < slot.req_len) {
                    self.flushPendingReq(slot);
                }

                // Drain plaintext response bytes from ByteFilter.
                var made_progress = false;
                var read_iters: u32 = 0;
                while (read_iters < 32) : (read_iters += 1) {
                    if (slot.resp_len >= resp_buf_bytes) {
                        self.closeSlotInternal(idx, .response_too_large, true);
                        return total_fed;
                    }
                    switch (slot.filter.readPlain(slot.resp_buf[slot.resp_len..])) {
                        .bytes => |n| {
                            slot.resp_len += @intCast(n);
                            made_progress = true;
                        },
                        .want_io => break,
                        .eof => {
                            self.handleEofOnSlot(idx, now_ns);
                            return total_fed;
                        },
                        .err => {
                            self.closeSlotInternal(idx, .tls_error, true);
                            return total_fed;
                        },
                    }
                }

                if (!slot.response_emitted and slot.resp_len > 0) {
                    if (self.tryParseResponse(idx, now_ns)) {
                        // Slot may have been closed on error or emitted response.
                        if (self.slots[idx].state == .free) return total_fed;
                    }
                }

                if (total_fed >= wire_bytes.len and !made_progress) break;
            }
            return total_fed;
        }

        /// Notifies the pump that the upstream peer closed the transport (TCP FIN / RST).
        pub fn notifyEof(self: *Self, conn_id: ConnId, now_ns: i64) void {
            assert(now_ns >= 0);
            const idx = self.findSlot(conn_id) orelse return;
            self.handleEofOnSlot(idx, now_ns);
        }

        fn handleEofOnSlot(self: *Self, idx: u16, now_ns: i64) void {
            const slot = &self.slots[idx];
            if (slot.state == .free) return;
            // Parse any complete response already buffered before TLS close_notify / TCP FIN.
            if (!slot.response_emitted and slot.resp_len > 0) {
                _ = self.tryParseResponse(idx, now_ns);
                if (self.slots[idx].state == .free or self.slots[idx].response_emitted) return;
            }
            if (!slot.response_emitted and slot.awaiting_eof_body) {
                const body_off = slot.eof_head.head_len;
                const body_len = slot.resp_len - body_off;
                if (body_len > self.max_body_bytes) {
                    self.closeSlotInternal(idx, .response_too_large, true);
                    return;
                }
                slot.response_emitted = true;
                slot.state = .response_ready;
                self.pushEvent(.{ .http_response = .{
                    .conn_id = slot.conn_id,
                    .slot_idx = idx,
                    .status = slot.eof_head.status,
                    .head_len = @intCast(slot.eof_head.head_len),
                    .body_off = @intCast(body_off),
                    .body_len = @intCast(body_len),
                    .now_ns = now_ns,
                } });
                return;
            }
            self.closeSlotInternal(idx, .peer_eof, true);
        }

        fn tryParseResponse(self: *Self, idx: u16, now_ns: i64) bool {
            const slot = &self.slots[idx];
            const raw = slot.resp_buf[0..slot.resp_len];
            const head = parseResponseHead(raw) catch |err| switch (err) {
                error.Incomplete => return false,
                error.MalformedResponse, error.SmuggledResponse => {
                    self.closeSlotInternal(idx, .malformed_response, true);
                    return true;
                },
            };

            const body_slice = raw[head.head_len..];

            // 204 No Content and 304 Not Modified never carry a body.
            if (head.status == 204 or head.status == 304) {
                slot.response_emitted = true;
                slot.state = .response_ready;
                self.pushEvent(.{ .http_response = .{
                    .conn_id = slot.conn_id,
                    .slot_idx = idx,
                    .status = head.status,
                    .head_len = @intCast(head.head_len),
                    .body_off = @intCast(head.head_len),
                    .body_len = 0,
                    .now_ns = now_ns,
                } });
                return true;
            }

            if (head.is_chunked) {
                switch (decodeChunkedBody(body_slice, &slot.decoded_body)) {
                    .incomplete => return false,
                    .malformed => {
                        self.closeSlotInternal(idx, .malformed_response, true);
                        return true;
                    },
                    .complete => |res| {
                        if (res.decoded_len > self.max_body_bytes) {
                            self.closeSlotInternal(idx, .response_too_large, true);
                            return true;
                        }
                        slot.decoded_body_len = @intCast(res.decoded_len);
                        slot.response_emitted = true;
                        slot.state = .response_ready;
                        self.pushEvent(.{ .http_response = .{
                            .conn_id = slot.conn_id,
                            .slot_idx = idx,
                            .status = head.status,
                            .head_len = @intCast(head.head_len),
                            .body_off = 0,
                            .body_len = @intCast(res.decoded_len),
                            .now_ns = now_ns,
                        } });
                        return true;
                    },
                }
            }

            if (head.content_length) |cl| {
                if (cl > self.max_body_bytes or head.head_len + cl > resp_buf_bytes) {
                    self.closeSlotInternal(idx, .response_too_large, true);
                    return true;
                }
                if (body_slice.len < cl) return false;
                slot.response_emitted = true;
                slot.state = .response_ready;
                self.pushEvent(.{ .http_response = .{
                    .conn_id = slot.conn_id,
                    .slot_idx = idx,
                    .status = head.status,
                    .head_len = @intCast(head.head_len),
                    .body_off = @intCast(head.head_len),
                    .body_len = @intCast(cl),
                    .now_ns = now_ns,
                } });
                return true;
            }

            // No Content-Length and not chunked: wait for EOF to delimit body.
            slot.awaiting_eof_body = true;
            slot.eof_head = head;
            return false;
        }

        pub fn drainRaw(self: *Self, conn_id: ConnId, out_buf: []u8) usize {
            const idx = self.findSlot(conn_id) orelse return 0;
            const slot = &self.slots[idx];
            if (slot.state == .ready and slot.req_off < slot.req_len) {
                self.flushPendingReq(slot);
            }
            return slot.filter.drainRaw(out_buf);
        }

        pub fn pendingRawBytes(self: *Self, conn_id: ConnId) usize {
            const idx = self.findSlot(conn_id) orelse return 0;
            const slot = &self.slots[idx];
            return slot.filter.pendingRawBytes() + (slot.req_len - slot.req_off);
        }

        /// Evicts any outbound connection that has exceeded `idle_timeout_ns`.
        pub fn tick(self: *Self, now_ns: i64) u32 {
            assert(now_ns >= 0);
            var evicted: u32 = 0;
            for (&self.slots, 0..) |*slot, i| {
                if (slot.state != .free) {
                    if (now_ns - slot.last_activity_ns >= self.idle_timeout_ns) {
                        self.closeSlotInternal(@intCast(i), .idle_timeout, true);
                        evicted += 1;
                    }
                }
            }
            return evicted;
        }
    };
}

pub fn HttpClientPump(comptime max_conns: u32, comptime max_events: u32) type {
    return ClientPump(stream_pump.PassThroughFilter, max_conns, max_events);
}

pub fn TlsClientPump(comptime max_conns: u32, comptime max_events: u32) type {
    return ClientPump(tls_filter.Tls13ClientBioFilter, max_conns, max_events);
}

test "ClientPump parses fragmented Content-Length, chunked, and EOF responses" {
    var cp = try HttpClientPump(4, 16).init(std.testing.io, .{
        .idle_timeout_ns = 1_000_000_000,
        .max_body_bytes = 8192,
    });
    defer cp.deinit();

    // 1. Byte-at-a-time Content-Length response.
    const c1 = try cp.openConn(10);
    _ = cp.pollEvent(); // .connected
    try cp.sendRequest(c1, "GET /ping HTTP/1.1\r\nHost: up\r\n\r\n", 10);
    var tx_buf: [256]u8 = undefined;
    const tx_n = cp.drainRaw(c1, &tx_buf);
    try std.testing.expectEqualStrings("GET /ping HTTP/1.1\r\nHost: up\r\n\r\n", tx_buf[0..tx_n]);

    const resp1 = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong";
    for (resp1, 0..) |b, i| {
        const single = [_]u8{b};
        _ = try cp.feedRaw(c1, &single, 20 + @as(i64, @intCast(i)));
    }
    const ev1 = cp.pollEvent() orelse return error.MissingResponse;
    try std.testing.expectEqual(@as(u16, 200), ev1.http_response.status);
    try std.testing.expectEqualStrings("pong", cp.responseBodyBytes(ev1.http_response).?);
    cp.closeConn(c1);

    // 2. Chunked Transfer-Encoding response.
    const c2 = try cp.openConn(100);
    _ = cp.pollEvent(); // .connected
    const resp2 = "HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    _ = try cp.feedRaw(c2, resp2, 110);
    const ev2 = cp.pollEvent() orelse return error.MissingResponse;
    try std.testing.expectEqual(@as(u16, 201), ev2.http_response.status);
    try std.testing.expectEqualStrings("hello world", cp.responseBodyBytes(ev2.http_response).?);
    cp.closeConn(c2);

    // 3. EOF-delimited Connection: close response.
    const c3 = try cp.openConn(200);
    _ = cp.pollEvent(); // .connected
    _ = try cp.feedRaw(c3, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\neof-body", 210);
    try std.testing.expect(cp.pollEvent() == null);
    cp.notifyEof(c3, 220);
    const ev3 = cp.pollEvent() orelse return error.MissingResponse;
    try std.testing.expectEqual(@as(u16, 200), ev3.http_response.status);
    try std.testing.expectEqualStrings("eof-body", cp.responseBodyBytes(ev3.http_response).?);
    cp.closeConn(c3);
    try std.testing.expectEqual(@as(u32, 0), cp.activeCount());
}

test "ClientPump rejects smuggled CL+TE responses and evicts timed-out slots" {
    var cp = try HttpClientPump(4, 16).init(std.testing.io, .{
        .idle_timeout_ns = 500,
        .max_body_bytes = 4096,
    });
    defer cp.deinit();

    const c1 = try cp.openConn(10);
    _ = cp.pollEvent(); // .connected
    _ = try cp.feedRaw(c1, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 20);
    const ev1 = cp.pollEvent() orelse return error.MissingClose;
    try std.testing.expectEqual(ClientCloseReason.malformed_response, ev1.closed.reason);

    const c2 = try cp.openConn(100);
    _ = cp.pollEvent(); // .connected
    try std.testing.expectEqual(@as(u32, 1), cp.tick(700));
    const ev2 = cp.pollEvent() orelse return error.MissingTimeout;
    try std.testing.expectEqual(c2, ev2.closed.conn_id);
    try std.testing.expectEqual(ClientCloseReason.idle_timeout, ev2.closed.reason);
    try std.testing.expectEqual(@as(u32, 0), cp.activeCount());
}
