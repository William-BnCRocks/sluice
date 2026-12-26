//! stream_pump_h2: HTTP/2 session lifecycle, request events, and response submission for `StreamPump`.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const http_server = @import("root.zig");
const wire = @import("stream_pump_wire.zig");

const h2 = http_wire.h2_session;
const ConnId = wire.ConnId;
const ConnMode = wire.ConnMode;
const CloseReason = wire.CloseReason;
const RequestBodyRead = wire.RequestBodyRead;
const H2StreamSlot = wire.H2StreamSlot;
const h2_streams_max = wire.h2_streams_max;
const h2_stream_timeouts_max = wire.h2_stream_timeouts_max;
const h2_body_bytes = wire.h2_body_bytes;
const h2_resp_buf_bytes = wire.h2_resp_buf_bytes;
const tx_buf_bytes = wire.tx_buf_bytes;
const isBodylessStatus = wire.isBodylessStatus;
const forbidsContentLengthHeader = wire.forbidsContentLengthHeader;
const hasExplicitContentLength = wire.hasExplicitContentLength;
const releaseResponseBodyIfStream = wire.releaseResponseBodyIfStream;

/// Largest response head, counted before compression.
const response_head_bytes_max = 64 * 1024;

// Sessions outlive no pump, but a pump has no allocator of its own.
const session_allocator = if (builtin.single_threaded) std.heap.page_allocator else std.heap.smp_allocator;

const session_settings = [_]http_wire.h2_frame.SettingValue{
    .{ .id = .max_concurrent_streams, .value = h2_streams_max },
    .{ .id = .max_header_list_size, .value = wire.h2_list_bytes },
    // Only when the application returns credit itself.
    .{ .id = .initial_window_size, .value = wire.h2_body_bytes + wire.h2_body_lookahead_bytes },
};

/// The stream slot enforces its own, tighter budgets with 414 and 431.
const session_options: h2.Options = .{
    .streams_max = h2_streams_max,
    .field_bytes_max = http_wire.header_bytes_max + 256,
    .header_list_max = 4 * http_wire.header_bytes_max,
    .fields_max = 4 * http_wire.headers_max,
};
comptime {
    assert(session_options.field_bytes_max > wire.h2_path_bytes + ":path".len);
    assert(session_options.header_list_max >= wire.h2_list_bytes);
    assert(session_options.fields_max > http_wire.headers_max + 4);
}

fn representationLength(resp: *const http_server.Response, is_head: bool) ?u64 {
    if ((!is_head and resp.status != 304) or forbidsContentLengthHeader(resp.status) or hasExplicitContentLength(resp)) return null;
    if (resp.representation_length) |len| return len;
    if (resp.status == 304) return null;
    return switch (resp.body) {
        .slice => |bytes| bytes.len,
        .file_region => |region| region.len,
        .stream, .empty => null,
    };
}

fn appendResponseFields(resp: *const http_server.Response, fields: []h2.Field, start: usize, lower_names: []u8) !usize {
    var used: usize = 0;
    var nv_count = start;
    for (resp.headerSlice()) |hdr| {
        if (!http_server.isCleanHeaderToken(hdr.name) or !http_server.isCleanHeaderValue(hdr.value)) return error.InvalidHeader;
        if (std.ascii.eqlIgnoreCase(hdr.name, "transfer-encoding") or
            std.ascii.eqlIgnoreCase(hdr.name, "connection") or
            std.ascii.eqlIgnoreCase(hdr.name, "keep-alive") or
            std.ascii.eqlIgnoreCase(hdr.name, "upgrade") or
            std.ascii.eqlIgnoreCase(hdr.name, "proxy-connection"))
        {
            continue;
        }
        if (forbidsContentLengthHeader(resp.status) and std.ascii.eqlIgnoreCase(hdr.name, "content-length")) {
            continue;
        }
        if (hdr.name.len > lower_names.len - used) return error.BufferTooSmall;
        const name = lower_names[used..][0..hdr.name.len];
        for (hdr.name, name) |ch, *dst| dst.* = std.ascii.toLower(ch);
        used += name.len;
        fields[nv_count] = .{ .name = name, .value = hdr.value };
        nv_count += 1;
    }

    var bound: usize = 17 + 12 * nv_count;
    for (fields[0..nv_count]) |field| bound +|= field.name.len +| field.value.len;
    if (bound > response_head_bytes_max) return error.BufferTooSmall;
    return nv_count;
}

pub fn Ops(comptime Self: type) type {
    const use_h2 = Self.use_h2;
    const ConnSlot = Self.ConnSlot;
    const max_events = Self.max_events_count;

    return struct {
        fn claimEarly(self: *Self, slot: *ConnSlot, now_ns: i64) bool {
            assert(slot.h2_state.early_index == null);
            for (&self.h2_early_windows, 0..) |*window, i| {
                if (window.claimed) continue;
                window.claimed = true;
                slot.h2_state.early_index = @intCast(i);
                slot.h2_state.early_reserved_ns = now_ns;
                return true;
            }
            self.h2_early_rejections +|= 1;
            return false;
        }

        // With more streams than loans, application uploads leave the last loan
        // to buffered requests, which a mixed listener serves without an upload slot.
        fn uploadBlocks(self: *Self, st: *const H2StreamSlot) []wire.H2UploadBlock {
            const loans = @typeInfo(@FieldType(Self, "h2_uploads")).array.len;
            const scarce = comptime use_h2 and loans < Self.max_conns_count * h2_streams_max;
            if (scarce and self.application_body_policy != null and st.body_streaming) return self.h2_uploads[0 .. loans - 1];
            return &self.h2_uploads;
        }

        fn earlyWindow(self: *Self, slot: *ConnSlot) ?*wire.H2EarlyWindow {
            if (comptime !use_h2) return null;
            const index = slot.h2_state.early_index orelse return null;
            const window = &self.h2_early_windows[index];
            assert(window.claimed);
            return window;
        }

        pub fn releaseEarly(self: *Self, slot: *ConnSlot) void {
            const window = earlyWindow(self, slot) orelse return;
            window.release();
            slot.h2_state.early_index = null;
        }

        fn releaseIfDrained(self: *Self, slot: *ConnSlot) void {
            const window = earlyWindow(self, slot) orelse return;
            if (slot.h2_state.window_acknowledged and !window.pending()) releaseEarly(self, slot);
        }

        pub fn discardEarly(self: *Self, slot: *ConnSlot, stream_id: i32) void {
            const window = earlyWindow(self, slot) orelse return;
            window.discard(stream_id);
            releaseIfDrained(self, slot);
        }

        fn appendBody(self: *Self, slot: *ConnSlot, st: *H2StreamSlot, data: []const u8) bool {
            st.compactBodyBuf();
            if (data.len > st.bodyBuffer().len - st.body_len) {
                if (slot.h2_state.window_acknowledged) return false;
                const window = earlyWindow(self, slot) orelse return false;
                return window.spill(st, data);
            }
            @memcpy(st.bodyBuffer()[st.body_len..][0..data.len], data);
            st.body_len += @intCast(data.len);
            return true;
        }

        pub fn submitH2Response(
            self: *Self,
            conn_id: ConnId,
            stream_id: i32,
            resp: *const http_server.Response,
            flush_now: bool,
        ) !void {
            _ = try submitH2ResponseWithStatus(self, conn_id, stream_id, resp, flush_now);
        }

        pub fn submitH2ResponseWithStatus(
            self: *Self,
            conn_id: ConnId,
            stream_id: i32,
            resp: *const http_server.Response,
            flush_now: bool,
        ) !u16 {
            assert(stream_id > 0);
            if (comptime !use_h2) return error.H2Disabled;
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (slot.mode != .http2) return error.InvalidConnMode;
            const h2_sess = slot.h2_sess orelse return error.InvalidConnMode;
            const st = slot.findH2Stream(stream_id) orelse return error.UnknownStream;

            const status = resp.status;
            if (status >= 100 and status < 200)
                return replaceInvalidResponse(self, conn_id, stream_id, resp, flush_now);

            const is_head_req = std.ascii.eqlIgnoreCase(st.method[0..st.method_len], "HEAD");
            const suppress_body = is_head_req or isBodylessStatus(status);

            var status_buf: [8]u8 = undefined;
            const status_str = std.fmt.bufPrint(&status_buf, "{d}", .{status}) catch unreachable;

            var fields: [http_server.response_headers_max + 4]h2.Field = undefined;
            var nv_count: usize = 0;
            fields[nv_count] = .{ .name = ":status", .value = status_str };
            nv_count += 1;

            if (resp.content_type) |ct| {
                if (http_server.isCleanHeaderValue(ct)) {
                    fields[nv_count] = .{ .name = "content-type", .value = ct };
                    nv_count += 1;
                }
            }

            var ra_buf: [16]u8 = undefined;
            if (resp.retry_after_sec) |sec| {
                if (std.fmt.bufPrint(&ra_buf, "{d}", .{sec})) |ra_str| {
                    fields[nv_count] = .{ .name = "retry-after", .value = ra_str };
                    nv_count += 1;
                } else |_| {}
            }

            var length_buf: [20]u8 = undefined;
            if (representationLength(resp, is_head_req)) |len| {
                const value = std.fmt.bufPrint(&length_buf, "{d}", .{len}) catch unreachable;
                fields[nv_count] = .{ .name = "content-length", .value = value };
                nv_count += 1;
            }

            var lower_names: [http_wire.header_bytes_max]u8 = undefined;
            nv_count = appendResponseFields(resp, &fields, nv_count, &lower_names) catch
                return replaceInvalidResponse(self, conn_id, stream_id, resp, flush_now);

            st.resp_len = 0;
            st.resp_off = 0;
            st.trailer_len = 0;
            st.trailers_submitted = false;
            st.body_stream.clear();
            // A release callback can invalidate response storage or close the
            // session. Finish using the borrowed fields before calling it.
            defer if (suppress_body) releaseResponseBodyIfStream(resp);
            if (!suppress_body) switch (resp.body) {
                .empty => {},
                .slice => |s| {
                    if (s.len <= st.resp_buf.len) {
                        @memcpy(st.resp_buf[0..s.len], s);
                        st.resp_len = @intCast(s.len);
                    } else {
                        st.body_stream = .{ .slice = .{ .data = s, .off = 0 } };
                    }
                },
                .file_region => |fr| {
                    if (comptime builtin.os.tag == .windows) {
                        if (fr.len > 0) {
                            st.request_dispatched = false;
                            resetStream(h2_sess, stream_id, .internal_error);
                            if (flush_now) {
                                flushH2Tx(self, slot);
                                Self.io_ops.drainFilterIntoTx(self, slot);
                            }
                            return error.UnsupportedBodySource;
                        }
                    }
                    st.body_stream = .{ .file_region = .{ .fd = fr.fd, .offset = fr.offset, .remaining = fr.len } };
                },
                .stream => |bs| {
                    st.body_stream = .{ .stream = .{ .ctx = bs.ctx, .nextFn = bs.nextFn, .releaseFn = bs.releaseFn } };
                },
            };

            h2_sess.respond(@intCast(stream_id), fields[0..nv_count], if (suppress_body) .none else .source) catch {
                st.body_stream.clear();
                return error.H2SubmitFailed;
            };
            st.response_submitted = true;

            if (flush_now) {
                flushH2Tx(self, slot);
                Self.io_ops.drainFilterIntoTx(self, slot);
            }
            self.flushPendingEvents();
            return status;
        }

        fn replaceInvalidResponse(self: *Self, conn_id: ConnId, stream_id: i32, resp: *const http_server.Response, flush_now: bool) error{H2SubmitFailed}!u16 {
            // Ownership has transferred. A reentrant release may even close the
            // connection. Report any subsequent failure as already consumed.
            releaseResponseBodyIfStream(resp);
            const fallback = http_server.Response{ .status = 500, .body = .{ .slice = "internal error" } };
            return submitH2ResponseWithStatus(self, conn_id, stream_id, &fallback, flush_now) catch error.H2SubmitFailed;
        }

        pub fn beginPushH2Response(
            self: *Self,
            conn_id: ConnId,
            stream_id: i32,
            resp: *const http_server.Response,
            bodyless: bool,
        ) !void {
            assert(stream_id > 0);
            if (resp.body != .empty) {
                releaseResponseBodyIfStream(resp);
                return error.UnsupportedBodySource;
            }
            if (comptime !use_h2) return error.H2Disabled;
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (slot.mode != .http2) return error.InvalidConnMode;
            const h2_sess = slot.h2_sess orelse return error.InvalidConnMode;
            const st = slot.findH2Stream(stream_id) orelse return error.UnknownStream;

            if (resp.status >= 100 and resp.status < 200) {
                const err_resp = http_server.Response{ .status = 500, .body = .{ .slice = "internal error" } };
                return submitH2Response(self, conn_id, stream_id, &err_resp, true);
            }

            const is_head_req = std.ascii.eqlIgnoreCase(st.method[0..st.method_len], "HEAD");
            const suppress_body = bodyless or is_head_req or isBodylessStatus(resp.status);

            var status_buf: [8]u8 = undefined;
            const status_str = std.fmt.bufPrint(&status_buf, "{d}", .{resp.status}) catch "500";

            var fields: [http_server.response_headers_max + 4]h2.Field = undefined;
            var nv_count: usize = 0;
            fields[nv_count] = .{ .name = ":status", .value = status_str };
            nv_count += 1;

            if (resp.content_type) |ct| {
                if (http_server.isCleanHeaderValue(ct)) {
                    fields[nv_count] = .{ .name = "content-type", .value = ct };
                    nv_count += 1;
                }
            }

            var ra_buf: [16]u8 = undefined;
            if (resp.retry_after_sec) |sec| {
                if (std.fmt.bufPrint(&ra_buf, "{d}", .{sec})) |ra_str| {
                    fields[nv_count] = .{ .name = "retry-after", .value = ra_str };
                    nv_count += 1;
                } else |_| {}
            }

            var length_buf: [20]u8 = undefined;
            if (representationLength(resp, is_head_req)) |len| {
                const value = std.fmt.bufPrint(&length_buf, "{d}", .{len}) catch unreachable;
                fields[nv_count] = .{ .name = "content-length", .value = value };
                nv_count += 1;
            }

            var lower_names: [http_wire.header_bytes_max]u8 = undefined;
            nv_count = try appendResponseFields(resp, &fields, nv_count, &lower_names);

            st.resp_len = 0;
            st.resp_off = 0;
            st.body_stream.clear();
            if (!suppress_body) {
                st.body_stream = .{ .push = .{ .chunked = false, .eof = false } };
            }

            h2_sess.respond(@intCast(stream_id), fields[0..nv_count], if (suppress_body) .none else .source) catch {
                st.body_stream.clear();
                return error.H2SubmitFailed;
            };
            st.response_submitted = true;
            flushH2Tx(self, slot);
            Self.io_ops.drainFilterIntoTx(self, slot);
            self.flushPendingEvents();
        }

        pub fn canPushResponseH2(self: *const Self, conn_id: ConnId, stream_id: i32) bool {
            if (comptime !use_h2) return false;
            const idx = self.findSlotIndex(conn_id) orelse return false;
            const slot = &self.slots[idx];
            if (!slot.handshake_done or slot.mode != .http2) return false;
            const st = slot.findH2StreamConst(stream_id) orelse return false;
            if (st.body_stream != .push or st.body_stream.push.eof) return false;
            if (st.resp_off < st.resp_len) return false;
            const pending_tx: usize = (slot.tx_len - slot.tx_off) + slot.filter.pendingRawBytes();
            return pending_tx <= (tx_buf_bytes / 2);
        }

        pub fn pushResponseBytesH2(self: *Self, conn_id: ConnId, stream_id: i32, data: []const u8) !usize {
            if (comptime !use_h2) return error.H2Disabled;
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (slot.mode != .http2) return error.InvalidConnMode;
            const h2_sess = slot.h2_sess orelse return error.InvalidConnMode;
            const st = slot.findH2Stream(stream_id) orelse return error.UnknownStream;
            if (st.body_stream != .push or st.body_stream.push.eof) return error.InvalidStreamState;
            if (data.len == 0) return 0;

            if (st.resp_off < st.resp_len) {
                flushH2Tx(self, slot);
                if (!slot.active) return error.UnknownConn;
                if (st.resp_off < st.resp_len) return 0;
            }
            Self.io_ops.drainFilterIntoTx(self, slot);
            const pending_tx: usize = (slot.tx_len - slot.tx_off) + slot.filter.pendingRawBytes();
            if (pending_tx > (tx_buf_bytes / 2)) return 0;

            const n = @min(data.len, st.resp_buf.len);
            @memcpy(st.resp_buf[0..n], data[0..n]);
            st.resp_off = 0;
            st.resp_len = @intCast(n);
            h2_sess.resumeBody(@intCast(stream_id));
            flushH2Tx(self, slot);
            return n;
        }

        pub fn finishPushResponseH2(self: *Self, conn_id: ConnId, stream_id: i32) !void {
            return finishPushResponseWithTrailersH2(self, conn_id, stream_id, "");
        }

        pub fn finishPushResponseWithTrailersH2(self: *Self, conn_id: ConnId, stream_id: i32, raw_trailers: []const u8) !void {
            if (comptime !use_h2) return error.H2Disabled;
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (slot.mode != .http2) return error.InvalidConnMode;
            const h2_sess = slot.h2_sess orelse return error.InvalidConnMode;
            const st = slot.findH2Stream(stream_id) orelse return error.UnknownStream;
            if (st.body_stream == .none and st.response_submitted) return;
            if (st.body_stream != .push) return error.InvalidStreamState;
            if (raw_trailers.len > st.trailer_buf.len or !wire.validateH2Trailers(raw_trailers)) return error.TrailersTooLarge;

            if (raw_trailers.len > 0) {
                @memcpy(st.trailer_buf[0..raw_trailers.len], raw_trailers);
                st.trailer_len = @intCast(raw_trailers.len);
            } else {
                st.trailer_len = 0;
            }
            st.trailers_submitted = false;
            st.body_stream.push.eof = true;
            h2_sess.resumeBody(@intCast(stream_id));
            flushH2Tx(self, slot);
        }

        pub fn abortPushResponseH2(self: *Self, conn_id: ConnId, stream_id: i32) void {
            if (comptime !use_h2) return;
            const idx = self.findSlotIndex(conn_id) orelse return;
            const slot = &self.slots[idx];
            if (slot.mode != .http2) return;
            const h2_sess = slot.h2_sess orelse return;
            const st = slot.findH2Stream(stream_id) orelse return;
            st.body_stream.clear();
            st.resp_len = 0;
            st.resp_off = 0;
            st.trailer_len = 0;
            st.trailers_submitted = false;
            resetStream(h2_sess, stream_id, .internal_error);
            flushH2Tx(self, slot);
        }

        pub fn hasPayload(self: *Self, slot: *ConnSlot, st: *const H2StreamSlot) bool {
            if (st.body_off < st.body_len) return true;
            const window = earlyWindow(self, slot) orelse return false;
            return window.first(st.stream_id) != null;
        }

        pub fn readRequestBodyH2(self: *Self, conn_id: ConnId, stream_id: i32, dst: []u8) RequestBodyRead {
            if (comptime !use_h2) return .err;
            const idx = self.findSlotIndex(conn_id) orelse return .err;
            const slot = &self.slots[idx];
            if (slot.mode != .http2) return .err;
            var st = slot.findH2Stream(stream_id) orelse return .err;
            if (!st.body_streaming) return .err;
            if (st.body_err) return .err;
            if (dst.len == 0) return .would_block;
            if (st.body_off == st.body_len and !st.body_eof and !st.body_err) {
                stepSlotH2(self, idx, slot.last_activity_ns);
                if (!slot.active or slot.conn_id != conn_id) return .err;
                st = slot.findH2Stream(stream_id) orelse return .err;
                if (!st.body_streaming or st.body_aborted or st.body_err) return .err;
            }
            const early = if (earlyWindow(self, slot)) |window| window.first(stream_id) else null;
            const src = if (early) |page| page.bytes[page.off..] else st.bodyBuffer()[st.body_off..st.body_len];
            if (src.len > 0) {
                const n = @min(src.len, dst.len);
                // Return stream credit only as the application frees storage.
                if (slot.h2_state.manual_credit and !st.body_eof) {
                    const hs = slot.h2_sess orelse return .err;
                    hs.consumeStream(@intCast(stream_id), n) catch return .err;
                }
                if (n != 0) st.body_started = true;
                @memcpy(dst[0..n], src[0..n]);
                if (early) |page| {
                    page.off += @intCast(n);
                    if (page.off == page.bytes.len) {
                        page.clear();
                        releaseIfDrained(self, slot);
                    }
                    return .{ .bytes = n };
                }
                st.body_off += @intCast(n);
                if (st.body_off == st.body_len) {
                    st.body_off = 0;
                    st.body_len = 0;
                }
                return .{ .bytes = n };
            }
            if (st.body_eof) return .eof;
            return .would_block;
        }

        /// If the session cannot queue the frame, its next receive or flush
        /// reports that and closes the connection.
        fn resetStream(hs: *h2.Session, stream_id: i32, code: h2.ErrorCode) void {
            hs.reset(@intCast(stream_id), code) catch {};
        }

        fn submitBodyReset(hs: *h2.Session, st: *H2StreamSlot, now_ns: i64) void {
            st.rst_submitted = true;
            st.started_ns = now_ns;
            resetStream(hs, st.stream_id, .no_error);
        }

        pub fn abortRequestBodyH2(self: *Self, conn_id: ConnId, stream_id: i32) void {
            if (comptime !use_h2) return;
            const idx = self.findSlotIndex(conn_id) orelse return;
            const slot = &self.slots[idx];
            if (slot.mode != .http2) return;
            const st = slot.findH2Stream(stream_id) orelse return;
            discardEarly(self, slot, stream_id);
            st.body_aborted = true;
            st.body_streaming = false;
            st.body_eof = true;
            st.body_off = 0;
            st.body_len = 0;
            if (st.resp_end_stream_sent and !st.rst_submitted) {
                if (slot.h2_sess) |hs| {
                    submitBodyReset(hs, st, slot.h2_state.now_ns);
                    flushH2Tx(self, slot);
                    Self.io_ops.drainFilterIntoTx(self, slot);
                }
            }
        }

        pub fn sendH2Continue(self: *Self, conn_id: ConnId, stream_id: i32) void {
            if (comptime !use_h2) return;
            const idx = self.findSlotIndex(conn_id) orelse return;
            const slot = &self.slots[idx];
            if (slot.mode != .http2) return;
            const h2_sess = slot.h2_sess orelse return;
            const st = slot.findH2Stream(stream_id) orelse return;
            if (st.response_submitted or st.rst_submitted or st.body_aborted) return;
            h2_sess.respondInterim(@intCast(stream_id), &.{.{ .name = ":status", .value = "100" }}) catch return;
            flushH2Tx(self, slot);
            Self.io_ops.drainFilterIntoTx(self, slot);
        }

        fn rejectOversizedHead(self: *Self, slot: *ConnSlot, st: *H2StreamSlot) void {
            // Streaming admission can add a framing field which did not exist
            // in the incoming list. Never dispatch a second time at END_STREAM.
            abortRequestBodyH2(self, slot.conn_id, st.stream_id);
            const resp = http_server.Response{ .status = 431, .body = .{ .slice = "headers too large" } };
            submitH2Response(self, slot.conn_id, st.stream_id, &resp, false) catch {};
        }

        pub fn continueAndBufferRequestH2(self: *Self, conn_id: ConnId, stream_id: i32) !void {
            if (comptime !use_h2) return error.InvalidConnMode;
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (!slot.handshake_done or slot.mode != .http2) return error.InvalidConnMode;
            const st = slot.findH2Stream(stream_id) orelse return error.UnknownConn;
            if (!st.body_streaming or st.body_aborted or st.body_err or st.body_off != 0) return error.InvalidStreamState;
            const limit: usize = @min(@as(usize, self.cfg.max_body_bytes), wire.h2_body_bytes);
            if (st.content_length_hdr) |cl| {
                if (cl > limit) return error.PayloadTooLarge;
            }
            if (st.body_received > limit) return error.PayloadTooLarge;

            // A local handler buffers up to its limit and discards excess
            // through FIN, without subsequent readRequestBodyH2 calls.
            if (slot.h2_state.manual_credit and st.body_len > 0 and !st.body_eof) {
                const hs = slot.h2_sess orelse return error.InvalidConnMode;
                hs.consumeStream(@intCast(stream_id), st.body_len) catch return error.InvalidStreamState;
            }
            sendH2Continue(self, conn_id, stream_id);
            st.body_streaming = false;
            st.expect_continue = false;
            st.local_buffered_only = true;
            st.request_ready = false;
            st.request_dispatched = false;
            if (st.body_eof) {
                const raw_len = st.prepare(false);
                if (raw_len > 0) {
                    st.raw_req_len = raw_len;
                    st.ready_now_ns = slot.last_activity_ns;
                    self.markPending(&st.request_ready);
                    self.flushPendingEvents();
                } else {
                    rejectOversizedHead(self, slot, st);
                }
            }
        }

        /// Handles one session event. An error closes the connection.
        fn handleEvent(self: *Self, slot: *ConnSlot, event: h2.Event) error{ OutputFlood, OutOfMemory, EarlyWindowExceeded }!void {
            switch (event) {
                .head => |head| if (head.kind == .request) beginRequest(self, slot, head.stream),
                .field => |field| recordField(self, slot, field.stream, field.name, field.value),
                .head_end => |head| {
                    if (slot.findH2Stream(head.stream)) |st| {
                        if (head.kind == .request) {
                            if (head.too_large) st.fields_too_large = true;
                            try admitRequest(self, slot, st, !head.end_stream);
                        }
                    }
                    if (head.end_stream) endRequest(self, slot, head.stream);
                },
                .data => |data| try receiveBody(self, slot, data.stream, data.bytes),
                .data_end => |end| endRequest(self, slot, end.stream),
                // `closed` follows with the peer's error code.
                .reset => |reset| if (self.upload_notice != null) {
                    if (slot.findH2Stream(reset.stream)) |st| st.body_aborted = true;
                },
                .settings_acknowledged => {
                    const state = &slot.h2_state;
                    if (!state.manual_credit or state.window_acknowledged) return;
                    if (slot.h2_sess) |hs| try hs.consumeConnection(state.early_withheld);
                    state.early_withheld = 0;
                    state.window_acknowledged = true;
                    releaseIfDrained(self, slot);
                },
                .end_sent => |end| {
                    const st = slot.findH2Stream(end.stream) orelse return;
                    st.resp_end_stream_sent = true;
                    if (st.body_aborted and !st.rst_submitted) {
                        if (slot.h2_sess) |hs| submitBodyReset(hs, st, slot.h2_state.now_ns);
                    }
                },
                .closed => |closed| closeStream(self, slot, closed.stream, closed.code, closed.by_peer),
                .goaway => {},
            }
        }

        fn beginRequest(self: *Self, slot: *ConnSlot, stream_id: i32) void {
            const state = &slot.h2_state;
            const hs = slot.h2_sess orelse return;
            if (self.draining or self.upload_draining or (self.handover_draining and state.last_accepted_stream_id != 0)) {
                resetStream(hs, stream_id, .refused_stream);
                return;
            }
            if (slot.getOrAllocH2Stream(stream_id, state.now_ns)) |_| {
                state.last_accepted_stream_id = stream_id;
                slot.request_started_ns = null;
                return;
            }
            resetStream(hs, stream_id, .refused_stream);
            if (!slot.hasAnyActiveH2Stream() and slot.request_started_ns == null) slot.request_started_ns = state.now_ns;
        }

        fn recordField(self: *Self, slot: *ConnSlot, stream_id: i32, k: []const u8, v: []const u8) void {
            // A field of trailers, or of a stream refused by `beginRequest`.
            const st = slot.findH2Stream(stream_id) orelse return;
            if (st.headers_done or st.body_aborted or self.upload_draining) return;
            if (self.draining and !st.request_dispatched and !st.request_ready) {
                discardEarly(self, slot, stream_id);
                st.reset();
                if (slot.h2_sess) |hs| resetStream(hs, stream_id, .refused_stream);
                return;
            }
            if (!st.account(k, v)) return;
            if (std.mem.eql(u8, k, ":method")) {
                // Reject empty or overlong :method whole instead of truncating into a different token.
                if (st.method_len != 0 or !http_wire.isValidMethodToken(v)) {
                    st.framing_error = true;
                    return;
                }
                @memcpy(st.method[0..v.len], v);
                st.method_len = @intCast(v.len);
            } else if (std.mem.eql(u8, k, ":path")) {
                st.recordPath(v);
            } else if (std.mem.eql(u8, k, ":scheme")) {
                // All pseudo-headers precede Host on a valid request.
                st.default_port = if (std.ascii.eqlIgnoreCase(v, "https")) 443 else if (std.ascii.eqlIgnoreCase(v, "http")) 80 else null;
            } else if (std.mem.eql(u8, k, ":authority")) {
                st.recordAuthority(v, .pseudo);
            } else if (std.ascii.eqlIgnoreCase(k, "host")) {
                st.recordAuthority(v, .host);
            } else if (k.len > 0 and k[0] != ':') {
                if (std.ascii.eqlIgnoreCase(k, "content-length")) {
                    const trimmed = std.mem.trim(u8, v, " \t");
                    for (trimmed) |ch| if (!std.ascii.isDigit(ch)) {
                        st.framing_error = true;
                        return;
                    };
                    const parsed_cl = std.fmt.parseInt(u64, trimmed, 10) catch {
                        st.framing_error = true;
                        return;
                    };
                    if (st.content_length_hdr != null) st.framing_error = true;
                    st.content_length_hdr = parsed_cl;
                    return;
                }
                if (std.ascii.eqlIgnoreCase(k, "expect") and std.ascii.eqlIgnoreCase(std.mem.trim(u8, v, " \t"), "100-continue")) {
                    st.expect_continue = true;
                }
                st.recordField(k, v);
            }
        }

        fn receiveBody(self: *Self, slot: *ConnSlot, stream_id: i32, data: []const u8) error{ OutputFlood, OutOfMemory, EarlyWindowExceeded }!void {
            const state = &slot.h2_state;
            const session = slot.h2_sess orelse return;
            // Count every DATA payload, even on rejected or local requests.
            // The session accounts for padding itself. Until the SETTINGS ACK,
            // returning payload credit could overrun the reserved window.
            // Credit belongs to the connection even if an upload was refused.
            if (state.manual_credit) {
                if (!state.window_acknowledged) {
                    if (data.len > wire.H2EarlyWindow.capacity - state.early_withheld) return error.EarlyWindowExceeded;
                    state.early_withheld += @intCast(data.len);
                } else try session.consumeConnection(data.len);
            }
            const st = slot.findH2Stream(stream_id) orelse return;
            if (state.manual_credit and st.local_buffered_only) try session.consumeStream(@intCast(stream_id), data.len);
            if (!st.acceptsRequestBody()) {
                if (st.body_aborted and st.resp_end_stream_sent and !st.rst_submitted) {
                    submitBodyReset(session, st, state.now_ns);
                }
                return;
            }
            if (self.draining and !st.request_dispatched and !st.request_ready) return;
            if (st.body_streaming) {
                if (st.body_eof or st.body_err) return;
                st.body_received +|= data.len;
                if (st.content_length_hdr) |cl| {
                    if (st.body_received > cl) {
                        st.body_err = true;
                        return;
                    }
                }
                if (data.len > 0 and !appendBody(self, slot, st, data)) st.body_err = true;
                return;
            }
            const avail = st.bodyBuffer().len - st.body_len;
            const limit: usize = @min(@as(usize, self.cfg.max_body_bytes), wire.h2_body_bytes);
            if (data.len > avail or @as(u64, st.body_len) + data.len > limit) {
                if (!state.manual_credit or st.local_buffered_only) {
                    st.body_overflow = true;
                    return;
                }
                st.body_received = @as(u64, st.body_len) + data.len;
                if (!appendBody(self, slot, st, data)) {
                    st.body_overflow = true;
                    return;
                }
                st.body_streaming = true;
                if (st.target_too_long) {
                    const err_resp = http_server.Response{ .status = 414, .body = .{ .slice = "uri too long" } };
                    submitH2Response(self, slot.conn_id, st.stream_id, &err_resp, false) catch {};
                    return;
                }
                if (st.framing_error) {
                    const err_resp = http_server.Response{ .status = 400, .body = .{ .slice = "bad request" } };
                    submitH2Response(self, slot.conn_id, st.stream_id, &err_resp, false) catch {};
                    return;
                }
                dispatchRequest(self, slot, st);
                return;
            }
            if (data.len > 0) {
                @memcpy(st.bodyBuffer()[st.body_len..][0..data.len], data);
                st.body_len += @intCast(data.len);
                st.body_received = st.body_len;
            }
        }

        /// The head of a request is complete. Answer it now if it cannot be
        /// served, or decide how its body is read.
        fn admitRequest(self: *Self, slot: *ConnSlot, st: *H2StreamSlot, has_body: bool) error{ OutputFlood, OutOfMemory }!void {
            const state = &slot.h2_state;
            // Classic CONNECT has no :path. Preserve the embedded
            // handler's historical target without relaxing other methods.
            if (st.path_len == 0 and st.saw_authority and
                std.mem.eql(u8, st.method[0..st.method_len], "CONNECT"))
                st.recordPath("/");
            const status: u16 = if (st.target_too_long)
                414
            else if (st.fields_too_large)
                431
            else if (!st.validRequest())
                400
            else if (st.prepare(false) == 0)
                431
            else
                0;
            if (status != 0) {
                slot.request_started_ns = null;
                st.body_aborted = true;
                const err_resp = http_server.Response{ .status = status };
                submitH2Response(self, slot.conn_id, st.stream_id, &err_resp, false) catch {};
                return;
            }
            const length = st.content_length_hdr orelse 0;
            const oversized = length > self.cfg.max_body_bytes or length > wire.h2_body_bytes;
            if (self.application_body_policy) |select| {
                st.body_streaming = has_body and
                    select(st.method[0..st.method_len], st.path());
                st.local_buffered_only = !st.body_streaming;
            } else if (state.manual_credit) {
                st.body_streaming = oversized or (has_body and st.expect_continue);
            }
            st.body_overflow = oversized and !st.body_streaming;
            st.headers_done = true;
            slot.request_started_ns = null;
            if (has_body) {
                // REFUSED_STREAM permits replay. Reserve before dispatch or proxy selection.
                if (!st.reserveUpload(uploadBlocks(self, st)) or
                    (state.manual_credit and !st.local_buffered_only and !state.window_acknowledged and state.early_index == null and
                        !claimEarly(self, slot, state.now_ns)))
                {
                    assert(!st.request_dispatched and !st.request_ready);
                    if (slot.h2_sess) |hs| try hs.reset(@intCast(st.stream_id), .refused_stream);
                    st.reset();
                    return;
                }
                if (!state.manual_credit or st.local_buffered_only) return;
                if (self.application_body_policy == null) {
                    if (self.stream_h2_at_headers) |policy| {
                        const host = st.authority[0..st.authority_len];
                        const path = st.path();
                        if (policy.select(policy.ctx, host, path)) st.body_streaming = true;
                    }
                }
            }
            if (st.body_streaming and !st.request_ready and !st.request_dispatched) dispatchRequest(self, slot, st);
        }

        /// Publishes a request whose head, or whole body, has arrived.
        fn dispatchRequest(self: *Self, slot: *ConnSlot, st: *H2StreamSlot) void {
            const streaming = st.body_streaming;
            const raw_len = st.prepare(streaming);
            if (raw_len == 0) return rejectOversizedHead(self, slot, st);
            st.raw_req_len = raw_len;
            st.ready_now_ns = slot.h2_state.now_ns;
            if (!slot.pending_close and !slot.pending_connected and self.tryPushEvent(.{ .http_request = .{
                .conn_id = slot.conn_id,
                .slot_idx = @intCast(self.findSlotIndex(slot.conn_id).?),
                .stream_id = st.stream_id,
                .raw_len = raw_len,
                .now_ns = slot.h2_state.now_ns,
                .peer_addr = slot.peer_addr,
                .body_streaming = streaming,
                .content_length = if (streaming) st.content_length_hdr else null,
            } })) {
                st.request_ready = false;
                st.request_dispatched = true;
            } else {
                self.markPending(&st.request_ready);
            }
        }

        /// The body of a request is complete.
        fn endRequest(self: *Self, slot: *ConnSlot, stream_id: i32) void {
            const st = slot.findH2Stream(stream_id) orelse return;
            // REFUSED_STREAM permits replay. A dispatched request may already have a response waiting for credit.
            if (self.draining and !st.request_dispatched and !st.request_ready) {
                discardEarly(self, slot, st.stream_id);
                st.reset();
                if (slot.h2_sess) |hs| resetStream(hs, stream_id, .refused_stream);
                return;
            }
            if (!st.acceptsRequestBody()) return;
            if (st.body_streaming) {
                // The session has already reset a stream whose length does not match,
                // which clears the slot so origin_queue abandons and closes the upstream
                // socket without retry. This guard handles any remaining mismatch.
                if (st.content_length_hdr) |cl| {
                    if (st.body_received != cl) {
                        st.body_err = true;
                        if (!st.request_ready and !st.request_dispatched) {
                            const err_resp = http_server.Response{ .status = 400, .body = .{ .slice = "bad request" } };
                            submitH2Response(self, slot.conn_id, st.stream_id, &err_resp, false) catch {};
                        }
                        return;
                    }
                }
                st.body_eof = true;
            }
            if (st.request_ready or st.request_dispatched) return;
            if (st.target_too_long) {
                const err_resp = http_server.Response{ .status = 414, .body = .{ .slice = "uri too long" } };
                submitH2Response(self, slot.conn_id, st.stream_id, &err_resp, false) catch {};
                return;
            }
            if (st.body_overflow) {
                const err_resp = http_server.Response{ .status = 413, .body = .{ .slice = "payload too large" } };
                submitH2Response(self, slot.conn_id, st.stream_id, &err_resp, false) catch {};
                return;
            }
            if (st.framing_error or (st.content_length_hdr != null and st.content_length_hdr.? != st.body_len)) {
                const err_resp = http_server.Response{ .status = 400, .body = .{ .slice = "bad request" } };
                submitH2Response(self, slot.conn_id, st.stream_id, &err_resp, false) catch {};
                return;
            }
            dispatchRequest(self, slot, st);
        }

        fn closeStream(self: *Self, slot: *ConnSlot, stream_id: i32, code: h2.ErrorCode, by_peer: bool) void {
            discardEarly(self, slot, stream_id);
            if (slot.findH2Stream(stream_id)) |st| {
                if (self.upload_notice) |*notice| {
                    // A bodyless upload stays with its driver until answered.
                    if (st.request_dispatched and (st.body_streaming or !st.response_submitted)) {
                        notice.ended = true;
                        // The session rejects excess DATA before receiveBody counts it.
                        if (st.body_streaming and code == .protocol_error and !st.body_aborted and
                            st.content_length_hdr != null)
                        {
                            notice.invalid_body(notice.driver, slot.conn_id, stream_id);
                        }
                    }
                }
                // Streams that broke a rule are limited by the session.
                if (by_peer and !self.draining and !st.request_ready and !st.request_dispatched and !st.rst_submitted and !st.response_submitted) {
                    slot.h2_stream_timeouts +|= 1;
                }
                st.reset();
            }
        }

        /// Response bodies of one connection. A body source may close the
        /// connection or finish its own stream while it is asked for data.
        const BodySource = struct {
            slot: *ConnSlot,
            session: *h2.Session,

            pub fn read(source: BodySource, id: h2.StreamId, out: []u8) h2.Read {
                if (source.slot.h2_sess != source.session) return .failed;
                const st = source.slot.findH2Stream(id) orelse return .failed;
                return wire.readH2Body(st, source.session, id, out);
            }
        };

        pub fn flushH2Tx(self: *Self, slot: *ConnSlot) void {
            if (comptime !use_h2) return;
            const session = slot.h2_sess orelse return;
            // Callbacks can release the slot, which drops its session.
            session.retain();
            defer session.release();
            session.now_ns = slot.h2_state.now_ns;
            while (true) {
                Self.io_ops.drainFilterIntoTx(self, slot);
                if (slot.tx_len - slot.tx_off > tx_buf_bytes / 2) break;
                const source: BodySource = .{ .slot = slot, .session = session };
                const bytes = session.output(source) catch return failSession(self, slot, session);
                if (slot.h2_sess != session) return;
                if (bytes.len == 0) break;
                const written = slot.filter.writePlainPartial(bytes) catch return failSession(self, slot, session);
                if (written == 0) break;
                session.sent(written);
                while (session.takeEvent()) |event| {
                    handleEvent(self, slot, event) catch return failSession(self, slot, session);
                    if (slot.h2_sess != session) return;
                }
            }
            Self.io_ops.drainFilterIntoTx(self, slot);
            closeFailed(self, slot, session);
        }

        fn failSession(self: *Self, slot: *ConnSlot, session: *h2.Session) void {
            if (slot.h2_sess == session) self.releaseSlot(slot, true, .tls_error);
        }

        /// After a connection error no stream can make progress.
        fn closeFailed(self: *Self, slot: *ConnSlot, session: *h2.Session) void {
            if (!session.hasFailed()) return;
            for (&slot.h2_streams) |*st| {
                if (!st.active) continue;
                closeStream(self, slot, st.stream_id, .internal_error, false);
                if (slot.h2_sess != session) return;
            }
        }

        /// Why a finished connection can be closed now, if it can. It lingers
        /// for `h2_linger_ns` once the transport has taken all of its output,
        /// so that the peer can close first. Until then only the idle timeout
        /// applies.
        pub fn finishedReason(slot: *ConnSlot, now_ns: i64) ?CloseReason {
            const session = slot.h2_sess orelse return null;
            if (!session.isFinished() or slot.tx_off < slot.tx_len or slot.filter.pendingRawBytes() > 0) return null;
            const since = slot.h2_state.finished_ns orelse now_ns;
            slot.h2_state.finished_ns = since;
            if (now_ns -| since < Self.h2_linger_ns) return null;
            return if (session.hasFailed()) .bad_request else .app_closed;
        }

        pub fn initSlotH2(self: *Self, idx: usize, now_ns: i64) bool {
            if (comptime !use_h2) return false;
            const slot = &self.slots[idx];
            if (!self.cfg.enable_h2) return false;
            slot.h2_state = .{ .now_ns = now_ns };
            slot.h2_state.manual_credit = self.stream_request_bodies or self.application_body_policy != null;
            var options = session_options;
            options.auto_credit = !slot.h2_state.manual_credit;
            options.settings = if (slot.h2_state.manual_credit) &session_settings else session_settings[0 .. session_settings.len - 1];
            const session = h2.Session.create(session_allocator, .server, options) catch return false;
            session.now_ns = now_ns;
            slot.h2_sess = session;
            slot.mode = .http2;
            slot.request_started_ns = now_ns;
            flushH2Tx(self, slot);
            return true;
        }

        pub fn stepSlotH2(self: *Self, idx: usize, now_ns: i64) void {
            if (comptime !use_h2) return;
            _ = receiveFrames(self, idx, now_ns);
        }

        // Only want_io proves that a sender FIN cannot be followed by buffered
        // END_STREAM. Event backpressure and the read budget can both stop us early.
        pub fn receiveFrames(self: *Self, idx: usize, now_ns: i64) bool {
            const slot = &self.slots[idx];
            const session = slot.h2_sess orelse return false;
            session.retain();
            defer session.release();
            slot.h2_state.now_ns = now_ns;
            session.now_ns = now_ns;

            var tmp: [h2_body_bytes]u8 = undefined;
            var reads: u32 = 0;
            var drained = false;
            while (reads < 16) : (reads += 1) {
                if (self.ev_count >= max_events or slot.hasReadyH2Stream()) {
                    self.markPending(&slot.backpressure_paused);
                    break;
                }
                switch (slot.filter.readPlain(&tmp)) {
                    .bytes => |n| {
                        // See `feedRaw`.
                        if (!session.hasFailed()) slot.last_activity_ns = now_ns;
                        if (n > 0 and !slot.hasAnyActiveH2Stream() and slot.request_started_ns == null) {
                            slot.request_started_ns = now_ns;
                        }
                        var input: []const u8 = tmp[0..n];
                        while (session.receive(&input) catch {
                            failSession(self, slot, session);
                            return false;
                        }) |event| {
                            handleEvent(self, slot, event) catch {
                                failSession(self, slot, session);
                                return false;
                            };
                            if (slot.h2_sess != session) return false;
                        }
                        if (self.cfg.request_timeout_ns > 0 and slot.h2_stream_timeouts >= h2_stream_timeouts_max) {
                            self.releaseSlot(slot, true, .request_timeout);
                            return false;
                        }
                    },
                    .want_io => {
                        drained = true;
                        break;
                    },
                    .eof, .err => {
                        self.releaseSlot(slot, true, .peer_eof);
                        return false;
                    },
                }
            }
            flushH2Tx(self, slot);
            return drained;
        }
    };
}
