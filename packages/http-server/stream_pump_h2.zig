//! stream_pump_h2: HTTP/2 session lifecycle, nghttp2 callbacks, and response submission for `StreamPump`.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const http_server = @import("root.zig");
const wire = @import("stream_pump_wire.zig");

const c = wire.c;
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
const makeNv = wire.makeNv;
const h2DataReadCb = wire.h2DataReadCb;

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

fn appendResponseFields(resp: *const http_server.Response, nvs: []c.nghttp2_nv, start: usize, lower_names: []u8) !usize {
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
        nvs[nv_count] = makeNv(name, hdr.value);
        nv_count += 1;
    }

    // nghttp2 checks this bound only while packing HEADERS, after submit
    // has returned success. Include generated fields and the priority reserve.
    var bound: usize = 12 + 5 + 12 * nv_count;
    for (nvs[0..nv_count]) |nv| {
        bound +|= nv.namelen;
        bound +|= nv.valuelen;
    }
    if (bound > 64 * 1024) return error.BufferTooSmall;
    return nv_count;
}

pub fn Ops(comptime Self: type) type {
    const use_h2 = Self.use_h2;
    const ConnSlot = Self.ConnSlot;
    const H2CbCtx = Self.H2CbCtx;
    const max_events = Self.max_events_count;

    return struct {
        fn claimEarly(self: *Self, slot: *ConnSlot, now_ns: i64) bool {
            assert(slot.h2_cb_ctx.early_index == null);
            for (&self.h2_early_windows, 0..) |*window, i| {
                if (window.claimed) continue;
                window.claimed = true;
                slot.h2_cb_ctx.early_index = @intCast(i);
                slot.h2_cb_ctx.early_reserved_ns = now_ns;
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
            const index = slot.h2_cb_ctx.early_index orelse return null;
            const window = &self.h2_early_windows[index];
            assert(window.claimed);
            return window;
        }

        pub fn releaseEarly(self: *Self, slot: *ConnSlot) void {
            const window = earlyWindow(self, slot) orelse return;
            window.release();
            slot.h2_cb_ctx.early_index = null;
        }

        fn releaseIfDrained(self: *Self, slot: *ConnSlot) void {
            const window = earlyWindow(self, slot) orelse return;
            if (slot.h2_cb_ctx.window_acknowledged and !window.pending()) releaseEarly(self, slot);
        }

        pub fn discardEarly(self: *Self, slot: *ConnSlot, stream_id: i32) void {
            const window = earlyWindow(self, slot) orelse return;
            window.discard(stream_id);
            releaseIfDrained(self, slot);
        }

        fn appendBody(self: *Self, slot: *ConnSlot, st: *H2StreamSlot, data: []const u8) bool {
            st.compactBodyBuf();
            if (data.len > st.bodyBuffer().len - st.body_len) {
                if (slot.h2_cb_ctx.window_acknowledged) return false;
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

            var nvs: [http_server.response_headers_max + 4]c.nghttp2_nv = undefined;
            var nv_count: usize = 0;
            nvs[nv_count] = makeNv(":status", status_str);
            nv_count += 1;

            if (resp.content_type) |ct| {
                if (http_server.isCleanHeaderValue(ct)) {
                    nvs[nv_count] = makeNv("content-type", ct);
                    nv_count += 1;
                }
            }

            var ra_buf: [16]u8 = undefined;
            if (resp.retry_after_sec) |sec| {
                if (std.fmt.bufPrint(&ra_buf, "{d}", .{sec})) |ra_str| {
                    nvs[nv_count] = makeNv("retry-after", ra_str);
                    nv_count += 1;
                } else |_| {}
            }

            var length_buf: [20]u8 = undefined;
            if (representationLength(resp, is_head_req)) |len| {
                const value = std.fmt.bufPrint(&length_buf, "{d}", .{len}) catch unreachable;
                nvs[nv_count] = makeNv("content-length", value);
                nv_count += 1;
            }

            var lower_names: [http_wire.header_bytes_max]u8 = undefined;
            nv_count = appendResponseFields(resp, nvs[0..], nv_count, &lower_names) catch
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
                            _ = c.nghttp2_submit_rst_stream(h2_sess, c.NGHTTP2_FLAG_NONE, stream_id, c.NGHTTP2_INTERNAL_ERROR);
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

            var provider = c.nghttp2_data_provider2{
                .source = .{ .ptr = st },
                .read_callback = h2DataReadCb,
            };
            const provider_ptr: [*c]const c.nghttp2_data_provider2 = if (suppress_body) null else &provider;
            const rc = c.nghttp2_submit_response2(h2_sess, stream_id, &nvs, nv_count, provider_ptr);
            if (rc != 0) {
                st.body_stream.clear();
                return error.H2SubmitFailed;
            }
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

            var nvs: [http_server.response_headers_max + 4]c.nghttp2_nv = undefined;
            var nv_count: usize = 0;
            nvs[nv_count] = makeNv(":status", status_str);
            nv_count += 1;

            if (resp.content_type) |ct| {
                if (http_server.isCleanHeaderValue(ct)) {
                    nvs[nv_count] = makeNv("content-type", ct);
                    nv_count += 1;
                }
            }

            var ra_buf: [16]u8 = undefined;
            if (resp.retry_after_sec) |sec| {
                if (std.fmt.bufPrint(&ra_buf, "{d}", .{sec})) |ra_str| {
                    nvs[nv_count] = makeNv("retry-after", ra_str);
                    nv_count += 1;
                } else |_| {}
            }

            var length_buf: [20]u8 = undefined;
            if (representationLength(resp, is_head_req)) |len| {
                const value = std.fmt.bufPrint(&length_buf, "{d}", .{len}) catch unreachable;
                nvs[nv_count] = makeNv("content-length", value);
                nv_count += 1;
            }

            var lower_names: [http_wire.header_bytes_max]u8 = undefined;
            nv_count = try appendResponseFields(resp, nvs[0..], nv_count, &lower_names);

            st.resp_len = 0;
            st.resp_off = 0;
            st.body_stream.clear();
            if (!suppress_body) {
                st.body_stream = .{ .push = .{ .chunked = false, .eof = false } };
            }

            var provider = c.nghttp2_data_provider2{
                .source = .{ .ptr = st },
                .read_callback = h2DataReadCb,
            };
            const provider_ptr: [*c]const c.nghttp2_data_provider2 = if (suppress_body) null else &provider;
            const rc = c.nghttp2_submit_response2(h2_sess, stream_id, &nvs, nv_count, provider_ptr);
            if (rc != 0) {
                st.body_stream.clear();
                return error.H2SubmitFailed;
            }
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
            _ = c.nghttp2_session_resume_data(h2_sess, stream_id);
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
            _ = c.nghttp2_session_resume_data(h2_sess, stream_id);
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
            _ = c.nghttp2_submit_rst_stream(h2_sess, c.NGHTTP2_FLAG_NONE, stream_id, c.NGHTTP2_INTERNAL_ERROR);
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
                if (slot.h2_cb_ctx.manual_credit and !st.body_eof) {
                    const hs = slot.h2_sess orelse return .err;
                    if (c.nghttp2_session_consume_stream(hs, stream_id, n) != 0) return .err;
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

        fn submitBodyReset(hs: *c.nghttp2_session, st: *H2StreamSlot, now_ns: i64) void {
            st.rst_submitted = true;
            st.started_ns = now_ns;
            _ = c.nghttp2_submit_rst_stream(hs, c.NGHTTP2_FLAG_NONE, st.stream_id, c.NGHTTP2_NO_ERROR);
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
                    submitBodyReset(hs, st, slot.h2_cb_ctx.now_ns);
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
            const status_name = ":status";
            const status_val = "100";
            var nv = [1]c.nghttp2_nv{.{
                .name = @constCast(status_name.ptr),
                .value = @constCast(status_val.ptr),
                .namelen = status_name.len,
                .valuelen = status_val.len,
                .flags = c.NGHTTP2_NV_FLAG_NONE,
            }};
            _ = c.nghttp2_submit_headers(h2_sess, c.NGHTTP2_FLAG_NONE, stream_id, null, &nv, 1, null);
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
            if (slot.h2_cb_ctx.manual_credit and st.body_len > 0 and !st.body_eof) {
                const hs = slot.h2_sess orelse return error.InvalidConnMode;
                if (c.nghttp2_session_consume_stream(hs, stream_id, st.body_len) != 0) return error.InvalidStreamState;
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

        pub fn h2OnBeginHeaders(
            _: ?*c.nghttp2_session,
            frame: [*c]const c.nghttp2_frame,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            if (frame.*.hd.type != c.NGHTTP2_HEADERS or frame.*.headers.cat != c.NGHTTP2_HCAT_REQUEST) return 0;
            const cb_ctx: *H2CbCtx = @ptrCast(@alignCast(user_data orelse return 0));
            const self = cb_ctx.pump orelse return 0;
            const slot = &self.slots[cb_ctx.slot_idx];
            if (self.draining or self.upload_draining or (self.handover_draining and cb_ctx.last_accepted_stream_id != 0)) {
                if (slot.h2_sess) |hs| {
                    _ = c.nghttp2_submit_rst_stream(hs, c.NGHTTP2_FLAG_NONE, frame.*.hd.stream_id, c.NGHTTP2_REFUSED_STREAM);
                }
                return 0;
            }
            if (slot.getOrAllocH2Stream(frame.*.hd.stream_id, cb_ctx.now_ns)) |_| {
                cb_ctx.last_accepted_stream_id = frame.*.hd.stream_id;
                slot.request_started_ns = null;
            } else {
                if (cb_ctx.last_refused_stream_id != frame.*.hd.stream_id) {
                    cb_ctx.last_refused_stream_id = frame.*.hd.stream_id;
                    if (slot.h2_sess) |hs| {
                        _ = c.nghttp2_submit_rst_stream(hs, c.NGHTTP2_FLAG_NONE, frame.*.hd.stream_id, c.NGHTTP2_REFUSED_STREAM);
                    }
                }
                if (!slot.hasAnyActiveH2Stream() and slot.request_started_ns == null) {
                    slot.request_started_ns = cb_ctx.now_ns;
                }
            }
            return 0;
        }

        pub fn h2OnHeader(
            _: ?*c.nghttp2_session,
            frame: [*c]const c.nghttp2_frame,
            name: [*c]const u8,
            namelen: usize,
            value: [*c]const u8,
            valuelen: usize,
            _: u8,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            if (frame.*.hd.type != c.NGHTTP2_HEADERS or frame.*.headers.cat != c.NGHTTP2_HCAT_REQUEST) return 0;
            const cb_ctx: *H2CbCtx = @ptrCast(@alignCast(user_data orelse return 0));
            const self = cb_ctx.pump orelse return 0;
            const slot = &self.slots[cb_ctx.slot_idx];
            if (self.upload_draining) return 0;
            if (self.draining) {
                if (slot.findH2Stream(frame.*.hd.stream_id)) |existing| {
                    if (!existing.request_dispatched and !existing.request_ready) {
                        discardEarly(self, slot, existing.stream_id);
                        existing.reset();
                        if (slot.h2_sess) |hs| {
                            _ = c.nghttp2_submit_rst_stream(hs, c.NGHTTP2_FLAG_NONE, frame.*.hd.stream_id, c.NGHTTP2_REFUSED_STREAM);
                        }
                        return 0;
                    }
                } else {
                    if (slot.h2_sess) |hs| {
                        _ = c.nghttp2_submit_rst_stream(hs, c.NGHTTP2_FLAG_NONE, frame.*.hd.stream_id, c.NGHTTP2_REFUSED_STREAM);
                    }
                    return 0;
                }
            }
            // Do not recreate a stream refused by h2OnBeginHeaders during handover.
            if (self.handover_draining and slot.findH2Stream(frame.*.hd.stream_id) == null) return 0;
            const st = slot.getOrAllocH2Stream(frame.*.hd.stream_id, cb_ctx.now_ns) orelse {
                if (cb_ctx.last_refused_stream_id != frame.*.hd.stream_id) {
                    cb_ctx.last_refused_stream_id = frame.*.hd.stream_id;
                    if (slot.h2_sess) |hs| {
                        _ = c.nghttp2_submit_rst_stream(hs, c.NGHTTP2_FLAG_NONE, frame.*.hd.stream_id, c.NGHTTP2_REFUSED_STREAM);
                    }
                }
                return 0;
            };
            const k = name[0..namelen];
            const v = value[0..valuelen];
            if (!st.account(k, v)) return 0;
            if (std.mem.eql(u8, k, ":method")) {
                // Reject empty or overlong :method whole instead of truncating into a different token.
                if (st.method_len != 0 or !http_wire.isValidMethodToken(v)) {
                    st.framing_error = true;
                    return 0;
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
                        return 0;
                    };
                    const parsed_cl = std.fmt.parseInt(u64, trimmed, 10) catch {
                        st.framing_error = true;
                        return 0;
                    };
                    if (st.content_length_hdr != null) st.framing_error = true;
                    st.content_length_hdr = parsed_cl;
                    return 0;
                }
                if (std.ascii.eqlIgnoreCase(k, "expect") and std.ascii.eqlIgnoreCase(std.mem.trim(u8, v, " \t"), "100-continue")) {
                    st.expect_continue = true;
                }
                st.recordField(k, v);
            }
            return 0;
        }

        pub fn h2OnDataChunk(
            session: ?*c.nghttp2_session,
            _: u8,
            stream_id: i32,
            data: [*c]const u8,
            len: usize,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            const cb_ctx: *H2CbCtx = @ptrCast(@alignCast(user_data orelse return 0));
            const self = cb_ctx.pump orelse return 0;
            const slot = &self.slots[cb_ctx.slot_idx];
            // Count every DATA payload, even on rejected or local requests.
            // nghttp2 accounts for padding itself. Until the SETTINGS ACK,
            // returning payload credit could overrun the reserved window.
            // Credit belongs to the connection even if an upload was refused.
            if (cb_ctx.manual_credit) {
                if (!cb_ctx.window_acknowledged) {
                    if (len > wire.H2EarlyWindow.capacity - cb_ctx.early_withheld) return c.NGHTTP2_ERR_CALLBACK_FAILURE;
                    cb_ctx.early_withheld += @intCast(len);
                } else if (c.nghttp2_session_consume_connection(session, len) != 0) {
                    return c.NGHTTP2_ERR_CALLBACK_FAILURE;
                }
            }
            const st = slot.findH2Stream(stream_id) orelse return 0;
            if (cb_ctx.manual_credit and st.local_buffered_only and c.nghttp2_session_consume_stream(session, stream_id, len) != 0)
                return c.NGHTTP2_ERR_CALLBACK_FAILURE;
            if (!st.acceptsRequestBody()) {
                if (st.body_aborted and st.resp_end_stream_sent and !st.rst_submitted) {
                    if (slot.h2_sess) |hs| {
                        submitBodyReset(hs, st, slot.h2_cb_ctx.now_ns);
                    }
                }
                return 0;
            }
            if (self.draining and !st.request_dispatched and !st.request_ready) return 0;
            if (st.body_streaming) {
                if (st.body_eof or st.body_err) return 0;
                st.body_received +|= len;
                if (st.content_length_hdr) |cl| {
                    if (st.body_received > cl) {
                        st.body_err = true;
                        return 0;
                    }
                }
                if (len > 0 and !appendBody(self, slot, st, data[0..len])) st.body_err = true;
                return 0;
            }
            const avail = st.bodyBuffer().len - st.body_len;
            const limit: usize = @min(@as(usize, self.cfg.max_body_bytes), wire.h2_body_bytes);
            if (len > avail or @as(u64, st.body_len) + len > limit) {
                if (!cb_ctx.manual_credit or st.local_buffered_only) {
                    st.body_overflow = true;
                    return 0;
                }
                st.body_received = @as(u64, st.body_len) + len;
                if (!appendBody(self, slot, st, data[0..len])) {
                    st.body_overflow = true;
                    return 0;
                }
                st.body_streaming = true;
                if (st.target_too_long) {
                    const err_resp = http_server.Response{ .status = 414, .body = .{ .slice = "uri too long" } };
                    submitH2Response(self, slot.conn_id, st.stream_id, &err_resp, false) catch {};
                    return 0;
                }
                if (st.framing_error) {
                    const err_resp = http_server.Response{ .status = 400, .body = .{ .slice = "bad request" } };
                    submitH2Response(self, slot.conn_id, st.stream_id, &err_resp, false) catch {};
                    return 0;
                }
                const raw_len = st.prepare(true);
                if (raw_len > 0) {
                    st.raw_req_len = raw_len;
                    st.ready_now_ns = cb_ctx.now_ns;
                    if (!slot.pending_close and !slot.pending_connected and self.tryPushEvent(.{ .http_request = .{
                        .conn_id = slot.conn_id,
                        .slot_idx = cb_ctx.slot_idx,
                        .stream_id = st.stream_id,
                        .raw_len = raw_len,
                        .now_ns = cb_ctx.now_ns,
                        .peer_addr = slot.peer_addr,
                        .body_streaming = true,
                        .content_length = st.content_length_hdr,
                    } })) {
                        st.request_ready = false;
                        st.request_dispatched = true;
                    } else {
                        self.markPending(&st.request_ready);
                    }
                } else {
                    rejectOversizedHead(self, slot, st);
                }
                return 0;
            }
            if (len > 0) {
                @memcpy(st.bodyBuffer()[st.body_len .. st.body_len + len], data[0..len]);
                st.body_len += @intCast(len);
                st.body_received = st.body_len;
            }
            return 0;
        }

        pub fn h2OnFrameRecv(
            session: ?*c.nghttp2_session,
            frame: [*c]const c.nghttp2_frame,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            const ftype = frame.*.hd.type;
            if (user_data) |ud| {
                const cb_ctx: *H2CbCtx = @ptrCast(@alignCast(ud));
                if (cb_ctx.pump) |self| {
                    const slot = &self.slots[cb_ctx.slot_idx];
                    // Peer resets also reach on_stream_close with the peer's error code.
                    if (ftype == c.NGHTTP2_RST_STREAM and self.upload_notice != null) {
                        if (slot.findH2Stream(frame.*.hd.stream_id)) |st| st.body_aborted = true;
                    }
                    if (ftype == c.NGHTTP2_SETTINGS and (frame.*.hd.flags & c.NGHTTP2_FLAG_ACK) != 0 and
                        cb_ctx.manual_credit and !cb_ctx.window_acknowledged)
                    {
                        if (cb_ctx.early_withheld != 0 and c.nghttp2_session_consume_connection(session, cb_ctx.early_withheld) != 0)
                            return c.NGHTTP2_ERR_CALLBACK_FAILURE;
                        cb_ctx.early_withheld = 0;
                        cb_ctx.window_acknowledged = true;
                        releaseIfDrained(self, slot);
                    }
                    if (ftype == c.NGHTTP2_HEADERS) {
                        if (slot.findH2Stream(frame.*.hd.stream_id)) |st_hdr| {
                            const has_body = (frame.*.hd.flags & c.NGHTTP2_FLAG_END_STREAM) == 0;
                            if (frame.*.headers.cat == c.NGHTTP2_HCAT_REQUEST) {
                                // Classic CONNECT has no :path. Preserve the embedded
                                // handler's historical target without relaxing other methods.
                                if (st_hdr.path_len == 0 and st_hdr.saw_authority and
                                    std.mem.eql(u8, st_hdr.method[0..st_hdr.method_len], "CONNECT"))
                                    st_hdr.recordPath("/");
                                const status: u16 = if (st_hdr.target_too_long)
                                    414
                                else if (st_hdr.fields_too_large)
                                    431
                                else if (!st_hdr.validRequest())
                                    400
                                else if (st_hdr.prepare(false) == 0)
                                    431
                                else
                                    0;
                                if (status != 0) {
                                    slot.request_started_ns = null;
                                    st_hdr.body_aborted = true;
                                    const err_resp = http_server.Response{ .status = status };
                                    submitH2Response(self, slot.conn_id, st_hdr.stream_id, &err_resp, false) catch {};
                                    return 0;
                                }
                                const length = st_hdr.content_length_hdr orelse 0;
                                const oversized = length > self.cfg.max_body_bytes or length > wire.h2_body_bytes;
                                if (self.application_body_policy) |select| {
                                    st_hdr.body_streaming = has_body and
                                        select(st_hdr.method[0..st_hdr.method_len], st_hdr.path());
                                    st_hdr.local_buffered_only = !st_hdr.body_streaming;
                                } else if (cb_ctx.manual_credit) {
                                    st_hdr.body_streaming = oversized or (has_body and st_hdr.expect_continue);
                                }
                                st_hdr.body_overflow = oversized and !st_hdr.body_streaming;
                            }
                            st_hdr.headers_done = true;
                            slot.request_started_ns = null;
                            if (frame.*.headers.cat == c.NGHTTP2_HCAT_REQUEST and has_body) {
                                // REFUSED_STREAM permits replay. Reserve before dispatch or proxy selection.
                                if (!st_hdr.reserveUpload(uploadBlocks(self, st_hdr)) or
                                    (cb_ctx.manual_credit and !st_hdr.local_buffered_only and !cb_ctx.window_acknowledged and cb_ctx.early_index == null and
                                        !claimEarly(self, slot, cb_ctx.now_ns)))
                                {
                                    assert(!st_hdr.request_dispatched and !st_hdr.request_ready);
                                    if (c.nghttp2_submit_rst_stream(session, c.NGHTTP2_FLAG_NONE, st_hdr.stream_id, c.NGHTTP2_REFUSED_STREAM) != 0)
                                        return c.NGHTTP2_ERR_CALLBACK_FAILURE;
                                    st_hdr.reset();
                                    return 0;
                                }
                                if (!cb_ctx.manual_credit or st_hdr.local_buffered_only) return 0;
                                if (self.application_body_policy == null) {
                                    if (self.stream_h2_at_headers) |policy| {
                                        const host = st_hdr.authority[0..st_hdr.authority_len];
                                        const path = st_hdr.path();
                                        if (policy.select(policy.ctx, host, path)) st_hdr.body_streaming = true;
                                    }
                                }
                            }
                            if (st_hdr.body_streaming and has_body and !st_hdr.request_ready and !st_hdr.request_dispatched) {
                                if (st_hdr.target_too_long) {
                                    const err_resp = http_server.Response{ .status = 414, .body = .{ .slice = "uri too long" } };
                                    submitH2Response(self, slot.conn_id, st_hdr.stream_id, &err_resp, false) catch {};
                                    return 0;
                                }
                                if (st_hdr.framing_error) {
                                    const err_resp = http_server.Response{ .status = 400, .body = .{ .slice = "bad request" } };
                                    submitH2Response(self, slot.conn_id, st_hdr.stream_id, &err_resp, false) catch {};
                                    return 0;
                                }
                                const raw_len = st_hdr.prepare(true);
                                if (raw_len > 0) {
                                    st_hdr.raw_req_len = raw_len;
                                    st_hdr.ready_now_ns = cb_ctx.now_ns;
                                    if (!slot.pending_close and !slot.pending_connected and self.tryPushEvent(.{ .http_request = .{
                                        .conn_id = slot.conn_id,
                                        .slot_idx = cb_ctx.slot_idx,
                                        .stream_id = st_hdr.stream_id,
                                        .raw_len = raw_len,
                                        .now_ns = cb_ctx.now_ns,
                                        .peer_addr = slot.peer_addr,
                                        .body_streaming = true,
                                        .content_length = st_hdr.content_length_hdr,
                                    } })) {
                                        st_hdr.request_ready = false;
                                        st_hdr.request_dispatched = true;
                                    } else {
                                        self.markPending(&st_hdr.request_ready);
                                    }
                                } else {
                                    rejectOversizedHead(self, slot, st_hdr);
                                }
                            }
                        }
                    }
                }
            }
            if ((ftype == c.NGHTTP2_HEADERS or ftype == c.NGHTTP2_DATA) and (frame.*.hd.flags & c.NGHTTP2_FLAG_END_STREAM) != 0) {
                const cb_ctx: *H2CbCtx = @ptrCast(@alignCast(user_data orelse return 0));
                const self = cb_ctx.pump orelse return 0;
                const slot = &self.slots[cb_ctx.slot_idx];
                if (self.draining) {
                    if (slot.findH2Stream(frame.*.hd.stream_id)) |st| {
                        if (!st.request_dispatched and !st.request_ready) {
                            discardEarly(self, slot, st.stream_id);
                            st.reset();
                        }
                    }
                    if (slot.h2_sess) |hs| {
                        _ = c.nghttp2_submit_rst_stream(hs, c.NGHTTP2_FLAG_NONE, frame.*.hd.stream_id, c.NGHTTP2_REFUSED_STREAM);
                    }
                    return 0;
                }
                const st = slot.findH2Stream(frame.*.hd.stream_id) orelse return 0;
                if (!st.acceptsRequestBody()) return 0;
                if (st.body_streaming) {
                    // Note: nghttp2 itself enforces content-length on END_STREAM and may reset
                    // a short stream with PROTOCOL_ERROR before this callback fires, which clears
                    // the stream slot so origin_queue abandons and closes the upstream socket
                    // without retry. This guard handles any remaining mismatch.
                    if (st.content_length_hdr) |cl| {
                        if (st.body_received != cl) {
                            st.body_err = true;
                            if (!st.request_ready and !st.request_dispatched) {
                                const err_resp = http_server.Response{ .status = 400, .body = .{ .slice = "bad request" } };
                                submitH2Response(self, slot.conn_id, st.stream_id, &err_resp, false) catch {};
                            }
                            return 0;
                        }
                    }
                    st.body_eof = true;
                    if (st.request_ready or st.request_dispatched) return 0;
                }
                if (st.target_too_long) {
                    const err_resp = http_server.Response{ .status = 414, .body = .{ .slice = "uri too long" } };
                    submitH2Response(self, slot.conn_id, st.stream_id, &err_resp, false) catch {};
                    return 0;
                }
                if (st.body_overflow) {
                    const err_resp = http_server.Response{ .status = 413, .body = .{ .slice = "payload too large" } };
                    submitH2Response(self, slot.conn_id, st.stream_id, &err_resp, false) catch {};
                    return 0;
                }
                if (st.framing_error or (st.content_length_hdr != null and st.content_length_hdr.? != st.body_len)) {
                    const err_resp = http_server.Response{ .status = 400, .body = .{ .slice = "bad request" } };
                    submitH2Response(self, slot.conn_id, st.stream_id, &err_resp, false) catch {};
                    return 0;
                }
                const raw_len = st.prepare(false);
                if (raw_len > 0) {
                    st.raw_req_len = @intCast(raw_len);
                    st.ready_now_ns = cb_ctx.now_ns;
                    if (!slot.pending_close and !slot.pending_connected and self.tryPushEvent(.{ .http_request = .{
                        .conn_id = slot.conn_id,
                        .slot_idx = cb_ctx.slot_idx,
                        .stream_id = st.stream_id,
                        .raw_len = raw_len,
                        .now_ns = cb_ctx.now_ns,
                        .peer_addr = slot.peer_addr,
                    } })) {
                        st.request_ready = false;
                        st.request_dispatched = true;
                    } else {
                        self.markPending(&st.request_ready);
                    }
                } else {
                    rejectOversizedHead(self, slot, st);
                }
            }
            return 0;
        }

        pub fn h2OnFrameSend(
            session: ?*c.nghttp2_session,
            frame: [*c]const c.nghttp2_frame,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            const ftype = frame.*.hd.type;
            if ((ftype == c.NGHTTP2_HEADERS or ftype == c.NGHTTP2_DATA) and (frame.*.hd.flags & c.NGHTTP2_FLAG_END_STREAM) != 0) {
                const cb_ctx: *H2CbCtx = @ptrCast(@alignCast(user_data orelse return 0));
                const self = cb_ctx.pump orelse return 0;
                const slot = &self.slots[cb_ctx.slot_idx];
                if (slot.findH2Stream(frame.*.hd.stream_id)) |st| {
                    st.resp_end_stream_sent = true;
                    if (st.body_aborted and !st.rst_submitted) {
                        if (session) |hs| {
                            submitBodyReset(hs, st, slot.h2_cb_ctx.now_ns);
                        }
                    }
                }
            }
            return 0;
        }

        pub fn h2OnStreamClose(
            _: ?*c.nghttp2_session,
            stream_id: i32,
            error_code: u32,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            const cb_ctx: *H2CbCtx = @ptrCast(@alignCast(user_data orelse return 0));
            const self = cb_ctx.pump orelse return 0;
            const slot = &self.slots[cb_ctx.slot_idx];
            discardEarly(self, slot, stream_id);
            if (slot.findH2Stream(stream_id)) |st| {
                if (self.upload_notice) |*notice| {
                    // A bodyless upload stays with its driver until answered.
                    if (st.request_dispatched and (st.body_streaming or !st.response_submitted)) {
                        notice.ended = true;
                        if (st.body_streaming and error_code == c.NGHTTP2_PROTOCOL_ERROR and !st.body_aborted and
                            st.content_length_hdr != null and st.body_received != st.content_length_hdr.?)
                        {
                            notice.invalid_body(notice.driver, slot.conn_id, stream_id);
                        }
                    }
                }
                if (!self.draining and !st.request_ready and !st.request_dispatched and !st.rst_submitted and !st.response_submitted) {
                    slot.h2_stream_timeouts +|= 1;
                }
                st.reset();
            }
            return 0;
        }

        pub fn h2SendCb(
            _: ?*c.nghttp2_session,
            data: [*c]const u8,
            length: usize,
            _: c_int,
            user_data: ?*anyopaque,
        ) callconv(.c) isize {
            const cb_ctx: *H2CbCtx = @ptrCast(@alignCast(user_data orelse return c.NGHTTP2_ERR_CALLBACK_FAILURE));
            const self = cb_ctx.pump orelse return c.NGHTTP2_ERR_CALLBACK_FAILURE;
            const slot = &self.slots[cb_ctx.slot_idx];
            Self.io_ops.drainFilterIntoTx(self, slot);
            if ((slot.tx_len - slot.tx_off) > (tx_buf_bytes / 2)) {
                return c.NGHTTP2_ERR_WOULDBLOCK;
            }
            const written = slot.filter.writePlainPartial(data[0..length]) catch return c.NGHTTP2_ERR_CALLBACK_FAILURE;
            if (written == 0) return c.NGHTTP2_ERR_WOULDBLOCK;
            Self.io_ops.drainFilterIntoTx(self, slot);
            return @intCast(written);
        }

        pub fn flushH2Tx(self: *Self, slot: *ConnSlot) void {
            if (comptime !use_h2) return;
            const h2_sess = slot.h2_sess orelse return;
            slot.h2_cb_ctx.pump = self;
            const rc = c.nghttp2_session_send(h2_sess);
            Self.io_ops.drainFilterIntoTx(self, slot);
            if (rc < 0) {
                self.releaseSlot(slot, true, .tls_error);
            }
        }

        pub fn initSlotH2(self: *Self, idx: usize, now_ns: i64) bool {
            if (comptime !use_h2) return false;
            const slot = &self.slots[idx];
            const cbs = self.h2_cbs orelse return false;
            const opts = self.h2_opts orelse return false;
            slot.h2_cb_ctx = .{ .pump = self, .slot_idx = @intCast(idx), .now_ns = now_ns };
            slot.h2_cb_ctx.manual_credit = self.stream_request_bodies or self.application_body_policy != null;
            c.nghttp2_option_set_no_auto_window_update(opts, @intFromBool(slot.h2_cb_ctx.manual_credit));
            var sess: ?*c.nghttp2_session = null;
            if (c.nghttp2_session_server_new2(&sess, cbs, &slot.h2_cb_ctx, opts) != 0) return false;
            slot.h2_sess = sess;
            slot.mode = .http2;
            slot.request_started_ns = now_ns;
            const iv = [_]c.nghttp2_settings_entry{
                .{ .settings_id = c.NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, .value = h2_streams_max },
                .{ .settings_id = c.NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE, .value = wire.h2_list_bytes },
                .{ .settings_id = c.NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, .value = wire.h2_body_bytes + wire.h2_body_lookahead_bytes },
            };
            const count: usize = if (slot.h2_cb_ctx.manual_credit) iv.len else iv.len - 1;
            if (c.nghttp2_submit_settings(sess, c.NGHTTP2_FLAG_NONE, &iv, count) != 0) return false;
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
            const h2_sess = slot.h2_sess orelse return false;
            slot.h2_cb_ctx.pump = self;
            slot.h2_cb_ctx.slot_idx = @intCast(idx);
            slot.h2_cb_ctx.now_ns = now_ns;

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
                        slot.last_activity_ns = now_ns;
                        if (n > 0 and !slot.hasAnyActiveH2Stream() and slot.request_started_ns == null) {
                            slot.request_started_ns = now_ns;
                        }
                        const consumed = c.nghttp2_session_mem_recv2(h2_sess, &tmp, n);
                        if (consumed < 0) {
                            self.releaseSlot(slot, true, .tls_error);
                            return false;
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
