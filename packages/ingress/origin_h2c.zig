//! Cleartext HTTP/2 prior-knowledge (h2c) upstream client session backed by
//! nghttp2 with explicit flow-control backpressure and HTTP/2 trailer capture
//! for gRPC and HTTP/2 origin backends.
const std = @import("std");
const build_options = @import("build_options");
const http = @import("http_server");
const wire = @import("http_wire");

const c = if (build_options.enable_h2) wire.c_cores.c else struct {};

pub const rx_data_cap: usize = 16384;
pub const tx_buf_cap: usize = 32768;
pub const req_buf_cap: usize = @import("origin_storage.zig").request_max;
// The formatter may add Host, framing and seven forwarding/connection fields.
// These limits apply only to its already-admitted output.
const forwarded_fields_max = wire.headers_max + 2 + 7;
pub const trailers_buf_cap: usize = 2048;
pub const trailers_max_count: usize = 64;
pub const trailer_name_max: usize = 64;
const min_tx_headroom: usize = 16400;

pub const H2cResponseHead = struct {
    status: u16,
    raw_head: []const u8,
    content_length: ?u64,
    chunked: bool,
    bodyless: bool,
};

pub const H2cClient = if (!build_options.enable_h2) struct {
    stream_closed: bool = false,
    stream_rst_code: u32 = 0,
    resp_headers_done: bool = false,
    resp_end_stream: bool = false,
    resp_head_err: bool = false,
    session_closed: bool = true,
    req_eof: bool = true,

    pub fn deinit(_: *@This()) void {}
    pub fn initSession(_: *@This()) !void {
        return error.H2Disabled;
    }
    pub fn submitRequest(_: *@This(), _: []const u8, _: bool, _: bool) !void {
        return error.H2Disabled;
    }
    pub fn drainTx(_: *@This()) !void {}
    pub fn txPending(_: *const @This()) []const u8 {
        return "";
    }
    pub fn advanceTx(_: *@This(), _: usize) void {}
    pub fn feedRx(_: *@This(), _: []const u8) !void {
        return error.H2Disabled;
    }
    pub fn reqAvailableSpace(_: *const @This()) usize {
        return 0;
    }
    pub fn supplyReqBody(_: *@This(), _: []const u8, _: bool) !void {
        return error.H2Disabled;
    }
    pub fn rxPending(_: *const @This()) []const u8 {
        return "";
    }
    pub fn rxSpace(_: *const @This()) usize {
        return 0;
    }
    pub fn consumeRespBody(_: *@This(), _: usize) void {}
    pub fn trailers(_: *const @This()) []const u8 {
        return "";
    }
    pub fn responseHead(_: *const @This(), _: wire.Method) H2cResponseHead {
        return .{ .status = 502, .raw_head = "", .content_length = null, .chunked = false, .bodyless = true };
    }
    pub fn canReuse(_: *const @This()) bool {
        return false;
    }
    pub fn cancelStream(_: *@This()) void {}
    pub fn takeContinuePending(_: *@This()) bool {
        return false;
    }
    pub fn resetStream(_: *@This()) void {}
} else struct {
    sess: ?*c.nghttp2_session = null,
    stream_id: i32 = 0,
    session_closed: bool = false,
    stream_closed: bool = false,
    stream_rst_code: u32 = 0,
    resp_headers_done: bool = false,
    resp_end_stream: bool = false,
    resp_status: u16 = 0,
    resp_content_length: ?u64 = null,
    resp_head_err: bool = false,
    saw_status_in_block: bool = false,
    in_interim_headers: bool = false,
    interim_status: u16 = 0,
    continue_pending: bool = false,
    interim_count: u8 = 0,
    receiving_trailers: bool = false,
    resp_head_buf: [wire.header_bytes_max]u8 = undefined,
    resp_head_len: usize = 0,
    resp_hdr_lines: [wire.header_bytes_max]u8 = undefined,
    resp_hdr_lines_len: usize = 0,
    trailers_buf: [trailers_buf_cap]u8 = @splat(0),
    trailers_len: u16 = 0,
    trailers_count: u16 = 0,
    tx_buf: [tx_buf_cap]u8 = undefined,
    tx_off: usize = 0,
    tx_len: usize = 0,
    rx_data: [rx_data_cap]u8 = undefined,
    rx_data_off: usize = 0,
    rx_data_len: usize = 0,
    req_buf: [req_buf_cap]u8 = undefined,
    req_off: usize = 0,
    req_len: usize = 0,
    req_eof: bool = false,
    req_deferred: bool = false,

    const Self = @This();

    pub fn deinit(self: *Self) void {
        if (self.sess) |s| {
            c.nghttp2_session_del(s);
            self.sess = null;
        }
        std.crypto.secureZero(u8, &self.req_buf);
        std.crypto.secureZero(u8, &self.tx_buf);
        std.crypto.secureZero(u8, &self.rx_data);
        std.crypto.secureZero(u8, &self.resp_head_buf);
        std.crypto.secureZero(u8, &self.resp_hdr_lines);
        std.crypto.secureZero(u8, &self.trailers_buf);
        self.stream_id = 0;
        self.session_closed = false;
        self.stream_closed = false;
        self.stream_rst_code = 0;
        self.resp_headers_done = false;
        self.resp_end_stream = false;
        self.resp_status = 0;
        self.resp_content_length = null;
        self.resp_head_err = false;
        self.saw_status_in_block = false;
        self.in_interim_headers = false;
        self.interim_status = 0;
        self.continue_pending = false;
        self.interim_count = 0;
        self.receiving_trailers = false;
        self.resp_head_len = 0;
        self.resp_hdr_lines_len = 0;
        self.trailers_len = 0;
        self.trailers_count = 0;
        self.tx_off = 0;
        self.tx_len = 0;
        self.rx_data_off = 0;
        self.rx_data_len = 0;
        self.req_off = 0;
        self.req_len = 0;
        self.req_eof = false;
        self.req_deferred = false;
    }

    pub fn resetStream(self: *Self) void {
        std.crypto.secureZero(u8, &self.req_buf);
        std.crypto.secureZero(u8, &self.rx_data);
        std.crypto.secureZero(u8, &self.resp_head_buf);
        std.crypto.secureZero(u8, &self.resp_hdr_lines);
        std.crypto.secureZero(u8, &self.trailers_buf);
        self.stream_id = 0;
        self.stream_closed = false;
        self.stream_rst_code = 0;
        self.resp_headers_done = false;
        self.resp_end_stream = false;
        self.resp_status = 0;
        self.resp_content_length = null;
        self.resp_head_err = false;
        self.saw_status_in_block = false;
        self.in_interim_headers = false;
        self.interim_status = 0;
        self.continue_pending = false;
        self.interim_count = 0;
        self.receiving_trailers = false;
        self.resp_head_len = 0;
        self.resp_hdr_lines_len = 0;
        self.trailers_len = 0;
        self.trailers_count = 0;
        self.rx_data_off = 0;
        self.rx_data_len = 0;
        self.req_off = 0;
        self.req_len = 0;
        self.req_eof = false;
        self.req_deferred = false;
    }

    pub fn initSession(self: *Self) !void {
        self.deinit();
        var cbs: ?*c.nghttp2_session_callbacks = null;
        if (c.nghttp2_session_callbacks_new(&cbs) != 0) return error.H2InitFailed;
        defer c.nghttp2_session_callbacks_del(cbs);

        c.nghttp2_session_callbacks_set_on_begin_headers_callback(cbs, onBeginHeaders);
        c.nghttp2_session_callbacks_set_on_header_callback(cbs, onHeader);
        c.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, onDataChunk);
        c.nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, onFrameRecv);
        c.nghttp2_session_callbacks_set_on_stream_close_callback(cbs, onStreamClose);

        var opt: ?*c.nghttp2_option = null;
        if (c.nghttp2_option_new(&opt) != 0) return error.H2InitFailed;
        defer c.nghttp2_option_del(opt);
        c.nghttp2_option_set_no_auto_window_update(opt, 1);

        var sess: ?*c.nghttp2_session = null;
        if (c.nghttp2_session_client_new2(&sess, cbs, self, opt) != 0) return error.H2InitFailed;
        self.sess = sess;
        errdefer self.deinit();

        const settings = [_]c.nghttp2_settings_entry{
            .{ .settings_id = c.NGHTTP2_SETTINGS_ENABLE_PUSH, .value = 0 },
            .{ .settings_id = c.NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, .value = rx_data_cap },
        };
        if (c.nghttp2_submit_settings(sess, c.NGHTTP2_FLAG_NONE, &settings, settings.len) != 0) {
            return error.H2InitFailed;
        }
        try self.drainTx();
    }

    pub fn submitRequest(self: *Self, raw_forwarded: []const u8, req_body_streaming: bool, req_body_chunked: bool) !void {
        const sess = self.sess orelse return error.H2SessionClosed;
        if (self.session_closed) return error.H2SessionClosed;
        self.resetStream();

        if (raw_forwarded.len > req_buf_cap) return error.RequestTooLarge;
        const head = wire.framing.parseHttp1HeadWithLimits(raw_forwarded, req_buf_cap, forwarded_fields_max) catch return error.InvalidRequest;
        const method_str = head.methodToken();
        const path_str = head.path;
        const authority = head.authority orelse return error.InvalidRequest;

        var nvs: [forwarded_fields_max + 5]c.nghttp2_nv = undefined;
        var lower_names: [req_buf_cap]u8 = undefined;
        var nv_count: usize = 0;

        nvs[nv_count] = makeNv(":method", method_str);
        nv_count += 1;
        nvs[nv_count] = makeNv(":scheme", "http");
        nv_count += 1;
        nvs[nv_count] = makeNv(":authority", authority);
        nv_count += 1;
        nvs[nv_count] = makeNv(":path", path_str);
        nv_count += 1;
        nvs[nv_count] = makeNv("te", "trailers");
        nv_count += 1;

        var lower_idx: usize = 0;
        for (head.headers[0..head.header_count]) |h| {
            if (h.name.len == 0 or h.name[0] == ':') continue;
            if (std.ascii.eqlIgnoreCase(h.name, "host") or
                std.ascii.eqlIgnoreCase(h.name, "connection") or
                std.ascii.eqlIgnoreCase(h.name, "keep-alive") or
                std.ascii.eqlIgnoreCase(h.name, "proxy-connection") or
                std.ascii.eqlIgnoreCase(h.name, "transfer-encoding") or
                std.ascii.eqlIgnoreCase(h.name, "upgrade") or
                std.ascii.eqlIgnoreCase(h.name, "te"))
            {
                continue;
            }
            if (req_body_chunked and std.ascii.eqlIgnoreCase(h.name, "content-length")) continue;
            if (h.name.len > lower_names.len - lower_idx or nv_count >= nvs.len) return error.InvalidRequest;
            const name = lower_names[lower_idx..][0..h.name.len];
            for (h.name, name) |ch, *dst| dst.* = std.ascii.toLower(ch);
            nvs[nv_count] = makeNv(name, h.value);
            nv_count += 1;
            lower_idx += name.len;
        }

        const initial_body = if (head.body_offset <= raw_forwarded.len) raw_forwarded[head.body_offset..] else "";
        const has_body_provider = req_body_streaming or initial_body.len > 0;
        if (initial_body.len > self.req_buf.len) return error.RequestTooLarge;
        if (initial_body.len > 0) {
            @memcpy(self.req_buf[0..initial_body.len], initial_body);
            self.req_off = 0;
            self.req_len = initial_body.len;
        }
        self.req_eof = !req_body_streaming;

        var prd = c.nghttp2_data_provider2{
            .source = .{ .ptr = self },
            .read_callback = reqDataReadCb,
        };
        const prd_ptr: [*c]const c.nghttp2_data_provider2 = if (has_body_provider) &prd else null;
        const sid = c.nghttp2_submit_request2(sess, null, &nvs, nv_count, prd_ptr, null);
        if (sid < 0) return error.H2SubmitFailed;
        self.stream_id = sid;
        try self.drainTx();
    }

    pub fn drainTx(self: *Self) !void {
        const sess = self.sess orelse return;
        self.compactTx();
        while (self.tx_buf.len - self.tx_len >= min_tx_headroom) {
            var out_ptr: [*c]const u8 = null;
            const n = c.nghttp2_session_mem_send2(sess, &out_ptr);
            if (n < 0) {
                self.session_closed = true;
                return error.H2ProtocolError;
            }
            if (n == 0) break;
            const len: usize = @intCast(n);
            if (self.tx_len + len > self.tx_buf.len) {
                self.session_closed = true;
                return error.H2TxOverflow;
            }
            @memcpy(self.tx_buf[self.tx_len .. self.tx_len + len], out_ptr[0..len]);
            self.tx_len += len;
        }
    }

    pub fn txPending(self: *const Self) []const u8 {
        return self.tx_buf[self.tx_off..self.tx_len];
    }

    pub fn advanceTx(self: *Self, n: usize) void {
        self.tx_off += n;
        if (self.tx_off >= self.tx_len) {
            self.tx_off = 0;
            self.tx_len = 0;
        }
    }

    fn compactTx(self: *Self) void {
        if (self.tx_off == 0) return;
        const rem = self.tx_len - self.tx_off;
        if (rem > 0) {
            std.mem.copyForwards(u8, self.tx_buf[0..rem], self.tx_buf[self.tx_off..self.tx_len]);
        }
        self.tx_off = 0;
        self.tx_len = rem;
    }

    pub fn feedRx(self: *Self, bytes: []const u8) !void {
        const sess = self.sess orelse return error.H2SessionClosed;
        if (bytes.len == 0) return;
        const n = c.nghttp2_session_mem_recv2(sess, bytes.ptr, bytes.len);
        if (n < 0 or self.resp_head_err) {
            self.session_closed = true;
            return error.InvalidResponse;
        }
        try self.drainTx();
    }

    pub fn reqAvailableSpace(self: *const Self) usize {
        if (self.req_eof) return 0;
        return self.req_buf.len - (self.req_len - self.req_off);
    }

    pub fn supplyReqBody(self: *Self, data: []const u8, eof: bool) !void {
        if (self.req_off > 0) {
            const rem = self.req_len - self.req_off;
            if (rem > 0) {
                std.mem.copyForwards(u8, self.req_buf[0..rem], self.req_buf[self.req_off..self.req_len]);
            }
            self.req_off = 0;
            self.req_len = rem;
        }
        if (data.len > self.req_buf.len - self.req_len) return error.RequestTooLarge;
        if (data.len > 0) {
            @memcpy(self.req_buf[self.req_len .. self.req_len + data.len], data);
            self.req_len += data.len;
        }
        if (eof) self.req_eof = true;
        if (self.req_deferred and (self.req_len > self.req_off or self.req_eof)) {
            self.req_deferred = false;
            if (self.sess) |sess| {
                if (self.stream_id > 0) {
                    _ = c.nghttp2_session_resume_data(sess, self.stream_id);
                }
            }
        }
        try self.drainTx();
    }

    pub fn rxPending(self: *const Self) []const u8 {
        return self.rx_data[self.rx_data_off..self.rx_data_len];
    }

    pub fn rxSpace(self: *const Self) usize {
        return self.rx_data.len - (self.rx_data_len - self.rx_data_off);
    }

    pub fn consumeRespBody(self: *Self, n: usize) void {
        if (n == 0) return;
        self.rx_data_off += n;
        if (self.rx_data_off >= self.rx_data_len) {
            self.rx_data_off = 0;
            self.rx_data_len = 0;
        } else if (self.rx_data_off > 0) {
            const rem = self.rx_data_len - self.rx_data_off;
            std.mem.copyForwards(u8, self.rx_data[0..rem], self.rx_data[self.rx_data_off..self.rx_data_len]);
            self.rx_data_off = 0;
            self.rx_data_len = rem;
        }
        if (self.sess) |sess| {
            if (self.stream_id > 0) {
                _ = c.nghttp2_session_consume(sess, self.stream_id, n);
            }
        }
    }

    pub fn trailers(self: *const Self) []const u8 {
        return self.trailers_buf[0..self.trailers_len];
    }

    pub fn responseHead(self: *const Self, method: wire.Method) H2cResponseHead {
        const bodyless = method == .HEAD or
            self.resp_status < 200 or
            self.resp_status == 204 or
            self.resp_status == 304 or
            (self.resp_end_stream and self.rx_data_len == self.rx_data_off and self.trailers_len == 0);
        return .{
            .status = self.resp_status,
            .raw_head = self.resp_head_buf[0..self.resp_head_len],
            .content_length = self.resp_content_length,
            .chunked = !bodyless and self.resp_content_length == null,
            .bodyless = bodyless,
        };
    }

    pub fn canReuse(self: *const Self) bool {
        const sess = self.sess orelse return false;
        if (self.session_closed or self.resp_head_err) return false;
        if (!self.stream_closed or !self.req_eof or !self.resp_end_stream or self.stream_rst_code != 0) return false;
        return c.nghttp2_session_want_read(sess) != 0;
    }

    pub fn cancelStream(self: *Self) void {
        self.req_eof = true;
        if (self.sess) |sess| {
            if (self.stream_id > 0 and !self.stream_closed) {
                _ = c.nghttp2_submit_rst_stream(sess, c.NGHTTP2_FLAG_NONE, self.stream_id, c.NGHTTP2_CANCEL);
                self.drainTx() catch {};
            }
        }
    }

    pub fn takeContinuePending(self: *Self) bool {
        if (!self.continue_pending) return false;
        self.continue_pending = false;
        return true;
    }

    fn makeNv(name: []const u8, value: []const u8) c.nghttp2_nv {
        return .{
            .name = @constCast(name.ptr),
            .value = @constCast(value.ptr),
            .namelen = name.len,
            .valuelen = value.len,
            .flags = c.NGHTTP2_NV_FLAG_NONE,
        };
    }

    fn reqDataReadCb(
        _: ?*c.nghttp2_session,
        stream_id: i32,
        buf: [*c]u8,
        length: usize,
        data_flags: [*c]u32,
        source: [*c]c.nghttp2_data_source,
        _: ?*anyopaque,
    ) callconv(.c) isize {
        const ptr = source.*.ptr orelse {
            data_flags.* |= c.NGHTTP2_DATA_FLAG_EOF;
            return 0;
        };
        const self: *Self = @ptrCast(@alignCast(ptr));
        if (stream_id != self.stream_id) return c.NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
        const avail = self.req_len - self.req_off;
        if (avail > 0) {
            const n = @min(avail, length);
            @memcpy(buf[0..n], self.req_buf[self.req_off .. self.req_off + n]);
            self.req_off += n;
            if (self.req_off >= self.req_len) {
                self.req_off = 0;
                self.req_len = 0;
            }
            if (self.req_off >= self.req_len and self.req_eof) {
                data_flags.* |= c.NGHTTP2_DATA_FLAG_EOF;
            }
            return @intCast(n);
        }
        if (self.req_eof) {
            data_flags.* |= c.NGHTTP2_DATA_FLAG_EOF;
            return 0;
        }
        self.req_deferred = true;
        return c.NGHTTP2_ERR_DEFERRED;
    }

    fn onBeginHeaders(
        _: ?*c.nghttp2_session,
        frame: [*c]const c.nghttp2_frame,
        user_data: ?*anyopaque,
    ) callconv(.c) c_int {
        const self: *Self = @ptrCast(@alignCast(user_data orelse return 0));
        if (frame.*.hd.type != c.NGHTTP2_HEADERS or frame.*.hd.stream_id != self.stream_id) return 0;
        if (self.resp_headers_done) {
            self.receiving_trailers = true;
        } else {
            self.saw_status_in_block = false;
            self.in_interim_headers = false;
            self.interim_status = 0;
            self.resp_hdr_lines_len = 0;
            self.resp_content_length = null;
        }
        return 0;
    }

    fn onHeader(
        _: ?*c.nghttp2_session,
        frame: [*c]const c.nghttp2_frame,
        name: [*c]const u8,
        namelen: usize,
        value: [*c]const u8,
        valuelen: usize,
        _: u8,
        user_data: ?*anyopaque,
    ) callconv(.c) c_int {
        const self: *Self = @ptrCast(@alignCast(user_data orelse return 0));
        if (frame.*.hd.type != c.NGHTTP2_HEADERS or frame.*.hd.stream_id != self.stream_id) return 0;
        const k = name[0..namelen];
        const v = value[0..valuelen];

        if (self.receiving_trailers) {
            if (k.len == 0 or k[0] == ':') return 0;
            if (k.len > trailer_name_max or self.trailers_count >= trailers_max_count) {
                self.resp_head_err = true;
                return c.NGHTTP2_ERR_CALLBACK_FAILURE;
            }
            if (!http.isCleanHeaderToken(k) or !http.isCleanHeaderValue(v)) {
                self.resp_head_err = true;
                return c.NGHTTP2_ERR_CALLBACK_FAILURE;
            }
            const need = k.len + 2 + v.len + 2;
            if (self.trailers_len + need > self.trailers_buf.len) {
                self.resp_head_err = true;
                return c.NGHTTP2_ERR_CALLBACK_FAILURE;
            }
            var pos: usize = self.trailers_len;
            @memcpy(self.trailers_buf[pos .. pos + k.len], k);
            pos += k.len;
            self.trailers_buf[pos] = ':';
            self.trailers_buf[pos + 1] = ' ';
            pos += 2;
            @memcpy(self.trailers_buf[pos .. pos + v.len], v);
            pos += v.len;
            self.trailers_buf[pos] = '\r';
            self.trailers_buf[pos + 1] = '\n';
            pos += 2;
            self.trailers_len = @intCast(pos);
            self.trailers_count += 1;
            return 0;
        }

        if (std.mem.eql(u8, k, ":status")) {
            if (self.saw_status_in_block) {
                self.resp_head_err = true;
                return c.NGHTTP2_ERR_CALLBACK_FAILURE;
            }
            self.saw_status_in_block = true;
            const status = std.fmt.parseInt(u16, v, 10) catch {
                self.resp_head_err = true;
                return c.NGHTTP2_ERR_CALLBACK_FAILURE;
            };
            if (status < 100 or status > 599) {
                self.resp_head_err = true;
                return c.NGHTTP2_ERR_CALLBACK_FAILURE;
            }
            if (status < 200) {
                if (status == 101 or self.interim_count >= 8) {
                    self.resp_head_err = true;
                    return c.NGHTTP2_ERR_CALLBACK_FAILURE;
                }
                self.interim_count += 1;
                self.in_interim_headers = true;
                self.interim_status = status;
                return 0;
            }
            self.resp_status = status;
            return 0;
        }

        if (self.in_interim_headers) return 0;
        if (k.len == 0 or k[0] == ':') {
            self.resp_head_err = true;
            return c.NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        if (!http.isCleanHeaderToken(k) or !http.isCleanHeaderValue(v)) {
            self.resp_head_err = true;
            return c.NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        if (std.ascii.eqlIgnoreCase(k, "content-length")) {
            const parsed_cl = std.fmt.parseInt(u64, std.mem.trim(u8, v, " \t"), 10) catch {
                self.resp_head_err = true;
                return c.NGHTTP2_ERR_CALLBACK_FAILURE;
            };
            if (self.resp_content_length) |prev| {
                if (prev != parsed_cl) {
                    self.resp_head_err = true;
                    return c.NGHTTP2_ERR_CALLBACK_FAILURE;
                }
            } else {
                self.resp_content_length = parsed_cl;
            }
        }
        const need = k.len + 2 + v.len + 2;
        if (self.resp_hdr_lines_len + need > self.resp_hdr_lines.len) {
            self.resp_head_err = true;
            return c.NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        var pos = self.resp_hdr_lines_len;
        @memcpy(self.resp_hdr_lines[pos .. pos + k.len], k);
        pos += k.len;
        self.resp_hdr_lines[pos] = ':';
        self.resp_hdr_lines[pos + 1] = ' ';
        pos += 2;
        @memcpy(self.resp_hdr_lines[pos .. pos + v.len], v);
        pos += v.len;
        self.resp_hdr_lines[pos] = '\r';
        self.resp_hdr_lines[pos + 1] = '\n';
        pos += 2;
        self.resp_hdr_lines_len = pos;
        return 0;
    }

    fn onDataChunk(
        _: ?*c.nghttp2_session,
        _: u8,
        stream_id: i32,
        data: [*c]const u8,
        len: usize,
        user_data: ?*anyopaque,
    ) callconv(.c) c_int {
        const self: *Self = @ptrCast(@alignCast(user_data orelse return 0));
        if (stream_id != self.stream_id or len == 0) return 0;
        if (self.rx_data_off > 0) {
            const rem = self.rx_data_len - self.rx_data_off;
            if (rem > 0) {
                std.mem.copyForwards(u8, self.rx_data[0..rem], self.rx_data[self.rx_data_off..self.rx_data_len]);
            }
            self.rx_data_off = 0;
            self.rx_data_len = rem;
        }
        if (len > self.rx_data.len - self.rx_data_len) {
            self.resp_head_err = true;
            return c.NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        @memcpy(self.rx_data[self.rx_data_len .. self.rx_data_len + len], data[0..len]);
        self.rx_data_len += len;
        return 0;
    }

    fn onFrameRecv(
        _: ?*c.nghttp2_session,
        frame: [*c]const c.nghttp2_frame,
        user_data: ?*anyopaque,
    ) callconv(.c) c_int {
        const self: *Self = @ptrCast(@alignCast(user_data orelse return 0));
        if (frame.*.hd.type == c.NGHTTP2_GOAWAY) {
            self.session_closed = true;
            return 0;
        }
        if (frame.*.hd.stream_id != self.stream_id) return 0;
        if (frame.*.hd.type == c.NGHTTP2_HEADERS) {
            if (self.receiving_trailers) {
                if ((frame.*.hd.flags & c.NGHTTP2_FLAG_END_STREAM) != 0) {
                    self.resp_end_stream = true;
                }
                return 0;
            }
            if (self.in_interim_headers) {
                self.in_interim_headers = false;
                if (self.interim_status == 100) self.continue_pending = true;
                self.interim_status = 0;
                return 0;
            }
            if (!self.saw_status_in_block or self.resp_status < 200) {
                self.resp_head_err = true;
                return c.NGHTTP2_ERR_CALLBACK_FAILURE;
            }
            var w = std.Io.Writer.fixed(&self.resp_head_buf);
            w.print("HTTP/1.1 {d} {s}\r\n", .{ self.resp_status, reasonPhrase(self.resp_status) }) catch {
                self.resp_head_err = true;
                return c.NGHTTP2_ERR_CALLBACK_FAILURE;
            };
            w.writeAll(self.resp_hdr_lines[0..self.resp_hdr_lines_len]) catch {
                self.resp_head_err = true;
                return c.NGHTTP2_ERR_CALLBACK_FAILURE;
            };
            w.writeAll("\r\n") catch {
                self.resp_head_err = true;
                return c.NGHTTP2_ERR_CALLBACK_FAILURE;
            };
            self.resp_head_len = w.buffered().len;
            self.resp_headers_done = true;
            if ((frame.*.hd.flags & c.NGHTTP2_FLAG_END_STREAM) != 0) {
                self.resp_end_stream = true;
            }
        } else if (frame.*.hd.type == c.NGHTTP2_DATA) {
            if ((frame.*.hd.flags & c.NGHTTP2_FLAG_END_STREAM) != 0) {
                self.resp_end_stream = true;
            }
        }
        return 0;
    }

    fn onStreamClose(
        _: ?*c.nghttp2_session,
        stream_id: i32,
        error_code: u32,
        user_data: ?*anyopaque,
    ) callconv(.c) c_int {
        const self: *Self = @ptrCast(@alignCast(user_data orelse return 0));
        if (stream_id != self.stream_id) return 0;
        self.stream_closed = true;
        self.stream_rst_code = error_code;
        return 0;
    }

    fn reasonPhrase(status: u16) []const u8 {
        return switch (status) {
            200 => "OK",
            201 => "Created",
            202 => "Accepted",
            204 => "No Content",
            206 => "Partial Content",
            301 => "Moved Permanently",
            302 => "Found",
            304 => "Not Modified",
            307 => "Temporary Redirect",
            308 => "Permanent Redirect",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            408 => "Request Timeout",
            409 => "Conflict",
            413 => "Payload Too Large",
            429 => "Too Many Requests",
            500 => "Internal Server Error",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            504 => "Gateway Timeout",
            else => "",
        };
    }
};

test "origin_h2c exchanges gRPC DATA + trailers, Trailers-Only, and reuses persistent h2c session" {
    if (comptime !build_options.enable_h2) return;

    const SrvState = struct {
        mode: enum { grpc_trailers, trailers_only } = .grpc_trailers,
        saw_te_trailers: bool = false,
        saw_path: [64]u8 = @splat(0),
        saw_path_len: usize = 0,
        req_body: [64]u8 = @splat(0),
        req_body_len: usize = 0,
        resp_body: []const u8 = "\x00\x00\x00\x00\x05hello",
        resp_off: usize = 0,

        fn onHeader(
            _: ?*c.nghttp2_session,
            frame: [*c]const c.nghttp2_frame,
            name: [*c]const u8,
            namelen: usize,
            value: [*c]const u8,
            valuelen: usize,
            _: u8,
            ud: ?*anyopaque,
        ) callconv(.c) c_int {
            const st: *@This() = @ptrCast(@alignCast(ud.?));
            if (frame.*.hd.type != c.NGHTTP2_HEADERS) return 0;
            const k = name[0..namelen];
            const v = value[0..valuelen];
            if (std.mem.eql(u8, k, ":path")) {
                const n = @min(v.len, st.saw_path.len);
                @memcpy(st.saw_path[0..n], v[0..n]);
                st.saw_path_len = n;
            } else if (std.mem.eql(u8, k, "te") and std.mem.eql(u8, v, "trailers")) {
                st.saw_te_trailers = true;
            }
            return 0;
        }

        fn onData(
            _: ?*c.nghttp2_session,
            _: u8,
            _: i32,
            data: [*c]const u8,
            len: usize,
            ud: ?*anyopaque,
        ) callconv(.c) c_int {
            const st: *@This() = @ptrCast(@alignCast(ud.?));
            const n = @min(len, st.req_body.len - st.req_body_len);
            @memcpy(st.req_body[st.req_body_len .. st.req_body_len + n], data[0..n]);
            st.req_body_len += n;
            return 0;
        }

        fn dataRead(
            session: ?*c.nghttp2_session,
            stream_id: i32,
            buf: [*c]u8,
            length: usize,
            data_flags: [*c]u32,
            source: [*c]c.nghttp2_data_source,
            _: ?*anyopaque,
        ) callconv(.c) isize {
            const st: *@This() = @ptrCast(@alignCast(source.*.ptr.?));
            const rem = st.resp_body.len - st.resp_off;
            const n = @min(rem, length);
            if (n > 0) {
                @memcpy(buf[0..n], st.resp_body[st.resp_off .. st.resp_off + n]);
                st.resp_off += n;
            }
            if (st.resp_off >= st.resp_body.len) {
                var tr = [_]c.nghttp2_nv{
                    H2cClient.makeNv("grpc-status", "0"),
                    H2cClient.makeNv("grpc-message", "ok"),
                };
                _ = c.nghttp2_submit_trailer(session, stream_id, &tr, tr.len);
                data_flags.* |= c.NGHTTP2_DATA_FLAG_EOF | c.NGHTTP2_DATA_FLAG_NO_END_STREAM;
            }
            return @intCast(n);
        }

        fn onFrameRecv(
            session: ?*c.nghttp2_session,
            frame: [*c]const c.nghttp2_frame,
            ud: ?*anyopaque,
        ) callconv(.c) c_int {
            const st: *@This() = @ptrCast(@alignCast(ud.?));
            if ((frame.*.hd.flags & c.NGHTTP2_FLAG_END_STREAM) == 0) return 0;
            if (frame.*.hd.type != c.NGHTTP2_HEADERS and frame.*.hd.type != c.NGHTTP2_DATA) return 0;
            st.resp_off = 0;
            if (st.mode == .grpc_trailers) {
                var hdrs = [_]c.nghttp2_nv{
                    H2cClient.makeNv(":status", "200"),
                    H2cClient.makeNv("content-type", "application/grpc"),
                };
                var prd = c.nghttp2_data_provider2{
                    .source = .{ .ptr = st },
                    .read_callback = dataRead,
                };
                _ = c.nghttp2_submit_response2(session, frame.*.hd.stream_id, &hdrs, hdrs.len, &prd);
            } else {
                var hdrs = [_]c.nghttp2_nv{
                    H2cClient.makeNv(":status", "200"),
                    H2cClient.makeNv("content-type", "application/grpc"),
                    H2cClient.makeNv("grpc-status", "12"),
                    H2cClient.makeNv("grpc-message", "unimplemented"),
                };
                _ = c.nghttp2_submit_response2(session, frame.*.hd.stream_id, &hdrs, hdrs.len, null);
            }
            return 0;
        }
    };

    var srv_state: SrvState = .{};
    var srv_cbs: ?*c.nghttp2_session_callbacks = null;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_callbacks_new(&srv_cbs));
    defer c.nghttp2_session_callbacks_del(srv_cbs);
    c.nghttp2_session_callbacks_set_on_header_callback(srv_cbs, SrvState.onHeader);
    c.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(srv_cbs, SrvState.onData);
    c.nghttp2_session_callbacks_set_on_frame_recv_callback(srv_cbs, SrvState.onFrameRecv);

    var srv_sess: ?*c.nghttp2_session = null;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_server_new(&srv_sess, srv_cbs, &srv_state));
    defer c.nghttp2_session_del(srv_sess);
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_submit_settings(srv_sess, c.NGHTTP2_FLAG_NONE, null, 0));

    var client: H2cClient = .{};
    defer client.deinit();
    try client.initSession();

    const pump = struct {
        fn exchange(cli: *H2cClient, srv: *c.nghttp2_session) !void {
            var rounds: usize = 0;
            while (rounds < 16) : (rounds += 1) {
                var moved = false;
                try cli.drainTx();
                const c_tx = cli.txPending();
                if (c_tx.len > 0) {
                    const rn = c.nghttp2_session_mem_recv2(srv, c_tx.ptr, c_tx.len);
                    try std.testing.expect(rn >= 0);
                    cli.advanceTx(c_tx.len);
                    moved = true;
                }
                var s_ptr: [*c]const u8 = null;
                const sn = c.nghttp2_session_mem_send2(srv, &s_ptr);
                try std.testing.expect(sn >= 0);
                if (sn > 0) {
                    try cli.feedRx(s_ptr[0..@intCast(sn)]);
                    moved = true;
                }
                if (!moved) break;
            }
        }
    }.exchange;

    // 1. Unary gRPC request with DATA + trailing grpc-status/grpc-message.
    const req1 = "POST /echo.Echo/Say HTTP/1.1\r\nHost: grpc.local:9020\r\nContent-Type: application/grpc\r\nContent-Length: 10\r\n\r\n\x00\x00\x00\x00\x05world";
    try client.submitRequest(req1, false, false);
    try pump(&client, srv_sess.?);

    try std.testing.expect(srv_state.saw_te_trailers);
    try std.testing.expectEqualStrings("/echo.Echo/Say", srv_state.saw_path[0..srv_state.saw_path_len]);
    try std.testing.expectEqualStrings("\x00\x00\x00\x00\x05world", srv_state.req_body[0..srv_state.req_body_len]);
    try std.testing.expect(client.resp_headers_done);
    try std.testing.expect(client.resp_end_stream);
    try std.testing.expectEqual(@as(u16, 200), client.resp_status);
    try std.testing.expectEqualStrings("\x00\x00\x00\x00\x05hello", client.rxPending());
    try std.testing.expect(std.mem.indexOf(u8, client.trailers(), "grpc-status: 0\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, client.trailers(), "grpc-message: ok\r\n") != null);
    client.consumeRespBody(client.rxPending().len);
    try std.testing.expect(client.canReuse());

    // 2. Reuse the same h2c session for a Trailers-Only gRPC error response.
    srv_state.mode = .trailers_only;
    const req2 = "POST /echo.Echo/Unknown HTTP/1.1\r\nHost: grpc.local:9020\r\nContent-Type: application/grpc\r\n\r\n";
    try client.submitRequest(req2, false, false);
    try std.testing.expectEqual(@as(i32, 3), client.stream_id);
    try pump(&client, srv_sess.?);

    try std.testing.expect(client.resp_headers_done);
    try std.testing.expect(client.resp_end_stream);
    const head2 = client.responseHead(.POST);
    try std.testing.expect(head2.bodyless);
    try std.testing.expect(std.mem.indexOf(u8, head2.raw_head, "grpc-status: 12\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, head2.raw_head, "grpc-message: unimplemented\r\n") != null);
}

test "origin_h2c surfaces 100 Continue, accurate reason phrases, preserves long header names, and zeroes buffers" {
    if (comptime !build_options.enable_h2) return;

    const SrvState = struct {
        var saw_long_name = false;

        fn onHeader(_: ?*c.nghttp2_session, _: [*c]const c.nghttp2_frame, name: [*c]const u8, namelen: usize, value: [*c]const u8, valuelen: usize, _: u8, _: ?*anyopaque) callconv(.c) c_int {
            const expected: [65]u8 = @splat('x');
            if (std.mem.eql(u8, name[0..namelen], &expected) and std.mem.eql(u8, value[0..valuelen], "val")) saw_long_name = true;
            return 0;
        }

        fn onFrameRecv(
            session: ?*c.nghttp2_session,
            frame: [*c]const c.nghttp2_frame,
            _: ?*anyopaque,
        ) callconv(.c) c_int {
            if ((frame.*.hd.flags & c.NGHTTP2_FLAG_END_STREAM) == 0) return 0;
            if (frame.*.hd.type != c.NGHTTP2_HEADERS and frame.*.hd.type != c.NGHTTP2_DATA) return 0;
            var interim = [_]c.nghttp2_nv{
                H2cClient.makeNv(":status", "100"),
            };
            _ = c.nghttp2_submit_headers(session, c.NGHTTP2_FLAG_NONE, frame.*.hd.stream_id, null, &interim, interim.len, null);
            var final_hdrs = [_]c.nghttp2_nv{
                H2cClient.makeNv(":status", "404"),
                H2cClient.makeNv("content-type", "text/plain"),
            };
            _ = c.nghttp2_submit_response2(session, frame.*.hd.stream_id, &final_hdrs, final_hdrs.len, null);
            return 0;
        }
    };

    var srv_cbs: ?*c.nghttp2_session_callbacks = null;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_callbacks_new(&srv_cbs));
    defer c.nghttp2_session_callbacks_del(srv_cbs);
    c.nghttp2_session_callbacks_set_on_frame_recv_callback(srv_cbs, SrvState.onFrameRecv);
    SrvState.saw_long_name = false;
    c.nghttp2_session_callbacks_set_on_header_callback(srv_cbs, SrvState.onHeader);

    var srv_sess: ?*c.nghttp2_session = null;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_server_new(&srv_sess, srv_cbs, null));
    defer c.nghttp2_session_del(srv_sess);
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_submit_settings(srv_sess, c.NGHTTP2_FLAG_NONE, null, 0));

    var client: H2cClient = .{};
    try client.initSession();

    // The origin must receive the complete, lowercased 65-byte field name.
    const ok_req = "GET /missing HTTP/1.1\r\nHost: h2c.local\r\nAuthorization: Bearer secret-tok\r\n" ++
        "Xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx: val\r\n\r\n";
    try client.submitRequest(ok_req, false, false);

    var rounds: usize = 0;
    while (rounds < 16) : (rounds += 1) {
        var moved = false;
        try client.drainTx();
        const c_tx = client.txPending();
        if (c_tx.len > 0) {
            try std.testing.expect(c.nghttp2_session_mem_recv2(srv_sess, c_tx.ptr, c_tx.len) >= 0);
            client.advanceTx(c_tx.len);
            moved = true;
        }
        var s_ptr: [*c]const u8 = null;
        const sn = c.nghttp2_session_mem_send2(srv_sess, &s_ptr);
        try std.testing.expect(sn >= 0);
        if (sn > 0) {
            try client.feedRx(s_ptr[0..@intCast(sn)]);
            moved = true;
        }
        if (!moved) break;
    }

    try std.testing.expect(SrvState.saw_long_name);
    try std.testing.expect(client.takeContinuePending());
    try std.testing.expect(!client.takeContinuePending());
    try std.testing.expect(client.resp_headers_done);
    try std.testing.expectEqual(@as(u16, 404), client.resp_status);
    const head = client.responseHead(.GET);
    try std.testing.expect(std.mem.startsWith(u8, head.raw_head, "HTTP/1.1 404 Not Found\r\n"));

    // deinit zeroes internal buffers so sensitive request/response bytes do not linger.
    client.deinit();
    for (client.resp_head_buf[0..32]) |b| try std.testing.expectEqual(@as(u8, 0), b);
    for (client.req_buf[0..32]) |b| try std.testing.expectEqual(@as(u8, 0), b);
}

test "h2c accepts the generated fields beyond both downstream limits" {
    if (comptime !build_options.enable_h2) return;
    const t = std.testing;
    const Origin = struct {
        small: usize = 0,
        last: ?[]const u8 = null,
        via: bool = false,
        complete: bool = false,

        fn onHeader(_: ?*c.nghttp2_session, _: [*c]const c.nghttp2_frame, name: [*c]const u8, namelen: usize, value: [*c]const u8, valuelen: usize, _: u8, ctx: ?*anyopaque) callconv(.c) c_int {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            const key = name[0..namelen];
            const val = value[0..valuelen];
            if (std.mem.eql(u8, key, "x-small") and std.mem.eql(u8, val, "ok")) self.small += 1;
            if (std.mem.eql(u8, key, "via")) self.via = std.mem.eql(u8, val, "1.1 sluice");
            if (std.mem.eql(u8, key, "x-last")) {
                if (self.last == null or !std.mem.eql(u8, val, self.last.?)) return c.NGHTTP2_ERR_CALLBACK_FAILURE;
                self.last = null;
            }
            return 0;
        }

        fn onFrame(_: ?*c.nghttp2_session, frame: [*c]const c.nghttp2_frame, ctx: ?*anyopaque) callconv(.c) c_int {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (frame.*.hd.type == c.NGHTTP2_HEADERS and frame.*.hd.stream_id == 1) self.complete = true;
            return 0;
        }
    };
    var callbacks: ?*c.nghttp2_session_callbacks = null;
    try t.expectEqual(0, c.nghttp2_session_callbacks_new(&callbacks));
    defer c.nghttp2_session_callbacks_del(callbacks);
    c.nghttp2_session_callbacks_set_on_header_callback(callbacks, Origin.onHeader);
    c.nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, Origin.onFrame);
    for ([_]usize{ 58, 64 }) |fields| {
        var request: [wire.header_bytes_max]u8 = undefined;
        var w = std.Io.Writer.fixed(&request);
        try w.writeAll("GET /signed?key=ok HTTP/1.1\r\nHost: example.test\r\n");
        for (2..fields) |_| try w.writeAll("X-Small: ok\r\n");
        try w.writeAll("X-Last: ");
        const pad: [wire.header_bytes_max]u8 = @splat('v');
        if (fields == 64) try w.writeAll(pad[0 .. request.len - w.buffered().len - 4]);
        try w.writeAll("\r\n\r\n");
        const head = try wire.parseHttp1Head(w.buffered());
        try t.expectEqual(fields, head.header_count);
        var buf: [req_buf_cap]u8 = undefined;
        const route = http.proxy.ProxyRoute{};
        const forwarded = try http.proxy.formatValidatedHead(&head, &route, "127.0.0.1", &buf, true, .{ .buffered = .{ .body_len = 0 } });
        if (fields == 64) try t.expect(forwarded.len > wire.header_bytes_max);
        const generated = try wire.framing.parseHttp1HeadWithLimits(forwarded, req_buf_cap, forwarded_fields_max);
        try t.expectEqual(fields + 7, generated.header_count);
        try t.expectEqualStrings("1.1 sluice", generated.getHeader("Via").?);
        try t.expectEqualStrings(head.getHeader("X-Last").?, generated.getHeader("X-Last").?);
        var client: H2cClient = .{};
        try client.initSession();
        defer client.deinit();
        try client.submitRequest(forwarded, false, false);
        try t.expectEqual(1, client.stream_id);
        var origin = Origin{ .last = head.getHeader("X-Last").? };
        var server: ?*c.nghttp2_session = null;
        try t.expectEqual(0, c.nghttp2_session_server_new(&server, callbacks, &origin));
        defer c.nghttp2_session_del(server);
        while (true) {
            try client.drainTx();
            const bytes = client.txPending();
            if (bytes.len == 0) break;
            try t.expectEqual(@as(isize, @intCast(bytes.len)), c.nghttp2_session_mem_recv2(server, bytes.ptr, bytes.len));
            client.advanceTx(bytes.len);
        }
        try t.expect(origin.complete and origin.via and origin.last == null);
        try t.expectEqual(fields - 2, origin.small);
        const oversized: [req_buf_cap + 1]u8 = @splat('x');
        try t.expectError(error.RequestTooLarge, client.submitRequest(&oversized, false, false));
    }
}
