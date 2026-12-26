//! Cleartext HTTP/2 prior-knowledge (h2c) upstream client session
//! with explicit flow-control backpressure and HTTP/2 trailer capture
//! for gRPC and HTTP/2 origin backends.
const std = @import("std");
const builtin = @import("builtin");
const http = @import("http_server");
const wire = @import("http_wire");

const h2 = wire.h2_session;

pub const rx_data_cap: usize = 16384;
pub const tx_buf_cap: usize = 32768;
pub const req_buf_cap: usize = @import("origin_storage.zig").request_max;
// The formatter may add Host, framing and seven forwarding/connection fields.
// These limits apply only to its already-admitted output.
const forwarded_fields_max = wire.headers_max + 2 + 7;
pub const trailers_buf_cap: usize = 2048;
pub const trailers_max_count: usize = 64;
pub const trailer_name_max: usize = 64;

pub const H2cResponseHead = struct {
    status: u16,
    raw_head: []const u8,
    content_length: ?u64,
    chunked: bool,
    bodyless: bool,
};

const session_allocator = if (builtin.single_threaded) std.heap.page_allocator else std.heap.smp_allocator;

pub const H2cClient = struct {
    sess: ?*h2.Session = null,
    stream_id: h2.StreamId = 0,
    session_closed: bool = false,
    stream_closed: bool = false,
    stream_rst_code: h2.ErrorCode = .no_error,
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

    const Self = @This();

    pub fn deinit(self: *Self) void {
        if (self.sess) |s| {
            s.release();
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
        self.stream_rst_code = .no_error;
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
    }

    pub fn resetStream(self: *Self) void {
        // Octets nobody will read any more still count against the connection.
        if (self.sess) |sess| sess.consumeConnection(self.rx_data_len - self.rx_data_off) catch {
            self.session_closed = true;
        };
        std.crypto.secureZero(u8, &self.req_buf);
        std.crypto.secureZero(u8, &self.rx_data);
        std.crypto.secureZero(u8, &self.resp_head_buf);
        std.crypto.secureZero(u8, &self.resp_hdr_lines);
        std.crypto.secureZero(u8, &self.trailers_buf);
        self.stream_id = 0;
        self.stream_closed = false;
        self.stream_rst_code = .no_error;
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
    }

    pub fn initSession(self: *Self) !void {
        self.deinit();
        self.sess = try .create(session_allocator, .client, .{
            .settings = &.{
                .{ .id = .enable_push, .value = 0 },
                .{ .id = .initial_window_size, .value = rx_data_cap },
            },
            .streams_max = 1,
            .auto_credit = false,
            .drop_invalid_fields = true,
            // `resp_hdr_lines` is the limit on response fields. These only
            // bound the work before it is reached.
            .field_bytes_max = wire.header_bytes_max + 256,
            .header_list_max = 8 * wire.header_bytes_max,
            .fields_max = wire.header_bytes_max / 4,
        });
        errdefer self.deinit();
        try self.drainTx();
    }

    /// Time for the session's limits, which last as long as the connection.
    pub fn setTime(self: *Self, now_ns: i64) void {
        if (self.sess) |sess| sess.now_ns = now_ns;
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

        var fields: [forwarded_fields_max + 5]h2.Field = undefined;
        var lower_names: [req_buf_cap]u8 = undefined;
        var nv_count: usize = 0;

        fields[nv_count] = .{ .name = ":method", .value = method_str };
        nv_count += 1;
        fields[nv_count] = .{ .name = ":scheme", .value = "http" };
        nv_count += 1;
        fields[nv_count] = .{ .name = ":authority", .value = authority };
        nv_count += 1;
        fields[nv_count] = .{ .name = ":path", .value = path_str };
        nv_count += 1;
        fields[nv_count] = .{ .name = "te", .value = "trailers" };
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
            if (h.name.len > lower_names.len - lower_idx or nv_count >= fields.len) return error.InvalidRequest;
            const name = lower_names[lower_idx..][0..h.name.len];
            for (h.name, name) |ch, *dst| dst.* = std.ascii.toLower(ch);
            fields[nv_count] = .{ .name = name, .value = h.value };
            nv_count += 1;
            lower_idx += name.len;
        }

        const initial_body = if (head.body_offset <= raw_forwarded.len) raw_forwarded[head.body_offset..] else "";
        const has_body = req_body_streaming or initial_body.len > 0;
        if (initial_body.len > self.req_buf.len) return error.RequestTooLarge;
        if (initial_body.len > 0) {
            @memcpy(self.req_buf[0..initial_body.len], initial_body);
            self.req_off = 0;
            self.req_len = initial_body.len;
        }
        self.req_eof = !req_body_streaming;

        const id = sess.request(fields[0..nv_count], .{ .body = if (has_body) .source else .none }) catch return error.H2SubmitFailed;
        self.stream_id = id;
        try self.drainTx();
    }

    pub fn drainTx(self: *Self) !void {
        const sess = self.sess orelse return;
        self.compactTx();
        while (self.tx_len < self.tx_buf.len) {
            const bytes = sess.output(self) catch return self.endSession() catch error.H2ProtocolError;
            if (bytes.len == 0) break;
            const len = @min(bytes.len, self.tx_buf.len - self.tx_len);
            @memcpy(self.tx_buf[self.tx_len..][0..len], bytes[0..len]);
            self.tx_len += len;
            sess.sent(len);
            while (sess.takeEvent()) |event| try self.onEvent(event);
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
        var input = bytes;
        while (sess.receive(&input) catch return self.endSession()) |event| try self.onEvent(event);
        if (sess.hasFailed()) try self.endSession();
        try self.drainTx();
    }

    /// The connection is of no more use. A response that was complete before
    /// it broke still is.
    fn endSession(self: *Self) error{InvalidResponse}!void {
        self.session_closed = true;
        if (!self.resp_end_stream or self.resp_head_err) return error.InvalidResponse;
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
        if (self.req_len > self.req_off or self.req_eof) {
            if (self.sess) |sess| sess.resumeBody(self.stream_id);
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
            sess.consume(self.stream_id, n) catch {
                self.session_closed = true;
            };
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
        if (!self.stream_closed or !self.req_eof or !self.resp_end_stream or self.stream_rst_code != .no_error) return false;
        return sess.acceptsRequests();
    }

    pub fn cancelStream(self: *Self) void {
        self.req_eof = true;
        if (self.sess) |sess| {
            if (self.stream_id > 0 and !self.stream_closed) {
                sess.reset(self.stream_id, .cancel) catch {};
                self.drainTx() catch {};
            }
        }
    }

    pub fn takeContinuePending(self: *Self) bool {
        if (!self.continue_pending) return false;
        self.continue_pending = false;
        return true;
    }

    /// Provides request body octets to the session.
    pub fn read(self: *Self, stream_id: h2.StreamId, out: []u8) h2.Read {
        if (stream_id != self.stream_id) return .failed;
        const avail = self.req_len - self.req_off;
        if (avail == 0 and !self.req_eof) return .blocked;
        const n = @min(avail, out.len);
        @memcpy(out[0..n], self.req_buf[self.req_off..][0..n]);
        self.req_off += n;
        if (n < avail) return .{ .data = .{ .len = n, .end = .more } };
        self.req_off = 0;
        self.req_len = 0;
        return .{ .data = .{ .len = n, .end = if (self.req_eof) .stream else .more } };
    }

    /// Records a session event. After an error the response is unusable, and
    /// so is the connection.
    fn onEvent(self: *Self, event: h2.Event) error{InvalidResponse}!void {
        self.record(event) catch |err| {
            self.resp_head_err = true;
            self.session_closed = true;
            return err;
        };
    }

    fn record(self: *Self, event: h2.Event) error{InvalidResponse}!void {
        switch (event) {
            .head => |head| if (head.stream == self.stream_id) self.beginHead(),
            .field => |field| if (field.stream == self.stream_id) try self.recordField(field.name, field.value),
            .head_end => |head| if (head.stream == self.stream_id) {
                try self.endHead();
                if (head.end_stream) self.resp_end_stream = true;
            },
            .data => |data| if (data.stream == self.stream_id) try self.recordData(data.bytes),
            .data_end => |end| if (end.stream == self.stream_id) {
                self.resp_end_stream = true;
            },
            .closed => |closed| if (closed.stream == self.stream_id) {
                self.stream_closed = true;
                self.stream_rst_code = closed.code;
                // The session found a field section over its limits. Another
                // attempt would get the same one.
                if (!closed.by_peer and closed.code == .enhance_your_calm) return error.InvalidResponse;
            },
            // `canReuse` asks the session about GOAWAY.
            .goaway, .reset, .end_sent, .settings_acknowledged => {},
        }
    }

    fn beginHead(self: *Self) void {
        if (self.resp_headers_done) {
            self.receiving_trailers = true;
        } else {
            self.saw_status_in_block = false;
            self.in_interim_headers = false;
            self.interim_status = 0;
            self.resp_hdr_lines_len = 0;
            self.resp_content_length = null;
        }
    }

    fn recordField(self: *Self, k: []const u8, v: []const u8) error{InvalidResponse}!void {
        if (self.receiving_trailers) {
            if (k.len == 0 or k[0] == ':') return;
            if (k.len > trailer_name_max or self.trailers_count >= trailers_max_count) return error.InvalidResponse;
            if (!http.isCleanHeaderToken(k) or !http.isCleanHeaderValue(v)) return error.InvalidResponse;
            const need = k.len + 2 + v.len + 2;
            if (self.trailers_len + need > self.trailers_buf.len) return error.InvalidResponse;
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
            return;
        }

        if (std.mem.eql(u8, k, ":status")) {
            if (self.saw_status_in_block) return error.InvalidResponse;
            self.saw_status_in_block = true;
            const status = std.fmt.parseInt(u16, v, 10) catch return error.InvalidResponse;
            if (status < 100 or status > 599) return error.InvalidResponse;
            if (status < 200) {
                if (status == 101 or self.interim_count >= 8) return error.InvalidResponse;
                self.interim_count += 1;
                self.in_interim_headers = true;
                self.interim_status = status;
                return;
            }
            self.resp_status = status;
            return;
        }

        if (self.in_interim_headers) return;
        if (k.len == 0 or k[0] == ':') return error.InvalidResponse;
        if (!http.isCleanHeaderToken(k) or !http.isCleanHeaderValue(v)) return error.InvalidResponse;
        if (std.ascii.eqlIgnoreCase(k, "content-length")) {
            const parsed_cl = std.fmt.parseInt(u64, std.mem.trim(u8, v, " \t"), 10) catch return error.InvalidResponse;
            if (self.resp_content_length) |prev| {
                if (prev != parsed_cl) return error.InvalidResponse;
            } else {
                self.resp_content_length = parsed_cl;
            }
        }
        const need = k.len + 2 + v.len + 2;
        if (self.resp_hdr_lines_len + need > self.resp_hdr_lines.len) return error.InvalidResponse;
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
    }

    fn endHead(self: *Self) error{InvalidResponse}!void {
        if (self.receiving_trailers) return;
        if (self.in_interim_headers) {
            self.in_interim_headers = false;
            if (self.interim_status == 100) self.continue_pending = true;
            self.interim_status = 0;
            return;
        }
        if (!self.saw_status_in_block or self.resp_status < 200) return error.InvalidResponse;
        self.resp_head_len = (std.fmt.bufPrint(&self.resp_head_buf, "HTTP/1.1 {d} {s}\r\n{s}\r\n", .{
            self.resp_status,
            reasonPhrase(self.resp_status),
            self.resp_hdr_lines[0..self.resp_hdr_lines_len],
        }) catch return error.InvalidResponse).len;
        self.resp_headers_done = true;
    }

    fn recordData(self: *Self, data: []const u8) error{InvalidResponse}!void {
        if (self.rx_data_off > 0) {
            const rem = self.rx_data_len - self.rx_data_off;
            if (rem > 0) {
                std.mem.copyForwards(u8, self.rx_data[0..rem], self.rx_data[self.rx_data_off..self.rx_data_len]);
            }
            self.rx_data_off = 0;
            self.rx_data_len = rem;
        }
        if (data.len > self.rx_data.len - self.rx_data_len) return error.InvalidResponse;
        @memcpy(self.rx_data[self.rx_data_len..][0..data.len], data);
        self.rx_data_len += data.len;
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

fn exchangeForTest(client: *H2cClient, server: anytype) !void {
    for (0..16) |_| {
        try client.drainTx();
        const request = client.txPending();
        try server.receive(request);
        client.advanceTx(request.len);
        const response = try server.output();
        try client.feedRx(response);
        try server.sent(response.len);
        if (request.len == 0 and response.len == 0) break;
    }
}

test "origin_h2c exchanges gRPC DATA + trailers, Trailers-Only, and reuses persistent h2c session" {
    const Origin = struct {
        mode: enum { grpc_trailers, trailers_only } = .grpc_trailers,
        saw_te_trailers: bool = false,
        saw_path: [64]u8 = @splat(0),
        saw_path_len: usize = 0,
        req_body: [64]u8 = @splat(0),
        req_body_len: usize = 0,
        session: ?*h2.Session = null,

        pub fn onField(origin: *@This(), name: []const u8, value: []const u8) !void {
            if (std.mem.eql(u8, name, ":path")) {
                @memcpy(origin.saw_path[0..value.len], value);
                origin.saw_path_len = value.len;
            } else if (std.mem.eql(u8, name, "te") and std.mem.eql(u8, value, "trailers")) {
                origin.saw_te_trailers = true;
            }
        }

        pub fn onData(origin: *@This(), data: []const u8) !void {
            @memcpy(origin.req_body[origin.req_body_len..][0..data.len], data);
            origin.req_body_len += data.len;
        }

        pub fn onRequest(origin: *@This(), session: *h2.Session, id: h2.StreamId) !void {
            origin.session = session;
            const fields = [_]h2.Field{
                .{ .name = ":status", .value = "200" },
                .{ .name = "content-type", .value = "application/grpc" },
                .{ .name = "grpc-status", .value = "12" },
                .{ .name = "grpc-message", .value = "unimplemented" },
            };
            switch (origin.mode) {
                .grpc_trailers => try session.respond(id, fields[0..2], .source),
                .trailers_only => try session.respond(id, &fields, .none),
            }
        }

        pub fn read(origin: *@This(), id: h2.StreamId, out: []u8) h2.Read {
            const body = "\x00\x00\x00\x00\x05hello";
            @memcpy(out[0..body.len], body);
            origin.session.?.sendTrailers(id, &.{
                .{ .name = "grpc-status", .value = "0" },
                .{ .name = "grpc-message", .value = "ok" },
            }) catch return .failed;
            return .{ .data = .{ .len = body.len, .end = .body } };
        }
    };

    var origin: Origin = .{};
    var server: wire.h2_test_peer.TestServer(Origin) = try .init(std.testing.allocator, &origin, .{});
    defer server.deinit();

    var client: H2cClient = .{};
    defer client.deinit();
    try client.initSession();

    // 1. Unary gRPC request with DATA + trailing grpc-status/grpc-message.
    const req1 = "POST /echo.Echo/Say HTTP/1.1\r\nHost: grpc.local:9020\r\nContent-Type: application/grpc\r\nContent-Length: 10\r\n\r\n\x00\x00\x00\x00\x05world";
    try client.submitRequest(req1, false, false);
    try exchangeForTest(&client, &server);

    try std.testing.expect(origin.saw_te_trailers);
    try std.testing.expectEqualStrings("/echo.Echo/Say", origin.saw_path[0..origin.saw_path_len]);
    try std.testing.expectEqualStrings("\x00\x00\x00\x00\x05world", origin.req_body[0..origin.req_body_len]);
    try std.testing.expect(client.resp_headers_done);
    try std.testing.expect(client.resp_end_stream);
    try std.testing.expectEqual(@as(u16, 200), client.resp_status);
    try std.testing.expectEqualStrings("\x00\x00\x00\x00\x05hello", client.rxPending());
    try std.testing.expect(std.mem.indexOf(u8, client.trailers(), "grpc-status: 0\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, client.trailers(), "grpc-message: ok\r\n") != null);
    client.consumeRespBody(client.rxPending().len);
    try std.testing.expect(client.canReuse());

    // 2. Reuse the same h2c session for a Trailers-Only gRPC error response.
    origin.mode = .trailers_only;
    const req2 = "POST /echo.Echo/Unknown HTTP/1.1\r\nHost: grpc.local:9020\r\nContent-Type: application/grpc\r\n\r\n";
    try client.submitRequest(req2, false, false);
    try std.testing.expectEqual(3, client.stream_id);
    try exchangeForTest(&client, &server);

    try std.testing.expect(client.resp_headers_done);
    try std.testing.expect(client.resp_end_stream);
    const head2 = client.responseHead(.POST);
    try std.testing.expect(head2.bodyless);
    try std.testing.expect(std.mem.indexOf(u8, head2.raw_head, "grpc-status: 12\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, head2.raw_head, "grpc-message: unimplemented\r\n") != null);
}

test "response octets that nobody read do not use up a reused connection" {
    const Origin = struct {
        pub fn onRequest(_: *@This(), session: *h2.Session, id: h2.StreamId) !void {
            try session.respond(id, &.{.{ .name = ":status", .value = "200" }}, .source);
        }

        pub fn read(_: *@This(), _: h2.StreamId, out: []u8) h2.Read {
            @memset(out[0..10_000], 'x');
            return .{ .data = .{ .len = 10_000, .end = .stream } };
        }
    };
    var origin: Origin = .{};
    var server: wire.h2_test_peer.TestServer(Origin) = try .init(std.testing.allocator, &origin, .{});
    defer server.deinit();
    var client: H2cClient = .{};
    defer client.deinit();
    try client.initSession();
    for (0..20) |_| {
        try client.submitRequest("GET / HTTP/1.1\r\nHost: origin\r\n\r\n", false, false);
        try exchangeForTest(&client, &server);
        try std.testing.expectEqual(10_000, client.rxPending().len);
        try std.testing.expect(client.canReuse());
    }
}

test "an origin can send no more than the response buffer holds until it is read" {
    const Origin = struct {
        left: usize = 100_000,

        pub fn onRequest(_: *@This(), session: *h2.Session, id: h2.StreamId) !void {
            try session.respond(id, &.{.{ .name = ":status", .value = "200" }}, .source);
        }

        pub fn read(origin: *@This(), _: h2.StreamId, out: []u8) h2.Read {
            const len = @min(origin.left, out.len);
            @memset(out[0..len], 'x');
            origin.left -= len;
            return .{ .data = .{ .len = len, .end = if (origin.left == 0) .stream else .more } };
        }
    };
    var origin: Origin = .{};
    var server: wire.h2_test_peer.TestServer(Origin) = try .init(std.testing.allocator, &origin, .{});
    defer server.deinit();
    var client: H2cClient = .{};
    defer client.deinit();
    try client.initSession();
    try client.submitRequest("GET / HTTP/1.1\r\nHost: origin\r\n\r\n", false, false);
    var received: usize = 0;
    while (!client.resp_end_stream or client.rxPending().len > 0) {
        try exchangeForTest(&client, &server);
        const len = client.rxPending().len;
        try std.testing.expect(len > 0);
        client.consumeRespBody(len);
        received += len;
    }
    try std.testing.expectEqual(100_000, received);
}

test "an origin's PING frames are limited by rate and not by the age of its connection" {
    for ([_]bool{ true, false }) |slow| {
        var client: H2cClient = .{};
        defer client.deinit();
        try client.initSession();
        try client.feedRx("\x00\x00\x00\x04\x00\x00\x00\x00\x00");
        const pings: [100][17]u8 = @splat("\x00\x00\x08\x06\x00\x00\x00\x00\x0012345678".*);
        const result = for (0..150) |second| {
            client.setTime(if (slow) @intCast(second * std.time.ns_per_s) else 0);
            client.advanceTx(client.txPending().len);
            client.feedRx(@ptrCast(&pings)) catch |err| break err;
        } else {};
        if (slow) try result else try std.testing.expectError(error.InvalidResponse, result);
    }
}

/// A client that has sent one request, and SETTINGS from its origin.
fn requestForTest(client: *H2cClient) !void {
    try client.initSession();
    try client.submitRequest("GET / HTTP/1.1\r\nHost: origin\r\n\r\n", false, false);
    client.advanceTx(client.txPending().len);
    try client.feedRx("\x00\x00\x00\x04\x00\x00\x00\x00\x00");
}

test "an invalid field from an origin is dropped and the response delivered" {
    const Case = struct { []const u8, []const u8 };
    for ([_]Case{
        .{ "\x00\x01x\x02a ", "HTTP/1.1 200 OK\r\nz: 1\r\n\r\n" },
        .{ "\x00\x01x\x02a\x01", "HTTP/1.1 200 OK\r\nz: 1\r\n\r\n" },
        .{ "\x00\x01x\x02ab", "HTTP/1.1 200 OK\r\nx: ab\r\nz: 1\r\n\r\n" },
        // Uppercase, and a field of HTTP/1.1.
        .{ "\x00\x01X\x02ab", "" },
        .{ "\x00\x07upgrade\x01x", "" },
    }) |case| {
        errdefer std.debug.print("case: {x}\n", .{case[0]});
        var client: H2cClient = .{};
        defer client.deinit();
        try requestForTest(&client);
        const tail = "\x00\x01z\x011";
        try client.feedRx(&.{ 0, 0, @intCast(1 + case[0].len + tail.len), 1, 5, 0, 0, 0, 1, 0x88 });
        try client.feedRx(case[0]);
        try client.feedRx(tail);
        const delivered = case[1].len > 0;
        try std.testing.expectEqual(delivered, client.resp_headers_done);
        try std.testing.expectEqual(if (delivered) h2.ErrorCode.no_error else .protocol_error, client.stream_rst_code);
        if (delivered) try std.testing.expectEqualStrings(case[1], client.responseHead(.GET).raw_head);
        try std.testing.expectEqual(delivered, client.canReuse());
    }
}

test "an origin's fields over the session's limits fail the response" {
    // Invalid fields are dropped before they count towards our own limits.
    const count = wire.header_bytes_max / 4 + 1;
    const fields: [count][5]u8 = @splat("\x00\x01x\x01\x01".*);
    for ([_]enum { interim, trailers }{ .interim, .trailers }) |kind| {
        var client: H2cClient = .{};
        defer client.deinit();
        try requestForTest(&client);
        const head = "\x00\x00\x01\x01\x04\x00\x00\x00\x01\x88";
        const interim = "\x00\x00\x05\x01\x00\x00\x00\x00\x01\x08\x03103";
        try client.feedRx(if (kind == .trailers) head else interim);
        var rest: []const u8 = @ptrCast(&fields);
        var first = kind == .trailers;
        const result = while (rest.len > 0) {
            const len = @min(rest.len, 16_000);
            const flags: u8 = if (len == rest.len) 4 else 0;
            const header = [9]u8{ 0, @intCast(len >> 8), @truncate(len), if (first) 1 else 9, flags | @intFromBool(first), 0, 0, 0, 1 };
            first = false;
            client.feedRx(&header) catch |err| break err;
            client.feedRx(rest[0..len]) catch |err| break err;
            rest = rest[len..];
        } else {};
        try std.testing.expectError(error.InvalidResponse, result);
        try std.testing.expect(!client.resp_end_stream and client.resp_head_err and !client.canReuse());
    }
}

test "a complete response is used even if its connection breaks in the same read" {
    const head = "\x00\x00\x01\x01\x04\x00\x00\x00\x01\x88";
    const bad_ping = "\x00\x00\x08\x06\x00\x00\x00\x00\x0112345678";
    const flood: [1100][17]u8 = @splat("\x00\x00\x08\x06\x00\x00\x00\x00\x0012345678".*);
    for ([_][]const u8{ bad_ping, @ptrCast(&flood) }) |breaks| for ([_]bool{ true, false }) |complete| {
        var client: H2cClient = .{};
        defer client.deinit();
        try requestForTest(&client);
        var input: [20_000]u8 = undefined;
        const data = if (complete) "\x00\x00\x02\x00\x01\x00\x00\x00\x01ok" else "\x00\x00\x02\x00\x00\x00\x00\x00\x01ok";
        const bytes = try std.fmt.bufPrint(&input, "{s}{s}{s}", .{ head, data, breaks });
        const result = client.feedRx(bytes);
        try std.testing.expect(!client.canReuse());
        if (!complete) {
            try std.testing.expectError(error.InvalidResponse, result);
            continue;
        }
        try result;
        try std.testing.expectEqualStrings("ok", client.rxPending());
        try std.testing.expectEqual(200, client.responseHead(.GET).status);
        // The relay goes on with the connection until it has delivered these.
        client.consumeRespBody(2);
        try client.drainTx();
        try client.feedRx("more");
    };
}

test "an origin connection that is closing is not used again" {
    for ([_]bool{ true, false }) |closing| {
        var client: H2cClient = .{};
        defer client.deinit();
        try requestForTest(&client);
        if (closing) try client.feedRx("\x00\x00\x08\x07\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00");
        try client.feedRx("\x00\x00\x01\x01\x05\x00\x00\x00\x01\x88");
        try std.testing.expect(client.resp_headers_done and client.stream_closed);
        try std.testing.expectEqual(!closing, client.canReuse());
    }
}

test "a cancelled request is reset at the origin" {
    var client: H2cClient = .{};
    defer client.deinit();
    try requestForTest(&client);
    client.advanceTx(client.txPending().len);
    client.cancelStream();
    try std.testing.expectEqualStrings("\x00\x00\x04\x03\x00\x00\x00\x00\x01\x00\x00\x00\x08", client.txPending());
    try std.testing.expect(!client.canReuse());
}

test "origin_h2c surfaces 100 Continue, accurate reason phrases, preserves long header names, and zeroes buffers" {
    const Origin = struct {
        saw_long_name: bool = false,

        pub fn onField(origin: *@This(), name: []const u8, value: []const u8) !void {
            const expected: [65]u8 = @splat('x');
            if (std.mem.eql(u8, name, &expected) and std.mem.eql(u8, value, "val")) origin.saw_long_name = true;
        }

        pub fn onRequest(_: *@This(), session: *h2.Session, id: h2.StreamId) !void {
            try session.respondInterim(id, &.{.{ .name = ":status", .value = "100" }});
            try session.respond(id, &.{
                .{ .name = ":status", .value = "404" },
                .{ .name = "content-type", .value = "text/plain" },
            }, .none);
        }

        pub fn read(_: *@This(), _: h2.StreamId, _: []u8) h2.Read {
            return .failed;
        }
    };
    var origin: Origin = .{};
    var server: wire.h2_test_peer.TestServer(Origin) = try .init(std.testing.allocator, &origin, .{});
    defer server.deinit();

    var client: H2cClient = .{};
    try client.initSession();

    // The origin must receive the complete, lowercased 65-byte field name.
    const ok_req = "GET /missing HTTP/1.1\r\nHost: h2c.local\r\nAuthorization: Bearer secret-tok\r\n" ++
        "Xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx: val\r\n\r\n";
    try client.submitRequest(ok_req, false, false);

    try exchangeForTest(&client, &server);

    try std.testing.expect(origin.saw_long_name);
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
    const t = std.testing;
    const Origin = struct {
        small: usize = 0,
        last: ?[]const u8 = null,
        via: bool = false,
        complete: bool = false,

        pub fn onField(self: *@This(), key: []const u8, val: []const u8) !void {
            if (std.mem.eql(u8, key, "x-small") and std.mem.eql(u8, val, "ok")) self.small += 1;
            if (std.mem.eql(u8, key, "via")) self.via = std.mem.eql(u8, val, "1.1 sluice");
            if (std.mem.eql(u8, key, "x-last")) {
                try t.expectEqualStrings(self.last.?, val);
                self.last = null;
            }
        }

        pub fn onRequest(self: *@This(), _: *h2.Session, id: h2.StreamId) !void {
            if (id == 1) self.complete = true;
        }

        pub fn read(_: *@This(), _: h2.StreamId, _: []u8) h2.Read {
            return .failed;
        }
    };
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
        var server: wire.h2_test_peer.TestServer(Origin) = try .init(t.allocator, &origin, .{});
        defer server.deinit();
        while (true) {
            try client.drainTx();
            const bytes = client.txPending();
            if (bytes.len == 0) break;
            try server.receive(bytes);
            client.advanceTx(bytes.len);
        }
        try t.expect(origin.complete and origin.via and origin.last == null);
        try t.expectEqual(fields - 2, origin.small);
        const oversized: [req_buf_cap + 1]u8 = @splat('x');
        try t.expectError(error.RequestTooLarge, client.submitRequest(&oversized, false, false));
    }
}
