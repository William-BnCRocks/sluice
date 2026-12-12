//! stream_pump_wire: Shared constants, wire types, HTTP/1 response formatting, PROXY v2 address projection, and HTTP/2 stream slot helpers for `StreamPump`.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const build_options = @import("build_options");
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const realtime = @import("realtime");
const tls = @import("tls");
const http_server = @import("root.zig");

pub const c = if (build_options.enable_h2) http_wire.c_cores.c else struct {};

pub const ConnId = u32;
pub const conns_max_cap: u32 = 1024;
pub const events_max_cap: u32 = 2048;
pub const req_buf_bytes: u32 = http_wire.header_bytes_max;
pub const tx_buf_bytes: u32 = 32 * 1024;
pub const ws_payload_bytes_max: u32 = 4096;
/// Largest formatted SSE event, including its trailing blank line.
pub const sse_event_bytes_max: usize = 4096;
pub const h2_streams_max: u32 = 8;
/// Per-connection-lifetime cap on timed-out or peer-reset incomplete HTTP/2 streams before evicting the slot.
pub const h2_stream_timeouts_max: u8 = 2;
pub const h2_method_bytes = http_wire.method_token_bytes_max;
pub const h2_path_bytes = 512;
// A full DNS hostname, optional trailing dot, colon and five-digit port.
pub const h2_authority_bytes = http_server.snapshot.host_bytes_max + 7;
/// Ordinary request fields, kept in arrival order. Leaves room for a browser
/// preflight whose Origin and same-origin Referer each use up to half of what
/// remains after the reserve.
pub const h2_extra_header_bytes = 1536;
pub const h2_extra_header_reserve_bytes = 768;
pub const h2_auth_line_bytes = 512;
pub const h2_body_bytes = 8 * 1024;
pub const h2_body_lookahead_bytes = 1024;
pub const h2_early_windows_max = 8;

/// Until the peer acknowledges SETTINGS it may send the entire default
/// connection window on any combination of streams. Keep each stream's tail
/// in its normal buffer and spill only whole 8 KiB prefixes. With connection
/// credit withheld, at most floor(65535 / 8192) pages can ever be appended.
pub const H2EarlyWindow = struct {
    pub const capacity = 65535;
    const Page = struct {
        stream_id: i32 = 0,
        off: u16 = 0,
        bytes: [h2_body_bytes]u8 = undefined,

        pub fn clear(self: *Page) void {
            std.crypto.secureZero(u8, &self.bytes);
            self.stream_id = 0;
            self.off = 0;
        }
    };

    claimed: bool = false,
    withheld: u16 = 0,
    used: u8 = 0,
    pages: [capacity / h2_body_bytes]Page = undefined,

    pub fn first(self: *H2EarlyWindow, stream_id: i32) ?*Page {
        assert(stream_id > 0);
        for (self.pages[0..self.used]) |*page| {
            if (page.stream_id == stream_id) return page;
        }
        return null;
    }

    pub fn pending(self: *const H2EarlyWindow) bool {
        for (self.pages[0..self.used]) |*page| {
            if (page.stream_id != 0) return true;
        }
        return false;
    }

    pub fn discard(self: *H2EarlyWindow, stream_id: i32) void {
        for (self.pages[0..self.used]) |*page| {
            if (page.stream_id == stream_id) page.clear();
        }
    }

    pub fn release(self: *H2EarlyWindow) void {
        assert(self.claimed);
        for (self.pages[0..self.used]) |*page| {
            if (page.stream_id != 0) page.clear();
        }
        self.used = 0;
        self.withheld = 0;
        self.claimed = false;
    }

    /// The read pump feeds nghttp2 at most one page per call. Move the
    /// oldest complete page out of the stream, keeping its suffix in order.
    pub fn spill(self: *H2EarlyWindow, st: *H2StreamSlot, data: []const u8) bool {
        assert(st.body_off == 0 and st.body_len + data.len > st.body_buf.len);
        if (data.len > h2_body_bytes or self.used == self.pages.len) return false;
        const page = &self.pages[self.used];
        self.used += 1;
        page.stream_id = st.stream_id;
        page.off = 0;
        const prefix = @min(st.body_len, h2_body_bytes);
        const take = h2_body_bytes - prefix;
        @memcpy(page.bytes[0..prefix], st.body_buf[0..prefix]);
        @memcpy(page.bytes[prefix..], data[0..take]);
        st.body_off = prefix;
        st.compactBodyBuf();
        const tail = data[take..];
        @memcpy(st.body_buf[st.body_len..][0..tail.len], tail);
        st.body_len += @intCast(tail.len);
        return true;
    }
};
pub const h2_raw_req_bytes: u32 = h2_method_bytes + h2_path_bytes + h2_authority_bytes +
    h2_extra_header_bytes + h2_auth_line_bytes + h2_body_bytes + "  HTTP/1.1\r\nHost: \r\nContent-Length: 65535\r\n\r\n".len;
pub const h2_resp_buf_bytes: u32 = 4096;
/// HTTP/1 status line and header fields are formatted into this fixed buffer.
pub const h1_resp_head_bytes: u32 = 12 * 1024;

pub const HandshakeResult = enum(u8) {
    ready = 0,
    want_io = 1,
    err = 2,
};

pub const ReadResult = union(enum) {
    bytes: usize,
    want_io,
    eof,
    err,
};

pub const ConnMode = enum(u8) {
    http1 = 0,
    websocket = 1,
    sse = 2,
    http2 = 3,
    tunnel = 4,
};

pub const CloseReason = enum(u8) {
    peer_eof = 0,
    tls_error = 1,
    bad_request = 2,
    payload_too_large = 3,
    idle_timeout = 4,
    response_sent = 5,
    app_closed = 6,
    ws_closed = 7,
    body_stream_error = 8,
    request_timeout = 9,
};

pub const RequestBodyRead = union(enum) {
    bytes: usize,
    would_block,
    eof,
    err,
};

pub const HttpRequestEvent = struct {
    conn_id: ConnId,
    slot_idx: u16,
    stream_id: i32 = 0,
    raw_len: u32,
    now_ns: i64,
    peer_addr: core_io.Address = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 },
    body_streaming: bool = false,
    content_length: ?u64 = null,
};

pub const WsFrameEvent = struct {
    conn_id: ConnId,
    opcode: realtime.WsOpcode,
    fin: bool = true,
    len: u16,
    data: [ws_payload_bytes_max]u8,

    pub fn slice(self: *const WsFrameEvent) []const u8 {
        return self.data[0..self.len];
    }
};

pub const StreamPumpEvent = union(enum) {
    connected: struct { conn_id: ConnId, now_ns: i64 },
    http_request: HttpRequestEvent,
    ws_frame: WsFrameEvent,
    closed: struct { conn_id: ConnId, reason: CloseReason },
};

pub const SliceOwner = struct {
    ctx: *anyopaque,
    releaseFn: *const fn (*anyopaque) void,
};

pub const BodyStreamState = union(enum) {
    none,
    slice: struct {
        data: []const u8,
        off: usize,
        owner: ?SliceOwner = null,
    },
    file_region: struct {
        fd: std.posix.fd_t,
        offset: u64,
        remaining: u64,
    },
    stream: struct {
        ctx: *anyopaque,
        nextFn: *const fn (ctx: *anyopaque, buf: []u8) anyerror!?u32,
        releaseFn: ?*const fn (ctx: *anyopaque) void = null,
    },
    push: struct {
        chunked: bool = false,
        eof: bool = false,
    },

    pub fn clear(self: *BodyStreamState) void {
        const old = self.*;
        self.* = .none;
        switch (old) {
            .slice => |sl| if (sl.owner) |owner| owner.releaseFn(owner.ctx),
            .stream => |st| if (st.releaseFn) |release| release(st.ctx),
            else => {},
        }
    }
};

/// Pure-Zig zero-C-dependency pass-through byte filter for plain TCP / `http://` / `ws://` / SSE.
pub const PassThroughFilter = struct {
    pub const Config = struct {
        idle_timeout_ns: i64 = 5_000_000_000,
        /// Per-phase read deadline in nanoseconds (`0` disables): bounds the handshake phase and each request head/body read phase separately.
        request_timeout_ns: i64 = 30_000_000_000,
        max_body_bytes: u32 = 12 * 1024,
        enable_h2: bool = false,
    };

    pub const Context = struct {
        pub fn init(_: std.Io, _: Config) !Context {
            return .{};
        }
        pub fn deinit(_: *Context) void {}
    };

    pub const ConnState = struct {
        rx_buf: [req_buf_bytes]u8 = @splat(0),
        rx_off: u32 = 0,
        rx_len: u32 = 0,
        tx_buf: [tx_buf_bytes]u8 = @splat(0),
        tx_off: u32 = 0,
        tx_len: u32 = 0,

        pub fn init(_: *Context) !ConnState {
            return .{};
        }

        pub fn deinit(self: *ConnState) void {
            std.crypto.secureZero(u8, &self.rx_buf);
            std.crypto.secureZero(u8, &self.tx_buf);
            self.rx_off = 0;
            self.rx_len = 0;
            self.tx_off = 0;
            self.tx_len = 0;
        }

        pub fn feedRaw(self: *ConnState, raw: []const u8) usize {
            if (self.rx_off == self.rx_len) {
                self.rx_off = 0;
                self.rx_len = 0;
            } else if (self.rx_off > 0) {
                const rem = self.rx_len - self.rx_off;
                std.mem.copyForwards(u8, self.rx_buf[0..rem], self.rx_buf[self.rx_off..self.rx_len]);
                self.rx_off = 0;
                self.rx_len = rem;
            }
            const avail = self.rx_buf.len - self.rx_len;
            const n = @min(avail, raw.len);
            if (n > 0) {
                @memcpy(self.rx_buf[self.rx_len .. self.rx_len + n], raw[0..n]);
                self.rx_len += @intCast(n);
            }
            return n;
        }

        pub fn stepHandshake(_: *ConnState) HandshakeResult {
            return .ready;
        }

        pub fn selectedAlpn(_: *const ConnState) []const u8 {
            return "";
        }

        pub fn readPlain(self: *ConnState, out: []u8) ReadResult {
            if (self.rx_off >= self.rx_len) return .want_io;
            const avail = self.rx_len - self.rx_off;
            const n = @min(avail, out.len);
            @memcpy(out[0..n], self.rx_buf[self.rx_off .. self.rx_off + n]);
            self.rx_off += @intCast(n);
            if (self.rx_off == self.rx_len) {
                self.rx_off = 0;
                self.rx_len = 0;
            }
            return .{ .bytes = n };
        }

        pub fn writePlain(self: *ConnState, plain: []const u8) void {
            _ = self.writePlainPartial(plain) catch {};
        }

        pub fn writePlainPartial(self: *ConnState, plain: []const u8) error{TlsWriteFailed}!usize {
            if (self.tx_off == self.tx_len) {
                self.tx_off = 0;
                self.tx_len = 0;
            } else if (self.tx_off > 0 and self.tx_len + plain.len > self.tx_buf.len) {
                const rem = self.tx_len - self.tx_off;
                std.mem.copyForwards(u8, self.tx_buf[0..rem], self.tx_buf[self.tx_off..self.tx_len]);
                self.tx_off = 0;
                self.tx_len = rem;
            }
            const avail = self.tx_buf.len - self.tx_len;
            const n = @min(avail, plain.len);
            if (n > 0) {
                @memcpy(self.tx_buf[self.tx_len .. self.tx_len + n], plain[0..n]);
                self.tx_len += @intCast(n);
            }
            return n;
        }

        pub fn shutdown(_: *ConnState) void {}

        pub fn drainRaw(self: *ConnState, out: []u8) usize {
            if (self.tx_off >= self.tx_len) return 0;
            const avail = self.tx_len - self.tx_off;
            const n = @min(avail, out.len);
            @memcpy(out[0..n], self.tx_buf[self.tx_off .. self.tx_off + n]);
            self.tx_off += @intCast(n);
            if (self.tx_off == self.tx_len) {
                self.tx_off = 0;
                self.tx_len = 0;
            }
            return n;
        }

        pub fn pendingRawBytes(self: *const ConnState) usize {
            return self.tx_len - self.tx_off;
        }

        pub fn availableFeedBytes(self: *const ConnState) usize {
            return self.rx_buf.len - (self.rx_len - self.rx_off);
        }
    };
};

pub fn statusReason(status: u16) []const u8 {
    return switch (status) {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        412 => "Precondition Failed",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        425 => "Too Early",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        else => "OK",
    };
}

pub fn isBodylessStatus(status: u16) bool {
    return (status >= 100 and status < 200) or status == 204 or status == 304;
}

pub fn forbidsContentLengthHeader(status: u16) bool {
    return (status >= 100 and status < 200) or status == 204;
}

pub fn hasExplicitContentLength(resp: *const http_server.Response) bool {
    for (resp.headerSlice()) |hdr| {
        if (std.ascii.eqlIgnoreCase(hdr.name, "Content-Length")) return true;
    }
    return false;
}

pub fn releaseResponseBodyIfStream(resp: *const http_server.Response) void {
    if (resp.body == .stream) {
        if (resp.body.stream.releaseFn) |rel| rel(resp.body.stream.ctx);
    }
}

pub fn isHeadRequestBytes(raw_req: []const u8) bool {
    return raw_req.len >= 5 and std.mem.eql(u8, raw_req[0..5], "HEAD ");
}

pub fn formatResponseHead(resp: *const http_server.Response, out_buf: []u8) ![]const u8 {
    assert(resp.header_count <= http_server.response_headers_max);
    var pos: usize = 0;
    const explicit_cl = !forbidsContentLengthHeader(resp.status) and hasExplicitContentLength(resp);

    const head_line = if (forbidsContentLengthHeader(resp.status))
        std.fmt.bufPrint(
            out_buf[pos..],
            "HTTP/1.1 {d} {s}\r\nConnection: close\r\n",
            .{ resp.status, statusReason(resp.status) },
        ) catch return error.BufferTooSmall
    else if (resp.status == 304) switch (resp.body) {
        .empty, .stream => std.fmt.bufPrint(
            out_buf[pos..],
            "HTTP/1.1 {d} {s}\r\nConnection: close\r\n",
            .{ resp.status, statusReason(resp.status) },
        ) catch return error.BufferTooSmall,
        .slice => |s| if (s.len == 0 or explicit_cl)
            std.fmt.bufPrint(
                out_buf[pos..],
                "HTTP/1.1 {d} {s}\r\nConnection: close\r\n",
                .{ resp.status, statusReason(resp.status) },
            ) catch return error.BufferTooSmall
        else
            std.fmt.bufPrint(
                out_buf[pos..],
                "HTTP/1.1 {d} {s}\r\nContent-Length: {d}\r\nConnection: close\r\n",
                .{ resp.status, statusReason(resp.status), s.len },
            ) catch return error.BufferTooSmall,
        .file_region => |fr| if (fr.len == 0 or explicit_cl)
            std.fmt.bufPrint(
                out_buf[pos..],
                "HTTP/1.1 {d} {s}\r\nConnection: close\r\n",
                .{ resp.status, statusReason(resp.status) },
            ) catch return error.BufferTooSmall
        else
            std.fmt.bufPrint(
                out_buf[pos..],
                "HTTP/1.1 {d} {s}\r\nContent-Length: {d}\r\nConnection: close\r\n",
                .{ resp.status, statusReason(resp.status), fr.len },
            ) catch return error.BufferTooSmall,
    } else switch (resp.body) {
        .empty => std.fmt.bufPrint(
            out_buf[pos..],
            "HTTP/1.1 {d} {s}\r\nContent-Length: 0\r\nConnection: close\r\n",
            .{ resp.status, statusReason(resp.status) },
        ) catch return error.BufferTooSmall,
        .slice => |s| std.fmt.bufPrint(
            out_buf[pos..],
            "HTTP/1.1 {d} {s}\r\nContent-Length: {d}\r\nConnection: close\r\n",
            .{ resp.status, statusReason(resp.status), s.len },
        ) catch return error.BufferTooSmall,
        .file_region => |fr| std.fmt.bufPrint(
            out_buf[pos..],
            "HTTP/1.1 {d} {s}\r\nContent-Length: {d}\r\nConnection: close\r\n",
            .{ resp.status, statusReason(resp.status), fr.len },
        ) catch return error.BufferTooSmall,
        .stream => std.fmt.bufPrint(
            out_buf[pos..],
            "HTTP/1.1 {d} {s}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n",
            .{ resp.status, statusReason(resp.status) },
        ) catch return error.BufferTooSmall,
    };
    pos += head_line.len;

    if (resp.content_type) |ct| {
        if (!http_server.isCleanHeaderValue(ct)) return error.InvalidHeader;
        const line = std.fmt.bufPrint(out_buf[pos..], "Content-Type: {s}\r\n", .{ct}) catch return error.BufferTooSmall;
        pos += line.len;
    }
    if (resp.retry_after_sec) |sec| {
        const line = std.fmt.bufPrint(out_buf[pos..], "Retry-After: {d}\r\n", .{sec}) catch return error.BufferTooSmall;
        pos += line.len;
    }
    for (resp.headerSlice()) |hdr| {
        if (!http_server.isCleanHeaderToken(hdr.name) or !http_server.isCleanHeaderValue(hdr.value)) {
            return error.InvalidHeader;
        }
        if (std.ascii.eqlIgnoreCase(hdr.name, "Transfer-Encoding")) continue;
        if (std.ascii.eqlIgnoreCase(hdr.name, "Content-Length") and resp.status != 304) continue;
        const line = std.fmt.bufPrint(out_buf[pos..], "{s}: {s}\r\n", .{ hdr.name, hdr.value }) catch return error.BufferTooSmall;
        pos += line.len;
    }
    if (pos + 2 > out_buf.len) return error.BufferTooSmall;
    out_buf[pos] = '\r';
    out_buf[pos + 1] = '\n';
    pos += 2;
    return out_buf[0..pos];
}

test "StreamPump formatResponseHead omits Content-Length on 304 and 204 for nonempty representations" {
    var buf: [512]u8 = undefined;
    var r200 = http_server.Response{ .status = 200, .body = .{ .slice = "nonempty static file" } };
    _ = r200.addHeader("ETag", "\"v1-20\"");
    const h200 = try formatResponseHead(&r200, &buf);
    try std.testing.expect(std.mem.indexOf(u8, h200, "Content-Length: 20\r\n") != null);

    var r304 = http_server.Response{ .status = 304 };
    _ = r304.addHeader("ETag", "\"v1-20\"");
    const h304 = try formatResponseHead(&r304, &buf);
    try std.testing.expect(std.mem.startsWith(u8, h304, "HTTP/1.1 304 Not Modified\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, h304, "Content-Length:") == null);
    try std.testing.expect(std.mem.indexOf(u8, h304, "ETag: \"v1-20\"\r\n") != null);

    const r304_empty_slice = http_server.Response{ .status = 304, .body = .{ .slice = "" } };
    const h304_slice = try formatResponseHead(&r304_empty_slice, &buf);
    try std.testing.expect(std.mem.indexOf(u8, h304_slice, "Content-Length:") == null);

    var r304_explicit = http_server.Response{ .status = 304 };
    r304_explicit.headers[0] = .{ .name = "Content-Length", .value = "77" };
    r304_explicit.header_count = 1;
    const h304_explicit = try formatResponseHead(&r304_explicit, &buf);
    try std.testing.expect(std.mem.indexOf(u8, h304_explicit, "Content-Length: 77\r\n") != null);

    // 1xx interim empty responses also omit Content-Length (RFC 9110 §8.6).
    const r103 = http_server.Response{ .status = 103 };
    const h103 = try formatResponseHead(&r103, &buf);
    try std.testing.expect(std.mem.indexOf(u8, h103, "Content-Length:") == null);

    var r204 = http_server.Response{ .status = 204, .body = .{ .slice = "ignored" } };
    r204.headers[0] = .{ .name = "Content-Length", .value = "7" };
    r204.headers[1] = .{ .name = "Transfer-Encoding", .value = "chunked" };
    r204.header_count = 2;
    const h204 = try formatResponseHead(&r204, &buf);
    try std.testing.expect(std.mem.indexOf(u8, h204, "Content-Length:") == null);
    try std.testing.expect(std.mem.indexOf(u8, h204, "Transfer-Encoding:") == null);

    var r405 = http_server.Response{ .status = 405, .body = .{ .slice = "method not allowed" } };
    _ = r405.addHeader("Allow", "GET, POST");
    const h405 = try formatResponseHead(&r405, &buf);
    try std.testing.expect(std.mem.startsWith(u8, h405, "HTTP/1.1 405 Method Not Allowed\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, h405, "Allow: GET, POST\r\n") != null);
}

// The pump exposes an IPv4 peer address. Preserve representable client
// addresses and use the unspecified address for other PROXY sources.
pub fn proxyClientAddress(endpoint: core_io.proxy_v2.Endpoint) core_io.Address {
    return switch (endpoint) {
        .unspec => .{ .ip_v4 = @splat(0), .port = 0 },
        .inet4 => |ep| .{ .ip_v4 = ep.src_ip, .port = ep.src_port },
        .inet6 => |ep| .{
            .ip_v4 = if (std.mem.allEqual(u8, ep.src_ip[0..15], 0) and ep.src_ip[15] == 1)
                .{ 127, 0, 0, 1 }
            else if (std.mem.allEqual(u8, ep.src_ip[0..10], 0) and std.mem.eql(u8, ep.src_ip[10..12], &.{ 0xff, 0xff }))
                ep.src_ip[12..16].*
            else
                @splat(0),
            .port = ep.src_port,
        },
    };
}

pub const AuthorityParts = struct { host: []const u8, port: ?u16 };

pub fn splitAuthority(value: []const u8, default_port: ?u16) ?AuthorityParts {
    // Only a colon outside an IPv6 literal separates the port.
    const start = if (std.mem.startsWith(u8, value, "[")) (std.mem.indexOfScalar(u8, value, ']') orelse return null) + 1 else 0;
    const colon = std.mem.indexOfScalarPos(u8, value, start, ':') orelse
        return .{ .host = value, .port = default_port };
    const digits = value[colon + 1 ..];
    for (digits) |ch| if (!std.ascii.isDigit(ch)) return null;
    return .{ .host = value[0..colon], .port = if (digits.len == 0) default_port else std.fmt.parseInt(u16, digits, 10) catch return null };
}

pub fn sameAuthority(a: []const u8, b: []const u8, default_port: ?u16) bool {
    if (std.ascii.eqlIgnoreCase(a, b)) return true;
    const left = splitAuthority(a, default_port) orelse return false;
    const right = splitAuthority(b, default_port) orelse return false;
    return left.port == right.port and std.ascii.eqlIgnoreCase(left.host, right.host);
}

pub const H2StreamSlot = struct {
    active: bool = false,
    headers_done: bool = false,
    request_ready: bool = false,
    request_dispatched: bool = false,
    response_submitted: bool = false,
    resp_end_stream_sent: bool = false,
    expect_continue: bool = false,
    local_buffered_only: bool = false,
    rst_submitted: bool = false,
    started_ns: i64 = 0,
    ready_now_ns: i64 = 0,
    stream_id: i32 = 0,
    method: [h2_method_bytes]u8 = @splat(0),
    method_len: u8 = 0,
    path: [h2_path_bytes]u8 = @splat(0),
    path_len: u16 = 0,
    target_too_long: bool = false,
    default_port: ?u16 = null,
    saw_authority: bool = false,
    saw_host: bool = false,
    authority: [h2_authority_bytes]u8 = @splat(0),
    authority_len: u16 = 0,
    extra_hdrs: [h2_extra_header_bytes]u8 = @splat(0),
    extra_hdrs_len: u16 = 0,
    authorization: [h2_auth_line_bytes - "authorization: \r\n".len]u8 = undefined,
    authorization_len: ?u16 = null,
    content_length_hdr: ?u64 = null,
    framing_error: bool = false,
    body_overflow: bool = false,
    body_streaming: bool = false,
    body_aborted: bool = false,
    body_eof: bool = false,
    body_err: bool = false,
    body_buf: [h2_body_bytes + h2_body_lookahead_bytes]u8 = @splat(0),
    body_off: u16 = 0,
    body_len: u16 = 0,
    body_received: u64 = 0,
    raw_req_buf: [h2_raw_req_bytes]u8 = @splat(0),
    raw_req_len: u16 = 0,
    resp_buf: [h2_resp_buf_bytes]u8 = @splat(0),
    resp_len: u32 = 0,
    resp_off: u32 = 0,
    body_stream: BodyStreamState = .none,
    trailer_buf: [2048]u8 = @splat(0),
    trailer_len: u16 = 0,
    trailers_submitted: bool = false,

    pub fn reset(self: *H2StreamSlot) void {
        std.crypto.secureZero(u8, &self.body_buf);
        std.crypto.secureZero(u8, &self.raw_req_buf);
        self.active = false;
        self.headers_done = false;
        self.request_ready = false;
        self.request_dispatched = false;
        self.response_submitted = false;
        self.resp_end_stream_sent = false;
        self.expect_continue = false;
        self.local_buffered_only = false;
        self.rst_submitted = false;
        self.started_ns = 0;
        self.ready_now_ns = 0;
        self.stream_id = 0;
        self.method_len = 0;
        self.path_len = 0;
        self.target_too_long = false;
        self.default_port = null;
        self.saw_authority = false;
        self.saw_host = false;
        self.authority_len = 0;
        self.extra_hdrs_len = 0;
        std.crypto.secureZero(u8, &self.authorization);
        self.authorization_len = null;
        self.content_length_hdr = null;
        self.framing_error = false;
        self.body_overflow = false;
        self.body_streaming = false;
        self.body_aborted = false;
        self.body_eof = false;
        self.body_err = false;
        self.body_off = 0;
        self.body_len = 0;
        self.body_received = 0;
        self.raw_req_len = 0;
        self.resp_len = 0;
        self.resp_off = 0;
        std.crypto.secureZero(u8, &self.trailer_buf);
        self.trailer_len = 0;
        self.trailers_submitted = false;
        self.body_stream.clear();
    }

    pub fn recordAuthority(self: *H2StreamSlot, value: []const u8, source: enum { pseudo, host }) void {
        const seen = if (source == .pseudo) &self.saw_authority else &self.saw_host;
        if (seen.* or value.len == 0 or value.len > self.authority.len or
            (self.authority_len != 0 and !sameAuthority(self.authority[0..self.authority_len], value, self.default_port)))
        {
            self.framing_error = true;
            return;
        }
        seen.* = true;
        if (self.authority_len == 0 or source == .pseudo) {
            @memcpy(self.authority[0..value.len], value);
            self.authority_len = @intCast(value.len);
        }
    }

    pub fn buildRawHttp1(self: *H2StreamSlot) u16 {
        const meth = if (self.method_len > 0) self.method[0..self.method_len] else "GET";
        const path = if (self.path_len > 0) self.path[0..self.path_len] else "/";
        const host = if (self.authority_len > 0) self.authority[0..self.authority_len] else "localhost";
        var pos: usize = 0;
        const head = std.fmt.bufPrint(
            self.raw_req_buf[pos..],
            "{s} {s} HTTP/1.1\r\nHost: {s}\r\n",
            .{ meth, path, host },
        ) catch return 0;
        pos += head.len;

        if (self.authorization_len) |len| {
            const auth = std.fmt.bufPrint(self.raw_req_buf[pos..], "authorization: {s}\r\n", .{self.authorization[0..len]}) catch return 0;
            pos += auth.len;
        }
        if (pos + self.extra_hdrs_len > self.raw_req_buf.len) return 0;
        @memcpy(self.raw_req_buf[pos .. pos + self.extra_hdrs_len], self.extra_hdrs[0..self.extra_hdrs_len]);
        pos += self.extra_hdrs_len;
        if (self.body_len > 0 or self.content_length_hdr != null) {
            const cl = std.fmt.bufPrint(self.raw_req_buf[pos..], "Content-Length: {d}\r\n", .{self.body_len}) catch return 0;
            pos += cl.len;
        }
        if (pos + 2 + self.body_len > self.raw_req_buf.len) return 0;
        self.raw_req_buf[pos] = '\r';
        self.raw_req_buf[pos + 1] = '\n';
        pos += 2;
        if (self.body_len > 0) {
            @memcpy(self.raw_req_buf[pos .. pos + self.body_len], self.body_buf[0..self.body_len]);
            pos += self.body_len;
        }
        self.raw_req_len = @intCast(pos);
        return self.raw_req_len;
    }

    pub fn compactBodyBuf(self: *H2StreamSlot) void {
        if (self.body_off == 0) return;
        const rem = self.body_len - self.body_off;
        if (rem > 0) {
            std.mem.copyForwards(u8, self.body_buf[0..rem], self.body_buf[self.body_off..self.body_len]);
        }
        self.body_off = 0;
        self.body_len = rem;
    }

    pub fn acceptsRequestBody(self: *const H2StreamSlot) bool {
        // A duplex response can start while the peer is still uploading.
        return !self.body_aborted and !self.rst_submitted and !self.resp_end_stream_sent and
            (!self.response_submitted or self.body_streaming);
    }

    pub fn buildRawHttp1Head(self: *H2StreamSlot) u16 {
        const meth = if (self.method_len > 0) self.method[0..self.method_len] else "GET";
        const path = if (self.path_len > 0) self.path[0..self.path_len] else "/";
        const host = if (self.authority_len > 0) self.authority[0..self.authority_len] else "localhost";
        var pos: usize = 0;
        const head = std.fmt.bufPrint(
            self.raw_req_buf[pos..],
            "{s} {s} HTTP/1.1\r\nHost: {s}\r\n",
            .{ meth, path, host },
        ) catch return 0;
        pos += head.len;

        if (self.authorization_len) |len| {
            const auth = std.fmt.bufPrint(self.raw_req_buf[pos..], "authorization: {s}\r\n", .{self.authorization[0..len]}) catch return 0;
            pos += auth.len;
        }
        if (pos + self.extra_hdrs_len > self.raw_req_buf.len) return 0;
        @memcpy(self.raw_req_buf[pos .. pos + self.extra_hdrs_len], self.extra_hdrs[0..self.extra_hdrs_len]);
        pos += self.extra_hdrs_len;
        if (self.content_length_hdr) |cl_val| {
            const cl = std.fmt.bufPrint(self.raw_req_buf[pos..], "Content-Length: {d}\r\n", .{cl_val}) catch return 0;
            pos += cl.len;
        } else {
            const te = std.fmt.bufPrint(self.raw_req_buf[pos..], "Transfer-Encoding: chunked\r\n", .{}) catch return 0;
            pos += te.len;
        }
        if (pos + 2 > self.raw_req_buf.len) return 0;
        self.raw_req_buf[pos] = '\r';
        self.raw_req_buf[pos + 1] = '\n';
        pos += 2;
        self.raw_req_len = @intCast(pos);
        return self.raw_req_len;
    }
};

test "HTTP/2 translation preserves a full set of bounded request fields" {
    var st: H2StreamSlot = .{};
    @memset(&st.method, 'M');
    st.method_len = st.method.len;
    @memset(&st.path, 'p');
    st.path[0] = '/';
    st.path_len = st.path.len;
    @memset(&st.authority, 'a');
    st.authority_len = st.authority.len;
    @memset(&st.extra_hdrs, 'v');
    st.extra_hdrs[0..3].* = "x: ".*;
    st.extra_hdrs[st.extra_hdrs.len - 2 ..].* = "\r\n".*;
    st.extra_hdrs_len = st.extra_hdrs.len;
    @memset(&st.authorization, 't');
    st.authorization_len = st.authorization.len;
    @memset(st.body_buf[0..h2_body_bytes], 'b');
    st.body_len = h2_body_bytes;
    const raw = st.raw_req_buf[0..st.buildRawHttp1()];
    // Only the four-digit Content-Length leaves a byte of the five-digit reserve unused.
    try std.testing.expectEqual(h2_raw_req_bytes - 1, raw.len);
    try std.testing.expect(std.mem.indexOf(u8, raw, &st.extra_hdrs) != null);
    try std.testing.expect(std.mem.indexOf(u8, raw, std.fmt.comptimePrint("\r\nContent-Length: {d}\r\n\r\n", .{h2_body_bytes})) != null);
    try std.testing.expect(std.mem.endsWith(u8, raw, st.body_buf[0..h2_body_bytes]));
}

test "HTTP/2 translates Host and authority to one routing field" {
    var st: H2StreamSlot = .{};
    st.recordAuthority("Example.test:443", .host);
    try std.testing.expect(!st.framing_error);
    try std.testing.expectEqualStrings("GET / HTTP/1.1\r\nHost: Example.test:443\r\n\r\n", st.raw_req_buf[0..st.buildRawHttp1()]);
    st.recordAuthority("example.test:443", .pseudo);
    try std.testing.expect(!st.framing_error);
    try std.testing.expectEqualStrings("GET / HTTP/1.1\r\nHost: example.test:443\r\n\r\n", st.raw_req_buf[0..st.buildRawHttp1()]);
    st.reset();
    st.recordAuthority("example.test", .pseudo);
    st.default_port = 443;
    st.recordAuthority("EXAMPLE.test:443", .host);
    try std.testing.expect(!st.framing_error);
    try std.testing.expectEqualStrings("example.test", st.authority[0..st.authority_len]);
    st.reset();
    st.default_port = 80;
    st.recordAuthority("[::1]:80", .pseudo);
    st.recordAuthority("[::1]", .host);
    try std.testing.expect(!st.framing_error);
    st.reset();
    st.default_port = 443;
    st.recordAuthority("example.test", .pseudo);
    st.recordAuthority("example.test:444", .host);
    try std.testing.expect(st.framing_error);
    st.reset();
    st.recordAuthority("example.test", .pseudo);
    st.recordAuthority("other.test", .host);
    try std.testing.expect(st.framing_error);
    st.reset();
    const too_long: [h2_authority_bytes + 1]u8 = @splat('a');
    st.recordAuthority(&too_long, .host);
    try std.testing.expect(st.framing_error);
}

pub fn makeNv(name: []const u8, value: []const u8) c.nghttp2_nv {
    return .{
        .name = @constCast(name.ptr),
        .value = @constCast(value.ptr),
        .namelen = name.len,
        .valuelen = value.len,
        .flags = c.NGHTTP2_NV_FLAG_NONE,
    };
}

pub const h2_trailers_max: usize = 64;
pub const h2_trailer_name_max: usize = 64;

pub fn isForbiddenTrailer(name: []const u8) bool {
    const forbidden = [_][]const u8{
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "te",
        "host",
        "content-length",
        "authorization",
    };
    for (forbidden) |f| {
        if (std.ascii.eqlIgnoreCase(name, f)) return true;
    }
    return false;
}

pub fn validateH2Trailers(raw_trailers: []const u8) bool {
    var count: usize = 0;
    var it = std.mem.splitSequence(u8, raw_trailers, "\r\n");
    while (it.next()) |line| {
        if (line.len == 0) continue;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const raw_name = std.mem.trim(u8, line[0..colon], " \t");
        const raw_val = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (raw_name.len == 0 or raw_name[0] == ':') continue;
        if (raw_name.len > h2_trailer_name_max) return false;
        if (!http_server.isCleanHeaderToken(raw_name) or !http_server.isCleanHeaderValue(raw_val)) continue;
        if (isForbiddenTrailer(raw_name)) continue;
        count += 1;
        if (count > h2_trailers_max) return false;
    }
    return true;
}

fn finishPushEofWithOptionalTrailers(
    session: ?*c.nghttp2_session,
    stream_id: i32,
    st: *H2StreamSlot,
    data_flags: [*c]u32,
) bool {
    st.body_stream = .none;
    if (st.trailer_len > 0 and !st.trailers_submitted and session != null) {
        var nvs: [h2_trailers_max]c.nghttp2_nv = undefined;
        var lower_names: [h2_trailers_max][h2_trailer_name_max]u8 = undefined;
        var nv_count: usize = 0;
        var it = std.mem.splitSequence(u8, st.trailer_buf[0..st.trailer_len], "\r\n");
        while (it.next()) |line| {
            if (line.len == 0) continue;
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            const raw_name = std.mem.trim(u8, line[0..colon], " \t");
            const raw_val = std.mem.trim(u8, line[colon + 1 ..], " \t");
            if (raw_name.len == 0 or raw_name[0] == ':') continue;
            if (raw_name.len > h2_trailer_name_max) {
                return false;
            }
            if (!http_server.isCleanHeaderToken(raw_name) or !http_server.isCleanHeaderValue(raw_val)) continue;
            if (isForbiddenTrailer(raw_name)) continue;
            if (nv_count >= nvs.len) {
                return false;
            }
            for (raw_name, 0..) |ch, ci| {
                lower_names[nv_count][ci] = std.ascii.toLower(ch);
            }
            nvs[nv_count] = makeNv(lower_names[nv_count][0..raw_name.len], raw_val);
            nv_count += 1;
        }
        if (nv_count > 0) {
            st.trailers_submitted = true;
            if (c.nghttp2_submit_trailer(session, stream_id, &nvs, nv_count) == 0) {
                data_flags.* |= c.NGHTTP2_DATA_FLAG_EOF | c.NGHTTP2_DATA_FLAG_NO_END_STREAM;
                return true;
            }
            return false;
        }
    }
    data_flags.* |= c.NGHTTP2_DATA_FLAG_EOF;
    return true;
}

pub fn h2DataReadCb(
    session: ?*c.nghttp2_session,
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
    const st: *H2StreamSlot = @ptrCast(@alignCast(ptr));
    if (!st.active or st.stream_id != stream_id) return c.NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    if (st.resp_off < st.resp_len) {
        const rem: usize = st.resp_len - st.resp_off;
        const n = @min(length, rem);
        if (n > 0) {
            @memcpy(buf[0..n], st.resp_buf[st.resp_off .. st.resp_off + n]);
            st.resp_off += @intCast(n);
        }
        if (st.resp_off >= st.resp_len) {
            switch (st.body_stream) {
                .none => data_flags.* |= c.NGHTTP2_DATA_FLAG_EOF,
                .push => |p| if (p.eof) {
                    if (!finishPushEofWithOptionalTrailers(session, stream_id, st, data_flags)) {
                        return c.NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
                    }
                },
                else => {},
            }
        }
        return @intCast(n);
    }

    switch (st.body_stream) {
        .none => {
            data_flags.* |= c.NGHTTP2_DATA_FLAG_EOF;
            return 0;
        },
        .slice => |*sl| {
            const rem = sl.data.len - sl.off;
            const n = @min(length, rem);
            if (n > 0) {
                @memcpy(buf[0..n], sl.data[sl.off .. sl.off + n]);
                sl.off += n;
            }
            if (sl.off >= sl.data.len) {
                st.body_stream = .none;
                data_flags.* |= c.NGHTTP2_DATA_FLAG_EOF;
            }
            return @intCast(n);
        },
        .file_region => |*fr| {
            if (fr.remaining == 0) {
                st.body_stream.clear();
                data_flags.* |= c.NGHTTP2_DATA_FLAG_EOF;
                return 0;
            }
            if (comptime builtin.os.tag == .windows) {
                st.body_stream.clear();
                return c.NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
            }
            if (fr.offset > std.math.maxInt(i64)) {
                st.body_stream.clear();
                return c.NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
            }
            const want: usize = @intCast(@min(fr.remaining, @min(length, 4096)));
            var r: isize = 0;
            while (true) {
                const rc = std.posix.system.pread(fr.fd, buf[0..want].ptr, want, @intCast(fr.offset));
                r = @bitCast(rc);
                if (r < 0 and std.posix.errno(rc) == .INTR) continue;
                break;
            }
            if (r <= 0) {
                st.body_stream.clear();
                return c.NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
            }
            const got: usize = @intCast(r);
            fr.offset += got;
            fr.remaining -= got;
            if (fr.remaining == 0) {
                st.body_stream.clear();
                data_flags.* |= c.NGHTTP2_DATA_FLAG_EOF;
            }
            return @intCast(got);
        },
        .stream => |bs| {
            const want = @min(length, 4096);
            const maybe_n = bs.nextFn(bs.ctx, buf[0..want]) catch {
                st.body_stream.clear();
                return c.NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
            };
            if (maybe_n) |n_u32| {
                const n: usize = @intCast(n_u32);
                if (n > want) {
                    st.body_stream.clear();
                    return c.NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
                }
                if (n > 0) return @intCast(n);
            }
            st.body_stream.clear();
            data_flags.* |= c.NGHTTP2_DATA_FLAG_EOF;
            return 0;
        },
        .push => |p| {
            if (p.eof) {
                if (!finishPushEofWithOptionalTrailers(session, stream_id, st, data_flags)) {
                    return c.NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
                }
                return 0;
            }
            return c.NGHTTP2_ERR_DEFERRED;
        },
    }
}

/// Rewrites an HTTP/1.1 request header block after in-place chunked decoding so
/// `Transfer-Encoding` is replaced with an authoritative `Content-Length: <body_len>`.
pub fn normalizeDechunkedRequest(
    buf: []u8,
    body_off: usize,
    decoded_body: []const u8,
) ?u32 {
    if (body_off < 4 or body_off > http_wire.header_bytes_max) return null;
    const raw_head = buf[0 .. body_off - 4];
    var head_tmp: [http_wire.header_bytes_max]u8 = undefined;
    var pos: usize = 0;

    var lines = std.mem.splitSequence(u8, raw_head, "\r\n");
    const req_line = lines.next() orelse return null;
    if (pos + req_line.len + 2 > head_tmp.len) return null;
    @memcpy(head_tmp[pos .. pos + req_line.len], req_line);
    pos += req_line.len;
    @memcpy(head_tmp[pos .. pos + 2], "\r\n");
    pos += 2;

    while (lines.next()) |line| {
        if (line.len == 0) continue;
        if (std.mem.indexOfScalar(u8, line, ':')) |colon| {
            const hname = std.mem.trim(u8, line[0..colon], " \t");
            if (std.ascii.eqlIgnoreCase(hname, "transfer-encoding") or
                std.ascii.eqlIgnoreCase(hname, "content-length"))
            {
                continue;
            }
        }
        if (pos + line.len + 2 > head_tmp.len) return null;
        @memcpy(head_tmp[pos .. pos + line.len], line);
        pos += line.len;
        @memcpy(head_tmp[pos .. pos + 2], "\r\n");
        pos += 2;
    }

    const cl_line = std.fmt.bufPrint(
        head_tmp[pos..],
        "Content-Length: {d}\r\n\r\n",
        .{decoded_body.len},
    ) catch return null;
    pos += cl_line.len;

    if (pos + decoded_body.len > buf.len) return null;
    std.mem.copyForwards(u8, buf[0..pos], head_tmp[0..pos]);
    std.mem.copyForwards(u8, buf[pos .. pos + decoded_body.len], decoded_body);
    return @intCast(pos + decoded_body.len);
}

/// Incremental HTTP/1 header-block terminator (`\r\n\r\n`) scanner.
/// Inspects each newly arrived byte in `0..http_wire.header_bytes_max` at most once
/// so `StreamPump` avoids O(N^2) rescans across fragmented reads.
pub const Http1HeadScanner = struct {
    pub const Status = enum(u8) {
        incomplete = 0,
        ready = 1,
        too_large = 2,
    };

    /// Byte offset up to which the request buffer has already been scanned.
    scan_off: u32 = 0,
    /// Matched prefix length of `\r\n\r\n` (`0..=3`).
    crlf_state: u2 = 0,
    /// True once `\r\n\r\n` was matched within `0..http_wire.header_bytes_max`.
    found: bool = false,
    /// Total bytes inspected across `advance` calls since the last `reset`.
    bytes_scanned: u64 = 0,

    pub fn reset(self: *Http1HeadScanner) void {
        self.* = .{};
    }

    /// Advances the scanner over monotonically growing prefixes of the same request buffer until `reset`.
    pub fn advance(self: *Http1HeadScanner, buf: []const u8) Status {
        if (self.found) return .ready;
        assert(buf.len >= self.scan_off);
        const limit: usize = @min(buf.len, http_wire.header_bytes_max);
        var i: usize = self.scan_off;
        while (i < limit) : (i += 1) {
            const b = buf[i];
            self.bytes_scanned += 1;
            switch (self.crlf_state) {
                0 => self.crlf_state = if (b == '\r') 1 else 0,
                1 => self.crlf_state = if (b == '\n') 2 else if (b == '\r') 1 else 0,
                2 => self.crlf_state = if (b == '\r') 3 else 0,
                3 => {
                    if (b == '\n') {
                        self.found = true;
                        self.scan_off = @intCast(i + 1);
                        return .ready;
                    }
                    self.crlf_state = if (b == '\r') 1 else 0;
                },
            }
        }
        self.scan_off = @intCast(i);
        if (buf.len >= http_wire.header_bytes_max) return .too_large;
        return .incomplete;
    }
};
