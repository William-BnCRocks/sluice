//! stream_pump: Single-threaded, pull-based, transport-agnostic event pump (`StreamPump`) supporting `SimNet` replay and live non-blocking `poll()`.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const build_options = @import("build_options");
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const realtime = @import("realtime");
const tls = @import("tls");
const http_server = @import("root.zig");

const c = if (build_options.enable_h2) http_wire.c_cores.c else struct {};

pub const ConnId = u32;
pub const conns_max_cap: u32 = 256;
pub const events_max_cap: u32 = 512;
pub const req_buf_bytes: u32 = http_wire.header_bytes_max;
pub const tx_buf_bytes: u32 = 32 * 1024;
pub const ws_payload_bytes_max: u32 = 4096;
pub const h2_streams_max: u32 = 8;
const h2_method_bytes = 16;
const h2_path_bytes = 256;
// A full DNS hostname, optional trailing dot, colon and five-digit port.
const h2_authority_bytes = http_server.snapshot.host_bytes_max + 7;
const h2_extra_header_bytes = 512;
const h2_auth_line_bytes = 512;
const h2_body_bytes = 1024;
pub const h2_raw_req_bytes: u32 = h2_method_bytes + h2_path_bytes + h2_authority_bytes +
    h2_extra_header_bytes + h2_auth_line_bytes + h2_body_bytes + "  HTTP/1.1\r\nHost: \r\nContent-Length: 65535\r\n\r\n".len;
pub const h2_resp_buf_bytes: u32 = 4096;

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
};

pub const HttpRequestEvent = struct {
    conn_id: ConnId,
    slot_idx: u16,
    stream_id: i32 = 0,
    raw_len: u32,
    now_ns: i64,
    peer_addr: core_io.Address = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 },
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

const SliceOwner = struct {
    ctx: *anyopaque,
    releaseFn: *const fn (*anyopaque) void,
};

const BodyStreamState = union(enum) {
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

    fn clear(self: *BodyStreamState) void {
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
    };
};

fn statusReason(status: u16) []const u8 {
    return switch (status) {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        412 => "Precondition Failed",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        425 => "Too Early",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        else => "OK",
    };
}

fn isBodylessStatus(status: u16) bool {
    return (status >= 100 and status < 200) or status == 204 or status == 304;
}

fn forbidsContentLengthHeader(status: u16) bool {
    return (status >= 100 and status < 200) or status == 204;
}

fn hasExplicitContentLength(resp: *const http_server.Response) bool {
    for (resp.headerSlice()) |hdr| {
        if (std.ascii.eqlIgnoreCase(hdr.name, "Content-Length")) return true;
    }
    return false;
}

fn releaseResponseBodyIfStream(resp: *const http_server.Response) void {
    if (resp.body == .stream) {
        if (resp.body.stream.releaseFn) |rel| rel(resp.body.stream.ctx);
    }
}

fn isHeadRequestBytes(raw_req: []const u8) bool {
    return raw_req.len >= 5 and std.mem.eql(u8, raw_req[0..5], "HEAD ");
}

fn formatResponseHead(resp: *const http_server.Response, out_buf: []u8) ![]const u8 {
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
}

// The pump exposes an IPv4 peer address. Preserve representable client
// addresses and use the unspecified address for other PROXY sources.
fn proxyClientAddress(endpoint: core_io.proxy_v2.Endpoint) core_io.Address {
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

const AuthorityParts = struct { host: []const u8, port: ?u16 };

fn splitAuthority(value: []const u8, default_port: ?u16) ?AuthorityParts {
    // Only a colon outside an IPv6 literal separates the port.
    const start = if (std.mem.startsWith(u8, value, "[")) (std.mem.indexOfScalar(u8, value, ']') orelse return null) + 1 else 0;
    const colon = std.mem.indexOfScalarPos(u8, value, start, ':') orelse
        return .{ .host = value, .port = default_port };
    const digits = value[colon + 1 ..];
    for (digits) |ch| if (!std.ascii.isDigit(ch)) return null;
    return .{ .host = value[0..colon], .port = if (digits.len == 0) default_port else std.fmt.parseInt(u16, digits, 10) catch return null };
}

fn sameAuthority(a: []const u8, b: []const u8, default_port: ?u16) bool {
    if (std.ascii.eqlIgnoreCase(a, b)) return true;
    const left = splitAuthority(a, default_port) orelse return false;
    const right = splitAuthority(b, default_port) orelse return false;
    return left.port == right.port and std.ascii.eqlIgnoreCase(left.host, right.host);
}

const H2StreamSlot = struct {
    active: bool = false,
    request_ready: bool = false,
    request_dispatched: bool = false,
    ready_now_ns: i64 = 0,
    stream_id: i32 = 0,
    method: [h2_method_bytes]u8 = @splat(0),
    method_len: u8 = 0,
    path: [h2_path_bytes]u8 = @splat(0),
    path_len: u16 = 0,
    default_port: ?u16 = null,
    saw_authority: bool = false,
    saw_host: bool = false,
    authority: [h2_authority_bytes]u8 = @splat(0),
    authority_len: u16 = 0,
    extra_hdrs: [h2_extra_header_bytes]u8 = @splat(0),
    extra_hdrs_len: u16 = 0,
    authorization: [h2_auth_line_bytes - "authorization: \r\n".len]u8 = undefined,
    authorization_len: ?u16 = null,
    content_length_hdr: ?u32 = null,
    framing_error: bool = false,
    body_overflow: bool = false,
    body_buf: [h2_body_bytes]u8 = @splat(0),
    body_len: u16 = 0,
    raw_req_buf: [h2_raw_req_bytes]u8 = @splat(0),
    raw_req_len: u16 = 0,
    resp_buf: [h2_resp_buf_bytes]u8 = @splat(0),
    resp_len: u32 = 0,
    resp_off: u32 = 0,
    body_stream: BodyStreamState = .none,

    fn reset(self: *H2StreamSlot) void {
        std.crypto.secureZero(u8, &self.body_buf);
        std.crypto.secureZero(u8, &self.raw_req_buf);
        self.active = false;
        self.request_ready = false;
        self.request_dispatched = false;
        self.ready_now_ns = 0;
        self.stream_id = 0;
        self.method_len = 0;
        self.path_len = 0;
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
        self.body_len = 0;
        self.raw_req_len = 0;
        self.resp_len = 0;
        self.resp_off = 0;
        self.body_stream.clear();
    }

    fn recordAuthority(self: *H2StreamSlot, value: []const u8, source: enum { pseudo, host }) void {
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

    fn buildRawHttp1(self: *H2StreamSlot) u16 {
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
};

test "PROXY client address projection distinguishes loopback, mapped, remote and unspecified sources" {
    const cases = .{
        .{ "::1", [4]u8{ 127, 0, 0, 1 } },
        .{ "::ffff:127.0.0.2", [4]u8{ 127, 0, 0, 2 } },
        .{ "::ffff:192.0.2.1", [4]u8{ 192, 0, 2, 1 } },
        .{ "2001:db8::1", [4]u8{ 0, 0, 0, 0 } },
        .{ "::", [4]u8{ 0, 0, 0, 0 } },
    };
    var slot: HttpPump(1, 4).ConnSlot = .{};
    inline for (cases) |case| {
        const source = try std.Io.net.Ip6Address.parse(case[0], 1234);
        slot.applyProxyIdentity(.proxy, .{ .inet6 = .{ .src_ip = source.bytes, .src_port = 1234, .dst_ip = @splat(0), .dst_port = 443 } });
        try std.testing.expectEqual(case[1], slot.peer_addr.ip_v4);
        try std.testing.expectEqual(@as(u16, 1234), slot.peer_addr.port);
        try std.testing.expectEqual(case[1][0] == 127, slot.client_is_loopback);
    }
    slot.applyProxyIdentity(.proxy, .{ .inet4 = .{ .src_ip = .{ 127, 0, 0, 2 }, .src_port = 1234, .dst_ip = @splat(0), .dst_port = 443 } });
    try std.testing.expect(slot.client_is_loopback);
    slot.applyProxyIdentity(.local, .unspec);
    try std.testing.expect(!slot.client_is_loopback);
    try std.testing.expectEqual([4]u8{ 127, 0, 0, 2 }, slot.peer_addr.ip_v4);
    slot.applyProxyIdentity(.proxy, .unspec);
    try std.testing.expect(!slot.client_is_loopback);
    try std.testing.expectEqual([4]u8{ 0, 0, 0, 0 }, slot.peer_addr.ip_v4);
}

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
    @memset(&st.body_buf, 'b');
    st.body_len = st.body_buf.len;
    const raw = st.raw_req_buf[0..st.buildRawHttp1()];
    try std.testing.expect(std.mem.indexOf(u8, raw, &st.extra_hdrs) != null);
    try std.testing.expect(std.mem.indexOf(u8, raw, "\r\nContent-Length: 1024\r\n\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, raw, &st.body_buf));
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

fn makeNv(name: []const u8, value: []const u8) c.nghttp2_nv {
    return .{
        .name = @constCast(name.ptr),
        .value = @constCast(value.ptr),
        .namelen = name.len,
        .valuelen = value.len,
        .flags = c.NGHTTP2_NV_FLAG_NONE,
    };
}

fn h2DataReadCb(
    _: ?*c.nghttp2_session,
    _: i32,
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
    if (st.resp_off < st.resp_len) {
        const rem: usize = st.resp_len - st.resp_off;
        const n = @min(length, rem);
        if (n > 0) {
            @memcpy(buf[0..n], st.resp_buf[st.resp_off .. st.resp_off + n]);
            st.resp_off += @intCast(n);
        }
        if (st.resp_off >= st.resp_len and st.body_stream == .none) {
            data_flags.* |= c.NGHTTP2_DATA_FLAG_EOF;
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

pub fn StreamPump(comptime ByteFilter: type, comptime max_conns: u32, comptime max_events: u32) type {
    comptime {
        assert(max_conns > 0 and max_conns <= conns_max_cap);
        assert(max_events > 0 and max_events <= events_max_cap);
    }

    const use_h2 = build_options.enable_h2 and (ByteFilter != PassThroughFilter);

    return struct {
        const Self = @This();

        const H2CbCtx = struct {
            pump: ?*Self = null,
            slot_idx: u16 = 0,
            now_ns: i64 = 0,
            last_refused_stream_id: i32 = 0,
        };

        const H2SessionPtr = if (use_h2) ?*c.nghttp2_session else void;
        const H2OptionPtr = if (use_h2) ?*c.nghttp2_option else void;
        const H2CallbacksPtr = if (use_h2) ?*c.nghttp2_session_callbacks else void;
        const H2StreamsArray = if (use_h2) [h2_streams_max]H2StreamSlot else void;

        pub const ConnSlot = struct {
            active: bool = false,
            mode: ConnMode = .http1,
            conn_id: ConnId = 0,
            fd: core_io.poller.SocketHandle = core_io.poller.invalid_socket,
            transport_is_loopback: bool = false,
            client_is_loopback: bool = false,
            peer_addr: core_io.Address = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 },
            proxy_v2_done: bool = true,
            proxy_v2_len: u16 = 0,
            proxy_v2_buf: [core_io.proxy_v2.header_bytes_max]u8 = @splat(0),
            filter: ByteFilter.ConnState = .{},
            handshake_done: bool = false,
            pending_close: bool = false,
            pending_close_conn_id: ConnId = 0,
            pending_close_reason: CloseReason = .app_closed,
            pending_connected: bool = false,
            connected_now_ns: i64 = 0,
            request_ready: bool = false,
            ready_raw_len: u32 = 0,
            ready_now_ns: i64 = 0,
            request_dispatched: bool = false,
            backpressure_paused: bool = false,
            req_chunked: bool = false,
            retained_for_drain: bool = false,
            close_after_flush: bool = false,
            peer_read_eof: bool = false,
            close_reason: CloseReason = .response_sent,
            last_activity_ns: i64 = 0,
            body_stream: BodyStreamState = .none,
            req_buf: [req_buf_bytes]u8 = @splat(0),
            req_len: u32 = 0,
            expected_req_len: ?u32 = null,
            ws_frag_opcode: ?realtime.WsOpcode = null,
            ws_frag_len: u16 = 0,
            ws_frag_buf: [ws_payload_bytes_max]u8 = @splat(0),
            tx_buf: [tx_buf_bytes]u8 = @splat(0),
            tx_off: u32 = 0,
            tx_len: u32 = 0,
            h2_sess: H2SessionPtr = if (use_h2) null else {},
            h2_cb_ctx: H2CbCtx = .{},
            h2_streams: H2StreamsArray = if (use_h2) @splat(.{}) else {},

            fn applyProxyIdentity(self: *ConnSlot, command: core_io.proxy_v2.Command, endpoint: core_io.proxy_v2.Endpoint) void {
                const client = proxyClientAddress(endpoint);
                self.client_is_loopback = command == .proxy and client.ip_v4[0] == 127;
                // LOCAL describes the transport connection and reports no original client.
                if (command == .proxy) self.peer_addr = client;
                self.proxy_v2_done = true;
            }

            fn findH2Stream(self: *ConnSlot, stream_id: i32) ?*H2StreamSlot {
                if (comptime !use_h2) return null;
                for (&self.h2_streams) |*st| {
                    if (st.active and st.stream_id == stream_id) return st;
                }
                return null;
            }

            fn findH2StreamConst(self: *const ConnSlot, stream_id: i32) ?*const H2StreamSlot {
                if (comptime !use_h2) return null;
                for (&self.h2_streams) |*st| {
                    if (st.active and st.stream_id == stream_id) return st;
                }
                return null;
            }

            fn getOrAllocH2Stream(self: *ConnSlot, stream_id: i32) ?*H2StreamSlot {
                if (comptime !use_h2) return null;
                if (self.findH2Stream(stream_id)) |st| return st;
                for (&self.h2_streams) |*st| {
                    if (!st.active) {
                        st.reset();
                        st.active = true;
                        st.stream_id = stream_id;
                        return st;
                    }
                }
                return null;
            }

            fn hasPendingH1Request(self: *const ConnSlot) bool {
                return self.request_ready or self.request_dispatched;
            }

            fn hasDispatchedH2Stream(self: *const ConnSlot) bool {
                if (comptime !use_h2) return false;
                for (&self.h2_streams) |*st| {
                    if (st.active and (st.request_ready or st.request_dispatched)) return true;
                }
                return false;
            }

            fn hasReadyH2Stream(self: *const ConnSlot) bool {
                if (comptime !use_h2) return false;
                for (&self.h2_streams) |*st| {
                    if (st.active and st.request_ready and !st.request_dispatched) return true;
                }
                return false;
            }

            fn hasPendingTx(self: *const ConnSlot) bool {
                if (self.tx_off < self.tx_len) return true;
                if (self.body_stream != .none) return true;
                if (comptime use_h2) {
                    for (&self.h2_streams) |*st| {
                        if (st.active and (st.resp_off < st.resp_len or st.body_stream != .none)) return true;
                    }
                    if (self.h2_sess) |hs| {
                        if (c.nghttp2_session_want_write(hs) != 0) return true;
                    }
                }
                return self.filter.pendingRawBytes() > 0;
            }

            fn wantsSocketWrite(self: *const ConnSlot) bool {
                if (self.tx_off < self.tx_len) return true;
                if (self.filter.pendingRawBytes() > 0) return true;
                if (comptime use_h2) {
                    if (self.h2_sess) |hs| {
                        if (c.nghttp2_session_want_write(hs) != 0) return true;
                    }
                }
                return false;
            }
        };

        cfg: ByteFilter.Config,
        filter_ctx: ByteFilter.Context,
        h2_opts: H2OptionPtr = if (use_h2) null else {},
        h2_cbs: H2CallbacksPtr = if (use_h2) null else {},
        proxy_v2_mode: http_server.snapshot.ProxyV2Mode = .off,
        trusted_proxies: http_server.conn_pipeline.TrustedProxyList = .{},

        slots: [max_conns]ConnSlot = @splat(.{}),
        active_conns: u32 = 0,
        accept_enabled: bool = true,
        draining: bool = false,
        next_conn_id: ConnId = 1,
        rr_cursor: u32 = 0,
        in_flush: bool = false,

        events: [max_events]StreamPumpEvent = undefined,
        ev_head: u32 = 0,
        ev_count: u32 = 0,
        events_dropped: u64 = 0,
        body_stream_errors: u64 = 0,

        pub fn initInPlace(self: *Self, io: std.Io, cfg: ByteFilter.Config) !void {
            assert(cfg.idle_timeout_ns > 0);
            assert(cfg.max_body_bytes <= req_buf_bytes);

            var filter_ctx = try ByteFilter.Context.init(io, cfg);
            errdefer filter_ctx.deinit();

            var h2_opts: H2OptionPtr = if (use_h2) null else {};
            var h2_cbs: H2CallbacksPtr = if (use_h2) null else {};
            if (comptime use_h2) {
                if (cfg.enable_h2) {
                    if (c.nghttp2_option_new(&h2_opts) != 0) return error.H2InitFailed;
                    errdefer c.nghttp2_option_del(h2_opts);
                    c.nghttp2_option_set_stream_reset_rate_limit(h2_opts, 50, 10);
                    c.nghttp2_option_set_max_continuations(h2_opts, 8);

                    if (c.nghttp2_session_callbacks_new(&h2_cbs) != 0) return error.H2InitFailed;
                    errdefer c.nghttp2_session_callbacks_del(h2_cbs);
                    c.nghttp2_session_callbacks_set_on_header_callback(h2_cbs, h2OnHeader);
                    c.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(h2_cbs, h2OnDataChunk);
                    c.nghttp2_session_callbacks_set_on_frame_recv_callback(h2_cbs, h2OnFrameRecv);
                    c.nghttp2_session_callbacks_set_on_stream_close_callback(h2_cbs, h2OnStreamClose);
                    c.nghttp2_session_callbacks_set_send_callback2(h2_cbs, h2SendCb);
                }
            }

            self.cfg = cfg;
            self.filter_ctx = filter_ctx;
            self.h2_opts = h2_opts;
            self.h2_cbs = h2_cbs;
            self.proxy_v2_mode = .off;
            self.trusted_proxies.clear();
            for (&self.slots) |*slot| {
                slot.active = false;
                slot.mode = .http1;
                slot.conn_id = 0;
                slot.fd = core_io.poller.invalid_socket;
                slot.peer_addr = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 };
                slot.proxy_v2_done = true;
                slot.proxy_v2_len = 0;
                slot.filter = .{};
                slot.handshake_done = false;
                slot.pending_close = false;
                slot.pending_close_conn_id = 0;
                slot.pending_close_reason = .app_closed;
                slot.pending_connected = false;
                slot.connected_now_ns = 0;
                slot.request_ready = false;
                slot.ready_raw_len = 0;
                slot.ready_now_ns = 0;
                slot.req_len = 0;
                slot.expected_req_len = null;
                slot.ws_frag_opcode = null;
                slot.ws_frag_len = 0;
                slot.request_dispatched = false;
                slot.backpressure_paused = false;
                slot.req_chunked = false;
                slot.retained_for_drain = false;
                slot.tx_off = 0;
                slot.tx_len = 0;
                slot.body_stream = .none;
                slot.close_after_flush = false;
                slot.close_reason = .app_closed;
                slot.last_activity_ns = 0;
                if (comptime use_h2) {
                    slot.h2_sess = null;
                    slot.h2_cb_ctx = .{};
                    for (&slot.h2_streams) |*st| st.active = false;
                }
            }
            self.next_conn_id = 1;
            self.rr_cursor = 0;
            self.in_flush = false;
            self.active_conns = 0;
            self.accept_enabled = true;
            self.draining = false;
            self.ev_head = 0;
            self.ev_count = 0;
            self.events_dropped = 0;
            self.body_stream_errors = 0;
        }

        pub fn init(io: std.Io, cfg: ByteFilter.Config) !Self {
            assert(cfg.idle_timeout_ns > 0);
            assert(cfg.max_body_bytes <= req_buf_bytes);

            var filter_ctx = try ByteFilter.Context.init(io, cfg);
            errdefer filter_ctx.deinit();

            var h2_opts: H2OptionPtr = if (use_h2) null else {};
            var h2_cbs: H2CallbacksPtr = if (use_h2) null else {};
            if (comptime use_h2) {
                if (cfg.enable_h2) {
                    if (c.nghttp2_option_new(&h2_opts) != 0) return error.H2InitFailed;
                    errdefer c.nghttp2_option_del(h2_opts);
                    c.nghttp2_option_set_stream_reset_rate_limit(h2_opts, 50, 10);
                    c.nghttp2_option_set_max_continuations(h2_opts, 8);

                    if (c.nghttp2_session_callbacks_new(&h2_cbs) != 0) return error.H2InitFailed;
                    errdefer c.nghttp2_session_callbacks_del(h2_cbs);
                    c.nghttp2_session_callbacks_set_on_header_callback(h2_cbs, h2OnHeader);
                    c.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(h2_cbs, h2OnDataChunk);
                    c.nghttp2_session_callbacks_set_on_frame_recv_callback(h2_cbs, h2OnFrameRecv);
                    c.nghttp2_session_callbacks_set_on_stream_close_callback(h2_cbs, h2OnStreamClose);
                    c.nghttp2_session_callbacks_set_send_callback2(h2_cbs, h2SendCb);
                }
            }

            return .{
                .cfg = cfg,
                .filter_ctx = filter_ctx,
                .h2_opts = h2_opts,
                .h2_cbs = h2_cbs,
            };
        }

        pub fn deinit(self: *Self) void {
            for (&self.slots) |*slot| {
                if (slot.active) {
                    self.releaseSlot(slot, false, .app_closed);
                }
                slot.pending_close = false;
                slot.pending_close_conn_id = 0;
            }
            if (comptime use_h2) {
                if (self.h2_cbs) |cbs| {
                    c.nghttp2_session_callbacks_del(cbs);
                    self.h2_cbs = null;
                }
                if (self.h2_opts) |opts| {
                    c.nghttp2_option_del(opts);
                    self.h2_opts = null;
                }
            }
            self.filter_ctx.deinit();
        }

        /// Configures pre-TLS PROXY protocol v2 parsing mode (`.off`, `.optional`, `.required`).
        pub fn setProxyV2Mode(self: *Self, mode: http_server.snapshot.ProxyV2Mode) void {
            self.proxy_v2_mode = mode;
        }

        /// Registers a trusted proxy IPv4 CIDR block permitted to supply pre-TLS PROXY v2 headers.
        pub fn allowTrustedProxyIpv4(
            self: *Self,
            net_ip: [4]u8,
            prefix_len: u8,
        ) error{ InvalidPrefixLength, TooManyEntries }!void {
            try self.trusted_proxies.allowIpv4(net_ip, prefix_len);
        }

        pub fn clearTrustedProxies(self: *Self) void {
            self.trusted_proxies.clear();
        }

        pub fn isTrustedProxyPeer(self: *const Self, peer_addr: core_io.Address) bool {
            return self.trusted_proxies.isTrusted(.{
                .inet4 = .{
                    .src_ip = peer_addr.ip_v4,
                    .dst_ip = .{ 0, 0, 0, 0 },
                    .src_port = peer_addr.port,
                    .dst_port = 0,
                },
            });
        }

        pub fn activeCount(self: *const Self) u32 {
            return self.active_conns;
        }

        pub fn stopAccepting(self: *Self) void {
            self.accept_enabled = false;
        }

        /// Stops accepting new connections and closes idle slots that have no in-flight
        /// request or pending response bytes, while allowing partially received HTTP/1.1
        /// requests and active responses to finish within the drain window.
        pub fn beginDrain(self: *Self) void {
            self.accept_enabled = false;
            self.draining = true;
            for (&self.slots) |*slot| {
                if (!slot.active) continue;
                if (comptime use_h2) {
                    if (slot.mode == .http2) {
                        var reset_any = false;
                        for (&slot.h2_streams) |*st| {
                            if (st.active and !st.request_dispatched and !st.request_ready) {
                                if (slot.h2_sess) |hs| {
                                    _ = c.nghttp2_submit_rst_stream(hs, c.NGHTTP2_FLAG_NONE, st.stream_id, c.NGHTTP2_REFUSED_STREAM);
                                    reset_any = true;
                                }
                                st.reset();
                            }
                        }
                        if (reset_any) {
                            self.flushH2Tx(slot);
                            if (!slot.active) continue;
                        }
                    }
                }
                slot.retained_for_drain = (slot.mode == .http1 and !slot.peer_read_eof and !slot.hasPendingH1Request() and slot.req_len > 0);
                const has_in_flight = slot.hasPendingH1Request() or slot.retained_for_drain or slot.hasDispatchedH2Stream();
                if (!has_in_flight and !slot.hasPendingTx()) {
                    self.releaseSlot(slot, true, if (slot.close_after_flush) slot.close_reason else .app_closed);
                } else if (!slot.close_after_flush) {
                    slot.close_after_flush = true;
                    slot.close_reason = .app_closed;
                }
            }
        }

        /// Zero-downtime PEM hot-swap (available when `ByteFilter.Context` supports `reloadPemFiles`).
        pub fn reloadPemFiles(
            self: *Self,
            io: std.Io,
            cacert_pem_path: ?[]const u8,
            cert_pem_path: []const u8,
            key_pem_path: []const u8,
        ) !u64 {
            return self.filter_ctx.reloadPemFiles(io, cacert_pem_path, cert_pem_path, key_pem_path);
        }

        /// Zero-downtime ephemeral leaf rotation (available when `ByteFilter.Context` supports `rotateEphemeralLeaf`).
        pub fn rotateEphemeralLeaf(self: *Self, cn: [:0]const u8, san: [:0]const u8, serial: c_long) !u64 {
            return self.filter_ctx.rotateEphemeralLeaf(cn, san, serial);
        }

        pub fn certGeneration(self: *const Self) u64 {
            if (@hasField(ByteFilter.Context, "cert_generation")) {
                return self.filter_ctx.cert_generation;
            }
            return 0;
        }

        /// Extracts verified mTLS client certificate identity (`PeerCert`) for `conn_id`
        /// into caller-owned `cn_buf` and `san_buf` when `ByteFilter.ConnState` supports TLS peer verification.
        pub fn extractPeerCert(self: *const Self, conn_id: ConnId, cn_buf: []u8, san_buf: []u8) ?tls.PeerCert {
            if (comptime !@hasDecl(ByteFilter.ConnState, "extractPeerCert")) return null;
            const idx = self.findSlotIndex(conn_id) orelse return null;
            const slot = &self.slots[idx];
            if (!slot.handshake_done) return null;
            return slot.filter.extractPeerCert(cn_buf, san_buf);
        }

        /// Kernel peer before any PROXY header rewrites.
        pub fn transportIsLoopback(self: *const Self, conn_id: ConnId) bool {
            const idx = self.findSlotIndex(conn_id) orelse return false;
            return self.slots[idx].transport_is_loopback;
        }

        /// Local control requires a local transport and an identified local client.
        pub fn isLocalControlPeer(self: *const Self, conn_id: ConnId) bool {
            const idx = self.findSlotIndex(conn_id) orelse return false;
            const slot = &self.slots[idx];
            return slot.proxy_v2_done and slot.transport_is_loopback and slot.client_is_loopback;
        }

        pub fn peerAddress(self: *const Self, conn_id: ConnId) ?core_io.Address {
            const idx = self.findSlotIndex(conn_id) orelse return null;
            return self.slots[idx].peer_addr;
        }

        pub fn hasEventCapacity(self: *const Self, needed: u32) bool {
            return (max_events - self.ev_count) >= needed;
        }

        pub fn pollEvent(self: *Self) ?StreamPumpEvent {
            self.flushPendingEvents();
            if (self.ev_count == 0) return null;
            const ev = self.events[self.ev_head];
            self.ev_head = (self.ev_head + 1) % max_events;
            self.ev_count -= 1;
            self.flushPendingEvents();
            return ev;
        }

        pub fn requestBytes(self: *const Self, ev: HttpRequestEvent) ?[]const u8 {
            if (ev.slot_idx >= max_conns) return null;
            const slot = &self.slots[ev.slot_idx];
            if (!slot.active or slot.conn_id != ev.conn_id) return null;
            if (ev.stream_id > 0) {
                const st = slot.findH2StreamConst(ev.stream_id) orelse return null;
                if (ev.raw_len > st.raw_req_buf.len) return null;
                return st.raw_req_buf[0..ev.raw_len];
            }
            if (ev.raw_len > slot.req_buf.len) return null;
            return slot.req_buf[0..ev.raw_len];
        }

        fn tryPushEvent(self: *Self, ev: StreamPumpEvent) bool {
            if (self.ev_count >= max_events) return false;
            const tail = (self.ev_head + self.ev_count) % max_events;
            self.events[tail] = ev;
            self.ev_count += 1;
            return true;
        }

        fn pushEvent(self: *Self, ev: StreamPumpEvent) void {
            if (!self.tryPushEvent(ev)) {
                self.events_dropped += 1;
            }
        }

        fn flushPendingEvents(self: *Self) void {
            if (self.in_flush) return;
            self.in_flush = true;
            defer self.in_flush = false;

            var made_progress = true;
            while (made_progress and self.ev_count < max_events) {
                made_progress = false;
                const start: usize = self.rr_cursor;
                for (0..max_conns) |offset| {
                    if (self.ev_count >= max_events) break;
                    const idx: usize = (start + offset) % max_conns;
                    const slot = &self.slots[idx];

                    if (slot.pending_close) {
                        const cid = slot.pending_close_conn_id;
                        const reason = slot.pending_close_reason;
                        slot.pending_close = false;
                        slot.pending_close_conn_id = 0;
                        const pushed = self.tryPushEvent(.{ .closed = .{ .conn_id = cid, .reason = reason } });
                        assert(pushed);
                        self.rr_cursor = @intCast((idx + 1) % max_conns);
                        made_progress = true;
                        if (self.ev_count >= max_events) break;
                    }

                    if (!slot.active) continue;

                    if (slot.pending_connected) {
                        slot.pending_connected = false;
                        const pushed = self.tryPushEvent(.{ .connected = .{
                            .conn_id = slot.conn_id,
                            .now_ns = slot.connected_now_ns,
                        } });
                        assert(pushed);
                        self.rr_cursor = @intCast((idx + 1) % max_conns);
                        made_progress = true;
                        if (self.ev_count >= max_events) break;
                    }

                    if (slot.mode == .http1 and slot.request_ready and !slot.request_dispatched) {
                        slot.request_ready = false;
                        slot.request_dispatched = true;
                        const pushed = self.tryPushEvent(.{ .http_request = .{
                            .conn_id = slot.conn_id,
                            .slot_idx = @intCast(idx),
                            .raw_len = slot.ready_raw_len,
                            .now_ns = slot.ready_now_ns,
                            .peer_addr = slot.peer_addr,
                        } });
                        assert(pushed);
                        self.rr_cursor = @intCast((idx + 1) % max_conns);
                        made_progress = true;
                        if (self.ev_count >= max_events) break;
                    }

                    if (comptime use_h2) {
                        if (slot.mode == .http2) {
                            for (&slot.h2_streams) |*st| {
                                if (self.ev_count >= max_events) break;
                                if (st.active and st.request_ready and !st.request_dispatched) {
                                    st.request_ready = false;
                                    st.request_dispatched = true;
                                    const pushed = self.tryPushEvent(.{ .http_request = .{
                                        .conn_id = slot.conn_id,
                                        .slot_idx = @intCast(idx),
                                        .stream_id = st.stream_id,
                                        .raw_len = st.raw_req_len,
                                        .now_ns = st.ready_now_ns,
                                        .peer_addr = slot.peer_addr,
                                    } });
                                    assert(pushed);
                                    self.rr_cursor = @intCast((idx + 1) % max_conns);
                                    made_progress = true;
                                }
                            }
                        }
                    }
                }

                if (!made_progress and self.ev_count < max_events) {
                    const before_ev = self.ev_count;
                    var any_slot_progressed = false;
                    for (0..max_conns) |offset| {
                        if (self.ev_count >= max_events) break;
                        const idx: usize = (start + offset) % max_conns;
                        const slot = &self.slots[idx];
                        if (!slot.active or !slot.proxy_v2_done or !slot.backpressure_paused) continue;
                        if (slot.mode == .http1 and slot.hasPendingH1Request()) continue;
                        if (comptime use_h2) {
                            if (slot.mode == .http2 and slot.hasReadyH2Stream()) continue;
                        }
                        slot.backpressure_paused = false;
                        const slot_before_ev = self.ev_count;
                        const slot_before_req_len = slot.req_len;
                        self.stepSlot(idx, slot.last_activity_ns);
                        if (self.ev_count > slot_before_ev) {
                            self.rr_cursor = @intCast((idx + 1) % max_conns);
                        } else if (slot.req_len != slot_before_req_len and slot.backpressure_paused) {
                            any_slot_progressed = true;
                        }
                    }
                    if (self.ev_count > before_ev or any_slot_progressed) {
                        made_progress = true;
                    }
                }
            }
        }

        fn findSlotIndex(self: *const Self, conn_id: ConnId) ?usize {
            for (&self.slots, 0..) |*slot, idx| {
                if (slot.active and slot.conn_id == conn_id) return idx;
            }
            return null;
        }

        fn releaseSlot(self: *Self, slot: *ConnSlot, emit_event: bool, reason: CloseReason) void {
            if (!slot.active) return;
            const cid = slot.conn_id;
            var bs = slot.body_stream;
            slot.body_stream = .none;
            slot.active = false;
            if (self.active_conns > 0) self.active_conns -= 1;
            if (comptime use_h2) {
                if (slot.h2_sess) |hs| {
                    c.nghttp2_session_del(hs);
                    slot.h2_sess = null;
                }
                for (&slot.h2_streams) |*st| {
                    if (st.active) st.reset();
                }
            }
            slot.filter.deinit();
            if (core_io.poller.isValid(slot.fd)) {
                core_io.poller.closeSocket(slot.fd);
                slot.fd = core_io.poller.invalid_socket;
            }
            std.crypto.secureZero(u8, &slot.req_buf);
            std.crypto.secureZero(u8, &slot.proxy_v2_buf);
            std.crypto.secureZero(u8, &slot.ws_frag_buf);
            slot.req_len = 0;
            slot.expected_req_len = null;
            slot.ws_frag_opcode = null;
            slot.ws_frag_len = 0;
            slot.req_chunked = false;
            slot.proxy_v2_done = true;
            slot.proxy_v2_len = 0;
            slot.tx_off = 0;
            slot.tx_len = 0;
            slot.mode = .http1;
            const had_pending_connected = slot.pending_connected;
            slot.handshake_done = false;
            slot.pending_connected = false;
            slot.connected_now_ns = 0;
            slot.request_ready = false;
            slot.ready_raw_len = 0;
            slot.ready_now_ns = 0;
            slot.request_dispatched = false;
            slot.backpressure_paused = false;
            slot.retained_for_drain = false;
            slot.close_after_flush = false;
            slot.peer_read_eof = false;
            bs.clear();

            if (emit_event and !had_pending_connected) {
                if (!slot.pending_close and self.tryPushEvent(.{ .closed = .{ .conn_id = cid, .reason = reason } })) {
                    // Emitted immediately.
                } else if (!slot.pending_close) {
                    slot.pending_close = true;
                    slot.pending_close_conn_id = cid;
                    slot.pending_close_reason = reason;
                } else {
                    self.events_dropped += 1;
                }
            }
        }

        /// Opens a new sans-IO / `SimNet` connection slot (`fd = invalid_socket`).
        pub fn openConn(self: *Self, now_ns: i64) !ConnId {
            return self.openConnWithFdAndPeer(core_io.poller.invalid_socket, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, now_ns);
        }

        /// Opens a new sans-IO / `SimNet` connection slot with an explicit peer address.
        pub fn openConnWithPeer(self: *Self, peer_addr: core_io.Address, now_ns: i64) !ConnId {
            return self.openConnWithFdAndPeer(core_io.poller.invalid_socket, peer_addr, now_ns);
        }

        fn openConnWithFdAndPeer(self: *Self, fd: core_io.poller.SocketHandle, peer_addr: core_io.Address, now_ns: i64) !ConnId {
            const peer_trusted = self.isTrustedProxyPeer(peer_addr);
            if (self.proxy_v2_mode == .required and !peer_trusted) {
                return error.UntrustedProxyPeer;
            }
            self.flushPendingEvents();
            for (&self.slots) |*slot| {
                if (slot.active or slot.pending_close) continue;

                const filter_state = try ByteFilter.ConnState.init(&self.filter_ctx);

                const cid = self.next_conn_id;
                self.next_conn_id +%= 1;
                if (self.next_conn_id == 0) self.next_conn_id = 1;
                slot.* = .{
                    .active = true,
                    .mode = .http1,
                    .conn_id = cid,
                    .fd = fd,
                    .transport_is_loopback = peer_addr.ip_v4[0] == 127,
                    .client_is_loopback = peer_addr.ip_v4[0] == 127,
                    .peer_addr = peer_addr,
                    .proxy_v2_done = (self.proxy_v2_mode == .off) or (self.proxy_v2_mode == .optional and !peer_trusted),
                    .proxy_v2_len = 0,
                    .filter = filter_state,
                    .pending_connected = true,
                    .connected_now_ns = now_ns,
                    .last_activity_ns = now_ns,
                };
                self.active_conns += 1;
                self.flushPendingEvents();
                return cid;
            }
            return error.ConnectionPoolFull;
        }

        pub fn closeConn(self: *Self, conn_id: ConnId) void {
            const idx = self.findSlotIndex(conn_id) orelse return;
            self.releaseSlot(&self.slots[idx], true, .app_closed);
        }

        /// Feeds raw wire bytes (plaintext for `PassThroughFilter`, TLS ciphertext for `Tls13BioFilter`,
        /// preceded by optional/required PROXY v2 header when `proxy_v2_mode != .off`).
        pub fn feedRaw(self: *Self, conn_id: ConnId, wire_bytes: []const u8, now_ns: i64) !usize {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (wire_bytes.len == 0) return 0;

            var payload = wire_bytes;
            var consumed_total: usize = 0;

            if (!slot.proxy_v2_done) {
                if (!self.isTrustedProxyPeer(slot.peer_addr)) {
                    if (self.proxy_v2_mode == .required) {
                        self.releaseSlot(slot, true, .bad_request);
                        return consumed_total;
                    }
                    slot.proxy_v2_done = true;
                }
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
                            self.stepSlot(idx, now_ns);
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

            if (payload.len > 0) {
                const written = slot.filter.feedRaw(payload);
                consumed_total += written;
                if (written > 0) {
                    slot.last_activity_ns = now_ns;
                }
            }

            if (consumed_total > 0) {
                self.stepSlot(idx, now_ns);
            }
            return consumed_total;
        }

        /// Alias for `feedRaw` preserving `TlsPump` ergonomics.
        pub fn feedCiphertext(self: *Self, conn_id: ConnId, ciphertext: []const u8, now_ns: i64) !usize {
            return self.feedRaw(conn_id, ciphertext, now_ns);
        }

        /// Drains outbound wire bytes into caller-owned `out_buf` (for sans-IO / `SimNet`).
        pub fn drainRaw(self: *Self, conn_id: ConnId, out_buf: []u8) usize {
            const idx = self.findSlotIndex(conn_id) orelse return 0;
            const slot = &self.slots[idx];
            if (slot.mode == .http2) self.flushH2Tx(slot);
            if (!slot.active) return 0;
            self.pumpBodyStream(slot);
            if (!slot.active) return 0;
            self.drainFilterIntoTx(slot);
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
                if (slot.mode == .http2) self.flushH2Tx(slot);
                if (!slot.active) return n;
                self.pumpBodyStream(slot);
                if (!slot.active) return n;
                self.drainFilterIntoTx(slot);
                if (slot.close_after_flush and !slot.retained_for_drain and !slot.hasPendingH1Request() and !slot.hasDispatchedH2Stream() and !slot.hasPendingTx()) {
                    self.releaseSlot(slot, true, slot.close_reason);
                }
            }
            return n;
        }

        /// Alias for `drainRaw` preserving `TlsPump` ergonomics.
        pub fn drainCiphertext(self: *Self, conn_id: ConnId, out_buf: []u8) usize {
            return self.drainRaw(conn_id, out_buf);
        }

        pub fn respond(self: *Self, conn_id: ConnId, resp: *const http_server.Response) !void {
            _ = try self.respondHttp1WithStatus(conn_id, resp);
        }

        fn respondHttp1WithStatus(self: *Self, conn_id: ConnId, resp: *const http_server.Response) !u16 {
            const status = resp.status;
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (!slot.handshake_done) return error.HandshakeIncomplete;

            const is_head_req = isHeadRequestBytes(slot.req_buf[0..slot.req_len]);
            var head_buf: [12 * 1024]u8 = undefined;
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
                    if (s.len <= 8192 and head.len + s.len <= head_buf.len) {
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
                            self.sendImmediateError(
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
                slot.req_chunked = false;
                slot.request_ready = false;
                slot.ready_raw_len = 0;
                slot.request_dispatched = false;
            }
            self.pumpBodyStream(slot);
            if (slot.active) {
                self.drainFilterIntoTx(slot);
                self.flushPendingEvents();
            }
            return status;
        }

        /// Transfers ownership on success and releases the buffer after the final write or disconnect.
        pub fn respondRawOwned(self: *Self, conn_id: ConnId, wire: []const u8, ctx: *anyopaque, releaseFn: *const fn (*anyopaque) void) !void {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (!slot.handshake_done) return error.HandshakeIncomplete;
            slot.body_stream.clear();
            slot.body_stream = .{ .slice = .{ .data = wire, .off = 0, .owner = .{ .ctx = ctx, .releaseFn = releaseFn } } };
            slot.close_reason = .response_sent;
            slot.retained_for_drain = false;
            self.pumpBodyStream(slot);
            if (slot.active) self.drainFilterIntoTx(slot);
        }

        pub fn respondRaw(self: *Self, conn_id: ConnId, wire_bytes: []const u8) !void {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (!slot.handshake_done) return error.HandshakeIncomplete;

            slot.body_stream.clear();
            std.crypto.secureZero(u8, &slot.req_buf);
            slot.req_len = 0;
            slot.expected_req_len = null;
            slot.req_chunked = false;
            slot.request_ready = false;
            slot.ready_raw_len = 0;
            slot.request_dispatched = false;
            slot.retained_for_drain = false;
            slot.filter.writePlain(wire_bytes);
            slot.filter.shutdown();
            slot.close_after_flush = true;
            slot.close_reason = .response_sent;
            self.drainFilterIntoTx(slot);
        }

        pub fn upgradeWebSocket(self: *Self, conn_id: ConnId, ws_key: []const u8) !void {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (!slot.handshake_done) return error.HandshakeIncomplete;

            var accept_key: [28]u8 = undefined;
            realtime.computeAcceptKey(ws_key, &accept_key);
            var resp_buf: [256]u8 = undefined;
            const resp = std.fmt.bufPrint(
                &resp_buf,
                "HTTP/1.1 101 Switching Protocols\r\n" ++
                    "Upgrade: websocket\r\n" ++
                    "Connection: Upgrade\r\n" ++
                    "Sec-WebSocket-Accept: {s}\r\n\r\n",
                .{accept_key},
            ) catch return error.BufferTooSmall;

            slot.body_stream.clear();
            slot.filter.writePlain(resp);
            std.crypto.secureZero(u8, &slot.req_buf);
            slot.req_len = 0;
            slot.expected_req_len = null;
            slot.req_chunked = false;
            slot.request_ready = false;
            slot.ready_raw_len = 0;
            slot.request_dispatched = false;
            std.crypto.secureZero(u8, &slot.ws_frag_buf);
            slot.ws_frag_opcode = null;
            slot.ws_frag_len = 0;
            slot.close_after_flush = false;
            slot.mode = .websocket;
            self.drainFilterIntoTx(slot);
        }

        pub fn sendWsFrame(self: *Self, conn_id: ConnId, opcode: realtime.WsOpcode, payload: []const u8) !void {
            return self.sendWsFrameFin(conn_id, opcode, true, payload);
        }

        pub fn sendWsFrameFin(
            self: *Self,
            conn_id: ConnId,
            opcode: realtime.WsOpcode,
            fin: bool,
            payload: []const u8,
        ) !void {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (slot.mode != .websocket) return error.InvalidConnMode;
            if (opcode.isControl()) {
                if (!fin) return error.FragmentedControlFrame;
                if (payload.len > 125) return error.ControlFrameTooLarge;
            }
            if (payload.len > ws_payload_bytes_max) return error.PayloadTooLarge;

            var frame_buf: [ws_payload_bytes_max + 16]u8 = undefined;
            const enc = try realtime.encodeServerFrame(opcode, fin, payload, &frame_buf);
            slot.filter.writePlain(enc);
            self.drainFilterIntoTx(slot);
        }

        pub fn broadcastWs(self: *Self, opcode: realtime.WsOpcode, payload: []const u8, except_conn: ?ConnId) u32 {
            var sent: u32 = 0;
            for (&self.slots) |*slot| {
                if (!slot.active or slot.mode != .websocket) continue;
                if (except_conn) |ex| {
                    if (slot.conn_id == ex) continue;
                }
                self.sendWsFrame(slot.conn_id, opcode, payload) catch continue;
                sent += 1;
            }
            return sent;
        }

        pub fn beginSse(self: *Self, conn_id: ConnId) !void {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (!slot.handshake_done) return error.HandshakeIncomplete;

            const hdr =
                "HTTP/1.1 200 OK\r\n" ++
                "Content-Type: text/event-stream\r\n" ++
                "Cache-Control: no-cache\r\n" ++
                "Connection: keep-alive\r\n\r\n";
            slot.body_stream.clear();
            slot.filter.writePlain(hdr);
            std.crypto.secureZero(u8, &slot.req_buf);
            slot.req_len = 0;
            slot.expected_req_len = null;
            slot.req_chunked = false;
            slot.request_ready = false;
            slot.ready_raw_len = 0;
            slot.request_dispatched = false;
            slot.retained_for_drain = false;
            slot.close_after_flush = false;
            slot.mode = .sse;
            self.drainFilterIntoTx(slot);
        }

        pub fn sendSseEvent(
            self: *Self,
            conn_id: ConnId,
            id: ?[]const u8,
            event_name: ?[]const u8,
            data: []const u8,
            retry_ms: ?u32,
        ) !void {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (slot.mode != .sse) return error.InvalidConnMode;

            var ev_buf: [4096]u8 = undefined;
            const ev = try realtime.formatSseEvent(&ev_buf, id, event_name, data, retry_ms);
            slot.filter.writePlain(ev);
            self.drainFilterIntoTx(slot);
        }

        pub fn broadcastSse(
            self: *Self,
            id: ?[]const u8,
            event_name: ?[]const u8,
            data: []const u8,
            retry_ms: ?u32,
        ) u32 {
            var sent: u32 = 0;
            for (&self.slots) |*slot| {
                if (!slot.active or slot.mode != .sse) continue;
                self.sendSseEvent(slot.conn_id, id, event_name, data, retry_ms) catch continue;
                sent += 1;
            }
            return sent;
        }

        pub fn respondStream(self: *Self, conn_id: ConnId, stream_id: i32, resp: *const http_server.Response) !void {
            _ = try self.respondStreamWithStatus(conn_id, stream_id, resp);
        }

        /// Returns the HTTP status handed to the transport, including an HTTP/1 formatting fallback.
        pub fn respondStreamWithStatus(self: *Self, conn_id: ConnId, stream_id: i32, resp: *const http_server.Response) !u16 {
            if (stream_id <= 0) return self.respondHttp1WithStatus(conn_id, resp);
            const status: u16 = if (resp.status >= 100 and resp.status < 200) 500 else resp.status;
            try self.submitH2Response(conn_id, stream_id, resp, true);
            return status;
        }

        fn submitH2Response(
            self: *Self,
            conn_id: ConnId,
            stream_id: i32,
            resp: *const http_server.Response,
            flush_now: bool,
        ) !void {
            assert(stream_id > 0);
            if (comptime !use_h2) return error.H2Disabled;
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (slot.mode != .http2) return error.InvalidConnMode;
            const h2_sess = slot.h2_sess orelse return error.InvalidConnMode;
            const st = slot.findH2Stream(stream_id) orelse return error.UnknownStream;

            if (resp.status >= 100 and resp.status < 200) {
                releaseResponseBodyIfStream(resp);
                const err_resp = http_server.Response{ .status = 500, .body = .{ .slice = "internal error" } };
                return self.submitH2Response(conn_id, stream_id, &err_resp, flush_now);
            }

            const is_head_req = std.ascii.eqlIgnoreCase(st.method[0..st.method_len], "HEAD");
            const suppress_body = is_head_req or isBodylessStatus(resp.status);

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

            var lower_names: [http_server.response_headers_max][64]u8 = undefined;
            for (resp.headerSlice(), 0..) |hdr, hi| {
                if (!http_server.isCleanHeaderToken(hdr.name) or !http_server.isCleanHeaderValue(hdr.value)) continue;
                if (hdr.name.len > 64) continue;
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
                for (hdr.name, 0..) |ch, ci| {
                    lower_names[hi][ci] = std.ascii.toLower(ch);
                }
                nvs[nv_count] = makeNv(lower_names[hi][0..hdr.name.len], hdr.value);
                nv_count += 1;
            }

            st.resp_len = 0;
            st.resp_off = 0;
            st.body_stream.clear();
            if (suppress_body) {
                releaseResponseBodyIfStream(resp);
            } else switch (resp.body) {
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
                                self.flushH2Tx(slot);
                                self.drainFilterIntoTx(slot);
                            }
                            return error.UnsupportedBodySource;
                        }
                    }
                    st.body_stream = .{ .file_region = .{ .fd = fr.fd, .offset = fr.offset, .remaining = fr.len } };
                },
                .stream => |bs| {
                    st.body_stream = .{ .stream = .{ .ctx = bs.ctx, .nextFn = bs.nextFn, .releaseFn = bs.releaseFn } };
                },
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

            if (flush_now) {
                self.flushH2Tx(slot);
                self.drainFilterIntoTx(slot);
            }
            self.flushPendingEvents();
        }

        pub fn dispatchApp(
            self: *Self,
            comptime AppType: type,
            app: *AppType,
            app_ctx: ?*anyopaque,
            ev: HttpRequestEvent,
            scratch: []u8,
        ) !void {
            defer std.crypto.secureZero(u8, scratch);
            const raw = self.requestBytes(ev) orelse return error.UnknownConn;

            var peer_cn_buf: [128]u8 = undefined;
            var peer_san_buf: [256]u8 = undefined;
            const maybe_peer_cert = self.extractPeerCert(ev.conn_id, &peer_cn_buf, &peer_san_buf);
            const peer_cert_ptr: ?*const tls.PeerCert = if (maybe_peer_cert) |*pc| pc else null;

            const resp = app.dispatchRawWithContext(raw, peer_cert_ptr, ev.now_ns, app_ctx, scratch);
            if (resp.body == .slice) {
                const body_slice = resp.body.slice;
                if (body_slice.len > 0 and scratch.len > 0) {
                    const ptr_val = @intFromPtr(body_slice.ptr);
                    const scr_start = @intFromPtr(scratch.ptr);
                    const scr_end = scr_start + scratch.len;
                    const max_inline: usize = if (ev.stream_id > 0) h2_resp_buf_bytes else 8192;
                    if (ptr_val >= scr_start and ptr_val < scr_end and body_slice.len > max_inline) {
                        const err_resp = http_server.Response{
                            .status = 500,
                            .body = .{ .slice = "response exceeds inline scratch buffer" },
                        };
                        _ = self.respondStream(ev.conn_id, ev.stream_id, &err_resp) catch {};
                        return error.BufferTooSmall;
                    }
                }
            }
            try self.respondStream(ev.conn_id, ev.stream_id, &resp);
        }

        pub fn tick(self: *Self, now_ns: i64) u32 {
            self.flushPendingEvents();
            var evicted: u32 = 0;
            const start: usize = self.rr_cursor;
            for (0..max_conns) |offset| {
                const idx: usize = (start + offset) % max_conns;
                const slot = &self.slots[idx];
                if (!slot.active) continue;
                if (now_ns - slot.last_activity_ns >= self.cfg.idle_timeout_ns) {
                    self.releaseSlot(slot, true, .idle_timeout);
                    self.rr_cursor = @intCast((idx + 1) % max_conns);
                    evicted += 1;
                }
            }
            return evicted;
        }

        fn finishBodyStream(slot: *ConnSlot) void {
            var bs = slot.body_stream;
            slot.body_stream = .none;
            std.crypto.secureZero(u8, &slot.req_buf);
            slot.req_len = 0;
            slot.expected_req_len = null;
            slot.req_chunked = false;
            slot.request_ready = false;
            slot.ready_raw_len = 0;
            slot.request_dispatched = false;
            slot.retained_for_drain = false;
            slot.filter.shutdown();
            slot.close_after_flush = true;
            bs.clear();
        }

        fn abortBodyStream(self: *Self, slot: *ConnSlot) void {
            var bs = slot.body_stream;
            slot.body_stream = .none;
            std.crypto.secureZero(u8, &slot.req_buf);
            slot.req_len = 0;
            slot.expected_req_len = null;
            slot.req_chunked = false;
            slot.request_ready = false;
            slot.ready_raw_len = 0;
            slot.request_dispatched = false;
            slot.retained_for_drain = false;
            self.body_stream_errors +|= 1;
            slot.close_reason = .body_stream_error;
            slot.close_after_flush = true;
            slot.filter.shutdown();
            bs.clear();
        }

        fn pumpBodyStream(self: *Self, slot: *ConnSlot) void {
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
                    slot.filter.writePlain(sl.data[sl.off .. sl.off + n]);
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
                        self.abortBodyStream(slot);
                        return;
                    }
                    if (fr.offset > std.math.maxInt(i64)) {
                        self.abortBodyStream(slot);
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
                        self.abortBodyStream(slot);
                        return;
                    }
                    const got: usize = @intCast(r);
                    slot.filter.writePlain(chunk[0..got]);
                    fr.offset += got;
                    fr.remaining -= got;
                    if (fr.remaining == 0) {
                        finishBodyStream(slot);
                    }
                },
                .stream => |st| {
                    var payload: [4096]u8 = undefined;
                    const maybe_n = st.nextFn(st.ctx, &payload) catch {
                        self.abortBodyStream(slot);
                        return;
                    };
                    if (maybe_n) |n_u32| {
                        const n: usize = @intCast(n_u32);
                        if (n > payload.len) {
                            self.abortBodyStream(slot);
                            return;
                        }
                        if (n > 0) {
                            var hdr_buf: [24]u8 = undefined;
                            const ch_hdr = std.fmt.bufPrint(&hdr_buf, "{x}\r\n", .{n}) catch {
                                self.abortBodyStream(slot);
                                return;
                            };
                            slot.filter.writePlain(ch_hdr);
                            slot.filter.writePlain(payload[0..n]);
                            slot.filter.writePlain("\r\n");
                            return;
                        }
                    }
                    slot.filter.writePlain("0\r\n\r\n");
                    finishBodyStream(slot);
                },
            }
        }

        fn drainFilterIntoTx(self: *Self, slot: *ConnSlot) void {
            _ = self;
            if (slot.tx_off == slot.tx_len) {
                slot.tx_off = 0;
                slot.tx_len = 0;
            }
            if (slot.tx_len < slot.tx_buf.len) {
                const n = slot.filter.drainRaw(slot.tx_buf[slot.tx_len..]);
                slot.tx_len += @intCast(n);
            }
        }

        fn sendImmediateError(self: *Self, slot: *ConnSlot, wire: []const u8, reason: CloseReason) void {
            var bs = slot.body_stream;
            slot.body_stream = .none;
            std.crypto.secureZero(u8, &slot.req_buf);
            slot.req_len = 0;
            slot.expected_req_len = null;
            slot.req_chunked = false;
            slot.request_ready = false;
            slot.ready_raw_len = 0;
            slot.request_dispatched = false;
            slot.retained_for_drain = false;
            slot.filter.writePlain(wire);
            slot.filter.shutdown();
            slot.close_after_flush = true;
            slot.close_reason = reason;
            self.drainFilterIntoTx(slot);
            bs.clear();
        }

        fn stepSlotWebSocket(self: *Self, slot: *ConnSlot, now_ns: i64) void {
            var reads: u32 = 0;
            while (reads < 16 and slot.req_len < slot.req_buf.len) : (reads += 1) {
                switch (slot.filter.readPlain(slot.req_buf[slot.req_len..])) {
                    .bytes => |n| {
                        slot.req_len += @intCast(n);
                        slot.last_activity_ns = now_ns;
                    },
                    .want_io => break,
                    .eof, .err => {
                        self.releaseSlot(slot, true, .peer_eof);
                        return;
                    },
                }
            }
            if (reads == 16 or slot.req_len == slot.req_buf.len) {
                slot.backpressure_paused = true;
            }

            var frames: u32 = 0;
            while (frames < 16 and slot.req_len >= 2) : (frames += 1) {
                const raw = slot.req_buf[0..slot.req_len];
                const hdr = realtime.parseFrameHeader(raw, true) catch |err| switch (err) {
                    error.Incomplete => break,
                    error.PayloadTooLarge => {
                        self.releaseSlot(slot, true, .payload_too_large);
                        return;
                    },
                    else => {
                        self.releaseSlot(slot, true, .ws_closed);
                        return;
                    },
                };
                if (hdr.payload_len > ws_payload_bytes_max) {
                    self.releaseSlot(slot, true, .payload_too_large);
                    return;
                }
                const plen: usize = @intCast(hdr.payload_len);
                const total_len: usize = @as(usize, hdr.header_len) + plen;
                if (slot.req_len < total_len) break;

                switch (hdr.opcode) {
                    .text, .binary => {
                        if (slot.ws_frag_opcode != null) {
                            self.releaseSlot(slot, true, .ws_closed);
                            return;
                        }
                        if (hdr.fin and self.ev_count >= max_events) {
                            slot.backpressure_paused = true;
                            break;
                        }
                    },
                    .continuation => {
                        if (slot.ws_frag_opcode == null) {
                            self.releaseSlot(slot, true, .ws_closed);
                            return;
                        }
                        if (@as(usize, slot.ws_frag_len) + plen > ws_payload_bytes_max) {
                            self.releaseSlot(slot, true, .payload_too_large);
                            return;
                        }
                        if (hdr.fin and self.ev_count >= max_events) {
                            slot.backpressure_paused = true;
                            break;
                        }
                    },
                    .ping, .pong, .close => {},
                    _ => {
                        self.releaseSlot(slot, true, .ws_closed);
                        return;
                    },
                }

                const payload = slot.req_buf[hdr.header_len..total_len];
                realtime.applyMask(payload, hdr.mask_key);

                switch (hdr.opcode) {
                    .text, .binary => {
                        if (hdr.fin) {
                            var ev = WsFrameEvent{
                                .conn_id = slot.conn_id,
                                .opcode = hdr.opcode,
                                .fin = true,
                                .len = @intCast(plen),
                                .data = undefined,
                            };
                            @memcpy(ev.data[0..plen], payload);
                            const pushed = self.tryPushEvent(.{ .ws_frame = ev });
                            assert(pushed);
                        } else {
                            slot.ws_frag_opcode = hdr.opcode;
                            @memcpy(slot.ws_frag_buf[0..plen], payload);
                            slot.ws_frag_len = @intCast(plen);
                        }
                    },
                    .continuation => {
                        const new_len: usize = @as(usize, slot.ws_frag_len) + plen;
                        @memcpy(slot.ws_frag_buf[slot.ws_frag_len..new_len], payload);
                        slot.ws_frag_len = @intCast(new_len);
                        if (hdr.fin) {
                            var ev = WsFrameEvent{
                                .conn_id = slot.conn_id,
                                .opcode = slot.ws_frag_opcode.?,
                                .fin = true,
                                .len = slot.ws_frag_len,
                                .data = undefined,
                            };
                            @memcpy(ev.data[0..slot.ws_frag_len], slot.ws_frag_buf[0..slot.ws_frag_len]);
                            std.crypto.secureZero(u8, slot.ws_frag_buf[0..slot.ws_frag_len]);
                            slot.ws_frag_opcode = null;
                            slot.ws_frag_len = 0;
                            const pushed = self.tryPushEvent(.{ .ws_frame = ev });
                            assert(pushed);
                        }
                    },
                    .ping => {
                        var pong_buf: [140]u8 = undefined;
                        if (realtime.encodeServerFrame(.pong, true, payload, &pong_buf)) |enc| {
                            slot.filter.writePlain(enc);
                        } else |_| {}
                    },
                    .pong => {},
                    .close => {
                        var close_buf: [8]u8 = undefined;
                        if (realtime.encodeServerFrame(.close, true, &.{}, &close_buf)) |enc| {
                            slot.filter.writePlain(enc);
                        } else |_| {}
                        slot.filter.shutdown();
                        slot.close_after_flush = true;
                        slot.close_reason = .ws_closed;
                    },
                    _ => unreachable,
                }

                const rem = slot.req_len - @as(u32, @intCast(total_len));
                if (rem > 0) {
                    std.mem.copyForwards(u8, slot.req_buf[0..rem], slot.req_buf[total_len..slot.req_len]);
                }
                slot.req_len = rem;
            }
            if (frames == 16 and slot.req_len >= 2) {
                slot.backpressure_paused = true;
            }
        }

        fn h2OnHeader(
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
            if (self.draining) {
                if (slot.findH2Stream(frame.*.hd.stream_id)) |existing| {
                    if (!existing.request_dispatched and !existing.request_ready) {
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
            const st = slot.getOrAllocH2Stream(frame.*.hd.stream_id) orelse {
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
            if (std.mem.eql(u8, k, ":method")) {
                const n = @min(v.len, st.method.len);
                @memcpy(st.method[0..n], v[0..n]);
                st.method_len = @intCast(n);
            } else if (std.mem.eql(u8, k, ":path")) {
                const n = @min(v.len, st.path.len);
                @memcpy(st.path[0..n], v[0..n]);
                st.path_len = @intCast(n);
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
                    const parsed_cl = std.fmt.parseInt(u32, trimmed, 10) catch {
                        st.framing_error = true;
                        return 0;
                    };
                    if (st.content_length_hdr) |prev| {
                        if (prev != parsed_cl) st.framing_error = true;
                    } else {
                        st.content_length_hdr = parsed_cl;
                    }
                    if (parsed_cl > self.cfg.max_body_bytes or parsed_cl > st.body_buf.len) {
                        st.body_overflow = true;
                    }
                    return 0;
                }
                if (std.ascii.eqlIgnoreCase(k, "authorization")) {
                    if (st.authorization_len != null or v.len > st.authorization.len) {
                        st.framing_error = true;
                    } else {
                        @memcpy(st.authorization[0..v.len], v);
                        st.authorization_len = @intCast(v.len);
                    }
                    return 0;
                }
                const need = k.len + 2 + v.len + 2;
                if (st.extra_hdrs_len + need <= st.extra_hdrs.len) {
                    var pos: usize = st.extra_hdrs_len;
                    @memcpy(st.extra_hdrs[pos .. pos + k.len], k);
                    pos += k.len;
                    st.extra_hdrs[pos] = ':';
                    st.extra_hdrs[pos + 1] = ' ';
                    pos += 2;
                    @memcpy(st.extra_hdrs[pos .. pos + v.len], v);
                    pos += v.len;
                    st.extra_hdrs[pos] = '\r';
                    st.extra_hdrs[pos + 1] = '\n';
                    pos += 2;
                    st.extra_hdrs_len = @intCast(pos);
                } else {
                    st.framing_error = true;
                }
            }
            return 0;
        }

        fn h2OnDataChunk(
            _: ?*c.nghttp2_session,
            _: u8,
            stream_id: i32,
            data: [*c]const u8,
            len: usize,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            const cb_ctx: *H2CbCtx = @ptrCast(@alignCast(user_data orelse return 0));
            const self = cb_ctx.pump orelse return 0;
            const slot = &self.slots[cb_ctx.slot_idx];
            const st = slot.findH2Stream(stream_id) orelse return 0;
            if (self.draining and !st.request_dispatched and !st.request_ready) return 0;
            const avail = st.body_buf.len - st.body_len;
            if (len > avail or @as(u64, st.body_len) + len > self.cfg.max_body_bytes) {
                st.body_overflow = true;
                return 0;
            }
            if (len > 0) {
                @memcpy(st.body_buf[st.body_len .. st.body_len + len], data[0..len]);
                st.body_len += @intCast(len);
            }
            return 0;
        }

        fn h2OnFrameRecv(
            _: ?*c.nghttp2_session,
            frame: [*c]const c.nghttp2_frame,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            const ftype = frame.*.hd.type;
            if ((ftype == c.NGHTTP2_HEADERS or ftype == c.NGHTTP2_DATA) and (frame.*.hd.flags & c.NGHTTP2_FLAG_END_STREAM) != 0) {
                const cb_ctx: *H2CbCtx = @ptrCast(@alignCast(user_data orelse return 0));
                const self = cb_ctx.pump orelse return 0;
                const slot = &self.slots[cb_ctx.slot_idx];
                if (self.draining) {
                    if (slot.findH2Stream(frame.*.hd.stream_id)) |st| {
                        if (!st.request_dispatched and !st.request_ready) st.reset();
                    }
                    if (slot.h2_sess) |hs| {
                        _ = c.nghttp2_submit_rst_stream(hs, c.NGHTTP2_FLAG_NONE, frame.*.hd.stream_id, c.NGHTTP2_REFUSED_STREAM);
                    }
                    return 0;
                }
                const st = slot.findH2Stream(frame.*.hd.stream_id) orelse return 0;
                if (st.body_overflow) {
                    const err_resp = http_server.Response{ .status = 413, .body = .{ .slice = "payload too large" } };
                    self.submitH2Response(slot.conn_id, st.stream_id, &err_resp, false) catch {};
                    return 0;
                }
                if (st.framing_error or (st.content_length_hdr != null and st.content_length_hdr.? != st.body_len)) {
                    const err_resp = http_server.Response{ .status = 400, .body = .{ .slice = "bad request" } };
                    self.submitH2Response(slot.conn_id, st.stream_id, &err_resp, false) catch {};
                    return 0;
                }
                const raw_len = st.buildRawHttp1();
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
                        st.request_ready = true;
                    }
                } else {
                    const err_resp = http_server.Response{ .status = 431, .body = .{ .slice = "headers too large" } };
                    self.submitH2Response(slot.conn_id, st.stream_id, &err_resp, false) catch {};
                }
            }
            return 0;
        }

        fn h2OnStreamClose(
            _: ?*c.nghttp2_session,
            stream_id: i32,
            _: u32,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            const cb_ctx: *H2CbCtx = @ptrCast(@alignCast(user_data orelse return 0));
            const self = cb_ctx.pump orelse return 0;
            const slot = &self.slots[cb_ctx.slot_idx];
            if (slot.findH2Stream(stream_id)) |st| {
                st.reset();
            }
            return 0;
        }

        fn h2SendCb(
            _: ?*c.nghttp2_session,
            data: [*c]const u8,
            length: usize,
            _: c_int,
            user_data: ?*anyopaque,
        ) callconv(.c) isize {
            const cb_ctx: *H2CbCtx = @ptrCast(@alignCast(user_data orelse return c.NGHTTP2_ERR_CALLBACK_FAILURE));
            const self = cb_ctx.pump orelse return c.NGHTTP2_ERR_CALLBACK_FAILURE;
            const slot = &self.slots[cb_ctx.slot_idx];
            self.drainFilterIntoTx(slot);
            if ((slot.tx_len - slot.tx_off) > (tx_buf_bytes / 2)) {
                return c.NGHTTP2_ERR_WOULDBLOCK;
            }
            const written = slot.filter.writePlainPartial(data[0..length]) catch return c.NGHTTP2_ERR_CALLBACK_FAILURE;
            if (written == 0) return c.NGHTTP2_ERR_WOULDBLOCK;
            self.drainFilterIntoTx(slot);
            return @intCast(written);
        }

        fn flushH2Tx(self: *Self, slot: *ConnSlot) void {
            if (comptime !use_h2) return;
            const h2_sess = slot.h2_sess orelse return;
            slot.h2_cb_ctx.pump = self;
            const rc = c.nghttp2_session_send(h2_sess);
            self.drainFilterIntoTx(slot);
            if (rc < 0) {
                self.releaseSlot(slot, true, .tls_error);
            }
        }

        fn initSlotH2(self: *Self, idx: usize, now_ns: i64) bool {
            if (comptime !use_h2) return false;
            const slot = &self.slots[idx];
            const cbs = self.h2_cbs orelse return false;
            const opts = self.h2_opts orelse return false;
            slot.h2_cb_ctx = .{ .pump = self, .slot_idx = @intCast(idx), .now_ns = now_ns };
            var sess: ?*c.nghttp2_session = null;
            if (c.nghttp2_session_server_new2(&sess, cbs, &slot.h2_cb_ctx, opts) != 0) return false;
            slot.h2_sess = sess;
            slot.mode = .http2;
            const iv = [_]c.nghttp2_settings_entry{
                .{ .settings_id = c.NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, .value = h2_streams_max },
            };
            _ = c.nghttp2_submit_settings(sess, c.NGHTTP2_FLAG_NONE, &iv, iv.len);
            self.flushH2Tx(slot);
            return true;
        }

        fn stepSlotH2(self: *Self, idx: usize, now_ns: i64) void {
            if (comptime !use_h2) return;
            const slot = &self.slots[idx];
            const h2_sess = slot.h2_sess orelse return;
            slot.h2_cb_ctx.pump = self;
            slot.h2_cb_ctx.slot_idx = @intCast(idx);
            slot.h2_cb_ctx.now_ns = now_ns;

            var tmp: [8192]u8 = undefined;
            var reads: u32 = 0;
            while (reads < 16) : (reads += 1) {
                if (self.ev_count >= max_events or slot.hasReadyH2Stream()) {
                    slot.backpressure_paused = true;
                    break;
                }
                switch (slot.filter.readPlain(&tmp)) {
                    .bytes => |n| {
                        slot.last_activity_ns = now_ns;
                        const consumed = c.nghttp2_session_mem_recv2(h2_sess, &tmp, n);
                        if (consumed < 0) {
                            self.releaseSlot(slot, true, .tls_error);
                            return;
                        }
                    },
                    .want_io => break,
                    .eof, .err => {
                        self.releaseSlot(slot, true, .peer_eof);
                        return;
                    },
                }
            }
            self.flushH2Tx(slot);
        }

        fn stepSlot(self: *Self, idx: usize, now_ns: i64) void {
            const slot = &self.slots[idx];
            if (!slot.active or !slot.proxy_v2_done) return;

            if (!slot.handshake_done) {
                switch (slot.filter.stepHandshake()) {
                    .ready => {
                        slot.handshake_done = true;
                        slot.last_activity_ns = now_ns;
                        if (comptime use_h2) {
                            if (self.cfg.enable_h2 and std.mem.eql(u8, slot.filter.selectedAlpn(), "h2")) {
                                if (!self.initSlotH2(idx, now_ns)) {
                                    self.releaseSlot(slot, true, .tls_error);
                                    return;
                                }
                            }
                        }
                    },
                    .want_io => {},
                    .err => {
                        self.drainFilterIntoTx(slot);
                        self.releaseSlot(slot, true, .tls_error);
                        return;
                    },
                }
            }

            if (slot.handshake_done) {
                if (slot.mode == .http2) {
                    if (comptime use_h2) {
                        self.stepSlotH2(idx, now_ns);
                        if (!slot.active) return;
                    }
                } else if (slot.mode == .websocket) {
                    self.stepSlotWebSocket(slot, now_ns);
                    if (!slot.active) return;
                } else if (slot.mode == .http1 and !slot.hasPendingH1Request() and (!slot.close_after_flush or slot.retained_for_drain)) {
                    var reads: u32 = 0;
                    while (reads < 16 and slot.req_len < slot.req_buf.len) : (reads += 1) {
                        switch (slot.filter.readPlain(slot.req_buf[slot.req_len..])) {
                            .bytes => |n| {
                                slot.req_len += @intCast(n);
                                slot.last_activity_ns = now_ns;
                            },
                            .want_io => break,
                            .eof, .err => {
                                if (slot.req_len == 0) {
                                    self.releaseSlot(slot, true, .peer_eof);
                                    return;
                                }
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
                        const parsed = http_wire.parseHttp1Head(head_slice) catch |err| switch (err) {
                            error.Incomplete => {
                                self.drainFilterIntoTx(slot);
                                return;
                            },
                            error.HeadersTooLarge, error.TooManyHeaders => {
                                self.sendImmediateError(
                                    slot,
                                    "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 17\r\nConnection: close\r\n\r\nheaders too large",
                                    .bad_request,
                                );
                                return;
                            },
                            else => {
                                self.sendImmediateError(
                                    slot,
                                    "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request",
                                    .bad_request,
                                );
                                return;
                            },
                        };

                        if (parsed.chunked) {
                            slot.req_chunked = true;
                            slot.expected_req_len = parsed.body_offset;
                        } else {
                            const cl = parsed.content_length orelse 0;
                            if (cl > self.cfg.max_body_bytes or @as(u64, parsed.body_offset) + cl > slot.req_buf.len) {
                                self.sendImmediateError(
                                    slot,
                                    "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 17\r\nConnection: close\r\n\r\npayload too large",
                                    .payload_too_large,
                                );
                                return;
                            }
                            slot.expected_req_len = @intCast(@as(u64, parsed.body_offset) + cl);
                        }
                    }

                    if (slot.req_chunked) {
                        const body_off: usize = slot.expected_req_len orelse 0;
                        const encoded_body = slot.req_buf[body_off..slot.req_len];
                        var dec_buf: [req_buf_bytes]u8 = undefined;
                        var dec = http_wire.ChunkedDecoder{};
                        const res = dec.feed(encoded_body, &dec_buf) catch {
                            self.sendImmediateError(
                                slot,
                                "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request",
                                .bad_request,
                            );
                            return;
                        };
                        if (res.written > self.cfg.max_body_bytes) {
                            self.sendImmediateError(
                                slot,
                                "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 17\r\nConnection: close\r\n\r\npayload too large",
                                .payload_too_large,
                            );
                            return;
                        }
                        if (dec.isDone()) {
                            if (res.consumed != encoded_body.len) {
                                self.sendImmediateError(
                                    slot,
                                    "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request",
                                    .bad_request,
                                );
                                return;
                            }
                            const final_len: u32 = normalizeDechunkedRequest(
                                &slot.req_buf,
                                body_off,
                                dec_buf[0..res.written],
                            ) orelse {
                                self.sendImmediateError(
                                    slot,
                                    "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request",
                                    .bad_request,
                                );
                                return;
                            };
                            slot.req_len = final_len;
                            slot.expected_req_len = final_len;
                            slot.req_chunked = false;
                            slot.retained_for_drain = false;
                            slot.ready_raw_len = final_len;
                            slot.ready_now_ns = now_ns;
                            if (!slot.pending_close and !slot.pending_connected and self.tryPushEvent(.{ .http_request = .{
                                .conn_id = slot.conn_id,
                                .slot_idx = @intCast(idx),
                                .raw_len = final_len,
                                .now_ns = now_ns,
                                .peer_addr = slot.peer_addr,
                            } })) {
                                slot.request_ready = false;
                                slot.request_dispatched = true;
                            } else {
                                slot.request_ready = true;
                            }
                        } else if (slot.req_len >= slot.req_buf.len) {
                            self.sendImmediateError(
                                slot,
                                "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 17\r\nConnection: close\r\n\r\npayload too large",
                                .payload_too_large,
                            );
                            return;
                        }
                    } else if (slot.expected_req_len) |exp| {
                        if (slot.req_len >= exp) {
                            slot.retained_for_drain = false;
                            slot.ready_raw_len = exp;
                            slot.ready_now_ns = now_ns;
                            if (!slot.pending_close and !slot.pending_connected and self.tryPushEvent(.{ .http_request = .{
                                .conn_id = slot.conn_id,
                                .slot_idx = @intCast(idx),
                                .raw_len = exp,
                                .now_ns = now_ns,
                                .peer_addr = slot.peer_addr,
                            } })) {
                                slot.request_ready = false;
                                slot.request_dispatched = true;
                            } else {
                                slot.request_ready = true;
                            }
                        }
                    }
                }
            }

            self.pumpBodyStream(slot);
            if (!slot.active) return;
            self.drainFilterIntoTx(slot);
            self.flushPendingEvents();
        }

        pub fn stepPoll(
            self: *Self,
            io: std.Io,
            listener: *core_io.os_driver.TcpListener,
            poll_timeout_ms: i32,
            now_ns: i64,
        ) void {
            self.flushPendingEvents();

            const listener_token = std.math.maxInt(usize);
            var p = core_io.poller.Poller(max_conns + 1){};
            const can_accept = self.accept_enabled and self.active_conns < max_conns and self.ev_count < max_events and core_io.poller.isValid(listener.handle());
            if (can_accept) {
                _ = p.add(listener.handle(), listener_token, true, false);
            }

            const start_cursor: usize = self.rr_cursor;
            const want_read_all = self.ev_count < max_events;
            for (0..max_conns) |offset| {
                const idx: usize = (start_cursor + offset) % max_conns;
                const slot = &self.slots[idx];
                if (!slot.active or !core_io.poller.isValid(slot.fd)) continue;
                if (slot.mode == .http2) {
                    self.flushH2Tx(slot);
                    if (!slot.active) continue;
                }
                self.pumpBodyStream(slot);
                if (!slot.active) continue;
                self.drainFilterIntoTx(slot);
                if ((slot.close_after_flush or slot.peer_read_eof) and !slot.retained_for_drain and !slot.hasPendingH1Request() and !slot.hasDispatchedH2Stream() and !slot.hasPendingTx()) {
                    const reason: CloseReason = if (slot.close_after_flush) slot.close_reason else .peer_eof;
                    self.releaseSlot(slot, true, reason);
                    continue;
                }
                const h1_busy = slot.mode == .http1 and slot.hasPendingH1Request();
                const h2_busy = if (comptime use_h2) (slot.mode == .http2 and slot.hasReadyH2Stream()) else false;
                const want_read = want_read_all and !slot.peer_read_eof and (!slot.close_after_flush or slot.retained_for_drain) and !h1_busy and !h2_busy;
                const want_write = slot.wantsSocketWrite();
                if (!want_read and !want_write) continue;
                _ = p.add(slot.fd, idx, want_read, want_write);
            }

            if (p.len > 0) {
                const ready = p.wait(poll_timeout_ms);
                if (ready > 0) {
                    var made_progress = false;
                    var rx_buf: [8192]u8 = undefined;
                    for (0..p.len) |fi| {
                        const ev = p.entry(fi);
                        if (ev.token == listener_token) {
                            if (ev.readable and self.accept_enabled and self.active_conns < max_conns and self.ev_count < max_events) {
                                switch (core_io.poller.acceptPeerNonBlocking(listener.handle())) {
                                    .accepted => |peer| {
                                        made_progress = true;
                                        _ = self.openConnWithFdAndPeer(peer.handle, .{ .ip_v4 = peer.ip_v4, .port = peer.port }, now_ns) catch {
                                            core_io.poller.closeSocket(peer.handle);
                                        };
                                    },
                                    .would_block, .err => {},
                                }
                            }
                            continue;
                        }
                        if (!ev.readable and !ev.writable and !ev.err) continue;
                        const slot = &self.slots[ev.token];
                        if (!slot.active or !core_io.poller.isValid(slot.fd)) continue;

                        if (ev.err) {
                            made_progress = true;
                            self.releaseSlot(slot, true, .peer_eof);
                            self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                            continue;
                        }

                        if (ev.readable and self.ev_count < max_events) {
                            switch (core_io.poller.recvNonBlocking(slot.fd, &rx_buf)) {
                                .bytes => |n| {
                                    made_progress = true;
                                    _ = self.feedRaw(slot.conn_id, rx_buf[0..n], now_ns) catch {};
                                    self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                                },
                                .eof => {
                                    made_progress = true;
                                    slot.peer_read_eof = true;
                                    slot.retained_for_drain = false;
                                    if (!slot.proxy_v2_done) {
                                        const reason: CloseReason = if (self.proxy_v2_mode == .required or slot.proxy_v2_len > 0) .bad_request else .peer_eof;
                                        self.releaseSlot(slot, true, reason);
                                        self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                                        continue;
                                    }
                                    if (!slot.hasPendingTx() and !slot.hasPendingH1Request() and !slot.hasDispatchedH2Stream()) {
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
                                self.flushH2Tx(slot);
                                if (!slot.active) continue;
                            }
                            self.pumpBodyStream(slot);
                            if (!slot.active) continue;
                            self.drainFilterIntoTx(slot);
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
                                            self.pumpBodyStream(slot);
                                            if (!slot.active) continue;
                                            self.drainFilterIntoTx(slot);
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
                            if ((slot.close_after_flush or slot.peer_read_eof) and !slot.retained_for_drain and !slot.hasPendingH1Request() and !slot.hasDispatchedH2Stream() and !slot.hasPendingTx()) {
                                made_progress = true;
                                const reason: CloseReason = if (slot.close_after_flush) slot.close_reason else .peer_eof;
                                self.releaseSlot(slot, true, reason);
                                self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                            }
                        }
                    }

                    if (!made_progress and poll_timeout_ms > 0) {
                        io.sleep(std.Io.Duration.fromMilliseconds(@intCast(@min(poll_timeout_ms, 5))), .awake) catch {};
                    }
                }
            } else if (poll_timeout_ms > 0) {
                io.sleep(std.Io.Duration.fromMilliseconds(@intCast(poll_timeout_ms)), .awake) catch {};
            }

            _ = self.tick(now_ns);
        }
    };
}

/// Pure-Zig non-blocking HTTP/1.1 + WebSocket (`ws://`) + SSE + streaming `BodySource` pump (0 C deps).
pub fn HttpPump(comptime max_conns: u32, comptime max_events: u32) type {
    return StreamPump(PassThroughFilter, max_conns, max_events);
}

test "HTTP/1 response handoff reports its formatted status and releases the replaced stream" {
    var pump = try HttpPump(2, 8).init(std.testing.io, .{});
    defer pump.deinit();

    const request = "GET / HTTP/1.1\r\nHost: local\r\n\r\n";
    const conn = try pump.openConn(0);
    _ = try pump.feedRaw(conn, request, 0);
    while (pump.pollEvent()) |_| {}
    const Producer = struct {
        fn next(_: *anyopaque, _: []u8) anyerror!?u32 {
            unreachable; // The fallback has its own fixed body.
        }

        fn release(ctx: *anyopaque) void {
            const releases: *usize = @ptrCast(@alignCast(ctx));
            releases.* += 1;
        }
    };
    var releases: usize = 0;
    var resp = http_server.Response{
        .status = 201,
        .body = .{ .stream = .{ .ctx = &releases, .nextFn = Producer.next, .releaseFn = Producer.release } },
    };
    const notes: [12 * 1024]u8 = @splat('a');
    try std.testing.expect(resp.addHeader("Example-Notes", &notes));
    try std.testing.expectEqual(@as(u16, 500), try pump.respondStreamWithStatus(conn, 0, &resp));
    var wire: [256]u8 = undefined;
    const n = pump.drainRaw(conn, &wire);
    try std.testing.expect(std.mem.startsWith(u8, wire[0..n], "HTTP/1.1 500 Internal Server Error\r\n"));
    try std.testing.expectEqual(@as(usize, 1), releases);

    const next = try pump.openConn(1);
    _ = try pump.feedRaw(next, request, 1);
    while (pump.pollEvent()) |_| {}
    var created = http_server.Response{ .status = 201 };
    created.body = .{ .stream = .{ .ctx = &created.status, .nextFn = struct {
        fn end(ctx: *anyopaque, _: []u8) anyerror!?u32 {
            const next_status: *u16 = @ptrCast(@alignCast(ctx));
            next_status.* = 204;
            return null;
        }
    }.end } };
    try std.testing.expectEqual(@as(u16, 201), try pump.respondStreamWithStatus(next, 0, &created));
    try std.testing.expectEqual(@as(u16, 204), created.status);
    try std.testing.expect(std.mem.startsWith(u8, wire[0..pump.drainRaw(next, &wire)], "HTTP/1.1 201 "));
}

test "HttpPump (StreamPump(PassThroughFilter)) serves HTTP/1.1, chunked requests, PROXY v2, ws:// echo, and SSE with zero C deps" {
    const io = std.testing.io;

    const PlainApp = http_server.Server(.{
        .routes = &.{
            .{
                .method = .GET,
                .path = "/hi",
                .handler = struct {
                    fn handle(_: *const http_server.RequestContext) http_server.Response {
                        return .{ .status = 200, .content_type = "text/plain", .body = .{ .slice = "plain-ok" } };
                    }
                }.handle,
            },
            .{
                .method = .POST,
                .path = "/echo",
                .handler = struct {
                    fn handle(ctx: *const http_server.RequestContext) http_server.Response {
                        return .{ .status = 200, .content_type = "text/plain", .body = .{ .slice = ctx.body } };
                    }
                }.handle,
            },
        },
    });

    var app: PlainApp = .{};
    var pump = try HttpPump(4, 32).init(io, .{ .idle_timeout_ns = 10_000_000_000 });
    defer pump.deinit();

    // 1. Plain HTTP/1.1 dispatch
    const c1 = try pump.openConn(0);
    _ = try pump.feedRaw(c1, "GET /hi HTTP/1.1\r\nHost: local\r\n\r\n", 10);
    var scratch: [256]u8 = undefined;
    while (pump.pollEvent()) |ev| {
        switch (ev) {
            .http_request => |r| try pump.dispatchApp(PlainApp, &app, null, r, &scratch),
            else => {},
        }
    }
    var out: [512]u8 = undefined;
    const n1 = pump.drainRaw(c1, &out);
    try std.testing.expect(std.mem.endsWith(u8, out[0..n1], "\r\n\r\nplain-ok"));

    // 2. Plain ws:// upgrade + masked frame echo (0 C deps!)
    const c2 = try pump.openConn(20);
    _ = try pump.feedRaw(c2, "GET /ws HTTP/1.1\r\nHost: local\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n", 25);
    while (pump.pollEvent()) |ev| {
        switch (ev) {
            .http_request => |r| try pump.upgradeWebSocket(r.conn_id, "dGhlIHNhbXBsZSBub25jZQ=="),
            else => {},
        }
    }
    const n2 = pump.drainRaw(c2, &out);
    try std.testing.expect(std.mem.indexOf(u8, out[0..n2], "101 Switching Protocols") != null);

    const masked_hi = [_]u8{ 0x81, 0x82, 0x37, 0xFA, 0x21, 0x3D, 'H' ^ 0x37, 'i' ^ 0xFA };
    _ = try pump.feedRaw(c2, &masked_hi, 30);
    while (pump.pollEvent()) |ev| {
        switch (ev) {
            .ws_frame => |wf| {
                try std.testing.expectEqualStrings("Hi", wf.slice());
                try pump.sendWsFrame(wf.conn_id, .text, "ws-plain-ok");
            },
            else => {},
        }
    }
    const n3 = pump.drainRaw(c2, &out);
    try std.testing.expect(std.mem.indexOf(u8, out[0..n3], "ws-plain-ok") != null);

    // 3. Immediate 413 error releases slot as soon as output drains and ignores trailing bytes.
    const c3 = try pump.openConn(40);
    _ = try pump.feedRaw(c3, "POST /hi HTTP/1.1\r\nHost: local\r\nContent-Length: 99999999\r\n\r\n", 45);
    const n4 = pump.drainRaw(c3, &out);
    try std.testing.expect(std.mem.indexOf(u8, out[0..n4], "413 Payload Too Large") != null);
    var saw_413_close = false;
    while (pump.pollEvent()) |ev| {
        if (ev == .closed and ev.closed.conn_id == c3 and ev.closed.reason == .payload_too_large) {
            saw_413_close = true;
        }
    }
    try std.testing.expect(saw_413_close);

    // 4. Trailing bytes arriving after respond() before drainRaw() do not re-dispatch the completed request.
    const c4 = try pump.openConn(50);
    try std.testing.expect(pump.isLocalControlPeer(c4));
    _ = try pump.feedRaw(c4, "GET /hi HTTP/1.1\r\nHost: local\r\n\r\n", 55);
    var dispatch_count: usize = 0;
    while (pump.pollEvent()) |ev| {
        if (ev == .http_request and ev.http_request.conn_id == c4) {
            dispatch_count += 1;
            try pump.dispatchApp(PlainApp, &app, null, ev.http_request, &scratch);
        }
    }
    try std.testing.expectEqual(@as(usize, 1), dispatch_count);
    _ = try pump.feedRaw(c4, "GET /hi HTTP/1.1\r\nHost: local\r\n\r\n", 60);
    while (pump.pollEvent()) |ev| {
        if (ev == .http_request and ev.http_request.conn_id == c4) {
            dispatch_count += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 1), dispatch_count);
    _ = pump.drainRaw(c4, &out);

    // 5. Chunked HTTP/1.1 request body + pre-TLS PROXY v2 header extraction gated by trusted proxy allowlist.
    pump.setProxyV2Mode(.required);
    try pump.allowTrustedProxyIpv4(.{ 127, 0, 0, 1 }, 32);
    const c5 = try pump.openConn(70);
    try std.testing.expect(!pump.isLocalControlPeer(c5));
    var pv2_buf: [core_io.proxy_v2.inet4_header_bytes]u8 = undefined;
    const pv2_hdr = try core_io.proxy_v2.encode(.proxy, .stream, .{
        .inet4 = .{ .src_ip = .{ 203, 0, 113, 99 }, .dst_ip = .{ 10, 0, 0, 1 }, .src_port = 44444, .dst_port = 443 },
    }, &pv2_buf);
    _ = try pump.feedRaw(c5, pv2_hdr, 71);
    _ = try pump.feedRaw(c5, "POST /echo HTTP/1.1\r\nHost: local\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n-world\r\n0\r\n\r\n", 75);
    var saw_chunked = false;
    while (pump.pollEvent()) |ev| {
        if (ev == .http_request and ev.http_request.conn_id == c5) {
            saw_chunked = true;
            try std.testing.expect(!pump.isLocalControlPeer(c5));
            try std.testing.expectEqual([4]u8{ 203, 0, 113, 99 }, ev.http_request.peer_addr.ip_v4);
            try std.testing.expectEqual(@as(u16, 44444), ev.http_request.peer_addr.port);
            try pump.dispatchApp(PlainApp, &app, null, ev.http_request, &scratch);
        }
    }
    try std.testing.expect(saw_chunked);
    const n5 = pump.drainRaw(c5, &out);
    try std.testing.expect(std.mem.endsWith(u8, out[0..n5], "\r\n\r\nhello-world"));

    // Untrusted peer in .required mode is rejected immediately at accept/open without allocating a slot.
    try std.testing.expectError(
        error.UntrustedProxyPeer,
        pump.openConnWithPeer(.{ .ip_v4 = .{ 198, 51, 100, 77 }, .port = 51000 }, 80),
    );
}

test "HttpPump aborts HTTP/1.1 chunked response without 0-chunk terminator when stream producer fails" {
    const io = std.testing.io;
    var pump = try HttpPump(4, 16).init(io, .{});
    defer pump.deinit();

    const ProducerCtx = struct {
        step: u32 = 0,
        fail_on_second: bool = true,
        released_count: u32 = 0,

        fn next(ctx_ptr: *anyopaque, out: []u8) anyerror!?u32 {
            const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
            self.step += 1;
            if (self.step == 1) {
                @memcpy(out[0..4], "abcd");
                return 4;
            }
            if (self.fail_on_second) {
                return error.UpstreamReadFailed;
            }
            return null;
        }

        fn release(ctx_ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
            self.released_count += 1;
        }
    };

    // 1. Failing producer: emits "4\r\nabcd\r\n" on call 1, fails on call 2.
    // Must NOT emit "0\r\n\r\n", must call releaseFn exactly once, increment body_stream_errors,
    // and close the connection with CloseReason.body_stream_error.
    var failing_ctx = ProducerCtx{ .fail_on_second = true };
    const cid1 = try pump.openConn(100);
    _ = pump.pollEvent(); // .connected
    const raw_req = "GET /stream HTTP/1.1\r\nHost: localhost\r\n\r\n";
    _ = try pump.feedRaw(cid1, raw_req, 110);
    const req_ev1 = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(req_ev1 == .http_request);

    var resp1 = http_server.Response{
        .status = 200,
        .content_type = "text/plain",
        .body = .{ .stream = .{
            .ctx = &failing_ctx,
            .nextFn = ProducerCtx.next,
            .releaseFn = ProducerCtx.release,
        } },
    };
    try pump.respond(cid1, &resp1);

    var wire_buf1: [2048]u8 = undefined;
    var total1: usize = 0;
    while (true) {
        const n = pump.drainRaw(cid1, wire_buf1[total1..]);
        if (n == 0) break;
        total1 += n;
    }
    const wire1 = wire_buf1[0..total1];
    try std.testing.expect(std.mem.indexOf(u8, wire1, "4\r\nabcd\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire1, "0\r\n\r\n") == null);
    try std.testing.expectEqual(@as(u32, 1), failing_ctx.released_count);
    try std.testing.expectEqual(@as(u64, 1), pump.body_stream_errors);

    const close_ev1 = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(close_ev1 == .closed);
    try std.testing.expectEqual(CloseReason.body_stream_error, close_ev1.closed.reason);

    // 2. Normal EOF producer: emits "4\r\nabcd\r\n" on call 1, returns null on call 2.
    // Must emit "0\r\n\r\n" and close with CloseReason.response_sent.
    var ok_ctx = ProducerCtx{ .fail_on_second = false };
    const cid2 = try pump.openConn(200);
    _ = pump.pollEvent(); // .connected
    _ = try pump.feedRaw(cid2, raw_req, 210);
    _ = pump.pollEvent(); // .http_request

    var resp2 = http_server.Response{
        .status = 200,
        .content_type = "text/plain",
        .body = .{ .stream = .{
            .ctx = &ok_ctx,
            .nextFn = ProducerCtx.next,
            .releaseFn = ProducerCtx.release,
        } },
    };
    try pump.respond(cid2, &resp2);

    var wire_buf2: [2048]u8 = undefined;
    var total2: usize = 0;
    while (true) {
        const n = pump.drainRaw(cid2, wire_buf2[total2..]);
        if (n == 0) break;
        total2 += n;
    }
    const wire2 = wire_buf2[0..total2];
    try std.testing.expect(std.mem.indexOf(u8, wire2, "4\r\nabcd\r\n0\r\n\r\n") != null);
    try std.testing.expectEqual(@as(u32, 1), ok_ctx.released_count);
    try std.testing.expectEqual(@as(u64, 1), pump.body_stream_errors);

    const close_ev2 = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(close_ev2 == .closed);
    try std.testing.expectEqual(CloseReason.response_sent, close_ev2.closed.reason);
}

test "HttpPump handles first-call producer failure and reentrant releaseFn calling closeConn" {
    const Pump = HttpPump(4, 16);
    var pump = try Pump.init(std.testing.io, .{});
    defer pump.deinit();

    const FirstFailCtx = struct {
        released_count: u32 = 0,
        fn next(_: *anyopaque, _: []u8) anyerror!?u32 {
            return error.StreamBroken;
        }
        fn release(ctx_ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
            self.released_count += 1;
        }
    };

    const raw_req = "GET /fail-first HTTP/1.1\r\nHost: localhost\r\n\r\n";

    // 1. Producer fails on first call before emitting any body chunk.
    var first_fail = FirstFailCtx{};
    const cid1 = try pump.openConn(100);
    _ = pump.pollEvent();
    _ = try pump.feedRaw(cid1, raw_req, 110);
    _ = pump.pollEvent();

    var resp1 = http_server.Response{
        .status = 200,
        .content_type = "text/plain",
        .body = .{ .stream = .{
            .ctx = &first_fail,
            .nextFn = FirstFailCtx.next,
            .releaseFn = FirstFailCtx.release,
        } },
    };
    try pump.respond(cid1, &resp1);

    var wire_buf1: [2048]u8 = undefined;
    var total1: usize = 0;
    while (true) {
        const n = pump.drainRaw(cid1, wire_buf1[total1..]);
        if (n == 0) break;
        total1 += n;
    }
    const wire1 = wire_buf1[0..total1];
    try std.testing.expect(std.mem.indexOf(u8, wire1, "Transfer-Encoding: chunked") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire1, "0\r\n\r\n") == null);
    try std.testing.expectEqual(@as(u32, 1), first_fail.released_count);
    try std.testing.expectEqual(@as(u64, 1), pump.body_stream_errors);
    const close_ev1 = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(close_ev1 == .closed);
    try std.testing.expectEqual(CloseReason.body_stream_error, close_ev1.closed.reason);

    // 2. Reentrant releaseFn calling pump.closeConn(conn_id) must not double-release or underflow active_conns.
    const ReentrantCtx = struct {
        pump_ptr: *Pump,
        conn_id: ConnId,
        released_count: u32 = 0,
        fn next(_: *anyopaque, _: []u8) anyerror!?u32 {
            return error.StreamBroken;
        }
        fn release(ctx_ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
            self.released_count += 1;
            self.pump_ptr.closeConn(self.conn_id);
        }
    };

    const cid2 = try pump.openConn(200);
    _ = pump.pollEvent();
    _ = try pump.feedRaw(cid2, raw_req, 210);
    _ = pump.pollEvent();

    var reentrant_ctx = ReentrantCtx{ .pump_ptr = &pump, .conn_id = cid2 };
    var resp2 = http_server.Response{
        .status = 200,
        .content_type = "text/plain",
        .body = .{ .stream = .{
            .ctx = &reentrant_ctx,
            .nextFn = ReentrantCtx.next,
            .releaseFn = ReentrantCtx.release,
        } },
    };
    try pump.respond(cid2, &resp2);

    try std.testing.expectEqual(@as(u32, 1), reentrant_ctx.released_count);
    try std.testing.expectEqual(@as(u32, 0), pump.active_conns);
    try std.testing.expectEqual(@as(u64, 2), pump.body_stream_errors);
    const close_ev2 = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(close_ev2 == .closed);
    try std.testing.expectEqual(CloseReason.app_closed, close_ev2.closed.reason);
    try std.testing.expect(pump.pollEvent() == null);
}

test "HttpPump aborts short file_region read without hanging" {
    if (comptime builtin.os.tag == .windows) return;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    try tmp.dir.writeFile(io, .{ .sub_path = "short.bin", .data = "abcd" });
    var file = try tmp.dir.openFile(io, "short.bin", .{});
    defer file.close(io);

    const Pump = HttpPump(4, 16);
    var pump = try Pump.init(std.testing.io, .{});
    defer pump.deinit();

    const cid = try pump.openConn(100);
    _ = pump.pollEvent();
    _ = try pump.feedRaw(cid, "GET /file HTTP/1.1\r\nHost: localhost\r\n\r\n", 110);
    _ = pump.pollEvent();

    var resp = http_server.Response{
        .status = 200,
        .content_type = "application/octet-stream",
        .body = .{ .file_region = .{ .fd = file.handle, .offset = 0, .len = 16 } },
    };
    try pump.respond(cid, &resp);

    var wire_buf: [2048]u8 = undefined;
    var total: usize = 0;
    while (true) {
        const n = pump.drainRaw(cid, wire_buf[total..]);
        if (n == 0) break;
        total += n;
    }
    const wire = wire_buf[0..total];
    try std.testing.expect(std.mem.indexOf(u8, wire, "Content-Length: 16\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, wire, "\r\n\r\nabcd"));
    try std.testing.expectEqual(@as(u64, 1), pump.body_stream_errors);
    const close_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(close_ev == .closed);
    try std.testing.expectEqual(CloseReason.body_stream_error, close_ev.closed.reason);
}

test "HttpPump stepPoll aborts failing stream over live socket and preserves response across peer write half-close" {
    if (comptime builtin.os.tag == .windows) return;

    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
    defer listener.close(io);
    _ = listener.setListenerNonBlocking();

    const Pump = HttpPump(4, 32);
    var pump = try Pump.init(std.testing.io, .{});
    defer pump.deinit();

    // Part A: Live-socket failing streaming producer omits "0\r\n\r\n" and closes cleanly with body_stream_error.
    const FailProducer = struct {
        calls: u32 = 0,
        released: u32 = 0,
        fn next(ctx_ptr: *anyopaque, out: []u8) anyerror!?u32 {
            const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
            self.calls += 1;
            if (self.calls == 1) {
                @memcpy(out[0..4], "abcd");
                return 4;
            }
            return error.StreamBroken;
        }
        fn release(ctx_ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
            self.released += 1;
        }
    };

    var client_a = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    defer client_a.close(io);
    try client_a.writeAll(io, "GET /fail HTTP/1.1\r\nHost: localhost\r\n\r\n");

    var producer_a = FailProducer{};
    var responded_a = false;
    var closed_a: ?CloseReason = null;
    var client_buf_a: [2048]u8 = undefined;
    var client_len_a: usize = 0;

    var step_i: u32 = 0;
    while (step_i < 200 and closed_a == null) : (step_i += 1) {
        pump.stepPoll(io, &listener, 5, @as(i64, step_i) * 1_000_000);
        while (pump.pollEvent()) |ev| {
            switch (ev) {
                .http_request => |req_ev| {
                    if (!responded_a) {
                        var resp = http_server.Response{
                            .status = 200,
                            .content_type = "text/plain",
                            .body = .{ .stream = .{
                                .ctx = &producer_a,
                                .nextFn = FailProducer.next,
                                .releaseFn = FailProducer.release,
                            } },
                        };
                        try pump.respond(req_ev.conn_id, &resp);
                        responded_a = true;
                    }
                },
                .closed => |ce| closed_a = ce.reason,
                else => {},
            }
        }
        if (responded_a and client_len_a < client_buf_a.len) {
            switch (core_io.poller.recvNonBlocking(client_a.handle(), client_buf_a[client_len_a..])) {
                .bytes => |n| client_len_a += n,
                else => {},
            }
        }
    }
    while (client_len_a < client_buf_a.len) {
        const n = client_a.read(io, client_buf_a[client_len_a..]) catch 0;
        if (n == 0) break;
        client_len_a += n;
    }
    const wire_a = client_buf_a[0..client_len_a];
    try std.testing.expectEqual(@as(?CloseReason, .body_stream_error), closed_a);
    try std.testing.expectEqual(@as(u32, 1), producer_a.released);
    try std.testing.expect(std.mem.indexOf(u8, wire_a, "4\r\nabcd\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire_a, "0\r\n\r\n") == null);

    // Part B: Peer sends a complete HTTP/1.1 request and immediately shuts down its write half (FIN).
    // Server must still flush the full queued response before closing.
    var client_b = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    defer client_b.close(io);
    try client_b.writeAll(io, "GET /halfclose HTTP/1.1\r\nHost: localhost\r\n\r\n");
    _ = std.posix.system.shutdown(client_b.handle(), std.posix.SHUT.WR);

    var responded_b = false;
    var closed_b: ?CloseReason = null;
    var client_buf_b: [2048]u8 = undefined;
    var client_len_b: usize = 0;

    step_i = 0;
    while (step_i < 200 and closed_b == null) : (step_i += 1) {
        pump.stepPoll(io, &listener, 5, 1_000_000_000 + @as(i64, step_i) * 1_000_000);
        while (pump.pollEvent()) |ev| {
            switch (ev) {
                .http_request => |req_ev| {
                    if (!responded_b) {
                        var resp = http_server.Response{
                            .status = 200,
                            .content_type = "text/plain",
                            .body = .{ .slice = "half-close-ok" },
                        };
                        try pump.respond(req_ev.conn_id, &resp);
                        responded_b = true;
                    }
                },
                .closed => |ce| closed_b = ce.reason,
                else => {},
            }
        }
        if (responded_b and client_len_b < client_buf_b.len) {
            switch (core_io.poller.recvNonBlocking(client_b.handle(), client_buf_b[client_len_b..])) {
                .bytes => |n| client_len_b += n,
                else => {},
            }
        }
    }
    while (client_len_b < client_buf_b.len) {
        const n = client_b.read(io, client_buf_b[client_len_b..]) catch 0;
        if (n == 0) break;
        client_len_b += n;
    }
    const wire_b = client_buf_b[0..client_len_b];
    try std.testing.expect(responded_b);
    try std.testing.expectEqual(@as(?CloseReason, .response_sent), closed_b);
    try std.testing.expect(std.mem.indexOf(u8, wire_b, "200 OK") != null);
    try std.testing.expect(std.mem.endsWith(u8, wire_b, "\r\n\r\nhalf-close-ok"));

    // Part C: SSE client disconnects after beginSse; slot must release immediately on peer EOF.
    var client_c = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    try client_c.writeAll(io, "GET /events HTTP/1.1\r\nHost: localhost\r\n\r\n");
    var sse_started = false;
    var closed_c: ?CloseReason = null;
    step_i = 0;
    while (step_i < 200 and closed_c == null) : (step_i += 1) {
        pump.stepPoll(io, &listener, 5, 2_000_000_000 + @as(i64, step_i) * 1_000_000);
        while (pump.pollEvent()) |ev| {
            switch (ev) {
                .http_request => |req_ev| {
                    try pump.beginSse(req_ev.conn_id);
                    sse_started = true;
                },
                .closed => |ce| closed_c = ce.reason,
                else => {},
            }
        }
        if (sse_started) {
            var sse_rx: [256]u8 = undefined;
            _ = core_io.poller.recvNonBlocking(client_c.handle(), &sse_rx);
            client_c.close(io);
            sse_started = false;
        }
    }
    try std.testing.expectEqual(@as(?CloseReason, .peer_eof), closed_c);
    try std.testing.expectEqual(@as(u32, 0), pump.activeCount());
}

test "h2DataReadCb returns temporal callback failure on producer error and short file_region" {
    if (comptime !build_options.enable_h2) return;

    const FailCtx = struct {
        released: u32 = 0,
        fn next(_: *anyopaque, _: []u8) anyerror!?u32 {
            return error.StreamBroken;
        }
        fn release(ctx_ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
            self.released += 1;
        }
    };

    var ctx = FailCtx{};
    var st = H2StreamSlot{
        .active = true,
        .stream_id = 1,
        .body_stream = .{ .stream = .{
            .ctx = &ctx,
            .nextFn = FailCtx.next,
            .releaseFn = FailCtx.release,
        } },
    };
    var out_buf: [64]u8 = undefined;
    var flags: u32 = 0;
    var data_src = c.nghttp2_data_source{ .ptr = &st };
    const rc = h2DataReadCb(null, 1, &out_buf, out_buf.len, &flags, &data_src, null);
    try std.testing.expectEqual(@as(isize, c.NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE), rc);
    try std.testing.expectEqual(@as(u32, 1), ctx.released);
    try std.testing.expect(st.body_stream == .none);

    if (comptime builtin.os.tag != .windows) {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const io = std.testing.io;
        try tmp.dir.writeFile(io, .{ .sub_path = "short_h2.bin", .data = "xy" });
        var file = try tmp.dir.openFile(io, "short_h2.bin", .{});
        defer file.close(io);

        var st_file = H2StreamSlot{
            .active = true,
            .stream_id = 3,
            .body_stream = .{ .file_region = .{ .fd = file.handle, .offset = 0, .remaining = 10 } },
        };
        var file_src = c.nghttp2_data_source{ .ptr = &st_file };
        const r1 = h2DataReadCb(null, 3, &out_buf, out_buf.len, &flags, &file_src, null);
        try std.testing.expectEqual(@as(isize, 2), r1);
        const r2 = h2DataReadCb(null, 3, &out_buf, out_buf.len, &flags, &file_src, null);
        try std.testing.expectEqual(@as(isize, c.NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE), r2);
        try std.testing.expect(st_file.body_stream == .none);
    }
}

test "HttpPump suppresses response bodies on HEAD, 204, 304, and coerces 1xx terminal responses to 500 while releasing streams" {
    const io = std.testing.io;
    var pump = try HttpPump(4, 16).init(io, .{});
    defer pump.deinit();

    const StreamCtx = struct {
        released: u32 = 0,
        fn next(_: *anyopaque, out: []u8) anyerror!?u32 {
            @memcpy(out[0..5], "chunk");
            return 5;
        }
        fn release(ctx_ptr: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
            self.released += 1;
        }
    };

    var out: [512]u8 = undefined;

    // 1. HEAD request with nonempty slice preserves Content-Length and suppresses body bytes.
    {
        const c1 = try pump.openConn(10);
        _ = pump.pollEvent();
        _ = try pump.feedRaw(c1, "HEAD /doc HTTP/1.1\r\nHost: local\r\n\r\n", 15);
        _ = pump.pollEvent();
        const r200 = http_server.Response{ .status = 200, .body = .{ .slice = "hello-world" } };
        try pump.respond(c1, &r200);
        const n = pump.drainRaw(c1, &out);
        const wire = out[0..n];
        try std.testing.expect(std.mem.indexOf(u8, wire, "Content-Length: 11\r\n") != null);
        try std.testing.expect(std.mem.endsWith(u8, wire, "\r\n\r\n"));
        _ = pump.pollEvent();
    }

    // 2. 204 with streaming body omits Transfer-Encoding and Content-Length, suppresses body, and releases stream once.
    {
        var sctx = StreamCtx{};
        const c2 = try pump.openConn(20);
        _ = pump.pollEvent();
        _ = try pump.feedRaw(c2, "GET /nocontent HTTP/1.1\r\nHost: local\r\n\r\n", 25);
        _ = pump.pollEvent();
        const r204 = http_server.Response{
            .status = 204,
            .body = .{ .stream = .{ .ctx = &sctx, .nextFn = StreamCtx.next, .releaseFn = StreamCtx.release } },
        };
        try pump.respond(c2, &r204);
        try std.testing.expectEqual(@as(u32, 1), sctx.released);
        const n = pump.drainRaw(c2, &out);
        const wire = out[0..n];
        try std.testing.expect(std.mem.startsWith(u8, wire, "HTTP/1.1 204 No Content\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, wire, "Content-Length:") == null);
        try std.testing.expect(std.mem.indexOf(u8, wire, "Transfer-Encoding:") == null);
        try std.testing.expect(std.mem.endsWith(u8, wire, "\r\n\r\n"));
        _ = pump.pollEvent();
    }

    // 3. 1xx status passed to terminal respond() coerces to 500 Internal Server Error and releases stream once.
    {
        var sctx = StreamCtx{};
        const c3 = try pump.openConn(30);
        _ = pump.pollEvent();
        _ = try pump.feedRaw(c3, "GET /early HTTP/1.1\r\nHost: local\r\n\r\n", 35);
        _ = pump.pollEvent();
        const r103 = http_server.Response{
            .status = 103,
            .body = .{ .stream = .{ .ctx = &sctx, .nextFn = StreamCtx.next, .releaseFn = StreamCtx.release } },
        };
        try pump.respond(c3, &r103);
        try std.testing.expectEqual(@as(u32, 1), sctx.released);
        const n = pump.drainRaw(c3, &out);
        const wire = out[0..n];
        try std.testing.expect(std.mem.startsWith(u8, wire, "HTTP/1.1 500 Internal Server Error\r\n"));
        _ = pump.pollEvent();
    }
}

test "StreamPump accepts PROXY v2 headers carrying TLVs up to 1040 bytes across single and split reads" {
    const io = std.testing.io;

    const EchoApp = http_server.Server(.{
        .routes = &.{
            .{
                .method = .GET,
                .path = "/whoami",
                .handler = struct {
                    fn handle(_: *const http_server.RequestContext) http_server.Response {
                        return .{ .status = 200, .body = .{ .slice = "ok" } };
                    }
                }.handle,
            },
        },
    });
    var app = EchoApp{};
    var scratch: [1024]u8 = undefined;
    var out: [2048]u8 = undefined;

    var pump = try HttpPump(8, 16).init(io, .{});
    defer pump.deinit();
    pump.setProxyV2Mode(.required);
    try pump.allowTrustedProxyIpv4(.{ 127, 0, 0, 1 }, 32);

    // 1. IPv4 PROXY v2 header + 1012 bytes of TLVs (total payload = 1024, total frame = 1040 bytes)
    //    fed in a single buffer together with the HTTP/1.1 request.
    {
        var frame: [core_io.proxy_v2.header_bytes_max + 64]u8 = @splat(0);
        var base_hdr: [core_io.proxy_v2.inet4_header_bytes]u8 = undefined;
        const encoded = try core_io.proxy_v2.encode(.proxy, .stream, .{
            .inet4 = .{
                .src_ip = .{ 198, 51, 100, 42 },
                .dst_ip = .{ 10, 0, 0, 1 },
                .src_port = 51515,
                .dst_port = 443,
            },
        }, &base_hdr);
        @memcpy(frame[0..encoded.len], encoded);
        // Set declared payload length to max 1024 bytes (12-byte IPv4 addresses + 1012-byte TLV pad).
        std.mem.writeInt(u16, frame[14..16], @intCast(core_io.proxy_v2.payload_bytes_max), .big);
        const req = "GET /whoami HTTP/1.1\r\nHost: local\r\n\r\n";
        @memcpy(frame[core_io.proxy_v2.header_bytes_max .. core_io.proxy_v2.header_bytes_max + req.len], req);

        const c1 = try pump.openConn(100);
        const total_in = core_io.proxy_v2.header_bytes_max + req.len;
        const consumed = try pump.feedRaw(c1, frame[0..total_in], 101);
        try std.testing.expectEqual(total_in, consumed);

        var matched = false;
        while (pump.pollEvent()) |ev| {
            if (ev == .http_request and ev.http_request.conn_id == c1) {
                matched = true;
                try std.testing.expectEqual([4]u8{ 198, 51, 100, 42 }, ev.http_request.peer_addr.ip_v4);
                try std.testing.expectEqual(@as(u16, 51515), ev.http_request.peer_addr.port);
                try pump.dispatchApp(EchoApp, &app, null, ev.http_request, &scratch);
            }
        }
        try std.testing.expect(matched);
        const n_out = pump.drainRaw(c1, &out);
        try std.testing.expect(std.mem.endsWith(u8, out[0..n_out], "\r\n\r\nok"));
    }

    // 2. IPv6 PROXY v2 header + 64 bytes of TLVs (total payload = 100, total frame = 116 bytes > 52)
    //    fed 1 byte at a time, verifying native IPv6 peer address maps to 0.0.0.0:src_port.
    {
        var frame6: [core_io.proxy_v2.inet6_header_bytes + 64]u8 = @splat(0xAA);
        var base6: [core_io.proxy_v2.inet6_header_bytes]u8 = undefined;
        const src6 = [16]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9 };
        const dst6 = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
        const encoded6 = try core_io.proxy_v2.encode(.proxy, .stream, .{
            .inet6 = .{ .src_ip = src6, .dst_ip = dst6, .src_port = 60001, .dst_port = 8443 },
        }, &base6);
        @memcpy(frame6[0..encoded6.len], encoded6);
        std.mem.writeInt(u16, frame6[14..16], 36 + 64, .big);

        const c2 = try pump.openConn(200);
        for (frame6) |b| {
            const one = [1]u8{b};
            try std.testing.expectEqual(@as(usize, 1), try pump.feedRaw(c2, &one, 201));
        }
        const req = "GET /whoami HTTP/1.1\r\nHost: local\r\n\r\n";
        _ = try pump.feedRaw(c2, req, 202);

        var matched = false;
        while (pump.pollEvent()) |ev| {
            if (ev == .http_request and ev.http_request.conn_id == c2) {
                matched = true;
                try std.testing.expectEqual([4]u8{ 0, 0, 0, 0 }, ev.http_request.peer_addr.ip_v4);
                try std.testing.expectEqual(@as(u16, 60001), ev.http_request.peer_addr.port);
                try pump.dispatchApp(EchoApp, &app, null, ev.http_request, &scratch);
            }
        }
        try std.testing.expect(matched);
        _ = pump.drainRaw(c2, &out);
    }

    // 3. AF_UNIX PROXY v2 header (family = 0x3, stream = 0x1, payload = 216 bytes, total = 232 bytes > 52).
    {
        var unix_frame: [core_io.proxy_v2.header_fixed_bytes + 216]u8 = @splat(0);
        @memcpy(unix_frame[0..12], &core_io.proxy_v2.signature);
        unix_frame[12] = 0x21; // v2, PROXY
        unix_frame[13] = 0x31; // AF_UNIX, STREAM
        std.mem.writeInt(u16, unix_frame[14..16], 216, .big);

        const c3 = try pump.openConn(300);
        _ = try pump.feedRaw(c3, &unix_frame, 301);
        _ = try pump.feedRaw(c3, "GET /whoami HTTP/1.1\r\nHost: local\r\n\r\n", 302);

        var matched = false;
        while (pump.pollEvent()) |ev| {
            if (ev == .http_request and ev.http_request.conn_id == c3) {
                matched = true;
                try std.testing.expectEqual([4]u8{ 0, 0, 0, 0 }, ev.http_request.peer_addr.ip_v4);
                try std.testing.expectEqual(@as(u16, 0), ev.http_request.peer_addr.port);
                try pump.dispatchApp(EchoApp, &app, null, ev.http_request, &scratch);
            }
        }
        try std.testing.expect(matched);
        _ = pump.drainRaw(c3, &out);
    }
}

test "StreamPump PROXY v2 rejects oversized payloads, short AF_UNIX payloads, handles optional split-read fallback, and closes mid-header EOF" {
    const io = std.testing.io;

    const EchoApp = http_server.Server(.{
        .routes = &.{
            .{
                .method = .GET,
                .path = "/whoami",
                .handler = struct {
                    fn handle(_: *const http_server.RequestContext) http_server.Response {
                        return .{ .status = 200, .body = .{ .slice = "ok" } };
                    }
                }.handle,
            },
        },
    });
    var app = EchoApp{};
    var scratch: [1024]u8 = undefined;
    var out: [2048]u8 = undefined;

    var pump = try HttpPump(8, 16).init(io, .{});
    defer pump.deinit();
    pump.setProxyV2Mode(.required);
    try pump.allowTrustedProxyIpv4(.{ 127, 0, 0, 1 }, 32);

    // 1. Declared payload length > 1024 bytes (1025) closes immediately with .bad_request.
    {
        var oversized: [core_io.proxy_v2.header_fixed_bytes]u8 = @splat(0);
        @memcpy(oversized[0..12], &core_io.proxy_v2.signature);
        oversized[12] = 0x21; // v2, PROXY
        oversized[13] = 0x11; // AF_INET, STREAM
        std.mem.writeInt(u16, oversized[14..16], 1025, .big);

        const c_over = try pump.openConn(10);
        _ = try pump.feedRaw(c_over, &oversized, 11);
        var saw_bad = false;
        while (pump.pollEvent()) |ev| {
            if (ev == .closed and ev.closed.conn_id == c_over and ev.closed.reason == .bad_request) {
                saw_bad = true;
            }
        }
        try std.testing.expect(saw_bad);
    }

    // 2. AF_UNIX PROXY frame with < 216 payload bytes (10 bytes) closes with .bad_request.
    {
        var short_unix: [core_io.proxy_v2.header_fixed_bytes + 10]u8 = @splat(0);
        @memcpy(short_unix[0..12], &core_io.proxy_v2.signature);
        short_unix[12] = 0x21; // v2, PROXY
        short_unix[13] = 0x31; // AF_UNIX, STREAM
        std.mem.writeInt(u16, short_unix[14..16], 10, .big);

        const c_unix = try pump.openConn(20);
        _ = try pump.feedRaw(c_unix, &short_unix, 21);
        var saw_bad = false;
        while (pump.pollEvent()) |ev| {
            if (ev == .closed and ev.closed.conn_id == c_unix and ev.closed.reason == .bad_request) {
                saw_bad = true;
            }
        }
        try std.testing.expect(saw_bad);
    }

    // 3. .optional mode non-PROXY plaintext HTTP/1.1 fallback fed 1 byte at a time.
    {
        pump.setProxyV2Mode(.optional);
        const c_opt = try pump.openConn(30);
        const req = "GET /whoami HTTP/1.1\r\nHost: local\r\n\r\n";
        for (req) |b| {
            const one = [1]u8{b};
            try std.testing.expectEqual(@as(usize, 1), try pump.feedRaw(c_opt, &one, 31));
        }
        var matched = false;
        while (pump.pollEvent()) |ev| {
            if (ev == .http_request and ev.http_request.conn_id == c_opt) {
                matched = true;
                try pump.dispatchApp(EchoApp, &app, null, ev.http_request, &scratch);
            }
        }
        try std.testing.expect(matched);
        const n_out = pump.drainRaw(c_opt, &out);
        try std.testing.expect(std.mem.endsWith(u8, out[0..n_out], "\r\n\r\nok"));
    }

    // 4. Mid-header EOF in stepPoll over a live loopback socket closes as .bad_request.
    if (builtin.os.tag != .windows) {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);

        pump.setProxyV2Mode(.optional);
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        try cli.writeAll(io, core_io.proxy_v2.signature[0..6]);
        cli.close(io);

        var saw_bad_eof = false;
        for (0..30) |i| {
            pump.stepPoll(io, &listener, 5, 100 + @as(i64, @intCast(i)));
            while (pump.pollEvent()) |ev| {
                if (ev == .closed and ev.closed.reason == .bad_request) {
                    saw_bad_eof = true;
                }
            }
            if (saw_bad_eof) break;
        }
        try std.testing.expect(saw_bad_eof);
    }
}

test "StreamPump delivers HTTP/1.1 requests and deferred closes without loss when bounded event ring saturates" {
    const io = std.testing.io;

    const EchoApp = http_server.Server(.{
        .routes = &.{
            .{
                .method = .POST,
                .path = "/item",
                .handler = struct {
                    fn handle(ctx: *const http_server.RequestContext) http_server.Response {
                        return .{ .status = 200, .body = .{ .slice = ctx.body } };
                    }
                }.handle,
            },
        },
    });
    var app = EchoApp{};
    var scratch: [512]u8 = undefined;
    var out: [1024]u8 = undefined;

    // 4 connection slots, but only 1 event slot in the bounded ring (max_events = 1).
    var pump = try HttpPump(4, 1).init(io, .{});
    defer pump.deinit();

    // Open 3 connections and feed complete requests (Content-Length and chunked) to all 3
    // BEFORE draining any event from the 1-slot event ring.
    const c1 = try pump.openConn(10);
    const c2 = try pump.openConn(20);
    const c3 = try pump.openConn(30);
    try std.testing.expect(!pump.hasEventCapacity(1));
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);

    _ = try pump.feedRaw(c1, "POST /item HTTP/1.1\r\nHost: local\r\nContent-Length: 5\r\n\r\nalpha", 40);
    _ = try pump.feedRaw(c2, "POST /item HTTP/1.1\r\nHost: local\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbeta\r\n0\r\n\r\n", 50);
    _ = try pump.feedRaw(c3, "POST /item HTTP/1.1\r\nHost: local\r\nContent-Length: 5\r\n\r\ngamma", 60);
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);

    var connected_count: u32 = 0;
    var req_count: u32 = 0;
    var saw_alpha = false;
    var saw_beta = false;
    var saw_gamma = false;

    while (pump.pollEvent()) |ev| {
        switch (ev) {
            .connected => connected_count += 1,
            .http_request => |req_ev| {
                req_count += 1;
                const raw = pump.requestBytes(req_ev) orelse return error.TestUnexpectedResult;
                if (std.mem.endsWith(u8, raw, "alpha")) saw_alpha = true;
                if (std.mem.endsWith(u8, raw, "beta")) saw_beta = true;
                if (std.mem.endsWith(u8, raw, "gamma")) saw_gamma = true;
                try pump.dispatchApp(EchoApp, &app, null, req_ev, &scratch);
            },
            else => return error.TestUnexpectedResult,
        }
    }

    try std.testing.expectEqual(@as(u32, 3), connected_count);
    try std.testing.expectEqual(@as(u32, 3), req_count);
    try std.testing.expect(saw_alpha and saw_beta and saw_gamma);
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);

    // Drain all 3 responses while the 1-slot event ring is saturated by closing all 3 connections.
    const n1 = pump.drainRaw(c1, &out);
    try std.testing.expect(std.mem.endsWith(u8, out[0..n1], "\r\n\r\nalpha"));
    const n2 = pump.drainRaw(c2, &out);
    try std.testing.expect(std.mem.endsWith(u8, out[0..n2], "\r\n\r\nbeta"));
    const n3 = pump.drainRaw(c3, &out);
    try std.testing.expect(std.mem.endsWith(u8, out[0..n3], "\r\n\r\ngamma"));

    var closed_count: u32 = 0;
    while (pump.pollEvent()) |ev| {
        if (ev == .closed and ev.closed.reason == .response_sent) {
            closed_count += 1;
        }
    }
    try std.testing.expectEqual(@as(u32, 3), closed_count);
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);
}

test "StreamPump skips pending_close slots, suppresses unpaired closed events, and alternates paused WebSocket slots" {
    const io = std.testing.io;
    var pump = try HttpPump(4, 1).init(io, .{});
    defer pump.deinit();

    // 1. Opening against a full ring and closing before .connected flushes must suppress unpaired .closed.
    const c1 = try pump.openConn(10); // fills 1-slot ring with .connected(c1)
    const c2 = try pump.openConn(20); // stages pending_connected on slot 1
    pump.closeConn(c2); // must suppress .closed(c2)
    const ev1 = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(ev1 == .connected and ev1.connected.conn_id == c1);
    try std.testing.expect(pump.pollEvent() == null);
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);

    // 2. Closing a connection while the ring is full must prevent slot reuse until pending_close flushes.
    const c3 = try pump.openConn(30); // fills 1-slot ring with .connected(c3)
    pump.closeConn(c1); // stages pending_close on slot 0
    const c4 = try pump.openConn(40); // must skip slot 0 and allocate another slot
    // Drain .connected(c3), then .closed(c1), then .connected(c4).
    var saw_c1_closed = false;
    var saw_c4_connected = false;
    while (pump.pollEvent()) |ev| {
        if (ev == .closed and ev.closed.conn_id == c1) saw_c1_closed = true;
        if (ev == .connected and ev.connected.conn_id == c4) saw_c4_connected = true;
    }
    try std.testing.expect(saw_c1_closed);
    try std.testing.expect(saw_c4_connected);
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);

    // 3. Two WebSocket slots paused by a 1-slot ring must alternate fairly on pollEvent without starving.
    _ = try pump.feedRaw(c3, "GET /ws HTTP/1.1\r\nHost: local\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n", 50);
    _ = try pump.feedRaw(c4, "GET /ws HTTP/1.1\r\nHost: local\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n", 51);
    while (pump.pollEvent()) |ev| {
        if (ev == .http_request) {
            try pump.upgradeWebSocket(ev.http_request.conn_id, "dGhlIHNhbXBsZSBub25jZQ==");
        }
    }
    const frame_a = [_]u8{ 0x81, 0x81, 0x11, 0x22, 0x33, 0x44, 'A' ^ 0x11 };
    const frame_b = [_]u8{ 0x81, 0x81, 0x11, 0x22, 0x33, 0x44, 'B' ^ 0x11 };
    const three_a = frame_a ++ frame_a ++ frame_a;
    const three_b = frame_b ++ frame_b ++ frame_b;
    _ = try pump.feedRaw(c3, &three_a, 60);
    _ = try pump.feedRaw(c4, &three_b, 61);

    var order: [6]ConnId = .{ 0, 0, 0, 0, 0, 0 };
    var count: usize = 0;
    while (pump.pollEvent()) |ev| {
        if (ev == .ws_frame and count < order.len) {
            order[count] = ev.ws_frame.conn_id;
            count += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 6), count);
    // Frame 0 was already in the 1-slot ring from feedRaw(c3); the remaining paused frames alternate strictly.
    try std.testing.expectEqual(c3, order[0]);
    try std.testing.expect(order[1] != order[2]);
    try std.testing.expect(order[2] != order[3]);
    try std.testing.expect(order[3] != order[4]);
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);
}

test "StreamPump pollEvent does not invoke readPlain on idle non-paused slots" {
    const CountingFilter = struct {
        pub const Config = PassThroughFilter.Config;
        pub const Context = PassThroughFilter.Context;
        pub const ConnState = struct {
            inner: PassThroughFilter.ConnState = .{},
            read_calls: u32 = 0,
            pub fn init(ctx: *Context) !@This() {
                return .{ .inner = try PassThroughFilter.ConnState.init(ctx) };
            }
            pub fn deinit(self: *@This()) void {
                self.inner.deinit();
            }
            pub fn feedRaw(self: *@This(), raw: []const u8) usize {
                return self.inner.feedRaw(raw);
            }
            pub fn stepHandshake(self: *@This()) HandshakeResult {
                return self.inner.stepHandshake();
            }
            pub fn selectedAlpn(self: *const @This()) []const u8 {
                return self.inner.selectedAlpn();
            }
            pub fn readPlain(self: *@This(), out: []u8) ReadResult {
                self.read_calls += 1;
                return self.inner.readPlain(out);
            }
            pub fn writePlain(self: *@This(), plain: []const u8) void {
                self.inner.writePlain(plain);
            }
            pub fn writePlainPartial(self: *@This(), plain: []const u8) error{TlsWriteFailed}!usize {
                return self.inner.writePlainPartial(plain);
            }
            pub fn shutdown(self: *@This()) void {
                self.inner.shutdown();
            }
            pub fn drainRaw(self: *@This(), out: []u8) usize {
                return self.inner.drainRaw(out);
            }
            pub fn pendingRawBytes(self: *const @This()) usize {
                return self.inner.pendingRawBytes();
            }
        };
    };

    var pump = try StreamPump(CountingFilter, 8, 8).init(std.testing.io, .{});
    defer pump.deinit();
    for (0..4) |i| {
        _ = try pump.openConn(@intCast(i * 10));
    }
    while (pump.pollEvent()) |_| {}
    for (&pump.slots) |*slot| slot.filter.read_calls = 0;

    // Polling an empty ring with idle connections must not call readPlain on any slot.
    for (0..5) |_| {
        try std.testing.expect(pump.pollEvent() == null);
    }
    for (&pump.slots) |*slot| {
        try std.testing.expectEqual(@as(u32, 0), slot.filter.read_calls);
    }
}

test "HttpPump drains more than 16 batched WebSocket frames and 48 control frames from a single burst without stalling" {
    const Pump = HttpPump(4, 32);
    var pump = try Pump.init(std.testing.io, .{});
    defer pump.deinit();

    const cid = try pump.openConn(0);
    try std.testing.expect(pump.pollEvent().? == .connected);

    pump.slots[0].mode = .websocket;

    // 1. 20 masked 1-byte text frames (7 bytes each = 140 bytes total) delivered in one burst.
    const mask = [4]u8{ 0x12, 0x34, 0x56, 0x78 };
    var burst: [20 * 7]u8 = undefined;
    for (0..20) |i| {
        const ch: u8 = @intCast('A' + i);
        const frame = [7]u8{ 0x81, 0x81, mask[0], mask[1], mask[2], mask[3], ch ^ mask[0] };
        @memcpy(burst[i * 7 .. (i + 1) * 7], &frame);
    }
    _ = try pump.feedCiphertext(cid, &burst, 200);

    for (0..20) |i| {
        const ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
        try std.testing.expect(ev == .ws_frame);
        const expected = [1]u8{@intCast('A' + i)};
        try std.testing.expectEqualStrings(&expected, ev.ws_frame.slice());
    }
    try std.testing.expect(pump.pollEvent() == null);
    try std.testing.expectEqual(@as(u32, 0), pump.slots[0].req_len);
    try std.testing.expect(!pump.slots[0].backpressure_paused);

    // 2. 48 masked 1-byte ping frames followed by 1 masked text frame in one burst.
    var ping_burst: [49 * 7]u8 = undefined;
    for (0..48) |i| {
        const ping_frame = [7]u8{ 0x89, 0x81, mask[0], mask[1], mask[2], mask[3], 'p' ^ mask[0] };
        @memcpy(ping_burst[i * 7 .. (i + 1) * 7], &ping_frame);
    }
    const trailing_text = [7]u8{ 0x81, 0x81, mask[0], mask[1], mask[2], mask[3], 'Z' ^ mask[0] };
    @memcpy(ping_burst[48 * 7 .. 49 * 7], &trailing_text);
    _ = try pump.feedCiphertext(cid, &ping_burst, 300);

    const text_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(text_ev == .ws_frame);
    try std.testing.expectEqualStrings("Z", text_ev.ws_frame.slice());
    try std.testing.expect(pump.pollEvent() == null);
    try std.testing.expectEqual(@as(u32, 0), pump.slots[0].req_len);
    try std.testing.expect(!pump.slots[0].backpressure_paused);

    // 3. tick() evicts expired idle connections even when the 1-slot event ring is full.
    var small_pump = try HttpPump(4, 1).init(std.testing.io, .{ .idle_timeout_ns = 1_000 });
    defer small_pump.deinit();
    _ = try small_pump.openConn(10); // fills 1-slot ring with .connected(sc1)
    _ = try small_pump.openConn(20); // stages pending_connected on sc2
    _ = small_pump.pollEvent(); // drains .connected(sc1), flushes .connected(sc2) into 1-slot ring
    try std.testing.expectEqual(@as(u32, 1), small_pump.ev_count);
    try std.testing.expectEqual(@as(u32, 2), small_pump.tick(5_000));
    try std.testing.expectEqual(@as(u32, 0), small_pump.activeCount());
    try std.testing.expectEqual(@as(u64, 0), small_pump.events_dropped);
}

fn encodeMaskedClientFrameForTest(
    opcode: realtime.WsOpcode,
    fin: bool,
    mask: [4]u8,
    payload: []const u8,
    out: []u8,
) []const u8 {
    var hdr_len: usize = 6;
    out[0] = (if (fin) @as(u8, 0x80) else 0) | @as(u8, @backingInt(opcode));
    if (payload.len < 126) {
        out[1] = 0x80 | @as(u8, @intCast(payload.len));
        @memcpy(out[2..6], &mask);
    } else {
        hdr_len = 8;
        out[1] = 0x80 | 126;
        std.mem.writeInt(u16, out[2..4], @intCast(payload.len), .big);
        @memcpy(out[4..8], &mask);
    }
    @memcpy(out[hdr_len .. hdr_len + payload.len], payload);
    realtime.applyMask(out[hdr_len .. hdr_len + payload.len], mask);
    return out[0 .. hdr_len + payload.len];
}

test "HttpPump reassembles fragmented WebSocket text and binary messages across continuation frames and interleaved pings" {
    const Pump = HttpPump(4, 2);
    var pump = try Pump.init(std.testing.io, .{});
    defer pump.deinit();

    const cid = try pump.openConn(10);
    try std.testing.expect(pump.pollEvent().? == .connected);

    _ = try pump.feedRaw(
        cid,
        "GET /ws HTTP/1.1\r\nHost: local\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        20,
    );
    const req_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(req_ev == .http_request);
    try pump.upgradeWebSocket(cid, "dGhlIHNhbXBsZSBub25jZQ==");

    var wire_out: [1024]u8 = undefined;
    const hs_len = pump.drainRaw(cid, &wire_out);
    try std.testing.expect(std.mem.indexOf(u8, wire_out[0..hs_len], "101 Switching Protocols") != null);

    // 1. Two-fragment text message ("hello " + "world") with an interleaved ping ("hb").
    const mask = [4]u8{ 0x37, 0xFA, 0x21, 0x3D };
    var f1_buf: [64]u8 = undefined;
    var ping_buf: [64]u8 = undefined;
    var f2_buf: [64]u8 = undefined;
    const f1 = encodeMaskedClientFrameForTest(.text, false, mask, "hello ", &f1_buf);
    const ping = encodeMaskedClientFrameForTest(.ping, true, mask, "hb", &ping_buf);
    const f2 = encodeMaskedClientFrameForTest(.continuation, true, mask, "world", &f2_buf);

    _ = try pump.feedRaw(cid, f1, 30);
    // Initial fragment must not emit a prematurely truncated .ws_frame event.
    try std.testing.expect(pump.pollEvent() == null);

    _ = try pump.feedRaw(cid, ping, 35);
    try std.testing.expect(pump.pollEvent() == null);
    const pong_n = pump.drainRaw(cid, &wire_out);
    const pong_hdr = try realtime.parseFrameHeader(wire_out[0..pong_n], false);
    try std.testing.expect(pong_hdr.fin);
    try std.testing.expectEqual(realtime.WsOpcode.pong, pong_hdr.opcode);
    try std.testing.expectEqualStrings("hb", wire_out[pong_hdr.header_len..pong_n]);

    _ = try pump.feedRaw(cid, f2, 40);
    const ws_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(ws_ev == .ws_frame);
    try std.testing.expect(ws_ev.ws_frame.fin);
    try std.testing.expectEqual(realtime.WsOpcode.text, ws_ev.ws_frame.opcode);
    try std.testing.expectEqualStrings("hello world", ws_ev.ws_frame.slice());

    // Echoing the reassembled message returns the full "hello world" payload.
    try pump.sendWsFrame(ws_ev.ws_frame.conn_id, ws_ev.ws_frame.opcode, ws_ev.ws_frame.slice());
    const echo_n = pump.drainRaw(cid, &wire_out);
    const echo_hdr = try realtime.parseFrameHeader(wire_out[0..echo_n], false);
    try std.testing.expect(echo_hdr.fin);
    try std.testing.expectEqual(realtime.WsOpcode.text, echo_hdr.opcode);
    try std.testing.expectEqualStrings("hello world", wire_out[echo_hdr.header_len..echo_n]);

    // 2. Three-fragment binary message paused by a full 2-slot event ring on the final fragment
    // must not double-unmask when resumed after polling.
    var u1_buf: [64]u8 = undefined;
    var u2_buf: [64]u8 = undefined;
    var b1_buf: [64]u8 = undefined;
    var b2_buf: [64]u8 = undefined;
    var b3_buf: [64]u8 = undefined;
    const fill1 = encodeMaskedClientFrameForTest(.text, true, mask, "fill-1", &u1_buf);
    const fill2 = encodeMaskedClientFrameForTest(.text, true, mask, "fill-2", &u2_buf);
    const bin1 = encodeMaskedClientFrameForTest(.binary, false, mask, &[_]u8{ 0x01, 0x02 }, &b1_buf);
    const bin2 = encodeMaskedClientFrameForTest(.continuation, false, mask, &[_]u8{}, &b2_buf);
    const bin3 = encodeMaskedClientFrameForTest(.continuation, true, mask, &[_]u8{ 0x03, 0x04 }, &b3_buf);

    _ = try pump.feedRaw(cid, fill1, 50);
    _ = try pump.feedRaw(cid, fill2, 51);
    try std.testing.expectEqual(@as(u32, 2), pump.ev_count);
    _ = try pump.feedRaw(cid, bin1, 52);
    _ = try pump.feedRaw(cid, bin2, 53);
    _ = try pump.feedRaw(cid, bin3, 54);

    try std.testing.expectEqualStrings("fill-1", pump.pollEvent().?.ws_frame.slice());
    try std.testing.expectEqualStrings("fill-2", pump.pollEvent().?.ws_frame.slice());
    const bin_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(bin_ev == .ws_frame);
    try std.testing.expectEqual(realtime.WsOpcode.binary, bin_ev.ws_frame.opcode);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x01, 0x02, 0x03, 0x04 }, bin_ev.ws_frame.slice());

    // 3. sendWsFrameFin supports explicit non-final outbound fragments and rejects fragmented control frames.
    try std.testing.expectError(error.FragmentedControlFrame, pump.sendWsFrameFin(cid, .ping, false, "x"));
    try pump.sendWsFrameFin(cid, .text, false, "part1-");
    try pump.sendWsFrameFin(cid, .continuation, true, "part2");
    const frag_out_n = pump.drainRaw(cid, &wire_out);
    const out_h1 = try realtime.parseFrameHeader(wire_out[0..frag_out_n], false);
    try std.testing.expect(!out_h1.fin);
    try std.testing.expectEqual(realtime.WsOpcode.text, out_h1.opcode);
    const out1_end = @as(usize, out_h1.header_len) + @as(usize, @intCast(out_h1.payload_len));
    try std.testing.expectEqualStrings("part1-", wire_out[out_h1.header_len..out1_end]);
    const out_h2 = try realtime.parseFrameHeader(wire_out[out1_end..frag_out_n], false);
    try std.testing.expect(out_h2.fin);
    try std.testing.expectEqual(realtime.WsOpcode.continuation, out_h2.opcode);
    try std.testing.expectEqualStrings("part2", wire_out[out1_end + out_h2.header_len .. frag_out_n]);
}

test "HttpPump rejects orphan continuation frames, interleaved data opcodes, and oversized fragmented WebSocket payloads" {
    const Pump = HttpPump(4, 8);
    var pump = try Pump.init(std.testing.io, .{});
    defer pump.deinit();
    const mask = [4]u8{ 0xAA, 0xBB, 0xCC, 0xDD };

    // 1. Orphan continuation frame with no active fragmented message closes with .ws_closed.
    const conn1 = try pump.openConn(10);
    _ = pump.pollEvent();
    pump.slots[0].mode = .websocket;
    var f_buf: [64]u8 = undefined;
    const orphan_cont = encodeMaskedClientFrameForTest(.continuation, true, mask, "bad", &f_buf);
    _ = try pump.feedRaw(conn1, orphan_cont, 20);
    const ev1 = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(ev1 == .closed);
    try std.testing.expectEqual(CloseReason.ws_closed, ev1.closed.reason);

    // 2. Starting a new .text frame before finishing an open fragmented message closes with .ws_closed.
    const conn2 = try pump.openConn(30);
    _ = pump.pollEvent();
    pump.slots[0].mode = .websocket;
    const start_frag = encodeMaskedClientFrameForTest(.text, false, mask, "first", &f_buf);
    _ = try pump.feedRaw(conn2, start_frag, 40);
    const bad_second = encodeMaskedClientFrameForTest(.text, true, mask, "second", &f_buf);
    _ = try pump.feedRaw(conn2, bad_second, 45);
    const ev2 = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(ev2 == .closed);
    try std.testing.expectEqual(CloseReason.ws_closed, ev2.closed.reason);

    // 3. Two legal fragments whose combined length exceeds ws_payload_bytes_max (4096) close with .payload_too_large.
    const conn3 = try pump.openConn(50);
    _ = pump.pollEvent();
    pump.slots[0].mode = .websocket;
    const chunk_a: [3000]u8 = @splat('a');
    const chunk_b: [1097]u8 = @splat('b');
    var big_a: [3016]u8 = undefined;
    var big_b: [1116]u8 = undefined;
    const fa = encodeMaskedClientFrameForTest(.binary, false, mask, &chunk_a, &big_a);
    const fb = encodeMaskedClientFrameForTest(.continuation, true, mask, &chunk_b, &big_b);
    _ = try pump.feedRaw(conn3, fa, 60);
    _ = try pump.feedRaw(conn3, fb, 65);
    const ev3 = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(ev3 == .closed);
    try std.testing.expectEqual(CloseReason.payload_too_large, ev3.closed.reason);
}
