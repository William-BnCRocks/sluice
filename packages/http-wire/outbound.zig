//! outbound: Zero-allocation HTTP/1.1 client-side wire codec. Encodes outbound
//! requests into caller-owned buffers with strict CR/LF/NUL injection guards, and
//! parses upstream response heads with the same smuggling defenses as the server
//! parser (CL+TE, duplicate CL, obs-fold, bare LF, oversized heads).

const std = @import("std");
const assert = std.debug.assert;
const http_wire = @import("root.zig");

const Method = http_wire.Method;
const Header = http_wire.Header;
const headers_max = http_wire.headers_max;
const header_bytes_max = http_wire.header_bytes_max;

pub const request_target_bytes_max: u32 = 8 * 1024;
pub const host_bytes_max: u32 = 255 + 1 + 5 + 2;

pub const OutboundRequest = struct {
    method: Method = .GET,
    /// origin-form request target (`/path?query`) or `*` for OPTIONS.
    target: []const u8 = "/",
    /// Value for the `Host` header (`host`, `host:port`, or `[v6]:port`).
    host: []const u8,
    /// Extra caller headers. `Host`, `Content-Length`, `Transfer-Encoding`, and
    /// `Connection` are owned by the encoder and rejected here.
    headers: []const Header = &.{},
    body: []const u8 = "",
    /// Emits `Connection: close` (one request per connection).
    connection_close: bool = true,
};

pub const EncodeError = error{
    BufferTooSmall,
    InvalidTarget,
    InvalidHost,
    InvalidHeaderName,
    InvalidHeaderValue,
    ReservedHeader,
    TooManyHeaders,
};

/// RFC 9110 `tchar`.
pub fn isTokenChar(ch: u8) bool {
    return switch (ch) {
        'a'...'z', 'A'...'Z', '0'...'9' => true,
        '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
        else => false,
    };
}

pub fn isValidHeaderName(name: []const u8) bool {
    if (name.len == 0 or name.len > 256) return false;
    for (name) |ch| {
        if (!isTokenChar(ch)) return false;
    }
    return true;
}

/// Field values allow HTAB, SP, VCHAR, and obs-text; every other control byte
/// (including CR, LF, and NUL) is rejected.
pub fn isValidHeaderValue(value: []const u8) bool {
    for (value) |ch| {
        if (ch == '\t') continue;
        if (ch < 0x20 or ch == 0x7F) return false;
    }
    return true;
}

fn isValidTarget(target: []const u8) bool {
    if (target.len == 0 or target.len > request_target_bytes_max) return false;
    if (target[0] != '/' and !std.mem.eql(u8, target, "*")) return false;
    for (target) |ch| {
        if (ch <= 0x20 or ch >= 0x7F) return false;
    }
    return true;
}

fn isValidHost(host: []const u8) bool {
    if (host.len == 0 or host.len > host_bytes_max) return false;
    for (host) |ch| {
        if (ch <= 0x20 or ch >= 0x7F) return false;
        if (ch == '/' or ch == '@' or ch == '?' or ch == '#' or ch == '\\') return false;
    }
    return true;
}

fn isReservedHeader(name: []const u8) bool {
    const reserved = [_][]const u8{ "Host", "Content-Length", "Transfer-Encoding", "Connection" };
    for (reserved) |r| {
        if (std.ascii.eqlIgnoreCase(name, r)) return true;
    }
    return false;
}

fn methodName(method: Method) []const u8 {
    return @tagName(method);
}

fn needsContentLength(req: *const OutboundRequest) bool {
    if (req.body.len > 0) return true;
    return switch (req.method) {
        .POST, .PUT, .PATCH => true,
        else => false,
    };
}

const Out = struct {
    buf: []u8,
    pos: usize = 0,

    fn put(self: *Out, bytes: []const u8) EncodeError!void {
        if (bytes.len > self.buf.len - self.pos) return error.BufferTooSmall;
        @memcpy(self.buf[self.pos .. self.pos + bytes.len], bytes);
        self.pos += bytes.len;
    }

    fn putInt(self: *Out, value: u64) EncodeError!void {
        const s = std.fmt.bufPrint(self.buf[self.pos..], "{d}", .{value}) catch return error.BufferTooSmall;
        self.pos += s.len;
    }
};

/// Encodes only the request head (request line + headers + blank line) into
/// `out`. The body (if any) is not copied; callers stream `req.body` after it.
pub fn encodeRequestHead(req: *const OutboundRequest, out: []u8) EncodeError![]const u8 {
    if (!isValidTarget(req.target)) return error.InvalidTarget;
    if (!isValidHost(req.host)) return error.InvalidHost;
    if (req.headers.len > headers_max) return error.TooManyHeaders;

    var o = Out{ .buf = out };
    try o.put(methodName(req.method));
    try o.put(" ");
    try o.put(req.target);
    try o.put(" HTTP/1.1\r\nHost: ");
    try o.put(req.host);
    try o.put("\r\n");

    for (req.headers) |hdr| {
        if (!isValidHeaderName(hdr.name)) return error.InvalidHeaderName;
        if (!isValidHeaderValue(hdr.value)) return error.InvalidHeaderValue;
        if (isReservedHeader(hdr.name)) return error.ReservedHeader;
        try o.put(hdr.name);
        try o.put(": ");
        try o.put(hdr.value);
        try o.put("\r\n");
    }

    if (needsContentLength(req)) {
        try o.put("Content-Length: ");
        try o.putInt(req.body.len);
        try o.put("\r\n");
    }
    if (req.connection_close) try o.put("Connection: close\r\n");
    try o.put("\r\n");
    return out[0..o.pos];
}

/// Encodes a complete HTTP/1.1 request (head + body) into caller-owned `out`
/// with zero heap allocation. Sets `Host` and `Content-Length` (non-empty body,
/// or `Content-Length: 0` for POST/PUT/PATCH).
pub fn encodeRequest(req: *const OutboundRequest, out: []u8) EncodeError![]const u8 {
    const head = try encodeRequestHead(req, out);
    var o = Out{ .buf = out, .pos = head.len };
    try o.put(req.body);
    return out[0..o.pos];
}

pub const ParsedResponse = struct {
    version_minor: u1 = 1,
    status: u16 = 0,
    reason: []const u8 = "",
    headers: [headers_max]Header = undefined,
    header_count: u32 = 0,
    content_length: ?u64 = null,
    chunked: bool = false,
    connection_close: bool = false,
    body_offset: u32 = 0,

    pub fn getHeader(self: *const ParsedResponse, target_name: []const u8) ?[]const u8 {
        assert(self.header_count <= headers_max);
        for (self.headers[0..self.header_count]) |hdr| {
            if (std.ascii.eqlIgnoreCase(hdr.name, target_name)) return hdr.value;
        }
        return null;
    }

    pub fn headerSlice(self: *const ParsedResponse) []const Header {
        return self.headers[0..self.header_count];
    }

    /// Interim 1xx responses (other than 101) precede the final response.
    pub fn isInterim(self: *const ParsedResponse) bool {
        return self.status >= 100 and self.status < 200 and self.status != 101;
    }

    /// RFC 9112 6.3: HEAD responses, 1xx, 204, and 304 never carry a body.
    pub fn isBodyless(self: *const ParsedResponse, request_method: Method) bool {
        if (request_method == .HEAD) return true;
        if (self.status < 200) return true;
        return self.status == 204 or self.status == 304;
    }
};

pub const ResponseParseError = error{
    Incomplete,
    HeadersTooLarge,
    TooManyHeaders,
    InvalidStatusLine,
    InvalidHeader,
    ObsoleteLineFolding,
    AmbiguousFraming,
    DuplicateContentLength,
    InvalidContentLength,
    UnsupportedTransferEncoding,
};

fn parseContentLength(value: []const u8) ResponseParseError!u64 {
    if (value.len == 0 or value.len > 19) return error.InvalidContentLength;
    var result: u64 = 0;
    for (value) |ch| {
        if (ch < '0' or ch > '9') return error.InvalidContentLength;
        result = result * 10 + (ch - '0');
    }
    return result;
}

fn parseStatusLine(line: []const u8, resp: *ParsedResponse) ResponseParseError!void {
    // "HTTP/1.x SP 3DIGIT [SP reason]"
    if (line.len < 12) return error.InvalidStatusLine;
    if (!std.mem.startsWith(u8, line, "HTTP/1.")) return error.InvalidStatusLine;
    resp.version_minor = switch (line[7]) {
        '0' => 0,
        '1' => 1,
        else => return error.InvalidStatusLine,
    };
    if (line[8] != ' ') return error.InvalidStatusLine;
    var status: u16 = 0;
    for (line[9..12]) |ch| {
        if (ch < '0' or ch > '9') return error.InvalidStatusLine;
        status = status * 10 + (ch - '0');
    }
    if (status < 100 or status > 599) return error.InvalidStatusLine;
    resp.status = status;

    if (line.len == 12) {
        resp.reason = "";
        return;
    }
    if (line[12] != ' ') return error.InvalidStatusLine;
    const reason = line[13..];
    for (reason) |ch| {
        if (ch == '\t') continue;
        if (ch < 0x20 or ch == 0x7F) return error.InvalidStatusLine;
    }
    resp.reason = reason;
}

/// Strict HTTP/1.1 response head parser. `raw` may contain trailing body bytes;
/// the head must terminate within `header_bytes_max`. Header names/values and
/// `reason` borrow from `raw`.
pub fn parseResponseHead(raw: []const u8) ResponseParseError!ParsedResponse {
    const window = raw[0..@min(raw.len, header_bytes_max)];
    const head_end = std.mem.indexOf(u8, window, "\r\n\r\n") orelse {
        if (raw.len >= header_bytes_max) return error.HeadersTooLarge;
        return error.Incomplete;
    };

    const head = raw[0..head_end];
    var resp = ParsedResponse{ .body_offset = @intCast(head_end + 4) };

    var lines = std.mem.splitSequence(u8, head, "\r\n");
    const status_line = lines.next() orelse return error.InvalidStatusLine;
    if (std.mem.indexOfAny(u8, status_line, "\r\n\x00") != null) return error.InvalidStatusLine;
    try parseStatusLine(status_line, &resp);

    var has_content_length = false;
    var has_transfer_encoding = false;
    while (lines.next()) |line| {
        if (line.len == 0) return error.InvalidHeader;
        if (line[0] == ' ' or line[0] == '\t') return error.ObsoleteLineFolding;
        if (resp.header_count >= headers_max) return error.TooManyHeaders;

        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.InvalidHeader;
        const name = line[0..colon];
        if (!isValidHeaderName(name)) return error.InvalidHeader;
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (!isValidHeaderValue(value)) return error.InvalidHeader;

        if (std.ascii.eqlIgnoreCase(name, "Content-Length")) {
            if (has_content_length) return error.DuplicateContentLength;
            has_content_length = true;
            resp.content_length = try parseContentLength(value);
        } else if (std.ascii.eqlIgnoreCase(name, "Transfer-Encoding")) {
            if (has_transfer_encoding) return error.UnsupportedTransferEncoding;
            has_transfer_encoding = true;
            if (!std.ascii.eqlIgnoreCase(value, "chunked")) return error.UnsupportedTransferEncoding;
            resp.chunked = true;
        } else if (std.ascii.eqlIgnoreCase(name, "Connection")) {
            var tokens = std.mem.splitScalar(u8, value, ',');
            while (tokens.next()) |tok| {
                if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, tok, " \t"), "close")) resp.connection_close = true;
            }
        }

        resp.headers[resp.header_count] = .{ .name = name, .value = value };
        resp.header_count += 1;
    }

    // Hard smuggling guard: reject simultaneous Content-Length and Transfer-Encoding.
    if (has_content_length and has_transfer_encoding) return error.AmbiguousFraming;
    if (resp.version_minor == 0 and resp.chunked) return error.UnsupportedTransferEncoding;
    return resp;
}

test "encodeRequest writes Host, Content-Length, and Connection close" {
    var out: [512]u8 = undefined;
    const get = try encodeRequest(&.{
        .target = "/v1/items?id=7",
        .host = "api.example.com",
        .headers = &.{.{ .name = "Accept", .value = "application/json" }},
    }, &out);
    try std.testing.expectEqualStrings(
        "GET /v1/items?id=7 HTTP/1.1\r\nHost: api.example.com\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        get,
    );

    const post = try encodeRequest(&.{ .method = .POST, .target = "/hook", .host = "h:8080", .body = "{}" }, &out);
    try std.testing.expectEqualStrings(
        "POST /hook HTTP/1.1\r\nHost: h:8080\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        post,
    );

    const empty_put = try encodeRequest(&.{ .method = .PUT, .target = "/x", .host = "h", .connection_close = false }, &out);
    try std.testing.expectEqualStrings("PUT /x HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n", empty_put);
}

test "encodeRequest rejects CR, LF, NUL, empty and colon header names, and reserved headers" {
    var out: [512]u8 = undefined;
    try std.testing.expectError(error.InvalidTarget, encodeRequest(&.{ .target = "/a\r\nX: y", .host = "h" }, &out));
    try std.testing.expectError(error.InvalidTarget, encodeRequest(&.{ .target = "/a b", .host = "h" }, &out));
    try std.testing.expectError(error.InvalidTarget, encodeRequest(&.{ .target = "", .host = "h" }, &out));
    try std.testing.expectError(error.InvalidHost, encodeRequest(&.{ .host = "h\r\nX: y" }, &out));
    try std.testing.expectError(error.InvalidHost, encodeRequest(&.{ .host = "h\x00" }, &out));
    try std.testing.expectError(error.InvalidHost, encodeRequest(&.{ .host = "" }, &out));
    try std.testing.expectError(error.InvalidHeaderName, encodeRequest(&.{ .host = "h", .headers = &.{.{ .name = "", .value = "v" }} }, &out));
    try std.testing.expectError(error.InvalidHeaderName, encodeRequest(&.{ .host = "h", .headers = &.{.{ .name = "X:Y", .value = "v" }} }, &out));
    try std.testing.expectError(error.InvalidHeaderName, encodeRequest(&.{ .host = "h", .headers = &.{.{ .name = "X\nY", .value = "v" }} }, &out));
    try std.testing.expectError(error.InvalidHeaderValue, encodeRequest(&.{ .host = "h", .headers = &.{.{ .name = "X", .value = "a\r\nSet-Cookie: p" }} }, &out));
    try std.testing.expectError(error.InvalidHeaderValue, encodeRequest(&.{ .host = "h", .headers = &.{.{ .name = "X", .value = "a\x00" }} }, &out));
    try std.testing.expectError(error.ReservedHeader, encodeRequest(&.{ .host = "h", .headers = &.{.{ .name = "content-length", .value = "5" }} }, &out));
    try std.testing.expectError(error.ReservedHeader, encodeRequest(&.{ .host = "h", .headers = &.{.{ .name = "Transfer-Encoding", .value = "chunked" }} }, &out));

    var tiny: [16]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, encodeRequest(&.{ .host = "example.com" }, &tiny));
}

test "parseResponseHead parses status, headers, framing, and body offset" {
    const raw = "HTTP/1.1 201 Created\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
    const resp = try parseResponseHead(raw);
    try std.testing.expectEqual(@as(u16, 201), resp.status);
    try std.testing.expectEqualStrings("Created", resp.reason);
    try std.testing.expectEqual(@as(?u64, 5), resp.content_length);
    try std.testing.expect(!resp.chunked);
    try std.testing.expect(resp.connection_close);
    try std.testing.expectEqualStrings("text/plain", resp.getHeader("content-type").?);
    try std.testing.expectEqualStrings("hello", raw[resp.body_offset..]);

    const chunked = try parseResponseHead("HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n");
    try std.testing.expect(chunked.chunked);
    try std.testing.expectEqual(@as(?u64, null), chunked.content_length);

    const no_reason = try parseResponseHead("HTTP/1.1 204\r\n\r\n");
    try std.testing.expectEqual(@as(u16, 204), no_reason.status);
    try std.testing.expect(no_reason.isBodyless(.GET));

    try std.testing.expectError(error.Incomplete, parseResponseHead("HTTP/1.1 200 OK\r\nContent-Le"));
}

test "parseResponseHead rejects smuggling, duplicate CL, obs-fold, bad status, and oversized heads" {
    try std.testing.expectError(error.AmbiguousFraming, parseResponseHead("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n"));
    try std.testing.expectError(error.DuplicateContentLength, parseResponseHead("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\n"));
    try std.testing.expectError(error.InvalidContentLength, parseResponseHead("HTTP/1.1 200 OK\r\nContent-Length: +3\r\n\r\n"));
    try std.testing.expectError(error.InvalidContentLength, parseResponseHead("HTTP/1.1 200 OK\r\nContent-Length: 1_0\r\n\r\n"));
    try std.testing.expectError(error.InvalidContentLength, parseResponseHead("HTTP/1.1 200 OK\r\nContent-Length: 3, 3\r\n\r\n"));
    try std.testing.expectError(error.UnsupportedTransferEncoding, parseResponseHead("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"));
    try std.testing.expectError(error.ObsoleteLineFolding, parseResponseHead("HTTP/1.1 200 OK\r\nX-A: a\r\n b\r\n\r\n"));
    try std.testing.expectError(error.InvalidStatusLine, parseResponseHead("HTTP/2 200 OK\r\n\r\n"));
    try std.testing.expectError(error.InvalidStatusLine, parseResponseHead("HTTP/1.1 20 OK\r\n\r\n"));
    try std.testing.expectError(error.InvalidStatusLine, parseResponseHead("HTTP/1.1 999 Nope\r\n\r\n"));
    try std.testing.expectError(error.InvalidStatusLine, parseResponseHead("HTTP/1.1 200 O\x01K\r\n\r\n"));
    try std.testing.expectError(error.InvalidStatusLine, parseResponseHead("HTTP/1.1  200 OK\r\n\r\n"));
    try std.testing.expectError(error.InvalidHeader, parseResponseHead("HTTP/1.1 200 OK\r\nBad Name: v\r\n\r\n"));
    try std.testing.expectError(error.InvalidHeader, parseResponseHead("HTTP/1.1 200 OK\r\n: v\r\n\r\n"));
    try std.testing.expectError(error.InvalidHeader, parseResponseHead("HTTP/1.1 200 OK\r\nX-A: a\nInjected: b\r\n\r\n"));

    var big: [header_bytes_max + 8]u8 = undefined;
    @memset(&big, 'a');
    @memcpy(big[0..17], "HTTP/1.1 200 OK\r\n");
    try std.testing.expectError(error.HeadersTooLarge, parseResponseHead(&big));
}

test "fuzz parseResponseHead never crashes" {
    try std.testing.fuzz({}, struct {
        fn run(_: void, smith: *std.testing.Smith) anyerror!void {
            var buf: [512]u8 = undefined;
            const len = smith.sliceWithHash(&buf, 7);
            _ = parseResponseHead(buf[0..len]) catch {};
        }
    }.run, .{});
}
