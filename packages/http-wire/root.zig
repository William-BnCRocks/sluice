//! http-wire: Zero-allocation, bounded sans-IO HTTP/1.1 request/response parser
//! and outbound request encoder with strict smuggling defense, offset-based
//! `ParsedRequestSpans` (immune to buffer reallocation), plus HTTP/2 Rapid Reset
//! & 0-RTT protocol guard configs.

const std = @import("std");
pub const c_cores = @import("c_cores.zig");
pub const multipart = @import("multipart.zig");
pub const streaming = @import("streaming.zig");
pub const ChunkedDecoder = streaming.ChunkedDecoder;
pub const SseDecoder = streaming.SseDecoder;
pub const SseEvent = streaming.SseEvent;
const assert = std.debug.assert;

pub const headers_max: u32 = 64;
pub const header_bytes_max: u32 = 16 * 1024;

pub const Method = enum(u8) {
    GET,
    HEAD,
    POST,
    PUT,
    DELETE,
    OPTIONS,
    PATCH,

    pub fn isIdempotent(self: Method) bool {
        return switch (self) {
            .GET, .HEAD, .OPTIONS => true,
            .POST, .PUT, .DELETE, .PATCH => false,
        };
    }

    pub fn asText(self: Method) []const u8 {
        return switch (self) {
            .GET => "GET",
            .HEAD => "HEAD",
            .POST => "POST",
            .PUT => "PUT",
            .DELETE => "DELETE",
            .OPTIONS => "OPTIONS",
            .PATCH => "PATCH",
        };
    }

    pub fn parse(raw: []const u8) ?Method {
        if (std.mem.eql(u8, raw, "GET")) return .GET;
        if (std.mem.eql(u8, raw, "HEAD")) return .HEAD;
        if (std.mem.eql(u8, raw, "POST")) return .POST;
        if (std.mem.eql(u8, raw, "PUT")) return .PUT;
        if (std.mem.eql(u8, raw, "DELETE")) return .DELETE;
        if (std.mem.eql(u8, raw, "OPTIONS")) return .OPTIONS;
        if (std.mem.eql(u8, raw, "PATCH")) return .PATCH;
        return null;
    }
};

pub const Header = struct {
    name: []const u8,
    value: []const u8,
};

pub const ByteSpan = struct {
    off: u32,
    len: u32,

    pub fn slice(self: ByteSpan, raw: []const u8) []const u8 {
        const start: usize = self.off;
        const end: usize = start + self.len;
        assert(end <= raw.len);
        return raw[start..end];
    }
};

pub const HeaderSpan = struct {
    name: ByteSpan,
    value: ByteSpan,
};

/// Offset-based parsed HTTP/1.1 request head whose `ByteSpan` offsets remain valid
/// even if the caller subsequently grows or reallocates the underlying request buffer.
pub const ParsedRequestSpans = struct {
    method: Method,
    path_span: ByteSpan,
    headers: [headers_max]HeaderSpan = undefined,
    header_count: u32 = 0,
    content_length: ?u64 = null,
    chunked: bool = false,
    early_data: bool = false,
    body_offset: u32 = 0,

    pub fn path(self: *const ParsedRequestSpans, raw: []const u8) []const u8 {
        return self.path_span.slice(raw);
    }

    pub fn getHeader(self: *const ParsedRequestSpans, raw: []const u8, target_name: []const u8) ?[]const u8 {
        assert(self.header_count <= headers_max);
        for (self.headers[0..self.header_count]) |hdr| {
            if (std.ascii.eqlIgnoreCase(hdr.name.slice(raw), target_name)) {
                return hdr.value.slice(raw);
            }
        }
        return null;
    }

    /// Materializes borrowed `[]const u8` slices against the final `raw` buffer.
    pub fn materialize(self: *const ParsedRequestSpans, raw: []const u8) ParsedRequest {
        assert(self.header_count <= headers_max);
        var out = ParsedRequest{
            .method = self.method,
            .path = self.path_span.slice(raw),
            .header_count = self.header_count,
            .content_length = self.content_length,
            .chunked = self.chunked,
            .early_data = self.early_data,
            .body_offset = self.body_offset,
        };
        for (self.headers[0..self.header_count], 0..) |h, i| {
            out.headers[i] = .{
                .name = h.name.slice(raw),
                .value = h.value.slice(raw),
            };
        }
        return out;
    }
};

/// Borrowed-slice view of a parsed HTTP/1.1 request head.
/// NOTE: `path` and `headers` borrow directly from the `raw` slice passed to
/// `parseHttp1Head`. If your caller grows or reallocates the buffer while reading
/// a large request body, use `parseHttp1HeadSpans` so slice pointers cannot dangle.
pub const ParsedRequest = struct {
    method: Method,
    path: []const u8,
    headers: [headers_max]Header = undefined,
    header_count: u32 = 0,
    content_length: ?u64 = null,
    chunked: bool = false,
    early_data: bool = false,
    body_offset: u32 = 0,

    pub fn getHeader(self: *const ParsedRequest, target_name: []const u8) ?[]const u8 {
        assert(self.header_count <= headers_max);
        for (self.headers[0..self.header_count]) |hdr| {
            if (std.ascii.eqlIgnoreCase(hdr.name, target_name)) {
                return hdr.value;
            }
        }
        return null;
    }
};

pub const ParseError = error{
    Incomplete,
    HeadersTooLarge,
    TooManyHeaders,
    InvalidRequestLine,
    UnsupportedMethod,
    InvalidHeader,
    ObsoleteLineFolding,
    AmbiguousFraming,
    DuplicateContentLength,
    InvalidContentLength,
};

pub const OutboundRequest = struct {
    method: Method = .GET,
    path: []const u8 = "/",
    host: []const u8,
    headers: []const Header = &.{},
    body: []const u8 = "",
    keep_alive: bool = false,
};

pub const EncodeError = error{
    BufferTooSmall,
    InvalidRequestTarget,
    InvalidHost,
    InvalidHeader,
};

fn isCleanToken(s: []const u8) bool {
    if (s.len == 0 or s.len > 128) return false;
    for (s) |c| {
        if (c <= 0x20 or c >= 0x7F or c == ':') return false;
    }
    return true;
}

fn isCleanValue(s: []const u8) bool {
    for (s) |c| {
        if (c == '\r' or c == '\n' or c == 0) return false;
    }
    return true;
}

fn isCleanTargetOrHost(s: []const u8) bool {
    if (s.len == 0 or s.len > 4096) return false;
    for (s) |c| {
        if (c <= 0x20 or c >= 0x7F) return false;
    }
    return true;
}

/// Validates a `Transfer-Encoding` header value as an ordered comma-separated token list.
/// Requires `"chunked"` as the sole supported transfer-coding and rejects duplicate or
/// non-chunked transfer-codings (such as `"xchunked"`, `"gzip"`, or `"chunked, gzip"`).
fn parseTransferEncodingValue(value: []const u8, chunked_out: *bool) error{ InvalidHeader, AmbiguousFraming }!void {
    var it = std.mem.splitScalar(u8, value, ',');
    var saw_token = false;
    while (it.next()) |raw_tok| {
        const tok = std.mem.trim(u8, raw_tok, " \t");
        if (tok.len == 0) return error.InvalidHeader;
        saw_token = true;
        if (chunked_out.*) return error.AmbiguousFraming;
        if (std.ascii.eqlIgnoreCase(tok, "chunked")) {
            chunked_out.* = true;
        } else {
            return error.AmbiguousFraming;
        }
    }
    if (!saw_token) return error.InvalidHeader;
}

/// Zero-allocation sans-IO HTTP/1.1 outbound request encoder with strict header
/// token and CR/LF/NUL injection rejection.
pub fn encodeHttp1Request(req: OutboundRequest, out: []u8) EncodeError![]const u8 {
    const content_length: ?u64 = if (req.body.len > 0 or !req.method.isIdempotent()) req.body.len else null;
    const head = try encodeHttp1RequestHead(req, content_length, out);
    if (req.body.len > out.len - head.len) return error.BufferTooSmall;
    @memcpy(out[head.len..][0..req.body.len], req.body);
    return out[0 .. head.len + req.body.len];
}

/// Encodes just the request line and headers. A supplied length, including zero,
/// emits one Content-Length field. The caller supplies the body separately.
pub fn encodeHttp1RequestHead(req: OutboundRequest, content_length: ?u64, out: []u8) EncodeError![]const u8 {
    if (!isCleanTargetOrHost(req.path) or (req.path[0] != '/' and !std.mem.eql(u8, req.path, "*"))) {
        return error.InvalidRequestTarget;
    }
    if (!isCleanTargetOrHost(req.host)) return error.InvalidHost;

    var pos: usize = 0;
    const conn_val = if (req.keep_alive) "keep-alive" else "close";
    const head = std.fmt.bufPrint(
        out[pos..],
        "{s} {s} HTTP/1.1\r\nHost: {s}\r\nConnection: {s}\r\n",
        .{ req.method.asText(), req.path, req.host, conn_val },
    ) catch return error.BufferTooSmall;
    pos += head.len;

    if (content_length) |length| {
        const cl = std.fmt.bufPrint(out[pos..], "Content-Length: {d}\r\n", .{length}) catch return error.BufferTooSmall;
        pos += cl.len;
    }

    for (req.headers) |hdr| {
        if (!isCleanToken(hdr.name) or !isCleanValue(hdr.value)) return error.InvalidHeader;
        if (std.ascii.eqlIgnoreCase(hdr.name, "Host") or
            std.ascii.eqlIgnoreCase(hdr.name, "Connection") or
            std.ascii.eqlIgnoreCase(hdr.name, "Content-Length") or
            std.ascii.eqlIgnoreCase(hdr.name, "Transfer-Encoding"))
        {
            return error.InvalidHeader;
        }
        const line = std.fmt.bufPrint(out[pos..], "{s}: {s}\r\n", .{ hdr.name, hdr.value }) catch return error.BufferTooSmall;
        pos += line.len;
    }

    if (out.len - pos < 2) return error.BufferTooSmall;
    @memcpy(out[pos..][0..2], "\r\n");
    return out[0 .. pos + 2];
}

pub const ParsedResponse = struct {
    status: u16,
    headers: [headers_max]Header = undefined,
    header_count: u32 = 0,
    content_length: ?u64 = null,
    chunked: bool = false,
    body_offset: u32 = 0,

    pub fn getHeader(self: *const ParsedResponse, target_name: []const u8) ?[]const u8 {
        assert(self.header_count <= headers_max);
        for (self.headers[0..self.header_count]) |hdr| {
            if (std.ascii.eqlIgnoreCase(hdr.name, target_name)) {
                return hdr.value;
            }
        }
        return null;
    }
};

pub const ResponseParseError = error{
    Incomplete,
    HeadersTooLarge,
    TooManyHeaders,
    InvalidStatusLine,
    InvalidStatusCode,
    InvalidHeader,
    ObsoleteLineFolding,
    AmbiguousFraming,
    DuplicateContentLength,
    InvalidContentLength,
};

/// Zero-allocation sans-IO HTTP/1.1 response head parser with smuggling defense.
pub fn parseHttp1ResponseHead(raw: []const u8) ResponseParseError!ParsedResponse {
    if (raw.len > header_bytes_max) return error.HeadersTooLarge;

    const head_end = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse {
        if (raw.len == header_bytes_max) return error.HeadersTooLarge;
        return error.Incomplete;
    };

    const head = raw[0..head_end];
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    const status_line = lines.next() orelse return error.InvalidStatusLine;
    if (!isCleanValue(status_line)) return error.InvalidStatusLine;

    if (!std.mem.startsWith(u8, status_line, "HTTP/1.1 ") and !std.mem.startsWith(u8, status_line, "HTTP/1.0 ")) {
        return error.InvalidStatusLine;
    }
    const after_ver = status_line[9..];
    if (after_ver.len < 3) return error.InvalidStatusLine;
    const status_str = after_ver[0..3];
    if (after_ver.len > 3 and after_ver[3] != ' ') return error.InvalidStatusLine;
    const status_code = std.fmt.parseInt(u16, status_str, 10) catch return error.InvalidStatusCode;
    if (status_code < 100 or status_code > 599) return error.InvalidStatusCode;

    var resp = ParsedResponse{
        .status = status_code,
        .body_offset = @intCast(head_end + 4),
    };

    var has_content_length = false;
    var has_transfer_encoding = false;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        if (line[0] == ' ' or line[0] == '\t') return error.ObsoleteLineFolding;
        if (resp.header_count >= headers_max) return error.TooManyHeaders;

        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.InvalidHeader;
        if (colon == 0) return error.InvalidHeader;

        const name = line[0..colon];
        for (name) |c| {
            if (c <= 0x20 or c >= 0x7F) return error.InvalidHeader;
        }
        const raw_val = line[colon + 1 ..];
        if (!isCleanValue(raw_val)) return error.InvalidHeader;
        const value = std.mem.trim(u8, raw_val, " \t");

        if (std.ascii.eqlIgnoreCase(name, "Content-Length")) {
            if (has_content_length) return error.DuplicateContentLength;
            has_content_length = true;
            if (value.len == 0) return error.InvalidContentLength;
            for (value) |ch| {
                if (ch < '0' or ch > '9') return error.InvalidContentLength;
            }
            resp.content_length = std.fmt.parseInt(u64, value, 10) catch return error.InvalidContentLength;
        } else if (std.ascii.eqlIgnoreCase(name, "Transfer-Encoding")) {
            has_transfer_encoding = true;
            try parseTransferEncodingValue(value, &resp.chunked);
        }

        resp.headers[resp.header_count] = .{ .name = name, .value = value };
        resp.header_count += 1;
    }

    if (has_content_length and has_transfer_encoding) return error.AmbiguousFraming;
    return resp;
}

fn sliceToSpan(base_ptr: [*]const u8, sub: []const u8) ByteSpan {
    const off: usize = @intFromPtr(sub.ptr) - @intFromPtr(base_ptr);
    return .{
        .off = @intCast(off),
        .len = @intCast(sub.len),
    };
}

/// Strict HTTP/1.1 head parser returning relative `ByteSpan` offsets immune to buffer reallocation.
pub fn parseHttp1HeadSpans(raw: []const u8) ParseError!ParsedRequestSpans {
    const parsed = try parseHttp1Head(raw);
    var spans = ParsedRequestSpans{
        .method = parsed.method,
        .path_span = sliceToSpan(raw.ptr, parsed.path),
        .header_count = parsed.header_count,
        .content_length = parsed.content_length,
        .chunked = parsed.chunked,
        .early_data = parsed.early_data,
        .body_offset = parsed.body_offset,
    };
    for (parsed.headers[0..parsed.header_count], 0..) |h, i| {
        spans.headers[i] = .{
            .name = sliceToSpan(raw.ptr, h.name),
            .value = sliceToSpan(raw.ptr, h.value),
        };
    }
    return spans;
}

/// Strict HTTP/1.1 head parser: rejects CL+TE smuggling, duplicate CL, obs-fold, and oversized heads.
/// Note: returned `path` and `headers` borrow from `raw`. Use `parseHttp1HeadSpans` if `raw` may reallocate.
pub fn parseHttp1Head(raw: []const u8) ParseError!ParsedRequest {
    if (raw.len > header_bytes_max) return error.HeadersTooLarge;

    const head_end = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse {
        if (raw.len == header_bytes_max) return error.HeadersTooLarge;
        return error.Incomplete;
    };

    const head = raw[0..head_end];
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    const req_line = lines.next() orelse return error.InvalidRequestLine;
    if (!isCleanValue(req_line)) return error.InvalidRequestLine;

    var parts = std.mem.splitScalar(u8, req_line, ' ');
    const method_str = parts.next() orelse return error.InvalidRequestLine;
    const path = parts.next() orelse return error.InvalidRequestLine;
    const version = parts.next() orelse return error.InvalidRequestLine;
    if (parts.next() != null) return error.InvalidRequestLine;
    if (!std.mem.eql(u8, version, "HTTP/1.1") and !std.mem.eql(u8, version, "HTTP/1.0")) {
        return error.InvalidRequestLine;
    }
    if (path.len == 0) return error.InvalidRequestLine;
    for (path) |pc| {
        if (pc <= 0x20 or pc >= 0x7F) return error.InvalidRequestLine;
    }

    const method = Method.parse(method_str) orelse return error.UnsupportedMethod;

    var req = ParsedRequest{
        .method = method,
        .path = path,
        .body_offset = @intCast(head_end + 4),
    };

    var has_content_length = false;
    var has_transfer_encoding = false;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        if (line[0] == ' ' or line[0] == '\t') return error.ObsoleteLineFolding;
        if (req.header_count >= headers_max) return error.TooManyHeaders;

        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.InvalidHeader;
        if (colon == 0) return error.InvalidHeader;

        const name = line[0..colon];
        for (name) |c| {
            if (c <= 0x20 or c >= 0x7F) return error.InvalidHeader;
        }
        const raw_val = line[colon + 1 ..];
        if (!isCleanValue(raw_val)) return error.InvalidHeader;
        const value = std.mem.trim(u8, raw_val, " \t");

        if (std.ascii.eqlIgnoreCase(name, "Content-Length")) {
            if (has_content_length) return error.DuplicateContentLength;
            has_content_length = true;
            if (value.len == 0) return error.InvalidContentLength;
            for (value) |ch| {
                if (ch < '0' or ch > '9') return error.InvalidContentLength;
            }
            req.content_length = std.fmt.parseInt(u64, value, 10) catch return error.InvalidContentLength;
        } else if (std.ascii.eqlIgnoreCase(name, "Transfer-Encoding")) {
            has_transfer_encoding = true;
            try parseTransferEncodingValue(value, &req.chunked);
        } else if (std.ascii.eqlIgnoreCase(name, "Early-Data")) {
            if (std.mem.eql(u8, value, "1")) req.early_data = true;
        }

        req.headers[req.header_count] = .{ .name = name, .value = value };
        req.header_count += 1;
    }

    if (has_content_length and has_transfer_encoding) return error.AmbiguousFraming;

    return req;
}

test "parseHttp1Head and parseHttp1HeadSpans survive buffer reallocation and reject ambiguous Transfer-Encoding" {
    const ok_raw = "GET /healthz HTTP/1.1\r\nHost: example.com\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n\r\n";
    const req = try parseHttp1Head(ok_raw);
    try std.testing.expectEqual(Method.GET, req.method);
    try std.testing.expectEqualStrings("/healthz", req.path);
    try std.testing.expectEqualStrings("example.com", req.getHeader("host").?);

    const spans = try parseHttp1HeadSpans(ok_raw);
    var relocated_buf: [256]u8 = @splat(0);
    @memcpy(relocated_buf[0..ok_raw.len], ok_raw);
    try std.testing.expectEqualStrings("/healthz", spans.path(&relocated_buf));
    try std.testing.expectEqualStrings("example.com", spans.getHeader(&relocated_buf, "Host").?);
    const mat = spans.materialize(&relocated_buf);
    try std.testing.expectEqualStrings("/healthz", mat.path);
    try std.testing.expectEqualStrings("example.com", mat.getHeader("host").?);

    const smuggle_raw = "POST /api HTTP/1.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n";
    try std.testing.expectError(error.AmbiguousFraming, parseHttp1Head(smuggle_raw));
    try std.testing.expectError(error.AmbiguousFraming, parseHttp1Head("POST /api HTTP/1.1\r\nTransfer-Encoding: xchunked\r\n\r\n"));
    try std.testing.expectError(error.AmbiguousFraming, parseHttp1Head("POST /api HTTP/1.1\r\nTransfer-Encoding: chunked, gzip\r\n\r\n"));
    try std.testing.expectError(error.AmbiguousFraming, parseHttp1Head("POST /api HTTP/1.1\r\nContent-Length: 5\r\nTransfer-Encoding: gzip\r\n\r\n"));
    try std.testing.expectError(error.InvalidHeader, parseHttp1Head("GET / HTTP/1.1\r\nX-Test: a\nb\r\n\r\n"));

    const fold_raw = "GET / HTTP/1.1\r\nX-Test: a\r\n continued\r\n\r\n";
    try std.testing.expectError(error.ObsoleteLineFolding, parseHttp1Head(fold_raw));
}

test "encodeHttp1Request and parseHttp1ResponseHead round-trip and reject header injection" {
    var req_buf: [512]u8 = undefined;
    const encoded = try encodeHttp1Request(.{
        .method = .POST,
        .path = "/v2/pipeline",
        .host = "db.internal:8080",
        .headers = &.{
            .{ .name = "Authorization", .value = "Bearer tok_123" },
            .{ .name = "Content-Type", .value = "application/json" },
        },
        .body = "{\"requests\":[]}",
    }, &req_buf);
    const parsed_req = try parseHttp1Head(encoded);
    try std.testing.expectEqual(Method.POST, parsed_req.method);
    try std.testing.expectEqualStrings("/v2/pipeline", parsed_req.path);
    try std.testing.expectEqualStrings("Bearer tok_123", parsed_req.getHeader("authorization").?);
    try std.testing.expectEqual(@as(?u64, 15), parsed_req.content_length);

    try std.testing.expectError(error.InvalidHeader, encodeHttp1Request(.{
        .method = .GET,
        .path = "/",
        .host = "example.com",
        .headers = &.{.{ .name = "X-Inject", .value = "a\r\nX-Evil: 1" }},
    }, &req_buf));

    const raw_resp = "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
    const parsed_resp = try parseHttp1ResponseHead(raw_resp);
    try std.testing.expectEqual(@as(u16, 201), parsed_resp.status);
    try std.testing.expectEqual(@as(?u64, 11), parsed_resp.content_length);
    try std.testing.expectEqualStrings("application/json", parsed_resp.getHeader("content-type").?);
    try std.testing.expectEqualStrings("{\"ok\":true}", raw_resp[parsed_resp.body_offset..]);

    const bad_resp = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n";
    try std.testing.expectError(error.AmbiguousFraming, parseHttp1ResponseHead(bad_resp));
    try std.testing.expectError(error.AmbiguousFraming, parseHttp1ResponseHead("HTTP/1.1 200 OK\r\nTransfer-Encoding: xchunked\r\n\r\n"));
    try std.testing.expectError(error.AmbiguousFraming, parseHttp1ResponseHead("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n"));
    try std.testing.expectError(error.InvalidHeader, parseHttp1ResponseHead("HTTP/1.1 200 OK\r\nX-Bad: val\x00ue\r\n\r\n"));
}

test "fuzz parseHttp1Head never crashes" {
    try std.testing.fuzz({}, struct {
        fn run(_: void, smith: *std.testing.Smith) anyerror!void {
            var buf: [512]u8 = undefined;
            const len = smith.sliceWithHash(&buf, 3);
            _ = parseHttp1Head(buf[0..len]) catch {};
        }
    }.run, .{});
}

pub const h2_driver = @import("h2_driver.zig");
pub const quic_h3 = @import("quic_h3.zig");
test {
    _ = c_cores;
    _ = multipart;
    _ = streaming;
    _ = h2_driver;
    _ = quic_h3;
}
