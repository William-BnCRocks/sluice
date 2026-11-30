//! http-wire: Zero-allocation, bounded sans-IO HTTP/1.1 request parser with strict
//! smuggling defense, offset-based `ParsedRequestSpans` (immune to buffer reallocation),
//! plus HTTP/2 Rapid Reset & 0-RTT protocol guard configs.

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
/// a large request body, use `parseHttp1HeadSpans` (or call `.toSpans(old_raw)`)
/// so slice pointers cannot dangle across reallocation.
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

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    assert(needle.len > 0);
    if (haystack.len < needle.len) return false;
    const end = haystack.len - needle.len + 1;
    for (0..end) |i| {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) {
            return true;
        }
    }
    return false;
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

    var parts = std.mem.splitScalar(u8, req_line, ' ');
    const method_str = parts.next() orelse return error.InvalidRequestLine;
    const path = parts.next() orelse return error.InvalidRequestLine;
    const version = parts.next() orelse return error.InvalidRequestLine;
    if (parts.next() != null) return error.InvalidRequestLine;
    if (!std.mem.eql(u8, version, "HTTP/1.1") and !std.mem.eql(u8, version, "HTTP/1.0")) {
        return error.InvalidRequestLine;
    }
    if (path.len == 0) return error.InvalidRequestLine;

    const method = Method.parse(method_str) orelse return error.UnsupportedMethod;

    var req = ParsedRequest{
        .method = method,
        .path = path,
        .body_offset = @intCast(head_end + 4),
    };

    var has_content_length = false;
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
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");

        if (std.ascii.eqlIgnoreCase(name, "Content-Length")) {
            if (has_content_length) return error.DuplicateContentLength;
            has_content_length = true;
            req.content_length = std.fmt.parseInt(u64, value, 10) catch return error.InvalidContentLength;
        } else if (std.ascii.eqlIgnoreCase(name, "Transfer-Encoding")) {
            if (containsIgnoreCase(value, "chunked")) {
                req.chunked = true;
            }
        } else if (std.ascii.eqlIgnoreCase(name, "Early-Data")) {
            if (std.mem.eql(u8, value, "1")) req.early_data = true;
        }

        req.headers[req.header_count] = .{ .name = name, .value = value };
        req.header_count += 1;
    }

    // Hard smuggling guard: reject simultaneous Content-Length and Transfer-Encoding.
    if (has_content_length and req.chunked) return error.AmbiguousFraming;

    return req;
}

test "parseHttp1Head and parseHttp1HeadSpans survive buffer reallocation" {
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

    const fold_raw = "GET / HTTP/1.1\r\nX-Test: a\r\n continued\r\n\r\n";
    try std.testing.expectError(error.ObsoleteLineFolding, parseHttp1Head(fold_raw));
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
