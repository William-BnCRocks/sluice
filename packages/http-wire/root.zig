//! http-wire: Zero-allocation, bounded sans-IO HTTP/1.1 request parser with strict
//! smuggling defense, plus HTTP/2 Rapid Reset & 0-RTT protocol guard configs.

const std = @import("std");
pub const c_cores = @import("c_cores.zig");
pub const multipart = @import("multipart.zig");
pub const outbound = @import("outbound.zig");
pub const chunked = @import("chunked.zig");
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

// Outbound (client-side) HTTP/1.1 codec: request encoder, response head parser, chunked decoder.
pub const OutboundRequest = outbound.OutboundRequest;
pub const EncodeError = outbound.EncodeError;
pub const encodeRequest = outbound.encodeRequest;
pub const encodeRequestHead = outbound.encodeRequestHead;
pub const ParsedResponse = outbound.ParsedResponse;
pub const ResponseParseError = outbound.ResponseParseError;
pub const parseResponseHead = outbound.parseResponseHead;
pub const ChunkedDecoder = chunked.ChunkedDecoder;
pub const ChunkedError = chunked.ChunkedError;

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

/// Strict HTTP/1.1 head parser: rejects CL+TE smuggling, duplicate CL, obs-fold, and oversized heads.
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

test "parseHttp1Head parses valid request and rejects CL+TE smuggling" {
    const ok_raw = "GET /healthz HTTP/1.1\r\nHost: example.com\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n\r\n";
    const req = try parseHttp1Head(ok_raw);
    try std.testing.expectEqual(Method.GET, req.method);
    try std.testing.expectEqualStrings("/healthz", req.path);
    try std.testing.expectEqualStrings("example.com", req.getHeader("host").?);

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
    _ = outbound;
    _ = chunked;
    _ = h2_driver;
    _ = quic_h3;
}
