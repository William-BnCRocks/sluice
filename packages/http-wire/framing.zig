//! http-framing: Zero-allocation, zero-C, zero-network sans-IO HTTP/1.1
//! request/response parser, request/response head encoders, chunked/SSE decoders,
//! and multipart helpers for offline and no-TLS builds.

const std = @import("std");
pub const multipart = @import("multipart.zig");
pub const streaming = @import("streaming.zig");
pub const huffman = @import("huffman.zig");
pub const prefix_coding = @import("prefix_coding.zig");
pub const hpack = @import("hpack.zig");
pub const h2_frame = @import("h2_frame.zig");
pub const qpack = @import("qpack.zig");
pub const h3_frame = @import("h3_frame.zig");
pub const h3_session = @import("h3_session.zig");
pub const field_rules = @import("field_rules.zig");
pub const ChunkedDecoder = streaming.ChunkedDecoder;
pub const SseDecoder = streaming.SseDecoder;
pub const SseEvent = streaming.SseEvent;
const assert = std.debug.assert;

pub const headers_max: u32 = 64;
pub const header_bytes_max: u32 = 16 * 1024;

pub const method_token_bytes_max: usize = 64;

/// Validates an RFC 9110 Section 5.6.2 HTTP token (`tchar+`) for method names.
pub fn isValidMethodToken(raw: []const u8) bool {
    return raw.len <= method_token_bytes_max and isFieldName(raw);
}

/// Field names use the same token grammar as methods, with an independent byte budget.
pub fn isFieldName(raw: []const u8) bool {
    if (raw.len == 0) return false;
    for (raw) |c| {
        const is_tchar = (c >= 'A' and c <= 'Z') or
            (c >= 'a' and c <= 'z') or
            (c >= '0' and c <= '9') or
            switch (c) {
                '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
                else => false,
            };
        if (!is_tchar) return false;
    }
    return true;
}

pub const Method = enum(u8) {
    GET,
    HEAD,
    POST,
    PUT,
    DELETE,
    OPTIONS,
    PATCH,
    OTHER,

    pub fn isIdempotent(self: Method) bool {
        return switch (self) {
            .GET, .HEAD, .OPTIONS => true,
            .POST, .PUT, .DELETE, .PATCH, .OTHER => false,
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
            .OTHER => "OTHER",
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
    method_span: ByteSpan = .{ .off = 0, .len = 0 },
    path_span: ByteSpan,
    authority_span: ?ByteSpan = null,
    headers: [headers_max]HeaderSpan = undefined,
    header_count: u32 = 0,
    content_length: ?u64 = null,
    chunked: bool = false,
    /// Minor version from the request line: 1 for `HTTP/1.1`, 0 for `HTTP/1.0`.
    minor_version: u8 = 1,
    early_data: bool = false,
    body_offset: u32 = 0,

    pub fn methodToken(self: *const ParsedRequestSpans, raw: []const u8) []const u8 {
        if (self.method_span.len > 0) return self.method_span.slice(raw);
        return self.method.asText();
    }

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
        if (std.ascii.eqlIgnoreCase(target_name, "host")) {
            if (self.authority_span) |a| return a.slice(raw);
        }
        return null;
    }

    /// Materializes borrowed `[]const u8` slices against the final `raw` buffer.
    pub fn materialize(self: *const ParsedRequestSpans, raw: []const u8) ParsedRequest {
        assert(self.header_count <= headers_max);
        var out = ParsedRequest{
            .method = self.method,
            .method_token = if (self.method_span.len > 0) self.method_span.slice(raw) else self.method.asText(),
            .path = self.path_span.slice(raw),
            .authority = if (self.authority_span) |a| a.slice(raw) else null,
            .header_count = self.header_count,
            .content_length = self.content_length,
            .chunked = self.chunked,
            .early_data = self.early_data,
            .minor_version = self.minor_version,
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
pub const ParsedAuthority = struct {
    /// Canonical host without brackets (for IPv6), port, or trailing FQDN dot.
    host: []const u8,
    port: ?u16 = null,
    is_ipv6: bool = false,
};

pub const AbsoluteRequestTarget = struct {
    authority: []const u8,
    default_port: u16,
    /// Origin-form path component (empty when the target omitted a path, or starting with '/' or '?').
    origin_path: []const u8,
};

pub const ParsedRequest = ParsedRequestWithLimit(headers_max);

/// Same syntax and borrowed fields at trust boundaries with different budgets.
pub fn ParsedRequestWithLimit(comptime field_limit: usize) type {
    return struct {
        method: Method,
        method_token: []const u8 = "",
        path: []const u8,
        /// Single validated HTTP authority from `Host` or an absolute-form request-target.
        authority: ?[]const u8 = null,
        headers: [field_limit]Header = undefined,
        header_count: u32 = 0,
        content_length: ?u64 = null,
        chunked: bool = false,
        /// Minor version from the request line: 1 for `HTTP/1.1`, 0 for `HTTP/1.0`.
        minor_version: u8 = 1,
        early_data: bool = false,
        body_offset: u32 = 0,

        /// Returns the exact wire method token (for both standard and extension methods).
        pub fn methodToken(self: *const @This()) []const u8 {
            return if (self.method_token.len > 0) self.method_token else self.method.asText();
        }

        pub fn getHeader(self: *const @This(), target_name: []const u8) ?[]const u8 {
            assert(self.header_count <= field_limit);
            for (self.headers[0..self.header_count]) |hdr| {
                if (std.ascii.eqlIgnoreCase(hdr.name, target_name)) {
                    return hdr.value;
                }
            }
            if (std.ascii.eqlIgnoreCase(target_name, "host")) {
                return self.authority;
            }
            return null;
        }

        /// True when the client expects this connection to stay open after the response.
        pub fn wantsKeepAlive(self: *const @This()) bool {
            assert(self.header_count <= field_limit);
            return connectionPersists(self.minor_version, self.headers[0..self.header_count]);
        }

        /// Returns the origin-form request path, stripping `http://authority` or `https://authority`
        /// when the request-target used absolute-form.
        pub fn originPath(self: *const @This()) []const u8 {
            const abs = (parseAbsoluteRequestTarget(self.path) catch return self.path) orelse return self.path;
            if (abs.origin_path.len == 0) return "/";
            return abs.origin_path;
        }
    };
}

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
    DuplicateHost,
    InvalidHost,
    AmbiguousAuthority,
};

pub const OutboundRequest = struct {
    method: Method = .GET,
    /// Optional explicit wire method token (required when `method == .OTHER`).
    method_token: ?[]const u8 = null,
    path: []const u8 = "/",
    host: []const u8,
    headers: []const Header = &.{},
    body: []const u8 = "",
    keep_alive: bool = false,
};

pub const EncodeError = error{
    BufferTooSmall,
    InvalidMethod,
    InvalidRequestTarget,
    InvalidHost,
    InvalidHeader,
};

fn isCleanToken(s: []const u8) bool {
    return s.len <= 128 and isFieldName(s);
}

/// Preserve horizontal tab and obs-text, reject other controls and DEL.
pub fn isFieldValue(s: []const u8) bool {
    for (s) |c| {
        if ((c < 0x20 and c != '\t') or c == 0x7f) return false;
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

fn parseAuthorityPort(port_str: []const u8) error{InvalidHost}!u16 {
    if (port_str.len == 0 or port_str.len > 5) return error.InvalidHost;
    for (port_str) |ch| {
        if (ch < '0' or ch > '9') return error.InvalidHost;
    }
    const port = std.fmt.parseInt(u16, port_str, 10) catch return error.InvalidHost;
    if (port == 0) return error.InvalidHost;
    return port;
}

/// Validates an HTTP `Host` / `:authority` value per RFC 9110 §7.2 (no userinfo, no path/query,
/// valid bracketed IPv6 or DNS/IPv4 host, optional non-zero `u16` port).
pub fn parseAuthority(raw: []const u8) error{InvalidHost}!ParsedAuthority {
    // Max DNS hostname (253) + optional trailing '.' (1) + ':' + 5-digit port (6) = 260 bytes.
    if (raw.len == 0 or raw.len > 260) return error.InvalidHost;
    for (raw) |ch| {
        if (ch <= 0x20 or ch >= 0x7F) return error.InvalidHost;
        switch (ch) {
            '@', '/', '?', '#', '\\', ',' => return error.InvalidHost,
            else => {},
        }
    }

    if (raw[0] == '[') {
        const close = std.mem.indexOfScalar(u8, raw, ']') orelse return error.InvalidHost;
        const addr = raw[1..close];
        if (addr.len < 2 or std.mem.indexOfScalar(u8, addr, '%') != null) return error.InvalidHost;
        _ = std.Io.net.Ip6Address.parse(addr, 0) catch return error.InvalidHost;
        const rest = raw[close + 1 ..];
        const port: ?u16 = if (rest.len == 0)
            null
        else if (rest[0] == ':')
            try parseAuthorityPort(rest[1..])
        else
            return error.InvalidHost;
        return .{ .host = addr, .port = port, .is_ipv6 = true };
    }

    if (std.mem.indexOfAny(u8, raw, "[]") != null) return error.InvalidHost;
    var host_part = raw;
    var port: ?u16 = null;
    if (std.mem.indexOfScalar(u8, raw, ':')) |colon| {
        if (std.mem.indexOfScalarPos(u8, raw, colon + 1, ':') != null) return error.InvalidHost;
        host_part = raw[0..colon];
        port = try parseAuthorityPort(raw[colon + 1 ..]);
    }
    if (host_part.len == 0) return error.InvalidHost;

    // Strip at most one trailing FQDN dot; reject bare "." or empty labels ("..").
    const canonical = if (host_part[host_part.len - 1] == '.')
        host_part[0 .. host_part.len - 1]
    else
        host_part;
    if (canonical.len == 0 or canonical.len > 253 or canonical[0] == '.' or canonical[canonical.len - 1] == '.') {
        return error.InvalidHost;
    }

    var prev_dot = false;
    for (canonical) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or
            (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or
            ch == '.' or ch == '-' or ch == '_';
        if (!ok) return error.InvalidHost;
        if (ch == '.') {
            if (prev_dot) return error.InvalidHost;
            prev_dot = true;
        } else {
            prev_dot = false;
        }
    }

    return .{ .host = canonical, .port = port, .is_ipv6 = false };
}

/// Compares two bare hostnames or IP literals (IPv4, DNS, or bare IPv6 without brackets/ports).
/// IPv6 literals are compared by parsed 16-byte address so equivalent spellings (`::1` and
/// `0:0:0:0:0:0:0:1`) match identically.
pub fn hostsMatch(a: []const u8, b: []const u8) bool {
    const a_ipv6 = std.mem.indexOfScalar(u8, a, ':') != null;
    const b_ipv6 = std.mem.indexOfScalar(u8, b, ':') != null;
    if (a_ipv6 != b_ipv6) return false;
    if (a_ipv6) {
        if (std.mem.indexOfScalar(u8, a, '%') != null or std.mem.indexOfScalar(u8, b, '%') != null) {
            return false;
        }
        const lip = std.Io.net.Ip6Address.parse(a, 0) catch return false;
        const rip = std.Io.net.Ip6Address.parse(b, 0) catch return false;
        return std.mem.eql(u8, &lip.bytes, &rip.bytes);
    }
    return std.ascii.eqlIgnoreCase(a, b);
}

/// Returns true when `a` and `b` are valid authorities denoting the same host and effective port.
pub fn authoritiesMatch(a: []const u8, b: []const u8, default_port: ?u16) bool {
    const left = parseAuthority(a) catch return false;
    const right = parseAuthority(b) catch return false;
    if (left.is_ipv6 != right.is_ipv6) return false;
    if ((left.port orelse default_port) != (right.port orelse default_port)) return false;
    if (left.is_ipv6) {
        const lip = std.Io.net.Ip6Address.parse(left.host, 0) catch return false;
        const rip = std.Io.net.Ip6Address.parse(right.host, 0) catch return false;
        return std.mem.eql(u8, &lip.bytes, &rip.bytes);
    }
    return std.ascii.eqlIgnoreCase(left.host, right.host);
}

/// Parses an absolute-form `http://` or `https://` request-target into its validated authority,
/// default scheme port, and origin-form path component. Returns `null` for non-absolute targets.
pub fn parseAbsoluteRequestTarget(target: []const u8) error{InvalidHost}!?AbsoluteRequestTarget {
    var default_port: u16 = 0;
    var rest: []const u8 = undefined;
    if (target.len >= 7 and std.ascii.eqlIgnoreCase(target[0..7], "http://")) {
        default_port = 80;
        rest = target[7..];
    } else if (target.len >= 8 and std.ascii.eqlIgnoreCase(target[0..8], "https://")) {
        default_port = 443;
        rest = target[8..];
    } else {
        return null;
    }

    const sep = std.mem.indexOfAny(u8, rest, "/?");
    const authority = if (sep) |idx| rest[0..idx] else rest;
    _ = try parseAuthority(authority);
    const origin_path = if (sep) |idx| rest[idx..] else "";
    return .{
        .authority = authority,
        .default_port = default_port,
        .origin_path = origin_path,
    };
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

    const method_text = if (req.method_token) |tok| blk: {
        if (!isValidMethodToken(tok)) return error.InvalidMethod;
        break :blk tok;
    } else blk: {
        if (req.method == .OTHER) return error.InvalidMethod;
        break :blk req.method.asText();
    };
    if (std.mem.eql(u8, req.path, "*") and !std.mem.eql(u8, method_text, "OPTIONS")) return error.InvalidRequestTarget;

    var pos: usize = 0;
    const conn_val = if (req.keep_alive) "keep-alive" else "close";
    const head = std.fmt.bufPrint(
        out[pos..],
        "{s} {s} HTTP/1.1\r\nHost: {s}\r\nConnection: {s}\r\n",
        .{ method_text, req.path, req.host, conn_val },
    ) catch return error.BufferTooSmall;
    pos += head.len;

    if (content_length) |length| {
        const cl = std.fmt.bufPrint(out[pos..], "Content-Length: {d}\r\n", .{length}) catch return error.BufferTooSmall;
        pos += cl.len;
    }

    for (req.headers) |hdr| {
        if (!isCleanToken(hdr.name) or !isFieldValue(hdr.value)) return error.InvalidHeader;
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

/// Whether a message's sender keeps the connection open after it (RFC 9112 Section 9.3).
/// A `close` token in any `Connection` field wins. Otherwise HTTP/1.1 persists by
/// default and HTTP/1.0 persists only with an explicit `keep-alive` token.
pub fn connectionPersists(minor_version: u8, headers: []const Header) bool {
    var keep_alive = minor_version >= 1;
    for (headers) |hdr| {
        if (!std.ascii.eqlIgnoreCase(hdr.name, "Connection")) continue;
        var tokens = std.mem.splitScalar(u8, hdr.value, ',');
        while (tokens.next()) |raw_token| {
            const token = std.mem.trim(u8, raw_token, " \t");
            if (std.ascii.eqlIgnoreCase(token, "close")) return false;
            if (std.ascii.eqlIgnoreCase(token, "keep-alive")) keep_alive = true;
        }
    }
    return keep_alive;
}

/// Reason phrase for a response status. Statuses not listed here return `"OK"`.
pub fn statusReason(status: u16) []const u8 {
    return switch (status) {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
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
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Payload Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        417 => "Expectation Failed",
        425 => "Too Early",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        507 => "Insufficient Storage",
        else => "OK",
    };
}

/// True for statuses whose response never has a body (1xx, 204 and 304).
pub fn isBodylessStatus(status: u16) bool {
    return (status >= 100 and status < 200) or status == 204 or status == 304;
}

/// How the receiver finds the end of a response body.
pub const ResponseFraming = union(enum) {
    /// No framing field. The body ends when the connection closes, or the status
    /// (204, 304) has no body.
    none,
    content_length: u64,
    chunked,
};

pub const OutboundResponse = struct {
    /// Final status, 200 to 599.
    status: u16 = 200,
    /// Replaces the `statusReason` phrase.
    reason: ?[]const u8 = null,
    /// `Connection`, `Content-Length` and `Transfer-Encoding` are refused here:
    /// `keep_alive` and `framing` own them.
    headers: []const Header = &.{},
    framing: ResponseFraming = .{ .content_length = 0 },
    /// Writes `Connection: keep-alive` when true and `Connection: close` when false.
    keep_alive: bool = false,
};

pub const ResponseEncodeError = error{
    BufferTooSmall,
    InvalidStatus,
    InvalidReason,
    InvalidHeader,
    /// The receiver could not find the end of this body, or the status forbids the field.
    InvalidFraming,
};

/// Encodes the status line and headers of a final response. The caller sends the
/// body in the chosen framing, and closes the connection afterwards unless
/// `keep_alive` is set. Nothing is escaped: a header or reason holding CR, LF, NUL
/// or another control character is refused.
pub fn encodeHttp1ResponseHead(resp: OutboundResponse, out: []u8) ResponseEncodeError![]const u8 {
    if (resp.status < 200 or resp.status > 599) return error.InvalidStatus;
    const reason = resp.reason orelse statusReason(resp.status);
    if (!isFieldValue(reason)) return error.InvalidReason;
    switch (resp.framing) {
        // Without a length only the end of the connection ends the body.
        .none => if (resp.keep_alive and !isBodylessStatus(resp.status)) return error.InvalidFraming,
        .content_length => if (resp.status == 204) return error.InvalidFraming,
        .chunked => if (isBodylessStatus(resp.status)) return error.InvalidFraming,
    }

    var w = std.Io.Writer.fixed(out);
    writeResponseHead(&w, resp, reason) catch |err| switch (err) {
        error.WriteFailed => return error.BufferTooSmall,
        error.InvalidHeader => return error.InvalidHeader,
    };
    return w.buffered();
}

fn writeResponseHead(w: *std.Io.Writer, resp: OutboundResponse, reason: []const u8) (std.Io.Writer.Error || error{InvalidHeader})!void {
    try w.print("HTTP/1.1 {d} {s}\r\n", .{ resp.status, reason });
    switch (resp.framing) {
        .none => {},
        .content_length => |len| try w.print("Content-Length: {d}\r\n", .{len}),
        .chunked => try w.writeAll("Transfer-Encoding: chunked\r\n"),
    }
    try w.print("Connection: {s}\r\n", .{if (resp.keep_alive) "keep-alive" else "close"});
    for (resp.headers) |hdr| {
        if (!isCleanToken(hdr.name) or !isFieldValue(hdr.value)) return error.InvalidHeader;
        for ([_][]const u8{ "Connection", "Content-Length", "Transfer-Encoding" }) |owned| {
            if (std.ascii.eqlIgnoreCase(hdr.name, owned)) return error.InvalidHeader;
        }
        try w.print("{s}: {s}\r\n", .{ hdr.name, hdr.value });
    }
    try w.writeAll("\r\n");
}

pub const ParsedResponse = struct {
    status: u16,
    http_minor: u8 = 1,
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
    const search_slice = raw[0..@min(raw.len, header_bytes_max)];
    const head_end = std.mem.indexOf(u8, search_slice, "\r\n\r\n") orelse {
        if (raw.len >= header_bytes_max) return error.HeadersTooLarge;
        return error.Incomplete;
    };

    const head = raw[0..head_end];
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    const status_line = lines.next() orelse return error.InvalidStatusLine;
    if (!isFieldValue(status_line)) return error.InvalidStatusLine;

    const is_http10 = std.mem.startsWith(u8, status_line, "HTTP/1.0 ");
    if (!std.mem.startsWith(u8, status_line, "HTTP/1.1 ") and !is_http10) {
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
        .http_minor = if (is_http10) 0 else 1,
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
        if (!isFieldName(name)) return error.InvalidHeader;
        const raw_val = line[colon + 1 ..];
        if (!isFieldValue(raw_val)) return error.InvalidHeader;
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
        .method_span = sliceToSpan(raw.ptr, parsed.method_token),
        .path_span = sliceToSpan(raw.ptr, parsed.path),
        .authority_span = if (parsed.authority) |a| sliceToSpan(raw.ptr, a) else null,
        .header_count = parsed.header_count,
        .content_length = parsed.content_length,
        .chunked = parsed.chunked,
        .early_data = parsed.early_data,
        .minor_version = parsed.minor_version,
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
    return parseHttp1HeadWithLimits(raw, header_bytes_max, headers_max);
}

/// The origin adapter also validates locally generated fields. Keep that
/// larger budget separate from the public ingress parser's defaults.
pub fn parseHttp1HeadWithLimits(raw: []const u8, comptime byte_limit: usize, comptime field_limit: usize) ParseError!ParsedRequestWithLimit(field_limit) {
    const search_slice = raw[0..@min(raw.len, byte_limit)];
    const head_end = std.mem.indexOf(u8, search_slice, "\r\n\r\n") orelse {
        if (raw.len >= byte_limit) return error.HeadersTooLarge;
        return error.Incomplete;
    };

    const head = raw[0..head_end];
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    const req_line = lines.next() orelse return error.InvalidRequestLine;
    if (!isFieldValue(req_line)) return error.InvalidRequestLine;

    var parts = std.mem.splitScalar(u8, req_line, ' ');
    const method_str = parts.next() orelse return error.InvalidRequestLine;
    const path = parts.next() orelse return error.InvalidRequestLine;
    const version = parts.next() orelse return error.InvalidRequestLine;
    if (parts.next() != null) return error.InvalidRequestLine;
    const is_http11 = std.mem.eql(u8, version, "HTTP/1.1");
    if (!is_http11 and !std.mem.eql(u8, version, "HTTP/1.0")) {
        return error.InvalidRequestLine;
    }
    if (path.len == 0) return error.InvalidRequestLine;
    if (std.mem.eql(u8, path, "*") and !std.mem.eql(u8, method_str, "OPTIONS")) return error.InvalidRequestLine;
    for (path) |pc| {
        if (pc <= 0x20 or pc >= 0x7F) return error.InvalidRequestLine;
    }

    if (!isValidMethodToken(method_str)) return error.InvalidRequestLine;
    const method = Method.parse(method_str) orelse .OTHER;

    var req = ParsedRequestWithLimit(field_limit){
        .method = method,
        .method_token = method_str,
        .path = path,
        .body_offset = @intCast(head_end + 4),
        .minor_version = if (is_http11) 1 else 0,
    };

    const abs_target = try parseAbsoluteRequestTarget(path);

    var has_content_length = false;
    var has_transfer_encoding = false;
    var host_value: ?[]const u8 = null;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        if (line[0] == ' ' or line[0] == '\t') return error.ObsoleteLineFolding;
        if (req.header_count >= field_limit) return error.TooManyHeaders;

        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.InvalidHeader;
        if (colon == 0) return error.InvalidHeader;

        const name = line[0..colon];
        if (!isFieldName(name)) return error.InvalidHeader;
        const raw_val = line[colon + 1 ..];
        if (!isFieldValue(raw_val)) return error.InvalidHeader;
        const value = std.mem.trim(u8, raw_val, " \t");

        if (std.ascii.eqlIgnoreCase(name, "Host")) {
            if (host_value != null) return error.DuplicateHost;
            _ = try parseAuthority(value);
            host_value = value;
        } else if (std.ascii.eqlIgnoreCase(name, "Content-Length")) {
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
    if (abs_target) |abs| {
        if (host_value) |hv| {
            if (!authoritiesMatch(abs.authority, hv, abs.default_port)) {
                return error.AmbiguousAuthority;
            }
            req.authority = hv;
        } else {
            req.authority = abs.authority;
        }
    } else if (host_value) |hv| {
        req.authority = hv;
    } else if (is_http11) {
        return error.InvalidHost;
    }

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

test "parsed requests expose the HTTP minor version and connection persistence" {
    const t = std.testing;
    const cases = [_]struct { head: []const u8, minor: u8, keep_alive: bool }{
        .{ .head = "GET / HTTP/1.1\r\nHost: x\r\n\r\n", .minor = 1, .keep_alive = true },
        .{ .head = "GET / HTTP/1.1\r\nHost: x\r\nConnection: Close\r\n\r\n", .minor = 1, .keep_alive = false },
        .{ .head = "GET / HTTP/1.1\r\nHost: x\r\nConnection: keep-alive, x-hop , close\r\n\r\n", .minor = 1, .keep_alive = false },
        .{ .head = "GET / HTTP/1.1\r\nHost: x\r\nConnection: x-close\r\n\r\n", .minor = 1, .keep_alive = true },
        .{ .head = "GET / HTTP/1.0\r\n\r\n", .minor = 0, .keep_alive = false },
        .{ .head = "GET / HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\n", .minor = 0, .keep_alive = true },
        .{ .head = "GET / HTTP/1.0\r\nConnection: keep-alive\r\nConnection: close\r\n\r\n", .minor = 0, .keep_alive = false },
    };
    for (cases) |case| {
        const req = try parseHttp1Head(case.head);
        try t.expectEqual(case.minor, req.minor_version);
        try t.expectEqual(case.keep_alive, req.wantsKeepAlive());
        const spans = try parseHttp1HeadSpans(case.head);
        try t.expectEqual(case.minor, spans.minor_version);
        try t.expectEqual(case.minor, spans.materialize(case.head).minor_version);
    }
    for ([_][]const u8{ "HTTP/1.2", "HTTP/2.0", "HTTP/1", "HTTP/1.", "HTTP/1.10", "HTTP/01.1", "http/1.1", "HTTP/1.1 " }) |version| {
        var buf: [64]u8 = undefined;
        const head = try std.fmt.bufPrint(&buf, "GET / {s}\r\nHost: x\r\n\r\n", .{version});
        try t.expectError(error.InvalidRequestLine, parseHttp1Head(head));
        try t.expectError(error.InvalidRequestLine, parseHttp1HeadSpans(head));
    }
}

test "statusReason returns the registered phrases" {
    const cases = [_]struct { u16, []const u8 }{
        .{ 200, "OK" },
        .{ 302, "Found" },
        .{ 303, "See Other" },
        .{ 308, "Permanent Redirect" },
        .{ 408, "Request Timeout" },
        .{ 411, "Length Required" },
        .{ 414, "URI Too Long" },
        .{ 415, "Unsupported Media Type" },
        .{ 417, "Expectation Failed" },
        .{ 502, "Bad Gateway" },
        .{ 504, "Gateway Timeout" },
        .{ 507, "Insufficient Storage" },
        // Unlisted statuses keep the fallback phrase.
        .{ 299, "OK" },
        .{ 599, "OK" },
        .{ 0, "OK" },
    };
    for (cases) |case| try std.testing.expectEqualStrings(case[1], statusReason(case[0]));
}

test "encodeHttp1ResponseHead writes one connection and framing choice" {
    const t = std.testing;
    var buf: [256]u8 = undefined;
    try t.expectEqualStrings(
        "HTTP/1.1 201 Created\r\nContent-Length: 5\r\nConnection: keep-alive\r\nContent-Type: text/plain\r\n\r\n",
        try encodeHttp1ResponseHead(.{
            .status = 201,
            .framing = .{ .content_length = 5 },
            .keep_alive = true,
            .headers = &.{.{ .name = "Content-Type", .value = "text/plain" }},
        }, &buf),
    );
    try t.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        try encodeHttp1ResponseHead(.{ .framing = .chunked }, &buf),
    );
    try t.expectEqualStrings(
        "HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n",
        try encodeHttp1ResponseHead(.{ .status = 204, .framing = .none, .keep_alive = true }, &buf),
    );
    const custom = try encodeHttp1ResponseHead(.{ .status = 599, .reason = "Custom", .framing = .none }, &buf);
    try t.expectEqualStrings("HTTP/1.1 599 Custom\r\nConnection: close\r\n\r\n", custom);

    for ([_]bool{ true, false }) |keep_alive| {
        const parsed = try parseHttp1ResponseHead(try encodeHttp1ResponseHead(.{ .keep_alive = keep_alive }, &buf));
        try t.expectEqual(keep_alive, connectionPersists(parsed.http_minor, parsed.headers[0..parsed.header_count]));
        try t.expectEqual(0, parsed.content_length);
    }

    // Every length short of the exact one is refused, and nothing past it is needed.
    const exact = (try encodeHttp1ResponseHead(.{}, &buf)).len;
    for (0..exact) |len| try t.expectError(error.BufferTooSmall, encodeHttp1ResponseHead(.{}, buf[0..len]));
    _ = try encodeHttp1ResponseHead(.{}, buf[0..exact]);
}

test "encodeHttp1ResponseHead rejects header injection and unframed persistence" {
    const t = std.testing;
    var buf: [512]u8 = undefined;
    for ([_]Header{
        .{ .name = "X-A", .value = "a\r\nSet-Cookie: b=1" },
        .{ .name = "X-A", .value = "a\nb" },
        .{ .name = "X-A", .value = "a\rb" },
        .{ .name = "X-A", .value = "a\x00b" },
        .{ .name = "X-A\r\nX-B", .value = "a" },
        .{ .name = "X-A: b", .value = "a" },
        .{ .name = "", .value = "a" },
        .{ .name = "connection", .value = "close" },
        .{ .name = "Content-Length", .value = "0" },
        .{ .name = "TRANSFER-ENCODING", .value = "chunked" },
    }) |hdr| try t.expectError(error.InvalidHeader, encodeHttp1ResponseHead(.{ .headers = &.{hdr} }, &buf));
    try t.expectError(error.InvalidReason, encodeHttp1ResponseHead(.{ .reason = "OK\r\nX-A: b" }, &buf));

    for ([_]u16{ 0, 101, 199, 600 }) |status| {
        try t.expectError(error.InvalidStatus, encodeHttp1ResponseHead(.{ .status = status }, &buf));
    }
    try t.expectError(error.InvalidFraming, encodeHttp1ResponseHead(.{ .framing = .none, .keep_alive = true }, &buf));
    try t.expectError(error.InvalidFraming, encodeHttp1ResponseHead(.{ .status = 204 }, &buf));
    try t.expectError(error.InvalidFraming, encodeHttp1ResponseHead(.{ .status = 304, .framing = .chunked }, &buf));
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

test {
    _ = multipart;
    _ = streaming;
    _ = huffman;
    _ = prefix_coding;
    _ = hpack;
    _ = h2_frame;
    _ = qpack;
    _ = h3_frame;
    _ = h3_session;
    _ = field_rules;
}

test "parseAuthority and parseHttp1Head validate canonical authority and reject ambiguous Host headers" {
    const dns = try parseAuthority("API.Example.COM.:8443");
    try std.testing.expectEqualStrings("API.Example.COM", dns.host);
    try std.testing.expectEqual(@as(?u16, 8443), dns.port);
    try std.testing.expect(!dns.is_ipv6);

    const v6 = try parseAuthority("[::1]:8443");
    try std.testing.expectEqualStrings("::1", v6.host);
    try std.testing.expectEqual(@as(?u16, 8443), v6.port);
    try std.testing.expect(v6.is_ipv6);

    try std.testing.expect(authoritiesMatch("example.com", "EXAMPLE.COM.:80", 80));
    try std.testing.expect(authoritiesMatch("[::1]:443", "[0:0:0:0:0:0:0:1]", 443));
    try std.testing.expect(!authoritiesMatch("example.com:8080", "example.com", 80));
    try std.testing.expect(!authoritiesMatch("a.example.com", "b.example.com", 80));

    // Rejected authority syntax
    const invalid_hosts = [_][]const u8{
        "",
        "user@example.com",
        "example.com/path",
        "example.com?q=1",
        "example.com#frag",
        "example.com:0",
        "example.com:70000",
        "example.com:abc",
        "example.com:",
        "a b.example.com",
        "::1",
        "[::1",
        "[::1]:",
        "[::1%25eth0]:443",
        ".example.com",
        "a..b.example.com",
        "example.com..",
    };
    for (invalid_hosts) |bad| {
        try std.testing.expectError(error.InvalidHost, parseAuthority(bad));
    }

    // Duplicate Host headers must be rejected at the HTTP/1.1 boundary.
    try std.testing.expectError(
        error.DuplicateHost,
        parseHttp1Head("GET / HTTP/1.1\r\nHost: a.example.com\r\nHost: b.example.com\r\n\r\n"),
    );
    try std.testing.expectError(
        error.DuplicateHost,
        parseHttp1Head("GET / HTTP/1.1\r\nHost: a.example.com\r\nhost: a.example.com\r\n\r\n"),
    );
    try std.testing.expectError(
        error.InvalidHost,
        parseHttp1Head("GET / HTTP/1.1\r\nHost: \r\n\r\n"),
    );
    try std.testing.expectError(
        error.InvalidHost,
        parseHttp1Head("GET / HTTP/1.1\r\nHost: user@evil.example\r\n\r\n"),
    );

    // Absolute-form request-target must match Host (if present) and expose originPath().
    const abs_ok = try parseHttp1Head(
        "GET http://api.example.com/v1/items?k=1 HTTP/1.1\r\nHost: API.EXAMPLE.COM.:80\r\n\r\n",
    );
    try std.testing.expectEqualStrings("API.EXAMPLE.COM.:80", abs_ok.authority.?);
    try std.testing.expectEqualStrings("/v1/items?k=1", abs_ok.originPath());

    const abs_no_host = try parseHttp1Head("GET https://[::1]:8443 HTTP/1.1\r\n\r\n");
    try std.testing.expectEqualStrings("[::1]:8443", abs_no_host.authority.?);
    try std.testing.expectEqualStrings("/", abs_no_host.originPath());

    try std.testing.expectError(
        error.AmbiguousAuthority,
        parseHttp1Head("GET http://a.example.com/v1 HTTP/1.1\r\nHost: b.example.com\r\n\r\n"),
    );
    try std.testing.expectError(
        error.AmbiguousAuthority,
        parseHttp1Head("GET http://a.example.com:8080/v1 HTTP/1.1\r\nHost: a.example.com\r\n\r\n"),
    );

    // A 253-byte hostname with optional trailing dot and :443 port (258 bytes total) must be accepted.
    var max_host_buf: [253]u8 = undefined;
    @memset(max_host_buf[0..63], 'a');
    max_host_buf[63] = '.';
    @memset(max_host_buf[64..127], 'b');
    max_host_buf[127] = '.';
    @memset(max_host_buf[128..191], 'c');
    max_host_buf[191] = '.';
    @memset(max_host_buf[192..253], 'd');
    var max_auth_buf: [258]u8 = undefined;
    const max_auth_raw = try std.fmt.bufPrint(&max_auth_buf, "{s}.:443", .{&max_host_buf});
    const max_auth = try parseAuthority(max_auth_raw);
    try std.testing.expectEqualStrings(&max_host_buf, max_auth.host);
    try std.testing.expectEqual(@as(?u16, 443), max_auth.port);
    var over_auth_buf: [258]u8 = undefined;
    const over_auth_raw = try std.fmt.bufPrint(&over_auth_buf, "{s}e:443", .{&max_host_buf});
    try std.testing.expectError(error.InvalidHost, parseAuthority(over_auth_raw));
}

test "parseHttp1Head rejects hostless HTTP/1.1 origin-form while allowing HTTP/1.0 and spans Host fallback" {
    try std.testing.expectError(error.InvalidHost, parseHttp1Head("GET /private HTTP/1.1\r\n\r\n"));

    const http10 = try parseHttp1Head("GET /legacy HTTP/1.0\r\n\r\n");
    try std.testing.expectEqual(@as(?[]const u8, null), http10.authority);
    try std.testing.expectEqualStrings("/legacy", http10.path);

    const abs_raw = "GET http://api.example.com/private HTTP/1.1\r\n\r\n";
    const spans = try parseHttp1HeadSpans(abs_raw);
    try std.testing.expectEqualStrings("api.example.com", spans.getHeader(abs_raw, "Host").?);
    try std.testing.expectEqualStrings("api.example.com", spans.materialize(abs_raw).getHeader("Host").?);

    try std.testing.expect(hostsMatch("::1", "0:0:0:0:0:0:0:1"));
    try std.testing.expect(hostsMatch("2001:DB8::1", "2001:0db8:0:0:0:0:0:1"));
    try std.testing.expect(!hostsMatch("::1", "::2"));
}

test "parseHttp1Head and parseHttp1ResponseHead allow body bytes past header_bytes_max" {
    var req_buf: [header_bytes_max + 256]u8 = undefined;
    const req_head = "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 16600\r\n\r\n";
    @memcpy(req_buf[0..req_head.len], req_head);
    @memset(req_buf[req_head.len..], 'b');
    const parsed_req = try parseHttp1Head(&req_buf);
    try std.testing.expectEqual(Method.POST, parsed_req.method);
    try std.testing.expectEqual(@as(usize, req_head.len), parsed_req.body_offset);

    var resp_buf: [header_bytes_max + 256]u8 = undefined;
    const resp_head = "HTTP/1.1 200 OK\r\nContent-Length: 16600\r\n\r\n";
    @memcpy(resp_buf[0..resp_head.len], resp_head);
    @memset(resp_buf[resp_head.len..], 'r');
    const parsed_resp = try parseHttp1ResponseHead(&resp_buf);
    try std.testing.expectEqual(@as(u16, 200), parsed_resp.status);
    try std.testing.expectEqual(@as(usize, resp_head.len), parsed_resp.body_offset);

    // Header block without terminator at or beyond header_bytes_max still fails with HeadersTooLarge.
    var huge_head: [header_bytes_max + 16]u8 = @splat('X');
    try std.testing.expectError(error.HeadersTooLarge, parseHttp1Head(&huge_head));
    try std.testing.expectError(error.HeadersTooLarge, parseHttp1ResponseHead(&huge_head));
}

test "parseHttp1Head accepts RFC 9110 extension method tokens and rejects invalid tokens" {
    const lock_req = "LOCK /v1/state/app HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
    const parsed = try parseHttp1Head(lock_req);
    try std.testing.expectEqual(Method.OTHER, parsed.method);
    try std.testing.expectEqualStrings("LOCK", parsed.methodToken());
    try std.testing.expect(!parsed.method.isIdempotent());

    const spans = try parseHttp1HeadSpans(lock_req);
    try std.testing.expectEqual(Method.OTHER, spans.method);
    try std.testing.expectEqualStrings("LOCK", spans.methodToken(lock_req));
    const mat = spans.materialize(lock_req);
    try std.testing.expectEqualStrings("LOCK", mat.methodToken());

    const unlock_req = "UNLOCK /v1/state/app HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
    const parsed_unlock = try parseHttp1Head(unlock_req);
    try std.testing.expectEqual(Method.OTHER, parsed_unlock.method);
    try std.testing.expectEqualStrings("UNLOCK", parsed_unlock.methodToken());

    try std.testing.expectError(error.InvalidRequestLine, parseHttp1Head("BAD/METHOD / HTTP/1.1\r\nHost: x\r\n\r\n"));
    try std.testing.expectError(error.InvalidRequestLine, parseHttp1Head("BAD:METHOD / HTTP/1.1\r\nHost: x\r\n\r\n"));
    try std.testing.expectError(error.InvalidRequestLine, parseHttp1Head(" / HTTP/1.1\r\nHost: x\r\n\r\n"));
}

test "encodeHttp1Request validates Method.OTHER and explicit extension method_token" {
    var req_buf: [256]u8 = undefined;
    try std.testing.expectError(error.InvalidMethod, encodeHttp1Request(.{
        .method = .OTHER,
        .path = "/v1/state",
        .host = "example.com",
    }, &req_buf));
    try std.testing.expectError(error.InvalidMethod, encodeHttp1Request(.{
        .method = .OTHER,
        .method_token = "BAD/TOK",
        .path = "/v1/state",
        .host = "example.com",
    }, &req_buf));
    const encoded = try encodeHttp1Request(.{
        .method = .OTHER,
        .method_token = "LOCK",
        .path = "/v1/state",
        .host = "example.com",
    }, &req_buf);
    const parsed = try parseHttp1Head(encoded);
    try std.testing.expectEqual(Method.OTHER, parsed.method);
    try std.testing.expectEqualStrings("LOCK", parsed.methodToken());
}

test "encodeHttp1RequestHead permits asterisk-form only for the effective OPTIONS method" {
    var buf: [256]u8 = undefined;
    var req = OutboundRequest{ .path = "*", .host = "example.test" };
    try std.testing.expectError(error.InvalidRequestTarget, encodeHttp1RequestHead(req, null, &buf));

    req.method = .OPTIONS;
    const encoded = try encodeHttp1RequestHead(req, null, &buf);
    const parsed = try parseHttp1Head(encoded);
    try std.testing.expectEqual(Method.OPTIONS, parsed.method);
    try std.testing.expectEqualStrings("*", parsed.path);

    req.method_token = "GET";
    try std.testing.expectError(error.InvalidRequestTarget, encodeHttp1RequestHead(req, null, &buf));
    req.method_token = "options";
    try std.testing.expectError(error.InvalidRequestTarget, encodeHttp1RequestHead(req, null, &buf));
    req.method = .OTHER;
    req.method_token = "OPTIONS";
    const explicit = try parseHttp1Head(try encodeHttp1RequestHead(req, null, &buf));
    try std.testing.expectEqual(Method.OPTIONS, explicit.method);
    try std.testing.expectEqualStrings("*", explicit.path);
}

test "request and response field grammar preserves valid octets and rejects separators and controls" {
    const request = "GET / HTTP/1.1\r\nHost: example.test\r\n";
    const response = "HTTP/1.1 200 OK\r\n";
    inline for (.{ "X(Bad): ok", "X/Bad: ok", "X: a\x01b", "X: a\x7fb" }) |line| {
        try std.testing.expectError(error.InvalidHeader, parseHttp1Head(request ++ line ++ "\r\n\r\n"));
        try std.testing.expectError(error.InvalidHeader, parseHttp1ResponseHead(response ++ line ++ "\r\n\r\n"));
    }
    const valid = "X-Tag: a\tb\x80\r\n\r\n";
    const parsed = try parseHttp1Head(request ++ valid);
    try std.testing.expectEqualStrings("a\tb\x80", parsed.getHeader("x-tag").?);
    _ = try parseHttp1ResponseHead(response ++ valid);
    _ = try parseHttp1Head("OPTIONS * HTTP/1.1\r\nHost: example.test\r\n\r\n");
    try std.testing.expectError(error.InvalidRequestLine, parseHttp1Head("GET * HTTP/1.1\r\nHost: example.test\r\n\r\n"));
}
