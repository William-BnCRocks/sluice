//! field_rules: validity of HTTP field sections, shared by HTTP/2 (RFC 9113
//! Section 8) and HTTP/3 (RFC 9114 Section 4). It allocates nothing and keeps
//! no field text.
//!
//! A `Message` follows one request or response from its first field to its last
//! body octet. Every violation is `error.Malformed`, which both protocols treat
//! as a stream error. Nothing invalid is repaired or silently dropped, because
//! a peer that reads the same bytes differently is how requests are smuggled.
//! The one exception is `Message.drop_invalid`, for clients.

const std = @import("std");
const builtin = @import("builtin");
const framing = @import("framing.zig");
const assert = std.debug.assert;

pub const Error = error{Malformed};

/// Octets examined one by one, so that tests can bound the work that a small
/// encoding causes.
pub threadlocal var octets_examined: if (builtin.is_test) u64 else void = if (builtin.is_test) 0 else {};

/// Whether `name` is a lowercase token (RFC 9113 Section 8.2.1). Pseudo-header
/// names are not.
pub fn isFieldName(name: []const u8) bool {
    if (builtin.is_test) octets_examined += name.len;
    for (name) |byte| if (std.ascii.isUpper(byte)) return false;
    return framing.isFieldName(name);
}

/// Whether `value` has no control octets but tab, and no space or tab at
/// either end (RFC 9113 Section 8.2.1).
pub fn isFieldValue(value: []const u8) bool {
    if (builtin.is_test) octets_examined += value.len;
    if (value.len == 0) return true;
    if (isBlank(value[0]) or isBlank(value[value.len - 1])) return false;
    return framing.isFieldValue(value);
}

fn isBlank(byte: u8) bool {
    return byte == ' ' or byte == '\t';
}

/// Fields that describe one HTTP/1.1 connection and are malformed in later
/// versions (RFC 9113 Section 8.2.2). `te` is handled by its value.
pub fn isConnectionSpecific(name: []const u8) bool {
    const names = [_][]const u8{ "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade" };
    for (names) |candidate| if (std.mem.eql(u8, name, candidate)) return true;
    return false;
}

pub const Pseudo = enum {
    method,
    scheme,
    authority,
    path,
    protocol,
    status,

    pub fn parse(name: []const u8) ?Pseudo {
        if (name.len == 0 or name[0] != ':') return null;
        return std.meta.stringToEnum(Pseudo, name[1..]);
    }
};

/// What to do with a field that is not malformed.
pub const Action = enum {
    keep,
    /// The field has no meaning in this message and must not reach the
    /// application (RFC 9110 Section 8.6).
    drop,
};

pub const Message = struct {
    kind: Kind,
    seen: std.EnumSet(Pseudo) = .empty,
    stage: Stage = .pseudo,
    method: Method = .other,
    path_form: enum { other, absolute, asterisk } = .other,
    scheme_is_http: bool = false,
    has_host: bool = false,
    status: u16 = 0,
    /// The announced body length. It is zero when the message cannot have a body.
    content_length: ?u64 = null,
    received: u64 = 0,
    /// For responses: drop a regular field with an invalid name or value
    /// instead of refusing the message. Such responses are common enough that
    /// browsers and proxies tolerate them. Uppercase names, pseudo-headers,
    /// `content-length`, `te` and connection-specific fields stay errors.
    drop_invalid: bool = false,

    pub const Method = enum { head, connect, options, other };

    pub const Kind = union(enum) {
        request: struct {
            /// Whether we advertised extended CONNECT (RFC 8441).
            extended_connect: bool = false,
        },
        /// The method of the request that this response answers.
        response: Method,
    };

    const Stage = enum { pseudo, regular, body, trailers, done };

    pub fn init(kind: Kind) Message {
        return .{ .kind = kind };
    }

    /// The method class for `Kind.response`.
    pub fn methodOf(method: []const u8) Method {
        if (std.mem.eql(u8, method, "HEAD")) return .head;
        if (std.mem.eql(u8, method, "CONNECT")) return .connect;
        if (std.mem.eql(u8, method, "OPTIONS")) return .options;
        return .other;
    }

    /// Checks the next field of the header or trailer section.
    pub fn field(message: *Message, name: []const u8, value: []const u8) Error!Action {
        assert(message.stage != .body and message.stage != .done);
        const valid_value = isFieldValue(value);
        if (!valid_value and !message.drop_invalid) return error.Malformed;
        if (name.len > 0 and name[0] == ':') {
            // Pseudo-headers come first, once each, and never in trailers.
            const pseudo = Pseudo.parse(name) orelse return error.Malformed;
            if (message.stage != .pseudo or message.seen.contains(pseudo)) return error.Malformed;
            message.seen.insert(pseudo);
            try message.pseudoField(pseudo, value);
            return .keep;
        }
        if (message.stage == .pseudo) message.stage = .regular;
        const valid_name = isFieldName(name);
        if (!valid_name) {
            if (!message.drop_invalid) return error.Malformed;
            // The first invalid octet decides, as in nghttp2.
            for (name) |byte| {
                if (std.ascii.isUpper(byte)) return error.Malformed;
                if (!framing.isFieldName(&.{byte})) break;
            }
            return .drop;
        }
        if (isConnectionSpecific(name)) return error.Malformed;
        if (std.mem.eql(u8, name, "te")) {
            if (!std.ascii.eqlIgnoreCase(value, "trailers")) return error.Malformed;
        }
        // In trailers too, a length must match the body and not repeat.
        if (std.mem.eql(u8, name, "content-length")) return message.contentLength(value);
        if (message.kind == .request and std.mem.eql(u8, name, "host")) {
            if (message.has_host or !isAuthority(value)) return error.Malformed;
            message.has_host = true;
        }
        return if (valid_value) .keep else .drop;
    }

    /// Takes the next field of a list that is over its limit, which nobody will
    /// use. A small encoding can repeat a long field very often, so regular
    /// fields are not examined. Pseudo-headers are: a message has few of them
    /// before the next is an error.
    pub fn skip(message: *Message, name: []const u8, value: []const u8) Error!void {
        if (name.len > 0 and name[0] == ':') {
            _ = try message.field(name, value);
            return;
        }
        if (message.stage == .pseudo) message.stage = .regular;
        if (std.mem.eql(u8, name, "host")) message.has_host = true;
    }

    fn pseudoField(message: *Message, pseudo: Pseudo, value: []const u8) Error!void {
        const valid = switch (message.kind) {
            .request => |options| switch (pseudo) {
                .method => valid: {
                    message.method = methodOf(value);
                    break :valid framing.isValidMethodToken(value);
                },
                .scheme => valid: {
                    message.scheme_is_http = std.ascii.eqlIgnoreCase(value, "http") or
                        std.ascii.eqlIgnoreCase(value, "https");
                    break :valid isScheme(value);
                },
                .authority => value.len > 0 and isAuthority(value),
                .path => valid: {
                    if (value.len == 0) break :valid false;
                    message.path_form = if (value[0] == '/')
                        .absolute
                    else if (std.mem.eql(u8, value, "*")) .asterisk else .other;
                    break :valid isPath(value);
                },
                .protocol => options.extended_connect and framing.isFieldName(value),
                .status => false,
            },
            .response => valid: {
                if (pseudo != .status or value.len != 3) break :valid false;
                for (value) |digit| if (!std.ascii.isDigit(digit)) break :valid false;
                message.status = @as(u16, value[0] - '0') * 100 + @as(u16, value[1] - '0') * 10 + (value[2] - '0');
                // 101 has no meaning after HTTP/1.1 (RFC 9113 Section 8.6).
                break :valid message.status >= 100 and message.status != 101;
            },
        };
        if (!valid) return error.Malformed;
    }

    fn contentLength(message: *Message, value: []const u8) Error!Action {
        if (message.content_length != null or value.len == 0) return error.Malformed;
        for (value) |digit| if (!std.ascii.isDigit(digit)) return error.Malformed;
        const length = std.fmt.parseInt(u63, value, 10) catch return error.Malformed;
        switch (message.kind) {
            .request => {},
            .response => |method| {
                if (message.status < 200) return error.Malformed;
                // Some servers send a zero length with 204, where none is allowed.
                if (message.status == 204) {
                    if (length != 0) return error.Malformed;
                    message.content_length = 0;
                    return .drop;
                }
                if (method == .connect and message.status < 300) return .drop;
            },
        }
        message.content_length = length;
        return .keep;
    }

    pub const Head = enum { final, informational };

    /// Ends the header section. After `informational` the same message expects
    /// another header section.
    pub fn finishHead(message: *Message) Error!Head {
        assert(message.stage == .pseudo or message.stage == .regular);
        switch (message.kind) {
            .request => try message.checkRequest(),
            .response => |method| {
                if (!message.seen.contains(.status)) return error.Malformed;
                if (message.status < 200) {
                    message.* = .{ .kind = message.kind, .drop_invalid = message.drop_invalid };
                    return .informational;
                }
                // The length then describes the body a GET would have had.
                if (method == .head or message.status == 204 or message.status == 304) message.content_length = 0;
            },
        }
        message.stage = .body;
        return .final;
    }

    fn checkRequest(message: *Message) Error!void {
        const has = message.seen;
        if (!has.contains(.method)) return error.Malformed;
        if (message.method == .connect and !has.contains(.protocol)) {
            if (!has.contains(.authority) or has.contains(.scheme) or has.contains(.path)) return error.Malformed;
            message.content_length = null;
            return;
        }
        if (!has.contains(.scheme) or !has.contains(.path)) return error.Malformed;
        if (!has.contains(.authority) and !message.has_host) return error.Malformed;
        if (has.contains(.protocol) and (message.method != .connect or !has.contains(.authority))) return error.Malformed;
        if (message.scheme_is_http) switch (message.path_form) {
            .absolute => {},
            .asterisk => if (message.method != .options) return error.Malformed,
            .other => return error.Malformed,
        };
    }

    /// Counts body octets against the announced length.
    pub fn data(message: *Message, len: usize) Error!void {
        // DATA before the final header section, or after the trailers.
        if (message.stage != .body) return error.Malformed;
        message.received = std.math.add(u64, message.received, len) catch return error.Malformed;
        if (message.content_length) |length| if (message.received > length) return error.Malformed;
    }

    /// Starts the trailer section, which must be the message's last.
    pub fn beginTrailers(message: *Message) Error!void {
        if (message.stage != .body) return error.Malformed;
        message.stage = .trailers;
    }

    /// Ends the message.
    pub fn finish(message: *Message) Error!void {
        if (message.stage != .body and message.stage != .trailers) return error.Malformed;
        if (message.content_length) |length| if (message.received != length) return error.Malformed;
        message.stage = .done;
    }
};

/// RFC 3986 Section 3.1.
fn isScheme(value: []const u8) bool {
    if (value.len == 0 or !std.ascii.isAlphabetic(value[0])) return false;
    for (value[1..]) |byte| switch (byte) {
        'a'...'z', 'A'...'Z', '0'...'9', '+', '-', '.' => {},
        else => return false,
    };
    return true;
}

/// The characters of RFC 3986 Section 3.2 without the deprecated userinfo.
fn isAuthority(value: []const u8) bool {
    for (value) |byte| switch (byte) {
        'a'...'z', 'A'...'Z', '0'...'9' => {},
        '!', '$', '%', '&', '\'', '(', ')', '*', '+', ',', '-', '.', ':', ';', '=', '[', ']', '_', '~' => {},
        else => return false,
    };
    return true;
}

/// Origin-form or asterisk-form without white space. Octets above ASCII are
/// left to the application, as in HTTP/1.1.
fn isPath(value: []const u8) bool {
    for (value) |byte| if (byte <= ' ' or byte == 0x7f) return false;
    return true;
}

const testing = std.testing;
const Pair = struct { []const u8, []const u8 };

fn check(message: *Message, fields: []const Pair) Error!void {
    for (fields) |pair| _ = try message.field(pair[0], pair[1]);
}

fn expectHead(kind: Message.Kind, valid: bool, fields: []const Pair) !void {
    var message: Message = .init(kind);
    const result = if (check(&message, fields)) message.finishHead() else |err| err;
    errdefer for (fields) |pair| std.debug.print("  {s}: {s}\n", .{ pair[0], pair[1] });
    if (valid) _ = try result else try testing.expectError(error.Malformed, result);
}

const get = [_]Pair{ .{ ":method", "GET" }, .{ ":scheme", "https" }, .{ ":authority", "example.com" }, .{ ":path", "/" } };

test "request heads" {
    const request: Message.Kind = .{ .request = .{} };
    try expectHead(request, true, &get);
    try expectHead(request, true, &(get ++ .{ Pair{ "te", "trailers" }, Pair{ "cookie", "a=b" }, Pair{ "host", "example.com" } }));
    try expectHead(request, true, get[0..2] ++ .{ get[3], Pair{ "host", "example.com" } });
    try expectHead(request, true, &.{ .{ ":method", "OPTIONS" }, get[1], get[2], .{ ":path", "*" } });
    try expectHead(request, true, &.{ .{ ":method", "CONNECT" }, .{ ":authority", "example.com:443" } });
    try expectHead(request, true, &.{ get[0], .{ ":scheme", "urn" }, get[2], .{ ":path", "a:b" } });

    try expectHead(request, false, &.{});
    for (0..get.len) |missing| {
        var fields: [3]Pair = undefined;
        var count: usize = 0;
        for (get, 0..) |pair, index| if (index != missing) {
            fields[count] = pair;
            count += 1;
        };
        try expectHead(request, false, &fields);
    }
    const bad_extra = [_]Pair{
        .{ ":method", "GET" }, // repeated
        .{ ":status", "200" },
        .{ ":protocol", "websocket" },
        .{ ":unknown", "x" },
        .{ ":", "x" },
        .{ "", "x" },
        .{ "Accept", "x" },
        .{ "a b", "x" },
        .{ "x\x00", "x" },
        .{ "x", "a\x00b" },
        .{ "x", "a\rb" },
        .{ "x", "a\nb" },
        .{ "x", "a\x7f" },
        .{ "x", " a" },
        .{ "x", "a\t" },
        .{ "connection", "close" },
        .{ "keep-alive", "1" },
        .{ "proxy-connection", "close" },
        .{ "transfer-encoding", "chunked" },
        .{ "upgrade", "h2c" },
        .{ "te", "gzip" },
        .{ "te", "trailers, gzip" },
        .{ "host", "user@example.com" },
        .{ "content-length", "" },
        .{ "content-length", "+1" },
        .{ "content-length", "1, 1" },
        .{ "content-length", "9223372036854775808" },
    };
    for (bad_extra) |pair| try expectHead(request, false, &(get ++ .{pair}));
    try expectHead(request, false, &(get ++ .{ Pair{ "content-length", "1" }, Pair{ "content-length", "1" } }));
    try expectHead(request, false, &(get ++ .{ Pair{ "host", "a" }, Pair{ "host", "a" } }));
    try expectHead(request, false, get[0..3] ++ .{ Pair{ "x", "y" }, get[3] });
    try expectHead(request, false, &.{ .{ ":method", "GET" }, get[1], get[2], .{ ":path", "*" } });
    try expectHead(request, false, &.{ .{ ":method", "GET" }, get[1], get[2], .{ ":path", "" } });
    try expectHead(request, false, &.{ .{ ":method", "GET" }, get[1], get[2], .{ ":path", "x" } });
    try expectHead(request, false, &.{ .{ ":method", "GET" }, get[1], get[2], .{ ":path", "/a b" } });
    try expectHead(request, false, &.{ .{ ":method", "G T" }, get[1], get[2], get[3] });
    try expectHead(request, false, &.{ get[0], .{ ":scheme", "1x" }, get[2], get[3] });
    try expectHead(request, false, &.{ get[0], get[1], .{ ":authority", "user@example.com" }, get[3] });
    try expectHead(request, false, &.{ .{ ":method", "CONNECT" }, get[1], get[2], get[3] });
    try expectHead(request, false, &.{.{ ":method", "CONNECT" }});
}

test "a client may drop invalid regular fields and nothing else" {
    const Expected = enum { keep, drop, malformed };
    const cases = [_]struct { []const u8, []const u8, Expected }{
        .{ "x", "a\x01", .drop },
        .{ "x", "a ", .drop },
        .{ "a b", "v", .drop },
        .{ "", "v", .drop },
        .{ "a B", "v", .drop },
        .{ "x", "a", .keep },
        .{ "X", "a", .malformed },
        .{ "X", "a ", .malformed },
        .{ "A b", "v", .malformed },
        .{ "connection", "close", .malformed },
        .{ "connection", "close ", .malformed },
        .{ "te", "trailers ", .malformed },
        .{ "content-length", " 5", .malformed },
        .{ "transfer-encoding", "chunked", .malformed },
        .{ "te", "gzip", .malformed },
        .{ "content-length", "x", .malformed },
        .{ ":status", "200", .malformed },
        .{ ":path", "/", .malformed },
        .{ ":x y", "/", .malformed },
    };
    for ([_]bool{ false, true }) |trailers| for (cases) |case| {
        errdefer std.debug.print("  {s}: {s}\n", .{ case[0], case[1] });
        // An interim response before it does not end the tolerance.
        var message: Message = .{ .kind = .{ .response = .other }, .drop_invalid = true };
        _ = try message.field(":status", "103");
        _ = try message.finishHead();
        _ = try message.field(":status", "200");
        if (trailers) {
            _ = try message.finishHead();
            try message.beginTrailers();
        }
        const got: Expected = if (message.field(case[0], case[1])) |action| switch (action) {
            .keep => .keep,
            .drop => .drop,
        } else |_| .malformed;
        try testing.expectEqual(case[2], got);
        if (got == .drop) {
            // It still ends the pseudo-headers.
            try testing.expectError(error.Malformed, message.field(":status", "200"));
            try testing.expectEqual(null, message.content_length);
        }
    };
    var message: Message = .{ .kind = .{ .response = .other }, .drop_invalid = true };
    try testing.expectError(error.Malformed, message.field(":status", "200 "));
    message = .{ .kind = .{ .response = .other }, .drop_invalid = true };
    try testing.expectEqual(.drop, try message.field("x", "\n"));
    try testing.expectError(error.Malformed, message.field(":status", "200"));
}

test "skipped fields are not examined but still count towards the head" {
    const long: [5000]u8 = @splat('v');
    var message: Message = .init(.{ .request = .{} });
    for ([_]Pair{ get[0], get[1], get[3] }) |pair| try message.skip(pair[0], pair[1]);
    const before = octets_examined;
    for (0..100) |_| try message.skip("x", &long);
    try message.skip(&long, "a\nb");
    try testing.expectEqual(before, octets_examined);
    var other = message;
    try testing.expectError(error.Malformed, other.finishHead());
    try message.skip("host", "example.com");
    other = message;
    try testing.expectError(error.Malformed, other.skip(":authority", "example.com"));
    try testing.expectEqual(.final, try message.finishHead());
}

test "extended CONNECT is accepted only when advertised" {
    const fields = [_]Pair{ .{ ":method", "CONNECT" }, .{ ":protocol", "websocket" }, get[1], get[2], get[3] };
    try expectHead(.{ .request = .{ .extended_connect = true } }, true, &fields);
    try expectHead(.{ .request = .{} }, false, &fields);
    try expectHead(.{ .request = .{ .extended_connect = true } }, false, &(get ++ .{Pair{ ":protocol", "websocket" }}));
}

test "response heads" {
    const response: Message.Kind = .{ .response = .other };
    try expectHead(response, true, &.{ .{ ":status", "200" }, .{ "content-length", "5" } });
    for ([_][]const u8{ "", "20", "2000", "2x0", "101", "099", "+20" }) |status| {
        try expectHead(response, false, &.{.{ ":status", status }});
    }
    try expectHead(response, false, &.{.{ "server", "x" }});
    try expectHead(response, false, &.{ .{ ":status", "200" }, .{ ":path", "/" } });
    try expectHead(response, false, &.{ .{ ":status", "200" }, .{ "connection", "close" } });
    try expectHead(response, false, &.{ .{ ":status", "204" }, .{ "content-length", "5" } });
    try expectHead(response, false, &.{ .{ ":status", "103" }, .{ "content-length", "0" } });
}

test "informational responses, bodies and trailers" {
    var message: Message = .init(.{ .response = .other });
    _ = try message.field(":status", "103");
    _ = try message.field("link", "</a>");
    try testing.expectEqual(.informational, try message.finishHead());
    try testing.expectError(error.Malformed, message.data(1));
    try testing.expectError(error.Malformed, message.beginTrailers());
    try testing.expectError(error.Malformed, message.finish());
    _ = try message.field(":status", "200");
    _ = try message.field("content-length", "5");
    try testing.expectEqual(.final, try message.finishHead());
    try message.data(2);
    try testing.expectError(error.Malformed, message.finish());
    try message.data(3);
    try message.beginTrailers();
    try testing.expectError(error.Malformed, message.field(":status", "200"));
    try testing.expectError(error.Malformed, message.field("connection", "close"));
    try testing.expectEqual(.keep, try message.field("grpc-status", "0"));
    try testing.expectError(error.Malformed, message.data(0));
    try message.finish();

    message = .init(.{ .response = .other });
    _ = try message.field(":status", "200");
    _ = try message.field("content-length", "5");
    _ = try message.finishHead();
    try testing.expectError(error.Malformed, message.data(6));

    // A length in the trailers is held to the same rules.
    for ([_]?[]const u8{ null, "5" }) |length| for ([_][]const u8{ "5", "4", "x" }) |trailer| {
        message = .init(.{ .response = .other });
        _ = try message.field(":status", "200");
        if (length) |value| _ = try message.field("content-length", value);
        _ = try message.finishHead();
        try message.data(5);
        try message.beginTrailers();
        const result = if (message.field("content-length", trailer)) |_| message.finish() else |err| err;
        if (length == null and trailer[0] == '5') try result else try testing.expectError(error.Malformed, result);
    };
}

test "responses without a body ignore the length that a GET would have" {
    const cases = [_]struct { Message.Method, []const u8, []const u8, Action, ?u64 }{
        .{ .head, "200", "5", .keep, 0 },
        .{ .other, "304", "5", .keep, 0 },
        .{ .other, "204", "0", .drop, 0 },
        .{ .connect, "200", "5", .drop, null },
        .{ .connect, "404", "5", .keep, 5 },
    };
    for (cases) |case| {
        var message: Message = .init(.{ .response = case[0] });
        _ = try message.field(":status", case[1]);
        try testing.expectEqual(case[3], try message.field("content-length", case[2]));
        try testing.expectEqual(.final, try message.finishHead());
        try testing.expectEqual(case[4], message.content_length);
        if (case[4] == 0) {
            try message.data(0);
            try message.finish();
        }
    }
    var head: Message = .init(.{ .response = .head });
    _ = try head.field(":status", "200");
    _ = try head.finishHead();
    try testing.expectError(error.Malformed, head.data(1));
}
