//! acme/transport: Pluggable HTTPS exchange interface consumed by the ACME driver,
//! plus strict `https://` URL splitting into authority host, port, and request target.

const std = @import("std");
const assert = std.debug.assert;
const rfc8555 = @import("rfc8555.zig");

pub const default_https_port: u16 = 443;

/// One decoded ACME server response. Every slice borrows the `resp_buf` handed to
/// `Transport.exchange` and stays valid until the next exchange on that buffer.
pub const Response = struct {
    status: u16,
    replay_nonce: ?[]const u8 = null,
    location: ?[]const u8 = null,
    retry_after: ?[]const u8 = null,
    content_type: ?[]const u8 = null,
    body: []const u8 = "",
};

/// Performs exactly one HTTPS request/response exchange. Implementations must not
/// retry a request on their own: a signed ACME POST consumes its anti-replay nonce,
/// so a transport-level failure is surfaced to the driver, which fails closed.
pub const Transport = struct {
    ctx: *anyopaque,
    exchangeFn: *const fn (ctx: *anyopaque, req: rfc8555.OutboundRequest, resp_buf: []u8) anyerror!Response,

    pub fn exchange(self: Transport, req: rfc8555.OutboundRequest, resp_buf: []u8) anyerror!Response {
        return self.exchangeFn(self.ctx, req, resp_buf);
    }
};

pub const UrlParts = struct {
    /// Host without port or brackets, used for SNI, identity binding, and resolution.
    host: []const u8,
    /// Authority exactly as written in the URL, used as the HTTP `Host` field.
    authority: []const u8,
    port: u16,
    /// Origin-form request target (`/path?query`), never empty.
    target: []const u8,
};

pub const UrlError = error{InvalidUrl};

/// Splits a validated ACME `https://` URL. Rejects userinfo, fragments, empty hosts,
/// query strings without a path, and non-numeric or zero ports.
pub fn splitHttpsUrl(url: []const u8) UrlError!UrlParts {
    if (!rfc8555.isValidHttpsUrl(url)) return error.InvalidUrl;
    const rest = url["https://".len..];
    const authority_end = std.mem.indexOfAny(u8, rest, "/?#") orelse rest.len;
    const authority = rest[0..authority_end];
    if (authority.len == 0) return error.InvalidUrl;
    if (std.mem.indexOfScalar(u8, authority, '@') != null) return error.InvalidUrl;
    if (std.mem.indexOfScalar(u8, rest, '#') != null) return error.InvalidUrl;

    var host = authority;
    var port: u16 = default_https_port;
    if (authority[0] == '[') {
        const close = std.mem.indexOfScalar(u8, authority, ']') orelse return error.InvalidUrl;
        host = authority[1..close];
        const after = authority[close + 1 ..];
        if (after.len > 0) {
            if (after[0] != ':') return error.InvalidUrl;
            port = try parsePort(after[1..]);
        }
    } else if (std.mem.indexOfScalar(u8, authority, ':')) |colon| {
        host = authority[0..colon];
        port = try parsePort(authority[colon + 1 ..]);
    }
    if (host.len == 0) return error.InvalidUrl;

    const target = if (authority_end == rest.len) "/" else rest[authority_end..];
    if (target[0] != '/') return error.InvalidUrl;
    assert(target.len > 0);
    return .{ .host = host, .authority = authority, .port = port, .target = target };
}

fn parsePort(raw: []const u8) UrlError!u16 {
    if (raw.len == 0 or raw.len > 5) return error.InvalidUrl;
    for (raw) |ch| {
        if (ch < '0' or ch > '9') return error.InvalidUrl;
    }
    const port = std.fmt.parseInt(u16, raw, 10) catch return error.InvalidUrl;
    if (port == 0) return error.InvalidUrl;
    return port;
}

test "splitHttpsUrl extracts host, port, authority, and origin-form target" {
    const a = try splitHttpsUrl("https://acme.example.test/directory");
    try std.testing.expectEqualStrings("acme.example.test", a.host);
    try std.testing.expectEqualStrings("acme.example.test", a.authority);
    try std.testing.expectEqual(@as(u16, 443), a.port);
    try std.testing.expectEqualStrings("/directory", a.target);

    const b = try splitHttpsUrl("https://ca.test:14000");
    try std.testing.expectEqualStrings("ca.test", b.host);
    try std.testing.expectEqualStrings("ca.test:14000", b.authority);
    try std.testing.expectEqual(@as(u16, 14000), b.port);
    try std.testing.expectEqualStrings("/", b.target);

    const c = try splitHttpsUrl("https://[::1]:8443/acme/order?x=1");
    try std.testing.expectEqualStrings("::1", c.host);
    try std.testing.expectEqual(@as(u16, 8443), c.port);
    try std.testing.expectEqualStrings("/acme/order?x=1", c.target);
}

test "splitHttpsUrl rejects userinfo, fragments, bad ports, and non-https schemes" {
    const bad = [_][]const u8{
        "http://ca.test/dir",
        "https://user@ca.test/dir",
        "https://ca.test/dir#frag",
        "https://ca.test:0/dir",
        "https://ca.test:99999/dir",
        "https://ca.test:/dir",
        "https://ca.test:44a/dir",
        "https://:443/dir",
        "https:///dir",
        "https://[::1/dir",
        "https://[::1]x/dir",
        "https://ca.test?q",
    };
    for (bad) |u| {
        try std.testing.expectError(error.InvalidUrl, splitHttpsUrl(u));
    }
}
