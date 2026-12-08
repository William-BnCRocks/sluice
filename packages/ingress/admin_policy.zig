//! Select the owner of a request before deciding whether it needs an operator credential.
const std = @import("std");
const http = @import("http_server");

pub const Routing = enum { application, legacy_proxy, managed_proxy };
pub const Operation = enum { application, upstream, metrics, admin, route_control, sni_control };

pub fn resolve(target: []const u8, routing: Routing) Operation {
    const path = http.route_preview.pathWithoutQuery(target);
    if (std.mem.eql(u8, path, "/metrics")) return .metrics;
    // Legacy proxy tables select their upstream using the original request target.
    const selector = if (routing == .legacy_proxy) target else path;
    if (routing != .application and !http.route_preview.isBuiltinPath(selector)) return .upstream;
    if (std.mem.eql(u8, path, "/admin/routes") or std.mem.startsWith(u8, path, "/admin/routes/")) return .route_control;
    if (std.mem.eql(u8, path, "/admin/sni") or std.mem.startsWith(u8, path, "/admin/sni/")) return .sni_control;
    if (std.mem.startsWith(u8, path, "/admin/")) return .admin;
    return .application;
}

// HTTP/2 reserves a separate 512-byte serialized Authorization field.
pub const token_bytes_max = 512 - "authorization: Bearer \r\n".len;

pub fn validToken(token: []const u8) bool {
    if (token.len == 0 or token.len > token_bytes_max) return false;
    for (token) |ch| if (ch < 0x21 or ch > 0x7e) return false;
    return true;
}

pub const Decision = enum { allow, forbidden, challenge };

pub fn authorize(operation: Operation, token: ?[]const u8, authorization: ?[]const u8) Decision {
    switch (operation) {
        .application, .upstream => return .allow,
        .metrics, .admin, .route_control, .sni_control => {},
    }
    const expected = token orelse return .forbidden;
    if (expected.len == 0) return .forbidden;
    const field = authorization orelse return .challenge;
    const separator = std.mem.indexOfScalar(u8, field, ' ') orelse return .challenge;
    if (!std.ascii.eqlIgnoreCase(field[0..separator], "Bearer")) return .challenge;
    const value = std.mem.trimStart(u8, field[separator + 1 ..], " ");
    if (value.len != expected.len) return .challenge;
    var difference: u8 = 0;
    for (value, expected) |a, b| difference |= a ^ b;
    return if (difference == 0) .allow else .challenge;
}

test "route ownership and bearer policy are independent of transport" {
    const t = std.testing;
    const longest: [token_bytes_max]u8 = @splat('x');
    const oversized: [token_bytes_max + 1]u8 = @splat('x');
    try t.expect(validToken(&longest));
    try t.expect(!validToken(&oversized));
    try t.expect(!validToken("operator "));
    try t.expect(!validToken("\t"));
    try t.expectEqual(.metrics, resolve("/metrics?view=short", .application));
    try t.expectEqual(.metrics, resolve("/metrics?view=short", .managed_proxy));
    try t.expectEqual(.metrics, resolve("/metrics?view=short", .legacy_proxy));
    try t.expectEqual(.route_control, resolve("/admin/routes/validate?dry", .managed_proxy));
    try t.expectEqual(.sni_control, resolve("/admin/sni", .managed_proxy));
    try t.expectEqual(.sni_control, resolve("/admin/sni/app.example.test", .legacy_proxy));
    try t.expectEqual(.admin, resolve("/admin/drain", .legacy_proxy));
    try t.expectEqual(.application, resolve("/healthz", .application));
    for ([_]Operation{ .admin, .route_control, .sni_control, .metrics }) |op| {
        try t.expectEqual(.forbidden, authorize(op, null, null));
        try t.expectEqual(.forbidden, authorize(op, "", "Bearer "));
        try t.expectEqual(.challenge, authorize(op, "operator", null));
        try t.expectEqual(.challenge, authorize(op, "operator", "Bearer operator2"));
        try t.expectEqual(.allow, authorize(op, "operator", "bearer operator"));
    }
    try t.expectEqual(.allow, authorize(.application, null, null));
    try t.expectEqual(.allow, authorize(.upstream, "operator", null));
}
