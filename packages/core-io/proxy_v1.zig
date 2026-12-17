//! HAProxy PROXY v1, section 2.1. Interpret only on a trusted transport.
const std = @import("std");
const v2 = @import("proxy_v2.zig");

pub const header_bytes_max = 107;
pub const ParseError = error{ Incomplete, InvalidHeader, HeaderTooLong };

fn port(token: []const u8) ParseError!u16 {
    if (token.len == 0 or (token.len > 1 and token[0] == '0')) return error.InvalidHeader;
    for (token) |ch| if (!std.ascii.isDigit(ch)) return error.InvalidHeader;
    return std.fmt.parseInt(u16, token, 10) catch error.InvalidHeader;
}

fn ipv6(token: []const u8) ParseError![16]u8 {
    if (std.mem.indexOfScalar(u8, token, '%') != null) return error.InvalidHeader;
    const address = std.Io.net.Ip6Address.parse(token, 0) catch return error.InvalidHeader;
    return address.bytes;
}

/// Only the first line is consumed. UNKNOWN deliberately conveys no identity.
pub fn parse(bytes: []const u8) ParseError!v2.ProxyHeader {
    const bounded = bytes[0..@min(bytes.len, header_bytes_max)];
    const end = std.mem.indexOfScalar(u8, bounded, '\n') orelse {
        if (bounded.len == header_bytes_max) return error.HeaderTooLong;
        return error.Incomplete;
    };
    if (end == 0 or bytes[end - 1] != '\r') return error.InvalidHeader;
    const line = bytes[0 .. end - 1];
    var fields = std.mem.splitScalar(u8, line, ' ');
    if (!std.mem.eql(u8, fields.first(), "PROXY")) return error.InvalidHeader;
    const family = fields.next() orelse return error.InvalidHeader;
    const consumed: u32 = @intCast(end + 1);
    if (std.mem.eql(u8, family, "UNKNOWN"))
        return .{ .command = .proxy, .transport = .unspec, .endpoint = .unspec, .consumed_bytes = consumed };
    for (line) |ch| if (ch < ' ' or ch > '~') return error.InvalidHeader;
    const src = fields.next() orelse return error.InvalidHeader;
    const dst = fields.next() orelse return error.InvalidHeader;
    const src_port = try port(fields.next() orelse return error.InvalidHeader);
    const dst_port = try port(fields.next() orelse return error.InvalidHeader);
    if (fields.next() != null) return error.InvalidHeader;
    const endpoint: v2.Endpoint = if (std.mem.eql(u8, family, "TCP4")) .{ .inet4 = .{
        .src_ip = (std.Io.net.Ip4Address.parse(src, 0) catch return error.InvalidHeader).bytes,
        .dst_ip = (std.Io.net.Ip4Address.parse(dst, 0) catch return error.InvalidHeader).bytes,
        .src_port = src_port,
        .dst_port = dst_port,
    } } else if (std.mem.eql(u8, family, "TCP6")) .{ .inet6 = .{
        .src_ip = try ipv6(src),
        .dst_ip = try ipv6(dst),
        .src_port = src_port,
        .dst_port = dst_port,
    } } else return error.InvalidHeader;
    return .{ .command = .proxy, .transport = .stream, .endpoint = endpoint, .consumed_bytes = consumed };
}

test "PROXY v1 consumes only a bounded CRLF line and rejects ambiguous fields" {
    const t = std.testing;
    const v4 = "PROXY TCP4 192.0.2.1 198.51.100.2 0 65535\r\n";
    for (0..v4.len) |n| try t.expectError(error.Incomplete, parse(v4[0..n]));
    const hdr = try parse(v4 ++ "GET /");
    try t.expectEqual(v4.len, hdr.consumed_bytes);
    try t.expectEqual([4]u8{ 192, 0, 2, 1 }, hdr.endpoint.inet4.src_ip);
    try t.expectEqual(65535, hdr.endpoint.inet4.dst_port);
    const v6 = try parse("PROXY TCP6 2001:db8::1 ::1 123 443\r\n");
    try t.expectEqual(123, v6.endpoint.inet6.src_port);
    try t.expectEqual(std.Io.net.Ip6Address.loopback(0).bytes, v6.endpoint.inet6.dst_ip);
    const filler: [91]u8 = @splat('x');
    const full = "PROXY UNKNOWN " ++ filler;
    try t.expect((try parse(full ++ "\r\npayload")).endpoint == .unspec);
    const unknown = "PROXY UNKNOWN \t\r\n";
    const ignored = try parse(unknown ++ "GET /");
    try t.expectEqual(unknown.len, ignored.consumed_bytes);
    try t.expect(ignored.endpoint == .unspec);
    try t.expectError(error.HeaderTooLong, parse(full ++ "x\r\n"));
    for ([_][]const u8{
        "PROXY UNKNOWN\n",
        "PROXY UNKNOWN\rx\r\n",
        "PROXY UDP4 1.2.3.4 5.6.7.8 1 2\r\n",
        "PROXY TCP4 01.2.3.4 5.6.7.8 1 2\r\n",
        "PROXY TCP6 ::1 ::1%1 1 2\r\n",
        "PROXY TCP4 1.2.3.4 5.6.7.8 01 2\r\n",
        "PROXY TCP4 1.2.3.4 5.6.7.8 1 65536\r\n",
        "PROXY TCP6 ::1 ::1 1 2 extra\r\n",
        "PROXY TCP6 ::1 ::1 1  2\r\n",
    }) |bad| try t.expectError(error.InvalidHeader, parse(bad));
}
