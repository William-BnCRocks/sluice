//! IP identity of a TLS server certificate (RFC 6125 6.2.1, RFC 5280
//! 4.2.1.6). An IP host matches only an iPAddress subjectAltName with the
//! same 4 or 16 network-order bytes; DNS names and the common name are never
//! compared with an IP host.
const std = @import("std");

const Element = struct { tag: u8, value: []const u8 };

// Definite-length TLV bounded by `rest`. Anything else fails the match.
fn next(rest: *[]const u8) ?Element {
    const bytes = rest.*;
    if (bytes.len < 2) return null;
    var header: usize = 2;
    var len: usize = bytes[1];
    if (len >= 0x80) {
        const count = len & 0x7f;
        if (count == 0 or count > 3 or count > bytes.len - header) return null;
        len = 0;
        for (bytes[header..][0..count]) |byte| len = (len << 8) | byte;
        header += count;
    }
    if (len > bytes.len - header) return null;
    rest.* = bytes[header + len ..];
    return .{ .tag = bytes[0], .value = bytes[header..][0..len] };
}

/// `subject_alt_name` is the extension value, a GeneralNames SEQUENCE;
/// `ip` is the 4 or 16 byte address the client dialed by literal.
pub fn matches(subject_alt_name: []const u8, ip: []const u8) bool {
    if (ip.len != 4 and ip.len != 16) return false;
    var outer = subject_alt_name;
    const names = next(&outer) orelse return false;
    if (names.tag != 0x30 or outer.len != 0) return false;
    var rest = names.value;
    while (rest.len != 0) {
        const name = next(&rest) orelse return false;
        // [7] IMPLICIT OCTET STRING iPAddress
        if (name.tag == 0x87 and std.mem.eql(u8, name.value, ip)) return true;
    }
    return false;
}

test "an IP host matches only an iPAddress name with the same bytes" {
    const v4 = "\x7f\x00\x00\x01";
    const v6 = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01";
    const dns = "\x82\x09127.0.0.1";
    const ip4 = "\x87\x04" ++ v4;
    const ip6 = "\x87\x10" ++ v6;
    try std.testing.expect(matches("\x30\x06" ++ ip4, v4));
    try std.testing.expect(matches("\x30\x1d" ++ dns ++ ip6, v6));
    try std.testing.expect(!matches("\x30\x0d" ++ dns ++ "\x87\x00", v4));
    // A DNS name spelled as the address is not an IP identity.
    try std.testing.expect(!matches("\x30\x0b" ++ dns, v4));
    // Another address, the IPv4-mapped form and a truncated list all fail.
    try std.testing.expect(!matches("\x30\x06\x87\x04\x7f\x00\x00\x02", v4));
    try std.testing.expect(!matches("\x30\x12\x87\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff" ++ v4, v4));
    try std.testing.expect(!matches("\x30\x07" ++ ip4, v4));
    try std.testing.expect(!matches("\x30\x06" ++ ip4 ++ "\x00", v4));
    try std.testing.expect(!matches("", v4));
    try std.testing.expect(!matches("\x30\x06" ++ ip4, v4[0..3]));
    // Long-form lengths are accepted when they fit.
    try std.testing.expect(matches("\x30\x81\x06" ++ ip4, v4));
}
