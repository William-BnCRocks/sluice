//! Policy checks used by the core HTTPS TLS handshake. Signature, time and
//! hostname verification use Zig's Certificate APIs. Unsupported constraints
//! fail closed, including name constraints and certificate policy restrictions.
const std = @import("std");
const Certificate = std.crypto.Certificate;
const Error = error{TlsCertificateNotVerified};
const invalid = error.TlsCertificateNotVerified;

const Element = struct {
    tag: u8,
    encoded: []const u8,
    value: []const u8,
};

// DER lengths are definite and minimally encoded. Each nested cursor is
// bounded by its parent so a field cannot extend into the next certificate.
fn next(rest: *[]const u8) Error!Element {
    const bytes = rest.*;
    if (bytes.len < 2 or bytes[0] & 0x1f == 0x1f) return invalid;
    var header: usize = 2;
    var len: usize = bytes[1];
    if (len >= 0x80) {
        const count = len & 0x7f;
        if (count == 0 or count > 4 or count > bytes.len - header or bytes[header] == 0) return invalid;
        len = 0;
        for (bytes[header..][0..count]) |byte| len = (len << 8) | byte;
        if (len < 128) return invalid;
        header += count;
    }
    if (len > bytes.len - header) return invalid;
    const end = header + len;
    rest.* = bytes[end..];
    return .{ .tag = bytes[0], .encoded = bytes[0..end], .value = bytes[header..end] };
}

fn take(rest: *[]const u8, tag: u8) Error!Element {
    const elem = try next(rest);
    if (elem.tag != tag) return invalid;
    return elem;
}

fn single(bytes: []const u8, tag: u8) Error![]const u8 {
    var rest = bytes;
    const elem = try take(&rest, tag);
    if (rest.len != 0) return invalid;
    return elem.value;
}

fn oid(rest: *[]const u8) Error![]const u8 {
    const value = (try take(rest, 0x06)).value;
    if (value.len == 0 or value.len > 128) return invalid;
    var first = true;
    for (value) |byte| {
        if (first and byte == 0x80) return invalid;
        first = byte & 0x80 == 0;
    }
    if (!first) return invalid;
    return value;
}

const Policy = struct {
    is_ca: bool = false,
    path_len: ?u32 = null,
    usage: ?u8 = null,
    server_auth: bool = true,

    fn require(self: Policy, issuer: bool, intermediates_below: u32) Error!void {
        if (self.is_ca != issuer or !self.server_auth) return invalid;
        if (self.usage) |usage| {
            const required: u8 = if (issuer) 0x04 else 0x80; // keyCertSign / digitalSignature
            if (usage & required == 0) return invalid;
        }
        if (self.path_len) |max| if (!issuer or intermediates_below > max) return invalid;
    }

    fn readExtensions(bytes: []const u8) Error!Policy {
        var policy: Policy = .{};
        var fields = try single(bytes, 0x30);
        if (fields.len == 0) return invalid;
        var seen: [64][]const u8 = undefined;
        var count: usize = 0;
        while (fields.len != 0) {
            var ext = (try take(&fields, 0x30)).value;
            const id = try oid(&ext);
            if (count == seen.len) return invalid;
            for (seen[0..count]) |prior| if (std.mem.eql(u8, id, prior)) return invalid;
            seen[count] = id;
            count += 1;

            const critical = ext.len != 0 and ext[0] == 0x01;
            if (critical and !std.mem.eql(u8, (try take(&ext, 0x01)).value, "\xff")) return invalid;
            const value = try single(ext, 0x04);
            if (id.len != 3 or id[0] != 0x55 or id[1] != 0x1d) {
                if (critical) return invalid;
                continue;
            }
            switch (id[2]) {
                19 => {
                    var basic = try single(value, 0x30);
                    if (basic.len != 0 and basic[0] == 0x01) {
                        if (!std.mem.eql(u8, (try take(&basic, 0x01)).value, "\xff")) return invalid;
                        policy.is_ca = true;
                    }
                    if (basic.len != 0) {
                        const n = try single(basic, 0x02);
                        if (!policy.is_ca or n.len == 0 or n.len > 4 or n[0] & 0x80 != 0 or
                            (n.len > 1 and n[0] == 0 and n[1] & 0x80 == 0)) return invalid;
                        var limit: u32 = 0;
                        for (n) |byte| limit = (limit << 8) | byte;
                        policy.path_len = limit;
                    }
                },
                15 => {
                    const bits = try single(value, 0x03);
                    if (bits.len < 2 or bits.len > 3 or bits[0] > 7 or
                        (bits.len == 3 and (bits[0] != 7 or bits[2] != 0x80))) return invalid;
                    const last = bits[bits.len - 1];
                    if (last == 0 or @ctz(last) != bits[0]) return invalid;
                    policy.usage = bits[1];
                },
                37 => {
                    var purposes = try single(value, 0x30);
                    if (purposes.len == 0) return invalid;
                    policy.server_auth = false;
                    while (purposes.len != 0) {
                        const purpose = try oid(&purposes);
                        if (std.mem.eql(u8, purpose, "\x2b\x06\x01\x05\x05\x07\x03\x01") or
                            std.mem.eql(u8, purpose, "\x55\x1d\x25\x00")) policy.server_auth = true;
                    }
                },
                // DNS and IP subjectAltName are handled by the TLS host check.
                17 => {
                    var names = try single(value, 0x30);
                    if (names.len == 0) return invalid;
                    while (names.len != 0) {
                        const name = try next(&names);
                        if (name.tag == 0x82) {
                            if (name.value.len == 0 or std.mem.indexOfScalar(u8, name.value, 0) != null) return invalid;
                        } else if (name.tag == 0x87) {
                            if (name.value.len != 4 and name.value.len != 16) return invalid;
                        } else if (critical) return invalid;
                    }
                },
                // Never bypass a restriction whose semantics we do not implement.
                30, 33, 36, 54 => return invalid,
                else => if (critical) return invalid,
            }
        }
        return policy;
    }
};

pub const Path = struct {
    intermediates_below: u32 = 0,

    /// Check this peer-supplied certificate before Zig uses it in a chain.
    pub fn check(self: *Path, encoded: []const u8, issuer: bool) Error!void {
        const parts = try certificateParts(encoded);
        try parts.policy.require(issuer, self.intermediates_below);
        if (issuer and !std.mem.eql(u8, parts.issuer, parts.subject)) self.intermediates_below += 1;
    }

    /// Called under the bundle's read lock. Apply issuer policy to the actual
    /// anchor found by name and verify the final link against that same key.
    pub fn verifyBundle(self: Path, bundle: Certificate.Bundle, subject: Certificate.Parsed, now_sec: i64) (Certificate.Bundle.VerifyError || Error)!void {
        const index = bundle.find(subject.issuer()) orelse return error.CertificateIssuerNotFound;
        var tail: []const u8 = bundle.bytes.items[index..];
        const encoded = (try take(&tail, 0x30)).encoded;
        try (try certificateParts(encoded)).policy.require(true, self.intermediates_below);
        const cert: Certificate = .{ .buffer = encoded, .index = 0 };
        const anchor = cert.parse() catch return invalid;
        if (now_sec < anchor.validity.not_before or now_sec > anchor.validity.not_after) return invalid;
        try subject.verify(anchor, now_sec);
    }
};

const Parts = struct { issuer: []const u8, subject: []const u8, policy: Policy };

fn certificateParts(encoded: []const u8) Error!Parts {
    var cert = try single(encoded, 0x30);
    var tbs = (try take(&cert, 0x30)).value;
    _ = try take(&cert, 0x30); // signatureAlgorithm
    _ = try single(cert, 0x03); // signatureValue
    var version_three = false;
    if (tbs.len != 0 and tbs[0] == 0xa0) {
        const version = try single((try take(&tbs, 0xa0)).value, 0x02);
        if (version.len != 1 or version[0] > 2) return invalid;
        version_three = version[0] == 2;
    }
    _ = try take(&tbs, 0x02); // serial
    _ = try take(&tbs, 0x30); // signature algorithm
    const issuer = (try take(&tbs, 0x30)).encoded;
    _ = try take(&tbs, 0x30); // validity
    const subject = (try take(&tbs, 0x30)).encoded;
    _ = try take(&tbs, 0x30); // subject public key
    // Unique identifiers are outside the supported certificate profile.
    const policy = if (tbs.len == 0) Policy{} else if (version_three)
        try Policy.readExtensions(try single(tbs, 0xa3))
    else
        return invalid;
    return .{ .issuer = issuer, .subject = subject, .policy = policy };
}

test "issuer roles, path length, usage and purpose are independent requirements" {
    const issuer: Policy = .{ .is_ca = true, .path_len = 0, .usage = 0x06 };
    try issuer.require(true, 0);
    try std.testing.expectError(invalid, issuer.require(true, 1));
    const leaf: Policy = .{ .usage = 0x80 };
    try leaf.require(false, 0);
    try std.testing.expectError(invalid, leaf.require(true, 0));
    try std.testing.expectError(invalid, (Policy{ .is_ca = true, .usage = 0x80 }).require(true, 0));
    try std.testing.expectError(invalid, (Policy{ .server_auth = false }).require(false, 0));
}

test "unsupported constraints and duplicate or truncated extensions are refused" {
    const bc = "\x30\x0c\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x02\x30\x00";
    const unsupported = "\x30\x09\x06\x03\x55\x1d\x1e\x04\x02\x30\x00";
    const unknown = "\x30\x0c\x06\x03\x55\x1d\x7f\x01\x01\xff\x04\x02\x30\x00";
    try (try Policy.readExtensions("\x30\x0e" ++ bc)).require(false, 0);
    try std.testing.expectError(invalid, Policy.readExtensions("\x30\x0b" ++ unsupported));
    try std.testing.expectError(invalid, Policy.readExtensions("\x30\x0e" ++ unknown));
    try std.testing.expectError(invalid, Policy.readExtensions("\x30\x1c" ++ bc ++ bc));
    try std.testing.expectError(invalid, Policy.readExtensions("\x30\x0e" ++ bc[0 .. bc.len - 1]));
}
