//! qpack: field compression for HTTP/3 (RFC 9204) with the static table only.
//!
//! We announce a dynamic table capacity of zero, so the peer's encoder may not
//! insert or refer to anything, and we never use the peer's dynamic table
//! either. No field section can then block, and a section can be skipped
//! without losing compression state. Nothing here allocates.

const std = @import("std");
const hpack = @import("hpack.zig");
const huffman = @import("huffman.zig");
const prefix_coding = @import("prefix_coding.zig");
const assert = std.debug.assert;

pub const Field = hpack.Field;

/// RFC 9204 Appendix A.
pub const static_table = [99]Field{
    .{ .name = ":authority", .value = "" },
    .{ .name = ":path", .value = "/" },
    .{ .name = "age", .value = "0" },
    .{ .name = "content-disposition", .value = "" },
    .{ .name = "content-length", .value = "0" },
    .{ .name = "cookie", .value = "" },
    .{ .name = "date", .value = "" },
    .{ .name = "etag", .value = "" },
    .{ .name = "if-modified-since", .value = "" },
    .{ .name = "if-none-match", .value = "" },
    .{ .name = "last-modified", .value = "" },
    .{ .name = "link", .value = "" },
    .{ .name = "location", .value = "" },
    .{ .name = "referer", .value = "" },
    .{ .name = "set-cookie", .value = "" },
    .{ .name = ":method", .value = "CONNECT" },
    .{ .name = ":method", .value = "DELETE" },
    .{ .name = ":method", .value = "GET" },
    .{ .name = ":method", .value = "HEAD" },
    .{ .name = ":method", .value = "OPTIONS" },
    .{ .name = ":method", .value = "POST" },
    .{ .name = ":method", .value = "PUT" },
    .{ .name = ":scheme", .value = "http" },
    .{ .name = ":scheme", .value = "https" },
    .{ .name = ":status", .value = "103" },
    .{ .name = ":status", .value = "200" },
    .{ .name = ":status", .value = "304" },
    .{ .name = ":status", .value = "404" },
    .{ .name = ":status", .value = "503" },
    .{ .name = "accept", .value = "*/*" },
    .{ .name = "accept", .value = "application/dns-message" },
    .{ .name = "accept-encoding", .value = "gzip, deflate, br" },
    .{ .name = "accept-ranges", .value = "bytes" },
    .{ .name = "access-control-allow-headers", .value = "cache-control" },
    .{ .name = "access-control-allow-headers", .value = "content-type" },
    .{ .name = "access-control-allow-origin", .value = "*" },
    .{ .name = "cache-control", .value = "max-age=0" },
    .{ .name = "cache-control", .value = "max-age=2592000" },
    .{ .name = "cache-control", .value = "max-age=604800" },
    .{ .name = "cache-control", .value = "no-cache" },
    .{ .name = "cache-control", .value = "no-store" },
    .{ .name = "cache-control", .value = "public, max-age=31536000" },
    .{ .name = "content-encoding", .value = "br" },
    .{ .name = "content-encoding", .value = "gzip" },
    .{ .name = "content-type", .value = "application/dns-message" },
    .{ .name = "content-type", .value = "application/javascript" },
    .{ .name = "content-type", .value = "application/json" },
    .{ .name = "content-type", .value = "application/x-www-form-urlencoded" },
    .{ .name = "content-type", .value = "image/gif" },
    .{ .name = "content-type", .value = "image/jpeg" },
    .{ .name = "content-type", .value = "image/png" },
    .{ .name = "content-type", .value = "text/css" },
    .{ .name = "content-type", .value = "text/html; charset=utf-8" },
    .{ .name = "content-type", .value = "text/plain" },
    .{ .name = "content-type", .value = "text/plain;charset=utf-8" },
    .{ .name = "range", .value = "bytes=0-" },
    .{ .name = "strict-transport-security", .value = "max-age=31536000" },
    .{ .name = "strict-transport-security", .value = "max-age=31536000; includesubdomains" },
    .{ .name = "strict-transport-security", .value = "max-age=31536000; includesubdomains; preload" },
    .{ .name = "vary", .value = "accept-encoding" },
    .{ .name = "vary", .value = "origin" },
    .{ .name = "x-content-type-options", .value = "nosniff" },
    .{ .name = "x-xss-protection", .value = "1; mode=block" },
    .{ .name = ":status", .value = "100" },
    .{ .name = ":status", .value = "204" },
    .{ .name = ":status", .value = "206" },
    .{ .name = ":status", .value = "302" },
    .{ .name = ":status", .value = "400" },
    .{ .name = ":status", .value = "403" },
    .{ .name = ":status", .value = "421" },
    .{ .name = ":status", .value = "425" },
    .{ .name = ":status", .value = "500" },
    .{ .name = "accept-language", .value = "" },
    .{ .name = "access-control-allow-credentials", .value = "FALSE" },
    .{ .name = "access-control-allow-credentials", .value = "TRUE" },
    .{ .name = "access-control-allow-headers", .value = "*" },
    .{ .name = "access-control-allow-methods", .value = "get" },
    .{ .name = "access-control-allow-methods", .value = "get, post, options" },
    .{ .name = "access-control-allow-methods", .value = "options" },
    .{ .name = "access-control-expose-headers", .value = "content-length" },
    .{ .name = "access-control-request-headers", .value = "content-type" },
    .{ .name = "access-control-request-method", .value = "get" },
    .{ .name = "access-control-request-method", .value = "post" },
    .{ .name = "alt-svc", .value = "clear" },
    .{ .name = "authorization", .value = "" },
    .{ .name = "content-security-policy", .value = "script-src 'none'; object-src 'none'; base-uri 'none'" },
    .{ .name = "early-data", .value = "1" },
    .{ .name = "expect-ct", .value = "" },
    .{ .name = "forwarded", .value = "" },
    .{ .name = "if-range", .value = "" },
    .{ .name = "origin", .value = "" },
    .{ .name = "purpose", .value = "prefetch" },
    .{ .name = "server", .value = "" },
    .{ .name = "timing-allow-origin", .value = "*" },
    .{ .name = "upgrade-insecure-requests", .value = "1" },
    .{ .name = "user-agent", .value = "" },
    .{ .name = "x-forwarded-for", .value = "" },
    .{ .name = "x-frame-options", .value = "deny" },
    .{ .name = "x-frame-options", .value = "sameorigin" },
};

/// For each entry, the next one with the same name, or zero (entry 0 has no
/// namesake).
const next_namesake: [static_table.len]u8 = blk: {
    @setEvalBranchQuota(200_000);
    var next: [static_table.len]u8 = @splat(0);
    for (static_table, 0..) |field, index| {
        for (static_table[index + 1 ..], index + 1..) |other, other_index| {
            if (!std.mem.eql(u8, other.name, field.name)) continue;
            next[index] = other_index;
            break;
        }
    }
    break :blk next;
};

/// The first entry with each name.
const first_by_name: std.StaticStringMap(u8) = blk: {
    @setEvalBranchQuota(200_000);
    var entries: [static_table.len]struct { []const u8, u8 } = undefined;
    var count: usize = 0;
    for (static_table, 0..) |field, index| {
        if (std.mem.findScalar(u8, &next_namesake, index) != null and index != 0) continue;
        entries[count] = .{ field.name, index };
        count += 1;
    }
    const names = entries[0..count].*;
    break :blk .initComptime(names);
};

/// The Encoded Field Section Prefix of a section without dynamic references:
/// Required Insert Count 0 and Base 0.
pub const section_prefix = [_]u8{ 0, 0 };

/// Largest output of `encodeField` for this field.
pub fn encodedLenMax(field: Field) usize {
    return prefix_coding.intLenMax(u32) + prefix_coding.stringLenMax(field.name.len) +
        prefix_coding.stringLenMax(field.value.len);
}

/// Writes one field line, whose name must already be lowercase. `out` must hold
/// `encodedLenMax(field)` bytes. Credentials are literals that no later hop may
/// put in a table (RFC 9204 Section 7.1.3).
pub fn encodeField(field: Field, out: []u8) usize {
    const never_index = hpack.chooseIndexing(field, std.math.maxInt(u32)) == .never;
    const never_flag = @as(u8, @intFromBool(never_index));
    const first = first_by_name.get(field.name) orelse {
        const len = prefix_coding.encodeString(3, 0x20 | never_flag << 4, field.name, out);
        return len + prefix_coding.encodeString(7, 0, field.value, out[len..]);
    };
    if (!never_index) {
        var index = first;
        while (true) {
            if (std.mem.eql(u8, static_table[index].value, field.value)) return prefix_coding.encodeInt(u32, 6, 0xc0, index, out);
            index = next_namesake[index];
            if (index == 0) break;
        }
    }
    const len = prefix_coding.encodeInt(u32, 4, 0x50 | never_flag << 5, first, out);
    return len + prefix_coding.encodeString(7, 0, field.value, out[len..]);
}

/// Longest encoding of a field line within the limits of `decodeField`.
pub fn lineLenMax(name_max: usize, field_max: usize) usize {
    return 2 * prefix_coding.intLenMax(u32) + name_max * name_expansion_max + field_max;
}

/// Huffman codes have at most 30 bits, so a coded name is less than four times
/// as long as its text.
const name_expansion_max = 4;

pub const DecodeError = error{
    /// The input ends inside the item. Nothing was consumed.
    Truncated,
    InvalidInteger,
    InvalidHuffman,
    /// The static table has no such entry.
    InvalidIndex,
    /// The section needs a dynamic table, which we do not have.
    DynamicReference,
    /// The name or the field exceeds the caller's limits.
    FieldTooLarge,
};

/// Reads the Encoded Field Section Prefix and returns its length. Without
/// dynamic references the Base has no effect and may have any valid value
/// (RFC 9204 Section 4.5.1.2).
pub fn decodeSectionPrefix(in: []const u8) DecodeError!usize {
    const insert_count = try prefix_coding.decodeInt(u62, 8, in);
    if (insert_count.value != 0) return error.DynamicReference;
    const rest = in[insert_count.len..];
    if (rest.len == 0) return error.Truncated;
    // A negative delta would put the Base below zero.
    if (rest[0] & 0x80 != 0) return error.DynamicReference;
    return insert_count.len + (try prefix_coding.decodeInt(u62, 7, rest)).len;
}

pub const DecodedField = struct {
    field: Field,
    /// Bytes the field line used.
    len: usize,
};

/// Decodes the first field line of `in`. The field's text is in `in`, in
/// `scratch` or static. Its name may have `name_max` octets, and name and value
/// together as many as `scratch` holds. Limits apply to the announced lengths,
/// before the text has to arrive.
pub fn decodeField(in: []const u8, scratch: []u8, name_max: usize) DecodeError!DecodedField {
    return decodeFieldInner(in, scratch, name_max) catch |err| switch (err) {
        error.StringTooLong, error.NoSpaceLeft => error.FieldTooLarge,
        else => |other| other,
    };
}

fn decodeFieldInner(in: []const u8, scratch: []u8, name_max: usize) (DecodeError || prefix_coding.StringError || huffman.DecodeError)!DecodedField {
    if (in.len == 0) return error.Truncated;
    const first = in[0];
    if (first & 0x80 != 0) {
        if (first & 0x40 == 0) return error.DynamicReference;
        const index = try prefix_coding.decodeInt(u32, 6, in);
        return .{ .field = try lookup(index.value), .len = index.len };
    }
    // Both post-base forms name dynamic entries.
    if (first & 0x60 == 0) return error.DynamicReference;

    var len: usize = 0;
    var static_name: []const u8 = undefined;
    var literal_name: ?prefix_coding.StringLiteral = null;
    if (first & 0x40 != 0) {
        if (first & 0x10 == 0) return error.DynamicReference;
        const index = try prefix_coding.decodeInt(u32, 4, in);
        static_name = (try lookup(index.value)).name;
        len = index.len;
    } else {
        const literal = try prefix_coding.decodeString(3, in, name_max * name_expansion_max);
        len = literal.len;
        literal_name = literal;
    }
    const value_literal = try prefix_coding.decodeString(7, in[len..], scratch.len);
    len += value_literal.len;

    // Text is decoded only once the whole line is there.
    var free = scratch;
    const name = if (literal_name) |literal| name: {
        const name = try literal.text(free[0..@min(name_max, free.len)]);
        if (name.len > name_max) return error.FieldTooLarge;
        if (literal.is_huffman) free = free[name.len..];
        break :name name;
    } else static_name;
    const value = try value_literal.text(free);
    if (name.len + value.len > scratch.len) return error.FieldTooLarge;
    return .{
        .field = .{ .name = name, .value = value, .never_index = first & @as(u8, if (literal_name == null) 0x20 else 0x10) != 0 },
        .len = len,
    };
}

fn lookup(index: u32) error{InvalidIndex}!Field {
    return if (index < static_table.len) static_table[index] else error.InvalidIndex;
}

/// Checks the peer's encoder stream. The only instruction that a capacity of
/// zero allows is to set the capacity to zero.
pub const EncoderStream = struct {
    /// A larger capacity has begun, which is an error once its next octet comes.
    is_cut: bool = false,

    /// Returns the number of instructions in `in`.
    pub fn check(stream: *EncoderStream, in: []const u8) error{EncoderStreamError}!usize {
        for (in, 1..) |octet, count| {
            if (!stream.is_cut and octet == 0x20) continue;
            if (stream.is_cut or octet != 0x3f or count < in.len) return error.EncoderStreamError;
            stream.is_cut = true;
        }
        return in.len;
    }
};

/// Checks the peer's decoder stream. We never send dynamic references, so there
/// is nothing to acknowledge and only cancellations are valid.
pub const DecoderStream = struct {
    partial: [prefix_coding.intLenMax(u62)]u8 = undefined,
    partial_len: u8 = 0,

    /// Returns the number of instructions that `in` completed.
    pub fn check(stream: *DecoderStream, in: []const u8) error{DecoderStreamError}!usize {
        var count: usize = 0;
        for (in) |octet| {
            if (stream.partial_len == 0 and octet & 0xc0 != 0x40) return error.DecoderStreamError;
            stream.partial[stream.partial_len] = octet;
            stream.partial_len += 1;
            _ = prefix_coding.decodeInt(u62, 6, stream.partial[0..stream.partial_len]) catch |err| switch (err) {
                // The decoder refuses a longer integer than `partial` holds.
                error.Truncated => if (stream.partial_len < stream.partial.len) continue else return error.DecoderStreamError,
                error.InvalidInteger => return error.DecoderStreamError,
            };
            stream.partial_len = 0;
            count += 1;
        }
        return count;
    }
};

test {
    _ = @import("qpack_test.zig");
}
