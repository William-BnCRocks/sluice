//! prefix_coding: prefixed integers and string literals (RFC 7541 Sections 5.1
//! and 5.2), shared by HPACK (HTTP/2) and QPACK (HTTP/3, RFC 9204 Section 4.1).
//!
//! Decoders never read past the input: they report `Truncated` when more bytes
//! could complete the value, and every length is checked against the caller's
//! limit before the bytes it announces are awaited.

const std = @import("std");
const huffman = @import("huffman.zig");
const assert = std.debug.assert;

pub const IntError = error{
    /// The input ends inside the integer.
    Truncated,
    /// The value does not fit the integer type or has too many octets.
    InvalidInteger,
};

pub fn DecodedInt(comptime T: type) type {
    return struct { value: T, len: usize };
}

/// Longest encoding `encodeInt` produces for a value of type `T`.
pub fn intLenMax(comptime T: type) usize {
    return 1 + (@bitSizeOf(T) + 6) / 7;
}

/// Decodes an integer whose first octet keeps its value in the low `prefix`
/// bits. Zero-valued trailing octets are accepted only up to the width of `T`.
pub fn decodeInt(comptime T: type, prefix: u4, in: []const u8) IntError!DecodedInt(T) {
    var decoder: IntDecoder(T) = .{};
    for (in, 1..) |octet, len| {
        if (try decoder.feed(prefix, octet)) |value| return .{ .value = value, .len = len };
    }
    return error.Truncated;
}

/// Decodes one integer an octet at a time, for input that arrives in pieces.
pub fn IntDecoder(comptime T: type) type {
    return struct {
        value: T = 0,
        /// Position of the next digit; null before the first octet.
        shift: ?u8 = null,

        /// Returns the value once `octet` completes it.
        pub fn feed(decoder: *@This(), prefix: u4, octet: u8) error{InvalidInteger}!?T {
            const shift = decoder.shift orelse {
                assert(prefix >= 1 and prefix <= 8);
                const prefix_max: u8 = @intCast((@as(u9, 1) << prefix) - 1);
                decoder.value = octet & prefix_max;
                decoder.shift = 0;
                return if (octet & prefix_max == prefix_max) null else decoder.value;
            };
            const digit: T = octet & 0x7f;
            const add = std.math.shlExact(T, digit, @intCast(shift)) catch return error.InvalidInteger;
            decoder.value = std.math.add(T, decoder.value, add) catch return error.InvalidInteger;
            if (octet & 0x80 == 0) return decoder.value;
            decoder.shift = shift + 7;
            // Another octet could only add zeros or overflow.
            if (shift + 7 >= @bitSizeOf(T)) return error.InvalidInteger;
            return null;
        }
    };
}

/// Encodes `value` after the pattern bits `flags`, which must be clear in the
/// prefix. Returns the encoded length; `out` must hold `intLenMax` bytes.
pub fn encodeInt(comptime T: type, prefix: u4, flags: u8, value: T, out: []u8) usize {
    assert(prefix >= 1 and prefix <= 8);
    const prefix_max: u8 = @intCast((@as(u9, 1) << prefix) - 1);
    assert(flags & prefix_max == 0);
    if (value < prefix_max) {
        out[0] = flags | @as(u8, @intCast(value));
        return 1;
    }
    out[0] = flags | prefix_max;
    var rest = value - prefix_max;
    var len: usize = 1;
    while (rest >= 0x80) : (len += 1) {
        out[len] = 0x80 | @as(u8, @truncate(rest));
        rest >>= 7;
    }
    out[len] = @intCast(rest);
    return len + 1;
}

pub const StringError = error{
    Truncated,
    InvalidInteger,
    InvalidHuffman,
    /// The encoded string is longer than the caller's limit.
    StringTooLong,
};

/// A string literal still in its wire form.
pub const StringLiteral = struct {
    encoded: []const u8,
    is_huffman: bool,
    /// Bytes the literal used, including its length.
    len: usize,

    /// Returns the text: the input itself when it is not Huffman coded, or the
    /// decoded text in `scratch`.
    pub fn text(literal: StringLiteral, scratch: []u8) huffman.DecodeError![]const u8 {
        if (!literal.is_huffman) return literal.encoded;
        return huffman.decode(literal.encoded, scratch);
    }
};

/// Reads a string literal whose length has a `prefix`-bit first octet; the bit
/// above the prefix is the Huffman flag.
pub fn decodeString(prefix: u4, in: []const u8, encoded_max: usize) StringError!StringLiteral {
    assert(prefix >= 1 and prefix <= 7);
    const length = try decodeInt(u32, prefix, in);
    if (length.value > encoded_max) return error.StringTooLong;
    const rest = in[length.len..];
    if (rest.len < length.value) return error.Truncated;
    return .{
        .encoded = rest[0..length.value],
        .is_huffman = in[0] & (@as(u8, 1) << @intCast(prefix)) != 0,
        .len = length.len + length.value,
    };
}

/// Upper bound for `encodeString`; Huffman is used only when it is shorter.
pub fn stringLenMax(text_len: usize) usize {
    return intLenMax(u32) + text_len;
}

/// Writes `text` as a string literal in its shorter form. `flags` holds the
/// pattern bits above the Huffman flag. `out` must hold `stringLenMax` bytes.
pub fn encodeString(prefix: u4, flags: u8, text: []const u8, out: []u8) usize {
    assert(prefix >= 1 and prefix <= 7);
    const huffman_flag = @as(u8, 1) << @intCast(prefix);
    assert(flags & huffman_flag == 0);
    const coded_len = huffman.encodedLen(text);
    if (coded_len < text.len) {
        const len = encodeInt(u32, prefix, flags | huffman_flag, @intCast(coded_len), out);
        return len + huffman.encode(text, out[len..]).len;
    }
    const len = encodeInt(u32, prefix, flags, @intCast(text.len), out);
    @memcpy(out[len..][0..text.len], text);
    return len + text.len;
}

const testing = std.testing;

test "integers from RFC 7541 Appendix C.1" {
    var out: [16]u8 = undefined;
    const cases = [_]struct { u4, u32, []const u8 }{
        .{ 5, 10, &.{0x0a} },
        .{ 5, 1337, &.{ 0x1f, 0x9a, 0x0a } },
        .{ 8, 42, &.{0x2a} },
        .{ 5, 30, &.{0x1e} },
        .{ 5, 31, &.{ 0x1f, 0x00 } },
        .{ 7, 127, &.{ 0x7f, 0x00 } },
        .{ 8, 255, &.{ 0xff, 0x00 } },
        .{ 1, std.math.maxInt(u32), &.{ 0x01, 0xfe, 0xff, 0xff, 0xff, 0x0f } },
    };
    for (cases) |case| {
        const len = encodeInt(u32, case[0], 0, case[1], &out);
        try testing.expectEqualSlices(u8, case[2], out[0..len]);
        const decoded = try decodeInt(u32, case[0], case[2]);
        try testing.expectEqual(case[1], decoded.value);
        try testing.expectEqual(case[2].len, decoded.len);
        for (0..case[2].len) |cut| try testing.expectError(error.Truncated, decodeInt(u32, case[0], case[2][0..cut]));
    }
}

test "integers that overflow or never end are refused" {
    // One above the largest u32 with a one-bit prefix.
    try testing.expectError(error.InvalidInteger, decodeInt(u32, 1, &.{ 0x01, 0xff, 0xff, 0xff, 0xff, 0x0f }));
    try testing.expectError(error.InvalidInteger, decodeInt(u32, 5, &.{ 0x1f, 0xff, 0xff, 0xff, 0xff, 0x1f }));
    // The lost bit alone overflows; what is left would read as 31.
    try testing.expectError(error.InvalidInteger, decodeInt(u32, 5, &.{ 0x1f, 0x80, 0x80, 0x80, 0x80, 0x10 }));
    try testing.expectError(error.InvalidInteger, decodeInt(u32, 5, &.{ 0x1f, 0x80, 0x80, 0x80, 0x80, 0x80 }));
    try testing.expectError(error.InvalidInteger, decodeInt(u32, 5, &.{ 0x1f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00 }));
    // Padding octets within the width are legal.
    try testing.expectEqual(31, (try decodeInt(u32, 5, &.{ 0x1f, 0x80, 0x80, 0x80, 0x80, 0x00 })).value);
}

test "integers round trip in every prefix and in the QUIC varint range" {
    var out: [16]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(51);
    const random = prng.random();
    for (1..9) |prefix| for (0..2000) |_| {
        const value = random.int(u62) >> random.int(u6) % 62;
        const len = encodeInt(u62, @intCast(prefix), 0, value, &out);
        try testing.expect(len <= intLenMax(u62));
        const decoded = try decodeInt(u62, @intCast(prefix), out[0..len]);
        try testing.expectEqual(value, decoded.value);
        try testing.expectEqual(len, decoded.len);
        try testing.expectError(error.Truncated, decodeInt(u62, @intCast(prefix), out[0 .. len - 1]));
    };
}

test "string literals keep the shorter form and respect the limit" {
    var wire: [64]u8 = undefined;
    var scratch: [64]u8 = undefined;
    const plain = "\x01\x02\x03";
    const plain_len = encodeString(7, 0, plain, &wire);
    try testing.expectEqualSlices(u8, "\x03\x01\x02\x03", wire[0..plain_len]);
    // '&' has an eight-bit code, so Huffman coding saves nothing.
    try testing.expectEqualSlices(u8, "\x01&", wire[0..encodeString(7, 0, "&", &wire)]);
    // The QPACK name form: pattern 001, Huffman flag 0x08, three-bit prefix.
    const coded_len = encodeString(3, 0x20, "custom-key", &wire);
    try testing.expectEqualSlices(u8, "\x2f\x01\x25\xa8\x49\xe9\x5b\xa9\x7d\x7f", wire[0..coded_len]);
    const literal = try decodeString(3, wire[0..coded_len], 8);
    try testing.expectEqual(coded_len, literal.len);
    try testing.expectEqualStrings("custom-key", try literal.text(&scratch));
    try testing.expectError(error.NoSpaceLeft, literal.text(scratch[0..9]));
    try testing.expectError(error.StringTooLong, decodeString(3, wire[0..coded_len], 7));
    // The limit applies before the announced bytes arrive.
    try testing.expectError(error.StringTooLong, decodeString(3, wire[0..2], 7));
    for (0..coded_len) |cut| try testing.expectError(error.Truncated, decodeString(3, wire[0..cut], 8));
}
