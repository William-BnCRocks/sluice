//! huffman: the static Huffman code of RFC 7541 Appendix B, shared by HPACK
//! (HTTP/2) and QPACK (HTTP/3).
//!
//! The code is canonical, so the code lengths alone define it; codes, the
//! decoding limits and the fast lookup table are derived at compile time. Both
//! directions write into caller storage and never allocate.

const std = @import("std");
const assert = std.debug.assert;

const symbols = 257;
const end_of_string = 256;
const bits_max = 30;

/// Code length in bits for each byte value, then for EOS.
const code_bits = [symbols]u6{
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
    28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
    6,  10, 10, 12, 13, 6,  8,  11, 10, 10, 8,  11, 8,  6,  6,  6,
    5,  5,  5,  6,  6,  6,  6,  6,  6,  6,  7,  8,  15, 6,  12, 10,
    13, 6,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,
    7,  7,  7,  7,  7,  7,  7,  7,  8,  7,  8,  13, 19, 13, 14, 6,
    15, 5,  6,  5,  6,  5,  6,  6,  6,  5,  7,  7,  6,  6,  6,  5,
    6,  7,  6,  5,  5,  6,  7,  7,  7,  7,  7,  15, 11, 14, 13, 28,
    20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
    24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
    22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
    21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
    19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
    20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
    26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
    30,
};

const Tables = struct {
    /// Right-aligned code of each symbol.
    codes: [symbols]u32,
    /// Symbols ordered by code.
    ordered: [symbols]u16,
    /// Position in `ordered` of the first symbol of each length.
    first_position: [bits_max + 1]u16,
    first_code: [bits_max + 1]u32,
    /// One past the last code of each length, left-aligned in 32 bits. A longer
    /// code always compares greater or equal. The value for 30 bits is 2^32.
    limit: [bits_max + 1]u64,
    /// Symbols whose code has at most eight bits, by the next eight input bits.
    short: [256]Short,
};

const Short = struct { symbol: u8 = 0, bits: u8 = 0 };

const tables: Tables = blk: {
    @setEvalBranchQuota(20_000);
    var t: Tables = undefined;
    t.short = @splat(.{});
    var code: u32 = 0;
    var position: u16 = 0;
    for (0..bits_max + 1) |bits| {
        code <<= 1;
        t.first_code[bits] = code;
        t.first_position[bits] = position;
        for (code_bits, 0..) |symbol_bits, symbol| {
            if (symbol_bits != bits) continue;
            t.codes[symbol] = code;
            t.ordered[position] = symbol;
            if (bits <= 8) {
                const first = code << (8 - bits);
                for (first..first + (1 << (8 - bits))) |lookup| t.short[lookup] = .{ .symbol = symbol, .bits = bits };
            }
            code += 1;
            position += 1;
        }
        t.limit[bits] = @as(u64, code) << (32 - bits);
    }
    assert(position == symbols);
    assert(t.limit[bits_max] == 1 << 32);
    break :blk t;
};

pub const DecodeError = error{
    /// The input holds EOS, or its padding is not at most seven one bits.
    InvalidHuffman,
    /// The decoded string does not fit in the output.
    NoSpaceLeft,
};

/// Largest number of bytes `encoded_len` input bytes can decode to.
pub fn decodedLenMax(encoded_len: usize) usize {
    return encoded_len / 5 * 8 + encoded_len % 5 * 8 / 5;
}

/// Decodes a complete string and returns the written part of `out`.
pub fn decode(in: []const u8, out: []u8) DecodeError![]u8 {
    var decoder: Decoder = .{};
    try decoder.feed(in, out);
    try decoder.finish();
    if (decoder.len > out.len) return error.NoSpaceLeft;
    return out[0..decoder.len];
}

/// Decodes one string that arrives in pieces. The state is a few octets, and a
/// string longer than the output is still checked and measured to its end.
pub const Decoder = struct {
    /// Decoded length so far, which may exceed the output.
    len: usize = 0,
    /// Unconsumed input, left-aligned; bits below `available` are zero.
    window: u64 = 0,
    available: u7 = 0,

    /// Decodes the next piece. `out` must be the same buffer in every call.
    pub fn feed(decoder: *Decoder, in: []const u8, out: []u8) error{InvalidHuffman}!void {
        var read: usize = 0;
        while (true) {
            while (decoder.available <= 56 and read < in.len) : (read += 1) {
                decoder.window |= @as(u64, in[read]) << @intCast(56 - decoder.available);
                decoder.available += 8;
            }
            if (decoder.available == 0) return;

            const short = tables.short[@intCast(decoder.window >> 56)];
            var bits: u7 = @intCast(short.bits);
            var symbol: u16 = short.symbol;
            if (bits == 0) {
                const next = decoder.window >> 32;
                bits = 10;
                while (next >= tables.limit[bits]) bits += 1;
                const code: u32 = @intCast(next >> @intCast(32 - bits));
                symbol = tables.ordered[tables.first_position[bits] + (code - tables.first_code[bits])];
            }
            // Codes are prefix-free: the zero bits below the window cannot hide
            // a symbol, so the rest is an unfinished code or padding.
            if (bits > decoder.available) return;
            if (symbol == end_of_string) return error.InvalidHuffman;
            if (decoder.len < out.len) out[decoder.len] = @intCast(symbol);
            decoder.len += 1;
            decoder.window <<= @intCast(bits);
            decoder.available -= bits;
        }
    }

    /// Ends the string. What is left must be at most seven one bits.
    pub fn finish(decoder: *const Decoder) error{InvalidHuffman}!void {
        if (decoder.available == 0) return;
        if (decoder.available > 7) return error.InvalidHuffman;
        const padding = decoder.window >> @intCast(64 - @as(u8, decoder.available));
        if (padding != (@as(u64, 1) << @intCast(decoder.available)) - 1) return error.InvalidHuffman;
    }
};

pub fn encodedLen(in: []const u8) usize {
    var bits: u64 = 0;
    for (in) |byte| bits += code_bits[byte];
    return @intCast((bits + 7) / 8);
}

/// Encodes `in` and returns the written part of `out`, which must hold
/// `encodedLen(in)` bytes.
pub fn encode(in: []const u8, out: []u8) []u8 {
    var written: usize = 0;
    var pending: u64 = 0;
    var pending_bits: u6 = 0;
    for (in) |byte| {
        const bits = code_bits[byte];
        pending = (pending << bits) | tables.codes[byte];
        pending_bits += bits;
        while (pending_bits >= 8) {
            pending_bits -= 8;
            out[written] = @truncate(pending >> pending_bits);
            written += 1;
        }
    }
    if (pending_bits != 0) {
        const fill: u3 = @intCast(8 - pending_bits);
        out[written] = @truncate((pending << fill) | ((@as(u64, 1) << fill) - 1));
        written += 1;
    }
    return out[0..written];
}

const testing = std.testing;

fn expectDecoded(expected: []const u8, hex: []const u8) !void {
    var wire: [256]u8 = undefined;
    var out: [256]u8 = undefined;
    const in = try std.fmt.hexToBytes(&wire, hex);
    try testing.expectEqualStrings(expected, try decode(in, &out));
    try testing.expectEqualSlices(u8, in, encode(expected, &out));
    try testing.expectEqual(in.len, encodedLen(expected));
}

test "strings from RFC 7541 Appendix C code both ways" {
    try expectDecoded("", "");
    try expectDecoded("www.example.com", "f1e3c2e5f23a6ba0ab90f4ff");
    try expectDecoded("no-cache", "a8eb10649cbf");
    try expectDecoded("custom-key", "25a849e95ba97d7f");
    try expectDecoded("custom-value", "25a849e95bb8e8b4bf");
    try expectDecoded("302", "6402");
    try expectDecoded("private", "aec3771a4b");
    try expectDecoded("Mon, 21 Oct 2013 20:13:21 GMT", "d07abe941054d444a8200595040b8166e082a62d1bff");
    try expectDecoded("https://www.example.com", "9d29ad171863c78f0b97c8e9ae82ae43d3");
    try expectDecoded("307", "640eff");
    try expectDecoded("gzip", "9bd9ab");
    try expectDecoded("foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1", "94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007");
}

test "codes match RFC 7541 Appendix B at every length boundary" {
    const cases = [_]struct { u16, u32, u6 }{
        .{ 48, 0x0, 5 },         .{ 116, 0x9, 5 },        .{ 32, 0x14, 6 },        .{ 117, 0x2d, 6 },
        .{ 58, 0x5c, 7 },        .{ 122, 0x7b, 7 },       .{ 38, 0xf8, 8 },        .{ 90, 0xfd, 8 },
        .{ 33, 0x3f8, 10 },      .{ 63, 0x3fc, 10 },      .{ 39, 0x7fa, 11 },      .{ 124, 0x7fc, 11 },
        .{ 35, 0xffa, 12 },      .{ 62, 0xffb, 12 },      .{ 0, 0x1ff8, 13 },      .{ 126, 0x1ffd, 13 },
        .{ 94, 0x3ffc, 14 },     .{ 125, 0x3ffd, 14 },    .{ 60, 0x7ffc, 15 },     .{ 123, 0x7ffe, 15 },
        .{ 92, 0x7fff0, 19 },    .{ 208, 0x7fff2, 19 },   .{ 128, 0xfffe6, 20 },   .{ 226, 0xfffed, 20 },
        .{ 153, 0x1fffdc, 21 },  .{ 230, 0x1fffe8, 21 },  .{ 129, 0x3fffd2, 22 },  .{ 233, 0x3fffeb, 22 },
        .{ 1, 0x7fffd8, 23 },    .{ 239, 0x7ffff4, 23 },  .{ 9, 0xffffea, 24 },    .{ 237, 0xfffff5, 24 },
        .{ 199, 0x1ffffec, 25 }, .{ 235, 0x1ffffef, 25 }, .{ 192, 0x3ffffe0, 26 }, .{ 255, 0x3ffffee, 26 },
        .{ 203, 0x7ffffde, 27 }, .{ 254, 0x7fffff0, 27 }, .{ 2, 0xfffffe2, 28 },   .{ 249, 0xffffffe, 28 },
        .{ 10, 0x3ffffffc, 30 }, .{ 13, 0x3ffffffd, 30 }, .{ 22, 0x3ffffffe, 30 }, .{ 256, 0x3fffffff, 30 },
    };
    for (cases) |case| {
        try testing.expectEqual(case[1], tables.codes[case[0]]);
        try testing.expectEqual(case[2], code_bits[case[0]]);
    }
}

test "every byte pair round trips and fits the documented bound" {
    var wire: [16]u8 = undefined;
    var out: [16]u8 = undefined;
    for (0..256) |a| for (0..256) |b| {
        const in = [_]u8{ @intCast(a), @intCast(b) };
        const encoded = encode(&in, &wire);
        try testing.expectEqual(encodedLen(&in), encoded.len);
        try testing.expect(decodedLenMax(encoded.len) >= in.len);
        try testing.expectEqualSlices(u8, &in, try decode(encoded, &out));
    };
}

test "EOS, long padding and padding that is not all ones are refused" {
    var out: [16]u8 = undefined;
    const invalid = [_][]const u8{
        "ff", // eight padding bits
        "1fff", // 'a' then eleven padding bits
        "18", // 'a' padded with 000
        "1e", // 'a' padded with 110
        "ffffffff", // EOS
        "ffffffffffffffff",
        "fffffffc", // EOS with padding 00
        "1fffffffff", // 'a' then EOS
        "fffffff0", // LF padded with 00
        "ffffff",
    };
    for (invalid) |hex| {
        var wire: [16]u8 = undefined;
        try testing.expectError(error.InvalidHuffman, decode(try std.fmt.hexToBytes(&wire, hex), &out));
    }
    try testing.expectEqualStrings("a", try decode(&.{0x1f}, &out));
    // Seven padding bits are the most allowed: 65 zero bits, then seven ones.
    try testing.expectEqualStrings("0000000000000", try decode(&.{ 0, 0, 0, 0, 0, 0, 0, 0, 0x7f }, &out));
}

test "decoding stops at the end of the output" {
    var out: [3]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, decode(&.{ 0, 0, 0x0f }, &out));
    try testing.expectEqualStrings("000", try decode(&.{ 0, 1 }, &out));
}

test "random input either fails or re-encodes to itself" {
    var prng = std.Random.DefaultPrng.init(0x7541);
    const random = prng.random();
    var wire: [24]u8 = undefined;
    var out: [64]u8 = undefined;
    var again: [64]u8 = undefined;
    var accepted: usize = 0;
    for (0..20_000) |_| {
        const in = wire[0..random.uintAtMost(usize, wire.len)];
        random.bytes(in);
        // Bias towards long codes and towards legal padding.
        for (in) |*byte| if (random.uintLessThan(u8, 4) == 0) {
            byte.* = 0xff;
        };
        if (in.len > 0) in[in.len - 1] |= @as(u8, 0x7f) >> random.int(u2);
        const text = decode(in, &out) catch |err| {
            try testing.expectEqual(error.InvalidHuffman, err);
            continue;
        };
        accepted += 1;
        try testing.expect(text.len <= decodedLenMax(in.len));
        try testing.expectEqualSlices(u8, in, encode(text, &again));
    }
    try testing.expect(accepted > 1000);
}
