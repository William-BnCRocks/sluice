//! Constant tables of RFC 7932: context lookup, length codes, the static
//! dictionary and its word transforms.

const std = @import("std");

/// RFC 7932 `Lut0`.
pub const utf8_p1 = [256]u8{
    0,  0,  0,  0,  0,  0,  0,  0,  0,  4,  4,  0,  0,  4,  0,  0,
    0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
    8,  12, 16, 12, 12, 20, 12, 16, 24, 28, 12, 12, 32, 12, 36, 12,
    44, 44, 44, 44, 44, 44, 44, 44, 44, 44, 32, 32, 24, 40, 28, 12,
    12, 48, 52, 52, 52, 48, 52, 52, 52, 48, 52, 52, 52, 52, 52, 48,
    52, 52, 52, 52, 52, 48, 52, 52, 52, 52, 52, 24, 12, 28, 12, 12,
    12, 56, 60, 60, 60, 56, 60, 60, 60, 56, 60, 60, 60, 60, 60, 56,
    60, 60, 60, 60, 60, 56, 60, 60, 60, 60, 60, 24, 12, 28, 12, 0,
    0,  1,  0,  1,  0,  1,  0,  1,  0,  1,  0,  1,  0,  1,  0,  1,
    0,  1,  0,  1,  0,  1,  0,  1,  0,  1,  0,  1,  0,  1,  0,  1,
    0,  1,  0,  1,  0,  1,  0,  1,  0,  1,  0,  1,  0,  1,  0,  1,
    0,  1,  0,  1,  0,  1,  0,  1,  0,  1,  0,  1,  0,  1,  0,  1,
    2,  3,  2,  3,  2,  3,  2,  3,  2,  3,  2,  3,  2,  3,  2,  3,
    2,  3,  2,  3,  2,  3,  2,  3,  2,  3,  2,  3,  2,  3,  2,  3,
    2,  3,  2,  3,  2,  3,  2,  3,  2,  3,  2,  3,  2,  3,  2,  3,
    2,  3,  2,  3,  2,  3,  2,  3,  2,  3,  2,  3,  2,  3,  2,  3,
};

/// RFC 7932 `Lut1`.
pub const utf8_p2 = [256]u8{
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1,
    1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1,
    1, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 1, 1, 1, 1, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
};

/// RFC 7932 `Lut2`.
pub const signed_class = [256]u8{
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
    5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
    5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
    6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 7,
};

/// Context ID of a literal: `lookup[mode][0][p1] | lookup[mode][1][p2]`, where
/// `p1` is the previous byte and `p2` the one before it (RFC 7932 section 7.1).
pub const literal_context: [4][2][256]u8 = blk: {
    @setEvalBranchQuota(10_000);
    var lookup: [4][2][256]u8 = undefined;
    for (0..256) |byte| {
        lookup[0][0][byte] = byte & 0x3f;
        lookup[0][1][byte] = 0;
        lookup[1][0][byte] = byte >> 2;
        lookup[1][1][byte] = 0;
        lookup[2][0][byte] = utf8_p1[byte];
        lookup[2][1][byte] = utf8_p2[byte];
        lookup[3][0][byte] = signed_class[byte] << 3;
        lookup[3][1][byte] = signed_class[byte];
    }
    break :blk lookup;
};

/// A value range: `base` plus `extra` bits from the stream.
pub const Range = struct { base: u16, extra: u5 };

/// Block counts, RFC 7932 section 6.
pub const block_count = [26]Range{
    .{ .base = 1, .extra = 2 },     .{ .base = 5, .extra = 2 },
    .{ .base = 9, .extra = 2 },     .{ .base = 13, .extra = 2 },
    .{ .base = 17, .extra = 3 },    .{ .base = 25, .extra = 3 },
    .{ .base = 33, .extra = 3 },    .{ .base = 41, .extra = 3 },
    .{ .base = 49, .extra = 4 },    .{ .base = 65, .extra = 4 },
    .{ .base = 81, .extra = 4 },    .{ .base = 97, .extra = 4 },
    .{ .base = 113, .extra = 5 },   .{ .base = 145, .extra = 5 },
    .{ .base = 177, .extra = 5 },   .{ .base = 209, .extra = 5 },
    .{ .base = 241, .extra = 6 },   .{ .base = 305, .extra = 6 },
    .{ .base = 369, .extra = 7 },   .{ .base = 497, .extra = 8 },
    .{ .base = 753, .extra = 9 },   .{ .base = 1265, .extra = 10 },
    .{ .base = 2289, .extra = 11 }, .{ .base = 4337, .extra = 12 },
    .{ .base = 8433, .extra = 13 }, .{ .base = 16625, .extra = 24 },
};

/// One insert-and-copy symbol, RFC 7932 section 5.
pub const Command = struct {
    insert: Range,
    copy: Range,
    /// The last distance is used again and no distance symbol follows.
    implicit_distance: bool,
    distance_context: u2,
};

pub const commands: [704]Command = blk: {
    const insert_base = [24]u16{ 0, 1, 2, 3, 4, 5, 6, 8, 10, 14, 18, 26, 34, 50, 66, 98, 130, 194, 322, 578, 1090, 2114, 6210, 22594 };
    const insert_extra = [24]u5{ 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24 };
    const copy_base = [24]u16{ 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 18, 22, 30, 38, 54, 70, 102, 134, 198, 326, 582, 1094, 2118 };
    const copy_extra = [24]u5{ 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24 };
    // First insert and copy code of each block of 64 symbols.
    const insert_first = [11]u8{ 0, 0, 0, 0, 8, 8, 0, 16, 8, 16, 16 };
    const copy_first = [11]u8{ 0, 8, 0, 8, 0, 8, 16, 0, 16, 8, 16 };
    @setEvalBranchQuota(10_000);
    var table: [704]Command = undefined;
    for (&table, 0..) |*command, symbol| {
        const insert = insert_first[symbol >> 6] + ((symbol >> 3) & 7);
        const copy = copy_first[symbol >> 6] + (symbol & 7);
        command.* = .{
            .insert = .{ .base = insert_base[insert], .extra = insert_extra[insert] },
            .copy = .{ .base = copy_base[copy], .extra = copy_extra[copy] },
            .implicit_distance = symbol < 128,
            .distance_context = @min(copy, 3),
        };
    }
    break :blk table;
};

/// `DICT` of RFC 7932 appendix A, taken from the google/brotli v1.2.0 release
/// (MIT, see `licenses/brotli/LICENSE`).
pub const dictionary: *const [122_784]u8 = @embedFile("dictionary.bin");

pub const word_len_min = 4;
pub const word_len_max = 24;
/// Bits of a word index for each word length.
pub const word_index_bits = [word_len_max + 1]u4{ 0, 0, 0, 0, 10, 10, 11, 11, 10, 10, 10, 10, 10, 9, 9, 8, 7, 7, 8, 7, 7, 6, 6, 5, 5 };

const word_offset: [word_len_max + 1]u32 = blk: {
    var offsets: [word_len_max + 1]u32 = undefined;
    var next: u32 = 0;
    for (&offsets, 0..) |*offset, len| {
        offset.* = next;
        if (len >= word_len_min) next += len << word_index_bits[len];
    }
    if (next != dictionary.len) @compileError("dictionary layout does not match its size");
    break :blk offsets;
};

const Operation = union(enum) {
    identity,
    ferment_first,
    ferment_all,
    omit_first: u4,
    omit_last: u4,
};

const Transform = struct { []const u8, Operation, []const u8 };

/// Longest word after a transform (RFC 7932 section 8).
pub const transformed_len_max = word_len_max + 13;

/// RFC 7932 appendix B.
const transforms = [121]Transform{
    .{ "", .identity, "" },
    .{ "", .identity, " " },
    .{ " ", .identity, " " },
    .{ "", .{ .omit_first = 1 }, "" },
    .{ "", .ferment_first, " " },
    .{ "", .identity, " the " },
    .{ " ", .identity, "" },
    .{ "s ", .identity, " " },
    .{ "", .identity, " of " },
    .{ "", .ferment_first, "" },
    .{ "", .identity, " and " },
    .{ "", .{ .omit_first = 2 }, "" },
    .{ "", .{ .omit_last = 1 }, "" },
    .{ ", ", .identity, " " },
    .{ "", .identity, ", " },
    .{ " ", .ferment_first, " " },
    .{ "", .identity, " in " },
    .{ "", .identity, " to " },
    .{ "e ", .identity, " " },
    .{ "", .identity, "\"" },
    .{ "", .identity, "." },
    .{ "", .identity, "\">" },
    .{ "", .identity, "\n" },
    .{ "", .{ .omit_last = 3 }, "" },
    .{ "", .identity, "]" },
    .{ "", .identity, " for " },
    .{ "", .{ .omit_first = 3 }, "" },
    .{ "", .{ .omit_last = 2 }, "" },
    .{ "", .identity, " a " },
    .{ "", .identity, " that " },
    .{ " ", .ferment_first, "" },
    .{ "", .identity, ". " },
    .{ ".", .identity, "" },
    .{ " ", .identity, ", " },
    .{ "", .{ .omit_first = 4 }, "" },
    .{ "", .identity, " with " },
    .{ "", .identity, "'" },
    .{ "", .identity, " from " },
    .{ "", .identity, " by " },
    .{ "", .{ .omit_first = 5 }, "" },
    .{ "", .{ .omit_first = 6 }, "" },
    .{ " the ", .identity, "" },
    .{ "", .{ .omit_last = 4 }, "" },
    .{ "", .identity, ". The " },
    .{ "", .ferment_all, "" },
    .{ "", .identity, " on " },
    .{ "", .identity, " as " },
    .{ "", .identity, " is " },
    .{ "", .{ .omit_last = 7 }, "" },
    .{ "", .{ .omit_last = 1 }, "ing " },
    .{ "", .identity, "\n\t" },
    .{ "", .identity, ":" },
    .{ " ", .identity, ". " },
    .{ "", .identity, "ed " },
    .{ "", .{ .omit_first = 9 }, "" },
    .{ "", .{ .omit_first = 7 }, "" },
    .{ "", .{ .omit_last = 6 }, "" },
    .{ "", .identity, "(" },
    .{ "", .ferment_first, ", " },
    .{ "", .{ .omit_last = 8 }, "" },
    .{ "", .identity, " at " },
    .{ "", .identity, "ly " },
    .{ " the ", .identity, " of " },
    .{ "", .{ .omit_last = 5 }, "" },
    .{ "", .{ .omit_last = 9 }, "" },
    .{ " ", .ferment_first, ", " },
    .{ "", .ferment_first, "\"" },
    .{ ".", .identity, "(" },
    .{ "", .ferment_all, " " },
    .{ "", .ferment_first, "\">" },
    .{ "", .identity, "=\"" },
    .{ " ", .identity, "." },
    .{ ".com/", .identity, "" },
    .{ " the ", .identity, " of the " },
    .{ "", .ferment_first, "'" },
    .{ "", .identity, ". This " },
    .{ "", .identity, "," },
    .{ ".", .identity, " " },
    .{ "", .ferment_first, "(" },
    .{ "", .ferment_first, "." },
    .{ "", .identity, " not " },
    .{ " ", .identity, "=\"" },
    .{ "", .identity, "er " },
    .{ " ", .ferment_all, " " },
    .{ "", .identity, "al " },
    .{ " ", .ferment_all, "" },
    .{ "", .identity, "='" },
    .{ "", .ferment_all, "\"" },
    .{ "", .ferment_first, ". " },
    .{ " ", .identity, "(" },
    .{ "", .identity, "ful " },
    .{ " ", .ferment_first, ". " },
    .{ "", .identity, "ive " },
    .{ "", .identity, "less " },
    .{ "", .ferment_all, "'" },
    .{ "", .identity, "est " },
    .{ " ", .ferment_first, "." },
    .{ "", .ferment_all, "\">" },
    .{ " ", .identity, "='" },
    .{ "", .ferment_first, "," },
    .{ "", .identity, "ize " },
    .{ "", .ferment_all, "." },
    .{ "\xc2\xa0", .identity, "" },
    .{ " ", .identity, "," },
    .{ "", .ferment_first, "=\"" },
    .{ "", .ferment_all, "=\"" },
    .{ "", .identity, "ous " },
    .{ "", .ferment_all, ", " },
    .{ "", .ferment_first, "='" },
    .{ " ", .ferment_first, "," },
    .{ " ", .ferment_all, "=\"" },
    .{ " ", .ferment_all, ", " },
    .{ "", .ferment_all, "," },
    .{ "", .ferment_all, "(" },
    .{ "", .ferment_all, ". " },
    .{ " ", .ferment_all, "." },
    .{ "", .ferment_all, "='" },
    .{ " ", .ferment_all, ". " },
    .{ " ", .ferment_first, "=\"" },
    .{ " ", .ferment_all, "='" },
    .{ " ", .ferment_first, "='" },
};

/// Writes the dictionary word that `word_id` selects among the words of length
/// `len`. Returns its transformed length, which may be zero, or null when
/// there is no such word.
pub fn word(out: *[transformed_len_max]u8, len: usize, word_id: u32) ?usize {
    if (len < word_len_min or len > word_len_max) return null;
    const bits = word_index_bits[len];
    const transform_id = word_id >> bits;
    if (transform_id >= transforms.len) return null;
    const index = word_id & ((@as(u32, 1) << bits) - 1);
    var base: []const u8 = dictionary[word_offset[len] + index * len ..][0..len];
    const prefix, const operation, const suffix = transforms[transform_id];
    switch (operation) {
        .omit_first => |n| base = base[@min(n, base.len)..],
        .omit_last => |n| base = base[0..base.len -| n],
        .identity, .ferment_first, .ferment_all => {},
    }
    @memcpy(out[0..prefix.len], prefix);
    const middle = out[prefix.len..][0..base.len];
    @memcpy(middle, base);
    switch (operation) {
        .ferment_first => _ = ferment(middle),
        .ferment_all => {
            var rest = middle;
            while (rest.len != 0) rest = rest[@min(ferment(rest), rest.len)..];
        },
        else => {},
    }
    @memcpy(out[prefix.len + base.len ..][0..suffix.len], suffix);
    return prefix.len + base.len + suffix.len;
}

/// Uppercases one character in the approximate way of RFC 7932 section 8 and
/// returns its nominal size, which may exceed a word that ends inside it.
fn ferment(text: []u8) usize {
    if (text[0] < 0xc0) {
        if (text[0] >= 'a' and text[0] <= 'z') text[0] ^= 32;
        return 1;
    }
    if (text[0] < 0xe0) {
        if (text.len > 1) text[1] ^= 32;
        return 2;
    }
    if (text.len > 2) text[2] ^= 5;
    return 3;
}

fn crc32(bytes: []const u8) u32 {
    return std.hash.Crc32.hash(bytes);
}

test "dictionary and lookup tables match the RFC 7932 check values" {
    try std.testing.expectEqual(0x5136cb04, crc32(dictionary));
    try std.testing.expectEqual(0x8e91efb7, crc32(&utf8_p1));
    try std.testing.expectEqual(0xd01a32f4, crc32(&utf8_p2));
    try std.testing.expectEqual(0x0dd7a0d6, crc32(&signed_class));
}

test "transforms match the RFC 7932 appendix B check value" {
    var hash: std.hash.Crc32 = .init();
    var len: usize = 0;
    for (transforms) |transform| {
        const prefix, const operation, const suffix = transform;
        const id: u8 = switch (operation) {
            .identity => 0,
            .ferment_first => 1,
            .ferment_all => 2,
            .omit_first => |n| 2 + @as(u8, n),
            .omit_last => |n| 11 + @as(u8, n),
        };
        hash.update(prefix);
        hash.update(&.{ 0, id });
        hash.update(suffix);
        hash.update(&.{0});
        len += prefix.len + suffix.len + 3;
        try std.testing.expect(prefix.len + suffix.len <= transformed_len_max - word_len_max);
    }
    try std.testing.expectEqual(648, len);
    try std.testing.expectEqual(0x3d965f81, hash.final());
}

test "word applies prefixes, suffixes, omissions and fermentation" {
    var out: [transformed_len_max]u8 = undefined;
    const Case = struct { usize, u32, []const u8 };
    for ([_]Case{
        .{ 4, 0, "time" }, // identity
        .{ 4, 2 << 10, " time " }, // " " word " "
        .{ 4, 3 << 10, "ime" }, // omit first
        .{ 4, 12 << 10, "tim" }, // omit last
        .{ 4, 9 << 10, "Time" }, // ferment first
        .{ 4, 44 << 10, "TIME" }, // ferment all
        .{ 4, 48 << 10, "" }, // omit the last seven bytes of four
        .{ 4, 54 << 10, "" }, // omit the first nine bytes of four
        .{ 4, 73 << 10, " the time of the " }, // longest addition
    }) |case| {
        const len = word(&out, case[0], case[1]).?;
        try std.testing.expectEqualStrings(case[2], out[0..len]);
    }
    try std.testing.expectEqual(null, word(&out, 4, 121 << 10));
    try std.testing.expectEqual(null, word(&out, 3, 0));
    try std.testing.expectEqual(null, word(&out, 25, 0));

    var two = "\xd0\xb0".*;
    try std.testing.expectEqual(2, ferment(&two));
    try std.testing.expectEqualStrings("\xd0\x90", &two);
    var three = "\xe4\xb8\xad".*;
    try std.testing.expectEqual(3, ferment(&three));
    try std.testing.expectEqualStrings("\xe4\xb8\xa8", &three);
    // A character cut off by the end of the word is left alone.
    var cut = "\xe4\xb8".*;
    try std.testing.expectEqual(3, ferment(&cut));
    try std.testing.expectEqualStrings("\xe4\xb8", &cut);
}
