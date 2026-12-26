const std = @import("std");
const huffman = @import("huffman.zig");
const qpack = @import("qpack.zig");
const testing = std.testing;
const Field = qpack.Field;

fn fromHex(comptime hex: []const u8) *const [hex.len / 2]u8 {
    return comptime blk: {
        @setEvalBranchQuota(10_000);
        var out: [hex.len / 2]u8 = undefined;
        _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
        const result = out;
        break :blk &result;
    };
}

fn expectField(expected: Field, actual: Field) !void {
    try testing.expectEqualStrings(expected.name, actual.name);
    try testing.expectEqualStrings(expected.value, actual.value);
    try testing.expectEqual(expected.never_index, actual.never_index);
}

/// Decodes a line and checks that every shorter input only asks for more.
fn expectLine(line: []const u8, expected: Field) !void {
    var scratch: [512]u8 = undefined;
    for (0..line.len) |cut| try testing.expectError(error.Truncated, qpack.decodeField(line[0..cut], &scratch, 128));
    const decoded = try qpack.decodeField(line, &scratch, 128);
    try testing.expectEqual(line.len, decoded.len);
    try expectField(expected, decoded.field);
}

test "RFC 9204 Appendix B.1: literal field line with name reference" {
    const section = fromHex("0000510b2f696e6465782e68746d6c");
    const prefix_len = try qpack.decodeSectionPrefix(section);
    try testing.expectEqual(2, prefix_len);
    try expectLine(section[prefix_len..], .{ .name = ":path", .value = "/index.html" });
}

test "RFC 9204 Appendix B.2 to B.5: everything dynamic is refused" {
    // Field sections of B.2 and B.4.
    for ([_][]const u8{ fromHex("03811011"), fromHex("050080c181") }) |section| {
        try testing.expectError(error.DynamicReference, qpack.decodeSectionPrefix(section));
    }
    // Their lines are refused even behind a prefix that claims to need nothing.
    var scratch: [64]u8 = undefined;
    for ([_]u8{ 0x10, 0x11, 0x80, 0x81 }) |line| {
        try testing.expectError(error.DynamicReference, qpack.decodeField(&.{line}, &scratch, 64));
    }
    try expectLine(fromHex("c1"), .{ .name = ":path", .value = "/" });

    for ([_][]const u8{
        // Set Dynamic Table Capacity=220, and the insertions of B.2.
        fromHex("3fbd01"),
        fromHex("c00f7777772e6578616d706c652e636f6d"),
        fromHex("c10c2f73616d706c652f70617468"),
        // B.3 Insert With Literal Name, B.4 Duplicate, B.5 Insert With Name Reference.
        fromHex("4a637573746f6d2d6b65790c637573746f6d2d76616c7565"),
        fromHex("02"),
        fromHex("810d637573746f6d2d76616c756532"),
    }) |instruction| {
        var stream: qpack.EncoderStream = .{};
        try testing.expectError(error.EncoderStreamError, stream.check(instruction));
    }
    // Section Acknowledgment of B.2 and Insert Count Increment of B.3.
    for ([_]u8{ 0x84, 0x01 }) |instruction| {
        var stream: qpack.DecoderStream = .{};
        try testing.expectError(error.DecoderStreamError, stream.check(&.{instruction}));
    }
    // Stream Cancellation of B.4 does not depend on the table.
    var stream: qpack.DecoderStream = .{};
    try testing.expectEqual(1, try stream.check(fromHex("48")));
}

test "the static table is that of RFC 9204 Appendix A" {
    try testing.expectEqual(99, qpack.static_table.len);
    // Spot checks at the ends and where names repeat.
    try expectField(.{ .name = ":authority", .value = "" }, qpack.static_table[0]);
    try expectField(.{ .name = ":method", .value = "CONNECT" }, qpack.static_table[15]);
    try expectField(.{ .name = ":status", .value = "103" }, qpack.static_table[24]);
    try expectField(.{ .name = "content-type", .value = "text/plain;charset=utf-8" }, qpack.static_table[54]);
    try expectField(.{ .name = ":status", .value = "500" }, qpack.static_table[71]);
    try expectField(.{ .name = "x-frame-options", .value = "sameorigin" }, qpack.static_table[98]);
    // Any other change shows here. The text comes from the RFC.
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    for (qpack.static_table) |field| for ([_][]const u8{ field.name, "\x00", field.value, "\n" }) |part| hash.update(part);
    try testing.expectEqualStrings(static_table_sha256, &std.fmt.bytesToHex(hash.finalResult(), .lower));
}

const static_table_sha256 = "9307b633418c79d57bfdf23f0108cda7f5744480633dc3e4d72c96bd740d2e90";

test "every static entry is one index, except credentials" {
    for (qpack.static_table, 0..) |field, index| {
        var line: [64]u8 = undefined;
        const len = qpack.encodeField(field, &line);
        // Credentials and short cookies must stay literals at every hop.
        const secret = std.mem.eql(u8, field.name, "authorization") or std.mem.eql(u8, field.name, "cookie");
        if (!secret) {
            const expected: []const u8 = if (index < 63) &.{0xc0 | @as(u8, @intCast(index))} else &.{ 0xff, @intCast(index - 63) };
            try testing.expectEqualSlices(u8, expected, line[0..len]);
        }
        try expectLine(line[0..len], .{ .name = field.name, .value = field.value, .never_index = secret });
    }
    var scratch: [64]u8 = undefined;
    for ([_][]const u8{ "\xff\x24", "\xff\xff\xff\x7f", "\x5f\x54\x00" }) |line| {
        try testing.expectError(error.InvalidIndex, qpack.decodeField(line, &scratch, 64));
    }
    for ([_][]const u8{ "\xff\xff\xff\xff\xff\x7f", "\x5f\xff\xff\xff\xff\x7f", "\x27\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f" }) |line| {
        try testing.expectError(error.InvalidInteger, qpack.decodeField(line, &scratch, 64));
    }
}

test "all static field line representations decode" {
    const cases = [_]struct { []const u8, Field }{
        // Indexed, static.
        .{ "\xd1", .{ .name = ":method", .value = "GET" } },
        // Literal with name reference: plain, never indexed, Huffman value, empty value.
        .{ "\x51\x02/a", .{ .name = ":path", .value = "/a" } },
        .{ "\x71\x02/a", .{ .name = ":path", .value = "/a", .never_index = true } },
        .{ "\x50\x8c\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff", .{ .name = ":authority", .value = "www.example.com" } },
        .{ "\x51\x00", .{ .name = ":path", .value = "" } },
        // Literal with literal name: plain, never indexed, Huffman name.
        .{ "\x23abc\x01d", .{ .name = "abc", .value = "d" } },
        .{ "\x33abc\x01d", .{ .name = "abc", .value = "d", .never_index = true } },
        .{ "\x2f\x01\x25\xa8\x49\xe9\x5b\xa9\x7d\x7f\x01v", .{ .name = "custom-key", .value = "v" } },
    };
    for (cases) |case| try expectLine(case[0], case[1]);
    var scratch: [64]u8 = undefined;
    // A dynamic name reference, in both its forms.
    for ([_]u8{ 0x40, 0x60, 0x4f, 0x00, 0x08, 0x1f }) |line| {
        try testing.expectError(error.DynamicReference, qpack.decodeField(&.{ line, 0 }, &scratch, 64));
    }
    // Padding that is too long, and an encoded EOS.
    for ([_][]const u8{ "\x51\x82\x1f\xff", "\x51\x84\xff\xff\xff\xff" }) |line| {
        try testing.expectError(error.InvalidHuffman, qpack.decodeField(line, &scratch, 64));
    }
}

test "the section prefix must not need the dynamic table" {
    for ([_]struct { []const u8, qpack.DecodeError!usize }{
        .{ "", error.Truncated },
        .{ "\x00", error.Truncated },
        .{ "\x00\x00", 2 },
        .{ "\x00\x00\xd1", 2 },
        // Without references the Base may be anything, but not negative.
        .{ "\x00\x01", 2 },
        .{ "\x00\x7f", error.Truncated },
        .{ "\x00\x7f\x05", 3 },
        .{ "\x00\x80", error.DynamicReference },
        .{ "\x01\x00", error.DynamicReference },
        .{ "\xff", error.Truncated },
        .{ "\xff\x00\x00", error.DynamicReference },
        .{ "\x00\x7f\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f", error.InvalidInteger },
    }) |case| try testing.expectEqual(case[1], qpack.decodeSectionPrefix(case[0]));
}

test "limits apply to announced lengths before the text arrives" {
    var scratch: [100]u8 = undefined;
    // A value one octet over the limit fails on its length alone.
    try testing.expectError(error.Truncated, qpack.decodeField("\x51\x64", &scratch, 10));
    try testing.expectError(error.FieldTooLarge, qpack.decodeField("\x51\x65", &scratch, 10));
    // Names count as decoded, since only the encoding may expand.
    const name = "abcdefghijk";
    try testing.expectEqual(16, (try qpack.decodeField("\x27\x03" ++ name[0..10] ++ "\x03xyz", &scratch, 10)).len);
    try testing.expectError(error.FieldTooLarge, qpack.decodeField("\x27\x04" ++ name ++ "\x03xyz", &scratch, 10));
    try testing.expectError(error.FieldTooLarge, qpack.decodeField("\x27\x22", &scratch, 10));
    // Name and value together, both from the wire and from the static table.
    var line: [128]u8 = @splat('a');
    line[0..2].* = .{ 0x23, 'n' };
    line[4] = 97;
    try testing.expectEqual(102, (try qpack.decodeField(&line, &scratch, 10)).len);
    line[4] = 98;
    try testing.expectError(error.FieldTooLarge, qpack.decodeField(&line, &scratch, 10));
    line[0..2].* = .{ 0x51, 95 };
    try testing.expectEqual(97, (try qpack.decodeField(&line, &scratch, 10)).len);
    line[1] = 96;
    try testing.expectError(error.FieldTooLarge, qpack.decodeField(&line, &scratch, 10));
    // Huffman text that expands over the limit: '0' takes five bits.
    var coded: [64]u8 = @splat(0);
    coded[0..2].* = .{ 0x50, 0x80 | 60 };
    try testing.expectError(error.FieldTooLarge, qpack.decodeField(&coded, scratch[0..90], 10));
}

test "lineLenMax covers every line within the limits" {
    // The longest Huffman codes have 30 bits. A name made of them is not valid
    // in HTTP, but it decodes, so the carry buffer has to hold it.
    const name_max = 8;
    const field_max = 16;
    var name: [name_max]u8 = @splat('\n');
    var line: [128]u8 = undefined;
    const coded_len = huffman.encodedLen(&name);
    try testing.expectEqual(30, coded_len);
    line[0..2].* = .{ 0x2f, @intCast(coded_len - 7) };
    _ = huffman.encode(&name, line[2..][0..coded_len]);
    line[2 + coded_len] = field_max - name_max;
    const len = 3 + coded_len + field_max - name_max;
    try testing.expect(len <= qpack.lineLenMax(name_max, field_max));
    var scratch: [field_max]u8 = undefined;
    const decoded = try qpack.decodeField(line[0..len], &scratch, name_max);
    try testing.expectEqualStrings(&name, decoded.field.name);
}

test "encoder stream instructions" {
    var good: qpack.EncoderStream = .{};
    try testing.expectEqual(0, try good.check(""));
    try testing.expectEqual(3, try good.check("\x20\x20\x20"));
    for (0..256) |octet| {
        var stream: qpack.EncoderStream = .{};
        const result = stream.check(&.{@intCast(octet)});
        switch (octet) {
            0x20 => try testing.expectEqual(1, try result),
            // A capacity of at least 31, whose integer goes on.
            0x3f => {
                _ = try result;
                try testing.expectError(error.EncoderStreamError, stream.check("\x00"));
            },
            else => try testing.expectError(error.EncoderStreamError, result),
        }
    }
}

test "decoder stream instructions may be cut anywhere" {
    // Cancellations of streams 0, 62, 63 and 4 611 686 018 427 387 903.
    const wire = "\x40\x7e\x7f\x00\x7f\xc0\xff\xff\xff\xff\xff\xff\xff\x3f";
    for (0..wire.len + 1) |cut| {
        var stream: qpack.DecoderStream = .{};
        const first = try stream.check(wire[0..cut]);
        try testing.expectEqual(4, first + try stream.check(wire[cut..]));
    }
    for ([_][]const u8{
        "\x80",     "\xff",                                     "\x00",                              "\x01", "\x3f",
        "\x40\x01",
        // Stream numbers above 2^62 - 1, and endless ones.
        "\x7f\xc1\xff\xff\xff\xff\xff\xff\xff\x3f", "\x7f" ++ @as([16]u8, @splat(0x80)),
    }) |bad| {
        var stream: qpack.DecoderStream = .{};
        try testing.expectError(error.DecoderStreamError, stream.check(bad));
    }
}

const names = [_][]const u8{ ":path", "accept", "authorization", "content-type", "cookie", "x", "x-custom-name", ":status" };

test "random fields round trip, in lowercase and in any bytes" {
    var prng = std.Random.DefaultPrng.init(0x9204);
    const random = prng.random();
    for (0..4000) |_| {
        var text: [200]u8 = undefined;
        const value = text[0..random.uintAtMost(usize, text.len)];
        for (value) |*octet| octet.* = if (random.boolean()) random.intRangeAtMost(u8, ' ', '~') else random.int(u8);
        const field: Field = .{
            .name = names[random.uintLessThan(usize, names.len)],
            .value = if (random.uintLessThan(u8, 8) == 0) "" else value,
            .never_index = random.uintLessThan(u8, 8) == 0,
        };
        var line: [512]u8 = undefined;
        const len = qpack.encodeField(field, &line);
        try testing.expect(len <= qpack.encodedLenMax(field));
        var scratch: [512]u8 = undefined;
        const decoded = try qpack.decodeField(line[0..len], &scratch, 64);
        try testing.expectEqual(len, decoded.len);
        try testing.expectEqualStrings(field.name, decoded.field.name);
        try testing.expectEqualStrings(field.value, decoded.field.value);
        if (field.never_index or std.mem.eql(u8, field.name, "authorization")) try testing.expect(decoded.field.never_index);
    }
}

test "random input never reads or writes out of bounds" {
    var prng = std.Random.DefaultPrng.init(0x5146);
    const random = prng.random();
    for (0..50_000) |_| {
        var in: [48]u8 = undefined;
        random.bytes(&in);
        // Short strings make whole lines likely.
        for (in[1..8]) |*octet| octet.* &= 0x8f;
        const bytes = in[0..random.uintAtMost(usize, in.len)];
        var scratch: [32]u8 = undefined;
        if (qpack.decodeField(bytes, &scratch, 16)) |decoded| {
            try testing.expect(decoded.len <= bytes.len);
            // Static text may be longer than the caller's limits.
            try testing.expect(decoded.field.name.len <= 64 and decoded.field.value.len <= 64);
        } else |_| {}
    }
}
