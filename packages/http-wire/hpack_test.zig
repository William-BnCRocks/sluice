const std = @import("std");
const hpack = @import("hpack.zig");
const prefix_coding = @import("prefix_coding.zig");
const testing = std.testing;
const Decoder = hpack.Decoder;
const Encoder = hpack.Encoder;
const Field = hpack.Field;

const Storage = hpack.TableStorage.Fixed(4096);

fn expectBlock(decoder: *Decoder, block: []const u8, expected: []const Field) !void {
    var scratch: [4096]u8 = undefined;
    var rest = block;
    for (expected) |field| {
        const actual = (try decoder.next(&rest, &scratch)) orelse return error.TestExpectedEqual;
        try testing.expectEqualStrings(field.name, actual.name);
        try testing.expectEqualStrings(field.value, actual.value);
        try testing.expectEqual(field.never_index, actual.never_index);
    }
    try testing.expectEqual(null, try decoder.next(&rest, &scratch));
    try decoder.finishBlock();
}

fn expectTable(table: *const hpack.DynamicTable, size: u32, expected: []const Field) !void {
    try testing.expectEqual(size, table.size);
    try testing.expectEqual(expected.len, table.count);
    for (expected, 0..) |field, index| {
        try testing.expectEqualStrings(field.name, table.get(index).?.name);
        try testing.expectEqualStrings(field.value, table.get(index).?.value);
    }
    try testing.expectEqual(null, table.get(expected.len));
}

fn repeat(comptime byte: u8, comptime count: usize) [count]u8 {
    return @splat(byte);
}

fn fromHex(comptime hex: []const u8) *const [hex.len / 2]u8 {
    return comptime blk: {
        @setEvalBranchQuota(10_000);
        var out: [hex.len / 2]u8 = undefined;
        _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
        const result = out;
        break :blk &result;
    };
}

test "RFC 7541 Appendix C.2: field representations" {
    const cases = [_]struct { []const u8, Field, u32 }{
        .{ fromHex("400a637573746f6d2d6b65790d637573746f6d2d686561646572"), .{ .name = "custom-key", .value = "custom-header" }, 55 },
        .{ fromHex("040c2f73616d706c652f70617468"), .{ .name = ":path", .value = "/sample/path" }, 0 },
        .{ fromHex("100870617373776f726406736563726574"), .{ .name = "password", .value = "secret", .never_index = true }, 0 },
        .{ fromHex("82"), .{ .name = ":method", .value = "GET" }, 0 },
    };
    for (cases) |case| {
        var storage: Storage = .{};
        var decoder: Decoder = .init(storage.storage(), .{});
        try expectBlock(&decoder, case[0], &.{case[1]});
        try testing.expectEqual(case[2], decoder.table.size);
    }
}

const requests = [_][]const Field{
    &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":authority", .value = "www.example.com" },
    },
    &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":authority", .value = "www.example.com" },
        .{ .name = "cache-control", .value = "no-cache" },
    },
    &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/index.html" },
        .{ .name = ":authority", .value = "www.example.com" },
        .{ .name = "custom-key", .value = "custom-value" },
    },
};
const request_sizes = [_]u32{ 57, 110, 164 };
const request_tables = [_][]const Field{
    &.{requests[0][3]},
    &.{ requests[1][4], requests[0][3] },
    &.{ requests[2][4], requests[1][4], requests[0][3] },
};

test "RFC 7541 Appendix C.3 and C.4: requests without and with Huffman coding" {
    const plain = [_][]const u8{
        fromHex("828684410f7777772e6578616d706c652e636f6d"),
        fromHex("828684be58086e6f2d6361636865"),
        fromHex("828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c7565"),
    };
    const coded = [_][]const u8{
        fromHex("828684418cf1e3c2e5f23a6ba0ab90f4ff"),
        fromHex("828684be5886a8eb10649cbf"),
        fromHex("828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf"),
    };
    for ([_][]const []const u8{ &plain, &coded }) |blocks| {
        var storage: Storage = .{};
        var decoder: Decoder = .init(storage.storage(), .{});
        for (blocks, requests, request_sizes, request_tables) |block, fields, size, table| {
            try expectBlock(&decoder, block, fields);
            try expectTable(&decoder.table, size, table);
        }
    }
    // The encoder makes the choices of Appendix C.4, so its output is the same.
    var storage: Storage = .{};
    var encoder: Encoder = .init(storage.storage(), 4096);
    for (coded, requests, request_sizes, request_tables) |block, fields, size, table| {
        var out: [256]u8 = undefined;
        try testing.expectEqualSlices(u8, block, try encodeBlock(&encoder, fields, &out));
        try expectTable(&encoder.table, size, table);
    }
}

const responses = [_][]const Field{
    &.{
        .{ .name = ":status", .value = "302" },
        .{ .name = "cache-control", .value = "private" },
        .{ .name = "date", .value = "Mon, 21 Oct 2013 20:13:21 GMT" },
        .{ .name = "location", .value = "https://www.example.com" },
    },
    &.{
        .{ .name = ":status", .value = "307" },
        .{ .name = "cache-control", .value = "private" },
        .{ .name = "date", .value = "Mon, 21 Oct 2013 20:13:21 GMT" },
        .{ .name = "location", .value = "https://www.example.com" },
    },
    &.{
        .{ .name = ":status", .value = "200" },
        .{ .name = "cache-control", .value = "private" },
        .{ .name = "date", .value = "Mon, 21 Oct 2013 20:13:22 GMT" },
        .{ .name = "location", .value = "https://www.example.com" },
        .{ .name = "content-encoding", .value = "gzip" },
        .{ .name = "set-cookie", .value = "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1" },
    },
};

test "RFC 7541 Appendix C.5 and C.6: responses that evict from a 256-octet table" {
    const plain = [_][]const u8{
        fromHex("4803333032580770726976617465611d4d6f6e2c203231204f637420323031332032303a31333a323120474d546e1768747470733a2f2f7777772e6578616d706c652e636f6d"),
        fromHex("4803333037c1c0bf"),
        fromHex("88c1611d4d6f6e2c203231204f637420323031332032303a31333a323220474d54c05a04677a69707738666f6f3d4153444a4b48514b425a584f5157454f50495541585157454f49553b206d61782d6167653d333630303b2076657273696f6e3d31"),
    };
    const coded = [_][]const u8{
        fromHex("488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff6e919d29ad171863c78f0b97c8e9ae82ae43d3"),
        fromHex("4883640effc1c0bf"),
        fromHex("88c16196d07abe941054d444a8200595040b8166e084a62d1bffc05a839bd9ab77ad94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007"),
    };
    const sizes = [_]u32{ 222, 222, 215 };
    const first, const second, const third = responses;
    const tables = [_][]const Field{
        &.{ first[3], first[2], first[1], first[0] },
        &.{ second[0], first[3], first[2], first[1] },
        &.{ third[5], third[4], third[2] },
    };
    for ([_][]const []const u8{ &plain, &coded }) |blocks| {
        var storage: Storage = .{};
        var decoder: Decoder = .init(storage.storage(), .{});
        // The examples fix the capacity out of band.
        decoder.table.setCapacity(256);
        for (blocks, responses, sizes, tables) |block, fields, size, table| {
            try expectBlock(&decoder, block, fields);
            try expectTable(&decoder.table, size, table);
        }
    }
}

fn encodeBlock(encoder: *Encoder, fields: []const Field, out: []u8) ![]u8 {
    var len = try encoder.beginBlock(out);
    for (fields) |field| len += try encoder.encodeField(field, out[len..]);
    return out[0..len];
}

fn expectDecodeError(expected: hpack.DecodeError, options: Decoder.Options, block: []const u8) !void {
    var storage: Storage = .{};
    var decoder: Decoder = .init(storage.storage(), options);
    var scratch: [64]u8 = undefined;
    var rest = block;
    while (true) {
        const field = decoder.next(&rest, &scratch) catch |err| {
            try testing.expectEqual(expected, err);
            break;
        };
        try testing.expect(field != null);
    }
    // The table is lost, so nothing more may be decoded.
    if (expected == error.Truncated) return;
    rest = &.{0x82};
    try testing.expectError(error.DecoderFailed, decoder.next(&rest, &scratch));
    try testing.expectError(error.DecoderFailed, decoder.finishBlock());
}

test "invalid blocks are refused for good" {
    try expectDecodeError(error.InvalidIndex, .{}, &.{0x80});
    try expectDecodeError(error.InvalidIndex, .{}, &.{0xbe}); // 62, with an empty table
    try expectDecodeError(error.InvalidIndex, .{}, &.{ 0x7e, 0x01, 'a' });
    try expectDecodeError(error.InvalidIndex, .{}, &.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0x0e });
    try expectDecodeError(error.InvalidInteger, .{}, &.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f });
    try expectDecodeError(error.InvalidHuffman, .{}, &.{ 0x00, 0x81, 0xff, 0x00 });
    try expectDecodeError(error.InvalidTableSize, .{}, &.{ 0x82, 0x20 }); // not at the start
    try expectDecodeError(error.InvalidTableSize, .{}, &.{ 0x3f, 0xe2, 0x1f }); // 4097
    try expectDecodeError(error.FieldTooLarge, .{ .field_bytes_max = 3 }, "\x00\x01a\x04");
    try expectDecodeError(error.FieldTooLarge, .{}, "\x00\x01a\xc0" ++ repeat(0, 64));
    try expectDecodeError(error.Truncated, .{}, &.{ 0x82, 0x00 });
}

test "the decoded list is bounded however small its encoding is" {
    // Four references to a 38-octet entry.
    const block = "\x40\x01a\x05bbbbb" ++ repeat(0xbe, 4);
    const entry = 38;
    var storage: Storage = .{};
    var decoder: Decoder = .init(storage.storage(), .{ .list_size_max = 5 * entry, .field_count_max = 5 });
    const field: Field = .{ .name = "a", .value = "bbbbb" };
    // The budget is per block.
    for (0..3) |_| try expectBlock(&decoder, block, &@as([5]Field, @splat(field)));
    try expectDecodeError(error.HeaderListTooLarge, .{ .list_size_max = 5 * entry - 1 }, block);
    try expectDecodeError(error.HeaderListTooLarge, .{ .field_count_max = 4 }, block);
}

test "a block may arrive in pieces cut anywhere" {
    const block = fromHex("828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf");
    for (0..block.len + 1) |cut| {
        var storage: Storage = .{};
        var decoder: Decoder = .init(storage.storage(), .{});
        decoder.table.insert(":authority", "www.example.com");
        decoder.table.insert("cache-control", "no-cache");
        var scratch: [64]u8 = undefined;
        var rest: []const u8 = block[0..cut];
        var count: usize = 0;
        while (decoder.next(&rest, &scratch) catch |err| switch (err) {
            error.Truncated => null,
            else => return err,
        }) |_| count += 1;
        // Continue from the start of the unfinished field.
        rest = block[cut - rest.len ..];
        while (try decoder.next(&rest, &scratch)) |field| : (count += 1) {
            try testing.expectEqualStrings(requests[2][count].value, field.value);
        }
        try decoder.finishBlock();
        try testing.expectEqual(5, count);
        try testing.expectEqual(3, decoder.table.count);
    }
}

test "a lowered limit must be announced before the next field" {
    var storage: Storage = .{};
    var scratch: [64]u8 = undefined;
    for ([_]struct { []const u8, bool }{
        .{ &.{ 0x3f, 0x45, 0x82 }, true }, // 100
        .{ &.{ 0x20, 0x3f, 0x89, 0x01, 0x82 }, true }, // 0, then 168
        .{ &.{0x82}, false },
        .{ &.{}, false },
        .{ &.{ 0x3f, 0x46, 0x82 }, false }, // 101
        .{ &.{ 0x20, 0x3f, 0xaa, 0x01, 0x82 }, false }, // 0, then 201
    }) |case| {
        var decoder: Decoder = .init(storage.storage(), .{});
        decoder.table.insert("a", "b");
        // Only the smallest value binds the first update.
        decoder.setCapacityLimit(100);
        decoder.setCapacityLimit(200);
        try testing.expectEqual(100, decoder.table.capacity);
        var rest = case[0];
        const result = result: while (true) {
            const field = decoder.next(&rest, &scratch) catch |err| break :result err;
            if (field == null) break decoder.finishBlock();
        };
        if (case[1]) try result else try testing.expectError(error.InvalidTableSize, result);
    }
    // The field before the missing update must not reach the caller.
    var late: Decoder = .init(storage.storage(), .{});
    late.setCapacityLimit(100);
    var block: []const u8 = &.{ 0x82, 0x3f, 0x45 };
    try testing.expectError(error.InvalidTableSize, late.next(&block, &scratch));
    // A raised limit obliges the peer to nothing.
    var decoder: Decoder = .init(storage.storage(), .{});
    decoder.setCapacityLimit(4096);
    try expectBlock(&decoder, &.{0x82}, &.{requests[0][0]});
}

test "the encoder announces the lowest and the final capacity" {
    var storage: Storage = .{};
    var encoder: Encoder = .init(storage.storage(), 4096);
    var out: [64]u8 = undefined;
    try testing.expectEqual(0, try encoder.beginBlock(&out));
    encoder.setPeerLimit(100);
    encoder.setPeerLimit(0);
    encoder.setPeerLimit(100);
    try testing.expectEqualSlices(u8, &.{ 0x20, 0x3f, 0x45 }, out[0..try encoder.beginBlock(&out)]);
    try testing.expectEqual(0, try encoder.beginBlock(&out));
    encoder.setPeerLimit(65536);
    try testing.expectEqualSlices(u8, &.{ 0x3f, 0xe1, 0x1f }, out[0..try encoder.beginBlock(&out)]);
    encoder.setPeerLimit(5000); // still 4096
    try testing.expectEqual(0, try encoder.beginBlock(&out));

    // Smaller than the default from the start.
    encoder = .init(storage.storage(), 0);
    try testing.expectEqualSlices(u8, &.{0x20}, out[0..try encoder.beginBlock(&out)]);
    encoder.setPeerLimit(100);
    try testing.expectError(error.NoSpaceLeft, encodeOwed(&encoder, out[0..Encoder.block_prefix_max]));
}

fn encodeOwed(encoder: *Encoder, out: []u8) !void {
    // Capacity zero: nothing is owed for a limit that changes nothing.
    try testing.expectEqual(0, try encoder.beginBlock(out));
    encoder.capacity_max = 64;
    encoder.setPeerLimit(64);
    _ = try encoder.beginBlock(out[0 .. out.len - 1]);
}

test "secrets are never indexed, even when the table already holds them" {
    var storage: Storage = .{};
    var encoder: Encoder = .init(storage.storage(), 4096);
    var out: [128]u8 = undefined;
    encoder.table.insert("x-token", "secret");
    encoder.table.insert("authorization", "a");
    const cases = [_]struct { Field, u8 }{
        .{ .{ .name = "authorization", .value = "a" }, 0x1f }, // static name 23
        .{ .{ .name = "proxy-authorization", .value = "a" }, 0x1f },
        .{ .{ .name = "cookie", .value = "a=0123456789012345" }, 0x1f },
        .{ .{ .name = "x-token", .value = "secret", .never_index = true }, 0x1f },
        .{ .{ .name = ":method", .value = "GET", .never_index = true }, 0x12 },
        .{ .{ .name = "x-other", .value = "secret", .never_index = true }, 0x10 },
    };
    for (cases) |case| {
        const count = encoder.table.count;
        const len = try encoder.encodeField(case[0], &out);
        try testing.expectEqual(case[1], out[0]);
        try testing.expect(len > 1);
        try testing.expectEqual(count, encoder.table.count);
    }
    try testing.expectEqual(.insert, hpack.chooseIndexing(.{ .name = "cookie", .value = "a=012345678901234567" }, 4096));
    try testing.expectEqual(.without, hpack.chooseIndexing(.{ .name = ":path", .value = "/" }, 4096));
    try testing.expectEqual(.insert, hpack.chooseIndexing(.{ .name = "a", .value = &repeat('b', 42) }, 100));
    try testing.expectEqual(.without, hpack.chooseIndexing(.{ .name = "a", .value = &repeat('b', 43) }, 100));
}

test "without room nothing is written and the table is unchanged" {
    var storage: Storage = .{};
    var encoder: Encoder = .init(storage.storage(), 4096);
    var out: [64]u8 = undefined;
    const field: Field = .{ .name = "custom-key", .value = "custom-value" };
    const needed = Encoder.encodedLenMax(field);
    try testing.expectError(error.NoSpaceLeft, encoder.encodeField(field, out[0 .. needed - 1]));
    try testing.expectEqual(0, encoder.table.count);
    try testing.expect(try encoder.encodeField(field, out[0..needed]) <= needed);
    try testing.expectEqual(1, encoder.table.count);
}

test "a name taken from an entry that the insertion evicts survives" {
    var storage: Storage = .{};
    var decoder: Decoder = .init(storage.storage(), .{});
    decoder.table.setCapacity(64);
    const name = &repeat('x', 20);
    decoder.table.insert(name, "first");
    // Literal with indexing, name 62, value "second".
    try expectBlock(&decoder, "\x7e\x06second", &.{.{ .name = name, .value = "second" }});
    try expectTable(&decoder.table, 58, &.{.{ .name = name, .value = "second" }});
    // An entry larger than the table empties it and is still delivered.
    try expectBlock(&decoder, "\x7e\x14" ++ repeat('y', 20), &.{.{ .name = name, .value = &repeat('y', 20) }});
    try expectTable(&decoder.table, 0, &.{});
}

test "a name survives when the insertion moves the table's text over it" {
    var storage: Storage = .{};
    var decoder: Decoder = .init(storage.storage(), .{});
    // The named entry ends up alone in the middle of the text buffer, with too
    // little room behind it.
    decoder.table.insert("filler", &repeat('a', 3994));
    decoder.table.insert("borrowed", "");
    decoder.table.insert("filler", &repeat('b', 3994));
    const value = &repeat('v', 4050);
    const field: Field = .{ .name = "borrowed", .value = value };

    var block: [4096]u8 = undefined;
    block[0] = 0x7f; // literal with indexing, name 63
    block[1] = 0x00;
    var len: usize = 2;
    len += prefix_coding.encodeInt(u32, 7, 0, value.len, block[len..]);
    @memcpy(block[len..][0..value.len], value);
    len += value.len;
    try expectBlock(&decoder, block[0..len], &.{field});
    try expectTable(&decoder.table, 4090, &.{field});
}

test "the table matches a plain model while its text wraps and its size changes" {
    var storage: hpack.TableStorage.Fixed(300) = .{};
    var table: hpack.DynamicTable = .init(storage.storage(), 300);
    var prng = std.Random.DefaultPrng.init(232);
    const random = prng.random();
    // Newest first.
    var model: [16]struct { [80]u8, usize, usize } = undefined;
    var count: usize = 0;
    for (0..20_000) |_| {
        if (random.uintLessThan(u8, 50) == 0) {
            table.setCapacity(random.uintAtMost(u32, 300));
        } else {
            var text: [80]u8 = undefined;
            for (&text) |*byte| byte.* = random.int(u8);
            const name_len = random.uintAtMost(usize, 40);
            const value_len = random.uintAtMost(usize, 40);
            table.insert(text[0..name_len], text[name_len..][0..value_len]);
            if (name_len + value_len + 32 <= table.capacity) {
                count = @min(count + 1, model.len);
                std.mem.copyBackwards(@TypeOf(model[0]), model[1..count], model[0 .. count - 1]);
                model[0] = .{ text, name_len, value_len };
            } else count = 0;
        }
        var size: usize = 0;
        for (model[0..count], 0..) |entry, index| {
            size += entry[1] + entry[2] + 32;
            if (size > table.capacity) {
                size -= entry[1] + entry[2] + 32;
                count = index;
                break;
            }
            const field = table.get(index) orelse return error.TestExpectedEqual;
            try testing.expectEqualSlices(u8, entry[0][0..entry[1]], field.name);
            try testing.expectEqualSlices(u8, entry[0][entry[1]..][0..entry[2]], field.value);
        }
        try testing.expectEqual(count, table.count);
        try testing.expectEqual(size, table.size);
    }
}

const RandomFields = struct {
    text: [2048]u8 = undefined,
    fields: [12]Field = undefined,

    /// Draws from few names and values so that every kind of table hit occurs.
    fn draw(set: *RandomFields, random: std.Random) []const Field {
        const names = [_][]const u8{ ":method", ":path", ":status", "cookie", "authorization", "x-a", "x-b", "content-type", "x-long-name-to-code" };
        const count = random.uintAtMost(usize, set.fields.len);
        var used: usize = 0;
        for (set.fields[0..count]) |*field| {
            const value = switch (random.uintLessThan(u8, 4)) {
                0 => "GET",
                1 => "/index.html",
                2 => value: {
                    const len = random.uintAtMost(usize, 3);
                    for (set.text[used..][0..len]) |*byte| byte.* = 'a' + random.uintLessThan(u8, 3);
                    break :value set.text[used..][0..len];
                },
                else => value: {
                    const len = random.uintAtMost(usize, 150);
                    random.bytes(set.text[used..][0..len]);
                    break :value set.text[used..][0..len];
                },
            };
            used += value.len;
            field.* = .{
                .name = names[random.uintLessThan(usize, names.len)],
                .value = value,
                .never_index = random.uintLessThan(u8, 10) == 0,
            };
        }
        return set.fields[0..count];
    }
};

test "random blocks round trip and leave both tables equal" {
    var prng = std.Random.DefaultPrng.init(0x4850);
    const random = prng.random();
    var set: RandomFields = .{};
    for (0..200) |_| {
        var encoder_storage: Storage = .{};
        var decoder_storage: Storage = .{};
        var encoder: Encoder = .init(encoder_storage.storage(), random.uintAtMost(u32, 4096));
        var decoder: Decoder = .init(decoder_storage.storage(), .{});
        for (0..40) |_| {
            for (0..random.uintLessThan(u8, 3)) |_| {
                const limit = random.uintAtMost(u32, if (random.boolean()) 200 else 4096);
                encoder.setPeerLimit(limit);
                decoder.setCapacityLimit(limit);
            }
            const fields = set.draw(random);
            var out: [4096]u8 = undefined;
            const block = try encodeBlock(&encoder, fields, &out);
            var scratch: [512]u8 = undefined;
            var rest: []const u8 = block;
            for (fields) |field| {
                const actual = (try decoder.next(&rest, &scratch)).?;
                try testing.expectEqualStrings(field.name, actual.name);
                try testing.expectEqualSlices(u8, field.value, actual.value);
                try testing.expectEqual(hpack.chooseIndexing(field, encoder.table.capacity) == .never, actual.never_index);
            }
            try testing.expectEqual(null, try decoder.next(&rest, &scratch));
            try decoder.finishBlock();
            try testing.expectEqual(encoder.table.size, decoder.table.size);
            try testing.expectEqual(encoder.table.count, decoder.table.count);
        }
    }
}

test "mutated and random blocks never break the decoder's bounds" {
    var prng = std.Random.DefaultPrng.init(0x6d75);
    const random = prng.random();
    var set: RandomFields = .{};
    var failures: usize = 0;
    var encoder_storage: Storage = .{};
    var decoder_storage: Storage = .{};
    for (0..4000) |_| {
        var encoder: Encoder = .init(encoder_storage.storage(), 4096);
        var decoder: Decoder = .init(decoder_storage.storage(), .{ .list_size_max = 1500, .field_count_max = 20 });
        blocks: for (0..6) |_| {
            var out: [4096]u8 = undefined;
            var block = try encodeBlock(&encoder, set.draw(random), &out);
            for (0..random.uintLessThan(u8, 4)) |_| if (block.len > 0) {
                block[random.uintLessThan(usize, block.len)] = random.int(u8);
            };
            var scratch: [256]u8 = undefined;
            var rest: []const u8 = block[0 .. block.len - random.uintAtMost(usize, block.len) % 3];
            var size: usize = 0;
            while (decoder.next(&rest, &scratch) catch {
                failures += 1;
                break :blocks;
            }) |field| {
                size += field.size();
                std.mem.doNotOptimizeAway(std.hash.Wyhash.hash(0, field.name) +% std.hash.Wyhash.hash(0, field.value));
            }
            try testing.expect(size <= 1500);
            try testing.expect(decoder.table.size <= 4096);
            decoder.finishBlock() catch break;
        }
    }
    try testing.expect(failures > 1000);
}
