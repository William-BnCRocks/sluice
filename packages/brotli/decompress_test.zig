//! Decoder tests: reference vectors, damaged streams, limits and streaming.
//!
//! `testdata` holds small files of google/brotli v1.2.0 `tests/testdata`
//! (MIT, see `licenses/brotli/LICENSE`) and output of its encoder.

const std = @import("std");
const brotli = @import("root.zig");

const testing = std.testing;
const Io = std.Io;
const Reader = Io.Reader;
const Decompress = brotli.Decompress;
const crc32 = std.hash.Crc32.hash;

/// Name, decoded length and CRC-32 of the output of the reference decoder.
const vectors = [_]struct { []const u8, usize, u32 }{
    .{ "10x10y", 20, 0xafd8538b },
    .{ "64x", 64, 0xf22aab7b },
    .{ "alice29-w10", 152089, 0x66007dba },
    .{ "alice29", 152089, 0x66007dba },
    .{ "backward65536", 65792, 0xdc79acdc },
    .{ "cp1251-utf16le", 1554, 0x0eb499f7 },
    .{ "cp852-utf8", 706, 0xb2b979c9 },
    .{ "empty-00", 0, 0x00000000 },
    .{ "empty-01", 0, 0x00000000 },
    .{ "empty-02", 0, 0x00000000 },
    .{ "empty-07", 0, 0x00000000 },
    .{ "empty-15", 0, 0x00000000 },
    .{ "empty-16", 0, 0x00000000 },
    .{ "flush", 97, 0x6e7bfcf5 },
    .{ "monkey", 843, 0x299d10ec },
    .{ "quickfox", 43, 0x414fa339 },
    .{ "quickfox_repeated", 176128, 0x9ab18ce5 },
    .{ "ring-1024", 1024, 0xbf7a35cd },
    .{ "ring-blocks", 2048, 0xb5506fab },
    .{ "ukkonooa", 119, 0x4447121f },
    .{ "x-00", 1, 0xb7b2364b },
    .{ "x-01", 1, 0xb7b2364b },
    .{ "x-02", 1, 0xb7b2364b },
    .{ "x-03", 1, 0xb7b2364b },
    .{ "xyzzy", 5, 0x7d192963 },
    .{ "zeros", 262144, 0xe20eea22 },
    .{ "zerosukkanooa", 262263, 0xb83273c7 },
};

inline fn vector(comptime name: []const u8) []const u8 {
    return @embedFile("testdata/" ++ name ++ ".br");
}

/// Delivers `data` in reads of at most `step` bytes, then fails if `then_fail`.
const Pieces = struct {
    reader: Reader,
    data: []const u8,
    step: usize,
    then_fail: bool = false,

    fn init(buffer: []u8, data: []const u8, step: usize) Pieces {
        return .{
            .reader = .{ .vtable = &.{ .stream = stream }, .buffer = buffer, .seek = 0, .end = 0 },
            .data = data,
            .step = step,
        };
    }

    fn stream(r: *Reader, w: *Io.Writer, limit: Io.Limit) Reader.StreamError!usize {
        const self: *Pieces = @alignCast(@fieldParentPtr("reader", r));
        if (self.data.len == 0) return if (self.then_fail) error.ReadFailed else error.EndOfStream;
        const n = try w.write(self.data[0..limit.minInt(@min(self.step, self.data.len))]);
        self.data = self.data[n..];
        return n;
    }
};

fn expectFailure(expected: brotli.Error, compressed: []const u8, options: brotli.Options) !void {
    const out = brotli.decompressAlloc(testing.allocator, compressed, options) catch |err| return testing.expectEqual(expected, err);
    defer testing.allocator.free(out);
    std.debug.print("expected {t}, decoded {d} bytes\n", .{ expected, out.len });
    return error.TestUnexpectedResult;
}

/// Builds streams bit by bit, lowest bit first.
const Bits = struct {
    buf: [256]u8 = @splat(0),
    len: usize = 0,

    fn add(self: *Bits, value: u64, count: usize) void {
        for (0..count) |i| {
            self.buf[self.len / 8] |= @as(u8, @truncate((value >> @intCast(i)) & 1)) << @intCast(self.len % 8);
            self.len += 1;
        }
    }

    fn alignToByte(self: *Bits) void {
        self.len = std.mem.alignForward(usize, self.len, 8);
    }

    fn addBytes(self: *Bits, text: []const u8) void {
        for (text) |byte| self.add(byte, 8);
    }

    fn bytes(self: *const Bits) []const u8 {
        return self.buf[0 .. (self.len + 7) / 8];
    }

    /// A meta-block header for `len` bytes, not the last one.
    fn storedHeader(self: *Bits, len: u16) void {
        self.add(0, 1); // not last
        self.add(0, 2); // four nibbles
        self.add(len - 1, 16);
        self.add(1, 1); // stored
        self.alignToByte();
    }

    /// The rest of a compressed meta-block whose codes each have one symbol
    /// and so take no bits: `command`, then `distance`.
    fn singleSymbolCodes(self: *Bits, literal: u8, command: u10, distance: u6) void {
        self.add(0, 3); // one block type of each kind
        self.add(0, 6); // no postfix bits or direct distances
        self.add(0, 2); // context mode
        self.add(0, 2); // one literal and one distance code
        self.add(1 | 0 << 2, 4);
        self.add(literal, 8);
        self.add(1 | 0 << 2, 4);
        self.add(command, 10);
        self.add(1 | 0 << 2, 4);
        self.add(distance, 6);
    }
};

test "decodes reference vectors whole and in pieces" {
    inline for (vectors) |entry| {
        const name, const len, const crc = entry;
        errdefer std.debug.print("vector {s}\n", .{name});
        const out = try brotli.decompressAlloc(testing.allocator, vector(name), .{});
        defer testing.allocator.free(out);
        try testing.expectEqual(len, out.len);
        try testing.expectEqual(crc, crc32(out));

        const storage = try testing.allocator.alloc(u8, len + 1);
        defer testing.allocator.free(storage);
        for ([_][2]usize{ .{ 1, 1 }, .{ 7, 3 }, .{ 63, 63 }, .{ 100, 41 }, .{ 2048, 1500 }, .{ 4096, 4096 } }) |shape| {
            var input_buffer: [4096]u8 = undefined;
            var input: Pieces = .init(input_buffer[0..shape[0]], vector(name), shape[1]);
            var decompress: Decompress = .init(&input.reader, testing.allocator, &.{}, .{});
            defer decompress.deinit();
            // Uneven reads stop the decoder inside copies and dictionary words.
            var filled: usize = 0;
            while (true) {
                const n = try decompress.reader.readSliceShort(storage[filled..][0..@min(storage.len - filled, 1 + filled % 701)]);
                if (n == 0) break;
                filled += n;
            }
            try testing.expectEqualSlices(u8, out, storage[0..filled]);
            try testing.expectEqual(vector(name).len, decompress.consumed);
            try testing.expectEqual(len, decompress.produced);
        }
    }
}

test "reader supports peeking, discarding and its own buffer" {
    var input: Reader = .fixed(vector("quickfox"));
    var buffer: [16]u8 = undefined;
    var decompress: Decompress = .init(&input, testing.allocator, &buffer, .{});
    defer decompress.deinit();
    const r = &decompress.reader;
    try testing.expectEqualStrings("The quick", try r.peek(9));
    try r.discardAll(10);
    try testing.expectEqualStrings("brown", try r.take(5));
    try testing.expectEqual(28, try r.discardRemaining());
    try testing.expectError(error.EndOfStream, r.takeByte());
    try testing.expectEqual(null, decompress.err);
}

test "every truncation is reported as such" {
    inline for (.{ "monkey", "cp852-utf8", "ukkonooa", "quickfox", "zerosukkanooa", "x-03", "empty-16", "flush", "ring-1024", "ring-blocks" }) |name| {
        const stream = vector(name);
        for (0..stream.len) |len| {
            errdefer std.debug.print("{s} cut to {d}\n", .{ name, len });
            try expectFailure(error.Truncated, stream[0..len], .{});
            var input_buffer: [64]u8 = undefined;
            var input: Pieces = .init(&input_buffer, stream[0..len], 5);
            var decompress: Decompress = .init(&input.reader, testing.allocator, &.{}, .{});
            defer decompress.deinit();
            try testing.expectError(error.ReadFailed, decompress.reader.discardRemaining());
            try testing.expectEqual(error.Truncated, decompress.err.?);
        }
    }
}

/// Decodes `stream` with each bit flipped in turn and digests the outcomes.
fn flipDigest(comptime name: []const u8) !u32 {
    var stream = vector(name)[0..comptime vector(name).len].*;
    var digest: std.hash.Crc32 = .init();
    for (0..stream.len * 8) |bit| {
        stream[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
        defer stream[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
        const out = brotli.decompressAlloc(testing.allocator, &stream, .{ .max_expansion = 0, .max_output_bytes = 32 << 20 }) catch |err| {
            digest.update(if (err == error.TrailingData) "t" else "x");
            continue;
        };
        defer testing.allocator.free(out);
        digest.update("o");
        digest.update(out);
    }
    return digest.final();
}

test "bit flips have the same outcome as in the reference decoder" {
    try testing.expectEqual(0x204882df, try flipDigest("monkey"));
    try testing.expectEqual(0x94022306, try flipDigest("cp852-utf8"));
    try testing.expectEqual(0x6422285c, try flipDigest("ukkonooa"));
    try testing.expectEqual(0x9a8c7694, try flipDigest("x-03"));
}

test "simple prefix codes need different symbols of the alphabet" {
    for ([_]struct { u32, u32, ?u8 }{
        .{ 'A', 'B', 'A' },
        .{ 'B', 'A', 'A' },
        .{ 'A', 'A', null },
    }) |case| {
        var bits: Bits = .{};
        bits.add(0, 1); // 16-bit window
        bits.add(0b01, 2); // last, not empty
        bits.add(0, 2 + 16); // one byte
        bits.add(0, 3); // one block type of each kind
        bits.add(0, 2 + 4); // distance parameters
        bits.add(0, 2 + 1 + 1); // context mode, one code for literals and distances
        bits.add(1 | 1 << 2, 4); // literals: two symbols
        bits.add(case[0], 8);
        bits.add(case[1], 8);
        bits.add(1, 4); // commands: only "insert 1"
        bits.add(8, 10);
        bits.add(1, 4); // distances: only 0
        bits.add(0, 6);
        bits.add(0, 1); // the first literal
        bits.alignToByte();
        if (case[2]) |byte| {
            const out = try brotli.decompressAlloc(testing.allocator, bits.bytes(), .{});
            defer testing.allocator.free(out);
            try testing.expectEqualStrings(&.{byte}, out);
        } else try expectFailure(error.Corrupt, bits.bytes(), .{});
    }
}

test "output limit is exact and applies before allocation" {
    const out = try brotli.decompressAlloc(testing.allocator, vector("zeros"), .{ .max_output_bytes = 262144 });
    testing.allocator.free(out);
    try expectFailure(error.OutputLimitExceeded, vector("zeros"), .{ .max_output_bytes = 262143 });
    try expectFailure(error.OutputLimitExceeded, vector("alice29"), .{ .max_output_bytes = 152088 });
    try expectFailure(error.OutputLimitExceeded, vector("x-00"), .{ .max_output_bytes = 0 });
    const empty = try brotli.decompressAlloc(testing.allocator, vector("empty-00"), .{ .max_output_bytes = 0 });
    testing.allocator.free(empty);

    // A header that declares 16 MiB costs nothing when that is over the limit.
    var bits: Bits = .{};
    bits.add(0b1111, 4); // 24-bit window
    bits.add(0, 1);
    bits.add(2, 2);
    bits.add(0xffffff, 24);
    bits.add(1, 1);
    bits.alignToByte();
    var input: Reader = .fixed(bits.bytes());
    var buffer: [1]u8 = undefined;
    var decompress: Decompress = .init(&input, testing.failing_allocator, &buffer, .{ .max_output_bytes = 1 << 20 });
    defer decompress.deinit();
    try testing.expectError(error.ReadFailed, decompress.reader.takeByte());
    try testing.expectEqual(error.OutputLimitExceeded, decompress.err.?);
}

test "expansion limit is exact" {
    // 10 bytes become 64, a ratio of 6.4.
    const stream = [_]u8{ 0xe2, 0x07, 0x00, 0x00, 0x44, 0x50, 0xa0, 0x14, 0x80, 0x03 };
    try expectFailure(error.ExpansionLimitExceeded, &stream, .{ .expansion_floor_bytes = 0, .max_expansion = 6 });
    const out = try brotli.decompressAlloc(testing.allocator, &stream, .{ .expansion_floor_bytes = 0, .max_expansion = 7 });
    defer testing.allocator.free(out);
    try testing.expectEqual(64, out.len);
}

test "expansion limit covers stored meta-blocks" {
    // A compressed meta-block with 64 bytes, then `B` in a stored one.
    const bomb = [_]u8{ 0xf0, 0x03, 0x00, 0x00, 0x44, 0x50, 0x88, 0x10, 0x00, 0x00, 0x00, 0x02, 0x42, 0x03 };
    const decoded: [65]u8 = @as([64]u8, @splat('A')) ++ "B".*;
    // 14 bytes become 65, a ratio of 4.6. The input used at byte 65 is 13 bytes,
    // which a ratio of 5 just covers.
    for ([_]struct { u64, u32, bool }{
        .{ 65, 1, true },
        .{ 64, 1, false },
        .{ 64, 4, false },
        .{ 64, 5, true },
    }) |case| {
        const options: brotli.Options = .{ .expansion_floor_bytes = case[0], .max_expansion = case[1] };
        if (case[2]) {
            const out = try brotli.decompressAlloc(testing.allocator, &bomb, options);
            defer testing.allocator.free(out);
            try testing.expectEqualStrings(&decoded, out);
            continue;
        }
        var input: Reader = .fixed(&bomb);
        var decompress: Decompress = .init(&input, testing.allocator, &.{}, options);
        defer decompress.deinit();
        var out: [66]u8 = undefined;
        var w: Io.Writer = .fixed(&out);
        try testing.expectError(error.ReadFailed, decompress.reader.streamRemaining(&w));
        try testing.expectEqual(error.ExpansionLimitExceeded, decompress.err.?);
        try testing.expectEqualStrings(decoded[0..64], w.buffered());
    }
    // Stored data alone never expands.
    var bits: Bits = .{};
    bits.add(0, 1);
    bits.storedHeader(200);
    const text: [200]u8 = @splat('x');
    bits.addBytes(&text);
    bits.add(0b11, 2);
    const out = try brotli.decompressAlloc(testing.allocator, bits.bytes(), .{ .expansion_floor_bytes = 0, .max_expansion = 1 });
    defer testing.allocator.free(out);
    try testing.expectEqualStrings(&text, out);
}

test "expansion limit stops bombs above the floor only" {
    // 13 bytes become 256 KiB, a ratio of 20164.
    try expectFailure(error.ExpansionLimitExceeded, vector("zeros"), .{ .expansion_floor_bytes = 1024 });
    try expectFailure(error.ExpansionLimitExceeded, vector("zeros"), .{ .expansion_floor_bytes = 262143 });
    for ([_]brotli.Options{
        .{},
        .{ .expansion_floor_bytes = 262144 },
        .{ .expansion_floor_bytes = 0, .max_expansion = 0 },
        .{ .expansion_floor_bytes = 0, .max_expansion = 30_000 },
    }) |options| {
        const out = try brotli.decompressAlloc(testing.allocator, vector("zeros"), options);
        testing.allocator.free(out);
    }
    // The part of the output that exceeds the ratio is not delivered.
    var input: Reader = .fixed(vector("quickfox_repeated"));
    var decompress: Decompress = .init(&input, testing.allocator, &.{}, .{ .expansion_floor_bytes = 100_000, .max_expansion = 100 });
    defer decompress.deinit();
    var delivered: Io.Writer.Discarding = .init(&.{});
    try testing.expectError(error.ReadFailed, decompress.reader.streamRemaining(&delivered.writer));
    try testing.expectEqual(error.ExpansionLimitExceeded, decompress.err.?);
    try testing.expect(delivered.fullCount() <= 100_000);
}

test "window limit and the large window extension" {
    // The first byte holds the window size.
    const Case = struct { u8, usize, u5 };
    for ([_]Case{
        .{ 0b0100001, 7, 10 }, .{ 0b1110001, 7, 15 }, .{ 0b0, 1, 16 },    .{ 0b0000001, 7, 17 },
        .{ 0b0011, 4, 18 },    .{ 0b1011, 4, 22 },    .{ 0b1111, 4, 24 },
    }) |case| {
        const pattern, const count, const window_bits = case;
        var bits: Bits = .{};
        bits.add(pattern, count);
        bits.add(3, 2); // empty last meta-block
        const out = try brotli.decompressAlloc(testing.allocator, bits.bytes(), .{ .max_window_bits = window_bits });
        testing.allocator.free(out);
        try expectFailure(error.WindowLimitExceeded, bits.bytes(), .{ .max_window_bits = window_bits - 1 });
    }
    try expectFailure(error.LargeWindowUnsupported, "\x11\x00\x00", .{});
}

test "trailing data is rejected or left in the input" {
    const stream = vector("quickfox") ++ "next";
    try expectFailure(error.TrailingData, stream, .{});
    try expectFailure(error.TrailingData, vector("quickfox") ++ "\x00", .{});
    var input_buffer: [128]u8 = undefined;
    for (1..input_buffer.len) |size| {
        var input: Pieces = .init(input_buffer[0..size], stream, 50);
        var decompress: Decompress = .init(&input.reader, testing.allocator, &.{}, .{ .trailing_data = .leave });
        defer decompress.deinit();
        try testing.expectEqual(43, try decompress.reader.discardRemaining());
        var rest: [4]u8 = undefined;
        try input.reader.readSliceAll(&rest);
        try testing.expectEqualStrings("next", &rest);
    }
}

test "output inside a meta-block is delivered before waiting for more input" {
    const whole = try brotli.decompressAlloc(testing.allocator, vector("monkey"), .{});
    defer testing.allocator.free(whole);
    var input_buffer: [64]u8 = undefined;
    var input: Pieces = .init(&input_buffer, vector("monkey")[0..300], 64);
    input.then_fail = true;
    var decompress: Decompress = .init(&input.reader, testing.allocator, &.{}, .{});
    defer decompress.deinit();
    var out: [843]u8 = undefined;
    var w: Io.Writer = .fixed(&out);
    try testing.expectError(error.ReadFailed, decompress.reader.streamRemaining(&w));
    // As much as the reference decoder gets from these 300 bytes.
    try testing.expectEqual(538, w.end);
    try testing.expectEqualStrings(whole[0..w.end], w.buffered());
}

test "decoded bytes are delivered before waiting for more input" {
    const first = "event: first\ndata: one two three one two three\n\n";
    var input_buffer: [64]u8 = undefined;
    // The encoder flushed after 42 bytes.
    var input: Pieces = .init(&input_buffer, vector("flush")[0..42], 42);
    input.then_fail = true;
    var decompress: Decompress = .init(&input.reader, testing.allocator, &.{}, .{});
    defer decompress.deinit();
    var out: [first.len]u8 = undefined;
    try decompress.reader.readSliceAll(&out);
    try testing.expectEqualStrings(first, &out);
    try testing.expectError(error.ReadFailed, decompress.reader.readSliceAll(out[0..1]));
    try testing.expectEqual(error.ReadFailed, decompress.err.?);
    // A failed stream stays failed.
    try testing.expectError(error.ReadFailed, decompress.reader.discard(.limited(1)));
}

test "memory follows the output of a stream with a large window" {
    var bits: Bits = .{};
    bits.add(0b1111, 4); // 24-bit window
    bits.storedHeader(5);
    bits.addBytes("hello");
    bits.add(3, 2);
    var storage: [2048]u8 = undefined;
    var fixed: std.heap.BufferFirstAllocator = .init(&storage, testing.failing_allocator);
    var input: Reader = .fixed(bits.bytes());
    var decompress: Decompress = .init(&input, fixed.allocator(), &.{}, .{});
    defer decompress.deinit();
    var out: [5]u8 = undefined;
    try decompress.reader.readSliceAll(&out);
    try testing.expectEqualStrings("hello", &out);
    try testing.expectError(error.EndOfStream, decompress.reader.discard(.limited(1)));
}

test "allocation failures are reported and leak nothing" {
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn run(gpa: std.mem.Allocator) !void {
            const out = try brotli.decompressAlloc(gpa, vector("alice29-w10"), .{});
            gpa.free(out);
        }
    }.run, .{});
}

test "metadata is skipped" {
    var bits: Bits = .{};
    bits.add(0, 1);
    bits.add(0, 1);
    bits.add(3, 2); // metadata
    bits.add(0, 1);
    bits.add(1, 2);
    bits.add(3 - 1, 8);
    bits.alignToByte();
    bits.addBytes("abc");
    bits.storedHeader(2);
    bits.addBytes("ok");
    bits.add(3, 2);
    const out = try brotli.decompressAlloc(testing.allocator, bits.bytes(), .{});
    defer testing.allocator.free(out);
    try testing.expectEqualStrings("ok", out);
}

test "malformed headers and padding are corrupt" {
    {
        var bits: Bits = .{};
        bits.add(0, 1);
        bits.add(0, 1);
        bits.add(1, 2);
        bits.add(0x0ffff, 20); // fifth nibble is zero
        bits.add(1, 1);
        try expectFailure(error.Corrupt, bits.bytes(), .{});
    }
    {
        var bits: Bits = .{};
        bits.add(0, 1);
        bits.add(0, 1);
        bits.add(3, 2);
        bits.add(1, 1); // reserved
        try expectFailure(error.Corrupt, bits.bytes(), .{});
    }
    {
        var bits: Bits = .{};
        bits.add(0, 1);
        bits.add(0, 1);
        bits.add(3, 2);
        bits.add(0, 1);
        bits.add(2, 2);
        bits.add(0x00ff, 16); // second size byte is zero
        try expectFailure(error.Corrupt, bits.bytes(), .{});
    }
    {
        var bits: Bits = .{};
        bits.add(0, 1);
        bits.add(3, 2); // empty last meta-block
        bits.add(1, 1); // padding
        try expectFailure(error.Corrupt, bits.bytes(), .{});
    }
    {
        // Padding after a compressed last meta-block.
        var stream = vector("x-03")[0..comptime vector("x-03").len].*;
        try testing.expectEqual(0, stream[stream.len - 1] & 0x80);
        stream[stream.len - 1] |= 0x80;
        try expectFailure(error.Corrupt, &stream, .{});
    }
}

test "references before the start of the output use the dictionary or fail" {
    // One compressed meta-block with one command: no literals, a copy of
    // `4 + copy` bytes, and distance symbol 0 or a short code.
    const Case = struct { len: u16, command: u10, distance: u6, expected: brotli.Error!?[]const u8 };
    for ([_]Case{
        // Symbol 130 copies 4 bytes. The last distance is 4, so word 3 is used.
        .{ .len = 4, .command = 130, .distance = 0, .expected = "left" },
        // The word is longer than the meta-block.
        .{ .len = 3, .command = 130, .distance = 0, .expected = error.Corrupt },
        // Words have at least four letters: symbol 129 copies 3 bytes.
        .{ .len = 3, .command = 129, .distance = 0, .expected = error.Corrupt },
    }) |case| {
        var bits: Bits = .{};
        bits.add(0, 1);
        bits.add(1, 2); // last, not empty
        bits.add(0, 2);
        bits.add(case.len - 1, 16);
        bits.singleSymbolCodes('x', case.command, case.distance);
        if (case.expected) |expected| {
            const out = try brotli.decompressAlloc(testing.allocator, bits.bytes(), .{});
            defer testing.allocator.free(out);
            try testing.expectEqualStrings(expected.?, out);
        } else |err| try expectFailure(err, bits.bytes(), .{});
    }
}

test "commands past the end of a meta-block are corrupt" {
    // Symbol 0 inserts no literals and copies 2 bytes from the last distance;
    // symbol 136 inserts one literal first.
    var bits: Bits = .{};
    bits.add(0, 1);
    bits.add(1, 2);
    bits.add(0, 2);
    bits.add(6 - 1, 16);
    // Insert 5, copy 2: the copy ends after the meta-block.
    bits.singleSymbolCodes('x', 128 + (5 << 3), 0);
    try expectFailure(error.Corrupt, bits.bytes(), .{});
}

test "seeded mutations neither crash nor exceed the limits" {
    var prng: std.Random.DefaultPrng = .init(0x7932);
    const random = prng.random();
    const sources = [_][]const u8{ vector("monkey"), vector("cp1251-utf16le"), vector("ring-1024"), vector("alice29")[0..2000], vector("zerosukkanooa"), vector("flush"), vector("empty-16") };
    var digest: std.hash.Crc32 = .init();
    var accepted: usize = 0;
    for (0..3000) |_| {
        var buf: [2000]u8 = undefined;
        const source = sources[random.uintLessThan(usize, sources.len)];
        const len = if (random.uintLessThan(u8, 4) == 0) random.uintAtMost(usize, source.len) else source.len;
        @memcpy(buf[0..len], source[0..len]);
        if (len != 0) for (0..random.uintAtMost(u8, 3)) |_| {
            buf[random.uintLessThan(usize, len)] = random.int(u8);
        };
        const out = brotli.decompressAlloc(testing.allocator, buf[0..len], .{ .max_output_bytes = 1 << 20 }) catch |err| {
            digest.update(@errorName(err));
            continue;
        };
        defer testing.allocator.free(out);
        try testing.expect(out.len <= 1 << 20);
        accepted += 1;
        digest.update(out);
    }
    // The same in every optimization mode.
    try testing.expectEqual(0xff714fda, digest.final());
    try testing.expect(accepted > 300);
}

test "fuzz decoder" {
    try testing.fuzz({}, struct {
        fn run(_: void, smith: *testing.Smith) anyerror!void {
            var buf: [512]u8 = undefined;
            const len = smith.slice(&buf);
            const out = brotli.decompressAlloc(testing.allocator, buf[0..len], .{ .max_output_bytes = 1 << 16 }) catch return;
            defer testing.allocator.free(out);
            try testing.expect(out.len <= 1 << 16);
        }
    }.run, .{});
}
