//! The vectors in `testdata` come from zlib 1.3, zstd 1.5.5 and brotli 1.2.0.

const std = @import("std");
const testing = std.testing;
const content_coding = @import("root.zig");
const Coding = content_coding.Coding;
const Codings = content_coding.Codings;
const Decoder = content_coding.Decoder;
const Options = content_coding.Options;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

const hello = "hello, hello, hello world\n";
const event_stream = "event: first\n\nevent: second\n\n";
const zeros_bytes = 1 << 22;

inline fn vector(comptime name: []const u8) *const [@embedFile("testdata/" ++ name).len]u8 {
    return @embedFile("testdata/" ++ name);
}

fn zeros(comptime n: usize) [n]u8 {
    return @splat(0);
}

/// 237022 bytes that repeat every 11 KiB.
fn rowsAlloc() ![]u8 {
    var w: Writer.Allocating = .init(testing.allocator);
    errdefer w.deinit();
    for (0..20000) |i| try w.writer.print("row {d}\n", .{i % 997 * 7919});
    return w.toOwnedSlice();
}

const Sample = struct { []const u8, []const Coding, enum { rows, rows_start, hello, hello3, events } };
const samples = [_]Sample{
    .{ vector("rows.gz"), &.{.gzip}, .rows },
    .{ vector("rows.zlib"), &.{.deflate}, .rows },
    .{ vector("rows.raw"), &.{.deflate}, .rows },
    .{ vector("rows.zst"), &.{.zstd}, .rows },
    .{ vector("rows-w10.zst"), &.{.zstd}, .rows_start },
    .{ vector("rows.br"), &.{.br}, .rows },
    .{ vector("rows.gz.br"), &.{ .gzip, .br }, .rows },
    .{ vector("header.gz"), &.{.gzip}, .hello },
    .{ vector("hello.gz"), &.{.gzip}, .hello },
    .{ vector("hello.zlib"), &.{.deflate}, .hello },
    .{ vector("hello.raw"), &.{.deflate}, .hello },
    .{ vector("hello.zst"), &.{.zstd}, .hello },
    .{ vector("hello.br"), &.{.br}, .hello },
    .{ vector("w23.zst"), &.{.zstd}, .hello },
    .{ vector("stored.gz"), &.{.gzip}, .hello3 },
    .{ vector("fixed.gz"), &.{.gzip}, .hello3 },
    .{ vector("flush.gz"), &.{.gzip}, .events },
};

fn expected(sample: Sample, rows: []const u8) []const u8 {
    return switch (sample[2]) {
        .rows => rows,
        .rows_start => rows[0..60000],
        .hello => hello,
        .hello3 => hello ++ hello ++ hello,
        .events => event_stream,
    };
}

/// Delivers its data in pieces of `size` bytes, then fails or ends.
const Pieces = struct {
    reader: Reader,
    rest: []const u8,
    size: usize,
    then_fail: bool = false,

    fn init(data: []const u8, size: usize) Pieces {
        return .{ .reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 }, .rest = data, .size = size };
    }

    fn stream(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const self: *Pieces = @alignCast(@fieldParentPtr("reader", r));
        if (self.rest.len == 0) return if (self.then_fail) error.ReadFailed else error.EndOfStream;
        const n = try w.write(self.rest[0..limit.minInt(@min(self.size, self.rest.len))]);
        self.rest = self.rest[n..];
        return n;
    }
};

fn expectDecoded(plain: []const u8, encoded: []const u8, codings: []const Coding, options: Options) !void {
    const out = try content_coding.decodeAlloc(testing.allocator, encoded, codings, options);
    defer testing.allocator.free(out);
    try testing.expectEqualSlices(u8, plain, out);
}

fn expectFailure(err: content_coding.Error, encoded: []const u8, codings: []const Coding, options: Options) !void {
    try testing.expectError(err, content_coding.decodeAlloc(testing.allocator, encoded, codings, options));
}

test "decodes every coding whole and in pieces" {
    const rows = try rowsAlloc();
    defer testing.allocator.free(rows);
    try testing.expectEqual(0xe0c461a1, std.hash.Crc32.hash(rows));
    for (samples) |sample| {
        const plain = expected(sample, rows);
        try expectDecoded(plain, sample[0], sample[1], .{});
        for ([_]usize{ 1, 7, 1000 }) |size| {
            var input: Pieces = .init(sample[0], size);
            const decoder: *Decoder = try .create(testing.allocator, &input.reader, sample[1], .{});
            defer decoder.destroy();
            const out = try testing.allocator.alloc(u8, plain.len);
            defer testing.allocator.free(out);
            try decoder.reader.readSliceAll(out);
            try testing.expectEqualSlices(u8, plain, out);
            var end: [1]u8 = undefined;
            try testing.expectEqual(0, try decoder.reader.readSliceShort(&end));
            try testing.expectEqual(sample[0].len, decoder.consumedBytes());
        }
    }
}

test "no coding passes bytes through up to the output limit" {
    try expectDecoded("", "", &.{}, .{ .max_output_bytes = 0 });
    try expectDecoded(hello, hello, &.{}, .{ .max_output_bytes = hello.len });
    for ([_]usize{ 1, 7, 1000 }) |size| {
        var input: Pieces = .init(hello, size);
        const decoder: *Decoder = try .create(testing.allocator, &input.reader, &.{}, .{ .max_output_bytes = hello.len - 1 });
        defer decoder.destroy();
        var out: [hello.len]u8 = undefined;
        var w: Writer = .fixed(&out);
        for (0..2) |_| try testing.expectError(error.ReadFailed, decoder.reader.streamRemaining(&w));
        try testing.expectEqual(error.OutputLimitExceeded, decoder.err.?);
        try testing.expectEqualStrings(hello[0 .. hello.len - 1], w.buffered());
    }
}

test "field values list codings in order" {
    var codings: Codings = .{};
    try codings.add("X-GZip , identity,, BR");
    try codings.add("zstd");
    try testing.expectEqualSlices(Coding, &.{ .gzip, .br, .zstd }, codings.slice());
    try testing.expectError(error.TooManyContentEncodings, codings.add("deflate"));
    var unknown: Codings = .{};
    try testing.expectError(error.UnsupportedContentEncoding, unknown.add("gzip, compress"));
    // An unsupported coding is reported whatever the number of codings.
    try testing.expectError(error.UnsupportedContentEncoding, codings.add("deflate, compress"));
    try testing.expectError(error.UnsupportedContentEncoding, codings.add("compress"));
    try testing.expectError(error.TooManyContentEncodings, codings.add("deflate, br"));
    try testing.expectEqualSlices(Coding, &.{ .gzip, .br, .zstd }, codings.slice());
    var none: Codings = .{};
    try none.add("identity");
    try none.add("");
    try testing.expectEqual(0, none.slice().len);
    // Everything offered can be decoded.
    var names = std.mem.splitSequence(u8, content_coding.accept_encoding, ", ");
    var offered: usize = 0;
    while (names.next()) |name| : (offered += 1) try testing.expect(Coding.parse(name) != null);
    try testing.expectEqual(@typeInfo(Coding).@"enum".field_names.len, offered);
}

test "a body without bytes is empty in every coding" {
    for (std.enums.values(Coding)) |coding| {
        try expectDecoded("", "", &.{coding}, .{});
        try expectDecoded("", "", &.{ coding, .gzip }, .{});
    }
}

test "every truncation is an error" {
    for (samples) |sample| {
        if (sample[0].len > 200) continue;
        for (1..sample[0].len) |len| {
            const out = content_coding.decodeAlloc(testing.allocator, sample[0][0..len], sample[1], .{}) catch |err| {
                // Two bytes are needed to tell the forms of deflate apart.
                if (sample[1][0] == .deflate and len < 2 and err == error.Corrupt) continue;
                try testing.expectEqual(error.Truncated, err);
                continue;
            };
            testing.allocator.free(out);
            return error.TestUnexpectedResult;
        }
    }
}

test "gzip members and zero padding follow each other" {
    const two = vector("hello.gz") ++ vector("header.gz");
    try expectDecoded(hello ++ hello, two, &.{.gzip}, .{});
    try expectDecoded(hello ++ hello, vector("hello.gz") ++ zeros(5) ++ vector("hello.gz") ++ zeros(9), &.{.gzip}, .{});
    var stream: [two.len]u8 = two.*;
    stream[vector("hello.gz").len + 2] = 7;
    try expectFailure(error.Corrupt, &stream, &.{.gzip}, .{});
    try expectFailure(error.Truncated, two[0 .. two.len - 1], &.{.gzip}, .{});
}

test "a gzip member cannot refer to the previous one" {
    // A fixed block that starts with a match of length 3 at distance 1.
    const body = [_]u8{ 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255, 0x03, 0x02, 0x00 } ++ zeros(8);
    try expectFailure(error.Corrupt, vector("hello.gz") ++ body, &.{.gzip}, .{});
}

test "zstd frames follow each other and skippable frames hold no data" {
    const skippable = "\x50\x2a\x4d\x18\x03\x00\x00\x00abc";
    const empty_skippable = "\x5f\x2a\x4d\x18\x00\x00\x00\x00";
    const frame = vector("hello.zst");
    try expectDecoded(hello ++ hello, skippable ++ frame ++ empty_skippable ++ frame ++ skippable, &.{.zstd}, .{});
    try expectDecoded("", skippable, &.{.zstd}, .{});
    try expectFailure(error.Truncated, frame ++ skippable[0..9], &.{.zstd}, .{});
}

test "trailing data is reported or skipped" {
    for (samples) |sample| {
        if (sample[0].len > 200) continue;
        var stream: [300]u8 = undefined;
        for ([_][]const u8{ "x", "trailing" }) |extra| {
            const encoded = try std.fmt.bufPrint(&stream, "{s}{s}", .{ sample[0], extra });
            try expectFailure(error.TrailingData, encoded, sample[1], .{});
            try expectDecoded(expected(sample, ""), encoded, sample[1], .{ .trailing_data = .ignore });
        }
    }
}

test "checksums and sizes are verified" {
    // Position from the end of a byte of each check value.
    for ([_]struct { []const u8, Coding, usize }{
        .{ vector("hello.gz"), .gzip, 8 },
        .{ vector("hello.gz"), .gzip, 5 },
        .{ vector("hello.gz"), .gzip, 4 },
        .{ vector("hello.gz"), .gzip, 1 },
        .{ vector("hello.zlib"), .deflate, 4 },
        .{ vector("hello.zlib"), .deflate, 1 },
        .{ vector("hello.zst"), .zstd, 4 },
        .{ vector("hello.zst"), .zstd, 1 },
    }) |case| {
        var stream: [64]u8 = undefined;
        const encoded = stream[0..case[0].len];
        @memcpy(encoded, case[0]);
        encoded[encoded.len - case[2]] ^= 1;
        try expectFailure(error.ChecksumMismatch, encoded, &.{case[1]}, .{});
    }
}

test "gzip and zlib headers are checked" {
    var gz = vector("header.gz").*;
    // The header checksum covers the name.
    gz[17] ^= 1;
    try expectFailure(error.ChecksumMismatch, &gz, &.{.gzip}, .{});
    for ([_]usize{ 0, 1, 2 }) |at| {
        var bad = vector("hello.gz").*;
        bad[at] ^= 1;
        try expectFailure(error.Corrupt, &bad, &.{.gzip}, .{});
    }
    var reserved = vector("hello.gz").*;
    reserved[3] = 0x20;
    try expectFailure(error.Corrupt, &reserved, &.{.gzip}, .{});
    // A valid zlib header that asks for a preset dictionary.
    try expectFailure(error.Corrupt, &.{ 0x78, 0x20, 1, 2, 3, 4, 3, 0 }, &.{.deflate}, .{});
}

test "output limit is exact" {
    for (samples) |sample| {
        if (sample[2] != .hello) continue;
        try expectDecoded(hello, sample[0], sample[1], .{ .max_output_bytes = hello.len });
        try expectFailure(error.OutputLimitExceeded, sample[0], sample[1], .{ .max_output_bytes = hello.len - 1 });
    }
    // All codings of a body count.
    try expectFailure(error.OutputLimitExceeded, vector("zeros.gz.gz"), &.{ .gzip, .gzip }, .{ .max_output_bytes = 4000, .max_expansion = 0 });
}

test "expansion limit is exact" {
    const plain: [64]u8 = @splat('A');
    // `A` 64 times: in 10 bytes of brotli, and in a zstd run-length block of 10.
    const br = [_]u8{ 0xe2, 0x07, 0x00, 0x00, 0x44, 0x50, 0xa0, 0x14, 0x80, 0x03 };
    const zst = [_]u8{ 0x28, 0xb5, 0x2f, 0xfd, 0x20, 64, 0x03, 0x02, 0x00, 'A' };
    for ([_]struct { []const u8, Coding }{ .{ &br, .br }, .{ &zst, .zstd } }) |case| {
        try expectFailure(error.ExpansionLimitExceeded, case[0], &.{case[1]}, .{ .expansion_floor_bytes = 0, .max_expansion = 6 });
        try expectDecoded(&plain, case[0], &.{case[1]}, .{ .expansion_floor_bytes = 0, .max_expansion = 7 });
    }
}

test "expansion limit covers stored and raw blocks after the floor" {
    // 64 times `A` in a small block, then one `B` in the next block.
    const plain: [65]u8 = @as([64]u8, @splat('A')) ++ "B".*;
    const br = "\xf0\x03\x00\x00\x44\x50\x88\x10\x00\x00\x00\x02\x42\x03";
    const deflate = "\x72\x74\xa4\x0c\x00\x00\x00\x00\xff\xff" ++ "\x01\x01\x00\xfe\xff\x42";
    const zstd_head = "\x28\xb5\x2f\xfd\x20\x41" ++ "\x02\x02\x00A"; // run of 64
    for ([_]struct { []const u8, Coding }{
        .{ br, .br },
        .{ deflate, .deflate },
        .{ zstd_head ++ "\x09\x00\x00B", .zstd }, // raw block
        .{ zstd_head ++ "\x0b\x00\x00B", .zstd }, // run of 1
    }) |case| {
        // At the floor, one byte past it, and past it within the ratio.
        try expectDecoded(&plain, case[0], &.{case[1]}, .{ .expansion_floor_bytes = 65, .max_expansion = 1 });
        try expectFailure(error.ExpansionLimitExceeded, case[0], &.{case[1]}, .{ .expansion_floor_bytes = 64, .max_expansion = 1 });
        try expectDecoded(&plain, case[0], &.{case[1]}, .{ .expansion_floor_bytes = 64, .max_expansion = 5 });
        var input: Reader = .fixed(case[0]);
        const decoder: *Decoder = try .create(testing.allocator, &input, &.{case[1]}, .{ .expansion_floor_bytes = 64, .max_expansion = 1 });
        defer decoder.destroy();
        var out: [66]u8 = undefined;
        var w: Writer = .fixed(&out);
        try testing.expectError(error.ReadFailed, decoder.reader.streamRemaining(&w));
        try testing.expectEqual(error.ExpansionLimitExceeded, decoder.err.?);
        try testing.expectEqualStrings(plain[0..64], w.buffered());
    }
}

test "expansion limit stops bombs of every coding" {
    // With the output that fits below 300000 bytes in whole decoding steps.
    for ([_]struct { []const u8, []const Coding, u64 }{
        .{ vector("zeros.gz"), &.{.gzip}, 299837 },
        .{ vector("zeros.gz.gz"), &.{ .gzip, .gzip }, 300000 },
        .{ vector("zeros.zst"), &.{.zstd}, 262144 },
        .{ vector("zeros.br"), &.{.br}, 294913 },
    }) |case| {
        try expectFailure(error.ExpansionLimitExceeded, case[0], case[1], .{});
        try expectFailure(error.ExpansionLimitExceeded, case[0], case[1], .{ .max_expansion = 1, .expansion_floor_bytes = zeros_bytes - 1 });
        for ([_]Options{
            .{ .max_expansion = 0 },
            .{ .expansion_floor_bytes = zeros_bytes },
            .{ .expansion_floor_bytes = 0, .max_expansion = 1 << 20 },
        }) |options| {
            const out = try content_coding.decodeAlloc(testing.allocator, case[0], case[1], options);
            defer testing.allocator.free(out);
            try testing.expectEqual(zeros_bytes, out.len);
            try testing.expect(std.mem.allEqual(u8, out, 0));
        }
        // What exceeds the ratio is not delivered.
        var input: Reader = .fixed(case[0]);
        const decoder: *Decoder = try .create(testing.allocator, &input, case[1], .{ .expansion_floor_bytes = 300_000, .max_expansion = 1 });
        defer decoder.destroy();
        var delivered: Writer.Discarding = .init(&.{});
        try testing.expectError(error.ReadFailed, decoder.reader.streamRemaining(&delivered.writer));
        try testing.expectEqual(case[2], delivered.fullCount());
    }
}

test "window limits" {
    // 128 and 16 MiB windows; RFC 9659 permits 8 MiB.
    try expectFailure(error.WindowLimitExceeded, vector("wide.zst"), &.{.zstd}, .{});
    try expectFailure(error.WindowLimitExceeded, vector("w24.zst"), &.{.zstd}, .{ .max_window_bytes = 1 << 27 });
    try expectDecoded(hello, vector("w23.zst"), &.{.zstd}, .{ .max_window_bytes = 1 << 23 });
    try expectFailure(error.WindowLimitExceeded, vector("w23.zst"), &.{.zstd}, .{ .max_window_bytes = (1 << 23) - 1 });
    // 16 MiB windows are part of `br`.
    try expectDecoded(hello, vector("hello.br"), &.{.br}, .{ .max_window_bytes = 1 << 24 });
    try expectFailure(error.WindowLimitExceeded, vector("hello.br"), &.{.br}, .{ .max_window_bytes = (1 << 24) - 1 });
    try expectFailure(error.WindowLimitExceeded, vector("hello.br"), &.{.br}, .{ .max_window_bytes = 0 });
}

test "memory follows the output and not the declared window" {
    var buffer: [512 * 1024]u8 = undefined;
    var fixed: std.heap.BufferFirstAllocator = .init(&buffer, testing.failing_allocator);
    var input: Reader = .fixed(vector("w23.zst"));
    const decoder: *Decoder = try .create(fixed.allocator(), &input, &.{.zstd}, .{});
    defer decoder.destroy();
    try testing.expectEqual(hello.len, try decoder.reader.discardRemaining());
}

test "zstd blocks above the block size are corrupt" {
    // Run-length literals of 1 MiB in a 128 KiB window, then a literal length
    // that fits a block only without the sequence before it. The std decoder
    // panics on the first when its buffer has the documented size.
    const header = [_]u8{ 0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x38 };
    const last_compressed_5 = [_]u8{ 0x2d, 0, 0 };
    const huge = header ++ last_compressed_5 ++ [_]u8{ 0xfd, 0xff, 0xff, 'A', 0 };
    try expectFailure(error.Corrupt, &huge, &.{.zstd}, .{ .max_expansion = 0 });
    // The same after a full window.
    const fill: [40][4]u8 = @splat(.{ 0x02, 0x00, 0x10, 'x' }); // 128 KiB runs
    try expectFailure(error.Corrupt, &(header ++ @as([160]u8, @bitCast(fill)) ++ last_compressed_5 ++ [_]u8{ 0xfd, 0xff, 0xff, 'A', 0 }), &.{.zstd}, .{ .max_expansion = 0 });
}

test "a stored block after other data keeps its size" {
    // std.compress.flate returns more than it was asked for here.
    var encoded: [64 * 1024 + 200]u8 = undefined;
    var w: Writer = .fixed(&encoded);
    // A fixed block with "hello" followed by a stored block of 60000 bytes.
    try w.writeAll(&.{ 0xca, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x04 });
    try w.writeAll(&.{ 0x60, 0xea, 0x9f, 0x15 });
    try w.splatByteAll('B', 60000);
    const out = try content_coding.decodeAlloc(testing.allocator, w.buffered(), &.{.deflate}, .{});
    defer testing.allocator.free(out);
    try testing.expectEqual(60005, out.len);
    try testing.expectEqualStrings("hello", out[0..5]);
    try testing.expect(std.mem.allEqual(u8, out[5..], 'B'));
}

test "flushed data is delivered before waiting for more input" {
    var input: Pieces = .init(vector("flush.gz")[0..30], 30);
    input.then_fail = true;
    const decoder: *Decoder = try .create(testing.allocator, &input.reader, &.{.gzip}, .{});
    defer decoder.destroy();
    var out: ["event: first\n\n".len]u8 = undefined;
    try decoder.reader.readSliceAll(&out);
    try testing.expectEqualStrings("event: first\n\n", &out);
    try testing.expectError(error.ReadFailed, decoder.reader.readSliceAll(out[0..1]));
    try testing.expectEqual(error.ReadFailed, decoder.err.?);
    try testing.expectError(error.ReadFailed, decoder.reader.readSliceAll(out[0..1]));
}

test "output inside a deflate block is delivered before waiting for more input" {
    const rows = try rowsAlloc();
    defer testing.allocator.free(rows);
    for ([_]struct { []const u8, Coding, usize }{ .{ vector("rows.gz")[0..1500], .gzip, 3796 }, .{ vector("rows.raw")[0..1500], .deflate, 3819 } }) |case| {
        var input: Pieces = .init(case[0], 1500);
        input.then_fail = true;
        const decoder: *Decoder = try .create(testing.allocator, &input.reader, &.{case[1]}, .{});
        defer decoder.destroy();
        var w: Writer.Allocating = .init(testing.allocator);
        defer w.deinit();
        try testing.expectError(error.ReadFailed, decoder.reader.streamRemaining(&w.writer));
        // All but what the last few bytes of input would add.
        try testing.expectEqualSlices(u8, rows[0..case[2]], w.written());
    }
}

test "a failing source is not a truncated body" {
    for (samples) |sample| {
        var input: Pieces = .init(sample[0][0 .. sample[0].len / 2], 100);
        input.then_fail = true;
        const decoder: *Decoder = try .create(testing.allocator, &input.reader, sample[1], .{});
        defer decoder.destroy();
        try testing.expectError(error.ReadFailed, decoder.reader.discardRemaining());
        try testing.expectEqual(error.ReadFailed, decoder.err.?);
    }
}

/// Source that counts the calls of `Decoder.check` and fails one of them. The
/// calls after it pass.
const Checked = struct {
    reader: Reader,
    data: Reader,
    calls: usize = 0,
    fail_at: usize = std.math.maxInt(usize),

    fn init(data: []const u8) Checked {
        return .{ .reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 }, .data = .fixed(data) };
    }

    fn stream(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const self: *Checked = @alignCast(@fieldParentPtr("reader", r));
        return self.data.stream(w, limit);
    }

    fn check(r: *Reader) error{ReadFailed}!void {
        const self: *Checked = @alignCast(@fieldParentPtr("reader", r));
        self.calls += 1;
        if (self.calls == self.fail_at) return error.ReadFailed;
    }
};

test "a failed check ends decoding for good" {
    const rows = try rowsAlloc();
    defer testing.allocator.free(rows);
    for ([_]struct { []const u8, []const Coding }{
        .{ rows, &.{} },
        .{ vector("rows.gz"), &.{.gzip} },
        .{ vector("rows.zst"), &.{.zstd} },
        .{ vector("rows.br"), &.{.br} },
        .{ vector("rows.gz.br"), &.{ .gzip, .br } },
    }) |case| for (1..4) |fail_at| {
        var input: Checked = .init(case[0]);
        input.fail_at = fail_at;
        const decoder: *Decoder = try .create(testing.allocator, &input.reader, case[1], .{});
        defer decoder.destroy();
        decoder.check = Checked.check;
        var w: Writer.Allocating = .init(testing.allocator);
        defer w.deinit();
        try testing.expectError(error.ReadFailed, decoder.reader.streamRemaining(&w.writer));
        const written = w.written().len;
        try testing.expectEqualSlices(u8, rows[0..written], w.written());
        for (0..3) |_| try testing.expectError(error.ReadFailed, decoder.reader.stream(&w.writer, .unlimited));
        try testing.expectEqual(written, w.written().len);
        try testing.expectEqual(error.ReadFailed, decoder.err.?);
        try testing.expectEqual(fail_at, input.calls);
    };
}

test "work without output is interrupted" {
    const size = 1 << 20;
    const body = try testing.allocator.alloc(u8, size);
    defer testing.allocator.free(body);
    const empty_gzip = [_]u8{ 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255, 3, 0 } ++ zeros(8);
    for ([_]struct { []const u8, Coding }{
        .{ &.{ 0, 0, 0, 0xff, 0xff }, .deflate }, // empty stored blocks
        .{ &.{ 0x02, 0x08, 0x20, 0x80, 0 }, .deflate }, // four empty fixed blocks
        .{ &empty_gzip, .gzip },
        .{ "\x50\x2a\x4d\x18\x00\x00\x00\x00", .zstd }, // empty skippable frames
        .{ "\x28\xb5\x2f\xfd\x20\x00\x01\x00\x00", .zstd }, // empty frames
    }) |case| {
        for (body, 0..) |*byte, i| byte.* = case[0][i % case[0].len];
        for ([_]usize{ 1, 5 }) |fail_at| {
            var input: Checked = .init(body);
            input.fail_at = fail_at;
            const decoder: *Decoder = try .create(testing.allocator, &input.reader, &.{case[1]}, .{});
            defer decoder.destroy();
            decoder.check = Checked.check;
            try testing.expectError(error.ReadFailed, decoder.reader.discardRemaining());
            try testing.expectEqual(error.ReadFailed, decoder.err.?);
            try testing.expectEqual(fail_at, input.calls);
            try testing.expect(input.data.seek <= fail_at * 16 * 1024);
        }
    }
}

test "work between codings is interrupted" {
    // An empty gzip member and 128 MiB of zero padding, in 4 KiB of zstd.
    const runs = 1024;
    const member = [_]u8{ 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255, 3, 0 } ++ zeros(8);
    const run = [_]u8{ 0x02, 0x00, 0x10, 0 }; // 128 KiB
    const encoded = "\x28\xb5\x2f\xfd\x00\x38" ++ [_]u8{ member.len << 3, 0, 0 } ++ member ++ @as([4 * runs]u8, @bitCast(@as([runs][4]u8, @splat(run)))) ++ "\x01\x00\x00";
    const options: Options = .{ .max_output_bytes = 1 << 30, .max_expansion = 0 };
    for ([_]usize{ std.math.maxInt(usize), 100 }) |fail_at| {
        var input: Checked = .init(encoded);
        input.fail_at = fail_at;
        const decoder: *Decoder = try .create(testing.allocator, &input.reader, &.{ .gzip, .zstd }, options);
        defer decoder.destroy();
        decoder.check = Checked.check;
        if (decoder.reader.discardRemaining()) |n| {
            try testing.expectEqual(0, n);
            try testing.expect(input.calls > runs);
        } else |err| {
            try testing.expectEqual(error.ReadFailed, err);
            try testing.expectEqual(fail_at, input.calls);
        }
        try testing.expectEqual(fail_at > runs, decoder.err == null);
    }
}

fn decodeWith(gpa: std.mem.Allocator, encoded: []const u8, codings: []const Coding) !void {
    const out = try content_coding.decodeAlloc(gpa, encoded, codings, .{});
    gpa.free(out);
}

test "allocation failures are reported and leak nothing" {
    for (samples) |sample| {
        if (sample[0].len > 200 and sample[1].len == 1) continue;
        try testing.checkAllAllocationFailures(testing.allocator, decodeWith, .{ sample[0], sample[1] });
    }
}

/// Decodes a mutated body and returns what happened as text.
fn outcome(encoded: []const u8, codings: []const Coding, digest: *std.hash.Crc32) !void {
    const options: Options = .{ .max_output_bytes = 1 << 20, .max_window_bytes = 1 << 21 };
    const out = content_coding.decodeAlloc(testing.allocator, encoded, codings, options) catch |err| {
        try testing.expect(err != error.ReadFailed and err != error.OutOfMemory);
        digest.update(@errorName(err));
        return;
    };
    defer testing.allocator.free(out);
    try testing.expect(out.len <= options.max_output_bytes);
    digest.update(out);
}

test "seeded mutations neither crash nor exceed the limits" {
    var digest: std.hash.Crc32 = .init();
    var buf: [8192]u8 = undefined;
    for (0..4000) |i| {
        var prng: std.Random.DefaultPrng = .init(i);
        const random = prng.random();
        const sample = samples[random.uintLessThan(usize, samples.len)];
        var len: usize = @min(sample[0].len, buf.len);
        @memcpy(buf[0..len], sample[0][0..len]);
        if (random.uintLessThan(u8, 8) == 0) len = random.uintAtMost(usize, len);
        if (len != 0) for (0..1 + random.uintLessThan(u8, 4)) |_| {
            const at = random.uintLessThan(usize, if (random.boolean()) @min(len, 40) else len);
            if (random.boolean()) buf[at] ^= @as(u8, 1) << random.int(u3) else buf[at] = random.int(u8);
        };
        try outcome(buf[0..len], sample[1], &digest);
    }
    // The same in every build mode.
    try testing.expectEqual(0x531f7ca5, digest.final());
}

fn fuzzDecode(_: void, smith: *testing.Smith) anyerror!void {
    var buf: [4096]u8 = undefined;
    const input = buf[0..smith.sliceWithHash(&buf, 3)];
    if (input.len == 0) return;
    var digest: std.hash.Crc32 = .init();
    try outcome(input[1..], &.{@fromBackingInt(@as(u2, @truncate(input[0])))}, &digest);
}

test "fuzz: arbitrary bodies stay within the limits" {
    try testing.fuzz({}, fuzzDecode, .{});
}
