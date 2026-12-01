//! chunked: Bounded, resumable `Transfer-Encoding: chunked` decoder. Decodes
//! into a caller-provided slice with zero heap allocation, rejecting malformed
//! or oversized chunk sizes, missing CRLF delimiters, bare LF, and bodies past
//! `max_body_bytes`. Output may alias input (in-place decoding) as long as
//! `out.ptr <= input.ptr`, because decoded bytes never outrun consumed bytes.

const std = @import("std");
const assert = std.debug.assert;

pub const chunk_size_digits_max: u8 = 16;
pub const chunk_ext_bytes_max: u32 = 1024;
pub const trailer_bytes_max: u32 = 8 * 1024;

pub const ChunkedError = error{
    InvalidChunkSize,
    ChunkSizeOverflow,
    MissingCrlf,
    ChunkExtensionTooLarge,
    TrailerTooLarge,
    InvalidTrailer,
    BodyTooLarge,
};

pub const FeedResult = struct {
    consumed: usize,
    produced: usize,
    done: bool,
};

pub const ChunkedDecoder = struct {
    const State = enum(u8) {
        size_start,
        size,
        ext,
        size_lf,
        data,
        data_cr,
        data_lf,
        trailer_start,
        trailer_line,
        trailer_lf,
        final_lf,
        done,
    };

    max_body_bytes: u64,
    state: State = .size_start,
    chunk_size: u64 = 0,
    chunk_remaining: u64 = 0,
    size_digits: u8 = 0,
    ext_bytes: u32 = 0,
    trailer_bytes: u32 = 0,
    total_body: u64 = 0,

    pub fn init(max_body_bytes: u64) ChunkedDecoder {
        return .{ .max_body_bytes = max_body_bytes };
    }

    pub fn isDone(self: *const ChunkedDecoder) bool {
        return self.state == .done;
    }

    /// Consumes `input`, writing decoded payload bytes into `out`. Stops early
    /// only when `out` is full or the terminating chunk + trailers are parsed;
    /// in both cases `consumed < input.len` may hold and the caller re-feeds
    /// the remainder.
    pub fn feed(self: *ChunkedDecoder, input: []const u8, out: []u8) ChunkedError!FeedResult {
        var in_pos: usize = 0;
        var out_pos: usize = 0;

        while (in_pos < input.len and self.state != .done) {
            const ch = input[in_pos];
            switch (self.state) {
                .size_start, .size => {
                    if (hexValue(ch)) |digit| {
                        if (self.size_digits >= chunk_size_digits_max) return error.ChunkSizeOverflow;
                        if (self.chunk_size > (std.math.maxInt(u64) >> 4)) return error.ChunkSizeOverflow;
                        self.chunk_size = (self.chunk_size << 4) | digit;
                        self.size_digits += 1;
                        self.state = .size;
                    } else if (self.state == .size and ch == ';') {
                        self.ext_bytes = 0;
                        self.state = .ext;
                    } else if (self.state == .size and ch == '\r') {
                        self.state = .size_lf;
                    } else {
                        return error.InvalidChunkSize;
                    }
                    in_pos += 1;
                },
                .ext => {
                    if (ch == '\r') {
                        self.state = .size_lf;
                    } else if (ch == '\n' or ch == 0) {
                        return error.InvalidChunkSize;
                    } else {
                        self.ext_bytes += 1;
                        if (self.ext_bytes > chunk_ext_bytes_max) return error.ChunkExtensionTooLarge;
                    }
                    in_pos += 1;
                },
                .size_lf => {
                    if (ch != '\n') return error.MissingCrlf;
                    in_pos += 1;
                    try self.beginChunk();
                },
                .data => {
                    const out_room = out.len - out_pos;
                    if (out_room == 0) break;
                    const avail = input.len - in_pos;
                    const n: usize = @intCast(@min(@min(self.chunk_remaining, avail), out_room));
                    assert(n > 0);
                    // Forward copy keeps in-place decoding (out.ptr <= input.ptr) safe.
                    std.mem.copyForwards(u8, out[out_pos .. out_pos + n], input[in_pos .. in_pos + n]);
                    in_pos += n;
                    out_pos += n;
                    self.chunk_remaining -= n;
                    if (self.chunk_remaining == 0) self.state = .data_cr;
                },
                .data_cr => {
                    if (ch != '\r') return error.MissingCrlf;
                    in_pos += 1;
                    self.state = .data_lf;
                },
                .data_lf => {
                    if (ch != '\n') return error.MissingCrlf;
                    in_pos += 1;
                    self.state = .size_start;
                },
                .trailer_start => {
                    in_pos += 1;
                    if (ch == '\r') {
                        self.state = .final_lf;
                    } else if (ch == ' ' or ch == '\t' or ch == '\n' or ch == ':') {
                        return error.InvalidTrailer;
                    } else {
                        try self.countTrailerByte();
                        self.state = .trailer_line;
                    }
                },
                .trailer_line => {
                    in_pos += 1;
                    if (ch == '\r') {
                        self.state = .trailer_lf;
                    } else if (ch == '\n' or ch == 0) {
                        return error.InvalidTrailer;
                    } else {
                        try self.countTrailerByte();
                    }
                },
                .trailer_lf => {
                    if (ch != '\n') return error.MissingCrlf;
                    in_pos += 1;
                    self.state = .trailer_start;
                },
                .final_lf => {
                    if (ch != '\n') return error.MissingCrlf;
                    in_pos += 1;
                    self.state = .done;
                },
                .done => unreachable,
            }
        }

        return .{ .consumed = in_pos, .produced = out_pos, .done = self.state == .done };
    }

    fn beginChunk(self: *ChunkedDecoder) ChunkedError!void {
        assert(self.size_digits > 0);
        const size = self.chunk_size;
        self.chunk_size = 0;
        self.size_digits = 0;
        if (size == 0) {
            self.trailer_bytes = 0;
            self.state = .trailer_start;
            return;
        }
        if (size > self.max_body_bytes or self.total_body > self.max_body_bytes - size) {
            return error.BodyTooLarge;
        }
        self.total_body += size;
        self.chunk_remaining = size;
        self.state = .data;
    }

    fn countTrailerByte(self: *ChunkedDecoder) ChunkedError!void {
        self.trailer_bytes += 1;
        if (self.trailer_bytes > trailer_bytes_max) return error.TrailerTooLarge;
    }
};

fn hexValue(ch: u8) ?u64 {
    return switch (ch) {
        '0'...'9' => ch - '0',
        'a'...'f' => ch - 'a' + 10,
        'A'...'F' => ch - 'A' + 10,
        else => null,
    };
}

test "ChunkedDecoder decodes split input, extensions, and trailers" {
    const wire = "4\r\nWiki\r\n5;ext=1\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\nX-Trailer: ok\r\n\r\n";
    var out: [64]u8 = undefined;

    // Feed one byte at a time to exercise every resumable state.
    var dec = ChunkedDecoder.init(1024);
    var produced: usize = 0;
    for (wire, 0..) |_, i| {
        const r = try dec.feed(wire[i .. i + 1], out[produced..]);
        try std.testing.expectEqual(@as(usize, 1), r.consumed);
        produced += r.produced;
    }
    try std.testing.expect(dec.isDone());
    try std.testing.expectEqualStrings("Wikipedia in\r\n\r\nchunks.", out[0..produced]);

    // Single-shot with trailing pipelined bytes left unconsumed.
    var dec2 = ChunkedDecoder.init(1024);
    const r2 = try dec2.feed("3\r\nabc\r\n0\r\n\r\nNEXT", &out);
    try std.testing.expect(r2.done);
    try std.testing.expectEqual(@as(usize, 13), r2.consumed);
    try std.testing.expectEqualStrings("abc", out[0..r2.produced]);
}

test "ChunkedDecoder decodes in place" {
    var buf = "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".*;
    var dec = ChunkedDecoder.init(64);
    const r = try dec.feed(&buf, &buf);
    try std.testing.expect(r.done);
    try std.testing.expectEqualStrings("hello world", buf[0..r.produced]);
}

test "ChunkedDecoder rejects malformed sizes, overflow, missing CRLF, and oversized bodies" {
    var out: [64]u8 = undefined;
    const cases = [_]struct { wire: []const u8, err: ChunkedError }{
        .{ .wire = "g\r\n", .err = error.InvalidChunkSize },
        .{ .wire = "\r\n", .err = error.InvalidChunkSize },
        .{ .wire = " 5\r\n", .err = error.InvalidChunkSize },
        .{ .wire = "5 \r\n", .err = error.InvalidChunkSize },
        .{ .wire = "-1\r\n", .err = error.InvalidChunkSize },
        .{ .wire = "0x5\r\n", .err = error.InvalidChunkSize },
        .{ .wire = "5\n", .err = error.InvalidChunkSize },
        .{ .wire = "5;a\nb", .err = error.InvalidChunkSize },
        .{ .wire = "10000000000000000\r\n", .err = error.ChunkSizeOverflow },
        .{ .wire = "00000000000000001\r\n", .err = error.ChunkSizeOverflow },
        .{ .wire = "3\rX", .err = error.MissingCrlf },
        .{ .wire = "3\r\nabcX", .err = error.MissingCrlf },
        .{ .wire = "3\r\nabc\rX", .err = error.MissingCrlf },
        .{ .wire = "0\r\n\rX", .err = error.MissingCrlf },
        .{ .wire = "0\r\nX: y\nZ", .err = error.InvalidTrailer },
        .{ .wire = "0\r\n folded\r\n", .err = error.InvalidTrailer },
        .{ .wire = "41\r\n", .err = error.BodyTooLarge },
        .{ .wire = "20\r\naaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n21\r\n", .err = error.BodyTooLarge },
    };
    for (cases) |case| {
        var dec = ChunkedDecoder.init(64);
        try std.testing.expectError(case.err, dec.feed(case.wire, &out));
    }

    var dec = ChunkedDecoder.init(64);
    var long_ext: [chunk_ext_bytes_max + 8]u8 = undefined;
    @memset(&long_ext, 'e');
    long_ext[0] = '1';
    long_ext[1] = ';';
    try std.testing.expectError(error.ChunkExtensionTooLarge, dec.feed(&long_ext, &out));
}

test "fuzz ChunkedDecoder never crashes" {
    try std.testing.fuzz({}, struct {
        fn run(_: void, smith: *std.testing.Smith) anyerror!void {
            var buf: [512]u8 = undefined;
            var out: [256]u8 = undefined;
            const len = smith.sliceWithHash(&buf, 11);
            var dec = ChunkedDecoder.init(200);
            _ = dec.feed(buf[0..len], &out) catch {};
        }
    }.run, .{});
}
