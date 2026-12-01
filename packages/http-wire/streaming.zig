//! streaming: Zero-allocation sans-IO incremental HTTP/1.1 `Transfer-Encoding: chunked`
//! decoder (`ChunkedDecoder`) and Server-Sent Events (`SseDecoder`) parser for
//! outbound streaming responses across arbitrary TCP read boundaries.

const std = @import("std");
const assert = std.debug.assert;

pub const chunk_line_bytes_max: usize = 128;
pub const chunk_trailer_bytes_max: usize = 4096;

pub const ChunkError = error{
    MalformedChunked,
    ChunkLineTooLong,
    TrailersTooLarge,
};

pub const ChunkFeedResult = struct {
    consumed: usize,
    written: usize,
    done: bool,
};

fn isStrictHexChunkSize(hex_str: []const u8) ?usize {
    if (hex_str.len == 0) return null;
    var acc: usize = 0;
    for (hex_str) |hc| {
        const d: usize = if (hc >= '0' and hc <= '9')
            hc - '0'
        else if (hc >= 'a' and hc <= 'f')
            10 + (hc - 'a')
        else if (hc >= 'A' and hc <= 'F')
            10 + (hc - 'A')
        else
            return null;
        acc = std.math.mul(usize, acc, 16) catch return null;
        acc = std.math.add(usize, acc, d) catch return null;
    }
    return acc;
}

fn isTrailerTchar(ch: u8) bool {
    return switch (ch) {
        '0'...'9',
        'A'...'Z',
        'a'...'z',
        '!',
        '#',
        '$',
        '%',
        '&',
        '\'',
        '*',
        '+',
        '-',
        '.',
        '^',
        '_',
        '`',
        '|',
        '~',
        => true,
        else => false,
    };
}

fn isValidTrailerValueByte(ch: u8) bool {
    return (ch == '\t') or (ch >= 0x20 and ch != 0x7F);
}

/// Sans-IO incremental HTTP/1.1 `Transfer-Encoding: chunked` decoder.
/// Handles arbitrary TCP read splits across chunk-size hex lines, `\r\n`
/// boundaries, chunk payloads, and trailing headers (`0\r\n...\r\n`).
pub const ChunkedDecoder = struct {
    pub const State = enum(u8) {
        chunk_size_line,
        chunk_data,
        chunk_data_cr,
        chunk_data_lf,
        trailers,
        done,
        malformed,
    };

    state: State = .chunk_size_line,
    line_buf: [chunk_line_bytes_max]u8 = @splat(0),
    line_len: usize = 0,
    chunk_remaining: usize = 0,
    trailer_len: usize = 0,
    trailer_line_len: usize = 0,
    trailer_name_len: usize = 0,
    trailer_saw_colon: bool = false,
    trailer_saw_cr: bool = false,

    pub fn isDone(self: *const ChunkedDecoder) bool {
        return self.state == .done;
    }

    /// Feeds `input` bytes into the decoder, writing decoded payload bytes into `out`.
    /// Callers should loop while `res.consumed < input.len and !res.done` (e.g. if `out` filled).
    pub fn feed(self: *ChunkedDecoder, input: []const u8, out: []u8) ChunkError!ChunkFeedResult {
        var in_pos: usize = 0;
        var out_pos: usize = 0;

        while (in_pos < input.len) {
            switch (self.state) {
                .done => break,
                .malformed => return error.MalformedChunked,
                .chunk_size_line => {
                    const b = input[in_pos];
                    in_pos += 1;
                    if (b == '\n') {
                        if (self.line_len == 0 or self.line_buf[self.line_len - 1] != '\r') {
                            self.state = .malformed;
                            return error.MalformedChunked;
                        }
                        const size_line = self.line_buf[0 .. self.line_len - 1];
                        self.line_len = 0;
                        const semi = std.mem.indexOfScalar(u8, size_line, ';') orelse size_line.len;
                        const hex_str = if (semi < size_line.len)
                            std.mem.trimEnd(u8, size_line[0..semi], " \t")
                        else
                            size_line[0..semi];
                        const chunk_len = isStrictHexChunkSize(hex_str) orelse {
                            self.state = .malformed;
                            return error.MalformedChunked;
                        };
                        if (semi < size_line.len) {
                            const ext = size_line[semi + 1 ..];
                            if (ext.len == 0) {
                                self.state = .malformed;
                                return error.MalformedChunked;
                            }
                            for (ext) |ec| {
                                if (ec == '\r' or ec == '\n' or ec == 0) {
                                    self.state = .malformed;
                                    return error.MalformedChunked;
                                }
                            }
                        }
                        if (chunk_len == 0) {
                            self.state = .trailers;
                            self.trailer_len = 0;
                            self.line_len = 0;
                            self.trailer_line_len = 0;
                            self.trailer_name_len = 0;
                            self.trailer_saw_colon = false;
                            self.trailer_saw_cr = false;
                        } else {
                            self.chunk_remaining = chunk_len;
                            self.state = .chunk_data;
                        }
                    } else {
                        if (self.line_len >= self.line_buf.len) {
                            self.state = .malformed;
                            return error.ChunkLineTooLong;
                        }
                        self.line_buf[self.line_len] = b;
                        self.line_len += 1;
                    }
                },
                .chunk_data => {
                    const avail_out = out.len - out_pos;
                    if (avail_out == 0) break;
                    const avail_in = input.len - in_pos;
                    const n = @min(self.chunk_remaining, @min(avail_in, avail_out));
                    assert(n > 0);
                    @memcpy(out[out_pos .. out_pos + n], input[in_pos .. in_pos + n]);
                    in_pos += n;
                    out_pos += n;
                    self.chunk_remaining -= n;
                    if (self.chunk_remaining == 0) {
                        self.state = .chunk_data_cr;
                    }
                },
                .chunk_data_cr => {
                    if (input[in_pos] != '\r') {
                        self.state = .malformed;
                        return error.MalformedChunked;
                    }
                    in_pos += 1;
                    self.state = .chunk_data_lf;
                },
                .chunk_data_lf => {
                    if (input[in_pos] != '\n') {
                        self.state = .malformed;
                        return error.MalformedChunked;
                    }
                    in_pos += 1;
                    self.state = .chunk_size_line;
                },
                .trailers => {
                    const b = input[in_pos];
                    in_pos += 1;
                    self.trailer_len += 1;
                    if (self.trailer_len > chunk_trailer_bytes_max) {
                        self.state = .malformed;
                        return error.TrailersTooLarge;
                    }
                    if (self.trailer_saw_cr) {
                        if (b != '\n') {
                            self.state = .malformed;
                            return error.MalformedChunked;
                        }
                        if (self.trailer_line_len == 0) {
                            self.state = .done;
                            break;
                        }
                        if (!self.trailer_saw_colon or self.trailer_name_len == 0) {
                            self.state = .malformed;
                            return error.MalformedChunked;
                        }
                        self.trailer_line_len = 0;
                        self.trailer_name_len = 0;
                        self.trailer_saw_colon = false;
                        self.trailer_saw_cr = false;
                    } else if (b == '\r') {
                        self.trailer_saw_cr = true;
                    } else if (b == '\n') {
                        self.state = .malformed;
                        return error.MalformedChunked;
                    } else {
                        self.trailer_line_len += 1;
                        if (!self.trailer_saw_colon) {
                            if (b == ':') {
                                if (self.trailer_name_len == 0) {
                                    self.state = .malformed;
                                    return error.MalformedChunked;
                                }
                                self.trailer_saw_colon = true;
                            } else if (isTrailerTchar(b)) {
                                self.trailer_name_len += 1;
                            } else {
                                self.state = .malformed;
                                return error.MalformedChunked;
                            }
                        } else if (!isValidTrailerValueByte(b)) {
                            self.state = .malformed;
                            return error.MalformedChunked;
                        }
                    }
                },
            }
        }

        return .{
            .consumed = in_pos,
            .written = out_pos,
            .done = (self.state == .done),
        };
    }
};

pub const SseError = error{
    LineTooLong,
    DataTooLarge,
    EventNameTooLong,
    IdTooLong,
};

pub const SseEvent = struct {
    event: []const u8,
    id: []const u8,
    data: []const u8,
    retry_ms: ?u32,
    is_done: bool,
};

/// Bounded sans-IO Server-Sent Events (`text/event-stream`) incremental decoder.
/// Handles `\n`, `\r\n`, and `\r` line endings, one optional leading UTF-8 BOM
/// (`\xEF\xBB\xBF`) across split reads, multi-line `data:` concatenation,
/// `event:`, `id:`, persistent stream `retry:`, comments (`:`), and `[DONE]` sentinel detection.
pub fn SseDecoder(comptime max_data_bytes: usize) type {
    comptime {
        assert(max_data_bytes >= 64);
    }

    return struct {
        const Self = @This();
        const utf8_bom = [3]u8{ 0xEF, 0xBB, 0xBF };

        line_buf: [max_data_bytes]u8 = @splat(0),
        line_len: usize = 0,
        saw_cr: bool = false,
        bom_state: u8 = 0, // 0..2: matching leading BOM prefix; 3: past stream start

        data_buf: [max_data_bytes]u8 = @splat(0),
        data_len: usize = 0,
        has_data: bool = false,

        event_buf: [128]u8 = @splat(0),
        event_len: usize = 0,

        id_buf: [256]u8 = @splat(0),
        id_len: usize = 0,

        retry_ms: ?u32 = null,

        /// Resets the current in-progress event fields (`data` and `event`),
        /// preserving stream-level `id` and `retry_ms` reconnection state per WHATWG SSE.
        pub fn resetEvent(self: *Self) void {
            self.data_len = 0;
            self.has_data = false;
            self.event_len = 0;
        }

        /// Resets the entire SSE stream state (including `id`, `retry_ms`, and leading-BOM state).
        pub fn resetStream(self: *Self) void {
            self.line_len = 0;
            self.saw_cr = false;
            self.bom_state = 0;
            self.data_len = 0;
            self.has_data = false;
            self.event_len = 0;
            self.id_len = 0;
            self.retry_ms = null;
        }

        fn appendLineByte(self: *Self, b: u8) SseError!void {
            if (self.line_len >= self.line_buf.len) return error.LineTooLong;
            self.line_buf[self.line_len] = b;
            self.line_len += 1;
        }

        fn feedByte(self: *Self, b: u8) SseError!?SseEvent {
            if (self.saw_cr) {
                self.saw_cr = false;
                if (b == '\n') return null;
            }

            if (b == '\r') {
                self.saw_cr = true;
                return try self.processLine();
            } else if (b == '\n') {
                return try self.processLine();
            } else {
                try self.appendLineByte(b);
                return null;
            }
        }

        /// Feeds `input` starting at `cursor.*`, returning the next complete `SseEvent`
        /// (valid until the next `nextEvent` or `resetEvent` call) or `null` if more
        /// bytes are needed. Advances `cursor.*` as bytes are consumed.
        pub fn nextEvent(self: *Self, input: []const u8, cursor: *usize) SseError!?SseEvent {
            while (cursor.* < input.len) {
                const b = input[cursor.*];
                cursor.* += 1;

                if (self.bom_state < 3) {
                    if (b == utf8_bom[self.bom_state]) {
                        self.bom_state += 1;
                        continue;
                    }
                    const prefix_len = self.bom_state;
                    self.bom_state = 3;
                    for (utf8_bom[0..prefix_len]) |pb| {
                        try self.appendLineByte(pb);
                    }
                }

                if (try self.feedByte(b)) |ev| return ev;
            }
            return null;
        }

        fn processLine(self: *Self) SseError!?SseEvent {
            const line = self.line_buf[0..self.line_len];
            self.line_len = 0;

            if (line.len == 0) {
                if (!self.has_data) {
                    self.event_len = 0;
                    return null;
                }
                const data_slice = self.data_buf[0..self.data_len];
                const ev = SseEvent{
                    .event = if (self.event_len > 0) self.event_buf[0..self.event_len] else "message",
                    .id = self.id_buf[0..self.id_len],
                    .data = data_slice,
                    .retry_ms = self.retry_ms,
                    .is_done = std.mem.eql(u8, data_slice, "[DONE]"),
                };
                self.data_len = 0;
                self.has_data = false;
                self.event_len = 0;
                return ev;
            }

            if (line[0] == ':') return null;

            const colon = std.mem.indexOfScalar(u8, line, ':');
            const field = if (colon) |idx| line[0..idx] else line;
            var value: []const u8 = if (colon) |idx| line[idx + 1 ..] else "";
            if (value.len > 0 and value[0] == ' ') {
                value = value[1..];
            }

            if (std.mem.eql(u8, field, "data")) {
                if (self.has_data) {
                    if (self.data_len + 1 > self.data_buf.len) return error.DataTooLarge;
                    self.data_buf[self.data_len] = '\n';
                    self.data_len += 1;
                }
                if (self.data_len + value.len > self.data_buf.len) return error.DataTooLarge;
                @memcpy(self.data_buf[self.data_len .. self.data_len + value.len], value);
                self.data_len += value.len;
                self.has_data = true;
            } else if (std.mem.eql(u8, field, "event")) {
                if (value.len > self.event_buf.len) return error.EventNameTooLong;
                @memcpy(self.event_buf[0..value.len], value);
                self.event_len = value.len;
            } else if (std.mem.eql(u8, field, "id")) {
                if (std.mem.indexOfScalar(u8, value, 0) == null) {
                    if (value.len > self.id_buf.len) return error.IdTooLong;
                    @memcpy(self.id_buf[0..value.len], value);
                    self.id_len = value.len;
                }
            } else if (std.mem.eql(u8, field, "retry")) {
                if (value.len > 0 and isAllAsciiDigits(value)) {
                    if (std.fmt.parseInt(u32, value, 10)) |ms| {
                        self.retry_ms = ms;
                    } else |_| {}
                }
            }
            return null;
        }
    };
}

fn isAllAsciiDigits(s: []const u8) bool {
    for (s) |c| {
        if (c < '0' or c > '9') return false;
    }
    return true;
}

test "ChunkedDecoder decodes split chunk boundaries and trailers" {
    const wire = "5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: ok\r\n\r\n";
    var dec = ChunkedDecoder{};
    var out: [64]u8 = undefined;
    var out_len: usize = 0;

    // Feed 1 byte at a time to stress every state transition.
    for (wire) |byte| {
        const res = try dec.feed(&.{byte}, out[out_len..]);
        try std.testing.expectEqual(@as(usize, 1), res.consumed);
        out_len += res.written;
    }
    try std.testing.expect(dec.isDone());
    try std.testing.expectEqualStrings("hello world", out[0..out_len]);
}

test "ChunkedDecoder handles empty 0-chunk and rejects non-hex sizes or invalid trailers" {
    var dec = ChunkedDecoder{};
    var out: [16]u8 = undefined;
    const res = try dec.feed("0\r\n\r\n", &out);
    try std.testing.expect(res.done);
    try std.testing.expectEqual(@as(usize, 0), res.written);

    var bad1 = ChunkedDecoder{};
    try std.testing.expectError(error.MalformedChunked, bad1.feed("ZZ\r\n", &out));

    var bad2 = ChunkedDecoder{};
    try std.testing.expectError(error.MalformedChunked, bad2.feed("+5\r\nhello\r\n0\r\n\r\n", &out));

    var bad3 = ChunkedDecoder{};
    try std.testing.expectError(error.MalformedChunked, bad3.feed("1_0\r\n", &out));

    var bad4 = ChunkedDecoder{};
    try std.testing.expectError(error.MalformedChunked, bad4.feed(" 5\r\nhello\r\n0\r\n\r\n", &out));

    var bad5 = ChunkedDecoder{};
    try std.testing.expectError(error.MalformedChunked, bad5.feed("0\r\nnot-a-valid-trailer\r\n\r\n", &out));
}

test "SseDecoder parses split leading UTF-8 BOM, persistent retry_ms, multi-line events, and [DONE]" {
    const stream =
        "\xEF\xBB\xBF" ++
        "retry: 1500\n\n" ++
        ": keepalive\n" ++
        "id: 42\r\n" ++
        "event: delta\n" ++
        "data: hello\n" ++
        "data: \xEF\xBB\xBFworld\n\n" ++
        "data: [DONE]\r\n\r\n";

    var sse = SseDecoder(1024){};
    var count: usize = 0;
    var seen_first = false;
    var seen_done = false;

    // Split across 1-byte reads to exercise split leading BOM and line state.
    var off: usize = 0;
    while (off < stream.len) : (off += 1) {
        const chunk = stream[off .. off + 1];
        var cur: usize = 0;
        while (try sse.nextEvent(chunk, &cur)) |ev| {
            count += 1;
            if (!ev.is_done) {
                seen_first = true;
                try std.testing.expectEqualStrings("delta", ev.event);
                try std.testing.expectEqualStrings("42", ev.id);
                try std.testing.expectEqual(@as(?u32, 1500), ev.retry_ms);
                try std.testing.expectEqualStrings("hello\n\xEF\xBB\xBFworld", ev.data);
            } else {
                seen_done = true;
                try std.testing.expectEqualStrings("message", ev.event);
                try std.testing.expectEqual(@as(?u32, 1500), ev.retry_ms);
                try std.testing.expectEqualStrings("[DONE]", ev.data);
            }
        }
    }
    try std.testing.expectEqual(@as(usize, 2), count);
    try std.testing.expect(seen_first and seen_done);

    sse.resetStream();
    try std.testing.expectEqual(@as(?u32, null), sse.retry_ms);
}

test "ChunkedDecoder allows RFC 9112 BWS before chunk-ext semicolon while rejecting trailing whitespace without chunk-ext" {
    var dec = ChunkedDecoder{};
    var out: [32]u8 = undefined;
    const r = try dec.feed("4 \t;ext=val\r\nWiki\r\n0 ;last=1\r\n\r\n", &out);
    try std.testing.expect(dec.isDone());
    try std.testing.expectEqualStrings("Wiki", out[0..r.written]);

    var bad = ChunkedDecoder{};
    try std.testing.expectError(error.MalformedChunked, bad.feed("4 \r\nWiki\r\n0\r\n\r\n", &out));
}

test "ChunkedDecoder accepts leading-zero hex chunk sizes, >128B trailer lines, and rejects invalid tchar/CTL trailers" {
    var out: [64]u8 = undefined;

    // 1. Leading zeros > 16 hex digits are valid RFC 9112 chunk-size tokens when value fits in usize.
    {
        var dec = ChunkedDecoder{};
        const wire = "00000000000000004\r\nWiki\r\n000000000000000000\r\n\r\n";
        const res = try dec.feed(wire, &out);
        try std.testing.expect(res.done);
        try std.testing.expectEqualStrings("Wiki", out[0..res.written]);
    }

    // 2. Single trailer line > 128 bytes succeeds up to chunk_trailer_bytes_max (4096).
    {
        var dec = ChunkedDecoder{};
        const long_val: [300]u8 = @splat('a');
        const wire = "0\r\nX-Long-Trailer: " ++ long_val ++ "\r\n\r\n";
        const res = try dec.feed(wire, &out);
        try std.testing.expect(res.done);
        try std.testing.expectEqual(@as(usize, 0), res.written);
    }

    // 3. Invalid tchar in trailer field-name (e.g. '@') is rejected.
    {
        var dec = ChunkedDecoder{};
        try std.testing.expectError(error.MalformedChunked, dec.feed("0\r\nBad@Name: ok\r\n\r\n", &out));
    }

    // 4. Control character (0x01 or 0x7F) in trailer field-value is rejected.
    {
        var dec = ChunkedDecoder{};
        try std.testing.expectError(error.MalformedChunked, dec.feed("0\r\nX-Test: \x01\r\n\r\n", &out));
    }
}
