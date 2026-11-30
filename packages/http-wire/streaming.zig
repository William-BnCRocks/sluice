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
    trailer_tail: [4]u8 = @splat(0),
    trailer_tail_len: u8 = 0,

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
                        const hex_str = std.mem.trim(u8, size_line[0..semi], " \t");
                        if (hex_str.len == 0) {
                            self.state = .malformed;
                            return error.MalformedChunked;
                        }
                        const chunk_len = std.fmt.parseInt(usize, hex_str, 16) catch {
                            self.state = .malformed;
                            return error.MalformedChunked;
                        };
                        if (chunk_len == 0) {
                            self.state = .trailers;
                            self.trailer_len = 0;
                            self.trailer_tail_len = 0;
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
                    if (self.trailer_tail_len < 4) {
                        self.trailer_tail[self.trailer_tail_len] = b;
                        self.trailer_tail_len += 1;
                    } else {
                        self.trailer_tail[0] = self.trailer_tail[1];
                        self.trailer_tail[1] = self.trailer_tail[2];
                        self.trailer_tail[2] = self.trailer_tail[3];
                        self.trailer_tail[3] = b;
                    }
                    // Immediate `\r\n` with no trailer headers terminates `0\r\n\r\n`.
                    if (self.trailer_len == 2 and self.trailer_tail[0] == '\r' and self.trailer_tail[1] == '\n') {
                        self.state = .done;
                        break;
                    }
                    // Trailer headers terminate with `\r\n\r\n`.
                    if (self.trailer_tail_len == 4 and std.mem.eql(u8, &self.trailer_tail, "\r\n\r\n")) {
                        self.state = .done;
                        break;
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
/// Handles `\n`, `\r\n`, and `\r` line endings, multi-line `data:` concatenation,
/// `event:`, `id:`, `retry:`, comments (`:`), and `[DONE]` sentinel detection.
pub fn SseDecoder(comptime max_data_bytes: usize) type {
    comptime {
        assert(max_data_bytes >= 64);
    }

    return struct {
        const Self = @This();

        line_buf: [max_data_bytes]u8 = @splat(0),
        line_len: usize = 0,
        saw_cr: bool = false,

        data_buf: [max_data_bytes]u8 = @splat(0),
        data_len: usize = 0,
        has_data: bool = false,

        event_buf: [128]u8 = @splat(0),
        event_len: usize = 0,

        id_buf: [256]u8 = @splat(0),
        id_len: usize = 0,

        retry_ms: ?u32 = null,

        pub fn resetEvent(self: *Self) void {
            self.data_len = 0;
            self.has_data = false;
            self.event_len = 0;
            self.retry_ms = null;
        }

        /// Feeds `input` starting at `cursor.*`, returning the next complete `SseEvent`
        /// (valid until the next `nextEvent` or `resetEvent` call) or `null` if more
        /// bytes are needed. Advances `cursor.*` as bytes are consumed.
        pub fn nextEvent(self: *Self, input: []const u8, cursor: *usize) SseError!?SseEvent {
            while (cursor.* < input.len) {
                const b = input[cursor.*];
                cursor.* += 1;

                if (self.saw_cr) {
                    self.saw_cr = false;
                    if (b == '\n') continue;
                }

                if (b == '\r') {
                    self.saw_cr = true;
                    if (try self.processLine()) |ev| return ev;
                } else if (b == '\n') {
                    if (try self.processLine()) |ev| return ev;
                } else {
                    if (self.line_len >= self.line_buf.len) return error.LineTooLong;
                    self.line_buf[self.line_len] = b;
                    self.line_len += 1;
                }
            }
            return null;
        }

        fn processLine(self: *Self) SseError!?SseEvent {
            const line = self.line_buf[0..self.line_len];
            self.line_len = 0;

            if (line.len == 0) {
                if (!self.has_data) {
                    self.event_len = 0;
                    self.retry_ms = null;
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
                self.retry_ms = null;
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
                if (std.fmt.parseInt(u32, value, 10)) |ms| {
                    self.retry_ms = ms;
                } else |_| {}
            }
            return null;
        }
    };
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

test "ChunkedDecoder handles empty 0-chunk and rejects malformed framing" {
    var dec = ChunkedDecoder{};
    var out: [16]u8 = undefined;
    const res = try dec.feed("0\r\n\r\n", &out);
    try std.testing.expect(res.done);
    try std.testing.expectEqual(@as(usize, 0), res.written);

    var bad = ChunkedDecoder{};
    try std.testing.expectError(error.MalformedChunked, bad.feed("ZZ\r\n", &out));
}

test "SseDecoder parses split multi-line events, id, retry, and [DONE]" {
    const stream =
        ": keepalive\n" ++
        "id: 42\r\n" ++
        "event: delta\n" ++
        "retry: 1500\n" ++
        "data: hello\n" ++
        "data: world\n\n" ++
        "data: [DONE]\r\n\r\n";

    var sse = SseDecoder(1024){};
    var count: usize = 0;
    var seen_first = false;
    var seen_done = false;

    // Split across arbitrary 7-byte TCP chunks.
    var off: usize = 0;
    while (off < stream.len) {
        const end = @min(off + 7, stream.len);
        const chunk = stream[off..end];
        off = end;

        var cur: usize = 0;
        while (try sse.nextEvent(chunk, &cur)) |ev| {
            count += 1;
            if (!ev.is_done) {
                seen_first = true;
                try std.testing.expectEqualStrings("delta", ev.event);
                try std.testing.expectEqualStrings("42", ev.id);
                try std.testing.expectEqual(@as(?u32, 1500), ev.retry_ms);
                try std.testing.expectEqualStrings("hello\nworld", ev.data);
            } else {
                seen_done = true;
                try std.testing.expectEqualStrings("message", ev.event);
                try std.testing.expectEqualStrings("[DONE]", ev.data);
            }
        }
    }
    try std.testing.expectEqual(@as(usize, 2), count);
    try std.testing.expect(seen_first and seen_done);
}
