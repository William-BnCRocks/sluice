//! Zero-allocation, bounded streaming multipart/form-data parser.
//! `Iterator` splits a body that is already in memory. `Reader` takes the body in pieces
//! of any size, for uploads that do not fit.

const std = @import("std");
const assert = std.debug.assert;

pub const boundary_bytes_max: u32 = 70; // RFC 2046 max boundary length
pub const parts_max: u32 = 128;

pub const Part = struct {
    name: []const u8,
    filename: ?[]const u8,
    content_type: ?[]const u8,
    body: []const u8,
};

pub const ParseError = error{
    InvalidBoundary,
    MalformedPart,
    TooManyParts,
};

/// Iterates the parts of a multipart/form-data body. Every returned slice borrows from
/// `data`; nothing is copied or allocated. Each call scans forward from the previous
/// position, so a full iteration is linear in `data.len` (times at most the delimiter
/// length when comparing candidate delimiter lines).
///
/// A delimiter line (RFC 2046 section 5.1.1) is `--boundary` at the start of the body or
/// right after CRLF, optionally followed by `--` (the close delimiter), then optional
/// SP/HTAB transport padding, then CRLF. The close delimiter may also end at the end of
/// the body without a CRLF. Anything else that merely starts with `--boundary` (in the
/// preamble or inside a part body) is data, not a delimiter.
pub const Iterator = struct {
    boundary: []const u8,
    data: []const u8,
    /// Start of the next part's header block once `state == .parts`.
    pos: usize = 0,
    yielded: u32 = 0,
    state: State = .preamble,

    const State = enum { preamble, parts, done };

    pub fn init(boundary: []const u8, body: []const u8) ParseError!Iterator {
        if (boundary.len == 0 or boundary.len > boundary_bytes_max) {
            return error.InvalidBoundary;
        }
        return .{
            .boundary = boundary,
            .data = body,
        };
    }

    /// Returns the next part, or null once the close delimiter has been reached (and on
    /// every later call).
    pub fn next(self: *Iterator) ParseError!?Part {
        assert(self.boundary.len > 0);
        assert(self.boundary.len <= boundary_bytes_max);

        var marker_buf: [boundary_bytes_max + 4]u8 = undefined;
        const marker = delimiterMarker(&marker_buf, self.boundary);
        // `delim` is `--boundary`; `marker` is `\r\n--boundary`.
        const delim = marker[2..];

        switch (self.state) {
            .done => return null,
            .preamble => {
                const first = firstDelimiterLine(self.data, marker) orelse return error.MalformedPart;
                if (first.closing) {
                    self.state = .done;
                    return null;
                }
                self.pos = first.end;
                self.state = .parts;
            },
            .parts => {},
        }
        assert(self.state == .parts);
        if (self.yielded >= parts_max) return error.TooManyParts;

        var part = Part{
            .name = "",
            .filename = null,
            .content_type = null,
            .body = "",
        };

        // Header lines end at CRLF; the first empty line ends the header block. Only this
        // part's bytes are read: a delimiter line before the blank line is malformed.
        var line_start = self.pos;
        while (true) {
            assert(line_start <= self.data.len);
            const line_end = std.mem.findPos(u8, self.data, line_start, "\r\n") orelse
                return error.MalformedPart;
            const line = self.data[line_start..line_end];
            if (std.mem.findAny(u8, line, "\r\n") != null) return error.MalformedPart;
            if (line.len == 0) {
                line_start = line_end + 2;
                break;
            }
            if (std.mem.startsWith(u8, line, delim) and
                delimiterLineEnd(self.data, line_start + delim.len) != null)
            {
                return error.MalformedPart;
            }
            line_start = line_end + 2;
            try applyHeaderLine(&part, line);
        }
        if (part.name.len == 0) return error.MalformedPart;

        const body_start = line_start;
        // Include the blank line's CRLF in the scan to detect a delimiter
        // that would borrow it. Even an empty body needs its own separator.
        const following = findDelimiterLine(self.data, body_start - 2, marker) orelse
            return error.MalformedPart;
        if (following.crlf < body_start) return error.MalformedPart;
        part.body = self.data[body_start..following.crlf];

        self.pos = following.line.end;
        if (following.line.closing) self.state = .done;
        self.yielded += 1;
        return part;
    }
};

/// Records a `Content-Disposition` or `Content-Type` line in `head`, a `Part` or a
/// `PartHead`. Other lines are ignored.
fn applyHeaderLine(head: anytype, line: []const u8) ParseError!void {
    const colon = std.mem.findScalar(u8, line, ':') orelse return;
    const hname = line[0..colon];
    const hval = std.mem.trim(u8, line[colon + 1 ..], " \t");
    if (std.ascii.eqlIgnoreCase(hname, "Content-Disposition")) {
        const disposition = try parseDisposition(hval);
        if (disposition.name) |n| head.name = n;
        if (disposition.filename) |f| head.filename = f;
    } else if (std.ascii.eqlIgnoreCase(hname, "Content-Type")) {
        head.content_type = hval;
    }
}

/// Limit on one part's header block in `Reader`, including its final blank line.
pub const part_head_bytes_max: u32 = 4096;
/// Limit on SP/HTAB padding after a delimiter in `Reader`.
pub const delimiter_padding_max: u32 = 64;

pub const PartHead = struct {
    name: []const u8 = "",
    filename: ?[]const u8 = null,
    content_type: ?[]const u8 = null,
};

pub const Event = union(enum) {
    /// All of `input` was consumed. Call again with more bytes.
    need_input,
    /// A new part. The slices stay valid until its `part_end`.
    part_begin: PartHead,
    /// Body bytes of the current part, never empty. They borrow `input` or the reader
    /// and stay valid until the next call.
    data: []const u8,
    part_end,
    /// The close delimiter was read. Any epilogue is consumed and ignored.
    end,
};

pub const ReadError = ParseError || error{
    /// A header block exceeds `part_head_bytes_max`.
    HeadersTooLarge,
    /// The input ended before the close delimiter.
    Truncated,
};

/// Incremental multipart/form-data parser for bodies that do not fit in memory.
///
/// Feed input in pieces of any size: `next` advances `input` past what it used, and part
/// data comes back as slices of that input. State is the fixed-size struct itself, so a
/// body of any length takes the same memory. Accepts the grammar `Iterator` accepts,
/// except that a boundary must be printable ASCII without a trailing space, and part
/// headers and delimiter padding are bounded.
///
///     while (true) switch (try reader.next(&input, last)) {
///         .need_input => input = ...,
///         .part_begin => |head| ...,
///         .data => |bytes| ...,
///         .part_end => ...,
///         .end => break,
///     };
pub const Reader = struct {
    /// `\r\n--boundary`.
    marker_buf: [marker_bytes_max]u8,
    marker_len: u8,
    /// Bytes that may still turn out to be a delimiter line, starting at its CR.
    held: [held_bytes_max]u8 = undefined,
    held_len: u8 = 0,
    /// The first two held bytes were not read as data: they stand for the start of the
    /// body, or for the CRLF that ended the part's headers.
    virtual_crlf: bool = false,
    /// The held bytes failed to match and were returned as data by the last call.
    held_returned: bool = false,
    head_buf: [part_head_bytes_max]u8 = undefined,
    head_len: u32 = 0,
    /// Start of the current line in `head_buf`.
    line_start: u32 = 0,
    parts: u32 = 0,
    state: enum { preamble, headers, body, part_ended, last_part_ended, done, failed } = .preamble,

    const marker_bytes_max = boundary_bytes_max + 4;
    /// `--`, padding and CR. The final LF is never held.
    const held_tail_max = "--".len + delimiter_padding_max + "\r".len;
    const held_bytes_max = marker_bytes_max + held_tail_max;

    pub fn init(boundary: []const u8) error{InvalidBoundary}!Reader {
        if (boundary.len == 0 or boundary.len > boundary_bytes_max) return error.InvalidBoundary;
        for (boundary) |c| {
            if (c < ' ' or c > '~') return error.InvalidBoundary;
        }
        if (boundary[boundary.len - 1] == ' ') return error.InvalidBoundary;
        var self: Reader = .{ .marker_buf = undefined, .marker_len = @intCast(boundary.len + 4) };
        _ = delimiterMarker(&self.marker_buf, boundary);
        self.holdVirtualCrlf();
        return self;
    }

    /// Returns the next event and advances `input` past the bytes it used. Set `last` when
    /// no input follows `input`: a body without its close delimiter then fails with
    /// `error.Truncated` instead of asking for more. After an error the reader is unusable.
    pub fn next(self: *Reader, input: *[]const u8, last: bool) ReadError!Event {
        errdefer self.state = .failed;
        if (self.held_returned) {
            self.held_returned = false;
            self.held_len = 0;
        }
        while (true) {
            switch (self.state) {
                .failed => return error.MalformedPart,
                .part_ended => try self.beginHeaders(),
                .last_part_ended => {
                    self.state = .done;
                    return .end;
                },
                .done => {
                    input.* = input.*[input.len..];
                    return .end;
                },
                .headers => {
                    if (try self.readHead(input)) |head| return .{ .part_begin = head };
                    return if (last) error.Truncated else .need_input;
                },
                .preamble, .body => if (try self.scan(input, last)) |event| return event,
            }
        }
    }

    fn marker(self: *const Reader) []const u8 {
        return self.marker_buf[0..self.marker_len];
    }

    fn holdVirtualCrlf(self: *Reader) void {
        self.held[0..2].* = "\r\n".*;
        self.held_len = 2;
        self.virtual_crlf = true;
    }

    fn beginHeaders(self: *Reader) ReadError!void {
        if (self.parts >= parts_max) return error.TooManyParts;
        self.parts += 1;
        self.head_len = 0;
        self.line_start = 0;
        self.state = .headers;
    }

    /// Looks for a delimiter line in the preamble or in a part body. Returns null when the
    /// state changed without an event.
    fn scan(self: *Reader, input: *[]const u8, last: bool) ReadError!?Event {
        const in_body = self.state == .body;
        while (true) {
            if (self.held_len == 0) {
                // Everything before the next CR is data.
                const data = input.*[0 .. std.mem.findScalar(u8, input.*, '\r') orelse input.len];
                input.* = input.*[data.len..];
                if (in_body and data.len > 0) return .{ .data = data };
                if (input.len == 0) return if (last) error.Truncated else .need_input;
                self.held[0] = '\r';
                self.held_len = 1;
                self.virtual_crlf = false;
                input.* = input.*[1..];
                continue;
            }
            if (input.len == 0) {
                if (!last) return .need_input;
                // Only the close delimiter may end the input without CRLF.
                const held = self.held[0..self.held_len];
                if (held.len < self.marker_len) return error.Truncated;
                const line = delimiterLineEnd(held, self.marker_len) orelse return error.Truncated;
                return try self.endLine(line.closing);
            }

            const c = input.*[0];
            if (self.held_len < self.marker_len) {
                if (c == self.marker_buf[self.held_len]) {
                    self.hold(input);
                    continue;
                }
            } else switch (self.afterMarker(c)) {
                .partial => {
                    if (self.held_len - self.marker_len == held_tail_max) return error.MalformedPart;
                    self.hold(input);
                    continue;
                },
                .complete => {
                    const closing = std.mem.startsWith(u8, self.held[self.marker_len..self.held_len], "--");
                    input.* = input.*[1..];
                    return try self.endLine(closing);
                },
                .mismatch => {},
            }

            // Not a delimiter, so the held bytes are data. A CR is held only first or last
            // and the last one is not followed by LF, so no other held byte starts a match.
            const data = self.held[(if (self.virtual_crlf) 2 else 0)..self.held_len];
            if (in_body and data.len > 0) {
                self.held_returned = true;
                return .{ .data = data };
            }
            self.held_len = 0;
        }
    }

    fn hold(self: *Reader, input: *[]const u8) void {
        self.held[self.held_len] = input.*[0];
        self.held_len += 1;
        input.* = input.*[1..];
    }

    /// Checks `c` against an optional `--`, SP/HTAB padding and CRLF after the marker.
    fn afterMarker(self: *const Reader, c: u8) enum { partial, complete, mismatch } {
        const tail = self.held[self.marker_len..self.held_len];
        if (tail.len == 0) return switch (c) {
            '-', ' ', '\t', '\r' => .partial,
            else => .mismatch,
        };
        if (tail.len == 1 and tail[0] == '-') return if (c == '-') .partial else .mismatch;
        if (tail[tail.len - 1] == '\r') return if (c == '\n') .complete else .mismatch;
        return switch (c) {
            ' ', '\t', '\r' => .partial,
            else => .mismatch,
        };
    }

    fn endLine(self: *Reader, closing: bool) ReadError!?Event {
        const in_body = self.state == .body;
        // The delimiter may not reuse the CRLF of the blank line that ended the headers.
        if (in_body and self.virtual_crlf) return error.MalformedPart;
        self.held_len = 0;
        self.state = if (closing) .last_part_ended else .part_ended;
        return if (in_body) .part_end else null;
    }

    /// Collects header lines until the blank line. Returns null when `input` runs out.
    fn readHead(self: *Reader, input: *[]const u8) ReadError!?PartHead {
        while (input.len > 0) {
            const c = input.*[0];
            const after_cr = self.head_len > self.line_start and self.head_buf[self.head_len - 1] == '\r';
            if ((c == '\n') != after_cr) return error.MalformedPart;
            if (self.head_len == self.head_buf.len) return error.HeadersTooLarge;
            self.head_buf[self.head_len] = c;
            self.head_len += 1;
            input.* = input.*[1..];
            if (c != '\n') continue;

            const line = self.head_buf[self.line_start..self.head_len];
            const delim = self.marker()[2..];
            if (std.mem.startsWith(u8, line, delim) and delimiterLineEnd(line, delim.len) != null) {
                return error.MalformedPart;
            }
            self.line_start = self.head_len;
            if (line.len > 2) continue;

            var head: PartHead = .{};
            var lines = std.mem.splitSequence(u8, self.head_buf[0 .. self.head_len - 2], "\r\n");
            while (lines.next()) |complete| try applyHeaderLine(&head, complete);
            if (head.name.len == 0) return error.MalformedPart;
            self.state = .body;
            self.holdVirtualCrlf();
            return head;
        }
        return null;
    }
};

const DelimiterLine = struct {
    /// Index just past the line: after its CRLF, or `data.len` for a close at the end.
    end: usize,
    closing: bool,
};

/// Writes `\r\n--boundary` into `buf` and returns it.
fn delimiterMarker(buf: *[boundary_bytes_max + 4]u8, boundary: []const u8) []const u8 {
    assert(boundary.len > 0);
    assert(boundary.len <= boundary_bytes_max);
    buf[0..4].* = "\r\n--".*;
    @memcpy(buf[4 .. 4 + boundary.len], boundary);
    return buf[0 .. 4 + boundary.len];
}

/// Checks the bytes after a `--boundary` that starts a line: an optional `--`, optional
/// SP/HTAB padding, then CRLF (or the end of `data` after `--`). Returns null when the
/// bytes do not form a delimiter line.
fn delimiterLineEnd(data: []const u8, after_delim: usize) ?DelimiterLine {
    assert(after_delim <= data.len);
    var i = after_delim;
    var closing = false;
    if (i + 2 <= data.len and data[i] == '-' and data[i + 1] == '-') {
        closing = true;
        i += 2;
    }
    while (i < data.len and (data[i] == ' ' or data[i] == '\t')) i += 1;
    if (i == data.len) {
        return if (closing) .{ .end = i, .closing = true } else null;
    }
    if (i + 2 <= data.len and data[i] == '\r' and data[i + 1] == '\n') {
        return .{ .end = i + 2, .closing = closing };
    }
    return null;
}

/// Finds the first delimiter line of the body: at index 0, or after the first CRLF that
/// starts one. Preamble lines that only start with `--boundary` are skipped.
fn firstDelimiterLine(data: []const u8, marker: []const u8) ?DelimiterLine {
    assert(marker.len > 4);
    const delim = marker[2..];
    if (std.mem.startsWith(u8, data, delim)) {
        if (delimiterLineEnd(data, delim.len)) |line| return line;
    }
    const found = findDelimiterLine(data, 0, marker) orelse return null;
    return found.line;
}

/// Finds the first `\r\n--boundary` at or after `start` that begins a delimiter line.
/// `crlf` is the index of its CR, which is where the preceding part body ends.
fn findDelimiterLine(
    data: []const u8,
    start: usize,
    marker: []const u8,
) ?struct { crlf: usize, line: DelimiterLine } {
    assert(start <= data.len);
    assert(marker.len > 4);
    assert(marker[0] == '\r');

    // Each CR is compared against the marker at most once, so the scan is bounded by
    // `data.len * marker.len` and is linear for a fixed boundary.
    var from = start;
    while (std.mem.findScalarPos(u8, data, from, '\r')) |cr| {
        if (std.mem.startsWith(u8, data[cr..], marker)) {
            if (delimiterLineEnd(data, cr + marker.len)) |line| {
                return .{ .crlf = cr, .line = line };
            }
        }
        from = cr + 1;
    }
    return null;
}

const Disposition = struct {
    name: ?[]const u8 = null,
    filename: ?[]const u8 = null,
};

/// Parses the `name` and `filename` parameters of a Content-Disposition value. The value is
/// a `;`-separated list of RFC 2045 `token [= (token | quoted-string)]` with optional SP/HTAB
/// around each item and `=`; empty items are ignored. Only `name="` and `filename="` written
/// exactly so are known, the first of each wins, and values are borrowed raw (no unescaping).
///
/// HTML form submission percent-encodes `"` and sends `\` literally, so the whole value is
/// first parsed with known values ending at the first `"` (`C:\dir\`). Only if that fails is
/// it parsed once more with RFC 9110 quoted-pairs in known values too (`a\"b`). Other
/// parameters always use quoted-pairs. Two forward passes, so linear in the value length.
fn parseDisposition(header_val: []const u8) ParseError!Disposition {
    return parseParams(header_val, .html) orelse parseParams(header_val, .rfc) orelse
        error.MalformedPart;
}

fn parseParams(s: []const u8, known_values: enum { html, rfc }) ?Disposition {
    var result: Disposition = .{};
    var pos: usize = 0;
    while (true) {
        pos = skipSpaces(s, pos);
        const param_start = pos;
        while (pos < s.len and isTokenByte(s[pos])) pos += 1;
        const param = s[param_start..pos];
        pos = skipSpaces(s, pos);
        if (pos < s.len and s[pos] == '=') {
            if (param.len == 0) return null;
            // Known names need exactly `name="`; with whitespace around `=` they are extensions.
            const tight = pos == param_start + param.len and pos + 1 < s.len and s[pos + 1] == '"';
            pos = skipSpaces(s, pos + 1);
            if (pos < s.len and s[pos] == '"') {
                const slot: ?*?[]const u8 = if (!tight)
                    null
                else if (std.mem.eql(u8, param, "name"))
                    &result.name
                else if (std.mem.eql(u8, param, "filename"))
                    &result.filename
                else
                    null;
                const close = (if (slot != null and known_values == .html)
                    std.mem.findScalarPos(u8, s, pos + 1, '"')
                else
                    quotedStringClose(s, pos + 1)) orelse return null;
                if (slot) |known| {
                    if (known.* == null) known.* = s[pos + 1 .. close];
                }
                pos = close + 1;
            } else {
                const value_start = pos;
                while (pos < s.len and isTokenByte(s[pos])) pos += 1;
                if (pos == value_start) return null;
            }
        }
        pos = skipSpaces(s, pos);
        if (pos == s.len) return result;
        if (s[pos] != ';') return null;
        pos += 1;
    }
}

fn skipSpaces(s: []const u8, pos: usize) usize {
    var i = pos;
    while (i < s.len and (s[i] == ' ' or s[i] == '\t')) i += 1;
    return i;
}

/// RFC 2045 MIME token byte: printable US-ASCII except SPACE and tspecials.
fn isTokenByte(c: u8) bool {
    return c > ' ' and c < 0x7f and std.mem.findScalar(u8, "()<>@,;:\\\"/[]?=", c) == null;
}

/// Returns the index of the `"` closing a quoted-string whose content starts at `start`
/// (just past the opening `"`), honouring `\` quoted-pairs, or null if it is unterminated.
fn quotedStringClose(s: []const u8, start: usize) ?usize {
    assert(start >= 1);
    assert(start <= s.len);
    assert(s[start - 1] == '"');

    var i = start;
    while (i < s.len) {
        switch (s[i]) {
            '"' => return i,
            '\\' => {
                // A trailing backslash has no byte to escape: the string is unterminated.
                if (i + 1 >= s.len) return null;
                i += 2;
            },
            else => i += 1,
        }
    }
    return null;
}

test "multipart Iterator streams form fields and file parts with zero allocation" {
    const body =
        "--abc123\r\n" ++
        "Content-Disposition: form-data; name=\"title\"\r\n\r\n" ++
        "hello\r\n" ++
        "--abc123\r\n" ++
        "Content-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n" ++
        "Content-Type: text/plain\r\n\r\n" ++
        "file-bytes-here\r\n" ++
        "--abc123--\r\n";

    var it = try Iterator.init("abc123", body);
    const p1 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("title", p1.name);
    try std.testing.expect(p1.filename == null);
    try std.testing.expectEqualStrings("hello", p1.body);

    const p2 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("file", p2.name);
    try std.testing.expectEqualStrings("a.txt", p2.filename.?);
    try std.testing.expectEqualStrings("text/plain", p2.content_type.?);
    try std.testing.expectEqualStrings("file-bytes-here", p2.body);

    try std.testing.expect((try it.next()) == null);
}

test "multipart Content-Disposition matches whole parameter names in any order" {
    const body =
        "--b\r\n" ++
        "Content-Disposition: form-data; filename=\"a; b.txt\"; name=\"upload\"\r\n\r\n" ++
        "x\r\n" ++
        "--b\r\n" ++
        "Content-Disposition: form-data; filename=\"name=\";name=\"field\"\r\n\r\n" ++
        "y\r\n" ++
        "--b\r\n" ++
        "Content-Disposition: form-data; filename=\"only.bin\"\r\n\r\n" ++
        "z\r\n" ++
        "--b--\r\n";

    var it = try Iterator.init("b", body);
    const p1 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("upload", p1.name);
    try std.testing.expectEqualStrings("a; b.txt", p1.filename.?);
    try std.testing.expectEqualStrings("x", p1.body);
    // Values are borrowed from the request body, not copied.
    const body_start = @intFromPtr(body.ptr);
    try std.testing.expect(@intFromPtr(p1.name.ptr) >= body_start);
    try std.testing.expect(@intFromPtr(p1.name.ptr) + p1.name.len <= body_start + body.len);
    try std.testing.expectEqualStrings("\"upload\"", (p1.name.ptr - 1)[0 .. p1.name.len + 2]);

    const p2 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("field", p2.name);
    try std.testing.expectEqualStrings("name=", p2.filename.?);

    // A filename alone is not a field name.
    try std.testing.expectError(error.MalformedPart, it.next());
}

test "multipart Content-Disposition keeps malformed parameter handling" {
    const unterminated =
        "--b\r\n" ++
        "Content-Disposition: form-data; name=\"open\r\n\r\n" ++
        "x\r\n" ++
        "--b--\r\n";
    var it_open = try Iterator.init("b", unterminated);
    try std.testing.expectError(error.MalformedPart, it_open.next());

    const empty =
        "--b\r\n" ++
        "Content-Disposition: form-data; name=\"\"\r\n\r\n" ++
        "x\r\n" ++
        "--b--\r\n";
    var it_empty = try Iterator.init("b", empty);
    try std.testing.expectError(error.MalformedPart, it_empty.next());

    const bare =
        "--b\r\n" ++
        "Content-Disposition:   name=\"bare\"\r\n\r\n" ++
        "x\r\n" ++
        "--b--\r\n";
    var it_bare = try Iterator.init("b", bare);
    const p = (try it_bare.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("bare", p.name);
}

test "multipart Content-Disposition skips quoted-pairs in other parameters" {
    const body =
        "--b\r\n" ++
        "Content-Disposition: form-data; custom=\"a\\\"b\"; name=\"field\"\r\n\r\n" ++
        "x\r\n" ++
        "--b\r\n" ++
        "Content-Disposition: form-data; filename=\"q\\\"; name=\\\"evil\\\".txt\"; name=\"real\"\r\n\r\n" ++
        "y\r\n" ++
        "--b\r\n" ++
        "Content-Disposition: form-data; custom=\"x\\;y\\\\\"; filename=\"f.bin\"; name=\"up\"\r\n\r\n" ++
        "z\r\n" ++
        "--b\r\n" ++
        "Content-Disposition: form-data; name=\"a\\\"b\"; filename=\"c\\\"d.txt\"\r\n\r\n" ++
        "w\r\n" ++
        "--b--\r\n";

    var it = try Iterator.init("b", body);
    const p1 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("field", p1.name);
    try std.testing.expect(p1.filename == null);
    try std.testing.expectEqualStrings("x", p1.body);

    // `name=\"evil...` is not a valid parameter, so the filename is read with quoted-pairs
    // and its escaped quote and `;` never start a match.
    const p2 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("real", p2.name);
    try std.testing.expectEqualStrings("q\\\"; name=\\\"evil\\\".txt", p2.filename.?);
    try std.testing.expectEqualStrings("y", p2.body);

    // An escaped `;` and an escaped backslash right before the closing quote.
    const p3 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("up", p3.name);
    try std.testing.expectEqualStrings("f.bin", p3.filename.?);

    // Matched values run to the unescaped closing quote and stay raw and borrowed.
    const p4 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("a\\\"b", p4.name);
    try std.testing.expectEqualStrings("c\\\"d.txt", p4.filename.?);
    const body_start = @intFromPtr(body.ptr);
    try std.testing.expect(@intFromPtr(p4.name.ptr) >= body_start);
    try std.testing.expect(@intFromPtr(p4.name.ptr) + p4.name.len <= body_start + body.len);

    try std.testing.expect((try it.next()) == null);
}

test "multipart Content-Disposition rejects quoted-strings without a closing quote" {
    // The escaped quote does not close `custom`, so `name="` lies inside its value.
    const escaped_close =
        "--b\r\n" ++
        "Content-Disposition: form-data; custom=\"a\\\"; name=\"x\r\n\r\n" ++
        "x\r\n" ++
        "--b--\r\n";
    var it_close = try Iterator.init("b", escaped_close);
    try std.testing.expectError(error.MalformedPart, it_close.next());

    // A backslash as the final header byte inside a quoted name.
    const trailing_backslash =
        "--b\r\n" ++
        "Content-Disposition: form-data; name=\"x\\\r\n\r\n" ++
        "x\r\n" ++
        "--b--\r\n";
    var it_trail = try Iterator.init("b", trailing_backslash);
    try std.testing.expectError(error.MalformedPart, it_trail.next());

    // An unterminated filename fails even though name is fine.
    const open_filename =
        "--b\r\n" ++
        "Content-Disposition: form-data; name=\"f\"; filename=\"a.txt\r\n\r\n" ++
        "x\r\n" ++
        "--b--\r\n";
    var it_file = try Iterator.init("b", open_filename);
    try std.testing.expectError(error.MalformedPart, it_file.next());

    // An unterminated unknown parameter after name fails too.
    const open_custom =
        "--b\r\n" ++
        "Content-Disposition: form-data; name=\"f\"; custom=\"a\\\"\r\n\r\n" ++
        "x\r\n" ++
        "--b--\r\n";
    var it_custom = try Iterator.init("b", open_custom);
    try std.testing.expectError(error.MalformedPart, it_custom.next());
}

test "multipart Content-Disposition accepts HTML values ending in a backslash" {
    const body =
        "--b\r\n" ++
        "Content-Disposition: form-data; name=\"x\\\"\r\n\r\n" ++
        "1\r\n" ++
        "--b\r\n" ++
        "Content-Disposition: form-data; name=\"n\\\"; filename=\"C:\\dir\\\"\r\n\r\n" ++
        "2\r\n" ++
        "--b\r\n" ++
        "Content-Disposition: form-data; filename=\"C:\\dir\\\"; name=\"n\\\"\r\n\r\n" ++
        "3\r\n" ++
        "--b\r\n" ++
        "Content-Disposition: form-data; filename=\"up\\\";name=\"f\" \t\r\n\r\n" ++
        "4\r\n" ++
        "--b\r\n" ++
        "Content-Disposition: form-data; name=\"a\\\";b\"\r\n\r\n" ++
        "5\r\n" ++
        "--b--\r\n";

    var it = try Iterator.init("b", body);
    const p1 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("x\\", p1.name);
    try std.testing.expectEqualStrings("1", p1.body);

    const p2 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("n\\", p2.name);
    try std.testing.expectEqualStrings("C:\\dir\\", p2.filename.?);

    const p3 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("n\\", p3.name);
    try std.testing.expectEqualStrings("C:\\dir\\", p3.filename.?);
    const body_start = @intFromPtr(body.ptr);
    try std.testing.expect(@intFromPtr(p3.filename.?.ptr) >= body_start);
    try std.testing.expect(@intFromPtr(p3.filename.?.ptr) + p3.filename.?.len <= body_start + body.len);

    const p4 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("f", p4.name);
    try std.testing.expectEqualStrings("up\\", p4.filename.?);

    // `;b"` is not a parameter, so only the quoted-pair reading of the header is valid.
    const p5 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("a\\\";b", p5.name);
    try std.testing.expect(p5.filename == null);

    try std.testing.expect((try it.next()) == null);
}

test "multipart Content-Disposition does not let a backslash value swallow the next parameter" {
    const body =
        "--b\r\n" ++
        "Content-Disposition: form-data; name=\"field\\\"; filename=\";notes.txt\"\r\n\r\n" ++
        "1\r\n" ++
        "--b\r\n" ++
        "Content-Disposition: form-data; filename=\"C:\\dir\\\";name=\" \t;notes\"\r\n\r\n" ++
        "2\r\n" ++
        "--b\r\n" ++
        "Content-Disposition: form-data; name=\"a\\\" \t; filename=\"\"  \r\n\r\n" ++
        "3\r\n" ++
        "--b\r\n" ++
        "Content-Disposition: form-data; filename=\"\" ;  name=\"d\\\" \t\r\n\r\n" ++
        "4\r\n" ++
        "--b--\r\n";

    var it = try Iterator.init("b", body);
    const p1 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("field\\", p1.name);
    try std.testing.expectEqualStrings(";notes.txt", p1.filename.?);

    const p2 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings(" \t;notes", p2.name);
    try std.testing.expectEqualStrings("C:\\dir\\", p2.filename.?);

    const p3 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("a\\", p3.name);
    try std.testing.expectEqualStrings("", p3.filename.?);

    const p4 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("d\\", p4.name);
    try std.testing.expectEqualStrings("", p4.filename.?);

    try std.testing.expect((try it.next()) == null);

    // ` junk` cannot follow the browser value, and the quoted-pair value is unterminated.
    const trailing = "--b\r\nContent-Disposition: form-data; name=\"x\\\" junk\r\n\r\nv\r\n--b--\r\n";
    var it_trailing = try Iterator.init("b", trailing);
    try std.testing.expectError(error.MalformedPart, it_trailing.next());
}

test "multipart Content-Disposition falls back to quoted-pairs only when the browser reading fails" {
    const body =
        "--b\r\n" ++
        "Content-Disposition: form-data; name=\"f\"; filename=\"old\\\"; draft=one.txt\"\r\n\r\n" ++
        "1\r\n" ++
        "--b\r\n" ++
        "Content-Disposition: form-data; filename=\"old\\\"; draft=one.txt\"; name=\"f\"\r\n\r\n" ++
        "2\r\n" ++
        "--b\r\n" ++
        "Content-Disposition: form-data; filename=\"C:\\d\\\"; draft=\"x\\\"y\"; name=\"f\\\"\r\n\r\n" ++
        "3\r\n" ++
        "--b\r\n" ++
        "Content-Disposition: form-data; name=\"f\"; filename=\"old\\\"; draft=\"one.txt\"\r\n\r\n" ++
        "4\r\n" ++
        "--b--\r\n";

    var it = try Iterator.init("b", body);
    // `draft=one.txt"` is not a parameter, so the legacy quoted-pair reading applies.
    const p1 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("f", p1.name);
    try std.testing.expectEqualStrings("old\\\"; draft=one.txt", p1.filename.?);
    const p2 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("f", p2.name);
    try std.testing.expectEqualStrings("old\\\"; draft=one.txt", p2.filename.?);
    const body_start = @intFromPtr(body.ptr);
    try std.testing.expect(@intFromPtr(p2.filename.?.ptr) >= body_start);
    try std.testing.expect(@intFromPtr(p2.filename.?.ptr) + p2.filename.?.len <= body_start + body.len);

    // Browser values beside a quoted extension, which keeps its own quoted-pairs.
    const p3 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("f\\", p3.name);
    try std.testing.expectEqualStrings("C:\\d\\", p3.filename.?);

    // Both readings are valid here; the browser one wins and `draft` is an extension.
    const p4 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("f", p4.name);
    try std.testing.expectEqualStrings("old\\", p4.filename.?);

    try std.testing.expect((try it.next()) == null);

    // Token and bare items are fine; a token value cannot be followed by stray bytes.
    const tokens = "--b\r\nContent-Disposition: form-data; size=12; x; name=\"t\";\r\n\r\nv\r\n--b--\r\n";
    var it_tokens = try Iterator.init("b", tokens);
    const p_tokens = (try it_tokens.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("t", p_tokens.name);
    const stray = "--b\r\nContent-Disposition: form-data; size=1 2; name=\"t\"\r\n\r\nv\r\n--b--\r\n";
    var it_stray = try Iterator.init("b", stray);
    try std.testing.expectError(error.MalformedPart, it_stray.next());
}

test "multipart Content-Disposition tokens follow RFC 2045" {
    // Exhaustive ASCII: printable bytes except SPACE and tspecials are token bytes.
    for (0..128) |i| {
        const c: u8 = @intCast(i);
        const tspecial = std.mem.findScalar(u8, "()<>@,;:\\\"/[]?=", c) != null;
        try std.testing.expectEqual(c > ' ' and c < 0x7f and !tspecial, isTokenByte(c));
    }
    try std.testing.expect(!isTokenByte(0x80));
    try std.testing.expect(!isTokenByte(0xff));

    // MIME-token extensions, with optional whitespace around `=`, leave name and filename alone.
    const body =
        "--b\r\n" ++
        "Content-Disposition: form-data; revision={draft}; name=\"f\"; x{1}~ =\t{a}|b; " ++
        "filename=\"a.txt\"; q = \"z\"\r\n\r\n" ++
        "1\r\n" ++
        "--b\r\n" ++
        "Content-Disposition: form-data; name = \"ext\"; name=\"real\"\r\n\r\n" ++
        "2\r\n" ++
        "--b--\r\n";
    var it = try Iterator.init("b", body);
    const p1 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("f", p1.name);
    try std.testing.expectEqualStrings("a.txt", p1.filename.?);
    // Known names must be written exactly `name="`; the spaced one is an extension.
    const p2 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("real", p2.name);
    try std.testing.expect(p2.filename == null);
    try std.testing.expect((try it.next()) == null);

    // A tspecial is still not a token byte.
    const bad = "--b\r\nContent-Disposition: form-data; v=a/b; name=\"t\"\r\n\r\nv\r\n--b--\r\n";
    var it_bad = try Iterator.init("b", bad);
    try std.testing.expectError(error.MalformedPart, it_bad.next());
}

test "multipart delimiter lines must be exact" {
    const body =
        "--bX not a delimiter\r\n" ++
        "--b-- neither\r\n" ++
        "--b \t\r\n" ++
        "Content-Disposition: form-data; name=\"bin\"\r\n\r\n" ++
        "a\r\n--bb\r\n--b--x\r\n--b-\r\n--\r\n" ++
        "\r\n--b\t\r\n" ++
        "Content-Disposition: form-data; name=\"empty\"\r\n\r\n" ++
        "\r\n--b-- \t";

    var it = try Iterator.init("b", body);
    const p1 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("bin", p1.name);
    try std.testing.expectEqualStrings("a\r\n--bb\r\n--b--x\r\n--b-\r\n--\r\n", p1.body);
    const body_start = @intFromPtr(body.ptr);
    try std.testing.expect(@intFromPtr(p1.body.ptr) >= body_start);
    try std.testing.expect(@intFromPtr(p1.body.ptr) + p1.body.len <= body_start + body.len);

    const p2 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("empty", p2.name);
    try std.testing.expectEqualStrings("", p2.body);

    try std.testing.expect((try it.next()) == null);
    try std.testing.expect((try it.next()) == null);

    // A close delimiter may end the body without CRLF; a plain delimiter may not.
    const closed_at_eof = "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv\r\n--b--";
    var it_eof = try Iterator.init("b", closed_at_eof);
    const p_eof = (try it_eof.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("v", p_eof.body);
    try std.testing.expect((try it_eof.next()) == null);

    const open_at_eof = "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv\r\n--b";
    var it_open = try Iterator.init("b", open_at_eof);
    try std.testing.expectError(error.MalformedPart, it_open.next());

    // A body with no parts at all.
    var it_none = try Iterator.init("b", "preamble\r\n--b--\r\nepilogue");
    try std.testing.expect((try it_none.next()) == null);
    try std.testing.expect((try it_none.next()) == null);

    var it_missing = try Iterator.init("b", "--bc\r\n");
    try std.testing.expectError(error.MalformedPart, it_missing.next());
}

test "multipart rejects a delimiter that borrows the header terminator" {
    const prefix = "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n";
    inline for (.{
        "--b\r\nContent-Disposition: form-data; name=\"c\"\r\n\r\nsecret\r\n--b--\r\n",
        "--b--\r\n",
        "--b-- \t",
    }) |suffix| {
        var it = try Iterator.init("b", prefix ++ suffix);
        try std.testing.expectError(error.MalformedPart, it.next());
    }
    // A near match and bare line breaks remain legal body bytes.
    const data = "--b--x\rvalue\n";
    var it = try Iterator.init("b", prefix ++ data ++ "\r\n--b--");
    try std.testing.expectEqualStrings(data, (try it.next()).?.body);
}

test "multipart rejects bare CR or LF in part headers" {
    inline for (.{
        "Content-Disposition: form-data; name=\"first\nsecond\"",
        "Content-Disposition: form-data; name=\"a\"\r\nContent-Type: text/plain\rvalue",
        "X-Foo: x\ny\r\nContent-Disposition: form-data; name=\"a\"",
    }) |headers| {
        var it = try Iterator.init("b", "--b\r\n" ++ headers ++ "\r\n\r\nv\r\n--b--");
        try std.testing.expectError(error.MalformedPart, it.next());
    }
}

test "multipart headers stay within their part" {
    // The first part has no blank line before the next delimiter; its headers must not be
    // completed from the second part.
    const borrowed =
        "--b\r\n" ++
        "X-Note: 1\r\n" ++
        "--b\r\n" ++
        "Content-Disposition: form-data; name=\"n\"\r\n\r\n" ++
        "v\r\n" ++
        "--b--\r\n";
    var it_borrowed = try Iterator.init("b", borrowed);
    try std.testing.expectError(error.MalformedPart, it_borrowed.next());

    const delimiter_first = "--b\r\n--b\r\nContent-Disposition: form-data; name=\"n\"\r\n\r\nv\r\n--b--\r\n";
    var it_first = try Iterator.init("b", delimiter_first);
    try std.testing.expectError(error.MalformedPart, it_first.next());

    const headerless = "--b\r\n\r\nv\r\n--b--\r\n";
    var it_headerless = try Iterator.init("b", headerless);
    try std.testing.expectError(error.MalformedPart, it_headerless.next());

    const nameless = "--b\r\nContent-Type: text/plain\r\n\r\nv\r\n--b--\r\n";
    var it_nameless = try Iterator.init("b", nameless);
    try std.testing.expectError(error.MalformedPart, it_nameless.next());

    // A header-looking line inside a body is body data, not a header.
    const body_lines =
        "--b\r\n" ++
        "Content-Disposition: form-data; name=\"n\"\r\n\r\n" ++
        "Content-Type: text/evil\r\n\r\n" ++
        "\r\n--b--\r\n";
    var it_lines = try Iterator.init("b", body_lines);
    const p = (try it_lines.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expect(p.content_type == null);
    try std.testing.expectEqualStrings("Content-Type: text/evil\r\n\r\n", p.body);
    try std.testing.expect((try it_lines.next()) == null);
}

test "multipart accepts exactly parts_max parts and rejects one more" {
    const part_bytes_max = 64;
    var buf: [(parts_max + 1) * part_bytes_max + 8]u8 = undefined;
    var len: usize = 0;
    for (0..parts_max + 1) |i| {
        const written = try std.fmt.bufPrint(
            buf[len..],
            "--b\r\nContent-Disposition: form-data; name=\"f{d}\"\r\n\r\nv\r\n",
            .{i},
        );
        assert(written.len <= part_bytes_max);
        len += written.len;
        if (i + 1 == parts_max) {
            const at_max = len;
            @memcpy(buf[at_max .. at_max + 5], "--b--");
            var it = try Iterator.init("b", buf[0 .. at_max + 5]);
            var count: u32 = 0;
            while (try it.next()) |_| count += 1;
            try std.testing.expectEqual(parts_max, count);
            try std.testing.expect((try it.next()) == null);
        }
    }
    @memcpy(buf[len .. len + 5], "--b--");
    var it_over = try Iterator.init("b", buf[0 .. len + 5]);
    for (0..parts_max) |_| {
        _ = (try it_over.next()) orelse return error.TestUnexpectedResult;
    }
    try std.testing.expectError(error.TooManyParts, it_over.next());
}

test "fuzz multipart Iterator never crashes" {
    try std.testing.fuzz({}, struct {
        fn run(_: void, smith: *std.testing.Smith) anyerror!void {
            var buf: [512]u8 = undefined;
            const len = smith.sliceWithHash(&buf, 2);
            var it = Iterator.init("bnd", buf[0..len]) catch return;
            for (0..16) |_| {
                const p = it.next() catch break;
                if (p == null) break;
            }
        }
    }.run, .{});
}

/// Runs `Reader` over `body` split into `step`-byte pieces and checks it against `Iterator`.
fn expectReaderMatchesIterator(boundary: []const u8, body: []const u8, step: usize) !void {
    var it = try Iterator.init(boundary, body);
    var reader = try Reader.init(boundary);
    var expected: ?Part = null;
    var got: usize = 0;
    var fed: usize = 0;
    var input: []const u8 = "";
    while (true) switch (try reader.next(&input, fed == body.len)) {
        .need_input => {
            try std.testing.expectEqual(0, input.len);
            input = body[fed..@min(fed + step, body.len)];
            fed += input.len;
        },
        .part_begin => |head| {
            expected = (try it.next()) orelse return error.TestUnexpectedResult;
            got = 0;
            try std.testing.expectEqualStrings(expected.?.name, head.name);
            try std.testing.expectEqualDeep(expected.?.filename, head.filename);
            try std.testing.expectEqualDeep(expected.?.content_type, head.content_type);
        },
        .data => |bytes| {
            try std.testing.expect(bytes.len > 0 and got + bytes.len <= expected.?.body.len);
            try std.testing.expectEqualSlices(u8, expected.?.body[got..][0..bytes.len], bytes);
            got += bytes.len;
        },
        .part_end => {
            try std.testing.expectEqual(expected.?.body.len, got);
            expected = null;
        },
        .end => break,
    };
    try std.testing.expect(expected == null);
    try std.testing.expect((try it.next()) == null);
}

/// Feeds all of `body` in `step`-byte pieces and discards the events.
fn drainReader(boundary: []const u8, body: []const u8, step: usize) ReadError!void {
    var reader = try Reader.init(boundary);
    var fed: usize = 0;
    var input: []const u8 = "";
    while (true) switch (try reader.next(&input, fed == body.len)) {
        .need_input => {
            input = body[fed..@min(fed + step, body.len)];
            fed += input.len;
        },
        .end => return,
        else => {},
    };
}

test "multipart Reader yields the same parts at every split size" {
    var binary: [256]u8 = undefined;
    for (&binary, 0..) |*b, i| b.* = @intCast(i);
    const field = "\r\nContent-Disposition: form-data; name=";
    var buf: [2048]u8 = undefined;
    const bodies = [_][]const u8{
        try std.fmt.bufPrint(&buf, "preamble\r\n--b" ++ field ++ "\"title\"\r\n\r\nhello\r\n--b" ++ field ++
            "\"up\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\nX-Other: 1\r\n\r\n{s}\r\n--b--\r\nepilogue", .{&binary}),
        "--b" ++ field ++ "\"empty\"\r\n\r\n\r\n--b--",
        // Near misses of the delimiter stay in the body.
        "--bX\r\n--b-- no\r\n--b \t" ++ field ++ "\"near\"\r\n\r\n" ++
            "--b--x\r\r\n\r\n-\r\n--\r\n--bb\r\n--b-\r\n--b \r\r\n--b--\rx\r\n\r\n--b-- \t",
        "--b--",
        "no parts\r\n--b--\r\n",
    };
    for (bodies) |body| {
        for (1..body.len + 1) |step| try expectReaderMatchesIterator("b", body, step);
    }
    const long: [boundary_bytes_max]u8 = @splat('x');
    const long_body = "--" ++ long ++ field ++ "\"n\"\r\n\r\n\r\n--" ++ long[1..].* ++ "\r\n--" ++ long ++ "--";
    for (1..long_body.len + 1) |step| try expectReaderMatchesIterator(&long, long_body, step);
}

test "multipart Reader streams a part far larger than its own state" {
    var reader = try Reader.init("b");
    var input: []const u8 = "--b\r\nContent-Disposition: form-data; name=\"big\"\r\n\r\n";
    try std.testing.expectEqualStrings("big", (try reader.next(&input, false)).part_begin.name);
    // Every piece ends inside a possible delimiter.
    const piece = @as([1021]u8, @splat('z')) ++ "\r\n-";
    var total: usize = 0;
    for (0..4096) |_| {
        input = piece;
        while (true) switch (try reader.next(&input, false)) {
            .data => |bytes| total += bytes.len,
            .need_input => break,
            else => return error.TestUnexpectedResult,
        };
    }
    input = "\r\n--b--";
    while (true) switch (try reader.next(&input, true)) {
        .data => |bytes| total += bytes.len,
        .part_end => break,
        else => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqual(4096 * piece.len, total);
    try std.testing.expect(total > 512 * @sizeOf(Reader));
    try std.testing.expect(try reader.next(&input, true) == .end);
}

test "multipart Reader rejects bad boundaries, oversized heads and truncated input" {
    const t = std.testing;
    try t.expectError(error.InvalidBoundary, Reader.init(""));
    try t.expectError(error.InvalidBoundary, Reader.init(&@as([boundary_bytes_max + 1]u8, @splat('x'))));
    try t.expectError(error.InvalidBoundary, Reader.init("a\r\nb"));
    try t.expectError(error.InvalidBoundary, Reader.init("a "));

    const name = "--b\r\nContent-Disposition: form-data; name=\"n\"\r\n";
    const whole = name ++ "\r\nvalue\r\n--b--";
    for (0..whole.len) |len| {
        for ([_]usize{ 1, whole.len }) |step| try t.expectError(error.Truncated, drainReader("b", whole[0..len], step));
    }
    // A plain delimiter needs its CRLF even at the end of the input.
    try t.expectError(error.Truncated, drainReader("b", name ++ "\r\nv\r\n--b", 1));

    const oversized = name ++ "X-Pad: " ++ @as([part_head_bytes_max]u8, @splat('p')) ++ "\r\n\r\nv\r\n--b--";
    const padded = name ++ "\r\nv\r\n--b" ++ @as([delimiter_padding_max + 3]u8, @splat(' ')) ++ "\r\n";
    for ([_]usize{ 1, 7, oversized.len }) |step| {
        try t.expectError(error.HeadersTooLarge, drainReader("b", oversized, step));
        try t.expectError(error.MalformedPart, drainReader("b", padded, step));
        for ([_][]const u8{
            "--b\r\n\r\nv\r\n--b--",
            "--b\r\nContent-Type: text/plain\r\n\r\nv\r\n--b--",
            "--b\r\nContent-Disposition: form-data; name=\"open\r\n\r\nv\r\n--b--",
            "--b\r\nContent-Disposition: form-data; name=\"a\nb\"\r\n\r\nv\r\n--b--",
            "--b\r\nX: a\rb\r\nContent-Disposition: form-data; name=\"n\"\r\n\r\nv\r\n--b--",
            "--b\r\nX-Note: 1\r\n--b\r\nContent-Disposition: form-data; name=\"n\"\r\n\r\nv\r\n--b--",
            name ++ "\r\n--b--\r\n",
            name ++ "\r\n--b-- \t",
        }) |bad| try t.expectError(error.MalformedPart, drainReader("b", bad, step));
    }

    // An error is final.
    var reader = try Reader.init("b");
    var input: []const u8 = "--b\r\n\r\n";
    try t.expectError(error.MalformedPart, reader.next(&input, false));
    input = whole;
    try t.expectError(error.MalformedPart, reader.next(&input, true));
}

test "multipart Reader accepts parts_max parts and rejects one more" {
    const part = "--b\r\nContent-Disposition: form-data; name=\"n\"\r\n\r\nv\r\n";
    var buf: [(parts_max + 1) * part.len + 5]u8 = undefined;
    for (0..parts_max + 1) |i| buf[i * part.len ..][0..part.len].* = part.*;
    buf[buf.len - 5 ..].* = "--b--".*;
    try std.testing.expectError(error.TooManyParts, drainReader("b", &buf, 100));
    // Dropping the first part leaves exactly the limit.
    try drainReader("b", buf[part.len..], 100);
}

test "fuzz multipart Reader agrees with Iterator" {
    try std.testing.fuzz({}, struct {
        fn run(_: void, smith: *std.testing.Smith) anyerror!void {
            // Too short to reach the bounds that only `Reader` has.
            var buf: [64]u8 = undefined;
            const len = smith.sliceWithHash(&buf, 4);
            var it = try Iterator.init("b", buf[0..len]);
            for (0..parts_max) |_| {
                const part = it.next() catch {
                    drainReader("b", buf[0..len], 1) catch return;
                    return error.TestUnexpectedResult;
                };
                if (part == null) break;
            }
            try expectReaderMatchesIterator("b", buf[0..len], 1);
        }
    }.run, .{});
}
