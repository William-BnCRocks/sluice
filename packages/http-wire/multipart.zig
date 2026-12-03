//! Zero-allocation, bounded streaming multipart/form-data parser.
//! Yields parts incrementally without buffering entire uploads in RAM.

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

            const colon = std.mem.findScalar(u8, line, ':') orelse continue;
            const hname = line[0..colon];
            const hval = std.mem.trim(u8, line[colon + 1 ..], " \t");
            if (std.ascii.eqlIgnoreCase(hname, "Content-Disposition")) {
                const disposition = try parseDisposition(hval);
                if (disposition.name) |n| part.name = n;
                if (disposition.filename) |f| part.filename = f;
            } else if (std.ascii.eqlIgnoreCase(hname, "Content-Type")) {
                part.content_type = hval;
            }
        }
        if (part.name.len == 0) return error.MalformedPart;

        const body_start = line_start;
        const following = findDelimiterLine(self.data, body_start, marker) orelse
            return error.MalformedPart;
        assert(following.crlf >= body_start);
        part.body = self.data[body_start..following.crlf];

        self.pos = following.line.end;
        if (following.line.closing) self.state = .done;
        self.yielded += 1;
        return part;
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

const KnownParam = enum { name, filename };

/// Parses the `name` and `filename` parameters of a Content-Disposition value in a single
/// forward pass. Parameters are recognised only at the start of the value or after `;` and
/// optional SP/HTAB, and only in the exact form `name="` / `filename="`. The first
/// occurrence of each parameter wins. Values are borrowed raw (no unescaping).
///
/// Other parameters' quoted values are RFC 9110 quoted-strings: `\` escapes the next byte
/// and the value is skipped whole, so a `;` or `name="` inside it never starts a match.
///
/// `name` and `filename` values follow `knownValueClose`, which also accepts the HTML form
/// encoding where `\` is a literal byte. The same rule applies whether the parameter is
/// being extracted or merely skipped, so recognition does not depend on which one a caller
/// wants. Any quoted value without a closing quote is `MalformedPart`.
fn parseDisposition(header_val: []const u8) ParseError!Disposition {
    var result: Disposition = .{};
    var pos: usize = 0;
    while (pos < header_val.len) {
        while (pos < header_val.len and (header_val[pos] == ' ' or header_val[pos] == '\t')) {
            pos += 1;
        }
        if (knownParamAt(header_val, pos)) |known| {
            const prefix_len: usize = switch (known) {
                .name => "name=\"".len,
                .filename => "filename=\"".len,
            };
            const value_start = pos + prefix_len;
            const close = try knownValueClose(header_val, value_start);
            assert(close >= value_start);
            const value = header_val[value_start..close];
            switch (known) {
                .name => if (result.name == null) {
                    result.name = value;
                },
                .filename => if (result.filename == null) {
                    result.filename = value;
                },
            }
            pos = close + 1;
        }
        // Skip the rest of this parameter, including any quoted value, up to the next `;`.
        while (pos < header_val.len and header_val[pos] != ';') {
            if (header_val[pos] == '"') {
                const close = quotedStringClose(header_val, pos + 1) orelse
                    return error.MalformedPart;
                pos = close + 1;
            } else {
                pos += 1;
            }
        }
        pos += 1;
    }
    return result;
}

fn knownParamAt(header_val: []const u8, pos: usize) ?KnownParam {
    assert(pos <= header_val.len);
    const rest = header_val[pos..];
    if (std.mem.startsWith(u8, rest, "name=\"")) return .name;
    if (std.mem.startsWith(u8, rest, "filename=\"")) return .filename;
    return null;
}

/// Returns the index of the `"` closing a `name` or `filename` value that starts at
/// `start`, or `MalformedPart` when there is no `"` at all.
///
/// Two readings exist. HTML form submission escapes only CR, LF and `"` (as `%0D`, `%0A`,
/// `%22`), so `\` is literal and the value ends at the first `"`, which is how a value
/// such as `C:\dir\` arrives. RFC 9110 treats `\"` as a quoted-pair, so the value ends at
/// the first unescaped `"`. When the two disagree, the precedence is:
///
/// 1. the quoted-pair close, if it exists and is followed by optional SP/HTAB and then `;`
///    or the end of the header (keeps `name="a\"b"` and `filename="x\"; y\".txt"` whole);
/// 2. otherwise the first `"`, if it is followed the same way (so `name="x\"` and
///    `filename="C:\dir\"; name="f"` yield `x\` and `C:\dir\`);
/// 3. otherwise the quoted-pair close if it exists, else the first `"`; any trailing bytes
///    up to the next `;` are then skipped as part of this parameter.
///
/// A value where both readings end cleanly, such as `name="a\";b"`, is genuinely
/// ambiguous; rule 1 resolves it to the longer quoted-pair value `a\";b`.
///
/// Linear overall: a `name="`/`filename="` opener always has an unescaped `"`, so the
/// quoted-pair scan from one known value never crosses the opening quote of a later one,
/// and the scans from different known values cover disjoint ranges.
fn knownValueClose(header_val: []const u8, start: usize) ParseError!usize {
    assert(start >= 1);
    assert(header_val[start - 1] == '"');

    const first_quote = std.mem.findScalarPos(u8, header_val, start, '"') orelse
        return error.MalformedPart;
    const unescaped = quotedStringClose(header_val, start);
    if (unescaped) |close| {
        assert(close >= first_quote);
        if (close == first_quote) return close;
        if (endsParameter(header_val, close + 1)) return close;
    }
    if (endsParameter(header_val, first_quote + 1)) return first_quote;
    return unescaped orelse first_quote;
}

/// True when only SP/HTAB lie between `pos` and the next `;` or the end of `s`.
fn endsParameter(s: []const u8, pos: usize) bool {
    assert(pos <= s.len);
    var i = pos;
    while (i < s.len and (s[i] == ' ' or s[i] == '\t')) i += 1;
    return i == s.len or s[i] == ';';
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

    // An escaped quote and `;` inside a filename placed before name never start a match.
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

    // Both readings end cleanly: the quoted-pair reading takes precedence.
    const p5 = (try it.next()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("a\\\";b", p5.name);
    try std.testing.expect(p5.filename == null);

    try std.testing.expect((try it.next()) == null);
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
