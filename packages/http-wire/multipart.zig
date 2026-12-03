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

pub const Iterator = struct {
    boundary: []const u8,
    data: []const u8,
    pos: u32 = 0,
    yielded: u32 = 0,
    started: bool = false,

    pub fn init(boundary: []const u8, body: []const u8) ParseError!Iterator {
        if (boundary.len == 0 or boundary.len > boundary_bytes_max) {
            return error.InvalidBoundary;
        }
        return .{
            .boundary = boundary,
            .data = body,
        };
    }

    pub fn next(self: *Iterator) ParseError!?Part {
        if (self.yielded >= parts_max) return error.TooManyParts;

        var delim_buf: [boundary_bytes_max + 4]u8 = undefined;
        delim_buf[0] = '-';
        delim_buf[1] = '-';
        @memcpy(delim_buf[2 .. 2 + self.boundary.len], self.boundary);
        const delim = delim_buf[0 .. 2 + self.boundary.len];

        if (!self.started) {
            const first = std.mem.indexOf(u8, self.data, delim) orelse return error.MalformedPart;
            self.pos = @intCast(first + delim.len);
            self.started = true;
        }

        if (self.pos + 2 > self.data.len) return error.MalformedPart;
        if (self.data[self.pos] == '-' and self.data[self.pos + 1] == '-') {
            return null;
        }
        if (self.data[self.pos] != '\r' or self.data[self.pos + 1] != '\n') {
            return error.MalformedPart;
        }
        self.pos += 2;

        const hdr_end_rel = std.mem.indexOf(u8, self.data[self.pos..], "\r\n\r\n") orelse return error.MalformedPart;
        const hdr_block = self.data[self.pos .. self.pos + hdr_end_rel];
        const body_start: u32 = self.pos + @as(u32, @intCast(hdr_end_rel)) + 4;

        var next_buf: [boundary_bytes_max + 4]u8 = undefined;
        next_buf[0] = '\r';
        next_buf[1] = '\n';
        @memcpy(next_buf[2 .. 2 + delim.len], delim);
        const next_marker = next_buf[0 .. 2 + delim.len];

        const next_rel = std.mem.indexOf(u8, self.data[body_start..], next_marker) orelse return error.MalformedPart;
        const body_end: u32 = body_start + @as(u32, @intCast(next_rel));
        self.pos = body_end + @as(u32, @intCast(next_marker.len));

        var part = Part{
            .name = "",
            .filename = null,
            .content_type = null,
            .body = self.data[body_start..body_end],
        };

        var lines = std.mem.splitSequence(u8, hdr_block, "\r\n");
        while (lines.next()) |line| {
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            const hname = line[0..colon];
            const hval = std.mem.trim(u8, line[colon + 1 ..], " \t");
            if (std.ascii.eqlIgnoreCase(hname, "Content-Disposition")) {
                if (extractParam(hval, "name=\"")) |n| part.name = n;
                if (extractParam(hval, "filename=\"")) |f| part.filename = f;
            } else if (std.ascii.eqlIgnoreCase(hname, "Content-Type")) {
                part.content_type = hval;
            }
        }

        if (part.name.len == 0) return error.MalformedPart;
        self.yielded += 1;
        return part;
    }
};

/// Returns the quoted value of the first parameter that starts exactly with `prefix`
/// (`name="` or `filename="`) at the start of `header_val` or after a `;` and optional
/// whitespace. The value runs to the next `"` and is borrowed from `header_val`. Quoted
/// values of other parameters are skipped whole, so `filename="name=..."` or a `;` inside a
/// quoted value never starts a match. An unterminated quote yields null.
fn extractParam(header_val: []const u8, prefix: []const u8) ?[]const u8 {
    assert(prefix.len >= 2);
    assert(prefix[prefix.len - 1] == '"');

    var pos: usize = 0;
    while (pos < header_val.len) {
        while (pos < header_val.len and (header_val[pos] == ' ' or header_val[pos] == '\t')) {
            pos += 1;
        }
        if (std.mem.startsWith(u8, header_val[pos..], prefix)) {
            const val_start = pos + prefix.len;
            const end_rel = std.mem.indexOfScalar(u8, header_val[val_start..], '"') orelse
                return null;
            return header_val[val_start .. val_start + end_rel];
        }
        // Skip the rest of this parameter, including any quoted value, up to the next `;`.
        while (pos < header_val.len and header_val[pos] != ';') {
            if (header_val[pos] == '"') {
                const close_rel = std.mem.indexOfScalar(u8, header_val[pos + 1 ..], '"') orelse
                    return null;
                pos += close_rel + 2;
            } else {
                pos += 1;
            }
        }
        pos += 1;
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
