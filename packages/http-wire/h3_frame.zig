//! h3_frame: HTTP/3 frame headers, stream types, settings and error codes
//! (RFC 9114 Sections 6 to 8), and the QUIC variable-length integers under them.
//!
//! Readers accept input split at any octet and never look past what they need.

const std = @import("std");
const assert = std.debug.assert;

pub const varint_max = std.math.maxInt(u62);
pub const varint_len_max = 8;

pub fn varintLen(value: u62) usize {
    return if (value < 1 << 6) 1 else if (value < 1 << 14) 2 else if (value < 1 << 30) 4 else 8;
}

/// Writes `value` in its shortest form and returns the length.
pub fn encodeVarint(value: u62, out: []u8) usize {
    const len = varintLen(value);
    const tagged = @as(u64, value) << @intCast(64 - 8 * len) | @as(u64, @ctz(len)) << 62;
    var octets: [8]u8 = undefined;
    std.mem.writeInt(u64, &octets, tagged, .big);
    @memcpy(out[0..len], octets[0..len]);
    return len;
}

/// One variable-length integer (RFC 9000 Section 16) that arrives in pieces.
pub const VarintReader = struct {
    value: u62 = 0,
    /// Octets still to come; zero between integers.
    left: u4 = 0,

    pub fn idle(reader: *const VarintReader) bool {
        return reader.left == 0;
    }

    /// Takes octets from `in` up to the end of the integer, which it returns
    /// once complete. The reader is then ready for the next one.
    pub fn feed(reader: *VarintReader, in: *[]const u8) ?u62 {
        while (in.len > 0) {
            const octet = in.*[0];
            in.* = in.*[1..];
            if (reader.left == 0) {
                reader.value = octet & 0x3f;
                reader.left = @as(u4, 1) << @intCast(octet >> 6);
            } else {
                // At most 6 + 7 * 8 bits.
                reader.value = reader.value << 8 | octet;
            }
            reader.left -= 1;
            if (reader.left == 0) return reader.value;
        }
        return null;
    }
};

pub const FrameType = enum(u62) {
    data = 0x00,
    headers = 0x01,
    cancel_push = 0x03,
    settings = 0x04,
    push_promise = 0x05,
    goaway = 0x07,
    max_push_id = 0x0d,
    /// RFC 9218 Section 7.2.
    priority_update_request = 0xf0700,
    priority_update_push = 0xf0701,
    /// PRIORITY, PING, WINDOW_UPDATE and CONTINUATION of HTTP/2, which must not
    /// appear (RFC 9114 Section 7.2.8).
    h2_priority = 0x02,
    h2_ping = 0x06,
    h2_window_update = 0x08,
    h2_continuation = 0x09,
    /// Reserved types of the form 0x1f * N + 0x21 and extensions we do not
    /// know, all of which are ignored.
    _,
};

pub const StreamType = enum(u62) {
    control = 0x00,
    push = 0x01,
    qpack_encoder = 0x02,
    qpack_decoder = 0x03,
    _,
};

pub const Setting = enum(u62) {
    qpack_max_table_capacity = 0x01,
    max_field_section_size = 0x06,
    qpack_blocked_streams = 0x07,
    /// RFC 9220.
    enable_connect_protocol = 0x08,
    /// RFC 9297.
    h3_datagram = 0x33,
    _,

    /// HTTP/2 settings without an HTTP/3 meaning (RFC 9114 Section 7.2.4.1).
    pub fn isForbidden(setting: Setting) bool {
        return switch (@backingInt(setting)) {
            0x00, 0x02, 0x03, 0x04, 0x05 => true,
            else => false,
        };
    }
};

/// RFC 9114 Section 8.1 and RFC 9204 Section 6.
pub const ErrorCode = enum(u62) {
    no_error = 0x0100,
    general_protocol_error = 0x0101,
    internal_error = 0x0102,
    stream_creation_error = 0x0103,
    closed_critical_stream = 0x0104,
    frame_unexpected = 0x0105,
    frame_error = 0x0106,
    excessive_load = 0x0107,
    id_error = 0x0108,
    settings_error = 0x0109,
    missing_settings = 0x010a,
    request_rejected = 0x010b,
    request_cancelled = 0x010c,
    request_incomplete = 0x010d,
    message_error = 0x010e,
    connect_error = 0x010f,
    version_fallback = 0x0110,
    qpack_decompression_failed = 0x0200,
    qpack_encoder_stream_error = 0x0201,
    qpack_decoder_stream_error = 0x0202,
    _,
};

pub const FrameHeader = struct { type: FrameType, len: u62 };
pub const frame_header_len_max = 2 * varint_len_max;

/// Writes a frame header and returns its length.
pub fn encodeFrameHeader(header: FrameHeader, out: []u8) usize {
    const len = encodeVarint(@backingInt(header.type), out);
    return len + encodeVarint(header.len, out[len..]);
}

/// Reads frame headers split at any octet.
pub const FrameHeaderReader = struct {
    varint: VarintReader = .{},
    type: ?FrameType = null,

    /// Whether the stream may end here without cutting a frame.
    pub fn idle(reader: *const FrameHeaderReader) bool {
        return reader.type == null and reader.varint.idle();
    }

    pub fn feed(reader: *FrameHeaderReader, in: *[]const u8) ?FrameHeader {
        const frame_type = reader.type orelse blk: {
            reader.type = @fromBackingInt(reader.varint.feed(in) orelse return null);
            break :blk reader.type.?;
        };
        const len = reader.varint.feed(in) orelse return null;
        reader.type = null;
        return .{ .type = frame_type, .len = len };
    }
};

const testing = std.testing;

test "integers from RFC 9000 Appendix A.1" {
    const cases = [_]struct { u62, []const u8 }{
        .{ 151_288_809_941_952_652, "\xc2\x19\x7c\x5e\xff\x14\xe8\x8c" },
        .{ 494_878_333, "\x9d\x7f\x3e\x7d" },
        .{ 15_293, "\x7b\xbd" },
        .{ 37, "\x25" },
        .{ 0, "\x00" },
        .{ varint_max, &@as([8]u8, @splat(0xff)) },
    };
    for (cases) |case| {
        var out: [8]u8 = undefined;
        try testing.expectEqualSlices(u8, case[1], out[0..encodeVarint(case[0], &out)]);
        var reader: VarintReader = .{};
        for (case[1], 1..) |octet, count| {
            var in: []const u8 = &.{octet};
            const value = reader.feed(&in);
            try testing.expectEqual(if (count == case[1].len) case[0] else null, value);
            try testing.expectEqual(count == case[1].len, reader.idle());
        }
    }
    // A longer form of a small value is valid.
    var in: []const u8 = "\x40\x25rest";
    var reader: VarintReader = .{};
    try testing.expectEqual(37, reader.feed(&in).?);
    try testing.expectEqualStrings("rest", in);
}

test "integer lengths change at the documented limits" {
    for ([_]struct { u62, usize }{
        .{ 63, 1 },            .{ 64, 2 },      .{ 16_383, 2 }, .{ 16_384, 4 },
        .{ (1 << 30) - 1, 4 }, .{ 1 << 30, 8 },
    }) |case| {
        var out: [8]u8 = undefined;
        try testing.expectEqual(case[1], encodeVarint(case[0], &out));
        var in: []const u8 = out[0..case[1]];
        var reader: VarintReader = .{};
        try testing.expectEqual(case[0], reader.feed(&in).?);
    }
}

test "frame headers may be cut anywhere" {
    var wire: [frame_header_len_max]u8 = undefined;
    const header: FrameHeader = .{ .type = @fromBackingInt(0x1f * 7 + 0x21), .len = 70_000 };
    const len = encodeFrameHeader(header, &wire);
    for (0..len + 1) |cut| {
        var reader: FrameHeaderReader = .{};
        try testing.expect(reader.idle());
        var in: []const u8 = wire[0..cut];
        if (reader.feed(&in)) |whole| {
            try testing.expectEqual(len, cut);
            try testing.expectEqual(header, whole);
            continue;
        }
        try testing.expectEqual(cut == 0, reader.idle());
        in = wire[cut..len];
        try testing.expectEqual(header, reader.feed(&in).?);
        try testing.expect(reader.idle());
    }
}
