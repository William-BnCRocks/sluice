//! h2_frame: HTTP/2 frame headers and payloads (RFC 9113 Sections 4 and 6).
//!
//! This layer checks what a frame alone determines: its length, its stream
//! identifier and its padding. Rules that depend on connection or stream state
//! belong to the session. Nothing here allocates or keeps state.

const std = @import("std");
const assert = std.debug.assert;

pub const client_preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
pub const header_len = 9;
/// SETTINGS_MAX_FRAME_SIZE limits (RFC 9113 Section 6.5.2).
pub const payload_len_min_limit = 1 << 14;
pub const payload_len_max_limit = (1 << 24) - 1;
pub const window_max = std.math.maxInt(u31);
pub const default_window = 65_535;

pub const Type = enum(u8) {
    data = 0,
    headers = 1,
    priority = 2,
    rst_stream = 3,
    settings = 4,
    push_promise = 5,
    ping = 6,
    goaway = 7,
    window_update = 8,
    continuation = 9,
    /// Extension frames, which receivers ignore.
    _,
};

/// RFC 9113 Section 7. Unknown codes are kept as received, so `@tagName` and
/// `{t}` panic on them; use `std.enums.tagName`.
pub const ErrorCode = enum(u32) {
    no_error = 0,
    protocol_error = 1,
    internal_error = 2,
    flow_control_error = 3,
    settings_timeout = 4,
    stream_closed = 5,
    frame_size_error = 6,
    refused_stream = 7,
    cancel = 8,
    compression_error = 9,
    connect_error = 10,
    enhance_your_calm = 11,
    inadequate_security = 12,
    http_1_1_required = 13,
    _,
};

pub const Setting = enum(u16) {
    header_table_size = 1,
    enable_push = 2,
    max_concurrent_streams = 3,
    initial_window_size = 4,
    max_frame_size = 5,
    max_header_list_size = 6,
    enable_connect_protocol = 8,
    no_rfc7540_priorities = 9,
    /// Unknown settings, which receivers ignore.
    _,
};

/// Flag bits. The meaning of a bit depends on the frame type.
pub const flag = struct {
    pub const end_stream: u8 = 0x1;
    /// SETTINGS and PING.
    pub const ack: u8 = 0x1;
    pub const end_headers: u8 = 0x4;
    pub const padded: u8 = 0x8;
    pub const priority: u8 = 0x20;
};

pub const Error = error{
    /// FRAME_SIZE_ERROR for the connection.
    FrameSize,
    /// PROTOCOL_ERROR for the connection.
    Protocol,
};

pub const Header = struct {
    len: u24,
    type: Type,
    flags: u8 = 0,
    stream: u31 = 0,

    pub fn parse(raw: *const [header_len]u8) Header {
        return .{
            .len = std.mem.readInt(u24, raw[0..3], .big),
            .type = @fromBackingInt(raw[3]),
            .flags = raw[4],
            // The reserved bit is ignored when received.
            .stream = @truncate(std.mem.readInt(u32, raw[5..9], .big)),
        };
    }

    pub fn write(header: Header, out: *[header_len]u8) void {
        std.mem.writeInt(u24, out[0..3], header.len, .big);
        out[3] = @backingInt(header.type);
        out[4] = header.flags;
        std.mem.writeInt(u32, out[5..9], header.stream, .big);
    }

    pub fn has(header: Header, bit: u8) bool {
        return header.flags & bit != 0;
    }

    /// Checks the length and stream identifier before any payload is read.
    /// PRIORITY with a wrong length passes, since that is only a stream error
    /// (RFC 9113 Section 6.3); `Priority.parse` reports it.
    pub fn check(header: Header, payload_len_max: u32) Error!void {
        if (header.len > payload_len_max) return error.FrameSize;
        const on_stream = header.stream != 0;
        switch (header.type) {
            .data, .continuation => if (!on_stream) return error.Protocol,
            .headers, .push_promise => {
                if (!on_stream) return error.Protocol;
                if (header.len < header.fixedLen()) return error.FrameSize;
            },
            .priority => if (!on_stream) return error.Protocol,
            .rst_stream => {
                if (!on_stream) return error.Protocol;
                if (header.len != 4) return error.FrameSize;
            },
            .settings => {
                if (on_stream) return error.Protocol;
                if (header.len % SettingsIterator.entry_len != 0) return error.FrameSize;
                if (header.has(flag.ack) and header.len != 0) return error.FrameSize;
            },
            .ping => {
                if (on_stream) return error.Protocol;
                if (header.len != 8) return error.FrameSize;
            },
            .goaway => {
                if (on_stream) return error.Protocol;
                if (header.len < 8) return error.FrameSize;
            },
            .window_update => if (header.len != 4) return error.FrameSize,
            _ => {},
        }
        if (header.type == .data and header.has(flag.padded) and header.len == 0) return error.FrameSize;
    }

    /// Octets before the content of a DATA, HEADERS or PUSH_PROMISE payload: the
    /// pad length, priority and promised stream fields.
    pub fn fixedLen(header: Header) u24 {
        var len: u24 = 0;
        switch (header.type) {
            .data, .headers, .push_promise => if (header.has(flag.padded)) {
                len += 1;
            },
            else => {},
        }
        if (header.type == .headers and header.has(flag.priority)) len += Priority.len;
        if (header.type == .push_promise) len += 4;
        return len;
    }
};

/// Content length and padding of a DATA, HEADERS or PUSH_PROMISE frame.
pub const Padding = struct {
    content_len: u24,
    pad_len: u8,

    /// `pad_len` is the first payload octet when the PADDED flag is set. Padding
    /// that covers the whole content or more is a connection error.
    pub fn parse(header: Header, pad_len: u8) Error!Padding {
        assert(header.len >= header.fixedLen());
        const room = header.len - header.fixedLen();
        const padding: u8 = if (header.has(flag.padded)) pad_len else 0;
        if (padding > room) return error.Protocol;
        return .{ .content_len = room - padding, .pad_len = padding };
    }
};

/// The deprecated priority signal (RFC 9113 Section 5.3.2).
pub const Priority = struct {
    dependency: u31 = 0,
    exclusive: bool = false,
    /// The value on the wire, one less than the weight.
    weight: u8 = 15,

    pub const len = 5;

    pub fn parse(payload: []const u8) error{FrameSize}!Priority {
        if (payload.len != len) return error.FrameSize;
        const word = std.mem.readInt(u32, payload[0..4], .big);
        return .{ .dependency = @truncate(word), .exclusive = word >> 31 != 0, .weight = payload[4] };
    }

    pub fn write(priority: Priority, out: *[len]u8) void {
        const word = @as(u32, @intFromBool(priority.exclusive)) << 31 | priority.dependency;
        std.mem.writeInt(u32, out[0..4], word, .big);
        out[4] = priority.weight;
    }
};

pub const SettingValue = struct {
    id: Setting,
    value: u32,

    /// Checks the range that RFC 9113 Section 6.5.2 gives the setting.
    pub fn check(setting: SettingValue) error{ Protocol, FlowControl }!void {
        switch (setting.id) {
            .enable_push, .enable_connect_protocol, .no_rfc7540_priorities => if (setting.value > 1) return error.Protocol,
            .initial_window_size => if (setting.value > window_max) return error.FlowControl,
            .max_frame_size => if (setting.value < payload_len_min_limit or setting.value > payload_len_max_limit) {
                return error.Protocol;
            },
            else => {},
        }
    }
};

pub const SettingsIterator = struct {
    payload: []const u8,

    pub const entry_len = 6;

    pub fn next(iterator: *SettingsIterator) ?SettingValue {
        if (iterator.payload.len < entry_len) return null;
        const entry = iterator.payload[0..entry_len];
        iterator.payload = iterator.payload[entry_len..];
        return .{
            .id = @fromBackingInt(std.mem.readInt(u16, entry[0..2], .big)),
            .value = std.mem.readInt(u32, entry[2..6], .big),
        };
    }
};

pub const GoAway = struct {
    last_stream: u31,
    code: ErrorCode,
    debug: []const u8 = "",

    pub fn parse(payload: []const u8) error{FrameSize}!GoAway {
        if (payload.len < 8) return error.FrameSize;
        return .{
            .last_stream = readStream(payload[0..4]),
            .code = @fromBackingInt(std.mem.readInt(u32, payload[4..8], .big)),
            .debug = payload[8..],
        };
    }
};

/// Reads the 31-bit value of WINDOW_UPDATE, PUSH_PROMISE and GOAWAY.
pub fn readStream(raw: *const [4]u8) u31 {
    return @truncate(std.mem.readInt(u32, raw, .big));
}

pub fn readErrorCode(raw: *const [4]u8) ErrorCode {
    return @fromBackingInt(std.mem.readInt(u32, raw, .big));
}

// Writers for whole control frames. Each returns the bytes it wrote.

pub const ping_len = header_len + 8;
pub const rst_stream_len = header_len + 4;
pub const window_update_len = header_len + 4;
pub const goaway_len = header_len + 8;

pub fn settingsLen(count: usize) usize {
    return header_len + count * SettingsIterator.entry_len;
}

/// Writes the settings in the order given; clients are recognised by it.
pub fn writeSettings(settings: []const SettingValue, out: []u8) []u8 {
    const frame = out[0..settingsLen(settings.len)];
    (Header{ .len = @intCast(frame.len - header_len), .type = .settings }).write(frame[0..header_len]);
    for (settings, 0..) |setting, index| {
        const entry = frame[settingsLen(index)..][0..SettingsIterator.entry_len];
        std.mem.writeInt(u16, entry[0..2], @backingInt(setting.id), .big);
        std.mem.writeInt(u32, entry[2..6], setting.value, .big);
    }
    return frame;
}

pub fn writeSettingsAck(out: *[header_len]u8) void {
    (Header{ .len = 0, .type = .settings, .flags = flag.ack }).write(out);
}

pub fn writePing(data: [8]u8, ack: bool, out: *[ping_len]u8) void {
    (Header{ .len = 8, .type = .ping, .flags = if (ack) flag.ack else 0 }).write(out[0..header_len]);
    out[header_len..].* = data;
}

pub fn writeRstStream(stream: u31, code: ErrorCode, out: *[rst_stream_len]u8) void {
    assert(stream != 0);
    (Header{ .len = 4, .type = .rst_stream, .stream = stream }).write(out[0..header_len]);
    std.mem.writeInt(u32, out[header_len..], @backingInt(code), .big);
}

pub fn writeWindowUpdate(stream: u31, increment: u31, out: *[window_update_len]u8) void {
    assert(increment != 0);
    (Header{ .len = 4, .type = .window_update, .stream = stream }).write(out[0..header_len]);
    std.mem.writeInt(u32, out[header_len..], increment, .big);
}

/// Writes a GOAWAY without debug data.
pub fn writeGoAway(last_stream: u31, code: ErrorCode, out: *[goaway_len]u8) void {
    (Header{ .len = 8, .type = .goaway }).write(out[0..header_len]);
    std.mem.writeInt(u32, out[header_len..][0..4], last_stream, .big);
    std.mem.writeInt(u32, out[header_len + 4 ..][0..4], @backingInt(code), .big);
}

const testing = std.testing;

test "frame headers round trip and ignore the reserved bit" {
    const header: Header = .{ .len = 0x012345, .type = .headers, .flags = 0x25, .stream = 0x7ffffffe };
    var raw: [header_len]u8 = undefined;
    header.write(&raw);
    try testing.expectEqualSlices(u8, "\x01\x23\x45\x01\x25\x7f\xff\xff\xfe", &raw);
    raw[5] |= 0x80;
    try testing.expectEqual(header, Header.parse(&raw));
}

test "lengths and stream identifiers are checked for every type" {
    const Case = struct { Type, u8, u24, u31, ?Error };
    const cases = [_]Case{
        .{ .data, 0, 0, 1, null },
        .{ .data, 0, 1, 0, error.Protocol },
        .{ .data, flag.padded, 0, 1, error.FrameSize },
        .{ .data, flag.padded, 1, 1, null },
        .{ .data, 0, 16384, 1, null },
        .{ .data, 0, 16385, 1, error.FrameSize },
        .{ .headers, 0, 0, 1, null },
        .{ .headers, 0, 1, 0, error.Protocol },
        .{ .headers, flag.priority, 4, 1, error.FrameSize },
        .{ .headers, flag.priority, 5, 1, null },
        .{ .headers, flag.priority | flag.padded, 5, 1, error.FrameSize },
        .{ .headers, flag.priority | flag.padded, 6, 1, null },
        .{ .priority, 0, 5, 1, null },
        .{ .priority, 0, 4, 1, null },
        .{ .priority, 0, 5, 0, error.Protocol },
        .{ .rst_stream, 0, 4, 1, null },
        .{ .rst_stream, 0, 4, 0, error.Protocol },
        .{ .rst_stream, 0, 5, 1, error.FrameSize },
        .{ .settings, 0, 12, 0, null },
        .{ .settings, 0, 7, 0, error.FrameSize },
        .{ .settings, 0, 6, 1, error.Protocol },
        .{ .settings, flag.ack, 0, 0, null },
        .{ .settings, flag.ack, 6, 0, error.FrameSize },
        .{ .push_promise, 0, 3, 1, error.FrameSize },
        .{ .push_promise, 0, 4, 0, error.Protocol },
        .{ .push_promise, flag.padded, 4, 1, error.FrameSize },
        .{ .ping, 0, 8, 0, null },
        .{ .ping, 0, 7, 0, error.FrameSize },
        .{ .ping, 0, 8, 1, error.Protocol },
        .{ .goaway, 0, 8, 0, null },
        .{ .goaway, 0, 7, 0, error.FrameSize },
        .{ .goaway, 0, 8, 1, error.Protocol },
        .{ .window_update, 0, 4, 0, null },
        .{ .window_update, 0, 4, 1, null },
        .{ .window_update, 0, 3, 1, error.FrameSize },
        .{ .continuation, 0, 0, 1, null },
        .{ .continuation, 0, 0, 0, error.Protocol },
        .{ @fromBackingInt(0xfa), 0xff, 3, 0, null },
    };
    for (cases) |case| {
        const header: Header = .{ .type = case[0], .flags = case[1], .len = case[2], .stream = case[3] };
        if (case[4]) |expected| {
            try testing.expectError(expected, header.check(payload_len_min_limit));
        } else try header.check(payload_len_min_limit);
    }
}

test "padding must leave the fixed fields intact" {
    const header: Header = .{ .len = 10, .type = .headers, .flags = flag.padded | flag.priority, .stream = 1 };
    try testing.expectEqual(Padding{ .content_len = 0, .pad_len = 4 }, try Padding.parse(header, 4));
    try testing.expectEqual(Padding{ .content_len = 4, .pad_len = 0 }, try Padding.parse(header, 0));
    try testing.expectError(error.Protocol, Padding.parse(header, 5));
    const plain: Header = .{ .len = 10, .type = .data, .stream = 1 };
    try testing.expectEqual(Padding{ .content_len = 10, .pad_len = 0 }, try Padding.parse(plain, 200));
}

test "settings keep their order and are range checked" {
    var out: [64]u8 = undefined;
    const settings = [_]SettingValue{
        .{ .id = .initial_window_size, .value = 6_291_456 },
        .{ .id = .header_table_size, .value = 65_536 },
        .{ .id = @fromBackingInt(0x1a2a), .value = 7 },
    };
    const frame = writeSettings(&settings, &out);
    const header: Header = .parse(frame[0..header_len]);
    try header.check(payload_len_min_limit);
    var iterator: SettingsIterator = .{ .payload = frame[header_len..] };
    for (settings) |setting| try testing.expectEqual(setting, iterator.next().?);
    try testing.expectEqual(null, iterator.next());

    const max: u32 = std.math.maxInt(u32);
    for (settings) |setting| try setting.check();
    try testing.expectError(error.Protocol, (SettingValue{ .id = .enable_push, .value = 2 }).check());
    try testing.expectError(error.Protocol, (SettingValue{ .id = .enable_connect_protocol, .value = 2 }).check());
    try (SettingValue{ .id = .initial_window_size, .value = window_max }).check();
    try testing.expectError(error.FlowControl, (SettingValue{ .id = .initial_window_size, .value = 1 << 31 }).check());
    try testing.expectError(error.Protocol, (SettingValue{ .id = .max_frame_size, .value = 16_383 }).check());
    try testing.expectError(error.Protocol, (SettingValue{ .id = .max_frame_size, .value = 1 << 24 }).check());
    try (SettingValue{ .id = .max_frame_size, .value = payload_len_max_limit }).check();
    try (SettingValue{ .id = .max_concurrent_streams, .value = max }).check();
}

test "control frames have the layout of RFC 9113 Section 6" {
    var ack: [header_len]u8 = undefined;
    writeSettingsAck(&ack);
    try testing.expectEqualSlices(u8, "\x00\x00\x00\x04\x01\x00\x00\x00\x00", &ack);

    var ping: [ping_len]u8 = undefined;
    writePing("12345678".*, true, &ping);
    try testing.expectEqualSlices(u8, "\x00\x00\x08\x06\x01\x00\x00\x00\x0012345678", &ping);

    var reset: [rst_stream_len]u8 = undefined;
    writeRstStream(3, .cancel, &reset);
    try testing.expectEqualSlices(u8, "\x00\x00\x04\x03\x00\x00\x00\x00\x03\x00\x00\x00\x08", &reset);
    try testing.expectEqual(.cancel, readErrorCode(reset[header_len..]));

    var update: [window_update_len]u8 = undefined;
    writeWindowUpdate(0, window_max, &update);
    try testing.expectEqualSlices(u8, "\x00\x00\x04\x08\x00\x00\x00\x00\x00\x7f\xff\xff\xff", &update);
    try testing.expectEqual(window_max, readStream(update[header_len..]));

    var goaway: [goaway_len]u8 = undefined;
    writeGoAway(5, .enhance_your_calm, &goaway);
    try testing.expectEqualSlices(u8, "\x00\x00\x08\x07\x00\x00\x00\x00\x00\x00\x00\x00\x05\x00\x00\x00\x0b", &goaway);
    const parsed = try GoAway.parse(goaway[header_len..]);
    try testing.expectEqual(5, parsed.last_stream);
    try testing.expectEqual(.enhance_your_calm, parsed.code);

    var priority: [Priority.len]u8 = undefined;
    const signal: Priority = .{ .dependency = 1, .exclusive = true, .weight = 219 };
    signal.write(&priority);
    try testing.expectEqualSlices(u8, "\x80\x00\x00\x01\xdb", &priority);
    try testing.expectEqual(signal, try Priority.parse(&priority));
    try testing.expectError(error.FrameSize, Priority.parse(priority[0..4]));
}
