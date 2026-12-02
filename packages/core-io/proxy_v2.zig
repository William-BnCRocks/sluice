//! HAProxy PROXY protocol v2 binary header parser and encoder.
//! Zero dynamic allocation, explicit upper bounds, fixed-width fields.

const std = @import("std");
const assert = std.debug.assert;

pub const signature = [12]u8{ 0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A };
pub const header_fixed_bytes: u32 = 16;
pub const payload_bytes_max: u32 = 1024;
pub const header_bytes_max: usize = header_fixed_bytes + payload_bytes_max;
pub const inet4_header_bytes: usize = 28;
pub const inet6_header_bytes: usize = 52;
pub const unix_payload_bytes: usize = 216;

pub const Command = enum(u4) {
    local = 0x0,
    proxy = 0x1,
};

pub const Family = enum(u4) {
    unspec = 0x0,
    inet4 = 0x1,
    inet6 = 0x2,
    unix = 0x3,
};

pub const Transport = enum(u4) {
    unspec = 0x0,
    stream = 0x1,
    dgram = 0x2,
};

pub const Endpoint = union(enum) {
    unspec,
    inet4: struct { src_ip: [4]u8, dst_ip: [4]u8, src_port: u16, dst_port: u16 },
    inet6: struct { src_ip: [16]u8, dst_ip: [16]u8, src_port: u16, dst_port: u16 },
};

pub const ProxyHeader = struct {
    command: Command,
    transport: Transport,
    endpoint: Endpoint,
    consumed_bytes: u32,
};

pub const ParseError = error{
    Incomplete,
    InvalidSignature,
    UnsupportedVersion,
    InvalidCommand,
    InvalidFamily,
    PayloadTooLarge,
    TruncatedAddress,
};

pub const EncodeError = error{
    BufferTooSmall,
};

/// Encodes a PROXY protocol v2 binary header into caller-owned `out` (zero heap allocation).
pub fn encode(
    command: Command,
    transport: Transport,
    endpoint: Endpoint,
    out: []u8,
) EncodeError![]const u8 {
    if (command == .local or endpoint == .unspec) {
        if (out.len < header_fixed_bytes) return error.BufferTooSmall;
        @memcpy(out[0..12], &signature);
        out[12] = (0x2 << 4) | @as(u8, @backingInt(command));
        out[13] = 0x00;
        std.mem.writeInt(u16, out[14..16], 0, .big);
        return out[0..header_fixed_bytes];
    }

    switch (endpoint) {
        .unspec => unreachable,
        .inet4 => |v4| {
            if (out.len < inet4_header_bytes) return error.BufferTooSmall;
            @memcpy(out[0..12], &signature);
            out[12] = (0x2 << 4) | @as(u8, @backingInt(command));
            out[13] = (@as(u8, @backingInt(Family.inet4)) << 4) | @as(u8, @backingInt(transport));
            std.mem.writeInt(u16, out[14..16], 12, .big);
            out[16..20].* = v4.src_ip;
            out[20..24].* = v4.dst_ip;
            std.mem.writeInt(u16, out[24..26], v4.src_port, .big);
            std.mem.writeInt(u16, out[26..28], v4.dst_port, .big);
            return out[0..inet4_header_bytes];
        },
        .inet6 => |v6| {
            if (out.len < inet6_header_bytes) return error.BufferTooSmall;
            @memcpy(out[0..12], &signature);
            out[12] = (0x2 << 4) | @as(u8, @backingInt(command));
            out[13] = (@as(u8, @backingInt(Family.inet6)) << 4) | @as(u8, @backingInt(transport));
            std.mem.writeInt(u16, out[14..16], 36, .big);
            out[16..32].* = v6.src_ip;
            out[32..48].* = v6.dst_ip;
            std.mem.writeInt(u16, out[48..50], v6.src_port, .big);
            std.mem.writeInt(u16, out[50..52], v6.dst_port, .big);
            return out[0..inet6_header_bytes];
        },
    }
}

pub fn parse(raw: []const u8) ParseError!ProxyHeader {
    if (raw.len < header_fixed_bytes) return error.Incomplete;
    if (!std.mem.eql(u8, raw[0..12], &signature)) return error.InvalidSignature;

    const ver_cmd = raw[12];
    const version: u4 = @intCast(ver_cmd >> 4);
    if (version != 2) return error.UnsupportedVersion;

    const cmd_bits: u4 = @intCast(ver_cmd & 0x0F);
    const command: Command = switch (cmd_bits) {
        0x0 => .local,
        0x1 => .proxy,
        else => return error.InvalidCommand,
    };

    const fam_proto = raw[13];
    const fam_bits: u4 = @intCast(fam_proto >> 4);
    const proto_bits: u4 = @intCast(fam_proto & 0x0F);

    const family: Family = switch (fam_bits) {
        0x0 => .unspec,
        0x1 => .inet4,
        0x2 => .inet6,
        0x3 => .unix,
        else => return error.InvalidFamily,
    };

    const transport: Transport = switch (proto_bits) {
        0x0 => .unspec,
        0x1 => .stream,
        0x2 => .dgram,
        else => return error.InvalidFamily,
    };

    const payload_len: u32 = std.mem.readInt(u16, raw[14..16], .big);
    if (payload_len > payload_bytes_max) return error.PayloadTooLarge;

    const total_bytes: u32 = header_fixed_bytes + payload_len;
    if (raw.len < total_bytes) return error.Incomplete;

    const payload = raw[header_fixed_bytes..total_bytes];
    if (command == .local or family == .unspec) {
        return .{
            .command = command,
            .transport = transport,
            .endpoint = .unspec,
            .consumed_bytes = total_bytes,
        };
    }

    switch (family) {
        .inet4 => {
            if (payload.len < 12) return error.TruncatedAddress;
            return .{
                .command = command,
                .transport = transport,
                .endpoint = .{
                    .inet4 = .{
                        .src_ip = payload[0..4].*,
                        .dst_ip = payload[4..8].*,
                        .src_port = std.mem.readInt(u16, payload[8..10], .big),
                        .dst_port = std.mem.readInt(u16, payload[10..12], .big),
                    },
                },
                .consumed_bytes = total_bytes,
            };
        },
        .inet6 => {
            if (payload.len < 36) return error.TruncatedAddress;
            return .{
                .command = command,
                .transport = transport,
                .endpoint = .{
                    .inet6 = .{
                        .src_ip = payload[0..16].*,
                        .dst_ip = payload[16..32].*,
                        .src_port = std.mem.readInt(u16, payload[32..34], .big),
                        .dst_port = std.mem.readInt(u16, payload[34..36], .big),
                    },
                },
                .consumed_bytes = total_bytes,
            };
        },
        .unix => {
            if (payload.len < unix_payload_bytes) return error.TruncatedAddress;
            return .{
                .command = command,
                .transport = transport,
                .endpoint = .unspec,
                .consumed_bytes = total_bytes,
            };
        },
        .unspec => unreachable,
    }
}

test "PROXY v2 encodes and parses IPv4, IPv6, and LOCAL headers and rejects invalid frames" {
    var buf4: [inet4_header_bytes]u8 = undefined;
    const wire4 = try encode(.proxy, .stream, .{
        .inet4 = .{
            .src_ip = .{ 203, 0, 113, 9 },
            .dst_ip = .{ 10, 0, 0, 1 },
            .src_port = 54321,
            .dst_port = 443,
        },
    }, &buf4);

    const expected_wire4 = [28]u8{
        0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
        0x21, 0x11, 0x00, 0x0C, 203,  0,    113,  9,    10,   0,    0,    1,
        0xD4, 0x31, 0x01, 0xBB,
    };
    try std.testing.expectEqualSlices(u8, &expected_wire4, wire4);

    const hdr4 = try parse(wire4);
    try std.testing.expectEqual(Command.proxy, hdr4.command);
    try std.testing.expectEqual(Transport.stream, hdr4.transport);
    try std.testing.expectEqual(@as(u32, 28), hdr4.consumed_bytes);
    try std.testing.expectEqualSlices(u8, &.{ 203, 0, 113, 9 }, &hdr4.endpoint.inet4.src_ip);
    try std.testing.expectEqualSlices(u8, &.{ 10, 0, 0, 1 }, &hdr4.endpoint.inet4.dst_ip);
    try std.testing.expectEqual(@as(u16, 54321), hdr4.endpoint.inet4.src_port);
    try std.testing.expectEqual(@as(u16, 443), hdr4.endpoint.inet4.dst_port);

    var buf6: [inet6_header_bytes]u8 = undefined;
    const src6 = [16]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7 };
    const dst6 = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const wire6 = try encode(.proxy, .stream, .{
        .inet6 = .{ .src_ip = src6, .dst_ip = dst6, .src_port = 44444, .dst_port = 8443 },
    }, &buf6);
    const hdr6 = try parse(wire6);
    try std.testing.expectEqual(@as(u32, 52), hdr6.consumed_bytes);
    try std.testing.expectEqualSlices(u8, &src6, &hdr6.endpoint.inet6.src_ip);
    try std.testing.expectEqualSlices(u8, &dst6, &hdr6.endpoint.inet6.dst_ip);
    try std.testing.expectEqual(@as(u16, 44444), hdr6.endpoint.inet6.src_port);
    try std.testing.expectEqual(@as(u16, 8443), hdr6.endpoint.inet6.dst_port);

    var local_buf: [header_fixed_bytes]u8 = undefined;
    const wire_local = try encode(.local, .unspec, .unspec, &local_buf);
    const hdr_local = try parse(wire_local);
    try std.testing.expectEqual(Command.local, hdr_local.command);

    // Reject bad signature and oversized payload.
    var bad = buf4;
    bad[0] = 0xFF;
    try std.testing.expectError(error.InvalidSignature, parse(&bad));

    var huge = buf4;
    std.mem.writeInt(u16, huge[14..16], 2048, .big);
    try std.testing.expectError(error.PayloadTooLarge, parse(&huge));

    // AF_UNIX PROXY frames require at least 216 payload bytes (two 108-byte sun_path fields).
    var short_unix: [header_fixed_bytes + 10]u8 = @splat(0);
    @memcpy(short_unix[0..12], &signature);
    short_unix[12] = 0x21; // v2, PROXY
    short_unix[13] = 0x31; // AF_UNIX, STREAM
    std.mem.writeInt(u16, short_unix[14..16], 10, .big);
    try std.testing.expectError(error.TruncatedAddress, parse(&short_unix));

    var valid_unix: [header_fixed_bytes + unix_payload_bytes]u8 = @splat(0);
    @memcpy(valid_unix[0..12], &signature);
    valid_unix[12] = 0x21; // v2, PROXY
    valid_unix[13] = 0x31; // AF_UNIX, STREAM
    std.mem.writeInt(u16, valid_unix[14..16], @intCast(unix_payload_bytes), .big);
    const hdr_unix = try parse(&valid_unix);
    try std.testing.expectEqual(Command.proxy, hdr_unix.command);
    try std.testing.expectEqual(@as(u32, header_fixed_bytes + unix_payload_bytes), hdr_unix.consumed_bytes);
}

test "fuzz PROXY v2 parser never crashes" {
    try std.testing.fuzz({}, struct {
        fn run(_: void, smith: *std.testing.Smith) anyerror!void {
            var buf: [512]u8 = undefined;
            const len = smith.sliceWithHash(&buf, 1);
            _ = parse(buf[0..len]) catch {};
        }
    }.run, .{});
}
