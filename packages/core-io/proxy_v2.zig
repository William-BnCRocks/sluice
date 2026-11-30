//! HAProxy PROXY protocol v2 binary header parser.
//! Zero dynamic allocation, explicit upper bounds, fixed-width fields.

const std = @import("std");
const assert = std.debug.assert;

pub const signature = [12]u8{ 0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A };
pub const header_fixed_bytes: u32 = 16;
pub const payload_bytes_max: u32 = 1024;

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
        .unix, .unspec => {
            return .{
                .command = command,
                .transport = transport,
                .endpoint = .unspec,
                .consumed_bytes = total_bytes,
            };
        },
    }
}

test "PROXY v2 parses valid IPv4 TCP header and rejects invalid frames" {
    var pkt: [28]u8 = undefined;
    @memcpy(pkt[0..12], &signature);
    pkt[12] = 0x21; // v2 + PROXY
    pkt[13] = 0x11; // AF_INET + STREAM
    std.mem.writeInt(u16, pkt[14..16], 12, .big);
    pkt[16..20].* = .{ 203, 0, 113, 9 };
    pkt[20..24].* = .{ 10, 0, 0, 1 };
    std.mem.writeInt(u16, pkt[24..26], 54321, .big);
    std.mem.writeInt(u16, pkt[26..28], 443, .big);

    const hdr = try parse(&pkt);
    try std.testing.expectEqual(Command.proxy, hdr.command);
    try std.testing.expectEqual(Transport.stream, hdr.transport);
    try std.testing.expectEqual(@as(u32, 28), hdr.consumed_bytes);
    try std.testing.expectEqualSlices(u8, &.{ 203, 0, 113, 9 }, &hdr.endpoint.inet4.src_ip);
    try std.testing.expectEqual(@as(u16, 54321), hdr.endpoint.inet4.src_port);
    try std.testing.expectEqual(@as(u16, 443), hdr.endpoint.inet4.dst_port);

    var bad = pkt;
    bad[0] = 0xFF;
    try std.testing.expectError(error.InvalidSignature, parse(&bad));

    var huge = pkt;
    std.mem.writeInt(u16, huge[14..16], 2048, .big);
    try std.testing.expectError(error.PayloadTooLarge, parse(&huge));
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
