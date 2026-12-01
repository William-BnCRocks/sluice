//! Bounded in-memory byte streams for single-threaded, deterministic tests.
const std = @import("std");

pub const SimStreamPair = struct {
    const Direction = struct {
        bytes: std.Deque(u8),
        finished: bool = false,
    };

    directions: [2]Direction,

    /// The first half of storage buffers a -> b, the remainder b -> a.
    /// Keep storage alive and exclusively borrowed for the lifetime of the pair.
    pub fn init(storage: []u8) error{InsufficientStorage}!SimStreamPair {
        const half = storage.len / 2;
        if (half == 0) return error.InsufficientStorage;
        return .{ .directions = .{
            .{ .bytes = .initBuffer(storage[0..half]) },
            .{ .bytes = .initBuffer(storage[half..]) },
        } };
    }

    pub const Side = enum(u1) { a, b };

    /// Endpoint handles borrow the pair. Keep the pair at a stable address while using them.
    pub fn endpoint(self: *SimStreamPair, side: Side) Endpoint {
        const i = @backingInt(side);
        return .{ .incoming = &self.directions[1 - i], .outgoing = &self.directions[i] };
    }

    pub const Endpoint = struct {
        incoming: *Direction,
        outgoing: *Direction,

        /// Accept as much as fits. Retry only the unaccepted suffix after the peer reads.
        pub fn write(self: Endpoint, data: []const u8) error{ WouldBlock, WriteClosed }!usize {
            if (data.len == 0) return 0;
            if (self.outgoing.finished) return error.WriteClosed;
            const queue = &self.outgoing.bytes;
            const count = @min(data.len, queue.buffer.len - queue.len);
            if (count == 0) return error.WouldBlock;
            queue.pushBackSliceAssumeCapacity(data[0..count]);
            return count;
        }

        /// An empty open stream would block. A nonempty read buffer sees zero only at EOF.
        pub fn read(self: Endpoint, out: []u8) error{WouldBlock}!usize {
            if (out.len == 0) return 0;
            const queue = &self.incoming.bytes;
            if (queue.len == 0) {
                if (self.incoming.finished) return 0;
                return error.WouldBlock;
            }
            const count = @min(queue.len, out.len);
            for (out[0..count]) |*byte| byte.* = queue.popFront().?;
            return count;
        }

        /// Publish EOF after queued bytes have been read. The reverse stream stays open.
        pub fn shutdownWrite(self: Endpoint) void {
            self.outgoing.finished = true;
        }
    };
};

test "duplex buffering distinguishes backpressure, partial writes and directional EOF" {
    var storage: [6]u8 = undefined;
    try std.testing.expectError(error.InsufficientStorage, SimStreamPair.init(storage[0..1]));
    var pair = try SimStreamPair.init(&storage);
    const a = pair.endpoint(.a);
    const b = pair.endpoint(.b);
    var out: [3]u8 = undefined;

    try std.testing.expectError(error.WouldBlock, b.read(&out));
    try std.testing.expectEqual(3, try a.write("abcd"));
    try std.testing.expectError(error.WouldBlock, a.write("d"));
    try std.testing.expectEqual(0, try a.write(""));
    try std.testing.expectEqual(0, try b.read(out[0..0]));
    try std.testing.expectEqual(1, try b.write("!"));
    try std.testing.expectEqual(1, try b.read(out[0..1]));
    try std.testing.expectEqualStrings("a", out[0..1]);
    try std.testing.expectEqual(1, try a.write("d"));
    a.shutdownWrite();
    a.shutdownWrite();
    try std.testing.expectError(error.WriteClosed, a.write("e"));
    try std.testing.expectEqual(3, try b.read(&out));
    try std.testing.expectEqualStrings("bcd", &out);
    try std.testing.expectEqual(0, try b.read(&out));
    try std.testing.expectEqual(0, try b.read(&out));
    try std.testing.expectEqual(1, try a.read(&out));
    try std.testing.expectEqualStrings("!", out[0..1]);
    try std.testing.expectError(error.WouldBlock, a.read(&out));
}

const LiveEndpoint = struct {
    socket: *const @import("os_driver.zig").TcpStream,
    io: std.Io,

    fn write(self: LiveEndpoint, data: []const u8) !usize {
        try self.socket.writeAll(self.io, data);
        return data.len;
    }

    fn read(self: LiveEndpoint, out: []u8) !usize {
        return self.socket.read(self.io, out);
    }

    fn shutdownWrite(self: LiveEndpoint) !void {
        try self.socket.stream.shutdown(self.io, .send);
    }
};

fn expectThroughEof(endpoint: anytype, expected: []const u8, scratch: []u8) !void {
    var offset: usize = 0;
    while (true) {
        const n = try endpoint.read(scratch);
        if (n == 0) break;
        try std.testing.expect(n <= expected.len - offset);
        try std.testing.expectEqualSlices(u8, expected[offset..][0..n], scratch[0..n]);
        offset += n;
    }
    try std.testing.expectEqual(expected.len, offset);
}

fn halfCloseScenario(a: anytype, b: anytype, scratch: []u8) !void {
    try std.testing.expectEqual(3, try a.write("one"));
    try std.testing.expectEqual(3, try a.write("two"));
    try @as(anyerror!void, a.shutdownWrite());
    try expectThroughEof(b, "onetwo", scratch);
    try std.testing.expectEqual(3, try b.write("ack"));
    try @as(anyerror!void, b.shutdownWrite());
    try expectThroughEof(a, "ack", scratch);
}

test "duplex half-close scenario agrees with TCP loopback across read sizes" {
    const driver = @import("os_driver.zig");
    const io = std.testing.io;
    var listener = try driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 1);
    defer listener.close(io);

    var scratch: [16]u8 = undefined;
    for ([_]usize{ 1, 4, 16 }) |read_size| {
        var storage: [12]u8 = undefined;
        var pair = try SimStreamPair.init(&storage);
        try halfCloseScenario(pair.endpoint(.a), pair.endpoint(.b), scratch[0..read_size]);

        var client = try driver.TcpStream.connect(io, listener.bound_addr);
        defer client.close(io);
        var server = try listener.accept(io);
        defer server.close(io);
        client.setTimeouts(2000, 2000);
        server.setTimeouts(2000, 2000);
        try halfCloseScenario(LiveEndpoint{ .socket = &client, .io = io }, LiveEndpoint{ .socket = &server, .io = io }, scratch[0..read_size]);
    }
}
