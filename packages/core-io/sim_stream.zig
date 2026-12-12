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

const NetworkPair = struct {
    const core = @import("root.zig");
    const Stream = core.SimStream(.{
        .send_buf_bytes = 64,
        .recv_buf_bytes = 64,
        .ooo_slots_max = 2,
        .mss_bytes = 16,
    });
    const addr_a = core.Address{ .ip_v4 = .{ 10, 0, 0, 1 }, .port = 5000 };
    const addr_b = core.Address{ .ip_v4 = .{ 10, 0, 0, 2 }, .port = 5001 };
    const tick_ns = std.time.ns_per_ms;

    net: core.SimNet(4) = .init(0x5101CE, .{ .min_delay_ns = tick_ns, .max_jitter_ns = 0 }),
    a: Stream = .initEstablished(addr_a, addr_b, 1, .{}),
    b: Stream = .initEstablished(addr_b, addr_a, 1, .{ .stall_read_until_ns = 5 * tick_ns }),

    fn tick(self: *NetworkPair) !void {
        if (self.net.now_ns >= 128 * tick_ns) return error.SimulationTimeout;
        self.a.step(&self.net);
        self.b.step(&self.net);
        self.net.advanceClock(tick_ns);
        _ = self.a.pollNet(&self.net);
        _ = self.b.pollNet(&self.net);
    }

    fn endpoint(self: *NetworkPair, side: SimStreamPair.Side) Endpoint {
        return .{ .pair = self, .stream = if (side == .a) &self.a else &self.b };
    }

    const Endpoint = struct {
        pair: *NetworkPair,
        stream: *Stream,

        fn write(self: Endpoint, data: []const u8) !usize {
            // Let earlier writes travel before the final write is queued with FIN.
            try self.pair.tick();
            return self.stream.write(self.pair.net.now_ns, data);
        }

        fn read(self: Endpoint, out: []u8) !usize {
            while (true) : (try self.pair.tick()) {
                return self.stream.read(self.pair.net.now_ns, out) catch |err| switch (err) {
                    error.WouldBlock => continue,
                    else => return err,
                };
            }
        }

        fn shutdownWrite(self: Endpoint) !void {
            try self.stream.shutdownWrite();
        }
    };
};

const ChunkSizes = struct {
    writes: []const usize,
    reads: []const usize,
};

fn writeChunks(endpoint: anytype, data: []const u8, sizes: []const usize) !void {
    var offset: usize = 0;
    var i: usize = 0;
    while (offset < data.len) : (i += 1) {
        const size = @min(sizes[i % sizes.len], data.len - offset);
        const n = try endpoint.write(data[offset..][0..size]);
        try std.testing.expect(n > 0 and n <= size);
        offset += n;
    }
}

fn expectBytes(endpoint: anytype, expected: []const u8, sizes: []const usize) !void {
    var scratch: [64]u8 = undefined;
    var offset: usize = 0;
    var i: usize = 0;
    while (offset < expected.len) : (i += 1) {
        const n = try endpoint.read(scratch[0..sizes[i % sizes.len]]);
        try std.testing.expect(n > 0);
        try std.testing.expect(n <= expected.len - offset);
        try std.testing.expectEqualSlices(u8, expected[offset..][0..n], scratch[0..n]);
        offset += n;
    }
}

fn sendThroughEof(sender: anytype, receiver: anytype, data: []const u8, sizes: ChunkSizes) !void {
    try writeChunks(sender, data, sizes.writes);
    try @as(anyerror!void, sender.shutdownWrite());
    try expectBytes(receiver, data, sizes.reads);
    var extra: [1]u8 = undefined;
    try std.testing.expectEqual(0, try receiver.read(&extra));
}

fn halfCloseScenario(a: anytype, b: anytype, sizes: ChunkSizes) !void {
    try sendThroughEof(a, b, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ\x00\xff", sizes);
    try sendThroughEof(b, a, "ack: received all bytes", sizes);
}

test "SimStreamPair and SimStream agree with TCP loopback on duplex half-close" {
    const driver = @import("os_driver.zig");
    const io = std.testing.io;
    var listener = try driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 1);
    defer listener.close(io);

    for ([_]ChunkSizes{
        .{ .writes = &.{64}, .reads = &.{64} },
        .{ .writes = &.{1}, .reads = &.{1} },
        .{ .writes = &.{ 3, 19, 1, 8 }, .reads = &.{ 7, 1, 13 } },
    }) |sizes| {
        var storage: [128]u8 = undefined;
        var pair = try SimStreamPair.init(&storage);
        try halfCloseScenario(pair.endpoint(.a), pair.endpoint(.b), sizes);

        var sim = NetworkPair{};
        try halfCloseScenario(sim.endpoint(.a), sim.endpoint(.b), sizes);

        var client = try driver.TcpStream.connect(io, listener.bound_addr);
        defer client.close(io);
        var server = try listener.accept(io);
        defer server.close(io);
        client.setTimeouts(2000, 2000);
        server.setTimeouts(2000, 2000);
        try halfCloseScenario(LiveEndpoint{ .socket = &client, .io = io }, LiveEndpoint{ .socket = &server, .io = io }, sizes);
    }
}

test "SimStream reports a mid-frame reset instead of clean EOF" {
    var sim = NetworkPair{};
    const a = sim.endpoint(.a);
    const b = sim.endpoint(.b);
    const frame = "\x00\x0bhello world";
    const prefix = frame[0..7];
    try writeChunks(a, prefix, &.{3});
    try expectBytes(b, prefix, &.{2});

    sim.a.reset(&sim.net);
    var extra: [1]u8 = undefined;
    try std.testing.expectError(error.ConnectionReset, b.read(&extra));
    try std.testing.expectError(error.ConnectionReset, b.write("ack"));
}
