//! Differential byte and EOF checks for a pair of established simulated streams.
const std = @import("std");
const core_io = @import("core_io");

const ring = 64;
const mss = 16;
const Stream = core_io.SimStream(.{
    .send_buf_bytes = ring,
    .recv_buf_bytes = ring,
    .mss_bytes = mss,
    .ooo_slots_max = 8,
    .rto_ns = 9,
    .max_retransmits = 32,
});
const Net = core_io.SimNet(24);
const Hash = std.hash.Fnv1a_64;
const blocked = 0xff;

// Only these two streams own this queue. During a send there is no delivery,
// purge or partition change, so slot growth tells us the actual outcome.
const SendLog = struct {
    net: *Net,
    now_ns: i64 = 0,
    lost: u64 = 0,
    copies: u64 = 0,
    rejected: u64 = 0,

    pub fn send(self: *SendLog, from: core_io.Address, to: core_io.Address, data: []const u8) !void {
        const before = self.net.queued_count;
        self.net.send(from, to, data) catch |err| {
            if (err == error.QueueFull) self.rejected += 1;
            return err;
        };
        switch (self.net.queued_count - before) {
            0 => self.lost += 1,
            1 => {},
            2 => self.copies += 1,
            else => unreachable,
        }
    }

    fn check(self: *const SendLog, a: *const Stream, b: *const Stream) !void {
        const net = self.net;
        if (!net.checkAccountingInvariant() or a.packets_tx + b.packets_tx != net.packets_sent or
            a.packets_rx + b.packets_rx != net.packets_delivered or self.lost != net.packets_dropped or
            self.copies != net.packets_duplicated or self.rejected != net.packets_rejected)
            return error.PacketAccounting;
    }
};

const Direction = struct {
    expected: []const u8,
    accepted: usize = 0,
    received: usize = 0,
    closed: bool = false,
    eof: bool = false,

    fn observe(self: *Direction, bytes: []const u8) !void {
        if (bytes.len == 0) {
            if (!self.closed or self.received != self.expected.len) return error.EarlyEof;
            self.eof = true;
            return;
        }
        if (bytes.len > self.expected.len - self.received) return error.ExtraBytes;
        if (bytes.len > self.accepted - self.received) return error.UnwrittenBytes;
        const want = self.expected[self.received..][0..bytes.len];
        if (!std.mem.eql(u8, want, bytes)) return error.ByteMismatch;
        self.received += bytes.len;
    }

    fn send(self: *Direction, src: *Stream, now: i64, limit: usize, size: usize, hash: *Hash) !void {
        const offer = self.expected[self.accepted..@min(limit, self.accepted + size)];
        var result: u8 = 0;
        if (offer.len != 0) {
            if (src.write(now, offer)) |n| {
                if (n == 0 or n > offer.len) return error.InvalidWriteCount;
                if (now < src.faults.stall_write_until_ns) return error.WriteDuringStall;
                self.accepted += n;
                result = @intCast(n);
            } else |err| switch (err) {
                error.WouldBlock => result = blocked,
                else => return err,
            }
        }
        if (!self.closed and self.accepted == self.expected.len) {
            try src.shutdownWrite();
            self.closed = true;
        }
        hash.update(&.{ @intCast(offer.len), result, @intFromBool(self.closed) });
    }

    fn receive(self: *Direction, dst: *Stream, now: i64, size: usize, hash: *Hash) !void {
        var buf: [ring + 1]u8 = @splat(0);
        const out = buf[0..if (self.received == 0) 1 else size];
        const n = dst.read(now, out) catch |err| switch (err) {
            error.WouldBlock => {
                if (self.eof) return error.LostEof;
                hash.update(&.{ @intCast(out.len), blocked });
                return;
            },
            else => return err,
        };
        if (n > out.len) return error.InvalidReadCount;
        if (now < dst.faults.stall_read_until_ns) return error.ReadDuringStall;
        try self.observe(out[0..n]);
        if (n == 0 and !dst.peer_fin_delivered) return error.EofBeforeFin;
        hash.update(&.{ @intCast(out.len), @intCast(n) });
        hash.update(out[0..n]);
    }
};

fn choose(random: *std.Random.SplitMix64, sizes: []const usize) usize {
    return sizes[@intCast(random.next() % sizes.len)];
}

/// Replay one bounded duplex schedule. Returns the FNV-1a hash of the ordered
/// poll counts, write and read outcomes, observed bytes, queue depths and
/// final packet counters.
/// Any byte or EOF discrepancy fails immediately. StepLimit means the streams
/// did not both reach EOF and drain all pending work in time.
pub fn run(seed: u64) !u64 {
    return runSchedule(seed, true);
}

fn runSchedule(seed: u64, extended: bool) !u64 {
    var random = std.Random.SplitMix64.init(seed);
    const sizes = [_]usize{ 1, mss - 1, mss, mss + 1, ring - 1, ring, ring + 1 };
    const request_sizes = [_]usize{0} ++ sizes ++ [_]usize{ 127, 128, 129, 191, 192, 193 };
    const reply_sizes = [_]usize{ 191, 192, 193, 255, 256, 257 };
    const request_len = choose(&random, &request_sizes);
    const reply_len = choose(&random, &reply_sizes);
    var request: [std.mem.max(usize, &request_sizes)]u8 = undefined;
    var reply: [std.mem.max(usize, &reply_sizes)]u8 = undefined;
    for (&request) |*byte| byte.* = @truncate(random.next());
    for (&reply) |*byte| byte.* = @truncate(random.next());
    var forward = Direction{ .expected = request[0..request_len] };
    var reverse = Direction{ .expected = reply[0..reply_len] };

    const addr_a = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 1 }, .port = 5000 };
    const addr_b = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 2 }, .port = 5001 };
    var a = Stream.initEstablished(addr_a, addr_b, 1, .{
        .stall_write_until_ns = 2,
        .stall_read_until_ns = 11,
    });
    var b = Stream.initEstablished(addr_b, addr_a, 1, .{ .stall_read_until_ns = 8 });
    var net = Net.init(seed, .{
        .drop_pct = 15,
        .min_delay_ns = 1,
        .max_jitter_ns = 5,
        .dup_pct = if (extended) 15 else 0,
    });
    if (extended) {
        try net.dropNext(addr_a, addr_b, @intCast(1 + seed % 3));
        // Only control packets fit in the return direction until the path recovers.
        var narrow = net.faults;
        narrow.mtu_bytes = core_io.sim_stream_net.header_bytes;
        try net.setLinkFaults(addr_b, addr_a, narrow);
        if (seed % 2 == 0) {
            // Start an empty, synchronized return stream just before sequence wrap.
            const seq = @as(u32, std.math.maxInt(u32)) - @as(u32, @intCast(seed % ring));
            b.send_base = seq;
            b.send_sent = seq;
            b.send_next = seq;
            b.bytes_written = seq;
            a.recv_read = seq;
            a.recv_next = seq;
            a.bytes_read = seq;
        }
    }
    const reply_base = b.bytes_written;
    var sends = SendLog{ .net = &net };
    var hash = Hash.init();
    for (0..1024) |tick| {
        if (extended) switch (tick) {
            3 => try net.setNodeClockOffset(addr_a, -4),
            7 => if (!net.clearLinkFaults(addr_b, addr_a)) return error.MissingOverride,
            12 => try net.setNodeClockOffset(addr_a, 0),
            else => {},
        };
        const now_a = net.nodeNowNs(addr_a);
        const at_a = a.pollNet(&net);
        const at_b = b.pollNet(&net);
        hash.update(&.{ @intCast(at_a), @intCast(at_b) });

        try forward.send(&a, now_a, request_len, choose(&random, &sizes), &hash);
        try forward.receive(&b, net.now_ns, choose(&random, &sizes), &hash);
        // Force a partial write, then reserve the reply tail until the request EOF.
        const limit = if (forward.eof) reply_len else reply_len - ring;
        const offer = if (tick == 0) ring + 1 else choose(&random, &sizes);
        try reverse.send(&b, net.now_ns, limit, offer, &hash);
        try reverse.receive(&a, now_a, choose(&random, &sizes), &hash);

        if (a.bytes_written != forward.accepted or b.bytes_read != forward.received or
            b.bytes_written != reply_base + reverse.accepted or a.bytes_read != reply_base + reverse.received)
            return error.ByteAccounting;
        sends.now_ns = net.now_ns;
        a.step(&sends);
        b.step(&sends);
        a.assertInvariants();
        b.assertInvariants();
        try sends.check(&a, &b);
        net.assertInvariants();
        hash.update(&.{@intCast(net.queued_count)});
        if (forward.eof and reverse.eof and a.isClosedCleanly() and b.isClosedCleanly() and
            !a.hasPendingWork() and !b.hasPendingWork() and net.queued_count == 0)
        {
            for ([_]u64{
                net.packets_sent,       net.packets_delivered,     net.packets_dropped,
                net.packets_duplicated, net.duplicates_suppressed, net.packets_rejected,
            }) |count| {
                var bytes: [8]u8 = undefined;
                std.mem.writeInt(u64, &bytes, count, .little);
                hash.update(&bytes);
            }
            return hash.final();
        }
        net.advanceClock(1);
    }
    return error.StepLimit;
}

test "replay pins wrap and ordinary sequences with all network faults active" {
    try std.testing.expectEqual(0x438b5e3be564e044, try run(0));
    // Seed 23 sends an empty request and loses the first three forward packets.
    try std.testing.expectEqual(0xdc8ebcb98830b560, try run(23));
    try std.testing.expectEqual(0xa56596840900a877, try run(101));
}

test "duplex replay is stable across MSS, ring and empty request boundaries" {
    const cases = [_]struct { seed: u64, hash: u64 }{
        .{ .seed = 0, .hash = 0x82cb31a3b6fd496a },
        .{ .seed = 2, .hash = 0x07871a31f4e9301a },
        .{ .seed = 6, .hash = 0x57d3c814cb457eb2 },
        .{ .seed = std.math.maxInt(u64), .hash = 0x9a80a29641a2fe59 },
    };
    for (cases) |case| {
        const hash = try runSchedule(case.seed, false);
        try std.testing.expectEqual(case.hash, hash);
        try std.testing.expectEqual(hash, try runSchedule(case.seed, false));
    }
}

test "byte oracle rejects corrupted, reordered, missing and extra data" {
    var d = Direction{ .expected = "abcd", .accepted = 4, .closed = true };
    try d.observe("a");
    try std.testing.expectError(error.ByteMismatch, d.observe("bXd"));
    try std.testing.expectError(error.ByteMismatch, d.observe("cbd"));
    try std.testing.expectError(error.ByteMismatch, d.observe("bd"));
    try std.testing.expectError(error.EarlyEof, d.observe(""));
    try std.testing.expectError(error.ExtraBytes, d.observe("bcdd"));
    try d.observe("bcd");
    try d.observe("");
    try std.testing.expectError(error.ExtraBytes, d.observe("d"));
}

test "byte oracle checks delivery against accepted bytes and shutdown" {
    var d = Direction{ .expected = "xy", .accepted = 1 };
    try std.testing.expectError(error.UnwrittenBytes, d.observe("xy"));
    try d.observe("x");
    d.accepted += 1;
    try d.observe("y");
    try std.testing.expectError(error.EarlyEof, d.observe(""));
}
