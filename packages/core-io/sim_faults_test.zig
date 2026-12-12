const std = @import("std");
const io = @import("root.zig");
const testing = std.testing;

const a = address(1001);
const b = address(1002);
const c = address(1003);

fn address(port: u16) io.Address {
    return .{ .ip_v4 = .{ 10, 0, 0, 1 }, .port = port };
}

fn expectReceived(sim: anytype, from: io.Address, to: io.Address, expected: []const u8) !void {
    var buf: [io.datagram_bytes_max]u8 = undefined;
    const packet = sim.recvFor(to, &buf) orelse return error.TestUnexpectedResult;
    try testing.expect(packet.from.eql(from));
    try testing.expectEqualSlices(u8, expected, buf[0..packet.len]);
    sim.assertInvariants();
}

test "SimNet seed zero preserves the original drop and jitter sequence with new faults disabled" {
    var sim = io.SimNet(8).init(0, .{ .drop_pct = 25, .min_delay_ns = 10, .max_jitter_ns = 100 });
    try testing.expectEqual(0, sim.faults.dup_pct);
    try testing.expectEqual(io.datagram_bytes_max, sim.faults.mtu_bytes);
    const payload: [io.datagram_bytes_max]u8 = @splat(0xab);
    for (0..8) |_| try sim.send(a, b, &payload);
    try testing.expectEqual(1, sim.packets_dropped);
    try testing.expectEqual(7, sim.queued_count);
    try testing.expectEqual(0, sim.packets_duplicated);
    try testing.expectEqual(0, sim.duplicates_suppressed);
    for ([_]i64{ 11, 12, 94, 17, 16, 19, 50 }, 0..) |deadline, i| {
        try testing.expectEqual(deadline, sim.queue[i].deliver_at_ns);
    }
    try testing.expectEqual(0xa04620d3d0fc04a8, sim.prng.next());
    sim.advanceClock(11);
    try expectReceived(&sim, a, b, &payload);
}

test "SimNet rolls duplication only after surviving loss and jitter, breaking deadline ties by sequence" {
    var sim = io.SimNet(8).init(0, .{
        .drop_pct = 25,
        .min_delay_ns = 10,
        .max_jitter_ns = 100,
        .dup_pct = 85,
    });
    for ("abcdefgh") |byte| try sim.send(a, b, &.{byte});
    // Surviving duplication rolls are 91, 99, 75, 65 and 85.
    try testing.expectEqual(8, sim.packets_sent);
    try testing.expectEqual(3, sim.packets_dropped);
    try testing.expectEqual(2, sim.packets_duplicated);
    try testing.expectEqual(7, sim.queued_count);
    for ([_]i64{ 11, 94, 16, 16, 50, 50, 50 }, 0..) |deadline, i| {
        try testing.expectEqual(deadline, sim.queue[i].deliver_at_ns);
        try testing.expectEqual(i, sim.queue[i].seq);
    }
    try testing.expectEqual(0x216c1524cbac57c0, sim.prng.next());
    sim.advanceClock(94);
    for ("beegghc") |byte| try expectReceived(&sim, a, b, &.{byte});
    try testing.expectEqual(7, sim.packets_delivered);
}

test "SimNet last slot keeps the original and consumes the duplication roll, QueueFull consumes nothing" {
    const Net = io.SimNet(1);
    var sim = Net.init(7, .{ .dup_pct = 100, .min_delay_ns = 0, .max_jitter_ns = 0 });
    var expected = Net.Prng.init(7);
    _ = expected.random().uintLessThan(u8, 100);
    _ = expected.random().uintLessThan(u8, 100);
    try sim.send(a, b, "original");
    try testing.expectError(error.QueueFull, sim.send(a, b, "rejected"));
    try testing.expectEqualDeep(expected, sim.prng);
    try testing.expectEqual(1, sim.packets_sent);
    try testing.expectEqual(1, sim.packets_rejected);
    try testing.expectEqual(1, sim.duplicates_suppressed);
    try testing.expectEqual(0, sim.packets_duplicated);
    try testing.expectEqual(0, sim.packets_dropped);
    try testing.expectEqual(1, sim.next_seq);
    try expectReceived(&sim, a, b, "original");
}

test "SimNet copies survive slot reuse and count individually on partition and purge" {
    var sim = io.SimNet(4).init(8, .{ .dup_pct = 100, .min_delay_ns = 0, .max_jitter_ns = 0 });
    try sim.send(a, b, "first");
    try sim.send(c, b, "second");
    try expectReceived(&sim, a, b, "first");
    try expectReceived(&sim, a, b, "first");
    try sim.send(a, b, "third");
    try expectReceived(&sim, c, b, "second");
    try expectReceived(&sim, c, b, "second");
    try sim.partitionNode(a, true);
    var buf: [8]u8 = undefined;
    try testing.expect(sim.recvFor(b, &buf) == null);
    try testing.expectEqual(2, sim.packets_dropped);
    try sim.send(c, b, "fourth");
    try testing.expectEqual(2, sim.purge(c));
    try testing.expectEqual(4, sim.packets_dropped);
    try testing.expectEqual(4, sim.packets_duplicated);
    sim.assertInvariants();
}

fn expectMtu(sim: *io.SimNet(8), mtu: usize, copies: u32) !void {
    const before = sim.prng;
    const queued = sim.queued_count;
    const dropped = sim.packets_dropped;
    try sim.send(a, b, "abcd"[0 .. mtu + 1]);
    try testing.expectEqualDeep(before, sim.prng);
    try testing.expectEqual(dropped + 1, sim.packets_dropped);
    try sim.send(a, b, "abcd"[0..mtu]);
    try testing.expectEqual(queued + copies, sim.queued_count);
    sim.assertInvariants();
}

test "SimNet MTU and duplication follow link, sender, receiver and default precedence" {
    var sim = io.SimNet(8).init(9, .{ .mtu_bytes = 0, .dup_pct = 100 });
    try sim.setNodeFaults(b, .{ .mtu_bytes = 1 });
    try sim.setNodeFaults(a, .{ .mtu_bytes = 2, .dup_pct = 100 });
    try sim.setLinkFaults(a, b, .{ .mtu_bytes = 3 });
    try expectMtu(&sim, 3, 1);
    try testing.expect(sim.clearLinkFaults(a, b));
    try expectMtu(&sim, 2, 2);
    try sim.setNodeFaults(a, null);
    try expectMtu(&sim, 1, 1);
    try sim.setNodeFaults(b, null);
    try expectMtu(&sim, 0, 2);
    try testing.expectEqual(2, sim.packets_duplicated);
    try testing.expectEqual(0, sim.queue[5].len);
}

test "SimNet absolute payload limit holds above the datagram MTU and QueueFull precedes MTU loss" {
    var sim = io.SimNet(1).init(3, .{ .mtu_bytes = std.math.maxInt(u16), .max_jitter_ns = 0 });
    const payload: [io.datagram_bytes_max + 1]u8 = @splat(1);
    const before = sim.prng;
    try testing.expectError(error.PayloadTooLarge, sim.send(a, b, &payload));
    try testing.expectEqualDeep(before, sim.prng);
    try sim.send(a, b, payload[0..io.datagram_bytes_max]);
    try sim.setLinkFaults(a, b, .{ .mtu_bytes = 0 });
    try testing.expectError(error.QueueFull, sim.send(a, b, "x"));
    try testing.expectEqual(1, sim.packets_sent);
    try testing.expectEqual(1, sim.packets_rejected);
    try testing.expectEqual(0, sim.packets_dropped);
    sim.assertInvariants();
}

test "SimNet directional burst follows admission and precedes MTU, without draws" {
    var sim = io.SimNet(1).init(10, .{ .mtu_bytes = 1, .min_delay_ns = 0, .max_jitter_ns = 0 });
    try sim.dropNext(a, b, std.math.maxInt(u32));
    try sim.dropNext(a, b, 2);
    try sim.send(b, a, "r");
    const before = sim.prng;

    try sim.setLinkPartition(a, b, true);
    const oversized: [io.datagram_bytes_max + 1]u8 = @splat(1);
    try testing.expectError(error.PayloadTooLarge, sim.send(a, b, &oversized));
    try sim.send(a, b, "p");
    try sim.setLinkPartition(a, b, false);
    try testing.expectError(error.QueueFull, sim.send(a, b, "xx"));
    try testing.expectEqual(2, sim.packets_sent);
    try testing.expectEqual(1, sim.packets_rejected);
    try expectReceived(&sim, b, a, "r");

    try sim.partitionNode(b, true);
    try sim.send(a, b, "p");
    try sim.partitionNode(b, false);
    try sim.send(a, b, "xx");
    try sim.send(a, b, "x");
    try testing.expectEqualDeep(before, sim.prng);
    try testing.expectEqual(4, sim.packets_dropped);
    try sim.send(a, b, "y");
    try expectReceived(&sim, a, b, "y");
}

test "SimNet full link table retains independent bursts, partitions and overrides until cleared" {
    const Net = io.SimNet(2);
    var sim = Net.init(11, .{});
    for (0..Net.link_faults_max) |i| try sim.dropNext(address(@intCast(i)), b, 1);
    try testing.expectError(error.FaultTableFull, sim.dropNext(a, b, 1));
    try sim.dropNext(a, b, 0);
    try sim.setLinkFaults(address(0), b, .{ .dup_pct = 100 });
    try testing.expect(sim.clearLinkFaults(address(0), b));
    try sim.setLinkPartition(address(0), b, true);
    try sim.setLinkPartition(address(0), b, false);
    try testing.expectError(error.FaultTableFull, sim.setLinkFaults(a, b, .{}));
    try sim.send(address(0), b, "last");
    try testing.expectEqual(1, sim.packets_dropped);

    try testing.expectError(error.FaultTableFull, sim.partition(a, b, true));
    try testing.expect(!sim.isPartitioned(a, b));
    try sim.dropNext(a, b, 1);
    try sim.setLinkFaults(a, b, .{ .dup_pct = 100 });
    try sim.send(a, b, "last");
    try testing.expectEqual(2, sim.packets_dropped);
    try testing.expectEqual(100, sim.effectiveFaults(a, b).dup_pct);
    try testing.expectError(error.FaultTableFull, sim.dropNext(c, b, 1));
    try sim.setLinkPartition(a, b, true);
    try sim.dropNext(a, b, 2);
    try sim.dropNext(a, b, 0);
    try testing.expect(sim.isPartitioned(a, b));
    try sim.setLinkPartition(a, b, false);
    try sim.send(a, b, "kept");
    try testing.expectEqual(2, sim.queued_count);
    try sim.dropNext(address(1), b, 0);
    try sim.dropNext(c, b, 1);
    sim.assertInvariants();
}

test "SimNet local clocks saturate and move backward independently of global delivery" {
    const max = std.math.maxInt(i64);
    const min = std.math.minInt(i64);
    var sim = io.SimNet(2).init(12, .{ .min_delay_ns = 10, .max_jitter_ns = 0 });
    try sim.setNodeClockOffset(a, min);
    try sim.setNodeClockOffset(b, max);
    try testing.expectEqual(min, sim.nodeNowNs(a));
    sim.advanceClock(5);
    try testing.expectEqual(max, sim.nodeNowNs(b));
    try testing.expectEqual(5, sim.nodeNowNs(c));
    try sim.send(a, b, "global");
    try testing.expectEqual(15, sim.nextDeliveryForNs(b).?);
    var buf: [8]u8 = undefined;
    try testing.expect(sim.recvFor(b, &buf) == null);
    try sim.setNodeClockOffset(b, -100);
    sim.advanceClock(10);
    try testing.expectEqual(-85, sim.nodeNowNs(b));
    try testing.expectEqual(min + 15, sim.nodeNowNs(a));
    try expectReceived(&sim, a, b, "global");
    try sim.setNodeClockOffset(b, 0);
    try testing.expectEqual(15, sim.nodeNowNs(b));
}

test "SimStream disabled stalls allow negative node clocks, including the minimum tick" {
    var sim = io.SimNet(4).init(42, .{ .min_delay_ns = 0, .max_jitter_ns = 0 });
    try sim.setNodeClockOffset(a, std.math.minInt(i64));
    try sim.setNodeClockOffset(b, -1);
    const Stream = io.SimStream(.{});
    var sender = Stream.initEstablished(a, b, 1, .{});
    var receiver = Stream.initEstablished(b, a, 1, .{});
    try testing.expectEqual(1, try sender.write(sim.nodeNowNs(a), "X"));
    sender.step(&sim);
    try testing.expectEqual(1, receiver.pollNet(&sim));
    var out: [1]u8 = undefined;
    receiver.faults.stall_read_until_ns = 0;
    try testing.expectError(error.WouldBlock, receiver.read(sim.nodeNowNs(b), &out));
    receiver.faults = .{};
    try testing.expectEqual(1, try receiver.read(sim.nodeNowNs(b), &out));
    try testing.expectEqualSlices(u8, "X", &out);
    sender.faults.stall_write_until_ns = 0;
    try testing.expectError(error.WouldBlock, sender.write(-1, "Y"));
    try testing.expectEqual(1, try sender.write(0, "Y"));
}

test "SimNet delivery saturates at the last global tick for both copies" {
    const max = std.math.maxInt(i64);
    var sim = io.SimNet(2).init(13, .{ .min_delay_ns = max, .max_jitter_ns = max, .dup_pct = 100 });
    sim.advanceClock(max - 1);
    try sim.send(a, b, "end");
    try testing.expectEqual(max, sim.nextDeliveryNs().?);
    var buf: [3]u8 = undefined;
    try testing.expect(sim.recvFor(b, &buf) == null);
    sim.advanceClock(2);
    try testing.expectEqual(max, sim.now_ns);
    try expectReceived(&sim, a, b, "end");
    try expectReceived(&sim, a, b, "end");
}

test "SimNet full node table preserves offsets, partitions and overrides independently" {
    const Net = io.SimNet(1);
    var sim = Net.init(14, .{});
    for (0..Net.node_faults_max) |i| try sim.setNodeClockOffset(address(@intCast(i)), 1);
    try testing.expectError(error.FaultTableFull, sim.setNodeClockOffset(a, 10));
    try sim.setNodeClockOffset(a, 0);
    try sim.setNodeClockOffset(address(0), -5);
    try sim.setNodeFaults(address(0), .{ .mtu_bytes = 3 });
    try sim.setNodeFaults(address(0), null);
    try testing.expectEqual(-5, sim.nodeNowNs(address(0)));
    try sim.partitionNode(address(0), true);
    try sim.partitionNode(address(0), false);
    try testing.expectEqual(-5, sim.nodeNowNs(address(0)));
    try testing.expectError(error.FaultTableFull, sim.partitionNode(a, true));
    try sim.setNodeClockOffset(address(0), 0);
    try sim.partitionNode(a, true);
    try sim.setNodeClockOffset(a, 20);
    try sim.setNodeFaults(a, .{ .mtu_bytes = 7 });
    try sim.setNodeClockOffset(a, 0);
    try testing.expect(sim.isPartitioned(a, b));
    try testing.expectEqual(7, sim.effectiveFaults(a, b).mtu_bytes);
    try sim.partitionNode(a, false);
    try testing.expectError(error.FaultTableFull, sim.setNodeClockOffset(b, 1));
    try sim.setNodeFaults(a, null);
    try sim.setNodeClockOffset(b, 1);
    try testing.expectEqual(1, sim.nodeNowNs(address(1)));
    sim.assertInvariants();
}
