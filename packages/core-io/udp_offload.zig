//! udp_offload: Kernel UDP offload planning (GSO/GRO/PMTUD), QUIC-LB CID
//! worker encoding/routing, and Linux SO_REUSEPORT_ATTACH_BPF classic BPF
//! bytecode generator for deterministic in-kernel QUIC worker steering.

const std = @import("std");
const assert = std.debug.assert;
const core_io = @import("root.zig");

pub const gso_payload_bytes_max: u32 = 65_507;
pub const quic_cid_len_min: usize = 8;
pub const quic_cid_len_max: usize = 20;

pub const UdpOffloadConfig = struct {
    enable_gso: bool = true,
    enable_gro: bool = true,
    enable_pmtud: bool = true,
    worker_count: u16 = 4,
    batch_size_max: u32 = core_io.datagram_batch_max,

    pub fn validate(self: UdpOffloadConfig) void {
        assert(self.worker_count > 0);
        assert(self.batch_size_max > 0);
        assert(self.batch_size_max <= core_io.datagram_batch_max);
    }
};

pub const CoalescedBatch = struct {
    peer: core_io.Address,
    segment_bytes: u16,
    total_bytes: u32,
    datagram_count: u32,
};

/// Coalesces consecutive datagrams destined for the same peer with equal
/// segment size into a single UDP_SEGMENT (GSO) sendmsg buffer.
pub fn planGsoCoalesce(datagrams: []const core_io.Datagram, out_payload: []u8) ?CoalescedBatch {
    if (datagrams.len == 0) return null;
    const first = datagrams[0];
    if (first.data.len == 0 or first.data.len > out_payload.len) return null;

    const seg_len: u16 = if (first.gso_segment_bytes > 0)
        first.gso_segment_bytes
    else
        @intCast(first.data.len);

    var pos: u32 = 0;
    var count: u32 = 0;
    const limit: u32 = @min(@as(u32, @intCast(out_payload.len)), gso_payload_bytes_max);

    for (datagrams) |dg| {
        if (!dg.peer.eql(first.peer)) break;
        if (dg.data.len == 0) break;
        if (pos + dg.data.len > limit) break;

        // In Linux UDP_SEGMENT, all segments except possibly the last must equal seg_len.
        if (count > 0 and dg.data.len > seg_len) break;
        @memcpy(out_payload[pos .. pos + dg.data.len], dg.data);
        pos += @intCast(dg.data.len);
        count += 1;
        if (dg.data.len < seg_len) break; // trailing shorter segment ends the GSO train
    }

    return .{
        .peer = first.peer,
        .segment_bytes = seg_len,
        .total_bytes = pos,
        .datagram_count = count,
    };
}

/// QUIC-LB style Connection ID encoder/router embedding a 16-bit worker ID
/// obfuscated with a cluster-wide XOR mask at bytes [1..3] of the CID.
pub const QuicCidRouter = struct {
    worker_count: u16,
    mask: [2]u8,

    pub fn init(worker_count: u16, mask: [2]u8) QuicCidRouter {
        assert(worker_count > 0);
        return .{ .worker_count = worker_count, .mask = mask };
    }

    pub fn encodeCid(self: QuicCidRouter, worker_id: u16, nonce: [5]u8, out_cid: *[8]u8) void {
        assert(worker_id < self.worker_count);
        out_cid[0] = 0x40; // config rotation / version tag
        out_cid[1] = @as(u8, @truncate(worker_id >> 8)) ^ self.mask[0];
        out_cid[2] = @as(u8, @truncate(worker_id & 0xFF)) ^ self.mask[1];
        @memcpy(out_cid[3..8], &nonce);
    }

    /// Extracts the owning worker ID from a QUIC 1-RTT short-header packet
    /// (first byte has fixed bit 0x40 and header-form bit 0x80 == 0; DCID starts at byte 1).
    pub fn routeShortHeaderPacket(self: QuicCidRouter, pkt: []const u8) ?u16 {
        if (pkt.len < 1 + quic_cid_len_min) return null;
        if ((pkt[0] & 0x80) != 0) return null; // Long header (Initial/Handshake)
        const hi: u16 = pkt[2] ^ self.mask[0];
        const lo: u16 = pkt[3] ^ self.mask[1];
        const raw_id: u16 = (hi << 8) | lo;
        return raw_id % self.worker_count;
    }
};

/// Classic BPF instruction (matches Linux `struct sock_filter` ABI).
pub const SockFilter = extern struct {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
};

/// Generates a bounded classic BPF program for Linux `SO_REUSEPORT_ATTACH_BPF`
/// that reads the 16-bit worker ID from QUIC short-header DCID bytes [1..3],
/// XORs with `mask`, and returns `worker_id % worker_count`.
/// Long-header packets fall back to `0` (or kernel hash in extended eBPF).
pub fn buildReuseportQuicBpf(worker_count: u16, mask: [2]u8) [7]SockFilter {
    assert(worker_count > 0);
    const mask_u32: u32 = (@as(u32, mask[0]) << 8) | @as(u32, mask[1]);
    return .{
        // 0: A = pkt[0] (QUIC flags byte)
        .{ .code = 0x30, .jt = 0, .jf = 0, .k = 0 },
        // 1: if (A & 0x80) == 0 jump +0 (short header), else jump +4 (long header -> ret 0)
        .{ .code = 0x45, .jt = 4, .jf = 0, .k = 0x80 },
        // 2: A = ntohs(pkt[2..4]) (DCID[1..3] worker_id)
        .{ .code = 0x28, .jt = 0, .jf = 0, .k = 2 },
        // 3: A ^= mask_u32
        .{ .code = 0xA4, .jt = 0, .jf = 0, .k = mask_u32 },
        // 4: A %= worker_count
        .{ .code = 0x94, .jt = 0, .jf = 0, .k = worker_count },
        // 5: return A
        .{ .code = 0x16, .jt = 0, .jf = 0, .k = 0 },
        // 6: return 0 (fallback for long-header Initial/Handshake packets)
        .{ .code = 0x06, .jt = 0, .jf = 0, .k = 0 },
    };
}

test "GSO coalescing batches same-peer segments and stops on peer or tail boundary" {
    const p1 = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 1 }, .port = 443 };
    const p2 = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 2 }, .port = 443 };
    const dgs = [_]core_io.Datagram{
        .{ .peer = p1, .data = "aaaa", .gso_segment_bytes = 4 },
        .{ .peer = p1, .data = "bbbb", .gso_segment_bytes = 4 },
        .{ .peer = p1, .data = "cc", .gso_segment_bytes = 4 }, // shorter tail ends GSO train
        .{ .peer = p2, .data = "dddd", .gso_segment_bytes = 4 },
    };

    var out: [64]u8 = undefined;
    const batch = planGsoCoalesce(&dgs, &out) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u32, 3), batch.datagram_count);
    try std.testing.expectEqual(@as(u16, 4), batch.segment_bytes);
    try std.testing.expectEqualStrings("aaaabbbbcc", out[0..batch.total_bytes]);
}

test "QuicCidRouter and SO_REUSEPORT BPF program steer short-header packets to owning worker" {
    const router = QuicCidRouter.init(8, .{ 0x5A, 0xC3 });
    var cid: [8]u8 = undefined;
    router.encodeCid(5, .{ 1, 2, 3, 4, 5 }, &cid);

    var short_pkt: [16]u8 = @splat(0);
    short_pkt[0] = 0x43; // short header (bit 7 = 0, fixed bit = 1)
    @memcpy(short_pkt[1..9], &cid);

    try std.testing.expectEqual(@as(?u16, 5), router.routeShortHeaderPacket(&short_pkt));

    // Long-header packet (bit 7 = 1) returns null for short-header steering.
    short_pkt[0] = 0xC3;
    try std.testing.expectEqual(@as(?u16, null), router.routeShortHeaderPacket(&short_pkt));

    const bpf = buildReuseportQuicBpf(8, .{ 0x5A, 0xC3 });
    try std.testing.expectEqual(@as(usize, 7), bpf.len);
    try std.testing.expectEqual(@as(u32, 8), bpf[4].k);
}
