const std = @import("std");
const root = @import("root.zig");
const assert = std.debug.assert;

pub const Address = root.Address;

pub const header_bytes: usize = 16;
const wire_magic: u8 = 0x53;

const flag_syn: u8 = 0x01;
const flag_ack: u8 = 0x02;
const flag_fin: u8 = 0x04;
const flag_rst: u8 = 0x08;

pub const Config = struct {
    send_buf_bytes: u32 = 8192,
    recv_buf_bytes: u32 = 8192,
    ooo_slots_max: u16 = 16,
    mss_bytes: u16 = 1200,
    rto_ns: i64 = 20_000_000,
    max_retransmits: u8 = 16,

    pub fn validate(comptime self: Config) void {
        comptime {
            assert(self.send_buf_bytes >= 64);
            assert(self.recv_buf_bytes >= 64);
            assert(self.send_buf_bytes <= std.math.maxInt(i32));
            assert(self.recv_buf_bytes <= std.math.maxInt(i32));
            assert(self.ooo_slots_max >= 2);
            assert(self.mss_bytes >= 1);
            assert(header_bytes + self.mss_bytes <= root.datagram_bytes_max);
            assert(self.rto_ns > 0);
            assert(self.max_retransmits > 0);
        }
    }
};

pub const FaultKnobs = struct {
    refuse_connect: bool = false,
    reset_after_bytes: ?u64 = null,
    // Local clocks may be negative. An explicit zero still means "until zero".
    stall_read_until_ns: i64 = std.math.minInt(i64),
    stall_write_until_ns: i64 = std.math.minInt(i64),
};

pub const State = enum {
    init,
    syn_sent,
    established,
    reset,
    refused,
};

pub const StreamError = error{
    WouldBlock,
    NotConnected,
    WriteClosed,
    ConnectionReset,
    ConnectionRefused,
};

const SegmentHeader = struct {
    flags: u8,
    payload_len: u16,
    conn_id: u32,
    seq: u32,
    ack: u32,
};

pub fn peekConnId(data: []const u8) ?u32 {
    if (data.len < header_bytes) return null;
    if (data[0] != wire_magic) return null;
    return std.mem.readInt(u32, data[4..8], .big);
}

fn encodeHeader(out: *[header_bytes]u8, hdr: SegmentHeader) void {
    out[0] = wire_magic;
    out[1] = hdr.flags;
    std.mem.writeInt(u16, out[2..4], hdr.payload_len, .big);
    std.mem.writeInt(u32, out[4..8], hdr.conn_id, .big);
    std.mem.writeInt(u32, out[8..12], hdr.seq, .big);
    std.mem.writeInt(u32, out[12..16], hdr.ack, .big);
}

fn decodeHeader(data: []const u8) ?SegmentHeader {
    if (data.len < header_bytes) return null;
    if (data[0] != wire_magic) return null;
    const payload_len = std.mem.readInt(u16, data[2..4], .big);
    if (header_bytes + @as(usize, payload_len) != data.len) return null;
    return .{
        .flags = data[1],
        .payload_len = payload_len,
        .conn_id = std.mem.readInt(u32, data[4..8], .big),
        .seq = std.mem.readInt(u32, data[8..12], .big),
        .ack = std.mem.readInt(u32, data[12..16], .big),
    };
}

fn seqDiff(a: u32, b: u32) i32 {
    return @bitCast(a -% b);
}

fn seqLt(a: u32, b: u32) bool {
    return seqDiff(a, b) < 0;
}

fn seqLe(a: u32, b: u32) bool {
    return seqDiff(a, b) <= 0;
}

fn saturatingRtoDeadline(now_ns: i64, rto_ns: i64) i64 {
    assert(rto_ns > 0);
    return now_ns +| rto_ns;
}

// A wrapped wire sequence is not a ring offset unless the capacity divides 2^32.
fn writeRing(buf: []u8, offset: u64, src: []const u8) void {
    assert(src.len <= buf.len);
    const start: usize = @intCast(offset % buf.len);
    const first = @min(src.len, buf.len - start);
    @memcpy(buf[start..][0..first], src[0..first]);
    @memcpy(buf[0 .. src.len - first], src[first..]);
}

fn readRing(buf: []const u8, offset: u64, dst: []u8) void {
    assert(dst.len <= buf.len);
    const start: usize = @intCast(offset % buf.len);
    const first = @min(dst.len, buf.len - start);
    @memcpy(dst[0..first], buf[start..][0..first]);
    @memcpy(dst[first..], buf[0 .. dst.len - first]);
}

pub fn SimStream(comptime cfg: Config) type {
    cfg.validate();

    return struct {
        const Self = @This();

        const OooSlot = struct {
            occupied: bool = false,
            fin: bool = false,
            seq: u32 = 0,
            len: u16 = 0,
            data: [cfg.mss_bytes]u8 = undefined,
        };

        local: Address,
        peer: Address,
        conn_id: u32,
        state: State = .init,
        faults: FaultKnobs = .{},

        send_buf: [cfg.send_buf_bytes]u8 = undefined,
        send_base: u32 = 0,
        send_sent: u32 = 0,
        send_next: u32 = 0,
        fin_queued: bool = false,
        fin_sent: bool = false,
        fin_acked: bool = false,

        recv_buf: [cfg.recv_buf_bytes]u8 = undefined,
        recv_read: u32 = 0,
        recv_next: u32 = 0,
        peer_fin_seq: ?u32 = null,
        peer_fin_delivered: bool = false,

        ooo: [cfg.ooo_slots_max]OooSlot = @splat(.{}),

        rto_deadline_ns: ?i64 = null,
        rto_reset_pending: bool = false,
        retransmit_count: u8 = 0,
        ack_pending: bool = false,
        syn_ack_pending: bool = false,
        rst_pending: bool = false,
        reset_injected: bool = false,

        bytes_written: u64 = 0,
        bytes_read: u64 = 0,
        packets_tx: u64 = 0,
        packets_rx: u64 = 0,
        retransmits_total: u64 = 0,

        pub fn initClient(local: Address, peer: Address, conn_id: u32, faults: FaultKnobs) Self {
            return .{
                .local = local,
                .peer = peer,
                .conn_id = conn_id,
                .state = .init,
                .faults = faults,
            };
        }

        pub fn initServer(local: Address, peer: Address, conn_id: u32, faults: FaultKnobs) Self {
            return .{
                .local = local,
                .peer = peer,
                .conn_id = conn_id,
                .state = .init,
                .faults = faults,
            };
        }

        pub fn initEstablished(local: Address, peer: Address, conn_id: u32, faults: FaultKnobs) Self {
            return .{
                .local = local,
                .peer = peer,
                .conn_id = conn_id,
                .state = .established,
                .faults = faults,
            };
        }

        pub fn assertInvariants(self: *const Self) void {
            const unacked = self.send_next -% self.send_base;
            assert(unacked <= cfg.send_buf_bytes);
            assert(seqLe(self.send_base, self.send_sent));
            assert(seqLe(self.send_sent, self.send_next));

            if (self.fin_acked) {
                assert(self.fin_queued);
                assert(self.fin_sent);
                assert(self.send_base == self.send_next);
            }
            if (self.fin_sent) {
                assert(self.fin_queued);
            }

            const unread = self.recv_next -% self.recv_read;
            assert(unread <= cfg.recv_buf_bytes);

            if (self.peer_fin_delivered) {
                assert(self.peer_fin_seq != null);
                assert(self.recv_next == self.peer_fin_seq.?);
            }
            if (self.peer_fin_seq) |fseq| {
                assert(seqLe(self.recv_next, fseq));
            }

            const recv_free = self.recvFree();
            for (&self.ooo) |*slot| {
                if (!slot.occupied) continue;
                assert(slot.len <= cfg.mss_bytes);
                assert(slot.len > 0 or slot.fin);
                if (recv_free == 0) {
                    assert(seqLe(self.recv_next, slot.seq));
                } else {
                    assert(seqLt(self.recv_next, slot.seq));
                }
            }

            assert(self.retransmit_count <= cfg.max_retransmits);
        }

        pub fn connect(self: *Self, net: anytype) void {
            assert(self.state == .init);
            if (self.faults.refuse_connect) {
                self.state = .refused;
                return;
            }
            self.state = .syn_sent;
            self.retransmit_count = 0;
            _ = self.sendControl(net, flag_syn, 0, 0);
            self.rto_deadline_ns = saturatingRtoDeadline(net.now_ns, cfg.rto_ns);
            self.assertInvariants();
        }

        pub fn write(self: *Self, now_ns: i64, data: []const u8) StreamError!usize {
            if (self.state == .refused) return error.ConnectionRefused;
            if (self.state == .reset) return error.ConnectionReset;
            if (self.state != .established) return error.NotConnected;
            if (self.fin_queued) return error.WriteClosed;
            if (data.len == 0) return 0;
            if (now_ns < self.faults.stall_write_until_ns) return error.WouldBlock;

            const used = self.send_next -% self.send_base;
            assert(used <= cfg.send_buf_bytes);
            const avail: usize = @intCast(cfg.send_buf_bytes - used);
            if (avail == 0) return error.WouldBlock;

            const n = @min(data.len, avail);
            writeRing(&self.send_buf, self.bytes_written, data[0..n]);
            self.send_next +%= @intCast(n);
            self.bytes_written += n;
            self.assertInvariants();
            return n;
        }

        pub fn read(self: *Self, now_ns: i64, out: []u8) StreamError!usize {
            if (self.state == .refused) return error.ConnectionRefused;
            if (self.state == .reset) return error.ConnectionReset;
            if (self.state != .established) return error.NotConnected;
            if (out.len == 0) return 0;
            if (now_ns < self.faults.stall_read_until_ns) return error.WouldBlock;

            const unread = self.recv_next -% self.recv_read;
            if (unread == 0) {
                if (self.peer_fin_delivered) return 0;
                return error.WouldBlock;
            }

            const n = @min(out.len, @as(usize, @intCast(unread)));
            readRing(&self.recv_buf, self.bytes_read, out[0..n]);
            self.recv_read +%= @intCast(n);
            self.bytes_read += n;
            self.promoteOoo();
            self.assertInvariants();
            return n;
        }

        pub fn shutdownWrite(self: *Self) StreamError!void {
            if (self.state == .refused) return error.ConnectionRefused;
            if (self.state == .reset) return error.ConnectionReset;
            if (self.state != .established) return error.NotConnected;
            self.fin_queued = true;
            self.assertInvariants();
        }

        pub fn reset(self: *Self, net: anytype) void {
            if (self.state == .reset or self.state == .refused) return;
            self.state = .reset;
            self.rto_deadline_ns = null;
            self.ack_pending = false;
            self.syn_ack_pending = false;
            self.clearOoo();
            if (!self.sendControl(net, flag_rst, self.send_sent, self.ackNumber())) {
                self.rst_pending = true;
            }
            self.assertInvariants();
        }

        pub fn isClosedCleanly(self: *const Self) bool {
            return self.state == .established and
                self.fin_acked and
                self.peer_fin_delivered and
                self.recv_read == self.recv_next;
        }

        pub fn hasPendingWork(self: *const Self) bool {
            if (self.rst_pending or self.syn_ack_pending or self.ack_pending) return true;
            if (self.state == .syn_sent) return true;
            if (self.state == .established) {
                if (self.send_base != self.send_next) return true;
                if (self.fin_queued and !self.fin_acked) return true;
            }
            return false;
        }

        pub fn onDatagram(self: *Self, from: Address, data: []const u8) bool {
            if (!from.eql(self.peer)) return false;
            const hdr = decodeHeader(data) orelse return false;
            if (hdr.conn_id != self.conn_id) return false;
            self.packets_rx += 1;

            const payload = data[header_bytes..];

            if ((hdr.flags & flag_rst) != 0) {
                if (self.state == .syn_sent) {
                    self.state = .refused;
                } else {
                    self.state = .reset;
                }
                self.rto_deadline_ns = null;
                self.ack_pending = false;
                self.syn_ack_pending = false;
                self.clearOoo();
                self.assertInvariants();
                return true;
            }

            if ((hdr.flags & flag_syn) != 0 and (hdr.flags & flag_ack) == 0) {
                if (self.faults.refuse_connect) {
                    self.state = .refused;
                    self.rst_pending = true;
                    self.assertInvariants();
                    return true;
                }
                if (self.state == .init or self.state == .established) {
                    self.state = .established;
                    self.syn_ack_pending = true;
                }
                self.assertInvariants();
                return true;
            }

            if ((hdr.flags & flag_syn) != 0 and (hdr.flags & flag_ack) != 0) {
                if (self.state == .syn_sent) {
                    self.state = .established;
                    self.rto_deadline_ns = null;
                    self.retransmit_count = 0;
                    self.ack_pending = true;
                } else if (self.state == .established) {
                    self.ack_pending = true;
                }
                self.assertInvariants();
                return true;
            }

            if (self.state != .established) {
                if (self.state == .reset or self.state == .refused) {
                    self.rst_pending = true;
                }
                self.assertInvariants();
                return true;
            }

            if ((hdr.flags & flag_ack) != 0) {
                self.processAck(hdr.ack);
            }

            const has_fin = (hdr.flags & flag_fin) != 0;
            if (payload.len > 0 or has_fin) {
                self.ingestData(hdr.seq, payload, has_fin);
                self.ack_pending = true;
            }

            self.assertInvariants();
            return true;
        }

        fn matchesStream(self: *const Self, from: Address, data: []const u8) bool {
            if (!from.eql(self.peer)) return false;
            const cid = peekConnId(data) orelse return false;
            return cid == self.conn_id;
        }

        pub fn pollNet(self: *Self, net: anytype) u32 {
            var buf: [root.datagram_bytes_max]u8 = undefined;
            var processed: u32 = 0;
            while (net.recvForMatching(self.local, &buf, self, matchesStream)) |pkt| {
                _ = self.onDatagram(pkt.from, buf[0..pkt.len]);
                processed += 1;
            }
            return processed;
        }

        pub fn pollDemux(net: anytype, local: Address, streams: []const *Self) u32 {
            var buf: [root.datagram_bytes_max]u8 = undefined;
            var processed: u32 = 0;
            while (net.recvFor(local, &buf)) |pkt| {
                const payload = buf[0..pkt.len];
                const cid = peekConnId(payload) orelse continue;
                for (streams) |stream| {
                    if (stream.conn_id == cid and stream.peer.eql(pkt.from)) {
                        if (stream.onDatagram(pkt.from, payload)) {
                            processed += 1;
                        }
                        break;
                    }
                }
            }
            return processed;
        }

        pub fn step(self: *Self, net: anytype) void {
            if (self.rst_pending) {
                if (self.sendControl(net, flag_rst, self.send_sent, self.ackNumber())) {
                    self.rst_pending = false;
                }
                self.assertInvariants();
                return;
            }

            if (self.state == .established and !self.reset_injected) {
                if (self.faults.reset_after_bytes) |limit| {
                    if (self.bytes_written >= limit or self.bytes_read >= limit) {
                        self.reset_injected = true;
                        self.reset(net);
                        return;
                    }
                }
            }

            if (self.syn_ack_pending) {
                if (self.sendControl(net, flag_syn | flag_ack, 0, self.ackNumber())) {
                    self.syn_ack_pending = false;
                }
            }

            if (self.state == .syn_sent) {
                if (self.rto_deadline_ns) |deadline| {
                    if (net.now_ns >= deadline) {
                        if (self.retransmit_count >= cfg.max_retransmits) {
                            self.state = .reset;
                            self.rto_deadline_ns = null;
                            self.assertInvariants();
                            return;
                        }
                        self.retransmit_count += 1;
                        self.retransmits_total += 1;
                        _ = self.sendControl(net, flag_syn, 0, 0);
                        self.rto_deadline_ns = saturatingRtoDeadline(net.now_ns, cfg.rto_ns);
                    }
                }
                self.assertInvariants();
                return;
            }

            if (self.state != .established) {
                self.assertInvariants();
                return;
            }

            while (self.send_sent != self.send_next) {
                const rem = self.send_next -% self.send_sent;
                const chunk: u16 = @intCast(@min(rem, @as(u32, cfg.mss_bytes)));
                const attach_fin = self.fin_queued and !self.fin_sent and (rem == @as(u32, chunk));
                const flags: u8 = flag_ack | (if (attach_fin) flag_fin else 0);
                if (!self.sendDataChunk(net, self.send_sent, chunk, flags)) break;
                self.send_sent +%= chunk;
                if (attach_fin) self.fin_sent = true;
                self.ack_pending = false;
                if (self.rto_deadline_ns == null) {
                    self.rto_deadline_ns = saturatingRtoDeadline(net.now_ns, cfg.rto_ns);
                }
            }

            if (self.fin_queued and !self.fin_sent and self.send_sent == self.send_next) {
                if (self.sendControl(net, flag_fin | flag_ack, self.send_next, self.ackNumber())) {
                    self.fin_sent = true;
                    self.ack_pending = false;
                    if (self.rto_deadline_ns == null) {
                        self.rto_deadline_ns = saturatingRtoDeadline(net.now_ns, cfg.rto_ns);
                    }
                }
            }

            if (self.rto_reset_pending) {
                self.rto_reset_pending = false;
                if (self.send_base != self.send_next or (self.fin_sent and !self.fin_acked)) {
                    self.rto_deadline_ns = saturatingRtoDeadline(net.now_ns, cfg.rto_ns);
                } else {
                    self.rto_deadline_ns = null;
                }
            }

            if (self.rto_deadline_ns) |deadline| {
                if (net.now_ns >= deadline) {
                    if (self.send_base == self.send_next and (!self.fin_queued or self.fin_acked)) {
                        self.rto_deadline_ns = null;
                        self.retransmit_count = 0;
                    } else if (self.retransmit_count >= cfg.max_retransmits) {
                        self.state = .reset;
                        self.rto_deadline_ns = null;
                        self.clearOoo();
                        _ = self.sendControl(net, flag_rst, self.send_sent, self.ackNumber());
                        self.assertInvariants();
                        return;
                    } else {
                        self.retransmit_count += 1;
                        self.retransmits_total += 1;
                        if (self.send_base != self.send_next) {
                            const unacked = self.send_next -% self.send_base;
                            const chunk: u16 = @intCast(@min(unacked, @as(u32, cfg.mss_bytes)));
                            const attach_fin = self.fin_queued and (unacked == @as(u32, chunk));
                            const flags: u8 = flag_ack | (if (attach_fin) flag_fin else 0);
                            if (self.sendDataChunk(net, self.send_base, chunk, flags)) {
                                if (seqLt(self.send_sent, self.send_base +% chunk)) {
                                    self.send_sent = self.send_base +% chunk;
                                }
                                if (attach_fin) self.fin_sent = true;
                                self.ack_pending = false;
                            }
                        } else if (self.fin_queued and !self.fin_acked) {
                            if (self.sendControl(net, flag_fin | flag_ack, self.send_next, self.ackNumber())) {
                                self.fin_sent = true;
                                self.ack_pending = false;
                            }
                        }
                        self.rto_deadline_ns = saturatingRtoDeadline(net.now_ns, cfg.rto_ns);
                    }
                }
            }

            if (self.ack_pending) {
                if (self.sendControl(net, flag_ack, self.send_sent, self.ackNumber())) {
                    self.ack_pending = false;
                }
            }

            self.assertInvariants();
        }

        fn ackNumber(self: *const Self) u32 {
            return if (self.peer_fin_delivered) self.recv_next +% 1 else self.recv_next;
        }

        fn processAck(self: *Self, ack: u32) void {
            const max_data_ack = self.send_sent;
            if (seqLt(self.send_base, ack) and seqLe(ack, max_data_ack)) {
                self.send_base = ack;
                self.retransmit_count = 0;
                if (self.send_base == self.send_next and (!self.fin_sent or self.fin_acked)) {
                    self.rto_deadline_ns = null;
                    self.rto_reset_pending = false;
                } else {
                    self.rto_reset_pending = true;
                }
            }
            if (self.fin_sent and !self.fin_acked) {
                const fin_ack_target = self.send_next +% 1;
                if (ack == fin_ack_target) {
                    self.send_base = self.send_next;
                    self.fin_acked = true;
                    self.retransmit_count = 0;
                    self.rto_deadline_ns = null;
                }
            }
        }

        fn recvFree(self: *const Self) u32 {
            const unread = self.recv_next -% self.recv_read;
            assert(unread <= cfg.recv_buf_bytes);
            return cfg.recv_buf_bytes - unread;
        }

        fn appendReceived(self: *Self, data: []const u8) void {
            assert(data.len <= self.recvFree());
            const unread = self.recv_next -% self.recv_read;
            writeRing(&self.recv_buf, self.bytes_read + unread, data);
            self.recv_next +%= @intCast(data.len);
        }

        fn ingestData(self: *Self, seq: u32, payload: []const u8, has_fin: bool) void {
            if (self.peer_fin_delivered) return;

            var eff_seq = seq;
            var eff_data = payload;
            var eff_fin = has_fin;

            if (self.peer_fin_seq) |fseq| {
                const seg_end = eff_seq +% @as(u32, @intCast(eff_data.len));
                if (seqLt(fseq, eff_seq)) return;
                if (seqLt(fseq, seg_end)) {
                    const keep: usize = @intCast(fseq -% eff_seq);
                    eff_data = eff_data[0..keep];
                    eff_fin = true;
                }
            }

            if (seqLt(eff_seq, self.recv_next)) {
                const overlap = self.recv_next -% eff_seq;
                if (overlap >= eff_data.len) {
                    if (eff_fin and (eff_seq +% @as(u32, @intCast(eff_data.len))) == self.recv_next) {
                        self.peer_fin_seq = self.recv_next;
                        self.peer_fin_delivered = true;
                        self.clearOoo();
                    }
                    return;
                }
                const skip: usize = @intCast(overlap);
                eff_data = eff_data[skip..];
                eff_seq = self.recv_next;
            }

            if (eff_seq == self.recv_next) {
                const free = self.recvFree();
                const take: usize = @min(eff_data.len, @as(usize, @intCast(free)));
                self.appendReceived(eff_data[0..take]);
                if (eff_fin and take == eff_data.len) {
                    self.peer_fin_seq = self.recv_next;
                    self.peer_fin_delivered = true;
                    self.clearOoo();
                    return;
                }
                self.promoteOoo();
                return;
            }

            if (eff_data.len > cfg.mss_bytes) return;
            if (eff_data.len == 0 and !eff_fin) return;

            for (&self.ooo) |*slot| {
                if (slot.occupied and slot.seq == eff_seq) {
                    if (eff_data.len > slot.len or (eff_fin and !slot.fin)) {
                        @memcpy(slot.data[0..eff_data.len], eff_data);
                        slot.len = @intCast(eff_data.len);
                        slot.fin = slot.fin or eff_fin;
                    }
                    return;
                }
            }
            for (&self.ooo) |*slot| {
                if (!slot.occupied) {
                    slot.occupied = true;
                    slot.seq = eff_seq;
                    slot.len = @intCast(eff_data.len);
                    slot.fin = eff_fin;
                    @memcpy(slot.data[0..eff_data.len], eff_data);
                    return;
                }
            }
        }

        fn promoteOoo(self: *Self) void {
            if (self.peer_fin_delivered) return;
            var progressed = true;
            while (progressed) {
                progressed = false;
                for (&self.ooo) |*slot| {
                    if (!slot.occupied) continue;
                    const slot_end = slot.seq +% @as(u32, slot.len);
                    if (seqLe(slot_end, self.recv_next)) {
                        if (slot.fin and slot_end == self.recv_next) {
                            self.peer_fin_seq = self.recv_next;
                            self.peer_fin_delivered = true;
                            self.clearOoo();
                            return;
                        }
                        slot.occupied = false;
                        progressed = true;
                        continue;
                    }
                    if (seqLe(slot.seq, self.recv_next)) {
                        const skip: usize = @intCast(self.recv_next -% slot.seq);
                        const rem = slot.data[skip..slot.len];
                        const free = self.recvFree();
                        if (free == 0 and rem.len > 0) {
                            if (skip > 0) {
                                std.mem.copyForwards(u8, slot.data[0..rem.len], rem);
                                slot.seq = self.recv_next;
                                slot.len = @intCast(rem.len);
                            }
                            continue;
                        }
                        const take: usize = @min(rem.len, @as(usize, @intCast(free)));
                        self.appendReceived(rem[0..take]);
                        if (take == rem.len) {
                            const was_fin = slot.fin;
                            slot.occupied = false;
                            if (was_fin) {
                                self.peer_fin_seq = self.recv_next;
                                self.peer_fin_delivered = true;
                                self.clearOoo();
                                return;
                            }
                            progressed = true;
                        } else {
                            const new_start = skip + take;
                            const new_len = @as(usize, slot.len) - new_start;
                            std.mem.copyForwards(u8, slot.data[0..new_len], slot.data[new_start..slot.len]);
                            slot.seq = self.recv_next;
                            slot.len = @intCast(new_len);
                        }
                    }
                }
            }
        }

        fn clearOoo(self: *Self) void {
            for (&self.ooo) |*slot| {
                slot.occupied = false;
            }
        }

        fn sendControl(self: *Self, net: anytype, flags: u8, seq: u32, ack: u32) bool {
            var pkt: [header_bytes]u8 = undefined;
            encodeHeader(&pkt, .{
                .flags = flags,
                .payload_len = 0,
                .conn_id = self.conn_id,
                .seq = seq,
                .ack = ack,
            });
            net.send(self.local, self.peer, &pkt) catch return false;
            self.packets_tx += 1;
            return true;
        }

        fn sendDataChunk(self: *Self, net: anytype, seq: u32, len: u16, flags: u8) bool {
            var pkt: [header_bytes + cfg.mss_bytes]u8 = undefined;
            encodeHeader(pkt[0..header_bytes], .{
                .flags = flags,
                .payload_len = len,
                .conn_id = self.conn_id,
                .seq = seq,
                .ack = self.ackNumber(),
            });
            const distance = self.send_next -% seq;
            assert(distance >= len and distance <= self.send_next -% self.send_base);
            readRing(&self.send_buf, self.bytes_written - distance, pkt[header_bytes..][0..len]);
            net.send(self.local, self.peer, pkt[0 .. header_bytes + @as(usize, len)]) catch return false;
            self.packets_tx += 1;
            return true;
        }
    };
}

test "SimStream delivers multi-MTU bidirectional streams in order under heavy loss and reordering" {
    const TestStream = SimStream(.{
        .send_buf_bytes = 2048,
        .recv_buf_bytes = 2048,
        .ooo_slots_max = 16,
        .mss_bytes = 256,
        .rto_ns = 15_000_000,
        .max_retransmits = 32,
    });
    const addr_a = Address{ .ip_v4 = .{ 10, 0, 0, 1 }, .port = 40001 };
    const addr_b = Address{ .ip_v4 = .{ 10, 0, 0, 2 }, .port = 443 };

    const seeds = [_]u64{ 0x5101CE, 0xCAFEBABE, 0x1337C0DE, 0x00000042 };
    for (seeds) |seed| {
        var net = root.SimNet(128).init(seed, .{
            .drop_pct = 25,
            .min_delay_ns = 1_000_000,
            .max_jitter_ns = 12_000_000,
        });

        var a = TestStream.initClient(addr_a, addr_b, 77, .{});
        var b = TestStream.initServer(addr_b, addr_a, 77, .{});
        a.connect(&net);

        var expected_a_to_b: [6144]u8 = undefined;
        var expected_b_to_a: [4096]u8 = undefined;
        for (&expected_a_to_b, 0..) |*byte, i| byte.* = @truncate((i * 31 + seed) ^ 0xA5);
        for (&expected_b_to_a, 0..) |*byte, i| byte.* = @truncate((i * 17 + seed + 3) ^ 0x5A);

        var got_at_b: [6144]u8 = undefined;
        var got_at_a: [4096]u8 = undefined;
        var a_sent: usize = 0;
        var b_sent: usize = 0;
        var b_recvd: usize = 0;
        var a_recvd: usize = 0;
        var a_eof = false;
        var b_eof = false;

        var ticks: u32 = 0;
        while (ticks < 4000 and (!a.isClosedCleanly() or !b.isClosedCleanly() or !a_eof or !b_eof)) : (ticks += 1) {
            _ = a.pollNet(&net);
            _ = b.pollNet(&net);

            if (a.state == .established) {
                if (a_sent < expected_a_to_b.len) {
                    const chunk = @min(expected_a_to_b.len - a_sent, 333);
                    if (a.write(net.now_ns, expected_a_to_b[a_sent .. a_sent + chunk])) |n| {
                        a_sent += n;
                    } else |err| {
                        try std.testing.expectEqual(error.WouldBlock, err);
                    }
                } else if (!a.fin_queued) {
                    try a.shutdownWrite();
                }

                if (!a_eof) {
                    var tmp: [211]u8 = undefined;
                    if (a.read(net.now_ns, &tmp)) |n| {
                        if (n == 0) {
                            a_eof = true;
                        } else {
                            @memcpy(got_at_a[a_recvd .. a_recvd + n], tmp[0..n]);
                            a_recvd += n;
                        }
                    } else |err| {
                        try std.testing.expectEqual(error.WouldBlock, err);
                    }
                }
            }

            if (b.state == .established) {
                if (b_sent < expected_b_to_a.len) {
                    const chunk = @min(expected_b_to_a.len - b_sent, 277);
                    if (b.write(net.now_ns, expected_b_to_a[b_sent .. b_sent + chunk])) |n| {
                        b_sent += n;
                    } else |err| {
                        try std.testing.expectEqual(error.WouldBlock, err);
                    }
                } else if (!b.fin_queued) {
                    try b.shutdownWrite();
                }

                if (!b_eof) {
                    var tmp: [193]u8 = undefined;
                    if (b.read(net.now_ns, &tmp)) |n| {
                        if (n == 0) {
                            b_eof = true;
                        } else {
                            @memcpy(got_at_b[b_recvd .. b_recvd + n], tmp[0..n]);
                            b_recvd += n;
                        }
                    } else |err| {
                        try std.testing.expectEqual(error.WouldBlock, err);
                    }
                }
            }

            a.step(&net);
            b.step(&net);
            a.assertInvariants();
            b.assertInvariants();
            net.advanceClock(2_000_000);
        }

        try std.testing.expect(a_eof);
        try std.testing.expect(b_eof);
        try std.testing.expectEqual(expected_a_to_b.len, b_recvd);
        try std.testing.expectEqual(expected_b_to_a.len, a_recvd);
        try std.testing.expectEqualSlices(u8, &expected_a_to_b, &got_at_b);
        try std.testing.expectEqualSlices(u8, &expected_b_to_a, &got_at_a);
        try std.testing.expect(a.isClosedCleanly());
        try std.testing.expect(b.isClosedCleanly());
        try std.testing.expect(a.retransmits_total > 0 or b.retransmits_total > 0);
        try std.testing.expect(net.checkAccountingInvariant());
    }
}

test "SimStream supports directional half-close under loss while reverse direction continues" {
    const TestStream = SimStream(.{
        .send_buf_bytes = 1024,
        .recv_buf_bytes = 1024,
        .mss_bytes = 128,
        .rto_ns = 10_000_000,
        .max_retransmits = 24,
    });
    const addr_a = Address{ .ip_v4 = .{ 10, 0, 1, 1 }, .port = 5000 };
    const addr_b = Address{ .ip_v4 = .{ 10, 0, 1, 2 }, .port = 5001 };

    var net = root.SimNet(64).init(0xABCD, .{ .drop_pct = 20, .min_delay_ns = 1_000_000, .max_jitter_ns = 5_000_000 });
    var a = TestStream.initEstablished(addr_a, addr_b, 1, .{});
    var b = TestStream.initEstablished(addr_b, addr_a, 1, .{});

    const req = "GET /half-close HTTP/1.1\r\nHost: test\r\n\r\n";
    try std.testing.expectEqual(req.len, try a.write(net.now_ns, req));
    try a.shutdownWrite();
    try std.testing.expectError(error.WriteClosed, a.write(net.now_ns, "x"));

    var b_buf: [128]u8 = undefined;
    var b_len: usize = 0;
    var b_saw_eof = false;
    var ticks: u32 = 0;
    while (ticks < 500 and !b_saw_eof) : (ticks += 1) {
        _ = a.pollNet(&net);
        _ = b.pollNet(&net);
        if (b.read(net.now_ns, b_buf[b_len..])) |n| {
            if (n == 0) b_saw_eof = true else b_len += n;
        } else |_| {}
        a.step(&net);
        b.step(&net);
        net.advanceClock(2_000_000);
    }
    try std.testing.expect(b_saw_eof);
    try std.testing.expectEqualStrings(req, b_buf[0..b_len]);

    const resp = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone";
    try std.testing.expectEqual(resp.len, try b.write(net.now_ns, resp));
    try b.shutdownWrite();

    var a_buf: [128]u8 = undefined;
    var a_len: usize = 0;
    var a_saw_eof = false;
    ticks = 0;
    while (ticks < 500 and (!a_saw_eof or !b.isClosedCleanly())) : (ticks += 1) {
        _ = a.pollNet(&net);
        _ = b.pollNet(&net);
        if (!a_saw_eof) {
            if (a.read(net.now_ns, a_buf[a_len..])) |n| {
                if (n == 0) a_saw_eof = true else a_len += n;
            } else |_| {}
        }
        a.step(&net);
        b.step(&net);
        net.advanceClock(2_000_000);
    }
    try std.testing.expect(a_saw_eof);
    try std.testing.expectEqualStrings(resp, a_buf[0..a_len]);
    try std.testing.expect(a.isClosedCleanly());
    try std.testing.expect(b.isClosedCleanly());
}

test "SimStream enforces refuse, reset, reset_after_bytes, stall knobs, and partition recovery" {
    const TestStream = SimStream(.{
        .send_buf_bytes = 512,
        .recv_buf_bytes = 512,
        .mss_bytes = 128,
        .rto_ns = 10_000_000,
        .max_retransmits = 6,
    });
    const addr_a = Address{ .ip_v4 = .{ 10, 0, 2, 1 }, .port = 6000 };
    const addr_b = Address{ .ip_v4 = .{ 10, 0, 2, 2 }, .port = 6001 };

    {
        var net = root.SimNet(32).init(1, .{ .drop_pct = 0, .min_delay_ns = 1_000_000, .max_jitter_ns = 0 });
        var c = TestStream.initClient(addr_a, addr_b, 10, .{});
        var s = TestStream.initServer(addr_b, addr_a, 10, .{ .refuse_connect = true });
        c.connect(&net);
        var i: u32 = 0;
        while (i < 10) : (i += 1) {
            net.advanceClock(1_000_000);
            _ = s.pollNet(&net);
            s.step(&net);
            _ = c.pollNet(&net);
            c.step(&net);
        }
        try std.testing.expectEqual(State.refused, c.state);
        try std.testing.expectError(error.ConnectionRefused, c.write(net.now_ns, "hi"));
        var out: [8]u8 = undefined;
        try std.testing.expectError(error.ConnectionRefused, c.read(net.now_ns, &out));
    }

    {
        var net = root.SimNet(32).init(2, .{ .drop_pct = 0, .min_delay_ns = 1_000_000, .max_jitter_ns = 0 });
        var a = TestStream.initEstablished(addr_a, addr_b, 20, .{
            .stall_write_until_ns = 5_000_000,
            .stall_read_until_ns = 5_000_000,
        });
        var b = TestStream.initEstablished(addr_b, addr_a, 20, .{
            .reset_after_bytes = 4,
        });
        var out: [16]u8 = undefined;
        try std.testing.expectError(error.WouldBlock, a.write(net.now_ns, "hello"));
        try std.testing.expectError(error.WouldBlock, a.read(net.now_ns, &out));

        net.advanceClock(5_000_000);
        try std.testing.expectEqual(@as(usize, 5), try a.write(net.now_ns, "hello"));
        a.step(&net);
        net.advanceClock(1_000_000);
        _ = b.pollNet(&net);
        try std.testing.expectEqual(@as(usize, 5), try b.read(net.now_ns, &out));
        b.step(&net);
        try std.testing.expectEqual(State.reset, b.state);
        net.advanceClock(1_000_000);
        _ = a.pollNet(&net);
        try std.testing.expectEqual(State.reset, a.state);
        try std.testing.expectError(error.ConnectionReset, a.write(net.now_ns, "more"));
    }

    {
        var net = root.SimNet(32).init(3, .{ .drop_pct = 0, .min_delay_ns = 1_000_000, .max_jitter_ns = 0 });
        var a = TestStream.initEstablished(addr_a, addr_b, 30, .{});
        var b = TestStream.initEstablished(addr_b, addr_a, 30, .{});

        try net.partition(addr_a, addr_b, true);
        try std.testing.expectEqual(@as(usize, 7), try a.write(net.now_ns, "survive"));
        var i: u32 = 0;
        while (i < 15) : (i += 1) {
            a.step(&net);
            _ = b.pollNet(&net);
            b.step(&net);
            net.advanceClock(2_000_000);
        }
        try std.testing.expect(a.retransmits_total > 0);
        try std.testing.expectEqual(State.established, a.state);

        try net.partition(addr_a, addr_b, false);
        var out: [16]u8 = undefined;
        var got: usize = 0;
        i = 0;
        while (i < 30 and got < 7) : (i += 1) {
            a.step(&net);
            _ = b.pollNet(&net);
            if (b.read(net.now_ns, out[got..])) |n| got += n else |_| {}
            b.step(&net);
            _ = a.pollNet(&net);
            net.advanceClock(2_000_000);
        }
        try std.testing.expectEqualStrings("survive", out[0..got]);
    }

    {
        var net = root.SimNet(32).init(4, .{ .drop_pct = 100, .min_delay_ns = 1_000_000, .max_jitter_ns = 0 });
        var a = TestStream.initEstablished(addr_a, addr_b, 40, .{});
        try std.testing.expectEqual(@as(usize, 4), try a.write(net.now_ns, "lost"));
        var i: u32 = 0;
        while (i < 100 and a.state == .established) : (i += 1) {
            a.step(&net);
            net.advanceClock(5_000_000);
        }
        try std.testing.expectEqual(State.reset, a.state);
        try std.testing.expectEqual(@as(u8, 6), a.retransmit_count);
    }
}

test "SimStream isolates concurrent connections multiplexed over one SimNet address" {
    const TestStream = SimStream(.{
        .send_buf_bytes = 512,
        .recv_buf_bytes = 512,
        .mss_bytes = 64,
        .rto_ns = 10_000_000,
    });
    const addr_c = Address{ .ip_v4 = .{ 10, 0, 3, 1 }, .port = 7000 };
    const addr_s = Address{ .ip_v4 = .{ 10, 0, 3, 2 }, .port = 443 };

    var net = root.SimNet(64).init(0x999, .{ .drop_pct = 15, .min_delay_ns = 1_000_000, .max_jitter_ns = 4_000_000 });
    var c1 = TestStream.initEstablished(addr_c, addr_s, 101, .{});
    var s1 = TestStream.initEstablished(addr_s, addr_c, 101, .{});
    var c2 = TestStream.initEstablished(addr_c, addr_s, 202, .{});
    var s2 = TestStream.initEstablished(addr_s, addr_c, 202, .{});

    const msg1 = "stream-one-payload-alpha-beta-gamma-delta";
    const msg2 = "stream-two-payload-0123456789-9876543210";
    try std.testing.expectEqual(msg1.len, try c1.write(net.now_ns, msg1));
    try std.testing.expectEqual(msg2.len, try c2.write(net.now_ns, msg2));

    var out1: [64]u8 = undefined;
    var out2: [64]u8 = undefined;
    var len1: usize = 0;
    var len2: usize = 0;
    var pkt_buf: [root.datagram_bytes_max]u8 = undefined;

    var ticks: u32 = 0;
    while (ticks < 400 and (len1 < msg1.len or len2 < msg2.len)) : (ticks += 1) {
        while (net.recvFor(addr_s, &pkt_buf)) |pkt| {
            const cid = peekConnId(pkt_buf[0..pkt.len]) orelse continue;
            if (cid == 101) _ = s1.onDatagram(pkt.from, pkt_buf[0..pkt.len]);
            if (cid == 202) _ = s2.onDatagram(pkt.from, pkt_buf[0..pkt.len]);
        }
        while (net.recvFor(addr_c, &pkt_buf)) |pkt| {
            const cid = peekConnId(pkt_buf[0..pkt.len]) orelse continue;
            if (cid == 101) _ = c1.onDatagram(pkt.from, pkt_buf[0..pkt.len]);
            if (cid == 202) _ = c2.onDatagram(pkt.from, pkt_buf[0..pkt.len]);
        }
        if (s1.read(net.now_ns, out1[len1..])) |n| len1 += n else |_| {}
        if (s2.read(net.now_ns, out2[len2..])) |n| len2 += n else |_| {}
        c1.step(&net);
        c2.step(&net);
        s1.step(&net);
        s2.step(&net);
        net.advanceClock(2_000_000);
    }

    try std.testing.expectEqualStrings(msg1, out1[0..len1]);
    try std.testing.expectEqualStrings(msg2, out2[0..len2]);
    try std.testing.expect(net.checkAccountingInvariant());
}

test "SimStream handles full receive window with overlapping and head-of-line out-of-order segments" {
    const TestStream = SimStream(.{
        .send_buf_bytes = 256,
        .recv_buf_bytes = 64,
        .ooo_slots_max = 8,
        .mss_bytes = 64,
        .rto_ns = 10_000_000,
    });
    const addr_a = Address{ .ip_v4 = .{ 10, 0, 4, 1 }, .port = 8000 };
    const addr_b = Address{ .ip_v4 = .{ 10, 0, 4, 2 }, .port = 8001 };

    var b = TestStream.initEstablished(addr_b, addr_a, 55, .{});

    var expected: [96]u8 = undefined;
    for (&expected, 0..) |*byte, i| byte.* = @truncate(i + 1);

    var pkt_ooo: [header_bytes + 36]u8 = undefined;
    encodeHeader(pkt_ooo[0..header_bytes], .{
        .flags = flag_ack | flag_fin,
        .payload_len = 36,
        .conn_id = 55,
        .seq = 60,
        .ack = 0,
    });
    @memcpy(pkt_ooo[header_bytes..], expected[60..96]);
    try std.testing.expect(b.onDatagram(addr_a, &pkt_ooo));

    var pkt_fill: [header_bytes + 64]u8 = undefined;
    encodeHeader(pkt_fill[0..header_bytes], .{
        .flags = flag_ack,
        .payload_len = 64,
        .conn_id = 55,
        .seq = 0,
        .ack = 0,
    });
    @memcpy(pkt_fill[header_bytes..], expected[0..64]);
    try std.testing.expect(b.onDatagram(addr_a, &pkt_fill));
    b.assertInvariants();

    var got: [96]u8 = undefined;
    var total: usize = 0;
    var saw_eof = false;
    while (!saw_eof) {
        var tmp: [20]u8 = undefined;
        const n = try b.read(0, &tmp);
        if (n == 0) {
            saw_eof = true;
        } else {
            @memcpy(got[total .. total + n], tmp[0..n]);
            total += n;
        }
    }
    try std.testing.expectEqual(expected.len, total);
    try std.testing.expectEqualSlices(u8, &expected, &got);
}

test "SimStream pollNet and pollDemux preserve sibling connections on shared address" {
    const TestStream = SimStream(.{
        .send_buf_bytes = 256,
        .recv_buf_bytes = 256,
        .mss_bytes = 64,
        .rto_ns = 10_000_000,
    });
    const addr_c = Address{ .ip_v4 = .{ 10, 0, 5, 1 }, .port = 9000 };
    const addr_s = Address{ .ip_v4 = .{ 10, 0, 5, 2 }, .port = 443 };

    var net = root.SimNet(32).init(0x555, .{ .drop_pct = 0, .min_delay_ns = 1_000_000, .max_jitter_ns = 0 });
    var c1 = TestStream.initEstablished(addr_c, addr_s, 11, .{});
    var s1 = TestStream.initEstablished(addr_s, addr_c, 11, .{});
    var c2 = TestStream.initEstablished(addr_c, addr_s, 22, .{});
    var s2 = TestStream.initEstablished(addr_s, addr_c, 22, .{});

    try std.testing.expectEqual(@as(usize, 5), try c1.write(net.now_ns, "alpha"));
    try std.testing.expectEqual(@as(usize, 5), try c2.write(net.now_ns, "bravo"));
    c1.step(&net);
    c2.step(&net);
    net.advanceClock(1_000_000);

    try std.testing.expectEqual(@as(u32, 1), s1.pollNet(&net));
    try std.testing.expectEqual(@as(u32, 1), s2.pollNet(&net));

    var out1: [16]u8 = undefined;
    var out2: [16]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 5), try s1.read(net.now_ns, &out1));
    try std.testing.expectEqual(@as(usize, 5), try s2.read(net.now_ns, &out2));
    try std.testing.expectEqualStrings("alpha", out1[0..5]);
    try std.testing.expectEqualStrings("bravo", out2[0..5]);

    try std.testing.expectEqual(@as(usize, 7), try c1.write(net.now_ns, "-second"));
    try std.testing.expectEqual(@as(usize, 6), try c2.write(net.now_ns, "-other"));
    c1.step(&net);
    c2.step(&net);
    net.advanceClock(1_000_000);

    const dispatched = TestStream.pollDemux(&net, addr_s, &.{ &s1, &s2 });
    try std.testing.expectEqual(@as(u32, 2), dispatched);
    try std.testing.expectEqual(@as(usize, 7), try s1.read(net.now_ns, &out1));
    try std.testing.expectEqual(@as(usize, 6), try s2.read(net.now_ns, &out2));
    try std.testing.expectEqualStrings("-second", out1[0..7]);
    try std.testing.expectEqualStrings("-other", out2[0..6]);
    try std.testing.expect(net.checkAccountingInvariant());
}

test "SimStream saturates RTO deadlines cleanly at maxInt(i64) SimNet clock" {
    const TestStream = SimStream(.{
        .send_buf_bytes = 256,
        .recv_buf_bytes = 256,
        .mss_bytes = 64,
        .rto_ns = 10_000_000,
        .max_retransmits = 3,
    });
    const addr_a = Address{ .ip_v4 = .{ 10, 0, 6, 1 }, .port = 9100 };
    const addr_b = Address{ .ip_v4 = .{ 10, 0, 6, 2 }, .port = 9101 };

    var net = root.SimNet(16).init(0x777, .{ .drop_pct = 100, .min_delay_ns = 1_000_000, .max_jitter_ns = 0 });
    net.advanceClock(std.math.maxInt(i64));
    try std.testing.expectEqual(std.math.maxInt(i64), net.now_ns);

    var c = TestStream.initClient(addr_a, addr_b, 99, .{});
    c.connect(&net);
    try std.testing.expectEqual(@as(?i64, std.math.maxInt(i64)), c.rto_deadline_ns);

    var i: u32 = 0;
    while (i < 10 and c.state == .syn_sent) : (i += 1) {
        c.step(&net);
    }
    try std.testing.expectEqual(State.reset, c.state);
    try std.testing.expectEqual(@as(u8, 3), c.retransmit_count);

    var e = TestStream.initEstablished(addr_a, addr_b, 100, .{});
    try std.testing.expectEqual(@as(usize, 4), try e.write(net.now_ns, "edge"));
    e.step(&net);
    try std.testing.expectEqual(@as(?i64, std.math.maxInt(i64)), e.rto_deadline_ns);
    i = 0;
    while (i < 10 and e.state == .established) : (i += 1) {
        e.step(&net);
    }
    try std.testing.expectEqual(State.reset, e.state);
    try std.testing.expectEqual(@as(u8, 3), e.retransmit_count);
}

test "SimStream non-power-of-two rings preserve bytes over sequence wrap and reordered delivery" {
    const S = SimStream(.{ .send_buf_bytes = 96, .recv_buf_bytes = 96, .mss_bytes = 48 });
    const a = Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 4111 };
    const b = Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 4222 };
    var payload: [96]u8 = undefined;
    for (&payload, 0..) |*byte, i| byte.* = @intCast(i);
    const start: u32 = std.math.maxInt(u32) - 63;
    var tx = S.initEstablished(a, b, 1, .{});
    tx.send_base = start;
    tx.send_sent = start;
    tx.send_next = start;
    tx.bytes_written = start;
    var rx = S.initEstablished(b, a, 1, .{});
    rx.recv_read = start;
    rx.recv_next = start;
    rx.bytes_read = start;
    var net = root.SimNet(8).init(123, .{});
    try std.testing.expectEqual(payload.len, try tx.write(0, &payload));
    try std.testing.expectError(error.WouldBlock, tx.write(0, "x"));
    tx.step(&net);
    net.advanceClock(10_000_000);
    _ = rx.pollNet(&net);
    var result: [96]u8 = undefined;
    try std.testing.expectEqual(result.len, try rx.read(net.now_ns, &result));
    try std.testing.expectEqualSlices(u8, &payload, &result);

    var reordered = S.initEstablished(b, a, 1, .{});
    reordered.recv_read = start;
    reordered.recv_next = start;
    reordered.bytes_read = start;
    reordered.ingestData(start +% 48, payload[48..], true);
    reordered.assertInvariants();
    try std.testing.expectError(error.WouldBlock, reordered.read(0, &result));
    reordered.ingestData(start, payload[0..48], false);
    reordered.assertInvariants();
    try std.testing.expectEqual(37, try reordered.read(0, result[0..37]));
    try std.testing.expectEqual(59, try reordered.read(0, result[37..]));
    try std.testing.expectEqual(0, try reordered.read(0, &result));
    try std.testing.expectEqualSlices(u8, &payload, &result);
}
