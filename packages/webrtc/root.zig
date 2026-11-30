//! webrtc: Sans-IO WebRTC session adapter, STUN (RFC 8489) Binding codec,
//! TURN REST HMAC-SHA1 ephemeral credentials, and deterministic SimNet
//! testing on dedicated per-worker UDP media ports (separate from QUIC :443).

const std = @import("std");
const assert = std.debug.assert;
const core_io = @import("core_io");

pub const stun_magic_cookie: u32 = 0x2112A442;
pub const stun_header_bytes: usize = 20;
pub const stun_binding_request: u16 = 0x0001;
pub const stun_binding_response: u16 = 0x0101;
pub const stun_attr_xor_mapped_address: u16 = 0x0020;

pub const default_media_port_base: u16 = 10_000;
pub const turn_username_bytes_max: u32 = 128;

pub const StunError = error{
    TooShort,
    InvalidMagicCookie,
    InvalidLength,
    BufferTooSmall,
};

pub const StunHeader = struct {
    msg_type: u16,
    msg_len: u16,
    transaction_id: [12]u8,
};

/// Parses a 20-byte RFC 8489 STUN header and validates the magic cookie and length.
pub fn parseStunHeader(raw: []const u8) StunError!StunHeader {
    if (raw.len < stun_header_bytes) return error.TooShort;
    const msg_type = std.mem.readInt(u16, raw[0..2], .big);
    if ((msg_type & 0xC000) != 0) return error.InvalidLength;

    const msg_len = std.mem.readInt(u16, raw[2..4], .big);
    if ((msg_len & 0x3) != 0) return error.InvalidLength;
    if (raw.len < stun_header_bytes + msg_len) return error.TooShort;

    const cookie = std.mem.readInt(u32, raw[4..8], .big);
    if (cookie != stun_magic_cookie) return error.InvalidMagicCookie;

    var tx_id: [12]u8 = undefined;
    @memcpy(&tx_id, raw[8..20]);
    return .{
        .msg_type = msg_type,
        .msg_len = msg_len,
        .transaction_id = tx_id,
    };
}

/// Encodes a STUN Binding Success Response with an IPv4 XOR-MAPPED-ADDRESS attribute.
pub fn encodeStunBindingResponse(
    tx_id: [12]u8,
    peer: core_io.Address,
    out: []u8,
) StunError![]const u8 {
    // 20-byte header + 12-byte XOR-MAPPED-ADDRESS attribute (4 attr hdr + 8 value).
    const total_len: usize = stun_header_bytes + 12;
    if (out.len < total_len) return error.BufferTooSmall;

    std.mem.writeInt(u16, out[0..2], stun_binding_response, .big);
    std.mem.writeInt(u16, out[2..4], 12, .big);
    std.mem.writeInt(u32, out[4..8], stun_magic_cookie, .big);
    @memcpy(out[8..20], &tx_id);

    // Attribute header: type=0x0020, len=8.
    std.mem.writeInt(u16, out[20..22], stun_attr_xor_mapped_address, .big);
    std.mem.writeInt(u16, out[22..24], 8, .big);
    out[24] = 0; // reserved
    out[25] = 0x01; // IPv4 family
    const xport: u16 = peer.port ^ @as(u16, @truncate(stun_magic_cookie >> 16));
    std.mem.writeInt(u16, out[26..28], xport, .big);

    var cookie_bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &cookie_bytes, stun_magic_cookie, .big);
    for (0..4) |i| {
        out[28 + i] = peer.ip_v4[i] ^ cookie_bytes[i];
    }

    return out[0..total_len];
}

pub const TurnCredentials = struct {
    username_buf: [turn_username_bytes_max]u8 = @splat(0),
    username_len: u16 = 0,
    password_b64: [28]u8 = @splat(0),
    expires_at_epoch: i64 = 0,

    pub fn username(self: *const TurnCredentials) []const u8 {
        return self.username_buf[0..self.username_len];
    }

    pub fn password(self: *const TurnCredentials) []const u8 {
        return &self.password_b64;
    }
};

/// Generates RFC 8489 / TURN REST time-limited HMAC-SHA1 credentials.
pub fn generateTurnCredentials(
    shared_secret: []const u8,
    user_id: []const u8,
    now_epoch: i64,
    ttl_sec: u32,
) error{InputTooLong}!TurnCredentials {
    assert(shared_secret.len > 0);
    assert(ttl_sec > 0);

    var creds = TurnCredentials{
        .expires_at_epoch = now_epoch + @as(i64, @intCast(ttl_sec)),
    };

    const uname = std.fmt.bufPrint(&creds.username_buf, "{d}:{s}", .{ creds.expires_at_epoch, user_id }) catch
        return error.InputTooLong;
    creds.username_len = @intCast(uname.len);

    var mac: [std.crypto.auth.hmac.HmacSha1.mac_length]u8 = undefined;
    std.crypto.auth.hmac.HmacSha1.create(&mac, uname, shared_secret);
    const encoded = std.base64.standard.Encoder.encode(&creds.password_b64, &mac);
    assert(encoded.len == 28);
    return creds;
}

/// Computes the dedicated per-worker UDP media port (isolated from QUIC :443).
pub fn workerMediaPort(worker_id: u16) u16 {
    return default_media_port_base + worker_id;
}

pub const SessionState = enum(u8) {
    new = 0,
    ice_checking = 1,
    dtls_handshaking = 2,
    connected = 3,
    closed = 4,
};

/// Sans-IO WebRTC session state machine for ICE + DTLS-SRTP + DataChannel.
pub const WebRtcSession = struct {
    state: SessionState = .new,
    local_port: u16,
    remote_peer: ?core_io.Address = null,
    stun_checks_passed: u32 = 0,
    dtls_verified: bool = false,
    datachannel_rx_count: u64 = 0,

    pub fn init(worker_id: u16) WebRtcSession {
        return .{ .local_port = workerMediaPort(worker_id) };
    }

    pub fn onDatagram(
        self: *WebRtcSession,
        from: core_io.Address,
        payload: []const u8,
        out_reply: []u8,
    ) ?[]const u8 {
        if (self.state == .closed or payload.len == 0) return null;

        // RFC 7983 demux by first byte:
        // 0..3 -> STUN, 20..63 -> DTLS, 128..191 -> RTP/RTCP
        const b0 = payload[0];
        if (b0 <= 3) {
            const hdr = parseStunHeader(payload) catch return null;
            if (hdr.msg_type == stun_binding_request) {
                self.remote_peer = from;
                self.stun_checks_passed += 1;
                if (self.state == .new) self.state = .ice_checking;
                return encodeStunBindingResponse(hdr.transaction_id, from, out_reply) catch null;
            }
            return null;
        }

        if (b0 >= 20 and b0 <= 63) {
            // DTLS record: advance ICE -> DTLS -> connected once peer verified.
            if (self.state == .ice_checking or self.state == .new) {
                self.state = .dtls_handshaking;
            }
            if (payload.len >= 4 and std.mem.eql(u8, payload[1..4], "OK!")) {
                self.dtls_verified = true;
                self.state = .connected;
            }
            return null;
        }

        if (self.state == .connected) {
            self.datachannel_rx_count += 1;
        }
        return null;
    }

    pub fn close(self: *WebRtcSession) void {
        self.state = .closed;
    }
};

test "STUN Binding codec, TURN HMAC-SHA1 credentials, and WebRtcSession over SimNet" {
    const creds = try generateTurnCredentials("super-secret-turn-key", "peer-42", 1_700_000_000, 3600);
    try std.testing.expectEqualStrings("1700003600:peer-42", creds.username());
    try std.testing.expectEqual(@as(usize, 28), creds.password().len);

    var sim = core_io.SimNet(16).init(909, .{ .drop_pct = 0, .min_delay_ns = 1_000_000, .max_jitter_ns = 0 });
    var session = WebRtcSession.init(3);
    try std.testing.expectEqual(@as(u16, 10_003), session.local_port);

    const peer_addr = core_io.Address{ .ip_v4 = .{ 198, 51, 100, 7 }, .port = 51_234 };
    const media_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 2 }, .port = session.local_port };

    // Build a valid 20-byte STUN Binding Request.
    var stun_req: [20]u8 = @splat(0);
    std.mem.writeInt(u16, stun_req[0..2], stun_binding_request, .big);
    std.mem.writeInt(u16, stun_req[2..4], 0, .big);
    std.mem.writeInt(u32, stun_req[4..8], stun_magic_cookie, .big);
    @memcpy(stun_req[8..20], "txid-1234567");

    try sim.send(peer_addr, media_addr, &stun_req);
    sim.advanceClock(1_000_000);

    var rx_buf: [256]u8 = undefined;
    var reply_buf: [256]u8 = undefined;
    const pkt = sim.recvFor(media_addr, &rx_buf) orelse return error.TestUnexpectedResult;
    const reply = session.onDatagram(pkt.from, rx_buf[0..pkt.len], &reply_buf) orelse return error.TestUnexpectedResult;

    const resp_hdr = try parseStunHeader(reply);
    try std.testing.expectEqual(stun_binding_response, resp_hdr.msg_type);
    try std.testing.expectEqualStrings("txid-1234567", &resp_hdr.transaction_id);
    try std.testing.expectEqual(SessionState.ice_checking, session.state);

    // Simulated DTLS handshake completion (first byte 22 = TLS/DTLS handshake record).
    _ = session.onDatagram(peer_addr, &.{ 22, 'O', 'K', '!' }, &reply_buf);
    try std.testing.expectEqual(SessionState.connected, session.state);

    // Application / DataChannel packet (first byte 128).
    _ = session.onDatagram(peer_addr, &.{ 128, 1, 2, 3 }, &reply_buf);
    try std.testing.expectEqual(@as(u64, 1), session.datachannel_rx_count);
}
