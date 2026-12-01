//! webrtc: Sans-IO WebRTC session adapter, STUN (RFC 8489) Binding codec,
//! RFC 8122 SDP SHA-256 certificate fingerprint verification for DTLS-SRTP,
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
pub const dtls_record_header_bytes: usize = 13;

pub const default_media_port_base: u16 = 10_000;
pub const turn_username_bytes_max: u32 = 128;
pub const sdp_sha256_fingerprint_chars: usize = 95; // "XX:XX:..." (32 hex pairs + 31 colons)

pub const StunError = error{
    TooShort,
    InvalidMagicCookie,
    InvalidLength,
    BufferTooSmall,
};

pub const DtlsVerifyError = error{
    InvalidState,
    MissingExpectedFingerprint,
    PeerAddressMismatch,
    EmptyCertificate,
    FingerprintMismatch,
    InvalidFingerprintFormat,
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

/// Parses an RFC 8122 SDP `a=fingerprint:sha-256 XX:XX:...` attribute (or bare
/// `sha-256 XX:XX:...` / `XX:XX:...` hex string) into a 32-byte SHA-256 digest.
/// When `a=fingerprint:` is present, the `sha-256 ` hash-function token is required.
pub fn parseSdpFingerprintSha256(sdp_attr: []const u8) error{InvalidFingerprintFormat}![32]u8 {
    var rest = std.mem.trim(u8, sdp_attr, " \t\r\n");
    const had_attr_prefix = rest.len >= "a=fingerprint:".len and
        std.ascii.eqlIgnoreCase(rest[0.."a=fingerprint:".len], "a=fingerprint:");
    if (had_attr_prefix) {
        rest = std.mem.trim(u8, rest["a=fingerprint:".len..], " \t");
    }
    const has_algo_prefix = rest.len >= "sha-256 ".len and
        std.ascii.eqlIgnoreCase(rest[0.."sha-256 ".len], "sha-256 ");
    if (had_attr_prefix and !has_algo_prefix) return error.InvalidFingerprintFormat;
    if (has_algo_prefix) {
        rest = std.mem.trim(u8, rest["sha-256 ".len..], " \t");
    }
    if (rest.len != sdp_sha256_fingerprint_chars) return error.InvalidFingerprintFormat;

    var out: [32]u8 = undefined;
    for (0..32) |i| {
        const base = i * 3;
        if (i < 31 and rest[base + 2] != ':') return error.InvalidFingerprintFormat;
        const hi = std.fmt.charToDigit(rest[base], 16) catch return error.InvalidFingerprintFormat;
        const lo = std.fmt.charToDigit(rest[base + 1], 16) catch return error.InvalidFingerprintFormat;
        out[i] = (hi << 4) | lo;
    }
    return out;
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
/// Never promotes to `.connected` from unauthenticated wire datagram bytes;
/// requires an explicit cryptographic DTLS handshake completion verified against
/// the peer's expected SHA-256 certificate fingerprint (`completeVerifiedDtlsHandshake`
/// or `verifyDtlsFingerprint`).
pub const WebRtcSession = struct {
    state: SessionState = .new,
    local_port: u16,
    remote_peer: ?core_io.Address = null,
    expected_peer_sha256: ?[32]u8 = null,
    stun_checks_passed: u32 = 0,
    dtls_verified: bool = false,
    datachannel_rx_count: u64 = 0,

    pub fn init(worker_id: u16) WebRtcSession {
        return .{ .local_port = workerMediaPort(worker_id) };
    }

    /// Explicitly binds or updates the nominated remote peer address (e.g. from ICE nomination).
    /// Advances `.new` to `.ice_checking`. If called on an already `.connected` session with a
    /// different peer address, clears `dtls_verified` and demotes `.connected` to
    /// `.dtls_handshaking` so the new peer must complete DTLS verification before media is accepted.
    pub fn bindRemotePeer(self: *WebRtcSession, peer: core_io.Address) void {
        if (self.state == .closed) return;
        if (self.remote_peer) |existing| {
            if (existing.eql(peer)) {
                if (self.state == .new) self.state = .ice_checking;
                return;
            }
        }
        self.remote_peer = peer;
        self.dtls_verified = false;
        if (self.state == .new) {
            self.state = .ice_checking;
        } else if (self.state == .connected) {
            self.state = .dtls_handshaking;
        }
    }

    /// Pins the expected peer DTLS certificate SHA-256 digest (from SDP `a=fingerprint:sha-256`).
    /// If the digest is unchanged from the currently pinned value, returns without disturbing
    /// an active `.connected` session (e.g. during SDP renegotiation). If changed while `.connected`,
    /// resets `dtls_verified` and demotes to `.dtls_handshaking`.
    pub fn setExpectedPeerFingerprint(self: *WebRtcSession, sha256_digest: [32]u8) void {
        if (self.state == .closed) return;
        if (self.expected_peer_sha256) |existing| {
            if (std.crypto.timing_safe.eql([32]u8, existing, sha256_digest)) {
                return;
            }
        }
        self.expected_peer_sha256 = sha256_digest;
        self.dtls_verified = false;
        if (self.state == .connected) {
            self.state = .dtls_handshaking;
        }
    }

    /// Parses and pins the expected peer DTLS certificate SHA-256 fingerprint from an SDP attribute.
    pub fn setExpectedPeerFingerprintFromSdp(
        self: *WebRtcSession,
        sdp_attr: []const u8,
    ) error{InvalidFingerprintFormat}!void {
        const parsed = try parseSdpFingerprintSha256(sdp_attr);
        self.setExpectedPeerFingerprint(parsed);
    }

    /// Verifies a completed DTLS handshake against the pinned peer SHA-256 fingerprint in constant
    /// time and promotes the session from `.ice_checking` / `.dtls_handshaking` to `.connected`.
    pub fn verifyDtlsFingerprint(
        self: *WebRtcSession,
        from: core_io.Address,
        presented_sha256: [32]u8,
    ) DtlsVerifyError!void {
        if (self.state != .dtls_handshaking and self.state != .ice_checking) {
            return error.InvalidState;
        }
        const peer = self.remote_peer orelse return error.InvalidState;
        if (!peer.eql(from)) return error.PeerAddressMismatch;
        const expected = self.expected_peer_sha256 orelse return error.MissingExpectedFingerprint;
        if (!std.crypto.timing_safe.eql([32]u8, expected, presented_sha256)) {
            return error.FingerprintMismatch;
        }
        self.dtls_verified = true;
        self.state = .connected;
    }

    /// Hashes the peer's presented DER certificate from a completed DTLS handshake with SHA-256,
    /// verifies it in constant time against `expected_peer_sha256`, and marks the session `.connected`.
    pub fn completeVerifiedDtlsHandshake(
        self: *WebRtcSession,
        from: core_io.Address,
        peer_cert_der: []const u8,
    ) DtlsVerifyError!void {
        if (peer_cert_der.len == 0) return error.EmptyCertificate;
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(peer_cert_der, &digest, .{});
        return self.verifyDtlsFingerprint(from, digest);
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
                // Answer STUN Binding Requests from any source without latching `remote_peer`
                // from an unauthenticated request; peer binding is performed explicitly via
                // `bindRemotePeer` after authenticated ICE nomination.
                self.stun_checks_passed +|= 1;
                if (self.state == .new) self.state = .ice_checking;
                return encodeStunBindingResponse(hdr.transaction_id, from, out_reply) catch null;
            }
            return null;
        }

        const peer = self.remote_peer orelse return null;
        if (!peer.eql(from)) return null;

        if (b0 >= 20 and b0 <= 63) {
            // DTLS record from the nominated peer advances ICE -> DTLS handshaking,
            // but never marks the session `.connected` without `completeVerifiedDtlsHandshake`
            // / `verifyDtlsFingerprint`.
            if (self.state == .ice_checking or self.state == .new) {
                self.state = .dtls_handshaking;
            }
            return null;
        }

        if (self.state == .connected and self.dtls_verified) {
            self.datachannel_rx_count +|= 1;
        }
        return null;
    }

    pub fn close(self: *WebRtcSession) void {
        self.dtls_verified = false;
        self.state = .closed;
    }
};

test "STUN Binding codec, TURN HMAC-SHA1 credentials, and WebRtcSession verified DTLS handshake over SimNet" {
    const creds = try generateTurnCredentials("super-secret-turn-key", "peer-42", 1_700_000_000, 3600);
    try std.testing.expectEqualStrings("1700003600:peer-42", creds.username());
    try std.testing.expectEqual(@as(usize, 28), creds.password().len);

    var sim = core_io.SimNet(16).init(909, .{ .drop_pct = 0, .min_delay_ns = 1_000_000, .max_jitter_ns = 0 });
    var session = WebRtcSession.init(3);
    try std.testing.expectEqual(@as(u16, 10_003), session.local_port);

    const peer_addr = core_io.Address{ .ip_v4 = .{ 198, 51, 100, 7 }, .port = 51_234 };
    const spoof_addr = core_io.Address{ .ip_v4 = .{ 203, 0, 113, 99 }, .port = 40_000 };
    const migrated_addr = core_io.Address{ .ip_v4 = .{ 198, 51, 100, 8 }, .port = 51_235 };
    const media_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 2 }, .port = session.local_port };

    // Build a valid 20-byte STUN Binding Request.
    var stun_req: [20]u8 = @splat(0);
    std.mem.writeInt(u16, stun_req[0..2], stun_binding_request, .big);
    std.mem.writeInt(u16, stun_req[2..4], 0, .big);
    std.mem.writeInt(u32, stun_req[4..8], stun_magic_cookie, .big);
    @memcpy(stun_req[8..20], "txid-1234567");

    // 1. An unauthenticated STUN Binding Request from an off-path sender is answered
    // without latching `remote_peer` or blocking subsequent STUN clients.
    var rx_buf: [256]u8 = undefined;
    var reply_buf: [256]u8 = undefined;
    try std.testing.expect(session.onDatagram(spoof_addr, &stun_req, &reply_buf) != null);
    try std.testing.expect(session.remote_peer == null);

    // 2. Legitimate peer's STUN Binding Request over SimNet is also answered cleanly.
    try sim.send(peer_addr, media_addr, &stun_req);
    sim.advanceClock(1_000_000);

    const pkt = sim.recvFor(media_addr, &rx_buf) orelse return error.TestUnexpectedResult;
    const reply = session.onDatagram(pkt.from, rx_buf[0..pkt.len], &reply_buf) orelse return error.TestUnexpectedResult;

    const resp_hdr = try parseStunHeader(reply);
    try std.testing.expectEqual(stun_binding_response, resp_hdr.msg_type);
    try std.testing.expectEqualStrings("txid-1234567", &resp_hdr.transaction_id);
    try std.testing.expectEqual(SessionState.ice_checking, session.state);
    try std.testing.expectEqual(@as(u32, 2), session.stun_checks_passed);

    // Nominate the legitimate peer after ICE checks.
    session.bindRemotePeer(peer_addr);
    try std.testing.expect(session.remote_peer.?.eql(peer_addr));

    // An unauthenticated wire datagram with "OK!" must NOT mark the session connected or verified.
    _ = session.onDatagram(peer_addr, &.{ 22, 'O', 'K', '!' }, &reply_buf);
    try std.testing.expectEqual(SessionState.dtls_handshaking, session.state);
    try std.testing.expect(!session.dtls_verified);

    // Application / DataChannel packets arriving before DTLS verification must be ignored.
    _ = session.onDatagram(peer_addr, &.{ 128, 1, 2, 3 }, &reply_buf);
    try std.testing.expectEqual(@as(u64, 0), session.datachannel_rx_count);

    // Attempting DTLS completion before pinning an expected SDP fingerprint fails closed.
    const peer_cert_der = "sluice-test-peer-dtls-certificate-der-bytes";
    try std.testing.expectError(
        error.MissingExpectedFingerprint,
        session.completeVerifiedDtlsHandshake(peer_addr, peer_cert_der),
    );

    // Pin expected SHA-256 fingerprint of peer_cert_der via RFC 8122 SDP attribute format.
    var expected_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(peer_cert_der, &expected_digest, .{});
    var sdp_fp_buf: [128]u8 = undefined;
    var pos: usize = 0;
    const prefix = "a=fingerprint:sha-256 ";
    @memcpy(sdp_fp_buf[0..prefix.len], prefix);
    pos = prefix.len;
    for (expected_digest, 0..) |b, i| {
        if (i > 0) {
            sdp_fp_buf[pos] = ':';
            pos += 1;
        }
        _ = try std.fmt.bufPrint(sdp_fp_buf[pos .. pos + 2], "{X:0>2}", .{b});
        pos += 2;
    }
    try session.setExpectedPeerFingerprintFromSdp(sdp_fp_buf[0..pos]);

    // Missing `sha-256 ` after `a=fingerprint:` is rejected with InvalidFingerprintFormat.
    var malformed_sdp_buf: [128]u8 = undefined;
    const bad_prefix = "a=fingerprint:";
    @memcpy(malformed_sdp_buf[0..bad_prefix.len], bad_prefix);
    const hex_only = sdp_fp_buf[prefix.len..pos];
    @memcpy(malformed_sdp_buf[bad_prefix.len .. bad_prefix.len + hex_only.len], hex_only);
    try std.testing.expectError(
        error.InvalidFingerprintFormat,
        parseSdpFingerprintSha256(malformed_sdp_buf[0 .. bad_prefix.len + hex_only.len]),
    );

    // Wrong peer address or mismatched certificate DER is rejected.
    try std.testing.expectError(
        error.PeerAddressMismatch,
        session.completeVerifiedDtlsHandshake(spoof_addr, peer_cert_der),
    );
    try std.testing.expectError(
        error.FingerprintMismatch,
        session.completeVerifiedDtlsHandshake(peer_addr, "wrong-certificate-der"),
    );
    try std.testing.expectEqual(SessionState.dtls_handshaking, session.state);
    try std.testing.expect(!session.dtls_verified);

    // Matching certificate DER from the ICE-verified peer promotes the session to .connected.
    try session.completeVerifiedDtlsHandshake(peer_addr, peer_cert_der);
    try std.testing.expectEqual(SessionState.connected, session.state);
    try std.testing.expect(session.dtls_verified);

    // Re-pinning the exact same fingerprint (e.g. SDP renegotiation) preserves .connected state.
    try session.setExpectedPeerFingerprintFromSdp(sdp_fp_buf[0..pos]);
    try std.testing.expectEqual(SessionState.connected, session.state);
    try std.testing.expect(session.dtls_verified);

    // Off-path spoofed DataChannel packet is ignored; verified peer DataChannel packet is counted.
    _ = session.onDatagram(spoof_addr, &.{ 128, 9, 9, 9 }, &reply_buf);
    try std.testing.expectEqual(@as(u64, 0), session.datachannel_rx_count);
    _ = session.onDatagram(peer_addr, &.{ 128, 1, 2, 3 }, &reply_buf);
    try std.testing.expectEqual(@as(u64, 1), session.datachannel_rx_count);

    // Re-binding a connected session to a new address demotes it to .dtls_handshaking
    // and clears dtls_verified until the new peer completes DTLS verification.
    session.bindRemotePeer(migrated_addr);
    try std.testing.expectEqual(SessionState.dtls_handshaking, session.state);
    try std.testing.expect(!session.dtls_verified);
    _ = session.onDatagram(migrated_addr, &.{ 128, 1, 2, 3 }, &reply_buf);
    try std.testing.expectEqual(@as(u64, 1), session.datachannel_rx_count);
    try session.completeVerifiedDtlsHandshake(migrated_addr, peer_cert_der);
    try std.testing.expectEqual(SessionState.connected, session.state);
    _ = session.onDatagram(migrated_addr, &.{ 128, 1, 2, 3 }, &reply_buf);
    try std.testing.expectEqual(@as(u64, 2), session.datachannel_rx_count);

    // Direct bindRemotePeer + setExpectedPeerFingerprint on a fresh .new session
    // without prior inbound STUN packet transitions to .ice_checking and completes DTLS cleanly.
    var direct_sess = WebRtcSession.init(4);
    direct_sess.bindRemotePeer(peer_addr);
    try std.testing.expectEqual(SessionState.ice_checking, direct_sess.state);
    direct_sess.setExpectedPeerFingerprint(expected_digest);
    try session_verify_direct: {
        try direct_sess.completeVerifiedDtlsHandshake(peer_addr, peer_cert_der);
        break :session_verify_direct;
    };
    try std.testing.expectEqual(SessionState.connected, direct_sess.state);
    try std.testing.expect(direct_sess.dtls_verified);
}
