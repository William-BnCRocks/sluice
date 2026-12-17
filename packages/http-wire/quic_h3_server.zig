const std = @import("std");
const assert = std.debug.assert;
const build_options = @import("build_options");
const tls = @import("tls");
const c_cores = @import("c_cores.zig");
const c = c_cores.c;
const wire = @import("quic_h3.zig");

const OwnedBody = wire.OwnedBody;
const H3DispatchResult = wire.H3DispatchResult;
const H3DispatchFn = wire.H3DispatchFn;
const H3Request = wire.H3Request;
const H3RequestFn = wire.H3RequestFn;
const PeerCtx = wire.PeerCtx;
const getConnRef = wire.getConnRef;
const randCb = wire.randCb;
const getNewCidCb = wire.getNewCidCb;
const global_cid_seq = &wire.global_cid_seq;
const alpnSelectH3 = wire.alpnSelectH3;
const h3SrvRecvHeader = wire.h3SrvRecvHeader;
const h3SrvEndStream = wire.h3SrvEndStream;
const quicRecvStreamData = wire.quicRecvStreamData;
const quicAckedStreamDataOffset = wire.quicAckedStreamDataOffset;
const responseStreamClosed = wire.responseStreamClosed;
const streamCreditExtended = wire.streamCreditExtended;
const bindH3ControlStreams = wire.bindH3ControlStreams;
const flushPeerToUdp = wire.flushPeerToUdp;
const quic_min_initial_datagram_bytes = wire.quic_min_initial_datagram_bytes;
const decodeCheckedQuicV1Cids = wire.decodeCheckedQuicV1Cids;
const acceptCheckedQuicV1InitialHeader = wire.acceptCheckedQuicV1InitialHeader;

/// Serves one live QUIC v1 + HTTP/3 connection on an already-bound `UdpSocket`
/// using the server's X.509 cert & private key (`*anyopaque` cast to AWS-LC types).
pub fn serveOneH3OverUdp(
    io: std.Io,
    srv_sock: *const @import("core_io").os_driver.UdpSocket,
    cert_ptr: *anyopaque,
    pkey_ptr: *anyopaque,
) !void {
    return serveOneH3Routed(io, srv_sock, cert_ptr, pkey_ptr, null, null);
}

pub fn serveOneH3Routed(
    io: std.Io,
    srv_sock: *const @import("core_io").os_driver.UdpSocket,
    cert_ptr: *anyopaque,
    pkey_ptr: *anyopaque,
    dispatch_fn: ?H3DispatchFn,
    dispatch_ctx: ?*anyopaque,
) !void {
    if (!build_options.enable_quic) return error.CryptoDisabled;
    const srv_ctx = try initH3ServerContext();
    defer deinitH3ServerContext(srv_ctx);
    const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(srv_ctx));
    if (c.SSL_CTX_use_certificate(ssl_ctx, @ptrCast(cert_ptr)) != 1) return error.CertLoadFailed;
    if (c.SSL_CTX_use_PrivateKey(ssl_ctx, @ptrCast(pkey_ptr)) != 1) return error.KeyLoadFailed;
    return serveOneH3WithContext(io, srv_sock, srv_ctx, if (dispatch_fn) |dfn| .{ .legacy = dfn } else .health, dispatch_ctx);
}

/// The caller configures the certificate chain and client verification before serving.
pub fn initH3ServerContext() !*anyopaque {
    if (!build_options.enable_quic) return error.CryptoDisabled;
    const raw_ctx = tls.ctx.createServerCtx(.{}) catch return error.SslCtxInitFailed;
    errdefer tls.ctx.freeCtx(raw_ctx);
    const ctx: *c.SSL_CTX = @ptrCast(@alignCast(raw_ctx));
    if (c.ngtcp2_crypto_boringssl_configure_server_context(ctx) != 0) return error.SslCtxInitFailed;
    c.SSL_CTX_set_alpn_select_cb(ctx, alpnSelectH3, null);
    return raw_ctx;
}

pub fn deinitH3ServerContext(ctx: *anyopaque) void {
    if (build_options.enable_quic) c.SSL_CTX_free(@ptrCast(@alignCast(ctx)));
}

pub const H3Handler = union(enum) { health, legacy: H3DispatchFn, request: H3RequestFn };

pub fn serveOneH3WithContext(
    io: std.Io,
    srv_sock: *const @import("core_io").os_driver.UdpSocket,
    raw_ctx: *anyopaque,
    handler: H3Handler,
    dispatch_ctx: ?*anyopaque,
) !void {
    return serveOneH3WithSource(io, srv_sock, .{ .fixed = raw_ctx }, handler, dispatch_ctx);
}

pub const H3ContextSlot = struct {
    current: *anyopaque,
    mutex: std.Io.Mutex = .init,

    pub fn replace(self: *H3ContextSlot, io: std.Io, next: *anyopaque) void {
        self.mutex.lockUncancelable(io);
        const old = self.current;
        self.current = next;
        self.mutex.unlock(io);
        deinitH3ServerContext(old);
    }
};

pub const H3ContextSource = union(enum) { fixed: *anyopaque, reloadable: *H3ContextSlot };

pub fn quicTimestamp(io: std.Io) u64 {
    return @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
}

pub const h3_server_max_peers_cap: usize = 8;
pub const max_udp_payload_size = 2048;

pub const H3ServerOptions = struct {
    /// Admission cutoff for completed HTTP/3 exchanges before stopping new peer admission
    /// (`0` = serve until canceled). Handshake-completed active peers drain to completion,
    /// while incomplete handshakes are closed once the cutoff is reached.
    max_exchanges: u32 = 1,
    /// Maximum concurrent QUIC peers held in the bounded slot table (clamped to `1..h3_server_max_peers_cap`).
    max_peers: usize = h3_server_max_peers_cap,
    /// Per-connection exchange deadline in nanoseconds.
    exchange_timeout_ns: u64 = 5 * std.time.ns_per_s,
    /// Grace period after QUIC handshake completion before an idle peer with no
    /// HTTP/3 request can be evicted to admit a Retry-validated peer when full.
    post_handshake_idle_timeout_ns: u64 = 1 * std.time.ns_per_s,
    /// Optional external drain flag; when set, stops admitting new QUIC
    /// handshakes, drops unvalidated handshakes, drains handshake-completed
    /// peers, and exits once active peers reach zero.
    draining: ?*const std.atomic.Value(bool) = null,
    /// Optional admission check on the dispatch context. This lets the UDP
    /// worker observe shutdown even while the caller's event loop is busy.
    drain_requested: ?*const fn (?*anyopaque) bool = null,
    /// Optional atomic counter updated with the number of active QUIC peers
    /// (reset to `0` on exit) for graceful-drain idle checks.
    active_peers: ?*std.atomic.Value(u32) = null,

    pub fn isDraining(self: H3ServerOptions, ctx: ?*anyopaque) bool {
        if (self.draining) |flag| if (flag.load(.acquire)) return true;
        return if (self.drain_requested) |requested| requested(ctx) else false;
    }

    fn latchDrain(self: H3ServerOptions, ctx: ?*anyopaque, draining: *bool) void {
        draining.* = draining.* or self.isDraining(ctx);
    }
};

test "HTTP/3 admission stays closed when a drain signal clears during receive" {
    var flag = std.atomic.Value(bool).init(false);
    const options = H3ServerOptions{ .draining = &flag };
    var draining = false;
    options.latchDrain(null, &draining);
    try std.testing.expect(!draining);
    flag.store(true, .release);
    options.latchDrain(null, &draining);
    flag.store(false, .release);
    options.latchDrain(null, &draining);
    try std.testing.expect(draining);
}

pub const h3_server_scid_len: usize = 8;
pub const h3_retry_token_ttl_ns: u64 = 10 * std.time.ns_per_s;

pub const H3PeerSlot = struct {
    active: bool = false,
    peer_addr: @import("core_io").Address = undefined,
    cli_sa: c.sockaddr_in = std.mem.zeroes(c.sockaddr_in),
    srv_path: c.ngtcp2_path = undefined,
    scid: c.ngtcp2_cid = .{ .datalen = 0, .data = @splat(0) },
    orig_dcid: c.ngtcp2_cid = .{ .datalen = 0, .data = @splat(0) },
    deadline_ns: u64 = 0,
    handshake_completed_ns: u64 = 0,
    peer: PeerCtx = .{},

    pub fn deinit(self: *H3PeerSlot) void {
        if (!self.active) return;
        if (self.peer.h3) |h3| c.nghttp3_conn_del(h3);
        if (self.peer.conn) |conn| c.ngtcp2_conn_del(conn);
        if (self.peer.ssl) |ssl| c.SSL_free(ssl);
        if (self.peer.external_body) |body| body.release(body.ctx);
        self.peer.authority.deinit();
        self.peer.host.deinit();
        self.peer.authorization.deinit();
        self.peer.fetch_site.deinit();
        self.peer.origin.deinit();
        self.peer.traceparent.deinit();
        self.* = .{};
    }

    fn handshakeCompleted(self: *const H3PeerSlot) bool {
        return self.active and self.peer.conn != null and c.ngtcp2_conn_get_handshake_completed(self.peer.conn) != 0;
    }

    fn isIdlePostHandshake(self: *const H3PeerSlot, now_ns: u64, idle_timeout_ns: u64) bool {
        return self.handshakeCompleted() and
            !self.peer.response_submitted and
            self.peer.request_stream == null and
            self.handshake_completed_ns > 0 and
            (now_ns -| self.handshake_completed_ns) >= idle_timeout_ns;
    }

    pub fn matchesDcid(self: *const H3PeerSlot, dcid: []const u8) bool {
        if (dcid.len == self.scid.datalen and std.mem.eql(u8, dcid, self.scid.data[0..self.scid.datalen])) {
            return true;
        }
        if (dcid.len == self.orig_dcid.datalen and std.mem.eql(u8, dcid, self.orig_dcid.data[0..self.orig_dcid.datalen])) {
            return true;
        }
        if (self.peer.conn) |conn| {
            const count = c.ngtcp2_conn_get_scid(conn, null);
            if (count == 0) return false;
            var stack_scids: [16]c.ngtcp2_cid = undefined;
            if (count <= stack_scids.len) {
                const written = c.ngtcp2_conn_get_scid(conn, &stack_scids);
                for (stack_scids[0..@min(written, stack_scids.len)]) |entry| {
                    if (dcid.len == entry.datalen and std.mem.eql(u8, dcid, entry.data[0..entry.datalen])) {
                        return true;
                    }
                }
            } else {
                const heap_scids = std.heap.c_allocator.alloc(c.ngtcp2_cid, count) catch return false;
                defer std.heap.c_allocator.free(heap_scids);
                const written = c.ngtcp2_conn_get_scid(conn, heap_scids.ptr);
                for (heap_scids[0..@min(written, heap_scids.len)]) |entry| {
                    if (dcid.len == entry.datalen and std.mem.eql(u8, dcid, entry.data[0..entry.datalen])) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    pub fn initInPlace(
        self: *H3PeerSlot,
        io: std.Io,
        srv_sa: *const c.sockaddr_in,
        srv_cbs: *const c.ngtcp2_callbacks,
        source: H3ContextSource,
        handler: H3Handler,
        dispatch_ctx: ?*anyopaque,
        peer_addr: @import("core_io").Address,
        pkt_dcid: c.ngtcp2_cid,
        cli_scid: c.ngtcp2_cid,
        srv_scid: c.ngtcp2_cid,
        retry_odcid: ?c.ngtcp2_cid,
        retry_token: ?[]const u8,
        now_ns: u64,
        exchange_timeout_ns: u64,
    ) !void {
        self.* = .{
            .active = true,
            .peer_addr = peer_addr,
            .scid = srv_scid,
            .orig_dcid = pkt_dcid,
            .deadline_ns = now_ns +| exchange_timeout_ns,
            .peer = .{
                .io = io,
                .is_server = true,
                .dispatch_fn = if (handler == .legacy) handler.legacy else null,
                .request_fn = if (handler == .request) handler.request else null,
                .dispatch_ctx = dispatch_ctx,
            },
        };
        errdefer self.deinit();

        // SSL_new retains its context. Select it after the Initial arrives so a
        // listener waiting idly during a reload uses the new chain immediately.
        self.peer.ssl = switch (source) {
            .fixed => |raw| c.SSL_new(@ptrCast(@alignCast(raw))),
            .reloadable => |slot| blk: {
                slot.mutex.lockUncancelable(io);
                defer slot.mutex.unlock(io);
                break :blk c.SSL_new(@ptrCast(@alignCast(slot.current)));
            },
        } orelse return error.SslInitFailed;
        c.SSL_set_accept_state(self.peer.ssl);
        self.peer.conn_ref = .{ .get_conn = getConnRef, .user_data = &self.peer };
        _ = c.SSL_set_app_data(self.peer.ssl, &self.peer.conn_ref);

        self.cli_sa = std.mem.zeroes(c.sockaddr_in);
        self.cli_sa.sin_family = c.AF_INET;
        self.cli_sa.sin_port = std.mem.nativeToBig(u16, peer_addr.port);
        self.cli_sa.sin_addr.s_addr = @bitCast(peer_addr.ip_v4);

        self.srv_path = .{
            .local = .{ .addr = @ptrCast(@constCast(srv_sa)), .addrlen = @sizeOf(c.sockaddr_in) },
            .remote = .{ .addr = @ptrCast(&self.cli_sa), .addrlen = @sizeOf(c.sockaddr_in) },
            .user_data = null,
        };

        var settings = std.mem.zeroes(c.ngtcp2_settings);
        c.ngtcp2_settings_default(&settings);
        settings.initial_ts = now_ns;
        if (retry_token) |tok| {
            settings.token = tok.ptr;
            settings.tokenlen = tok.len;
            settings.token_type = c.NGTCP2_TOKEN_TYPE_RETRY;
        }

        var tparams = std.mem.zeroes(c.ngtcp2_transport_params);
        c.ngtcp2_transport_params_default(&tparams);
        tparams.max_udp_payload_size = max_udp_payload_size;
        tparams.initial_max_streams_bidi = 1;
        tparams.initial_max_streams_uni = 10;
        tparams.initial_max_data = 1024 * 1024;
        tparams.initial_max_stream_data_bidi_local = 256 * 1024;
        tparams.initial_max_stream_data_bidi_remote = 256 * 1024;
        tparams.initial_max_stream_data_uni = 64 * 1024;
        tparams.active_connection_id_limit = 4;
        tparams.max_idle_timeout = 30 * c.NGTCP2_SECONDS;
        if (retry_odcid) |odcid| {
            tparams.original_dcid = odcid;
            tparams.original_dcid_present = 1;
            tparams.retry_scid = pkt_dcid;
            tparams.retry_scid_present = 1;
        } else {
            tparams.original_dcid = pkt_dcid;
            tparams.original_dcid_present = 1;
        }

        if (c.ngtcp2_conn_server_new(
            &self.peer.conn,
            &cli_scid,
            &self.scid,
            &self.srv_path,
            c.NGTCP2_PROTO_VER_V1,
            srv_cbs,
            &settings,
            &tparams,
            null,
            &self.peer,
        ) != 0) return error.QuicServerInitFailed;
        c.ngtcp2_conn_set_tls_native_handle(self.peer.conn, self.peer.ssl);

        var h3_settings: c.nghttp3_settings = undefined;
        c.nghttp3_settings_default(&h3_settings);
        var h3_cbs = std.mem.zeroes(c.nghttp3_callbacks);
        h3_cbs.recv_header = h3SrvRecvHeader;
        h3_cbs.end_stream = h3SrvEndStream;
        if (c.nghttp3_conn_server_new(&self.peer.h3, &h3_cbs, &h3_settings, null, &self.peer) != 0) {
            return error.H3InitFailed;
        }
    }
};

fn generateUniqueServerScid(io: std.Io, slots: []const H3PeerSlot) c.ngtcp2_cid {
    var scid = c.ngtcp2_cid{ .datalen = h3_server_scid_len, .data = @splat(0) };
    for (0..16) |_| {
        io.random(scid.data[0..h3_server_scid_len]);
        var collides = false;
        for (slots) |*slot| {
            if (!slot.active) continue;
            if (slot.matchesDcid(scid.data[0..h3_server_scid_len])) {
                collides = true;
                break;
            }
        }
        if (!collides) return scid;
    }
    const seq = global_cid_seq.fetchAdd(1, .monotonic);
    std.mem.writeInt(u64, scid.data[0..h3_server_scid_len], seq, .big);
    return scid;
}

fn findMatchingSlot(
    slots: []H3PeerSlot,
    pkt: []const u8,
    peer_addr: @import("core_io").Address,
) ?usize {
    var vc: c.ngtcp2_version_cid = undefined;
    if (c.ngtcp2_pkt_decode_version_cid(&vc, pkt.ptr, pkt.len, h3_server_scid_len) != 0) return null;
    if (vc.dcid == null or vc.dcidlen == 0 or vc.dcidlen > c.NGTCP2_MAX_CIDLEN) return null;
    const dcid = vc.dcid[0..vc.dcidlen];
    for (slots, 0..) |*slot, idx| {
        if (!slot.active) continue;
        if (slot.peer_addr.eql(peer_addr) and slot.matchesDcid(dcid)) return idx;
    }
    return null;
}

fn hasActiveSlotForAddr(
    slots: []const H3PeerSlot,
    peer_addr: @import("core_io").Address,
) bool {
    for (slots) |*slot| {
        if (!slot.active) continue;
        if (slot.peer_addr.eql(peer_addr)) return true;
    }
    return false;
}

fn hasUnvalidatedSlotForIp(
    slots: []const H3PeerSlot,
    ip_v4: [4]u8,
) bool {
    for (slots) |*slot| {
        if (!slot.active or slot.handshakeCompleted()) continue;
        if (std.mem.eql(u8, &slot.peer_addr.ip_v4, &ip_v4)) return true;
    }
    return false;
}

fn findFreeSlot(slots: []const H3PeerSlot, start: usize) ?usize {
    for (0..slots.len) |offset| {
        const idx = (start + offset) % slots.len;
        if (!slots[idx].active) return idx;
    }
    return null;
}

fn findOldestUnvalidatedSlot(slots: []const H3PeerSlot) ?usize {
    var oldest_idx: ?usize = null;
    var oldest_deadline: u64 = std.math.maxInt(u64);
    for (slots, 0..) |*slot, idx| {
        if (!slot.active or slot.handshakeCompleted()) continue;
        if (slot.deadline_ns < oldest_deadline) {
            oldest_deadline = slot.deadline_ns;
            oldest_idx = idx;
        }
    }
    return oldest_idx;
}

fn findOldestIdleHandshakeSlot(
    slots: []const H3PeerSlot,
    now_ns: u64,
    idle_timeout_ns: u64,
) ?usize {
    var oldest_idx: ?usize = null;
    var oldest_hs_ns: u64 = std.math.maxInt(u64);
    for (slots, 0..) |*slot, idx| {
        if (!slot.isIdlePostHandshake(now_ns, idle_timeout_ns)) continue;
        if (slot.handshake_completed_ns < oldest_hs_ns) {
            oldest_hs_ns = slot.handshake_completed_ns;
            oldest_idx = idx;
        }
    }
    return oldest_idx;
}

pub fn peerSockaddrIn(peer_addr: @import("core_io").Address) c.sockaddr_in {
    var sa = std.mem.zeroes(c.sockaddr_in);
    sa.sin_family = c.AF_INET;
    sa.sin_port = std.mem.nativeToBig(u16, peer_addr.port);
    sa.sin_addr.s_addr = @bitCast(peer_addr.ip_v4);
    return sa;
}

fn sendRetryPacket(
    io: std.Io,
    srv_sock: *const @import("core_io").os_driver.UdpSocket,
    peer_addr: @import("core_io").Address,
    retry_secret: *const [32]u8,
    hd: *const c.ngtcp2_pkt_hd,
    retry_scid: *const c.ngtcp2_cid,
    ts: u64,
) !void {
    var cli_sa = peerSockaddrIn(peer_addr);
    var token_buf: [c.NGTCP2_CRYPTO_MAX_RETRY_TOKENLEN2]u8 = undefined;
    const token_len = c.ngtcp2_crypto_generate_retry_token2(
        &token_buf,
        retry_secret,
        retry_secret.len,
        hd.version,
        @ptrCast(&cli_sa),
        @sizeOf(c.sockaddr_in),
        retry_scid,
        &hd.dcid,
        ts,
    );
    if (token_len <= 0) return;

    var retry_pkt: [256]u8 = undefined;
    const pkt_len = c.ngtcp2_crypto_write_retry(
        &retry_pkt,
        retry_pkt.len,
        hd.version,
        &hd.scid,
        retry_scid,
        &hd.dcid,
        &token_buf,
        @intCast(token_len),
    );
    if (pkt_len <= 0) return;

    _ = srv_sock.sendBatch(io, &.{.{ .peer = peer_addr, .data = retry_pkt[0..@intCast(pkt_len)] }}) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => {},
    };
}

fn sendInvalidTokenClose(
    io: std.Io,
    srv_sock: *const @import("core_io").os_driver.UdpSocket,
    peer_addr: @import("core_io").Address,
    hd: *const c.ngtcp2_pkt_hd,
) !void {
    var close_pkt: [512]u8 = undefined;
    const pkt_len = c.ngtcp2_crypto_write_connection_close(
        &close_pkt,
        close_pkt.len,
        hd.version,
        &hd.scid,
        &hd.dcid,
        c.NGTCP2_INVALID_TOKEN,
        null,
        0,
    );
    if (pkt_len <= 0) return;

    _ = srv_sock.sendBatch(io, &.{.{ .peer = peer_addr, .data = close_pkt[0..@intCast(pkt_len)] }}) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => {},
    };
}

fn flushSlotOrClose(
    io: std.Io,
    slot: *H3PeerSlot,
    srv_sock: *const @import("core_io").os_driver.UdpSocket,
    ts: u64,
) !bool {
    flushPeerToUdp(io, &slot.peer, srv_sock, slot.peer_addr, ts) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => {
            slot.deinit();
            return false;
        },
    };
    return true;
}

/// Serves one completed HTTP/3 exchange while keeping per-peer receive and
/// timeout state isolated so a stalled peer cannot block a healthy peer.
pub fn serveOneH3WithSource(
    io: std.Io,
    srv_sock: *const @import("core_io").os_driver.UdpSocket,
    source: H3ContextSource,
    handler: H3Handler,
    dispatch_ctx: ?*anyopaque,
) !void {
    return serveH3WithSource(io, srv_sock, source, handler, dispatch_ctx, .{ .max_exchanges = 1 });
}

/// Serves HTTP/3 exchanges over `srv_sock` with bounded per-peer connection
/// slots and independent per-peer receive and timeout state.
pub fn serveH3WithSource(
    io: std.Io,
    srv_sock: *const @import("core_io").os_driver.UdpSocket,
    source: H3ContextSource,
    handler: H3Handler,
    dispatch_ctx: ?*anyopaque,
    options: H3ServerOptions,
) !void {
    if (!build_options.enable_quic) return error.CryptoDisabled;
    // Retry tokens and ngtcp2 paths use sockaddr_in. Reject other families
    // before allocating slots or attempting address validation.
    if (srv_sock.bound_addr.ip_v6 != null or srv_sock.socket.address == .ip6)
        return error.AddressFamilyUnsupported;
    const peer_cap = std.math.clamp(options.max_peers, 1, h3_server_max_peers_cap);

    var rx_buf: [max_udp_payload_size]u8 = undefined;
    var srv_sa = std.mem.zeroes(c.sockaddr_in);
    srv_sa.sin_family = c.AF_INET;
    srv_sa.sin_port = std.mem.nativeToBig(u16, srv_sock.bound_addr.port);
    srv_sa.sin_addr.s_addr = @bitCast(srv_sock.bound_addr.ip_v4);

    var srv_cbs = std.mem.zeroes(c.ngtcp2_callbacks);
    srv_cbs.recv_client_initial = c.ngtcp2_crypto_recv_client_initial_cb;
    srv_cbs.recv_crypto_data = c.ngtcp2_crypto_recv_crypto_data_cb;
    srv_cbs.encrypt = c.ngtcp2_crypto_encrypt_cb;
    srv_cbs.decrypt = c.ngtcp2_crypto_decrypt_cb;
    srv_cbs.hp_mask = c.ngtcp2_crypto_hp_mask_cb;
    srv_cbs.rand = randCb;
    srv_cbs.get_new_connection_id = getNewCidCb;
    srv_cbs.update_key = c.ngtcp2_crypto_update_key_cb;
    srv_cbs.delete_crypto_aead_ctx = c.ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    srv_cbs.delete_crypto_cipher_ctx = c.ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    srv_cbs.get_path_challenge_data = c.ngtcp2_crypto_get_path_challenge_data_cb;
    srv_cbs.recv_stream_data = quicRecvStreamData;
    srv_cbs.stream_close = responseStreamClosed;
    srv_cbs.acked_stream_data_offset = quicAckedStreamDataOffset;
    srv_cbs.extend_max_stream_data = streamCreditExtended;

    // Reserve one extra staging slot so a replacement Initial is decrypted and
    // validated via `ngtcp2_conn_read_pkt` before any occupied slot is evicted.
    // At most `peer_cap` slots remain active between packets.
    var slot_storage: [h3_server_max_peers_cap + 1]H3PeerSlot = @splat(.{});
    const slots = slot_storage[0 .. peer_cap + 1];
    defer {
        for (slots) |*slot| slot.deinit();
        if (options.active_peers) |ap| ap.store(0, .release);
    }

    var retry_secret: [32]u8 = undefined;
    io.random(&retry_secret);

    var served: u32 = 0;
    var draining = false;
    var scan_cursor: usize = 0;
    var pi = std.mem.zeroes(c.ngtcp2_pkt_info);

    while (true) {
        var active_count: usize = 0;
        for (slots) |*slot| {
            if (slot.active) active_count += 1;
        }

        var next_wakeup_ns: u64 = std.math.maxInt(u64);
        if (active_count > 0) {
            const now_ns = quicTimestamp(io);
            var remaining_active: usize = 0;
            for (0..slots.len) |offset| {
                const idx = (scan_cursor + offset) % slots.len;
                const slot = &slots[idx];
                if (!slot.active) continue;

                if (now_ns >= slot.deadline_ns) {
                    const submitted = slot.peer.response_submitted;
                    slot.deinit();
                    if (submitted) served +|= 1;
                    continue;
                }

                const expiry = c.ngtcp2_conn_get_expiry2(slot.peer.conn);
                if (now_ns >= expiry) {
                    if (c.ngtcp2_conn_handle_expiry(slot.peer.conn, now_ns) != 0) {
                        const submitted = slot.peer.response_submitted;
                        slot.deinit();
                        if (submitted) served +|= 1;
                        continue;
                    }
                    if (!try flushSlotOrClose(io, slot, srv_sock, now_ns)) continue;
                    const updated_expiry = c.ngtcp2_conn_get_expiry2(slot.peer.conn);
                    next_wakeup_ns = @min(next_wakeup_ns, @min(updated_expiry, slot.deadline_ns));
                } else {
                    next_wakeup_ns = @min(next_wakeup_ns, @min(expiry, slot.deadline_ns));
                }
                remaining_active += 1;
            }
            scan_cursor = (scan_cursor + 1) % slots.len;
            active_count = remaining_active;
        }

        // Stop admitting new peers once max_exchanges is reached or draining starts.
        // Drop incomplete handshakes immediately so a stalled Initial cannot hold
        // the loop open, while still draining handshake-completed healthy peers.
        const quota_reached = options.max_exchanges > 0 and served >= options.max_exchanges;
        options.latchDrain(dispatch_ctx, &draining);
        const stop_admitting = quota_reached or draining;
        if (stop_admitting) {
            var validated_active: usize = 0;
            for (slots) |*slot| {
                if (!slot.active) continue;
                if (!slot.handshakeCompleted()) {
                    slot.deinit();
                    continue;
                }
                validated_active += 1;
            }
            active_count = validated_active;
            if (options.active_peers) |ap| ap.store(@intCast(active_count), .release);
            if (active_count == 0) return;
        } else if (options.active_peers) |ap| {
            ap.store(@intCast(active_count), .release);
        }

        const drain_poll_ns: u64 = 25 * std.time.ns_per_ms;
        const poll_drain = options.draining != null or options.drain_requested != null;
        const timeout: std.Io.Timeout = if (active_count == 0) blk: {
            if (poll_drain) {
                const poll_deadline = quicTimestamp(io) +| drain_poll_ns;
                break :blk .{ .deadline = .{
                    .clock = .awake,
                    .raw = .{ .nanoseconds = @as(i96, poll_deadline) },
                } };
            }
            break :blk .none;
        } else blk: {
            const wakeup_ns = if (poll_drain)
                @min(next_wakeup_ns, quicTimestamp(io) +| drain_poll_ns)
            else
                next_wakeup_ns;
            break :blk .{ .deadline = .{
                .clock = .awake,
                .raw = .{ .nanoseconds = @as(i96, wakeup_ns) },
            } };
        };

        const pkt = srv_sock.receiveListener(io, &rx_buf, timeout) catch |err| switch (err) {
            error.Timeout => continue,
            else => return err,
        };
        // Also guard inherited descriptors whose supplied metadata was incomplete.
        if (pkt.peer.ip_v6 != null) continue;
        options.latchDrain(dispatch_ctx, &draining);
        const stop_now = quota_reached or draining;

        if (findMatchingSlot(slots, rx_buf[0..pkt.len], pkt.peer)) |idx| {
            const slot = &slots[idx];
            if (stop_now and c.ngtcp2_conn_get_handshake_completed(slot.peer.conn) == 0) continue;
            const ts = quicTimestamp(io);
            const rrc = c.ngtcp2_conn_read_pkt(slot.peer.conn, &slot.srv_path, &pi, &rx_buf, pkt.len, ts);
            if (rrc == c.NGTCP2_ERR_CRYPTO) {
                var reason: c.ngtcp2_ccerr = undefined;
                c.ngtcp2_ccerr_default(&reason);
                c.ngtcp2_ccerr_set_tls_alert(&reason, c.ngtcp2_conn_get_tls_alert(slot.peer.conn), null, 0);
                var close_packet: [1452]u8 = undefined;
                const len = c.ngtcp2_conn_write_connection_close(slot.peer.conn, null, null, &close_packet, close_packet.len, &reason, ts);
                if (len > 0) {
                    _ = srv_sock.sendBatch(io, &.{.{ .peer = slot.peer_addr, .data = close_packet[0..@intCast(len)] }}) catch |err| switch (err) {
                        error.Canceled => return error.Canceled,
                        else => {},
                    };
                }
                slot.deinit();
                continue;
            }
            if (rrc == c.NGTCP2_ERR_DRAINING or rrc == c.NGTCP2_ERR_CLOSING) {
                const submitted = slot.peer.response_submitted;
                slot.deinit();
                if (submitted) served +|= 1;
                continue;
            }
            if (rrc != 0) continue;

            if (!slot.peer.h3_bound and c.ngtcp2_conn_get_handshake_completed(slot.peer.conn) != 0) {
                if (slot.handshake_completed_ns == 0) slot.handshake_completed_ns = ts;
                bindH3ControlStreams(&slot.peer) catch {
                    slot.deinit();
                    continue;
                };
            }
            if (!try flushSlotOrClose(io, slot, srv_sock, ts)) continue;
            // QUIC stream closure includes the response headers and FIN, even for an empty body.
            if (slot.peer.response_submitted and slot.peer.response_stream_closed) {
                slot.deinit();
                served +|= 1;
            }
            continue;
        }

        // Unmatched packet: admit only valid QUIC v1 Initials while accepting new peers.
        if (stop_now) continue;
        const hd = acceptCheckedQuicV1InitialHeader(rx_buf[0..pkt.len]) orelse continue;
        // Cap total active slots to at most one per source socket (unvalidated or
        // handshake-completed) so a single UDP socket cannot occupy multiple slots.
        if (hasActiveSlotForAddr(slots, pkt.peer)) continue;

        const ts = quicTimestamp(io);
        var verified_retry_odcid: ?c.ngtcp2_cid = null;
        var verified_retry_token: ?[]const u8 = null;
        if (hd.tokenlen > 0) {
            if (hd.token == null) continue;
            var cli_sa = peerSockaddrIn(pkt.peer);
            var odcid_out: c.ngtcp2_cid = undefined;
            if (c.ngtcp2_crypto_verify_retry_token2(
                &odcid_out,
                hd.token,
                hd.tokenlen,
                &retry_secret,
                retry_secret.len,
                hd.version,
                @ptrCast(&cli_sa),
                @sizeOf(c.sockaddr_in),
                &hd.dcid,
                h3_retry_token_ttl_ns,
                ts,
            ) != 0) {
                try sendInvalidTokenClose(io, srv_sock, pkt.peer, &hd);
                continue;
            }
            verified_retry_odcid = odcid_out;
            verified_retry_token = hd.token[0..hd.tokenlen];
        } else if (active_count >= peer_cap or hasUnvalidatedSlotForIp(slots, pkt.peer.ip_v4)) {
            // Require stateless RFC 9000 Retry address validation before allocating
            // a second unvalidated slot for the same IP or evicting any occupied slot.
            const retry_scid = generateUniqueServerScid(io, slots);
            try sendRetryPacket(io, srv_sock, pkt.peer, &retry_secret, &hd, &retry_scid, ts);
            continue;
        }

        const idle_grace_ns = @min(options.exchange_timeout_ns, options.post_handshake_idle_timeout_ns);
        const evict_idx: ?usize = if (active_count >= peer_cap)
            findOldestUnvalidatedSlot(slots) orelse
                findOldestIdleHandshakeSlot(slots, ts, idle_grace_ns) orelse
                continue
        else
            null;
        const stage_idx = findFreeSlot(slots, scan_cursor) orelse continue;
        const srv_scid = generateUniqueServerScid(io, slots);
        const slot = &slots[stage_idx];
        slot.initInPlace(
            io,
            &srv_sa,
            &srv_cbs,
            source,
            handler,
            dispatch_ctx,
            pkt.peer,
            hd.dcid,
            hd.scid,
            srv_scid,
            verified_retry_odcid,
            verified_retry_token,
            ts,
            options.exchange_timeout_ns,
        ) catch continue;

        // Decrypt and validate the Initial in the staging slot before evicting an
        // occupied handshake slot, so a corrupted packet leaves existing handshakes intact.
        if (c.ngtcp2_conn_read_pkt(slot.peer.conn, &slot.srv_path, &pi, &rx_buf, pkt.len, ts) != 0) {
            slot.deinit();
            continue;
        }
        if (evict_idx) |eidx| slots[eidx].deinit();
        _ = try flushSlotOrClose(io, slot, srv_sock, ts);
    }
}
