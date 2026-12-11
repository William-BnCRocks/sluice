const std = @import("std");
const build_options = @import("build_options");
const tls = @import("tls");
const c_cores = @import("c_cores.zig");
const c = c_cores.c;
const wire = @import("quic_h3.zig");
const quicTimestamp = @import("quic_h3_server.zig").quicTimestamp;

const PeerCtx = wire.PeerCtx;
const getConnRef = wire.getConnRef;
const randCb = wire.randCb;
const getNewCidCb = wire.getNewCidCb;
const makeH3Nv = wire.makeH3Nv;
const h3CliRecvHeader = wire.h3CliRecvHeader;
const h3CliRecvData = wire.h3CliRecvData;
const h3CliEndStream = wire.h3CliEndStream;
const quicRecvStreamData = wire.quicRecvStreamData;
const quicAckedStreamDataOffset = wire.quicAckedStreamDataOffset;
const bindH3ControlStreams = wire.bindH3ControlStreams;
const flushPeerToUdp = wire.flushPeerToUdp;

pub const H3Response = struct {
    status_len: usize,
    status: [16]u8,
    body_len: usize,
    body: [256]u8,
};

/// Performs a live QUIC v1 + HTTP/3 GET request over real kernel UDP to `127.0.0.1:<port>`.
pub fn h3GetOverUdp(io: std.Io, server_port: u16, path: []const u8) !H3Response {
    return h3GetWithOptions(io, server_port, path, .{});
}

/// Validated QUIC/HTTP/3 client TLS context constructed through `initH3ClientContext`,
/// guaranteeing `tls.ctx` group pinning and `ngtcp2_crypto_boringssl` client setup.
pub const H3ClientContext = struct {
    raw: *anyopaque,

    pub fn rawCtx(self: H3ClientContext) *anyopaque {
        return self.raw;
    }

    pub fn deinit(self: H3ClientContext) void {
        tls.ctx.freeCtx(self.raw);
    }
};

/// Creates a validated HTTP/3 client TLS context with pinned hybrid PQ groups and
/// `ngtcp2` QUIC callbacks configured.
pub fn initH3ClientContext(cfg: tls.ctx.ClientCtxConfig) !H3ClientContext {
    if (!build_options.enable_c_cores) return error.CryptoDisabled;
    const raw = try tls.ctx.createClientCtx(cfg);
    errdefer tls.ctx.freeCtx(raw);
    const created: *c.SSL_CTX = @ptrCast(@alignCast(raw));
    if (c.ngtcp2_crypto_boringssl_configure_client_context(created) != 0) return error.SslCtxInitFailed;
    return .{ .raw = raw };
}

pub fn deinitH3ClientContext(ctx: H3ClientContext) void {
    ctx.deinit();
}

pub const H3ClientOptions = struct {
    method: []const u8 = "GET",
    server_ip: [4]u8 = .{ 127, 0, 0, 1 },
    server_name: []const u8 = "localhost",
    authorization: ?[]const u8 = null,
    origin: ?[]const u8 = null,
    /// Fail-closed by default. To disable peer verification, callers must set both
    /// `verify_peer = false` and `insecure_skip_verify = true`.
    verify_peer: bool = true,
    insecure_skip_verify: bool = false,
    use_default_verify_paths: ?bool = null,
    client_ctx: ?H3ClientContext = null,
    timeout_ms: u32 = 5_000,
    configure_tls: ?*const fn (ctx: ?*anyopaque, ssl_ctx: *anyopaque) anyerror!void = null,
    ctx: ?*anyopaque = null,
};

pub fn h3GetWithOptions(io: std.Io, server_port: u16, path: []const u8, options: H3ClientOptions) !H3Response {
    const core_io = @import("core_io");
    if (!options.verify_peer and !options.insecure_skip_verify) return error.InsecureOptInRequired;
    if (options.verify_peer and options.insecure_skip_verify) return error.InvalidVerifyConfig;
    if (!build_options.enable_c_cores) return error.CryptoDisabled;
    if (options.authorization != null and !options.verify_peer) return error.ServerVerificationRequired;

    const bind_ip: [4]u8 = if (options.server_ip[0] == 127) .{ 127, 0, 0, 1 } else .{ 0, 0, 0, 0 };
    var cli_sock = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = bind_ip, .port = 0 });
    defer cli_sock.close(io);
    const srv_addr = core_io.Address{ .ip_v4 = options.server_ip, .port = server_port };

    var owned_ctx: ?H3ClientContext = null;
    defer if (owned_ctx) |cctx| cctx.deinit();
    const cli_ctx: *c.SSL_CTX = if (options.client_ctx) |shared_ctx|
        @ptrCast(@alignCast(shared_ctx.raw))
    else blk: {
        const use_defaults = options.use_default_verify_paths orelse (options.verify_peer and options.configure_tls == null);
        const created = try initH3ClientContext(.{
            .verify_peer = options.verify_peer,
            .use_default_verify_paths = use_defaults,
            .insecure_skip_verify = options.insecure_skip_verify,
        });
        owned_ctx = created;
        break :blk @ptrCast(@alignCast(created.raw));
    };

    if (options.configure_tls) |configure| {
        try configure(options.ctx, cli_ctx);
        if (owned_ctx != null) {
            if (c.SSL_CTX_set1_groups_list(cli_ctx, tls.ctx.default_pq_groups.ptr) != 1) {
                return error.SslCtxInitFailed;
            }
        }
    }
    const verify_active = (c.SSL_CTX_get_verify_mode(cli_ctx) & c.SSL_VERIFY_PEER) != 0;
    if (options.verify_peer and !verify_active) return error.ServerVerificationRequired;
    if (options.authorization != null and !verify_active)
        return error.ServerVerificationRequired;
    var cli_peer = PeerCtx{ .is_server = false };
    cli_peer.ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(cli_peer.ssl);
    // Re-pin hybrid PQ groups on the per-connection SSL handle so shared contexts
    // or configure_tls hooks can never weaken group pinning.
    if (c.SSL_set1_groups_list(cli_peer.ssl, tls.ctx.default_pq_groups.ptr) != 1) {
        return error.SslInitFailed;
    }
    try tls.ctx.bindPeerIdentity(cli_peer.ssl.?, options.server_name, verify_active);
    const h3_alpn = "\x02h3";
    if (c.SSL_set_alpn_protos(cli_peer.ssl, h3_alpn.ptr, h3_alpn.len) != 0) return error.SslInitFailed;
    c.SSL_set_connect_state(cli_peer.ssl);
    cli_peer.conn_ref = .{ .get_conn = getConnRef, .user_data = &cli_peer };
    _ = c.SSL_set_app_data(cli_peer.ssl, &cli_peer.conn_ref);

    var cli_sa = std.mem.zeroes(c.sockaddr_in);
    cli_sa.sin_family = c.AF_INET;
    cli_sa.sin_port = std.mem.nativeToBig(u16, cli_sock.bound_addr.port);
    cli_sa.sin_addr.s_addr = @bitCast(cli_sock.bound_addr.ip_v4);

    var srv_sa = std.mem.zeroes(c.sockaddr_in);
    srv_sa.sin_family = c.AF_INET;
    srv_sa.sin_port = std.mem.nativeToBig(u16, server_port);
    srv_sa.sin_addr.s_addr = @bitCast(srv_addr.ip_v4);

    const cli_path = c.ngtcp2_path{
        .local = .{ .addr = @ptrCast(&cli_sa), .addrlen = @sizeOf(c.sockaddr_in) },
        .remote = .{ .addr = @ptrCast(&srv_sa), .addrlen = @sizeOf(c.sockaddr_in) },
        .user_data = null,
    };

    var orig_dcid = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
    @memcpy(orig_dcid.data[0..8], "SLUICEDC");
    var cli_scid = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
    @memcpy(cli_scid.data[0..8], "SLUICESC");

    var cli_cbs = std.mem.zeroes(c.ngtcp2_callbacks);
    cli_cbs.client_initial = c.ngtcp2_crypto_client_initial_cb;
    cli_cbs.recv_crypto_data = c.ngtcp2_crypto_recv_crypto_data_cb;
    cli_cbs.encrypt = c.ngtcp2_crypto_encrypt_cb;
    cli_cbs.decrypt = c.ngtcp2_crypto_decrypt_cb;
    cli_cbs.hp_mask = c.ngtcp2_crypto_hp_mask_cb;
    cli_cbs.recv_retry = c.ngtcp2_crypto_recv_retry_cb;
    cli_cbs.rand = randCb;
    cli_cbs.get_new_connection_id = getNewCidCb;
    cli_cbs.update_key = c.ngtcp2_crypto_update_key_cb;
    cli_cbs.delete_crypto_aead_ctx = c.ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    cli_cbs.delete_crypto_cipher_ctx = c.ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    cli_cbs.get_path_challenge_data = c.ngtcp2_crypto_get_path_challenge_data_cb;
    cli_cbs.recv_stream_data = quicRecvStreamData;
    cli_cbs.acked_stream_data_offset = quicAckedStreamDataOffset;

    var settings = std.mem.zeroes(c.ngtcp2_settings);
    c.ngtcp2_settings_default(&settings);
    settings.initial_ts = 1_000_000;

    var tparams = std.mem.zeroes(c.ngtcp2_transport_params);
    c.ngtcp2_transport_params_default(&tparams);
    tparams.initial_max_streams_bidi = 100;
    tparams.initial_max_streams_uni = 10;
    tparams.initial_max_data = 1024 * 1024;
    tparams.initial_max_stream_data_bidi_local = 256 * 1024;
    tparams.initial_max_stream_data_bidi_remote = 256 * 1024;
    tparams.initial_max_stream_data_uni = 64 * 1024;
    tparams.active_connection_id_limit = 4;
    tparams.max_idle_timeout = 30 * c.NGTCP2_SECONDS;

    if (c.ngtcp2_conn_client_new(
        &cli_peer.conn,
        &orig_dcid,
        &cli_scid,
        &cli_path,
        c.NGTCP2_PROTO_VER_V1,
        &cli_cbs,
        &settings,
        &tparams,
        null,
        &cli_peer,
    ) != 0) return error.QuicClientInitFailed;
    defer c.ngtcp2_conn_del(cli_peer.conn);
    c.ngtcp2_conn_set_tls_native_handle(cli_peer.conn, cli_peer.ssl);

    var h3_settings: c.nghttp3_settings = undefined;
    c.nghttp3_settings_default(&h3_settings);
    var h3_cbs = std.mem.zeroes(c.nghttp3_callbacks);
    h3_cbs.recv_header = h3CliRecvHeader;
    h3_cbs.recv_data = h3CliRecvData;
    h3_cbs.end_stream = h3CliEndStream;
    if (c.nghttp3_conn_client_new(&cli_peer.h3, &h3_cbs, &h3_settings, null, &cli_peer) != 0) {
        return error.H3InitFailed;
    }
    defer c.nghttp3_conn_del(cli_peer.h3);

    var rx_buf: [2048]u8 = undefined;
    var pi = std.mem.zeroes(c.ngtcp2_pkt_info);
    var ts: u64 = 2_000_000;
    var req_sent = false;

    try flushPeerToUdp(io, &cli_peer, &cli_sock, srv_addr, ts);

    for (0..32) |_| {
        const pkt = try cli_sock.socket.receiveTimeout(io, &rx_buf, .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(@max(@as(u32, 1), options.timeout_ms)) } });
        ts += 1_000_000;
        if (c.ngtcp2_conn_read_pkt(cli_peer.conn, &cli_path, &pi, &rx_buf, pkt.data.len, ts) != 0) {
            return error.QuicReadFailed;
        }
        if (!req_sent and c.ngtcp2_conn_get_handshake_completed(cli_peer.conn) != 0) {
            try bindH3ControlStreams(&cli_peer);
            var req_stream_id: i64 = 0;
            if (c.ngtcp2_conn_open_bidi_stream(cli_peer.conn, &req_stream_id, null) != 0) {
                return error.QuicStreamOpenFailed;
            }
            var req_hdrs = [_]c.nghttp3_nv{
                makeH3Nv(":method", options.method),
                makeH3Nv(":scheme", "https"),
                makeH3Nv(":authority", options.server_name),
                makeH3Nv(":path", path),
                undefined,
                undefined,
            };
            var count: usize = 4;
            if (options.authorization) |auth| {
                req_hdrs[count] = makeH3Nv("authorization", auth);
                count += 1;
            }
            if (options.origin) |origin| {
                req_hdrs[count] = makeH3Nv("origin", origin);
                count += 1;
            }
            if (c.nghttp3_conn_submit_request(cli_peer.h3, req_stream_id, &req_hdrs, count, null, null) != 0) {
                return error.H3SubmitFailed;
            }
            req_sent = true;
        }
        try flushPeerToUdp(io, &cli_peer, &cli_sock, srv_addr, ts);
        if (cli_peer.resp_done) break;
    }

    if (!cli_peer.resp_done) return error.H3NoResponse;
    // This one-shot client has consumed FIN and will close its UDP socket.
    var reason: c.ngtcp2_ccerr = undefined;
    c.ngtcp2_ccerr_default(&reason);
    var close_packet: [1452]u8 = undefined;
    const len = c.ngtcp2_conn_write_connection_close(cli_peer.conn, null, null, &close_packet, close_packet.len, &reason, quicTimestamp(io));
    if (len > 0) _ = cli_sock.sendBatch(io, &.{.{ .peer = srv_addr, .data = close_packet[0..@intCast(len)] }}) catch {};
    return .{
        .status_len = cli_peer.resp_status_len,
        .status = cli_peer.resp_status,
        .body_len = cli_peer.resp_body_len,
        .body = cli_peer.resp_body,
    };
}
