const std = @import("std");
const build_options = @import("build_options");
const tls = @import("tls");
const c_cores = @import("c_cores.zig");
const c = c_cores.c;
const wire = @import("quic_h3.zig");
const server = @import("quic_h3_server.zig");
const client = @import("quic_h3_client.zig");

const PeerCtx = wire.PeerCtx;
const OwnedBody = wire.OwnedBody;
const H3DispatchResult = wire.H3DispatchResult;
const H3Request = wire.H3Request;
const getConnRef = wire.getConnRef;
const randCb = wire.randCb;
const getNewCidCb = wire.getNewCidCb;
const alpnSelectH3 = wire.alpnSelectH3;
const generateSelfSignedP256 = wire.generateSelfSignedP256;
const makeH3Nv = wire.makeH3Nv;
const h3SrvRecvHeader = wire.h3SrvRecvHeader;
const h3SrvEndStream = wire.h3SrvEndStream;
const h3CliRecvHeader = wire.h3CliRecvHeader;
const h3CliRecvData = wire.h3CliRecvData;
const h3CliEndStream = wire.h3CliEndStream;
const quicRecvStreamData = wire.quicRecvStreamData;
const quicAckedStreamDataOffset = wire.quicAckedStreamDataOffset;
const responseStreamClosed = wire.responseStreamClosed;
const streamCreditExtended = wire.streamCreditExtended;
const bindH3ControlStreams = wire.bindH3ControlStreams;
const accountStreamWrite = wire.accountStreamWrite;
const flushPeerToUdp = wire.flushPeerToUdp;
const quic_min_initial_datagram_bytes = wire.quic_min_initial_datagram_bytes;
const decodeCheckedQuicV1Cids = wire.decodeCheckedQuicV1Cids;
const acceptCheckedQuicV1Initial = wire.acceptCheckedQuicV1Initial;
const acceptCheckedQuicV1InitialHeader = wire.acceptCheckedQuicV1InitialHeader;
const sendStalledClientInitial = @import("quic_h3_test.zig").sendStalledClientInitial;
const sendRetryValidatedStalledInitial = @import("quic_h3_test.zig").sendRetryValidatedStalledInitial;

const H3ContextSlot = server.H3ContextSlot;
const H3ContextSource = server.H3ContextSource;
const peerSockaddrIn = server.peerSockaddrIn;
const H3Handler = server.H3Handler;
const H3PeerSlot = server.H3PeerSlot;
const H3ServerOptions = server.H3ServerOptions;
const h3_server_max_peers_cap = server.h3_server_max_peers_cap;
const initH3ServerContext = server.initH3ServerContext;
const deinitH3ServerContext = server.deinitH3ServerContext;
const serveOneH3OverUdp = server.serveOneH3OverUdp;
const serveOneH3Routed = server.serveOneH3Routed;
const serveOneH3WithContext = server.serveOneH3WithContext;
const serveOneH3WithSource = server.serveOneH3WithSource;
const serveH3WithSource = server.serveH3WithSource;
const quicTimestamp = server.quicTimestamp;

const H3Response = client.H3Response;
const H3ClientContext = client.H3ClientContext;
const H3ClientOptions = client.H3ClientOptions;
const initH3ClientContext = client.initH3ClientContext;
const deinitH3ClientContext = client.deinitH3ClientContext;
const h3GetOverUdp = client.h3GetOverUdp;
const h3GetWithOptions = client.h3GetWithOptions;

test "serveH3WithSource isolates a stalled QUIC peer from a healthy peer and exits on quota" {
    if (!build_options.enable_quic) return;
    const core_io = @import("core_io");
    const io = std.testing.io;

    const srv_ctx = try initH3ServerContext();
    defer deinitH3ServerContext(srv_ctx);
    const self_signed = try generateSelfSignedP256();
    defer c.X509_free(self_signed.cert);
    defer c.EVP_PKEY_free(self_signed.pkey);
    const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(srv_ctx));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(ssl_ctx, self_signed.cert));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_PrivateKey(ssl_ctx, self_signed.pkey));

    var srv_sock = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer srv_sock.close(io);
    const port = srv_sock.bound_addr.port;

    var server_task = try io.concurrent(serveH3WithSource, .{
        io,
        &srv_sock,
        H3ContextSource{ .fixed = srv_ctx },
        H3Handler.health,
        @as(?*anyopaque, null),
        H3ServerOptions{
            .max_exchanges = 1,
            .max_peers = 2,
            .exchange_timeout_ns = 1500 * std.time.ns_per_ms,
        },
    });
    defer server_task.cancel(io) catch {};

    // Peer A sends a valid QUIC v1 Initial and then stalls indefinitely.
    var stalled_a = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer stalled_a.close(io);
    try sendStalledClientInitial(io, &stalled_a, port);

    // Peer B must complete immediately without waiting for Peer A's 1500 ms timeout,
    // and serveH3WithSource must also return immediately once max_exchanges = 1 is met
    // rather than draining the stalled unvalidated Initial.
    const start_ns = quicTimestamp(io);
    const resp_b = try h3GetWithOptions(io, port, "/healthz", .{
        .verify_peer = false,
        .insecure_skip_verify = true,
        .timeout_ms = 2000,
    });
    try std.testing.expectEqualStrings("200", resp_b.status[0..resp_b.status_len]);
    try std.testing.expectEqualStrings("ok-h3", resp_b.body[0..resp_b.body_len]);
    try server_task.await(io);
    const elapsed_ms = (quicTimestamp(io) - start_ns) / std.time.ns_per_ms;
    try std.testing.expect(elapsed_ms < 1000);
}

test "serveH3WithSource resists single-sender Initial flood and evicts stalled unvalidated slots" {
    if (!build_options.enable_quic) return;
    const core_io = @import("core_io");
    const io = std.testing.io;

    const srv_ctx = try initH3ServerContext();
    defer deinitH3ServerContext(srv_ctx);
    const self_signed = try generateSelfSignedP256();
    defer c.X509_free(self_signed.cert);
    defer c.EVP_PKEY_free(self_signed.pkey);
    const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(srv_ctx));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(ssl_ctx, self_signed.cert));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_PrivateKey(ssl_ctx, self_signed.pkey));

    var srv_sock = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer srv_sock.close(io);
    const port = srv_sock.bound_addr.port;

    var server_task = try io.concurrent(serveH3WithSource, .{
        io,
        &srv_sock,
        H3ContextSource{ .fixed = srv_ctx },
        H3Handler.health,
        @as(?*anyopaque, null),
        H3ServerOptions{
            .max_exchanges = 2,
            .max_peers = 2,
            .exchange_timeout_ns = 1500 * std.time.ns_per_ms,
        },
    });
    defer server_task.cancel(io) catch {};

    // A single unauthenticated socket sends 8 distinct QUIC v1 Initials; per-source
    // capping + oldest-unvalidated eviction prevent it from locking out healthy peers.
    var flood_sock = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer flood_sock.close(io);
    for (0..8) |_| {
        try sendStalledClientInitial(io, &flood_sock, port);
    }

    // A second distinct socket completes Retry validation and fills the remaining slot
    // with a stalled unvalidated handshake.
    var stalled_b = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer stalled_b.close(io);
    try sendRetryValidatedStalledInitial(io, &stalled_b, port);

    // Even with both slots holding stalled unvalidated Initials, healthy clients must
    // still succeed immediately via oldest-unvalidated eviction.
    const start_ns = quicTimestamp(io);
    const resp_1 = try h3GetWithOptions(io, port, "/healthz", .{
        .verify_peer = false,
        .insecure_skip_verify = true,
        .timeout_ms = 2000,
    });
    try std.testing.expectEqualStrings("200", resp_1.status[0..resp_1.status_len]);
    try std.testing.expectEqualStrings("ok-h3", resp_1.body[0..resp_1.body_len]);

    const resp_2 = try h3GetWithOptions(io, port, "/healthz", .{
        .verify_peer = false,
        .insecure_skip_verify = true,
        .timeout_ms = 2000,
    });
    try std.testing.expectEqualStrings("200", resp_2.status[0..resp_2.status_len]);
    try std.testing.expectEqualStrings("ok-h3", resp_2.body[0..resp_2.body_len]);
    try server_task.await(io);
    const elapsed_ms = (quicTimestamp(io) - start_ns) / std.time.ns_per_ms;
    try std.testing.expect(elapsed_ms < 1000);
}

test "serveOneH3WithSource drains a concurrent healthy peer with 8 SCIDs after another exchange finishes" {
    if (!build_options.enable_quic) return;
    const core_io = @import("core_io");
    const io = std.testing.io;

    const srv_ctx = try initH3ServerContext();
    defer deinitH3ServerContext(srv_ctx);
    const self_signed = try generateSelfSignedP256();
    defer c.X509_free(self_signed.cert);
    defer c.EVP_PKEY_free(self_signed.pkey);
    const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(srv_ctx));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(ssl_ctx, self_signed.cert));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_PrivateKey(ssl_ctx, self_signed.pkey));

    var srv_sock = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer srv_sock.close(io);
    const port = srv_sock.bound_addr.port;

    var server_task = try io.concurrent(serveOneH3WithSource, .{
        io,
        &srv_sock,
        H3ContextSource{ .fixed = srv_ctx },
        H3Handler.health,
        @as(?*anyopaque, null),
    });
    defer server_task.cancel(io) catch {};

    // Peer A advertises active_connection_id_limit = 8 so the server issues up to 8 SCIDs.
    var cli_a = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer cli_a.close(io);
    const h3_ctx = try initH3ClientContext(.{ .verify_peer = false, .insecure_skip_verify = true });
    defer h3_ctx.deinit();

    var response_body: [256]u8 = undefined;
    var peer_a = PeerCtx{ .io = io, .is_server = false, .resp_body = &response_body };
    peer_a.ssl = c.SSL_new(@ptrCast(@alignCast(h3_ctx.rawCtx()))) orelse return error.SslInitFailed;
    defer c.SSL_free(peer_a.ssl);
    const h3_alpn = "\x02h3";
    if (c.SSL_set_alpn_protos(peer_a.ssl, h3_alpn.ptr, h3_alpn.len) != 0) return error.SslInitFailed;
    c.SSL_set_connect_state(peer_a.ssl);
    peer_a.conn_ref = .{ .get_conn = getConnRef, .user_data = &peer_a };
    _ = c.SSL_set_app_data(peer_a.ssl, &peer_a.conn_ref);

    var dcid_a = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
    var scid_a = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
    io.random(dcid_a.data[0..8]);
    io.random(scid_a.data[0..8]);

    var cli_sa = std.mem.zeroes(c.sockaddr_in);
    cli_sa.sin_family = c.AF_INET;
    cli_sa.sin_port = std.mem.nativeToBig(u16, cli_a.bound_addr.port);
    cli_sa.sin_addr.s_addr = @bitCast(cli_a.bound_addr.ip_v4);

    var srv_sa = std.mem.zeroes(c.sockaddr_in);
    srv_sa.sin_family = c.AF_INET;
    srv_sa.sin_port = std.mem.nativeToBig(u16, port);
    srv_sa.sin_addr.s_addr = @bitCast([4]u8{ 127, 0, 0, 1 });

    var cli_path = c.ngtcp2_path{
        .local = .{ .addr = @ptrCast(&cli_sa), .addrlen = @sizeOf(c.sockaddr_in) },
        .remote = .{ .addr = @ptrCast(&srv_sa), .addrlen = @sizeOf(c.sockaddr_in) },
        .user_data = null,
    };

    var cli_cbs = std.mem.zeroes(c.ngtcp2_callbacks);
    cli_cbs.client_initial = c.ngtcp2_crypto_client_initial_cb;
    cli_cbs.recv_crypto_data = c.ngtcp2_crypto_recv_crypto_data_cb;
    cli_cbs.recv_retry = c.ngtcp2_crypto_recv_retry_cb;
    cli_cbs.encrypt = c.ngtcp2_crypto_encrypt_cb;
    cli_cbs.decrypt = c.ngtcp2_crypto_decrypt_cb;
    cli_cbs.hp_mask = c.ngtcp2_crypto_hp_mask_cb;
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
    const start_ts = quicTimestamp(io);
    settings.initial_ts = start_ts;

    var tparams = std.mem.zeroes(c.ngtcp2_transport_params);
    c.ngtcp2_transport_params_default(&tparams);
    tparams.initial_max_data = 1024 * 1024;
    tparams.initial_max_stream_data_bidi_local = 256 * 1024;
    tparams.initial_max_stream_data_bidi_remote = 256 * 1024;
    tparams.initial_max_stream_data_uni = 64 * 1024;
    tparams.initial_max_streams_bidi = 4;
    tparams.initial_max_streams_uni = 10;
    tparams.active_connection_id_limit = 8;
    tparams.max_idle_timeout = 30 * c.NGTCP2_SECONDS;

    if (c.ngtcp2_conn_client_new(
        &peer_a.conn,
        &dcid_a,
        &scid_a,
        &cli_path,
        c.NGTCP2_PROTO_VER_V1,
        &cli_cbs,
        &settings,
        &tparams,
        null,
        &peer_a,
    ) != 0) return error.QuicClientInitFailed;
    defer c.ngtcp2_conn_del(peer_a.conn);
    c.ngtcp2_conn_set_tls_native_handle(peer_a.conn, peer_a.ssl);

    var h3_cbs = std.mem.zeroes(c.nghttp3_callbacks);
    h3_cbs.recv_header = h3CliRecvHeader;
    h3_cbs.recv_data = h3CliRecvData;
    h3_cbs.end_stream = h3CliEndStream;
    var h3_settings = std.mem.zeroes(c.nghttp3_settings);
    c.nghttp3_settings_default(&h3_settings);
    if (c.nghttp3_conn_client_new(&peer_a.h3, &h3_cbs, &h3_settings, null, &peer_a) != 0) {
        return error.H3ClientInitFailed;
    }
    defer c.nghttp3_conn_del(peer_a.h3);

    var tx_buf: [1452]u8 = undefined;
    var rx_buf: [2048]u8 = undefined;
    var pi = std.mem.zeroes(c.ngtcp2_pkt_info);
    const srv_addr = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port };

    // Complete Peer A's QUIC handshake so Peer A is a validated active peer before Peer B finishes.
    const hs_deadline_ns = quicTimestamp(io) + 2000 * std.time.ns_per_ms;
    while (c.ngtcp2_conn_get_handshake_completed(peer_a.conn) == 0) {
        const now_ns = quicTimestamp(io);
        try std.testing.expect(now_ns < hs_deadline_ns);
        try flushPeerToUdp(io, &peer_a, &cli_a, srv_addr, now_ns);
        const pkt = cli_a.receiveListener(io, &rx_buf, .{ .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake } }) catch |err| switch (err) {
            error.Timeout => continue,
            else => return err,
        };
        try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_read_pkt(peer_a.conn, &cli_path, &pi, &rx_buf, pkt.len, quicTimestamp(io)));
    }
    const params = c.ngtcp2_conn_get_remote_transport_params(peer_a.conn);
    try std.testing.expect(params != null);
    try std.testing.expectEqual(server.max_udp_payload_size, params.*.max_udp_payload_size);
    // Flush client HANDSHAKE_DONE / 1-RTT ACK so the server marks Peer A handshake-completed too.
    try flushPeerToUdp(io, &peer_a, &cli_a, srv_addr, quicTimestamp(io));
    try io.sleep(.fromMilliseconds(20), .awake);

    // While Peer A is a validated active peer, Peer B completes a full HTTP/3 exchange (reaching max_exchanges = 1).
    const resp_b = try h3GetWithOptions(io, port, "/healthz", .{
        .verify_peer = false,
        .insecure_skip_verify = true,
        .timeout_ms = 2000,
    });
    try std.testing.expectEqualStrings("200", resp_b.status[0..resp_b.status_len]);
    try std.testing.expectEqualStrings("ok-h3", resp_b.body[0..resp_b.body_len]);

    // Peer A must still drain its HTTP/3 request to completion on its validated slot.
    var req_submitted = false;
    const deadline_ns = quicTimestamp(io) + 2000 * std.time.ns_per_ms;
    while (!peer_a.resp_done) {
        const now_ns = quicTimestamp(io);
        try std.testing.expect(now_ns < deadline_ns);

        if (!peer_a.h3_bound and c.ngtcp2_conn_get_handshake_completed(peer_a.conn) != 0) {
            try bindH3ControlStreams(&peer_a);
        }
        if (peer_a.h3_bound and !req_submitted) {
            var sid: i64 = -1;
            try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_open_bidi_stream(peer_a.conn, &sid, null));
            const nvs = [_]c.nghttp3_nv{
                makeH3Nv(":method", "GET"),
                makeH3Nv(":scheme", "https"),
                makeH3Nv(":authority", "localhost"),
                makeH3Nv(":path", "/healthz"),
            };
            try std.testing.expectEqual(@as(c_int, 0), c.nghttp3_conn_submit_request(peer_a.h3, sid, &nvs, nvs.len, null, null));
            req_submitted = true;
        }
        try flushPeerToUdp(io, &peer_a, &cli_a, srv_addr, now_ns);
        if (peer_a.resp_done) break;

        const pkt = cli_a.receiveListener(io, &rx_buf, .{ .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake } }) catch |err| switch (err) {
            error.Timeout => continue,
            else => return err,
        };
        const rrc = c.ngtcp2_conn_read_pkt(peer_a.conn, &cli_path, &pi, &rx_buf, pkt.len, quicTimestamp(io));
        try std.testing.expectEqual(@as(c_int, 0), rrc);
    }

    try std.testing.expectEqualStrings("200", peer_a.resp_status[0..peer_a.resp_status_len]);
    try std.testing.expectEqualStrings("ok-h3", peer_a.resp_body[0..peer_a.resp_body_len]);
    var close_reason: c.ngtcp2_ccerr = undefined;
    c.ngtcp2_ccerr_default(&close_reason);
    const close_len = c.ngtcp2_conn_write_connection_close(peer_a.conn, null, null, &tx_buf, tx_buf.len, &close_reason, quicTimestamp(io));
    if (close_len > 0) _ = cli_a.sendBatch(io, &.{.{ .peer = srv_addr, .data = tx_buf[0..@intCast(close_len)] }}) catch {};
    try server_task.await(io);
}

test "H3PeerSlot.matchesDcid matches server-issued SCIDs beyond the initial 4-CID limit" {
    if (!build_options.enable_quic) return;
    const core_io = @import("core_io");
    const io = std.testing.io;

    const srv_ctx = try initH3ServerContext();
    defer deinitH3ServerContext(srv_ctx);
    const self_signed = try generateSelfSignedP256();
    defer c.X509_free(self_signed.cert);
    defer c.EVP_PKEY_free(self_signed.pkey);
    const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(srv_ctx));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(ssl_ctx, self_signed.cert));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_PrivateKey(ssl_ctx, self_signed.pkey));

    const h3_ctx = try initH3ClientContext(.{ .verify_peer = false, .insecure_skip_verify = true });
    defer h3_ctx.deinit();

    var cli = PeerCtx{ .io = io, .is_server = false };
    cli.ssl = c.SSL_new(@ptrCast(@alignCast(h3_ctx.rawCtx()))) orelse return error.SslInitFailed;
    defer c.SSL_free(cli.ssl);
    const h3_alpn = "\x02h3";
    if (c.SSL_set_alpn_protos(cli.ssl, h3_alpn.ptr, h3_alpn.len) != 0) return error.SslInitFailed;
    c.SSL_set_connect_state(cli.ssl);
    cli.conn_ref = .{ .get_conn = getConnRef, .user_data = &cli };
    _ = c.SSL_set_app_data(cli.ssl, &cli.conn_ref);

    var dcid = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
    var scid = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
    var srv_scid = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
    io.random(dcid.data[0..8]);
    io.random(scid.data[0..8]);
    io.random(srv_scid.data[0..8]);

    var cli_sa = std.mem.zeroes(c.sockaddr_in);
    cli_sa.sin_family = c.AF_INET;
    cli_sa.sin_port = std.mem.nativeToBig(u16, 40001);
    cli_sa.sin_addr.s_addr = @bitCast([4]u8{ 127, 0, 0, 1 });
    var srv_sa = std.mem.zeroes(c.sockaddr_in);
    srv_sa.sin_family = c.AF_INET;
    srv_sa.sin_port = std.mem.nativeToBig(u16, 40002);
    srv_sa.sin_addr.s_addr = @bitCast([4]u8{ 127, 0, 0, 1 });

    var cli_path = c.ngtcp2_path{
        .local = .{ .addr = @ptrCast(&cli_sa), .addrlen = @sizeOf(c.sockaddr_in) },
        .remote = .{ .addr = @ptrCast(&srv_sa), .addrlen = @sizeOf(c.sockaddr_in) },
        .user_data = null,
    };

    var cli_cbs = std.mem.zeroes(c.ngtcp2_callbacks);
    cli_cbs.client_initial = c.ngtcp2_crypto_client_initial_cb;
    cli_cbs.recv_crypto_data = c.ngtcp2_crypto_recv_crypto_data_cb;
    cli_cbs.recv_retry = c.ngtcp2_crypto_recv_retry_cb;
    cli_cbs.encrypt = c.ngtcp2_crypto_encrypt_cb;
    cli_cbs.decrypt = c.ngtcp2_crypto_decrypt_cb;
    cli_cbs.hp_mask = c.ngtcp2_crypto_hp_mask_cb;
    cli_cbs.rand = randCb;
    cli_cbs.get_new_connection_id = getNewCidCb;
    cli_cbs.update_key = c.ngtcp2_crypto_update_key_cb;
    cli_cbs.delete_crypto_aead_ctx = c.ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    cli_cbs.delete_crypto_cipher_ctx = c.ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    cli_cbs.get_path_challenge_data = c.ngtcp2_crypto_get_path_challenge_data_cb;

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

    const ts = quicTimestamp(io);
    var settings = std.mem.zeroes(c.ngtcp2_settings);
    c.ngtcp2_settings_default(&settings);
    settings.initial_ts = ts;

    var tparams = std.mem.zeroes(c.ngtcp2_transport_params);
    c.ngtcp2_transport_params_default(&tparams);
    tparams.initial_max_data = 1024 * 1024;
    tparams.initial_max_stream_data_bidi_local = 256 * 1024;
    tparams.initial_max_stream_data_bidi_remote = 256 * 1024;
    tparams.initial_max_stream_data_uni = 64 * 1024;
    tparams.initial_max_streams_bidi = 4;
    tparams.initial_max_streams_uni = 10;
    tparams.active_connection_id_limit = 8;
    tparams.max_idle_timeout = 30 * c.NGTCP2_SECONDS;

    try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_client_new(
        &cli.conn,
        &dcid,
        &scid,
        &cli_path,
        c.NGTCP2_PROTO_VER_V1,
        &cli_cbs,
        &settings,
        &tparams,
        null,
        &cli,
    ));
    defer c.ngtcp2_conn_del(cli.conn);
    c.ngtcp2_conn_set_tls_native_handle(cli.conn, cli.ssl);

    var slot: H3PeerSlot = .{};
    defer slot.deinit();
    try slot.initInPlace(
        io,
        &srv_sa,
        &srv_cbs,
        .{ .fixed = srv_ctx },
        .health,
        null,
        core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 40001 },
        dcid,
        scid,
        srv_scid,
        null,
        null,
        ts,
        5 * std.time.ns_per_s,
    );

    // Exchange handshake packets in-memory until the server issues > 4 SCIDs.
    var buf: [1452]u8 = undefined;
    var pi = std.mem.zeroes(c.ngtcp2_pkt_info);
    for (0..16) |_| {
        while (true) {
            const n = c.ngtcp2_conn_write_pkt(cli.conn, null, &pi, &buf, buf.len, ts);
            if (n <= 0) break;
            try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_read_pkt(slot.peer.conn, &slot.srv_path, &pi, &buf, @as(usize, @intCast(n)), ts));
        }
        while (true) {
            const n = c.ngtcp2_conn_write_pkt(slot.peer.conn, null, &pi, &buf, buf.len, ts);
            if (n <= 0) break;
            try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_read_pkt(cli.conn, &cli_path, &pi, &buf, @as(usize, @intCast(n)), ts));
        }
        if (c.ngtcp2_conn_get_scid(slot.peer.conn, null) > 4) break;
    }

    const scid_count = c.ngtcp2_conn_get_scid(slot.peer.conn, null);
    try std.testing.expect(scid_count > 4);
    var scids: [16]c.ngtcp2_cid = undefined;
    const written = c.ngtcp2_conn_get_scid(slot.peer.conn, &scids);
    var matched_distinct = false;
    for (scids[0..written]) |entry| {
        const cid = entry.data[0..entry.datalen];
        const is_initial_scid = cid.len == slot.scid.datalen and std.mem.eql(u8, cid, slot.scid.data[0..slot.scid.datalen]);
        const is_orig_dcid = cid.len == slot.orig_dcid.datalen and std.mem.eql(u8, cid, slot.orig_dcid.data[0..slot.orig_dcid.datalen]);
        if (!is_initial_scid and !is_orig_dcid) {
            try std.testing.expect(slot.matchesDcid(cid));
            matched_distinct = true;
        }
    }
    try std.testing.expect(matched_distinct);
}

test "serveH3WithSource reclaims an expired handshake-completed slot and serves a subsequent peer" {
    if (!build_options.enable_quic) return;
    const core_io = @import("core_io");
    const io = std.testing.io;

    const srv_ctx = try initH3ServerContext();
    defer deinitH3ServerContext(srv_ctx);
    const self_signed = try generateSelfSignedP256();
    defer c.X509_free(self_signed.cert);
    defer c.EVP_PKEY_free(self_signed.pkey);
    const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(srv_ctx));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(ssl_ctx, self_signed.cert));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_PrivateKey(ssl_ctx, self_signed.pkey));

    var srv_sock = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer srv_sock.close(io);
    const port = srv_sock.bound_addr.port;

    var server_task = try io.concurrent(serveH3WithSource, .{
        io,
        &srv_sock,
        H3ContextSource{ .fixed = srv_ctx },
        H3Handler.health,
        @as(?*anyopaque, null),
        H3ServerOptions{
            .max_exchanges = 1,
            .max_peers = 1,
            .exchange_timeout_ns = 800 * std.time.ns_per_ms,
            .post_handshake_idle_timeout_ns = 800 * std.time.ns_per_ms,
        },
    });
    defer server_task.cancel(io) catch {};

    // Peer A completes the QUIC handshake (so it cannot be evicted by a new Initial)
    // and then stalls without submitting an HTTP/3 request.
    var cli_a = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer cli_a.close(io);
    const h3_ctx = try initH3ClientContext(.{ .verify_peer = false, .insecure_skip_verify = true });
    defer h3_ctx.deinit();

    var response_body: [256]u8 = undefined;
    var peer_a = PeerCtx{ .io = io, .is_server = false, .resp_body = &response_body };
    peer_a.ssl = c.SSL_new(@ptrCast(@alignCast(h3_ctx.rawCtx()))) orelse return error.SslInitFailed;
    defer c.SSL_free(peer_a.ssl);
    const h3_alpn = "\x02h3";
    if (c.SSL_set_alpn_protos(peer_a.ssl, h3_alpn.ptr, h3_alpn.len) != 0) return error.SslInitFailed;
    c.SSL_set_connect_state(peer_a.ssl);
    peer_a.conn_ref = .{ .get_conn = getConnRef, .user_data = &peer_a };
    _ = c.SSL_set_app_data(peer_a.ssl, &peer_a.conn_ref);

    var dcid_a = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
    var scid_a = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
    io.random(dcid_a.data[0..8]);
    io.random(scid_a.data[0..8]);

    var cli_sa = std.mem.zeroes(c.sockaddr_in);
    cli_sa.sin_family = c.AF_INET;
    cli_sa.sin_port = std.mem.nativeToBig(u16, cli_a.bound_addr.port);
    cli_sa.sin_addr.s_addr = @bitCast(cli_a.bound_addr.ip_v4);
    var srv_sa = std.mem.zeroes(c.sockaddr_in);
    srv_sa.sin_family = c.AF_INET;
    srv_sa.sin_port = std.mem.nativeToBig(u16, port);
    srv_sa.sin_addr.s_addr = @bitCast([4]u8{ 127, 0, 0, 1 });
    var cli_path = c.ngtcp2_path{
        .local = .{ .addr = @ptrCast(&cli_sa), .addrlen = @sizeOf(c.sockaddr_in) },
        .remote = .{ .addr = @ptrCast(&srv_sa), .addrlen = @sizeOf(c.sockaddr_in) },
        .user_data = null,
    };

    var cli_cbs = std.mem.zeroes(c.ngtcp2_callbacks);
    cli_cbs.client_initial = c.ngtcp2_crypto_client_initial_cb;
    cli_cbs.recv_crypto_data = c.ngtcp2_crypto_recv_crypto_data_cb;
    cli_cbs.recv_retry = c.ngtcp2_crypto_recv_retry_cb;
    cli_cbs.encrypt = c.ngtcp2_crypto_encrypt_cb;
    cli_cbs.decrypt = c.ngtcp2_crypto_decrypt_cb;
    cli_cbs.hp_mask = c.ngtcp2_crypto_hp_mask_cb;
    cli_cbs.rand = randCb;
    cli_cbs.get_new_connection_id = getNewCidCb;
    cli_cbs.update_key = c.ngtcp2_crypto_update_key_cb;
    cli_cbs.delete_crypto_aead_ctx = c.ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    cli_cbs.delete_crypto_cipher_ctx = c.ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    cli_cbs.get_path_challenge_data = c.ngtcp2_crypto_get_path_challenge_data_cb;

    var settings = std.mem.zeroes(c.ngtcp2_settings);
    c.ngtcp2_settings_default(&settings);
    settings.initial_ts = quicTimestamp(io);
    var tparams = std.mem.zeroes(c.ngtcp2_transport_params);
    c.ngtcp2_transport_params_default(&tparams);
    tparams.initial_max_data = 1024 * 1024;
    tparams.initial_max_stream_data_bidi_local = 256 * 1024;
    tparams.initial_max_stream_data_bidi_remote = 256 * 1024;
    tparams.initial_max_stream_data_uni = 64 * 1024;
    tparams.initial_max_streams_bidi = 4;
    tparams.initial_max_streams_uni = 10;
    tparams.active_connection_id_limit = 4;
    tparams.max_idle_timeout = 30 * c.NGTCP2_SECONDS;

    try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_client_new(
        &peer_a.conn,
        &dcid_a,
        &scid_a,
        &cli_path,
        c.NGTCP2_PROTO_VER_V1,
        &cli_cbs,
        &settings,
        &tparams,
        null,
        &peer_a,
    ));
    defer c.ngtcp2_conn_del(peer_a.conn);
    c.ngtcp2_conn_set_tls_native_handle(peer_a.conn, peer_a.ssl);

    var rx_buf: [2048]u8 = undefined;
    var pi = std.mem.zeroes(c.ngtcp2_pkt_info);
    const srv_addr = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port };
    const peer_a_start_ns = quicTimestamp(io);
    const hs_deadline_ns = peer_a_start_ns + 2000 * std.time.ns_per_ms;
    while (c.ngtcp2_conn_get_handshake_completed(peer_a.conn) == 0) {
        const now_ns = quicTimestamp(io);
        try std.testing.expect(now_ns < hs_deadline_ns);
        try flushPeerToUdp(io, &peer_a, &cli_a, srv_addr, now_ns);
        const pkt = cli_a.receiveListener(io, &rx_buf, .{ .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake } }) catch |err| switch (err) {
            error.Timeout => continue,
            else => return err,
        };
        try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_read_pkt(peer_a.conn, &cli_path, &pi, &rx_buf, pkt.len, quicTimestamp(io)));
    }
    try flushPeerToUdp(io, &peer_a, &cli_a, srv_addr, quicTimestamp(io));

    // Before Peer A's 800 ms deadline expires, Peer A's handshake-completed slot
    // must remain held so a probing peer cannot evict it prematurely.
    if (quicTimestamp(io) - peer_a_start_ns < 500 * std.time.ns_per_ms) {
        try std.testing.expectError(error.Timeout, h3GetWithOptions(io, port, "/healthz", .{
            .verify_peer = false,
            .insecure_skip_verify = true,
            .timeout_ms = 120,
        }));
    }

    // Wait past Peer A's 800 ms exchange deadline so the slot is reclaimed by deadline expiry.
    const reclaim_target_ns = peer_a_start_ns + 950 * std.time.ns_per_ms;
    const remaining_ns = reclaim_target_ns -| quicTimestamp(io);
    if (remaining_ns > 0) {
        try io.sleep(.fromNanoseconds(@intCast(remaining_ns)), .awake);
    }

    // Peer B must now reuse the reclaimed slot and complete its HTTP/3 exchange cleanly.
    const resp_b = try h3GetWithOptions(io, port, "/healthz", .{
        .verify_peer = false,
        .insecure_skip_verify = true,
        .timeout_ms = 2000,
    });
    try std.testing.expectEqualStrings("200", resp_b.status[0..resp_b.status_len]);
    try std.testing.expectEqualStrings("ok-h3", resp_b.body[0..resp_b.body_len]);
    try server_task.await(io);
}

test "serveH3WithSource keeps an active handshake intact when a corrupted Initial arrives" {
    if (!build_options.enable_quic) return;
    const core_io = @import("core_io");
    const io = std.testing.io;

    const srv_ctx = try initH3ServerContext();
    defer deinitH3ServerContext(srv_ctx);
    const self_signed = try generateSelfSignedP256();
    defer c.X509_free(self_signed.cert);
    defer c.EVP_PKEY_free(self_signed.pkey);
    const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(srv_ctx));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(ssl_ctx, self_signed.cert));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_PrivateKey(ssl_ctx, self_signed.pkey));

    var srv_sock = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer srv_sock.close(io);
    const port = srv_sock.bound_addr.port;

    var server_task = try io.concurrent(serveH3WithSource, .{
        io,
        &srv_sock,
        H3ContextSource{ .fixed = srv_ctx },
        H3Handler.health,
        @as(?*anyopaque, null),
        H3ServerOptions{
            .max_exchanges = 1,
            .max_peers = 1,
            .exchange_timeout_ns = 1500 * std.time.ns_per_ms,
        },
    });
    defer server_task.cancel(io) catch {};

    // Peer A starts a legitimate QUIC v1 handshake occupying the single slot (max_peers = 1).
    var cli_a = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer cli_a.close(io);
    const h3_ctx = try initH3ClientContext(.{ .verify_peer = false, .insecure_skip_verify = true });
    defer h3_ctx.deinit();

    var response_body: [256]u8 = undefined;
    var peer_a = PeerCtx{ .io = io, .is_server = false, .resp_body = &response_body };
    peer_a.ssl = c.SSL_new(@ptrCast(@alignCast(h3_ctx.rawCtx()))) orelse return error.SslInitFailed;
    defer c.SSL_free(peer_a.ssl);
    const h3_alpn = "\x02h3";
    if (c.SSL_set_alpn_protos(peer_a.ssl, h3_alpn.ptr, h3_alpn.len) != 0) return error.SslInitFailed;
    c.SSL_set_connect_state(peer_a.ssl);
    peer_a.conn_ref = .{ .get_conn = getConnRef, .user_data = &peer_a };
    _ = c.SSL_set_app_data(peer_a.ssl, &peer_a.conn_ref);

    var dcid_a = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
    var scid_a = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
    io.random(dcid_a.data[0..8]);
    io.random(scid_a.data[0..8]);

    var cli_sa = std.mem.zeroes(c.sockaddr_in);
    cli_sa.sin_family = c.AF_INET;
    cli_sa.sin_port = std.mem.nativeToBig(u16, cli_a.bound_addr.port);
    cli_sa.sin_addr.s_addr = @bitCast(cli_a.bound_addr.ip_v4);
    var srv_sa = std.mem.zeroes(c.sockaddr_in);
    srv_sa.sin_family = c.AF_INET;
    srv_sa.sin_port = std.mem.nativeToBig(u16, port);
    srv_sa.sin_addr.s_addr = @bitCast([4]u8{ 127, 0, 0, 1 });
    var cli_path = c.ngtcp2_path{
        .local = .{ .addr = @ptrCast(&cli_sa), .addrlen = @sizeOf(c.sockaddr_in) },
        .remote = .{ .addr = @ptrCast(&srv_sa), .addrlen = @sizeOf(c.sockaddr_in) },
        .user_data = null,
    };

    var cli_cbs = std.mem.zeroes(c.ngtcp2_callbacks);
    cli_cbs.client_initial = c.ngtcp2_crypto_client_initial_cb;
    cli_cbs.recv_crypto_data = c.ngtcp2_crypto_recv_crypto_data_cb;
    cli_cbs.recv_retry = c.ngtcp2_crypto_recv_retry_cb;
    cli_cbs.encrypt = c.ngtcp2_crypto_encrypt_cb;
    cli_cbs.decrypt = c.ngtcp2_crypto_decrypt_cb;
    cli_cbs.hp_mask = c.ngtcp2_crypto_hp_mask_cb;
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
    const start_ts = quicTimestamp(io);
    settings.initial_ts = start_ts;
    var tparams = std.mem.zeroes(c.ngtcp2_transport_params);
    c.ngtcp2_transport_params_default(&tparams);
    tparams.initial_max_data = 1024 * 1024;
    tparams.initial_max_stream_data_bidi_local = 256 * 1024;
    tparams.initial_max_stream_data_bidi_remote = 256 * 1024;
    tparams.initial_max_stream_data_uni = 64 * 1024;
    tparams.initial_max_streams_bidi = 4;
    tparams.initial_max_streams_uni = 10;
    tparams.active_connection_id_limit = 4;
    tparams.max_idle_timeout = 30 * c.NGTCP2_SECONDS;

    try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_client_new(
        &peer_a.conn,
        &dcid_a,
        &scid_a,
        &cli_path,
        c.NGTCP2_PROTO_VER_V1,
        &cli_cbs,
        &settings,
        &tparams,
        null,
        &peer_a,
    ));
    defer c.ngtcp2_conn_del(peer_a.conn);
    c.ngtcp2_conn_set_tls_native_handle(peer_a.conn, peer_a.ssl);

    var h3_cbs = std.mem.zeroes(c.nghttp3_callbacks);
    h3_cbs.recv_header = h3CliRecvHeader;
    h3_cbs.recv_data = h3CliRecvData;
    h3_cbs.end_stream = h3CliEndStream;
    var h3_settings = std.mem.zeroes(c.nghttp3_settings);
    c.nghttp3_settings_default(&h3_settings);
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp3_conn_client_new(&peer_a.h3, &h3_cbs, &h3_settings, null, &peer_a));
    defer c.nghttp3_conn_del(peer_a.h3);

    var tx_buf: [1452]u8 = undefined;
    var rx_buf: [2048]u8 = undefined;
    var pi = std.mem.zeroes(c.ngtcp2_pkt_info);
    const srv_addr = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port };

    const init_n = c.ngtcp2_conn_write_pkt(peer_a.conn, null, &pi, &tx_buf, tx_buf.len, start_ts);
    try std.testing.expect(init_n >= quic_min_initial_datagram_bytes);
    _ = try cli_a.sendBatch(io, &.{.{ .peer = srv_addr, .data = tx_buf[0..@intCast(init_n)] }});
    const first_reply = try cli_a.receiveListener(io, &rx_buf, .{ .duration = .{ .raw = .fromMilliseconds(1000), .clock = .awake } });
    try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_read_pkt(peer_a.conn, &cli_path, &pi, &rx_buf, first_reply.len, quicTimestamp(io)));

    // Another socket obtains a valid Retry token from the server, then sends a
    // header-valid 1200-byte QUIC v1 Initial carrying that token with a corrupted
    // payload (passes Retry verification, fails ngtcp2_conn_read_pkt staged decryption).
    var bad_sock = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer bad_sock.close(io);
    var probe_init: [quic_min_initial_datagram_bytes]u8 = @splat(0x55);
    probe_init[0] = 0xC3;
    probe_init[1] = 0x00;
    probe_init[2] = 0x00;
    probe_init[3] = 0x00;
    probe_init[4] = 0x01; // QUIC v1
    probe_init[5] = 8; // DCID len
    @memcpy(probe_init[6..14], "BADDCID1");
    probe_init[14] = 8; // SCID len
    @memcpy(probe_init[15..23], "BADSCID1");
    probe_init[23] = 0; // Token length = 0
    probe_init[24] = 0x44;
    probe_init[25] = 0x96; // Length varint = 1174
    try std.testing.expect(acceptCheckedQuicV1Initial(&probe_init) != null);
    _ = try bad_sock.sendBatch(io, &.{.{ .peer = srv_addr, .data = &probe_init }});

    const retry_reply = try bad_sock.receiveListener(io, &rx_buf, .{ .duration = .{ .raw = .fromMilliseconds(1000), .clock = .awake } });
    var retry_hd: c.ngtcp2_pkt_hd = undefined;
    const retry_hd_len = c.ngtcp2_pkt_decode_hd_long(&retry_hd, &rx_buf, retry_reply.len);
    try std.testing.expect(retry_hd_len > 0);
    try std.testing.expectEqual(@as(u8, c.NGTCP2_PKT_RETRY), retry_hd.type);
    const retry_off: usize = @intCast(retry_hd_len);
    try std.testing.expect(retry_reply.len > retry_off + 16);
    const retry_token = rx_buf[retry_off .. retry_reply.len - 16];
    try std.testing.expect(retry_token.len > 0 and retry_token.len < 16384);

    var corrupt_init: [quic_min_initial_datagram_bytes]u8 = @splat(0x55);
    var off: usize = 0;
    corrupt_init[off] = 0xC3;
    off += 1;
    corrupt_init[off] = 0x00;
    corrupt_init[off + 1] = 0x00;
    corrupt_init[off + 2] = 0x00;
    corrupt_init[off + 3] = 0x01; // QUIC v1
    off += 4;
    corrupt_init[off] = @intCast(retry_hd.scid.datalen);
    off += 1;
    @memcpy(corrupt_init[off .. off + retry_hd.scid.datalen], retry_hd.scid.data[0..retry_hd.scid.datalen]);
    off += retry_hd.scid.datalen;
    corrupt_init[off] = 8; // SCID len
    off += 1;
    @memcpy(corrupt_init[off .. off + 8], "BADSCID1");
    off += 8;
    if (retry_token.len < 64) {
        corrupt_init[off] = @intCast(retry_token.len);
        off += 1;
    } else {
        corrupt_init[off] = @intCast(0x40 | (retry_token.len >> 8));
        corrupt_init[off + 1] = @intCast(retry_token.len & 0xff);
        off += 2;
    }
    @memcpy(corrupt_init[off .. off + retry_token.len], retry_token);
    off += retry_token.len;
    const rem_len = corrupt_init.len - (off + 2);
    corrupt_init[off] = @intCast(0x40 | (rem_len >> 8));
    corrupt_init[off + 1] = @intCast(rem_len & 0xff);
    off += 2;

    const parsed_corrupt_hd = acceptCheckedQuicV1InitialHeader(&corrupt_init) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(retry_token.len, parsed_corrupt_hd.tokenlen);
    _ = try bad_sock.sendBatch(io, &.{.{ .peer = srv_addr, .data = &corrupt_init }});
    try io.sleep(.fromMilliseconds(20), .awake);

    // Peer A's handshake slot must remain intact and complete its HTTP/3 request cleanly.
    var req_submitted = false;
    const deadline_ns = quicTimestamp(io) + 2000 * std.time.ns_per_ms;
    while (!peer_a.resp_done) {
        const now_ns = quicTimestamp(io);
        try std.testing.expect(now_ns < deadline_ns);
        if (!peer_a.h3_bound and c.ngtcp2_conn_get_handshake_completed(peer_a.conn) != 0) {
            try bindH3ControlStreams(&peer_a);
        }
        if (peer_a.h3_bound and !req_submitted) {
            var sid: i64 = -1;
            try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_open_bidi_stream(peer_a.conn, &sid, null));
            const nvs = [_]c.nghttp3_nv{
                makeH3Nv(":method", "GET"),
                makeH3Nv(":scheme", "https"),
                makeH3Nv(":authority", "localhost"),
                makeH3Nv(":path", "/healthz"),
            };
            try std.testing.expectEqual(@as(c_int, 0), c.nghttp3_conn_submit_request(peer_a.h3, sid, &nvs, nvs.len, null, null));
            req_submitted = true;
        }
        try flushPeerToUdp(io, &peer_a, &cli_a, srv_addr, now_ns);
        if (peer_a.resp_done) break;
        const pkt = cli_a.receiveListener(io, &rx_buf, .{ .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake } }) catch |err| switch (err) {
            error.Timeout => continue,
            else => return err,
        };
        try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_read_pkt(peer_a.conn, &cli_path, &pi, &rx_buf, pkt.len, quicTimestamp(io)));
    }
    try std.testing.expectEqualStrings("200", peer_a.resp_status[0..peer_a.resp_status_len]);
    try std.testing.expectEqualStrings("ok-h3", peer_a.resp_body[0..peer_a.resp_body_len]);
    var close_reason: c.ngtcp2_ccerr = undefined;
    c.ngtcp2_ccerr_default(&close_reason);
    const close_len = c.ngtcp2_conn_write_connection_close(peer_a.conn, null, null, &tx_buf, tx_buf.len, &close_reason, quicTimestamp(io));
    if (close_len > 0) _ = cli_a.sendBatch(io, &.{.{ .peer = srv_addr, .data = tx_buf[0..@intCast(close_len)] }}) catch {};
    try server_task.await(io);
}

test "serveH3WithSource protects an active handshake under rotating-port Initial flood via Retry" {
    if (!build_options.enable_quic) return;
    const core_io = @import("core_io");
    const io = std.testing.io;

    const srv_ctx = try initH3ServerContext();
    defer deinitH3ServerContext(srv_ctx);
    const self_signed = try generateSelfSignedP256();
    defer c.X509_free(self_signed.cert);
    defer c.EVP_PKEY_free(self_signed.pkey);
    const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(srv_ctx));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(ssl_ctx, self_signed.cert));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_PrivateKey(ssl_ctx, self_signed.pkey));

    var srv_sock = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer srv_sock.close(io);
    const port = srv_sock.bound_addr.port;

    var server_task = try io.concurrent(serveH3WithSource, .{
        io,
        &srv_sock,
        H3ContextSource{ .fixed = srv_ctx },
        H3Handler.health,
        @as(?*anyopaque, null),
        H3ServerOptions{
            .max_exchanges = 1,
            .max_peers = 1,
            .exchange_timeout_ns = 2000 * std.time.ns_per_ms,
        },
    });
    defer server_task.cancel(io) catch {};

    // Peer A starts a legitimate QUIC v1 handshake occupying the single slot (max_peers = 1).
    var cli_a = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer cli_a.close(io);
    const h3_ctx = try initH3ClientContext(.{ .verify_peer = false, .insecure_skip_verify = true });
    defer h3_ctx.deinit();

    var response_body: [256]u8 = undefined;
    var peer_a = PeerCtx{ .io = io, .is_server = false, .resp_body = &response_body };
    peer_a.ssl = c.SSL_new(@ptrCast(@alignCast(h3_ctx.rawCtx()))) orelse return error.SslInitFailed;
    defer c.SSL_free(peer_a.ssl);
    const h3_alpn = "\x02h3";
    if (c.SSL_set_alpn_protos(peer_a.ssl, h3_alpn.ptr, h3_alpn.len) != 0) return error.SslInitFailed;
    c.SSL_set_connect_state(peer_a.ssl);
    peer_a.conn_ref = .{ .get_conn = getConnRef, .user_data = &peer_a };
    _ = c.SSL_set_app_data(peer_a.ssl, &peer_a.conn_ref);

    var dcid_a = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
    var scid_a = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
    io.random(dcid_a.data[0..8]);
    io.random(scid_a.data[0..8]);

    var cli_sa = peerSockaddrIn(cli_a.bound_addr);
    var srv_sa = peerSockaddrIn(.{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port });
    var cli_path = c.ngtcp2_path{
        .local = .{ .addr = @ptrCast(&cli_sa), .addrlen = @sizeOf(c.sockaddr_in) },
        .remote = .{ .addr = @ptrCast(&srv_sa), .addrlen = @sizeOf(c.sockaddr_in) },
        .user_data = null,
    };

    var cli_cbs = std.mem.zeroes(c.ngtcp2_callbacks);
    cli_cbs.client_initial = c.ngtcp2_crypto_client_initial_cb;
    cli_cbs.recv_crypto_data = c.ngtcp2_crypto_recv_crypto_data_cb;
    cli_cbs.recv_retry = c.ngtcp2_crypto_recv_retry_cb;
    cli_cbs.encrypt = c.ngtcp2_crypto_encrypt_cb;
    cli_cbs.decrypt = c.ngtcp2_crypto_decrypt_cb;
    cli_cbs.hp_mask = c.ngtcp2_crypto_hp_mask_cb;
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
    const start_ts = quicTimestamp(io);
    settings.initial_ts = start_ts;
    var tparams = std.mem.zeroes(c.ngtcp2_transport_params);
    c.ngtcp2_transport_params_default(&tparams);
    tparams.initial_max_data = 1024 * 1024;
    tparams.initial_max_stream_data_bidi_local = 256 * 1024;
    tparams.initial_max_stream_data_bidi_remote = 256 * 1024;
    tparams.initial_max_stream_data_uni = 64 * 1024;
    tparams.initial_max_streams_bidi = 4;
    tparams.initial_max_streams_uni = 10;
    tparams.active_connection_id_limit = 4;
    tparams.max_idle_timeout = 30 * c.NGTCP2_SECONDS;

    try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_client_new(
        &peer_a.conn,
        &dcid_a,
        &scid_a,
        &cli_path,
        c.NGTCP2_PROTO_VER_V1,
        &cli_cbs,
        &settings,
        &tparams,
        null,
        &peer_a,
    ));
    defer c.ngtcp2_conn_del(peer_a.conn);
    c.ngtcp2_conn_set_tls_native_handle(peer_a.conn, peer_a.ssl);

    var h3_cbs = std.mem.zeroes(c.nghttp3_callbacks);
    h3_cbs.recv_header = h3CliRecvHeader;
    h3_cbs.recv_data = h3CliRecvData;
    h3_cbs.end_stream = h3CliEndStream;
    var h3_settings = std.mem.zeroes(c.nghttp3_settings);
    c.nghttp3_settings_default(&h3_settings);
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp3_conn_client_new(&peer_a.h3, &h3_cbs, &h3_settings, null, &peer_a));
    defer c.nghttp3_conn_del(peer_a.h3);

    var tx_buf: [1452]u8 = undefined;
    var rx_buf: [2048]u8 = undefined;
    var pi = std.mem.zeroes(c.ngtcp2_pkt_info);
    const srv_addr = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port };

    const init_n = c.ngtcp2_conn_write_pkt(peer_a.conn, null, &pi, &tx_buf, tx_buf.len, start_ts);
    try std.testing.expect(init_n >= quic_min_initial_datagram_bytes);
    _ = try cli_a.sendBatch(io, &.{.{ .peer = srv_addr, .data = tx_buf[0..@intCast(init_n)] }});
    const first_reply = try cli_a.receiveListener(io, &rx_buf, .{ .duration = .{ .raw = .fromMilliseconds(1000), .clock = .awake } });
    try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_read_pkt(peer_a.conn, &cli_path, &pi, &rx_buf, first_reply.len, quicTimestamp(io)));

    // 12 rotating source ports blast valid QUIC v1 Initials while Peer A is mid-handshake.
    // Because the table is full, each receives a stateless Retry instead of evicting Peer A.
    for (0..12) |_| {
        var flood_sock = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
        defer flood_sock.close(io);
        try sendStalledClientInitial(io, &flood_sock, port);
        const retry_pkt = try flood_sock.receiveListener(io, &rx_buf, .{ .duration = .{ .raw = .fromMilliseconds(500), .clock = .awake } });
        // QUIC v1 Retry long header: fixed bit + long header + packet type 3 (0xF0..0xFF).
        try std.testing.expect(retry_pkt.len > 16);
        try std.testing.expectEqual(@as(u8, 0xF0), rx_buf[0] & 0xF0);
    }

    // Peer A's handshake slot must remain intact and complete its HTTP/3 request cleanly.
    var req_submitted = false;
    const deadline_ns = quicTimestamp(io) + 2000 * std.time.ns_per_ms;
    while (!peer_a.resp_done) {
        const now_ns = quicTimestamp(io);
        try std.testing.expect(now_ns < deadline_ns);
        if (!peer_a.h3_bound and c.ngtcp2_conn_get_handshake_completed(peer_a.conn) != 0) {
            try bindH3ControlStreams(&peer_a);
        }
        if (peer_a.h3_bound and !req_submitted) {
            var sid: i64 = -1;
            try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_open_bidi_stream(peer_a.conn, &sid, null));
            const nvs = [_]c.nghttp3_nv{
                makeH3Nv(":method", "GET"),
                makeH3Nv(":scheme", "https"),
                makeH3Nv(":authority", "localhost"),
                makeH3Nv(":path", "/healthz"),
            };
            try std.testing.expectEqual(@as(c_int, 0), c.nghttp3_conn_submit_request(peer_a.h3, sid, &nvs, nvs.len, null, null));
            req_submitted = true;
        }
        try flushPeerToUdp(io, &peer_a, &cli_a, srv_addr, now_ns);
        if (peer_a.resp_done) break;
        const pkt = cli_a.receiveListener(io, &rx_buf, .{ .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake } }) catch |err| switch (err) {
            error.Timeout => continue,
            else => return err,
        };
        try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_read_pkt(peer_a.conn, &cli_path, &pi, &rx_buf, pkt.len, quicTimestamp(io)));
    }
    try std.testing.expectEqualStrings("200", peer_a.resp_status[0..peer_a.resp_status_len]);
    try std.testing.expectEqualStrings("ok-h3", peer_a.resp_body[0..peer_a.resp_body_len]);
    var close_reason: c.ngtcp2_ccerr = undefined;
    c.ngtcp2_ccerr_default(&close_reason);
    const close_len = c.ngtcp2_conn_write_connection_close(peer_a.conn, null, null, &tx_buf, tx_buf.len, &close_reason, quicTimestamp(io));
    if (close_len > 0) _ = cli_a.sendBatch(io, &.{.{ .peer = srv_addr, .data = tx_buf[0..@intCast(close_len)] }}) catch {};
    try server_task.await(io);
}

fn completeIdleHandshakePeer(
    io: std.Io,
    cli_sock: *const @import("core_io").os_driver.UdpSocket,
    h3_ctx: H3ClientContext,
    port: u16,
) !void {
    const core_io = @import("core_io");
    var peer = PeerCtx{ .io = io, .is_server = false };
    peer.ssl = c.SSL_new(@ptrCast(@alignCast(h3_ctx.rawCtx()))) orelse return error.SslInitFailed;
    defer c.SSL_free(peer.ssl);
    const h3_alpn = "\x02h3";
    if (c.SSL_set_alpn_protos(peer.ssl, h3_alpn.ptr, h3_alpn.len) != 0) return error.SslInitFailed;
    c.SSL_set_connect_state(peer.ssl);
    peer.conn_ref = .{ .get_conn = getConnRef, .user_data = &peer };
    _ = c.SSL_set_app_data(peer.ssl, &peer.conn_ref);

    var dcid = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
    var scid = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
    io.random(dcid.data[0..8]);
    io.random(scid.data[0..8]);

    var cli_sa = peerSockaddrIn(cli_sock.bound_addr);
    var srv_sa = peerSockaddrIn(.{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port });
    var cli_path = c.ngtcp2_path{
        .local = .{ .addr = @ptrCast(&cli_sa), .addrlen = @sizeOf(c.sockaddr_in) },
        .remote = .{ .addr = @ptrCast(&srv_sa), .addrlen = @sizeOf(c.sockaddr_in) },
        .user_data = null,
    };

    var cli_cbs = std.mem.zeroes(c.ngtcp2_callbacks);
    cli_cbs.client_initial = c.ngtcp2_crypto_client_initial_cb;
    cli_cbs.recv_crypto_data = c.ngtcp2_crypto_recv_crypto_data_cb;
    cli_cbs.recv_retry = c.ngtcp2_crypto_recv_retry_cb;
    cli_cbs.encrypt = c.ngtcp2_crypto_encrypt_cb;
    cli_cbs.decrypt = c.ngtcp2_crypto_decrypt_cb;
    cli_cbs.hp_mask = c.ngtcp2_crypto_hp_mask_cb;
    cli_cbs.rand = randCb;
    cli_cbs.get_new_connection_id = getNewCidCb;
    cli_cbs.update_key = c.ngtcp2_crypto_update_key_cb;
    cli_cbs.delete_crypto_aead_ctx = c.ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    cli_cbs.delete_crypto_cipher_ctx = c.ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    cli_cbs.get_path_challenge_data = c.ngtcp2_crypto_get_path_challenge_data_cb;

    var settings = std.mem.zeroes(c.ngtcp2_settings);
    c.ngtcp2_settings_default(&settings);
    settings.initial_ts = quicTimestamp(io);
    var tparams = std.mem.zeroes(c.ngtcp2_transport_params);
    c.ngtcp2_transport_params_default(&tparams);
    tparams.initial_max_data = 1024 * 1024;
    tparams.initial_max_stream_data_bidi_local = 256 * 1024;
    tparams.initial_max_stream_data_bidi_remote = 256 * 1024;
    tparams.initial_max_stream_data_uni = 64 * 1024;
    tparams.initial_max_streams_bidi = 4;
    tparams.initial_max_streams_uni = 10;
    tparams.active_connection_id_limit = 4;
    tparams.max_idle_timeout = 30 * c.NGTCP2_SECONDS;

    try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_client_new(
        &peer.conn,
        &dcid,
        &scid,
        &cli_path,
        c.NGTCP2_PROTO_VER_V1,
        &cli_cbs,
        &settings,
        &tparams,
        null,
        &peer,
    ));
    defer c.ngtcp2_conn_del(peer.conn);
    c.ngtcp2_conn_set_tls_native_handle(peer.conn, peer.ssl);

    var rx_buf: [2048]u8 = undefined;
    var pi = std.mem.zeroes(c.ngtcp2_pkt_info);
    const srv_addr = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port };
    const hs_deadline_ns = quicTimestamp(io) + 2000 * std.time.ns_per_ms;
    while (c.ngtcp2_conn_get_handshake_completed(peer.conn) == 0) {
        const now_ns = quicTimestamp(io);
        try std.testing.expect(now_ns < hs_deadline_ns);
        try flushPeerToUdp(io, &peer, cli_sock, srv_addr, now_ns);
        const pkt = cli_sock.receiveListener(io, &rx_buf, .{ .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake } }) catch |err| switch (err) {
            error.Timeout => continue,
            else => return err,
        };
        try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_read_pkt(peer.conn, &cli_path, &pi, &rx_buf, pkt.len, quicTimestamp(io)));
    }
    try flushPeerToUdp(io, &peer, cli_sock, srv_addr, quicTimestamp(io));
}

test "serveH3WithSource prevents idle handshake-completed peers from locking out new clients" {
    if (!build_options.enable_quic) return;
    const core_io = @import("core_io");
    const io = std.testing.io;

    const srv_ctx = try initH3ServerContext();
    defer deinitH3ServerContext(srv_ctx);
    const self_signed = try generateSelfSignedP256();
    defer c.X509_free(self_signed.cert);
    defer c.EVP_PKEY_free(self_signed.pkey);
    const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(srv_ctx));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(ssl_ctx, self_signed.cert));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_PrivateKey(ssl_ctx, self_signed.pkey));

    var srv_sock = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer srv_sock.close(io);
    const port = srv_sock.bound_addr.port;

    var server_task = try io.concurrent(serveH3WithSource, .{
        io,
        &srv_sock,
        H3ContextSource{ .fixed = srv_ctx },
        H3Handler.health,
        @as(?*anyopaque, null),
        H3ServerOptions{
            .max_exchanges = 2,
            .max_peers = 2,
            .exchange_timeout_ns = 3000 * std.time.ns_per_ms,
            .post_handshake_idle_timeout_ns = 250 * std.time.ns_per_ms,
        },
    });
    defer server_task.cancel(io) catch {};

    const h3_ctx = try initH3ClientContext(.{ .verify_peer = false, .insecure_skip_verify = true });
    defer h3_ctx.deinit();

    // Part 1: Peer A completes a handshake and sits idle, then tries to open a
    // second connection from the same UDP socket with a distinct DCID. The
    // per-socket active-slot cap must reject it so slot 2 stays open for Peer B.
    var cli_a = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer cli_a.close(io);
    try completeIdleHandshakePeer(io, &cli_a, h3_ctx, port);
    try sendStalledClientInitial(io, &cli_a, port);

    const resp_1 = try h3GetWithOptions(io, port, "/healthz", .{
        .verify_peer = false,
        .insecure_skip_verify = true,
        .timeout_ms = 2000,
    });
    try std.testing.expectEqualStrings("200", resp_1.status[0..resp_1.status_len]);
    try std.testing.expectEqualStrings("ok-h3", resp_1.body[0..resp_1.body_len]);

    // Part 2: A second distinct idle handshake-completed socket fills max_peers = 2.
    // Once post_handshake_idle_timeout_ns elapses without an HTTP/3 request, a
    // Retry-validated healthy client must evict the oldest idle slot well before
    // exchange_timeout_ns (3000 ms).
    var cli_b = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer cli_b.close(io);
    try completeIdleHandshakePeer(io, &cli_b, h3_ctx, port);
    const idle_filled_ns = quicTimestamp(io);
    try io.sleep(.fromMilliseconds(300), .awake);

    const resp_2 = try h3GetWithOptions(io, port, "/healthz", .{
        .verify_peer = false,
        .insecure_skip_verify = true,
        .timeout_ms = 2000,
    });
    try std.testing.expectEqualStrings("200", resp_2.status[0..resp_2.status_len]);
    try std.testing.expectEqualStrings("ok-h3", resp_2.body[0..resp_2.body_len]);
    const elapsed_ms = (quicTimestamp(io) - idle_filled_ns) / std.time.ns_per_ms;
    try std.testing.expect(elapsed_ms < 2000);
    // Cancel the server task because the remaining idle handshake-completed peer
    // (cli_b) still holds its slot until its 3000 ms exchange deadline.
    server_task.cancel(io) catch {};
}

test "serveH3WithSource sends stateless CONNECTION_CLOSE INVALID_TOKEN on invalid Retry token" {
    if (!build_options.enable_quic) return;
    const core_io = @import("core_io");
    const io = std.testing.io;

    const srv_ctx = try initH3ServerContext();
    defer deinitH3ServerContext(srv_ctx);
    const self_signed = try generateSelfSignedP256();
    defer c.X509_free(self_signed.cert);
    defer c.EVP_PKEY_free(self_signed.pkey);
    const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(srv_ctx));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(ssl_ctx, self_signed.cert));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_PrivateKey(ssl_ctx, self_signed.pkey));

    var srv_sock = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer srv_sock.close(io);
    const port = srv_sock.bound_addr.port;

    var server_task = try io.concurrent(serveH3WithSource, .{
        io,
        &srv_sock,
        H3ContextSource{ .fixed = srv_ctx },
        H3Handler.health,
        @as(?*anyopaque, null),
        H3ServerOptions{
            .max_exchanges = 1,
            .max_peers = 2,
            .exchange_timeout_ns = 2000 * std.time.ns_per_ms,
        },
    });
    defer server_task.cancel(io) catch {};

    const h3_ctx = try initH3ClientContext(.{ .verify_peer = false, .insecure_skip_verify = true });
    defer h3_ctx.deinit();

    var cli_sock = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer cli_sock.close(io);

    var cli = PeerCtx{ .io = io, .is_server = false };
    cli.ssl = c.SSL_new(@ptrCast(@alignCast(h3_ctx.rawCtx()))) orelse return error.SslInitFailed;
    defer c.SSL_free(cli.ssl);
    const h3_alpn = "\x02h3";
    if (c.SSL_set_alpn_protos(cli.ssl, h3_alpn.ptr, h3_alpn.len) != 0) return error.SslInitFailed;
    c.SSL_set_connect_state(cli.ssl);
    cli.conn_ref = .{ .get_conn = getConnRef, .user_data = &cli };
    _ = c.SSL_set_app_data(cli.ssl, &cli.conn_ref);

    var odcid = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
    var dcid = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
    var scid = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
    io.random(odcid.data[0..8]);
    io.random(dcid.data[0..8]);
    io.random(scid.data[0..8]);

    var cli_sa = peerSockaddrIn(cli_sock.bound_addr);
    var srv_sa = peerSockaddrIn(.{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port });
    var cli_path = c.ngtcp2_path{
        .local = .{ .addr = @ptrCast(&cli_sa), .addrlen = @sizeOf(c.sockaddr_in) },
        .remote = .{ .addr = @ptrCast(&srv_sa), .addrlen = @sizeOf(c.sockaddr_in) },
        .user_data = null,
    };

    const wrong_secret: [32]u8 = @splat(0x42);
    const ts = quicTimestamp(io);
    var token_buf: [c.NGTCP2_CRYPTO_MAX_RETRY_TOKENLEN2]u8 = undefined;
    const token_len = c.ngtcp2_crypto_generate_retry_token2(
        &token_buf,
        &wrong_secret,
        wrong_secret.len,
        c.NGTCP2_PROTO_VER_V1,
        @ptrCast(&cli_sa),
        @sizeOf(c.sockaddr_in),
        &dcid,
        &odcid,
        ts,
    );
    try std.testing.expect(token_len > 0);

    var cli_cbs = std.mem.zeroes(c.ngtcp2_callbacks);
    cli_cbs.client_initial = c.ngtcp2_crypto_client_initial_cb;
    cli_cbs.recv_crypto_data = c.ngtcp2_crypto_recv_crypto_data_cb;
    cli_cbs.recv_retry = c.ngtcp2_crypto_recv_retry_cb;
    cli_cbs.encrypt = c.ngtcp2_crypto_encrypt_cb;
    cli_cbs.decrypt = c.ngtcp2_crypto_decrypt_cb;
    cli_cbs.hp_mask = c.ngtcp2_crypto_hp_mask_cb;
    cli_cbs.rand = randCb;
    cli_cbs.get_new_connection_id = getNewCidCb;
    cli_cbs.update_key = c.ngtcp2_crypto_update_key_cb;
    cli_cbs.delete_crypto_aead_ctx = c.ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    cli_cbs.delete_crypto_cipher_ctx = c.ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    cli_cbs.get_path_challenge_data = c.ngtcp2_crypto_get_path_challenge_data_cb;

    var settings = std.mem.zeroes(c.ngtcp2_settings);
    c.ngtcp2_settings_default(&settings);
    settings.initial_ts = ts;
    settings.token = &token_buf;
    settings.tokenlen = @intCast(token_len);

    var tparams = std.mem.zeroes(c.ngtcp2_transport_params);
    c.ngtcp2_transport_params_default(&tparams);
    tparams.initial_max_data = 1024 * 1024;
    tparams.initial_max_stream_data_bidi_local = 256 * 1024;
    tparams.initial_max_stream_data_bidi_remote = 256 * 1024;
    tparams.initial_max_stream_data_uni = 64 * 1024;
    tparams.initial_max_streams_bidi = 4;
    tparams.initial_max_streams_uni = 10;
    tparams.active_connection_id_limit = 4;
    tparams.max_idle_timeout = 30 * c.NGTCP2_SECONDS;

    if (c.ngtcp2_conn_client_new(
        &cli.conn,
        &dcid,
        &scid,
        &cli_path,
        c.NGTCP2_PROTO_VER_V1,
        &cli_cbs,
        &settings,
        &tparams,
        null,
        &cli,
    ) != 0) return error.QuicClientInitFailed;
    defer c.ngtcp2_conn_del(cli.conn);
    c.ngtcp2_conn_set_tls_native_handle(cli.conn, cli.ssl);

    var tx_buf: [1452]u8 = undefined;
    var rx_buf: [2048]u8 = undefined;
    var pi = std.mem.zeroes(c.ngtcp2_pkt_info);
    const srv_addr = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port };

    const init_n = c.ngtcp2_conn_write_pkt(cli.conn, null, &pi, &tx_buf, tx_buf.len, ts);
    try std.testing.expect(init_n >= quic_min_initial_datagram_bytes);
    _ = try cli_sock.sendBatch(io, &.{.{ .peer = srv_addr, .data = tx_buf[0..@intCast(init_n)] }});

    const close_pkt = try cli_sock.receiveListener(io, &rx_buf, .{ .duration = .{ .raw = .fromMilliseconds(500), .clock = .awake } });
    const rrc = c.ngtcp2_conn_read_pkt(cli.conn, &cli_path, &pi, &rx_buf, close_pkt.len, quicTimestamp(io));
    try std.testing.expectEqual(@as(c_int, c.NGTCP2_ERR_DRAINING), rrc);
    const ccerr = c.ngtcp2_conn_get_ccerr(cli.conn);
    try std.testing.expectEqual(@as(u64, c.NGTCP2_INVALID_TOKEN), ccerr.*.error_code);

    const resp = try h3GetWithOptions(io, port, "/healthz", .{
        .verify_peer = false,
        .insecure_skip_verify = true,
        .timeout_ms = 2000,
    });
    try std.testing.expectEqualStrings("200", resp.status[0..resp.status_len]);
    try std.testing.expectEqualStrings("ok-h3", resp.body[0..resp.body_len]);
    try server_task.await(io);
}

test "HTTP/3 rejects IPv6 sockets before IPv4-only Retry or peer admission" {
    if (!build_options.enable_quic) return error.SkipZigTest;
    const core_io = @import("core_io");
    const io = std.testing.io;
    const addr = core_io.Address.fromPeer(.{ .ip6 = std.Io.net.Ip6Address.loopback(0) });
    var sock = core_io.os_driver.UdpSocket.bind(io, addr) catch |err| switch (@as(anyerror, err)) {
        error.AddressUnavailable, error.AddressNotAvailable, error.NetworkUnreachable, error.AddressFamilyUnsupported => return error.SkipZigTest,
        else => return err,
    };
    defer sock.close(io);
    const ctx = try initH3ServerContext();
    defer deinitH3ServerContext(ctx);
    // A missing family guard must fail the assertion without waiting for a packet.
    const drain = std.atomic.Value(bool).init(true);
    try std.testing.expectError(error.AddressFamilyUnsupported, serveH3WithSource(io, &sock, .{ .fixed = ctx }, .health, null, .{ .draining = &drain }));
}
