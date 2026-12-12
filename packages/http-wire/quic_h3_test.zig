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

test "HTTP/3 response callbacks enforce the cumulative body limit" {
    if (!build_options.enable_quic) return error.SkipZigTest;
    var data: [257]u8 = undefined;
    for (&data, 0..) |*byte, i| byte.* = @truncate(i);
    for ([_]usize{ 255, 256, 257 }) |len| {
        for ([_]usize{ 0, 129, 255 }) |split| {
            var body: [256]u8 = undefined;
            var peer = PeerCtx{ .is_server = false, .resp_body = &body };
            if (split != 0) try std.testing.expectEqual(0, h3CliRecvData(null, 0, &data, split, &peer, null));
            const rc = h3CliRecvData(null, 0, data[split..].ptr, len - split, &peer, null);
            if (len > body.len) {
                try std.testing.expectEqual(c.NGHTTP3_ERR_CALLBACK_FAILURE, rc);
                try std.testing.expect(peer.resp_body_overflow);
                try std.testing.expectEqual(split, peer.resp_body_len);
            } else {
                try std.testing.expectEqual(0, rc);
                try std.testing.expectEqual(0, h3CliEndStream(null, 0, &peer, null));
                try std.testing.expect(peer.resp_done and !peer.resp_body_overflow);
                try std.testing.expectEqualSlices(u8, data[0..len], body[0..peer.resp_body_len]);
            }
        }
    }
}

test "HTTP/3 one-shot client rejects oversized responses and accepts caller storage" {
    if (!build_options.enable_quic) return error.SkipZigTest;
    const io = std.testing.io;
    const Fixture = struct {
        const payload: [257]u8 = @splat('x');

        fn dispatch(_: ?*anyopaque, _: []const u8, _: []const u8, status: *[8]u8, body: []u8) H3DispatchResult {
            @memcpy(status[0..3], "200");
            @memcpy(body[0..payload.len], &payload);
            return .{ .status_len = 3, .body_len = payload.len };
        }
    };
    const identity = try generateSelfSignedP256();
    defer c.X509_free(identity.cert);
    defer c.EVP_PKEY_free(identity.pkey);
    const options = H3ClientOptions{ .verify_peer = false, .insecure_skip_verify = true };
    for ([_]bool{ false, true }) |use_storage| {
        var sock = try @import("core_io").os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
        defer sock.close(io);
        var task = try io.concurrent(serveOneH3Routed, .{ io, &sock, identity.cert, identity.pkey, Fixture.dispatch, null });
        defer task.cancel(io) catch {};
        if (use_storage) {
            var storage: [257]u8 = undefined;
            const result = try client.h3GetInto(io, sock.bound_addr.port, "/", options, &storage);
            try std.testing.expectEqualStrings("200", result.status[0..result.status_len]);
            try std.testing.expectEqualSlices(u8, &Fixture.payload, result.body);
        } else {
            try std.testing.expectError(error.H3ResponseTooLarge, h3GetWithOptions(io, sock.bound_addr.port, "/", options));
        }
        try task.await(io);
    }
}

test "HTTP/3 body and status clients consume beyond the initial stream and connection windows" {
    if (!build_options.enable_quic) return error.SkipZigTest;
    const io = std.testing.io;
    const Fixture = struct {
        payload: []const u8,
        released: bool = false,

        fn release(ctx: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.released = true;
        }

        fn dispatch(ctx: ?*anyopaque, _: []const u8, _: []const u8, status: *[8]u8, _: []u8) H3DispatchResult {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            @memcpy(status[0..3], "503");
            return .{
                .status_len = 3,
                .body_len = 0,
                .external_body = .{ .bytes = self.payload, .ctx = self, .release = release },
            };
        }
    };
    const payload = try std.testing.allocator.alloc(u8, 1024 * 1024 + 1);
    defer std.testing.allocator.free(payload);
    for (payload, 0..) |*byte, i| byte.* = @truncate(i ^ (i >> 8));
    const storage = try std.testing.allocator.alloc(u8, payload.len);
    defer std.testing.allocator.free(storage);
    const identity = try generateSelfSignedP256();
    defer c.X509_free(identity.cert);
    defer c.EVP_PKEY_free(identity.pkey);
    const options = H3ClientOptions{ .verify_peer = false, .insecure_skip_verify = true };
    for ([_]struct { len: usize, status_only: bool = false }{
        .{ .len = 64 * 1024 },
        .{ .len = payload.len },
        .{ .len = payload.len, .status_only = true },
    }) |case| {
        var fixture = Fixture{ .payload = payload[0..case.len] };
        var sock = try @import("core_io").os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
        defer sock.close(io);
        var task = try io.concurrent(serveOneH3Routed, .{ io, &sock, identity.cert, identity.pkey, Fixture.dispatch, &fixture });
        defer task.cancel(io) catch {};
        if (case.status_only) {
            try std.testing.expectEqual(503, try client.h3GetStatus(io, sock.bound_addr.port, "/", options));
        } else {
            const response = try client.h3GetInto(io, sock.bound_addr.port, "/", options, storage[0..case.len]);
            try std.testing.expectEqualStrings("503", response.status[0..response.status_len]);
            try std.testing.expectEqualSlices(u8, fixture.payload, response.body);
        }
        try task.await(io);
        try std.testing.expect(fixture.released);
    }
}

test "HTTP/3 status client times out without a complete exchange" {
    if (!build_options.enable_quic) return error.SkipZigTest;
    const io = std.testing.io;
    var silent = try @import("core_io").os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer silent.close(io);
    try std.testing.expectError(error.Timeout, client.h3GetStatus(io, silent.bound_addr.port, "/", .{
        .verify_peer = false,
        .insecure_skip_verify = true,
        .timeout_ms = 30,
    }));
}

test "QUIC write outcomes retire only the matching HTTP/3 response" {
    if (!build_options.enable_quic) return;
    var peer = PeerCtx{ .request_stream = 4 };
    var settings: c.nghttp3_settings = undefined;
    c.nghttp3_settings_default(&settings);
    const callbacks = std.mem.zeroes(c.nghttp3_callbacks);
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp3_conn_server_new(&peer.h3, &callbacks, &settings, null, &peer));
    defer c.nghttp3_conn_del(peer.h3);

    try accountStreamWrite(&peer, 4, c.NGTCP2_ERR_STREAM_DATA_BLOCKED, -1);
    try accountStreamWrite(&peer, 0, c.NGTCP2_ERR_STREAM_NOT_FOUND, -1);
    try std.testing.expect(!peer.response_stream_closed);
    try accountStreamWrite(&peer, 4, c.NGTCP2_ERR_STREAM_SHUT_WR, -1);
    try std.testing.expect(peer.response_stream_closed);
    try std.testing.expectError(error.QuicWriteFailed, accountStreamWrite(&peer, -1, c.NGTCP2_ERR_CALLBACK_FAILURE, -1));
}

fn pumpQuic(src: *PeerCtx, dst: *PeerCtx, path_to_dst: *const c.ngtcp2_path, ts: u64) !void {
    var pkt_buf: [1452]u8 = undefined;
    var pi: c.ngtcp2_pkt_info = undefined;

    for (0..16) |_| {
        var stream_id: i64 = -1;
        var fin: c_int = 0;
        var vecs: [8]c.nghttp3_vec = undefined;
        var vcnt: isize = 0;

        if (src.h3_bound) {
            vcnt = c.nghttp3_conn_writev_stream(src.h3, &stream_id, &fin, &vecs, vecs.len);
            if (vcnt < 0) return error.H3WriteFailed;
        }

        var flags: u32 = c.NGTCP2_WRITE_STREAM_FLAG_NONE;
        if (fin != 0) flags |= c.NGTCP2_WRITE_STREAM_FLAG_FIN;

        var pdatalen: isize = -1;
        const n = if (stream_id >= 0)
            c.ngtcp2_conn_writev_stream(
                src.conn,
                null,
                &pi,
                &pkt_buf,
                pkt_buf.len,
                &pdatalen,
                flags,
                stream_id,
                @as([*c]const c.ngtcp2_vec, @ptrCast(&vecs)),
                @as(usize, @intCast(vcnt)),
                ts,
            )
        else
            c.ngtcp2_conn_write_pkt(src.conn, null, &pi, &pkt_buf, pkt_buf.len, ts);

        try accountStreamWrite(src, stream_id, n, pdatalen);
        if (n < 0) continue;
        if (n == 0) break;

        const rrc = c.ngtcp2_conn_read_pkt(dst.conn, path_to_dst, &pi, &pkt_buf, @as(usize, @intCast(n)), ts);
        if (rrc != 0) return error.QuicReadFailed;
    }
}

test "M8 full QUIC v1 client-server handshake + HTTP/3 GET /healthz -> 200 ok-h3" {
    if (!build_options.enable_quic) return;

    const id = try generateSelfSignedP256();
    defer c.EVP_PKEY_free(id.pkey);
    defer c.X509_free(id.cert);

    // 1. Configure AWS-LC QUIC server & client SSL_CTX with ALPN "h3".
    const srv_ctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(srv_ctx);
    try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_crypto_boringssl_configure_server_context(srv_ctx));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(srv_ctx, id.cert));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_PrivateKey(srv_ctx, id.pkey));
    c.SSL_CTX_set_alpn_select_cb(srv_ctx, alpnSelectH3, null);

    const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(cli_ctx);
    try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_crypto_boringssl_configure_client_context(cli_ctx));
    c.SSL_CTX_set_verify(cli_ctx, c.SSL_VERIFY_NONE, null);

    var srv_peer = PeerCtx{ .is_server = true };
    var response_body: [256]u8 = undefined;
    var cli_peer = PeerCtx{ .is_server = false, .resp_body = &response_body };

    srv_peer.ssl = c.SSL_new(srv_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(srv_peer.ssl);
    c.SSL_set_accept_state(srv_peer.ssl);

    cli_peer.ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(cli_peer.ssl);
    const h3_alpn = "\x02h3";
    try std.testing.expectEqual(@as(c_int, 0), c.SSL_set_alpn_protos(cli_peer.ssl, h3_alpn.ptr, h3_alpn.len));
    _ = c.SSL_set_tlsext_host_name(cli_peer.ssl, "localhost");
    c.SSL_set_connect_state(cli_peer.ssl);

    srv_peer.conn_ref = .{ .get_conn = getConnRef, .user_data = &srv_peer };
    cli_peer.conn_ref = .{ .get_conn = getConnRef, .user_data = &cli_peer };
    _ = c.SSL_set_app_data(srv_peer.ssl, &srv_peer.conn_ref);
    _ = c.SSL_set_app_data(cli_peer.ssl, &cli_peer.conn_ref);

    // 2. Network paths & CIDs.
    var cli_sa = std.mem.zeroes(c.sockaddr_in);
    cli_sa.sin_family = c.AF_INET;
    cli_sa.sin_port = std.mem.nativeToBig(u16, 40000);
    cli_sa.sin_addr.s_addr = @bitCast([4]u8{ 127, 0, 0, 1 });

    var srv_sa = std.mem.zeroes(c.sockaddr_in);
    srv_sa.sin_family = c.AF_INET;
    srv_sa.sin_port = std.mem.nativeToBig(u16, 443);
    srv_sa.sin_addr.s_addr = @bitCast([4]u8{ 127, 0, 0, 1 });

    const cli_path = c.ngtcp2_path{
        .local = .{ .addr = @ptrCast(&cli_sa), .addrlen = @sizeOf(c.sockaddr_in) },
        .remote = .{ .addr = @ptrCast(&srv_sa), .addrlen = @sizeOf(c.sockaddr_in) },
        .user_data = null,
    };
    const srv_path = c.ngtcp2_path{
        .local = .{ .addr = @ptrCast(&srv_sa), .addrlen = @sizeOf(c.sockaddr_in) },
        .remote = .{ .addr = @ptrCast(&cli_sa), .addrlen = @sizeOf(c.sockaddr_in) },
        .user_data = null,
    };

    var orig_dcid = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
    @memcpy(orig_dcid.data[0..8], "SLUICE01");
    var cli_scid = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
    @memcpy(cli_scid.data[0..8], "CLIENT01");
    var srv_scid = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
    @memcpy(srv_scid.data[0..8], "SERVER01");

    var cli_cbs = std.mem.zeroes(c.ngtcp2_callbacks);
    cli_cbs.client_initial = c.ngtcp2_crypto_client_initial_cb;
    cli_cbs.recv_crypto_data = c.ngtcp2_crypto_recv_crypto_data_cb;
    cli_cbs.recv_retry = c.ngtcp2_crypto_recv_retry_cb;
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
    srv_cbs.acked_stream_data_offset = quicAckedStreamDataOffset;

    var settings = std.mem.zeroes(c.ngtcp2_settings);
    c.ngtcp2_settings_default(&settings);
    settings.initial_ts = 1_000_000;

    var cli_tparams = std.mem.zeroes(c.ngtcp2_transport_params);
    c.ngtcp2_transport_params_default(&cli_tparams);
    cli_tparams.initial_max_streams_bidi = 100;
    cli_tparams.initial_max_streams_uni = 10;
    cli_tparams.initial_max_data = 1024 * 1024;
    cli_tparams.initial_max_stream_data_bidi_local = 256 * 1024;
    cli_tparams.initial_max_stream_data_bidi_remote = 256 * 1024;
    cli_tparams.initial_max_stream_data_uni = 64 * 1024;
    cli_tparams.active_connection_id_limit = 4;
    cli_tparams.max_idle_timeout = 30 * c.NGTCP2_SECONDS;

    var srv_tparams = cli_tparams;
    srv_tparams.original_dcid = orig_dcid;
    srv_tparams.original_dcid_present = 1;

    try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_client_new(
        &cli_peer.conn,
        &orig_dcid,
        &cli_scid,
        &cli_path,
        c.NGTCP2_PROTO_VER_V1,
        &cli_cbs,
        &settings,
        &cli_tparams,
        null,
        &cli_peer,
    ));
    defer c.ngtcp2_conn_del(cli_peer.conn);
    c.ngtcp2_conn_set_tls_native_handle(cli_peer.conn, cli_peer.ssl);

    try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_server_new(
        &srv_peer.conn,
        &cli_scid,
        &srv_scid,
        &srv_path,
        c.NGTCP2_PROTO_VER_V1,
        &srv_cbs,
        &settings,
        &srv_tparams,
        null,
        &srv_peer,
    ));
    defer c.ngtcp2_conn_del(srv_peer.conn);
    c.ngtcp2_conn_set_tls_native_handle(srv_peer.conn, srv_peer.ssl);

    // 3. Create nghttp3 server & client sessions.
    var h3_settings: c.nghttp3_settings = undefined;
    c.nghttp3_settings_default(&h3_settings);

    var h3_srv_cbs = std.mem.zeroes(c.nghttp3_callbacks);
    h3_srv_cbs.recv_header = h3SrvRecvHeader;
    h3_srv_cbs.end_stream = h3SrvEndStream;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp3_conn_server_new(&srv_peer.h3, &h3_srv_cbs, &h3_settings, null, &srv_peer));
    defer c.nghttp3_conn_del(srv_peer.h3);

    var h3_cli_cbs = std.mem.zeroes(c.nghttp3_callbacks);
    h3_cli_cbs.recv_header = h3CliRecvHeader;
    h3_cli_cbs.recv_data = h3CliRecvData;
    h3_cli_cbs.end_stream = h3CliEndStream;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp3_conn_client_new(&cli_peer.h3, &h3_cli_cbs, &h3_settings, null, &cli_peer));
    defer c.nghttp3_conn_del(cli_peer.h3);

    // 4. Complete full QUIC v1 TLS 1.3 handshake!
    var ts: u64 = 1_000_000;
    for (0..12) |_| {
        ts += 1_000_000;
        try pumpQuic(&cli_peer, &srv_peer, &srv_path, ts);
        try pumpQuic(&srv_peer, &cli_peer, &cli_path, ts);
        if (c.ngtcp2_conn_get_handshake_completed(cli_peer.conn) != 0 and
            c.ngtcp2_conn_get_handshake_completed(srv_peer.conn) != 0)
        {
            break;
        }
    }
    try std.testing.expect(c.ngtcp2_conn_get_handshake_completed(cli_peer.conn) != 0);
    try std.testing.expect(c.ngtcp2_conn_get_handshake_completed(srv_peer.conn) != 0);

    // 5. Bind HTTP/3 control + QPACK uni streams on both sides and submit GET /healthz!
    try bindH3ControlStreams(&cli_peer);
    try bindH3ControlStreams(&srv_peer);

    var req_stream_id: i64 = 0;
    try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_open_bidi_stream(cli_peer.conn, &req_stream_id, null));
    var req_hdrs = [_]c.nghttp3_nv{
        makeH3Nv(":method", "GET"),
        makeH3Nv(":scheme", "https"),
        makeH3Nv(":authority", "localhost"),
        makeH3Nv(":path", "/healthz"),
    };
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp3_conn_submit_request(cli_peer.h3, req_stream_id, &req_hdrs, req_hdrs.len, null, null));

    for (0..12) |_| {
        ts += 1_000_000;
        try pumpQuic(&cli_peer, &srv_peer, &srv_path, ts);
        try pumpQuic(&srv_peer, &cli_peer, &cli_path, ts);
        if (cli_peer.resp_done) break;
    }

    try std.testing.expect(cli_peer.resp_done);
    try std.testing.expectEqualStrings("/healthz", srv_peer.req_path[0..srv_peer.req_path_len]);
    try std.testing.expectEqualStrings("200", cli_peer.resp_status[0..cli_peer.resp_status_len]);
    try std.testing.expectEqualStrings("ok-h3", cli_peer.resp_body[0..cli_peer.resp_body_len]);
}

fn pumpQuicOverUdp(
    io: std.Io,
    src: *PeerCtx,
    src_sock: *const @import("core_io").os_driver.UdpSocket,
    dst: *PeerCtx,
    dst_sock: *const @import("core_io").os_driver.UdpSocket,
    path_to_dst: *const c.ngtcp2_path,
    ts: u64,
) !void {
    const core_io = @import("core_io");
    var pkt_buf: [1452]u8 = undefined;
    var rx_buf: [1500]u8 = undefined;
    var pi: c.ngtcp2_pkt_info = undefined;

    for (0..16) |_| {
        var stream_id: i64 = -1;
        var fin: c_int = 0;
        var vecs: [8]c.nghttp3_vec = undefined;
        var vcnt: isize = 0;

        if (src.h3_bound) {
            vcnt = c.nghttp3_conn_writev_stream(src.h3, &stream_id, &fin, &vecs, vecs.len);
            if (vcnt < 0) return error.H3WriteFailed;
        }

        var flags: u32 = c.NGTCP2_WRITE_STREAM_FLAG_NONE;
        if (fin != 0) flags |= c.NGTCP2_WRITE_STREAM_FLAG_FIN;

        var pdatalen: isize = -1;
        const n = if (stream_id >= 0)
            c.ngtcp2_conn_writev_stream(
                src.conn,
                null,
                &pi,
                &pkt_buf,
                pkt_buf.len,
                &pdatalen,
                flags,
                stream_id,
                @as([*c]const c.ngtcp2_vec, @ptrCast(&vecs)),
                @as(usize, @intCast(vcnt)),
                ts,
            )
        else
            c.ngtcp2_conn_write_pkt(src.conn, null, &pi, &pkt_buf, pkt_buf.len, ts);

        try accountStreamWrite(src, stream_id, n, pdatalen);
        if (n < 0) continue;
        if (n == 0) break;

        // Transmit real encrypted QUIC UDP datagram across kernel loopback!
        const dg = [_]core_io.Datagram{.{ .peer = dst_sock.bound_addr, .data = pkt_buf[0..@intCast(n)] }};
        _ = try src_sock.sendBatch(io, &dg);
        const recvd = try dst_sock.receiveOne(io, &rx_buf);

        const rrc = c.ngtcp2_conn_read_pkt(dst.conn, path_to_dst, &pi, &rx_buf, recvd.len, ts);
        if (rrc != 0) return error.QuicReadFailed;
    }
}

test "M11 live kernel UDP loopback: QUIC v1 handshake + HTTP/3 GET /healthz -> 200 ok-h3" {
    const builtin = @import("builtin");
    const core_io = @import("core_io");
    if (!build_options.enable_quic or builtin.os.tag == .windows) return;
    const io = std.testing.io;

    var cli_sock = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer cli_sock.close(io);
    var srv_sock = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer srv_sock.close(io);

    const id = try generateSelfSignedP256();
    defer c.EVP_PKEY_free(id.pkey);
    defer c.X509_free(id.cert);

    const srv_ctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(srv_ctx);
    try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_crypto_boringssl_configure_server_context(srv_ctx));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(srv_ctx, id.cert));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_PrivateKey(srv_ctx, id.pkey));
    c.SSL_CTX_set_alpn_select_cb(srv_ctx, alpnSelectH3, null);

    const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(cli_ctx);
    try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_crypto_boringssl_configure_client_context(cli_ctx));
    c.SSL_CTX_set_verify(cli_ctx, c.SSL_VERIFY_NONE, null);

    var srv_peer = PeerCtx{ .is_server = true };
    var response_body: [256]u8 = undefined;
    var cli_peer = PeerCtx{ .is_server = false, .resp_body = &response_body };

    srv_peer.ssl = c.SSL_new(srv_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(srv_peer.ssl);
    c.SSL_set_accept_state(srv_peer.ssl);

    cli_peer.ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(cli_peer.ssl);
    const h3_alpn = "\x02h3";
    try std.testing.expectEqual(@as(c_int, 0), c.SSL_set_alpn_protos(cli_peer.ssl, h3_alpn.ptr, h3_alpn.len));
    _ = c.SSL_set_tlsext_host_name(cli_peer.ssl, "localhost");
    c.SSL_set_connect_state(cli_peer.ssl);

    srv_peer.conn_ref = .{ .get_conn = getConnRef, .user_data = &srv_peer };
    cli_peer.conn_ref = .{ .get_conn = getConnRef, .user_data = &cli_peer };
    _ = c.SSL_set_app_data(srv_peer.ssl, &srv_peer.conn_ref);
    _ = c.SSL_set_app_data(cli_peer.ssl, &cli_peer.conn_ref);

    var cli_sa = std.mem.zeroes(c.sockaddr_in);
    cli_sa.sin_family = c.AF_INET;
    cli_sa.sin_port = std.mem.nativeToBig(u16, cli_sock.bound_addr.port);
    cli_sa.sin_addr.s_addr = @bitCast(cli_sock.bound_addr.ip_v4);

    var srv_sa = std.mem.zeroes(c.sockaddr_in);
    srv_sa.sin_family = c.AF_INET;
    srv_sa.sin_port = std.mem.nativeToBig(u16, srv_sock.bound_addr.port);
    srv_sa.sin_addr.s_addr = @bitCast(srv_sock.bound_addr.ip_v4);

    const cli_path = c.ngtcp2_path{
        .local = .{ .addr = @ptrCast(&cli_sa), .addrlen = @sizeOf(c.sockaddr_in) },
        .remote = .{ .addr = @ptrCast(&srv_sa), .addrlen = @sizeOf(c.sockaddr_in) },
        .user_data = null,
    };
    const srv_path = c.ngtcp2_path{
        .local = .{ .addr = @ptrCast(&srv_sa), .addrlen = @sizeOf(c.sockaddr_in) },
        .remote = .{ .addr = @ptrCast(&cli_sa), .addrlen = @sizeOf(c.sockaddr_in) },
        .user_data = null,
    };

    var orig_dcid = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
    @memcpy(orig_dcid.data[0..8], "UDPLOOP1");
    var cli_scid = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
    @memcpy(cli_scid.data[0..8], "UDPCLI01");
    var srv_scid = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
    @memcpy(srv_scid.data[0..8], "UDPSRV01");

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
    srv_cbs.acked_stream_data_offset = quicAckedStreamDataOffset;

    var settings = std.mem.zeroes(c.ngtcp2_settings);
    c.ngtcp2_settings_default(&settings);
    settings.initial_ts = 1_000_000;

    var cli_tparams = std.mem.zeroes(c.ngtcp2_transport_params);
    c.ngtcp2_transport_params_default(&cli_tparams);
    cli_tparams.initial_max_streams_bidi = 100;
    cli_tparams.initial_max_streams_uni = 10;
    cli_tparams.initial_max_data = 1024 * 1024;
    cli_tparams.initial_max_stream_data_bidi_local = 256 * 1024;
    cli_tparams.initial_max_stream_data_bidi_remote = 256 * 1024;
    cli_tparams.initial_max_stream_data_uni = 64 * 1024;
    cli_tparams.active_connection_id_limit = 4;
    cli_tparams.max_idle_timeout = 30 * c.NGTCP2_SECONDS;

    var srv_tparams = cli_tparams;
    srv_tparams.original_dcid = orig_dcid;
    srv_tparams.original_dcid_present = 1;

    try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_client_new(
        &cli_peer.conn,
        &orig_dcid,
        &cli_scid,
        &cli_path,
        c.NGTCP2_PROTO_VER_V1,
        &cli_cbs,
        &settings,
        &cli_tparams,
        null,
        &cli_peer,
    ));
    defer c.ngtcp2_conn_del(cli_peer.conn);
    c.ngtcp2_conn_set_tls_native_handle(cli_peer.conn, cli_peer.ssl);

    try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_server_new(
        &srv_peer.conn,
        &cli_scid,
        &srv_scid,
        &srv_path,
        c.NGTCP2_PROTO_VER_V1,
        &srv_cbs,
        &settings,
        &srv_tparams,
        null,
        &srv_peer,
    ));
    defer c.ngtcp2_conn_del(srv_peer.conn);
    c.ngtcp2_conn_set_tls_native_handle(srv_peer.conn, srv_peer.ssl);

    var h3_settings: c.nghttp3_settings = undefined;
    c.nghttp3_settings_default(&h3_settings);

    var h3_srv_cbs = std.mem.zeroes(c.nghttp3_callbacks);
    h3_srv_cbs.recv_header = h3SrvRecvHeader;
    h3_srv_cbs.end_stream = h3SrvEndStream;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp3_conn_server_new(&srv_peer.h3, &h3_srv_cbs, &h3_settings, null, &srv_peer));
    defer c.nghttp3_conn_del(srv_peer.h3);

    var h3_cli_cbs = std.mem.zeroes(c.nghttp3_callbacks);
    h3_cli_cbs.recv_header = h3CliRecvHeader;
    h3_cli_cbs.recv_data = h3CliRecvData;
    h3_cli_cbs.end_stream = h3CliEndStream;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp3_conn_client_new(&cli_peer.h3, &h3_cli_cbs, &h3_settings, null, &cli_peer));
    defer c.nghttp3_conn_del(cli_peer.h3);

    var ts: u64 = 1_000_000;
    for (0..12) |_| {
        ts += 1_000_000;
        try pumpQuicOverUdp(io, &cli_peer, &cli_sock, &srv_peer, &srv_sock, &srv_path, ts);
        try pumpQuicOverUdp(io, &srv_peer, &srv_sock, &cli_peer, &cli_sock, &cli_path, ts);
        if (c.ngtcp2_conn_get_handshake_completed(cli_peer.conn) != 0 and
            c.ngtcp2_conn_get_handshake_completed(srv_peer.conn) != 0)
        {
            break;
        }
    }
    try std.testing.expect(c.ngtcp2_conn_get_handshake_completed(cli_peer.conn) != 0);
    try std.testing.expect(c.ngtcp2_conn_get_handshake_completed(srv_peer.conn) != 0);

    try bindH3ControlStreams(&cli_peer);
    try bindH3ControlStreams(&srv_peer);

    var req_stream_id: i64 = 0;
    try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_open_bidi_stream(cli_peer.conn, &req_stream_id, null));
    var req_hdrs = [_]c.nghttp3_nv{
        makeH3Nv(":method", "GET"),
        makeH3Nv(":scheme", "https"),
        makeH3Nv(":authority", "localhost"),
        makeH3Nv(":path", "/healthz"),
    };
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp3_conn_submit_request(cli_peer.h3, req_stream_id, &req_hdrs, req_hdrs.len, null, null));

    for (0..12) |_| {
        ts += 1_000_000;
        try pumpQuicOverUdp(io, &cli_peer, &cli_sock, &srv_peer, &srv_sock, &srv_path, ts);
        try pumpQuicOverUdp(io, &srv_peer, &srv_sock, &cli_peer, &cli_sock, &cli_path, ts);
        if (cli_peer.resp_done) break;
    }

    try std.testing.expect(cli_peer.resp_done);
    try std.testing.expectEqualStrings("200", cli_peer.resp_status[0..cli_peer.resp_status_len]);
    try std.testing.expectEqualStrings("ok-h3", cli_peer.resp_body[0..cli_peer.resp_body_len]);
}

test "an HTTP/3 listener waiting for an Initial skips per-datagram receive errors and returns cancelation" {
    if (!build_options.enable_quic) return;
    // Two per-datagram errors, a short datagram that is not an Initial, then cancelation.
    const Script = struct {
        receives: usize = 0,

        fn operate(userdata: ?*anyopaque, operation: std.Io.Operation) std.Io.Cancelable!std.Io.Operation.Result {
            const self: *@This() = @ptrCast(@alignCast(userdata.?));
            const op = operation.net_receive;
            self.receives += 1;
            switch (self.receives) {
                1 => return .{ .net_receive = .{ error.PortUnreachable, 0 } },
                2 => return .{ .net_receive = .{ error.MessageOversize, 0 } },
                3 => {
                    const datagram: [32]u8 = @splat(0x40);
                    @memcpy(op.data_buffer[0..datagram.len], &datagram);
                    op.message_buffer[0].from = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 40000 } };
                    op.message_buffer[0].data = op.data_buffer[0..datagram.len];
                    op.message_buffer[0].flags = .{ .eor = false, .trunc = false, .ctrunc = false, .oob = false, .errqueue = false };
                    return .{ .net_receive = .{ null, 1 } };
                },
                else => return error.Canceled,
            }
        }
    };
    var script: Script = .{};
    var vtable = std.Io.failing.vtable.*;
    vtable.operate = Script.operate;
    const scripted_io: std.Io = .{ .userdata = &script, .vtable = &vtable };
    const sock: @import("core_io").os_driver.UdpSocket = .{
        .socket = .{ .handle = undefined, .address = .{ .ip4 = .loopback(4433) } },
        .bound_addr = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 4433 },
    };
    // The context is never used: no Initial arrives, so no TLS session is created.
    var never_used: u8 = 0;
    try std.testing.expectError(error.Canceled, serveOneH3WithSource(scripted_io, &sock, .{ .fixed = &never_used }, .health, null));
    try std.testing.expectEqual(@as(usize, 4), script.receives);
}

test "decodeCheckedQuicV1Cids and acceptCheckedQuicV1Initial reject oversized CIDs, version 0, and short Initial datagrams" {
    if (!build_options.enable_quic) return;

    // 1. Version 0 (Version Negotiation / 0x00000000) packets pass ngtcp2_pkt_decode_version_cid
    // even with CIDs > 20 bytes, directly exercising our dcidlen/scidlen upper-bound checks
    // and our version == NGTCP2_PROTO_VER_V1 check.
    var v0_bad_dcid: [64]u8 = @splat(0xAA);
    v0_bad_dcid[0] = 0xC0;
    v0_bad_dcid[1] = 0x00;
    v0_bad_dcid[2] = 0x00;
    v0_bad_dcid[3] = 0x00;
    v0_bad_dcid[4] = 0x00; // version 0
    v0_bad_dcid[5] = 21; // DCID len > 20
    v0_bad_dcid[6 + 21] = 8;
    try std.testing.expect(decodeCheckedQuicV1Cids(&v0_bad_dcid) == null);

    var v0_bad_scid: [64]u8 = @splat(0xBB);
    v0_bad_scid[0] = 0xC0;
    v0_bad_scid[1] = 0x00;
    v0_bad_scid[2] = 0x00;
    v0_bad_scid[3] = 0x00;
    v0_bad_scid[4] = 0x00; // version 0
    v0_bad_scid[5] = 8;
    v0_bad_scid[6 + 8] = 21; // SCID len > 20
    try std.testing.expect(decodeCheckedQuicV1Cids(&v0_bad_scid) == null);

    var v0_in_range: [32]u8 = @splat(0xCC);
    v0_in_range[0] = 0xC0;
    v0_in_range[1] = 0x00;
    v0_in_range[2] = 0x00;
    v0_in_range[3] = 0x00;
    v0_in_range[4] = 0x00; // version 0 with valid 8-byte CIDs -> reaches version != V1 check
    v0_in_range[5] = 8;
    v0_in_range[14] = 8;
    try std.testing.expect(decodeCheckedQuicV1Cids(&v0_in_range) == null);

    // 2. QUIC v1 packets with oversized CIDs or non-Initial types are rejected.
    var v1_bad_dcid = v0_bad_dcid;
    v1_bad_dcid[4] = 0x01;
    try std.testing.expect(decodeCheckedQuicV1Cids(&v1_bad_dcid) == null);

    var non_init: [32]u8 = @splat(0);
    non_init[0] = 0xE0; // Handshake
    non_init[4] = 0x01;
    non_init[5] = 8;
    non_init[14] = 8;
    try std.testing.expect(decodeCheckedQuicV1Cids(&non_init) == null);
    non_init[0] = 0x80; // Fixed bit clear
    try std.testing.expect(decodeCheckedQuicV1Cids(&non_init) == null);
    non_init[0] = 0xC0;
    non_init[5] = 4; // DCID < 8 bytes
    non_init[10] = 8;
    try std.testing.expect(decodeCheckedQuicV1Cids(&non_init) == null);

    // 3. Valid QUIC v1 long-header prefix decodes CIDs via decodeCheckedQuicV1Cids,
    // but a short 23-byte datagram (< 1200 bytes) is rejected by acceptCheckedQuicV1Initial.
    var valid: [23]u8 = @splat(0);
    valid[0] = 0xC0;
    valid[4] = 0x01;
    valid[5] = 8;
    @memcpy(valid[6..14], "DCID1234");
    valid[14] = 8;
    @memcpy(valid[15..23], "SCID5678");
    const cids = decodeCheckedQuicV1Cids(&valid) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 8), cids.dcid.datalen);
    try std.testing.expectEqualStrings("DCID1234", cids.dcid.data[0..8]);
    try std.testing.expectEqual(@as(usize, 8), cids.scid.datalen);
    try std.testing.expectEqualStrings("SCID5678", cids.scid.data[0..8]);
    try std.testing.expect(acceptCheckedQuicV1Initial(&valid) == null);

    // 4. Valid QUIC v1 long-header packet with 0-byte SCID (permitted by RFC 9000).
    var zero_scid: [24]u8 = @splat(0);
    zero_scid[0] = 0xC0;
    zero_scid[4] = 0x01;
    zero_scid[5] = 8;
    @memcpy(zero_scid[6..14], "DCIDZERO");
    zero_scid[14] = 0;
    const zcids = decodeCheckedQuicV1Cids(&zero_scid) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 8), zcids.dcid.datalen);
    try std.testing.expectEqual(@as(usize, 0), zcids.scid.datalen);
}

test "QUIC v1 server negotiates X25519MLKEM768 by default and supports classical-only fallback" {
    if (!build_options.enable_quic) return;

    const id = try generateSelfSignedP256();
    defer c.EVP_PKEY_free(id.pkey);
    defer c.X509_free(id.cert);

    const srv_raw = try initH3ServerContext();
    defer deinitH3ServerContext(srv_raw);
    const srv_ctx: *c.SSL_CTX = @ptrCast(@alignCast(srv_raw));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(srv_ctx, id.cert));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_PrivateKey(srv_ctx, id.pkey));

    for ([_]struct { groups: [:0]const u8, expect_ok: bool, expect_hybrid: bool }{
        .{ .groups = tls.ctx.default_pq_groups, .expect_ok = true, .expect_hybrid = true },
        // Client lists classical X25519 first: server preference must still select X25519MLKEM768.
        .{ .groups = "X25519:X25519MLKEM768", .expect_ok = true, .expect_hybrid = true },
        .{ .groups = "X25519:P-256", .expect_ok = true, .expect_hybrid = false },
        // Unpinned group only (P-384): handshake must fail.
        .{ .groups = "P-384", .expect_ok = false, .expect_hybrid = false },
    }) |tc| {
        const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxInitFailed;
        defer c.SSL_CTX_free(cli_ctx);
        try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_crypto_boringssl_configure_client_context(cli_ctx));
        try tls.ctx.pinGroups(cli_ctx, tc.groups);
        c.SSL_CTX_set_verify(cli_ctx, c.SSL_VERIFY_NONE, null);

        var srv_peer = PeerCtx{ .is_server = true };
        var response_body: [256]u8 = undefined;
        var cli_peer = PeerCtx{ .is_server = false, .resp_body = &response_body };

        srv_peer.ssl = c.SSL_new(srv_ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(srv_peer.ssl);
        c.SSL_set_accept_state(srv_peer.ssl);

        cli_peer.ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(cli_peer.ssl);
        const h3_alpn = "\x02h3";
        try std.testing.expectEqual(@as(c_int, 0), c.SSL_set_alpn_protos(cli_peer.ssl, h3_alpn.ptr, h3_alpn.len));
        _ = c.SSL_set_tlsext_host_name(cli_peer.ssl, "localhost");
        c.SSL_set_connect_state(cli_peer.ssl);

        var cli_scid = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
        var cli_dcid = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
        var srv_scid = c.ngtcp2_cid{ .datalen = 8, .data = @splat(0) };
        @memcpy(cli_scid.data[0..8], "CLISCID2");
        @memcpy(cli_dcid.data[0..8], "CLIDCID2");
        @memcpy(srv_scid.data[0..8], "SRVSCID2");

        srv_peer.conn_ref = .{ .get_conn = getConnRef, .user_data = &srv_peer };
        cli_peer.conn_ref = .{ .get_conn = getConnRef, .user_data = &cli_peer };

        var cli_addr = std.mem.zeroes(c.sockaddr_in);
        cli_addr.sin_family = c.AF_INET;
        cli_addr.sin_port = std.mem.nativeToBig(u16, 44332);
        cli_addr.sin_addr.s_addr = @bitCast([4]u8{ 127, 0, 0, 1 });

        var srv_addr = std.mem.zeroes(c.sockaddr_in);
        srv_addr.sin_family = c.AF_INET;
        srv_addr.sin_port = std.mem.nativeToBig(u16, 44333);
        srv_addr.sin_addr.s_addr = @bitCast([4]u8{ 127, 0, 0, 1 });

        const cli_path = c.ngtcp2_path{
            .local = .{ .addr = @ptrCast(&cli_addr), .addrlen = @sizeOf(c.sockaddr_in) },
            .remote = .{ .addr = @ptrCast(&srv_addr), .addrlen = @sizeOf(c.sockaddr_in) },
            .user_data = null,
        };
        const srv_path = c.ngtcp2_path{
            .local = .{ .addr = @ptrCast(&srv_addr), .addrlen = @sizeOf(c.sockaddr_in) },
            .remote = .{ .addr = @ptrCast(&cli_addr), .addrlen = @sizeOf(c.sockaddr_in) },
            .user_data = null,
        };

        var cli_cb = std.mem.zeroes(c.ngtcp2_callbacks);
        cli_cb.client_initial = c.ngtcp2_crypto_client_initial_cb;
        cli_cb.recv_crypto_data = c.ngtcp2_crypto_recv_crypto_data_cb;
        cli_cb.encrypt = c.ngtcp2_crypto_encrypt_cb;
        cli_cb.decrypt = c.ngtcp2_crypto_decrypt_cb;
        cli_cb.hp_mask = c.ngtcp2_crypto_hp_mask_cb;
        cli_cb.recv_retry = c.ngtcp2_crypto_recv_retry_cb;
        cli_cb.update_key = c.ngtcp2_crypto_update_key_cb;
        cli_cb.delete_crypto_aead_ctx = c.ngtcp2_crypto_delete_crypto_aead_ctx_cb;
        cli_cb.delete_crypto_cipher_ctx = c.ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
        cli_cb.get_path_challenge_data = c.ngtcp2_crypto_get_path_challenge_data_cb;
        cli_cb.rand = randCb;
        cli_cb.get_new_connection_id = getNewCidCb;

        var srv_cb = std.mem.zeroes(c.ngtcp2_callbacks);
        srv_cb.recv_client_initial = c.ngtcp2_crypto_recv_client_initial_cb;
        srv_cb.recv_crypto_data = c.ngtcp2_crypto_recv_crypto_data_cb;
        srv_cb.encrypt = c.ngtcp2_crypto_encrypt_cb;
        srv_cb.decrypt = c.ngtcp2_crypto_decrypt_cb;
        srv_cb.hp_mask = c.ngtcp2_crypto_hp_mask_cb;
        srv_cb.update_key = c.ngtcp2_crypto_update_key_cb;
        srv_cb.delete_crypto_aead_ctx = c.ngtcp2_crypto_delete_crypto_aead_ctx_cb;
        srv_cb.delete_crypto_cipher_ctx = c.ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
        srv_cb.get_path_challenge_data = c.ngtcp2_crypto_get_path_challenge_data_cb;
        srv_cb.rand = randCb;
        srv_cb.get_new_connection_id = getNewCidCb;

        var settings: c.ngtcp2_settings = undefined;
        c.ngtcp2_settings_default(&settings);
        settings.initial_ts = 1_000_000;

        var cli_tp: c.ngtcp2_transport_params = undefined;
        c.ngtcp2_transport_params_default(&cli_tp);
        cli_tp.initial_max_streams_bidi = 16;
        cli_tp.initial_max_streams_uni = 16;
        cli_tp.initial_max_stream_data_bidi_local = 64 * 1024;
        cli_tp.initial_max_stream_data_bidi_remote = 64 * 1024;
        cli_tp.initial_max_stream_data_uni = 64 * 1024;
        cli_tp.initial_max_data = 256 * 1024;
        cli_tp.max_idle_timeout = 30 * c.NGTCP2_SECONDS;

        var srv_tp = cli_tp;
        srv_tp.original_dcid = cli_dcid;
        srv_tp.original_dcid_present = 1;

        var cli_conn: ?*c.ngtcp2_conn = null;
        try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_client_new(
            &cli_conn,
            &cli_dcid,
            &cli_scid,
            &cli_path,
            c.NGTCP2_PROTO_VER_V1,
            &cli_cb,
            &settings,
            &cli_tp,
            null,
            &cli_peer,
        ));
        defer c.ngtcp2_conn_del(cli_conn);
        cli_peer.conn = cli_conn.?;
        c.ngtcp2_conn_set_tls_native_handle(cli_conn, cli_peer.ssl);
        try std.testing.expectEqual(@as(c_int, 1), c.SSL_set_app_data(cli_peer.ssl, &cli_peer.conn_ref));

        var srv_conn: ?*c.ngtcp2_conn = null;
        try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_server_new(
            &srv_conn,
            &cli_scid,
            &srv_scid,
            &srv_path,
            c.NGTCP2_PROTO_VER_V1,
            &srv_cb,
            &settings,
            &srv_tp,
            null,
            &srv_peer,
        ));
        defer c.ngtcp2_conn_del(srv_conn);
        srv_peer.conn = srv_conn.?;
        c.ngtcp2_conn_set_tls_native_handle(srv_conn, srv_peer.ssl);
        try std.testing.expectEqual(@as(c_int, 1), c.SSL_set_app_data(srv_peer.ssl, &srv_peer.conn_ref));

        var ts: c.ngtcp2_tstamp = 1_000_000;
        for (0..24) |_| {
            pumpQuic(&cli_peer, &srv_peer, &srv_path, ts) catch break;
            ts += 100_000;
            pumpQuic(&srv_peer, &cli_peer, &cli_path, ts) catch break;
            ts += 100_000;
            if (c.ngtcp2_conn_get_handshake_completed(cli_conn) != 0 and
                c.ngtcp2_conn_get_handshake_completed(srv_conn) != 0)
            {
                break;
            }
        }
        if (tc.expect_ok) {
            try std.testing.expect(c.ngtcp2_conn_get_handshake_completed(cli_conn) != 0);
            try std.testing.expect(c.ngtcp2_conn_get_handshake_completed(srv_conn) != 0);
            const gid = tls.ctx.negotiatedGroupId(cli_peer.ssl.?);
            try std.testing.expect(gid != 0);
            try std.testing.expectEqual(tc.expect_hybrid, tls.ctx.isHybridPqGroup(gid));
        } else {
            try std.testing.expect(
                c.ngtcp2_conn_get_handshake_completed(cli_conn) == 0 or
                    c.ngtcp2_conn_get_handshake_completed(srv_conn) == 0,
            );
        }
    }
}

test "h3GetWithOptions enforces fail-closed verification flags, non-loopback bind, and group pinning" {
    const io = std.testing.io;
    try std.testing.expectError(
        error.InsecureOptInRequired,
        h3GetWithOptions(io, 4433, "/healthz", .{ .verify_peer = false, .insecure_skip_verify = false }),
    );
    try std.testing.expectError(
        error.InvalidVerifyConfig,
        h3GetWithOptions(io, 4433, "/healthz", .{ .verify_peer = true, .insecure_skip_verify = true }),
    );

    if (!build_options.enable_quic) return;

    // Non-loopback IPv4 target must bind 0.0.0.0:0 rather than 127.0.0.1:0 so sending
    // does not abort with EINVAL; an unreachable TEST-NET target returns an error cleanly.
    const non_loopback_res = h3GetWithOptions(io, 8443, "/healthz", .{
        .server_ip = .{ 192, 0, 2, 1 },
        .server_name = "192.0.2.1",
        .verify_peer = false,
        .insecure_skip_verify = true,
        .timeout_ms = 50,
    });
    if (non_loopback_res) |_| {
        return error.TestUnexpectedResult;
    } else |_| {}

    // Validated H3ClientContext constructor pins hybrid PQ groups and configures QUIC.
    const h3_ctx = try initH3ClientContext(.{
        .verify_peer = false,
        .insecure_skip_verify = true,
    });
    defer deinitH3ClientContext(h3_ctx);
    try std.testing.expect(@intFromPtr(h3_ctx.rawCtx()) != 0);
}

pub fn sendStalledClientInitial(
    io: std.Io,
    cli_sock: *const @import("core_io").os_driver.UdpSocket,
    server_port: u16,
) !void {
    const core_io = @import("core_io");
    const h3_ctx = try initH3ClientContext(.{
        .verify_peer = false,
        .insecure_skip_verify = true,
    });
    defer deinitH3ClientContext(h3_ctx);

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

    var cli_sa = std.mem.zeroes(c.sockaddr_in);
    cli_sa.sin_family = c.AF_INET;
    cli_sa.sin_port = std.mem.nativeToBig(u16, cli_sock.bound_addr.port);
    cli_sa.sin_addr.s_addr = @bitCast(cli_sock.bound_addr.ip_v4);

    var srv_sa = std.mem.zeroes(c.sockaddr_in);
    srv_sa.sin_family = c.AF_INET;
    srv_sa.sin_port = std.mem.nativeToBig(u16, server_port);
    srv_sa.sin_addr.s_addr = @bitCast([4]u8{ 127, 0, 0, 1 });

    const cli_path = c.ngtcp2_path{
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
    const ts = quicTimestamp(io);
    settings.initial_ts = ts;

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
    ) != 0) return error.QuicClientInitFailed;
    defer c.ngtcp2_conn_del(peer.conn);
    c.ngtcp2_conn_set_tls_native_handle(peer.conn, peer.ssl);

    var pkt_buf: [1452]u8 = undefined;
    var pi = std.mem.zeroes(c.ngtcp2_pkt_info);
    const n = c.ngtcp2_conn_write_pkt(peer.conn, null, &pi, &pkt_buf, pkt_buf.len, ts);
    try std.testing.expect(n >= quic_min_initial_datagram_bytes);
    const dg = [_]core_io.Datagram{.{
        .peer = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = server_port },
        .data = pkt_buf[0..@intCast(n)],
    }};
    _ = try cli_sock.sendBatch(io, &dg);
}

pub fn sendRetryValidatedStalledInitial(
    io: std.Io,
    cli_sock: *const @import("core_io").os_driver.UdpSocket,
    server_port: u16,
) !void {
    const core_io = @import("core_io");
    const h3_ctx = try initH3ClientContext(.{
        .verify_peer = false,
        .insecure_skip_verify = true,
    });
    defer deinitH3ClientContext(h3_ctx);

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
    var srv_sa = peerSockaddrIn(.{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = server_port });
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
    const ts = quicTimestamp(io);
    settings.initial_ts = ts;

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
    ) != 0) return error.QuicClientInitFailed;
    defer c.ngtcp2_conn_del(peer.conn);
    c.ngtcp2_conn_set_tls_native_handle(peer.conn, peer.ssl);

    const srv_addr = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = server_port };
    var pkt_buf: [1452]u8 = undefined;
    var rx_buf: [2048]u8 = undefined;
    var pi = std.mem.zeroes(c.ngtcp2_pkt_info);

    const init_n = c.ngtcp2_conn_write_pkt(peer.conn, null, &pi, &pkt_buf, pkt_buf.len, ts);
    try std.testing.expect(init_n >= quic_min_initial_datagram_bytes);
    _ = try cli_sock.sendBatch(io, &.{.{ .peer = srv_addr, .data = pkt_buf[0..@intCast(init_n)] }});

    const retry_pkt = try cli_sock.receiveListener(io, &rx_buf, .{ .duration = .{ .raw = .fromMilliseconds(1000), .clock = .awake } });
    try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_read_pkt(peer.conn, &cli_path, &pi, &rx_buf, retry_pkt.len, quicTimestamp(io)));

    const retried_n = c.ngtcp2_conn_write_pkt(peer.conn, null, &pi, &pkt_buf, pkt_buf.len, quicTimestamp(io));
    try std.testing.expect(retried_n >= quic_min_initial_datagram_bytes);
    _ = try cli_sock.sendBatch(io, &.{.{ .peer = srv_addr, .data = pkt_buf[0..@intCast(retried_n)] }});

    // Confirm the server allocated the second unvalidated slot before remaining idle.
    _ = try cli_sock.receiveListener(io, &rx_buf, .{ .duration = .{ .raw = .fromMilliseconds(1000), .clock = .awake } });
}
