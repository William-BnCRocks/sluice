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
const bindH3ControlStreams = wire.bindH3ControlStreams;
const flushPeerToUdp = wire.flushPeerToUdp;

/// The one-shot client returns error.H3ResponseTooLarge for bodies over 256 bytes.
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
    if (!build_options.enable_quic) return error.CryptoDisabled;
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
    /// Total exchange budget, including the handshake and response body.
    timeout_ms: u32 = 5_000,
    configure_tls: ?*const fn (ctx: ?*anyopaque, ssl_ctx: *anyopaque) anyerror!void = null,
    ctx: ?*anyopaque = null,
};

/// As with h3GetOverUdp, a completed stream without a status returns error.H3NoResponse.
/// The former 32-packet cutoff is gone. Exhausting timeout_ms returns error.Timeout.
pub fn h3GetWithOptions(io: std.Io, server_port: u16, path: []const u8, options: H3ClientOptions) !H3Response {
    var body: [256]u8 = @splat(0);
    const response = try h3GetInto(io, server_port, path, options, &body);
    return .{
        .status_len = response.status_len,
        .status = response.status,
        .body_len = response.body.len,
        .body = body,
    };
}

pub const H3ResponseView = struct {
    status_len: usize,
    status: [16]u8,
    body: []const u8,
};

/// The returned body borrows storage. On error, discard any bytes written to storage.
pub fn h3GetInto(io: std.Io, server_port: u16, path: []const u8, options: H3ClientOptions, storage: []u8) !H3ResponseView {
    return exchange(io, server_port, path, options, storage);
}

/// Consume the complete response through FIN without retaining the body.
pub fn h3GetStatus(io: std.Io, server_port: u16, path: []const u8, options: H3ClientOptions) !u16 {
    const response = try exchange(io, server_port, path, options, null);
    return std.fmt.parseInt(u16, response.status[0..response.status_len], 10);
}

fn exchange(io: std.Io, server_port: u16, path: []const u8, options: H3ClientOptions, storage: ?[]u8) !H3ResponseView {
    const core_io = @import("core_io");
    if (!options.verify_peer and !options.insecure_skip_verify) return error.InsecureOptInRequired;
    if (options.verify_peer and options.insecure_skip_verify) return error.InvalidVerifyConfig;
    if (!build_options.enable_quic) return error.CryptoDisabled;
    if (options.authorization != null and !options.verify_peer) return error.ServerVerificationRequired;

    const deadline = quicTimestamp(io) +| @as(u64, options.timeout_ms) * std.time.ns_per_ms;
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
    var cli_peer = PeerCtx{ .is_server = false, .resp_body = storage orelse &.{}, .discard_body = storage == null };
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
    wire.setStreamCallbacks(&cli_cbs);

    var settings = std.mem.zeroes(c.ngtcp2_settings);
    c.ngtcp2_settings_default(&settings);
    settings.initial_ts = quicTimestamp(io);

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

    cli_peer.initH3() catch return error.H3InitFailed;
    defer cli_peer.deinitH3();

    var rx_buf: [2048]u8 = undefined;
    var pi = std.mem.zeroes(c.ngtcp2_pkt_info);
    var req_sent = false;

    try flushPeerToUdp(io, &cli_peer, &cli_sock, srv_addr, quicTimestamp(io));

    while (!cli_peer.resp_done and !cli_peer.resp_failed) {
        const now = quicTimestamp(io);
        if (now >= deadline) break;
        const expiry = c.ngtcp2_conn_get_expiry2(cli_peer.conn);
        if (now >= expiry) {
            const rc = c.ngtcp2_conn_handle_expiry(cli_peer.conn, now);
            if (rc == c.NGTCP2_ERR_IDLE_CLOSE or rc == c.NGTCP2_ERR_HANDSHAKE_TIMEOUT) return error.Timeout;
            if (rc != 0) return error.QuicReadFailed;
            try flushPeerToUdp(io, &cli_peer, &cli_sock, srv_addr, now);
            continue;
        }
        const pkt = cli_sock.socket.receiveTimeout(io, &rx_buf, .{ .deadline = .{
            .clock = .awake,
            .raw = .{ .nanoseconds = @min(deadline, expiry) },
        } }) catch |err| switch (err) {
            error.Timeout => continue,
            else => return err,
        };
        const ts = quicTimestamp(io);
        if (ts >= deadline) break;
        const rc = c.ngtcp2_conn_read_pkt(cli_peer.conn, &cli_path, &pi, &rx_buf, pkt.data.len, ts);
        if (cli_peer.resp_body_overflow) break;
        if (rc != 0 and wire.h3CloseReason(&cli_peer) != null) break;
        if (rc != 0) return error.QuicReadFailed;
        if (!req_sent and c.ngtcp2_conn_get_handshake_completed(cli_peer.conn) != 0) {
            try bindH3ControlStreams(&cli_peer);
            var req_stream_id: i64 = 0;
            if (c.ngtcp2_conn_open_bidi_stream(cli_peer.conn, &req_stream_id, null) != 0) {
                return error.QuicStreamOpenFailed;
            }
            var fields: [6]wire.Field = undefined;
            fields[0..4].* = .{
                .{ .name = ":method", .value = options.method },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":authority", .value = options.server_name },
                .{ .name = ":path", .value = path },
            };
            var count: usize = 4;
            if (options.authorization) |auth| {
                fields[count] = .{ .name = "authorization", .value = auth };
                count += 1;
            }
            if (options.origin) |origin| {
                fields[count] = .{ .name = "origin", .value = origin };
                count += 1;
            }
            cli_peer.sendRequest(req_stream_id, fields[0..count]) catch return error.H3SubmitFailed;
            req_sent = true;
        }
        try flushPeerToUdp(io, &cli_peer, &cli_sock, srv_addr, ts);
    }

    // Release the peer promptly even when the body exceeded our receive buffer.
    var reason: c.ngtcp2_ccerr = undefined;
    c.ngtcp2_ccerr_default(&reason);
    if (wire.h3CloseReason(&cli_peer)) |failure| reason = failure;
    var close_packet: [1452]u8 = undefined;
    if (closeTimeout(quicTimestamp(io), deadline)) |timeout| {
        const len = c.ngtcp2_conn_write_connection_close(cli_peer.conn, null, null, &close_packet, close_packet.len, &reason, quicTimestamp(io));
        if (len > 0) try sendClose(io, &cli_sock, srv_addr, close_packet[0..@intCast(len)], timeout);
    }
    if (wire.h3CloseReason(&cli_peer) != null) return error.QuicReadFailed;
    return finishResponse(&cli_peer);
}

/// Delivery is best effort; only cancelation is reported.
fn sendClose(
    io: std.Io,
    sock: *const @import("core_io").os_driver.UdpSocket,
    peer: @import("core_io").Address,
    packet: []const u8,
    timeout: std.Io.Timeout,
) error{Canceled}!void {
    const dest = @import("core_io").os_driver.toIpAddress(peer);
    sock.socket.sendTimeout(io, &dest, packet, timeout) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => {},
    };
}

test "an HTTP/3 close reports cancelation and no other error" {
    const Script = struct {
        fn operate(userdata: ?*anyopaque, _: std.Io.Operation) std.Io.Cancelable!std.Io.Operation.Result {
            const failure: *const std.Io.net.Socket.SendError = @ptrCast(@alignCast(userdata.?));
            return if (failure.* == error.Canceled) error.Canceled else .{ .net_send = .{ error.NetworkDown, 0 } };
        }
    };
    var vtable = std.Io.failing.vtable.*;
    vtable.operate = Script.operate;
    const sock: @import("core_io").os_driver.UdpSocket = .{
        .socket = .{ .handle = undefined, .address = .{ .ip4 = .loopback(0) } },
        .bound_addr = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 },
    };
    const peer: @import("core_io").Address = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 4433 };
    var failure: std.Io.net.Socket.SendError = error.Canceled;
    const io: std.Io = .{ .userdata = &failure, .vtable = &vtable };
    try std.testing.expectError(error.Canceled, sendClose(io, &sock, peer, "close", .none));
    failure = error.NetworkDown;
    try sendClose(io, &sock, peer, "close", .none);
}

// A best-effort close shares the exchange deadline and never starts a new budget.
fn closeTimeout(now: u64, deadline: u64) ?std.Io.Timeout {
    if (now >= deadline) return null;
    return .{ .deadline = .{ .clock = .awake, .raw = .{ .nanoseconds = deadline } } };
}

test "HTTP/3 best-effort close has only the remaining exchange budget" {
    const timeout = closeTimeout(99, 100).?;
    try std.testing.expectEqual(.awake, timeout.deadline.clock);
    try std.testing.expectEqual(100, timeout.deadline.raw.nanoseconds);
    try std.testing.expect(closeTimeout(100, 100) == null);
    try std.testing.expect(closeTimeout(101, 100) == null);
}

fn finishResponse(peer: *const PeerCtx) error{ H3ResponseTooLarge, H3ResponseFailed, H3NoResponse, Timeout }!H3ResponseView {
    if (peer.resp_body_overflow) return error.H3ResponseTooLarge;
    if (peer.resp_failed) return error.H3ResponseFailed;
    if (!peer.resp_done) return error.Timeout;
    if (peer.resp_status_len == 0) return error.H3NoResponse;
    return .{
        .status_len = peer.resp_status_len,
        .status = peer.resp_status,
        .body = peer.resp_body[0..peer.resp_body_len],
    };
}

test "HTTP/3 distinguishes deadline, missing response, and empty content" {
    if (!build_options.enable_quic) return error.SkipZigTest;
    var peer = PeerCtx{ .is_server = false };
    try std.testing.expectError(error.Timeout, finishResponse(&peer));
    peer.resp_done = true;
    try std.testing.expectError(error.H3NoResponse, finishResponse(&peer));
    @memcpy(peer.resp_status[0..3], "204");
    peer.resp_status_len = 3;
    const response = try finishResponse(&peer);
    try std.testing.expectEqualStrings("204", response.status[0..response.status_len]);
    try std.testing.expectEqual(0, response.body.len);
    peer.resp_body_overflow = true;
    try std.testing.expectError(error.H3ResponseTooLarge, finishResponse(&peer));
}
