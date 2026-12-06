//! quic_h3: Full bidirectional QUIC v1 (RFC 9000, ngtcp2 + ngtcp2_crypto_boringssl)
//! handshake + HTTP/3 (RFC 9114, nghttp3) GET /healthz -> 200 ok-h3 exchange
//! over in-memory QUIC UDP datagrams using one shared AWS-LC build.

const std = @import("std");
const assert = std.debug.assert;
const build_options = @import("build_options");
const tls = @import("tls");
const c_cores = @import("c_cores.zig");
const c = c_cores.c;

/// Optional response storage retained until the QUIC sender releases the stream.
pub const OwnedBody = struct { bytes: []const u8, ctx: *anyopaque, release: *const fn (*anyopaque) void };

pub const H3DispatchResult = struct {
    external_body: ?OwnedBody = null,
    /// Called synchronously with the dispatch context after response submission.
    on_handoff: ?*const fn (?*anyopaque, bool) void = null,
    status_len: usize,
    body_len: usize,
    challenge_bearer: bool = false,
    allow_origin: ?[]const u8 = null,
    preflight: bool = false,
    retry_after_one_second: bool = false,
};

pub const H3DispatchFn = *const fn (
    ctx: ?*anyopaque,
    method: []const u8,
    path: []const u8,
    status_out: *[8]u8,
    body_out: []u8,
) H3DispatchResult;

/// Request metadata borrows the active QUIC session and its decoded fields for dispatch.
pub const H3Request = struct {
    method: []const u8,
    path: []const u8,
    authorization: ?[]const u8,
    traceparent: ?[]const u8 = null,
    fetch_site: ?[]const u8,
    origin: ?[]const u8,
    preflight: bool,
    early_data: bool,
    ssl: *anyopaque,
};

pub const H3RequestFn = *const fn (?*anyopaque, H3Request, *[8]u8, []u8) H3DispatchResult;

const RequestField = struct {
    buffer: ?*c.nghttp3_rcbuf = null,
    duplicate: bool = false,

    fn set(self: *RequestField, field: *c.nghttp3_rcbuf) void {
        if (self.buffer != null) {
            self.duplicate = true;
            return;
        }
        c.nghttp3_rcbuf_incref(field);
        self.buffer = field;
    }

    fn value(self: RequestField) ?[]const u8 {
        if (self.duplicate) return null;
        const bytes = c.nghttp3_rcbuf_get_buf(self.buffer orelse return null);
        return bytes.base[0..bytes.len];
    }

    fn deinit(self: *RequestField) void {
        if (self.buffer) |buffer| c.nghttp3_rcbuf_decref(buffer);
        self.* = .{};
    }
};

const PeerCtx = struct {
    io: ?std.Io = null,
    conn: ?*c.ngtcp2_conn = null,
    h3: ?*c.nghttp3_conn = null,
    ssl: ?*c.SSL = null,
    conn_ref: c.ngtcp2_crypto_conn_ref = undefined,
    is_server: bool = false,
    h3_bound: bool = false,

    dispatch_fn: ?H3DispatchFn = null,
    request_fn: ?H3RequestFn = null,
    dispatch_ctx: ?*anyopaque = null,
    request_stream: ?i64 = null,
    invalid_target: bool = false,
    authorization: RequestField = .{},
    traceparent: RequestField = .{},
    external_body: ?OwnedBody = null,
    response_stream_closed: bool = false,
    fetch_site: RequestField = .{},
    origin: RequestField = .{},
    preflight: bool = false,
    early_data: bool = false,
    response_submitted: bool = false,

    req_method: [16]u8 = @splat(0),
    req_method_len: usize = 0,
    req_path: [128]u8 = @splat(0),
    req_path_len: usize = 0,
    srv_resp_status: [8]u8 = @splat(0),
    srv_resp_body: [8192]u8 = @splat(0),
    srv_resp_body_len: usize = 0,

    resp_status: [16]u8 = @splat(0),
    resp_status_len: usize = 0,
    resp_body: [256]u8 = @splat(0),
    resp_body_len: usize = 0,
    resp_done: bool = false,
};

fn getConnRef(conn_ref: [*c]c.ngtcp2_crypto_conn_ref) callconv(.c) ?*c.ngtcp2_conn {
    const peer: *PeerCtx = @ptrCast(@alignCast(conn_ref.*.user_data.?));
    return peer.conn;
}

fn randCb(dest: [*c]u8, destlen: usize, _: [*c]const c.ngtcp2_rand_ctx) callconv(.c) void {
    var i: usize = 0;
    while (i < destlen) : (i += 1) {
        dest[i] = @truncate(0xA5 ^ i);
    }
}

var global_cid_seq: std.atomic.Value(u64) = .init(1);

fn getNewCidCb(
    _: ?*c.ngtcp2_conn,
    cid: [*c]c.ngtcp2_cid,
    token: [*c]u8,
    cidlen: usize,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    cid.*.datalen = cidlen;
    if (user_data) |ptr| {
        const peer: *PeerCtx = @ptrCast(@alignCast(ptr));
        if (peer.io) |io| {
            io.random(cid.*.data[0..cidlen]);
            io.random(token[0..c.NGTCP2_STATELESS_RESET_TOKENLEN]);
            return 0;
        }
    }
    const seq = global_cid_seq.fetchAdd(1, .monotonic);
    var i: usize = 0;
    while (i < cidlen) : (i += 1) {
        cid.*.data[i] = @truncate(seq +% i);
    }
    var j: usize = 0;
    while (j < c.NGTCP2_STATELESS_RESET_TOKENLEN) : (j += 1) {
        token[j] = @truncate(0x70 +% j +% seq);
    }
    return 0;
}

fn alpnSelectH3(
    _: ?*c.SSL,
    out: [*c][*c]const u8,
    outlen: [*c]u8,
    in: [*c]const u8,
    inlen: c_uint,
    _: ?*anyopaque,
) callconv(.c) c_int {
    const proto = "\x02h3";
    const rc = c.SSL_select_next_proto(@ptrCast(out), outlen, proto.ptr, proto.len, in, inlen);
    if (rc == c.OPENSSL_NPN_NEGOTIATED) return c.SSL_TLSEXT_ERR_OK;
    return c.SSL_TLSEXT_ERR_NOACK;
}

fn generateSelfSignedP256() !struct { pkey: *c.EVP_PKEY, cert: *c.X509 } {
    const ec = c.EC_KEY_new_by_curve_name(c.NID_X9_62_prime256v1) orelse return error.KeyGenFailed;
    if (c.EC_KEY_generate_key(ec) != 1) {
        c.EC_KEY_free(ec);
        return error.KeyGenFailed;
    }
    const pkey = c.EVP_PKEY_new() orelse {
        c.EC_KEY_free(ec);
        return error.KeyGenFailed;
    };
    errdefer c.EVP_PKEY_free(pkey);
    if (c.EVP_PKEY_assign_EC_KEY(pkey, ec) != 1) {
        c.EC_KEY_free(ec);
        return error.KeyGenFailed;
    }
    const cert = c.X509_new() orelse return error.CertGenFailed;
    errdefer c.X509_free(cert);
    if (c.X509_set_version(cert, 2) != 1) return error.CertGenFailed;
    if (c.ASN1_INTEGER_set(c.X509_get_serialNumber(cert), 1) != 1) return error.CertGenFailed;
    _ = c.X509_gmtime_adj(c.X509_getm_notBefore(cert), -60);
    _ = c.X509_gmtime_adj(c.X509_getm_notAfter(cert), 3600);
    if (c.X509_set_pubkey(cert, pkey) != 1) return error.CertGenFailed;
    if (c.X509_sign(cert, pkey, c.EVP_sha256()) == 0) return error.CertGenFailed;
    return .{ .pkey = pkey, .cert = cert };
}

fn makeH3Nv(name: []const u8, value: []const u8) c.nghttp3_nv {
    return .{
        .name = @constCast(name.ptr),
        .value = @constCast(value.ptr),
        .namelen = name.len,
        .valuelen = value.len,
        .flags = c.NGHTTP3_NV_FLAG_NONE,
    };
}

fn h3SrvRecvHeader(
    _: ?*c.nghttp3_conn,
    stream_id: i64,
    _: i32,
    name: ?*c.nghttp3_rcbuf,
    value: ?*c.nghttp3_rcbuf,
    _: u8,
    conn_user_data: ?*anyopaque,
    _: ?*anyopaque,
) callconv(.c) c_int {
    const peer: *PeerCtx = @ptrCast(@alignCast(conn_user_data.?));
    const nbuf = c.nghttp3_rcbuf_get_buf(name);
    const vbuf = c.nghttp3_rcbuf_get_buf(value);
    if (peer.request_stream == null) peer.request_stream = stream_id;
    if (peer.request_stream.? != stream_id or peer.response_submitted) return 0;
    const key = nbuf.base[0..nbuf.len];
    const val = vbuf.base[0..vbuf.len];
    if (std.mem.eql(u8, key, ":method")) {
        if (val.len == 0 or val.len > peer.req_method.len) {
            peer.invalid_target = true;
        } else {
            @memcpy(peer.req_method[0..val.len], val);
            peer.req_method_len = val.len;
        }
    } else if (std.mem.eql(u8, key, ":path")) {
        if (val.len == 0 or val.len > peer.req_path.len) {
            peer.invalid_target = true;
        } else {
            @memcpy(peer.req_path[0..val.len], val);
            peer.req_path_len = val.len;
        }
    } else if (peer.request_fn != null) {
        if (std.mem.eql(u8, key, "authorization")) peer.authorization.set(value.?);
        if (std.mem.eql(u8, key, "traceparent")) peer.traceparent.set(value.?);
        if (std.mem.eql(u8, key, "sec-fetch-site")) peer.fetch_site.set(value.?);
        if (std.mem.eql(u8, key, "origin")) peer.origin.set(value.?);
        if (std.mem.eql(u8, key, "access-control-request-method")) peer.preflight = true;
        if (std.mem.eql(u8, key, "early-data") and std.mem.eql(u8, val, "1")) peer.early_data = true;
    }
    return 0;
}

fn responseBody(peer: *const PeerCtx) []const u8 {
    return if (peer.external_body) |owned| owned.bytes else if (peer.dispatch_fn != null or peer.request_fn != null or peer.invalid_target)
        peer.srv_resp_body[0..peer.srv_resp_body_len]
    else
        "ok-h3";
}

fn h3SrvReadData(
    _: ?*c.nghttp3_conn,
    _: i64,
    vec: [*c]c.nghttp3_vec,
    veccnt: usize,
    pflags: [*c]u32,
    conn_user_data: ?*anyopaque,
    _: ?*anyopaque,
) callconv(.c) isize {
    if (veccnt == 0) return 0;
    const peer: *PeerCtx = @ptrCast(@alignCast(conn_user_data.?));
    const body = responseBody(peer);
    vec[0].base = @constCast(body.ptr);
    vec[0].len = body.len;
    pflags.* |= c.NGHTTP3_DATA_FLAG_EOF;
    return 1;
}

fn responseStreamClosed(_: ?*c.ngtcp2_conn, _: u32, stream_id: i64, _: u64, ctx: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const peer: *PeerCtx = @ptrCast(@alignCast(ctx.?));
    if (peer.request_stream == stream_id) peer.response_stream_closed = true;
    return 0;
}

fn streamCreditExtended(_: ?*c.ngtcp2_conn, stream_id: i64, _: u64, ctx: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const peer: *PeerCtx = @ptrCast(@alignCast(ctx.?));
    if (peer.h3) |h3| _ = c.nghttp3_conn_unblock_stream(h3, stream_id);
    return 0;
}

fn h3SrvEndStream(
    h3: ?*c.nghttp3_conn,
    stream_id: i64,
    conn_user_data: ?*anyopaque,
    _: ?*anyopaque,
) callconv(.c) c_int {
    const peer: *PeerCtx = @ptrCast(@alignCast(conn_user_data.?));
    // The one-request listener owns one response buffer until its DATA is flushed.
    if (peer.request_stream != stream_id or peer.response_submitted) {
        var busy = [_]c.nghttp3_nv{makeH3Nv(":status", "503")};
        return if (c.nghttp3_conn_submit_response(h3, stream_id, &busy, busy.len, null) == 0) 0 else c.NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    peer.response_submitted = true;
    const method = peer.req_method[0..peer.req_method_len];
    const path = peer.req_path[0..peer.req_path_len];
    var status_slice: []const u8 = "200";
    var metadata: H3DispatchResult = .{ .status_len = 0, .body_len = 0 };
    if (peer.invalid_target or method.len == 0 or path.len == 0 or peer.origin.duplicate) {
        peer.invalid_target = true;
        status_slice = "400";
    } else if (peer.request_fn) |request_fn| {
        const ssl = peer.ssl orelse return c.NGHTTP3_ERR_CALLBACK_FAILURE;
        if (c.SSL_is_init_finished(ssl) == 0) {
            status_slice = "425";
        } else {
            const out = request_fn(peer.dispatch_ctx, .{
                .method = method,
                .path = path,
                .authorization = peer.authorization.value(),
                .traceparent = peer.traceparent.value(),
                .fetch_site = if (peer.fetch_site.duplicate) "invalid" else peer.fetch_site.value(),
                .early_data = peer.early_data,
                .origin = peer.origin.value(),
                .preflight = peer.preflight,
                .ssl = ssl,
            }, &peer.srv_resp_status, &peer.srv_resp_body);
            status_slice = peer.srv_resp_status[0..out.status_len];
            peer.srv_resp_body_len = out.body_len;
            metadata = out;
        }
    } else if (peer.dispatch_fn) |dfn| {
        const out = dfn(peer.dispatch_ctx, method, path, &peer.srv_resp_status, &peer.srv_resp_body);
        status_slice = peer.srv_resp_status[0..out.status_len];
        peer.srv_resp_body_len = out.body_len;
        metadata = out;
    }
    peer.external_body = metadata.external_body;
    var headers: [7]c.nghttp3_nv = undefined;
    var count: usize = 2;
    headers[0] = makeH3Nv(":status", status_slice);
    headers[1] = makeH3Nv("content-type", "text/plain");
    if (metadata.challenge_bearer) {
        headers[count] = makeH3Nv("www-authenticate", "Bearer");
        count += 1;
    }
    if (metadata.allow_origin) |origin| {
        headers[count] = makeH3Nv("access-control-allow-origin", origin);
        count += 1;
    }
    if (metadata.preflight) {
        headers[count] = makeH3Nv("access-control-allow-headers", "Authorization");
        count += 1;
        headers[count] = makeH3Nv("access-control-allow-methods", "GET, POST, OPTIONS");
        count += 1;
    }
    if (metadata.retry_after_one_second) {
        headers[count] = makeH3Nv("retry-after", "1");
        count += 1;
    }
    var dr = c.nghttp3_data_reader{
        .read_data = h3SrvReadData,
    };
    const rc = c.nghttp3_conn_submit_response(h3, stream_id, &headers, count, &dr);
    if (metadata.on_handoff) |finish| finish(peer.dispatch_ctx, rc == 0);
    if (rc != 0) return c.NGHTTP3_ERR_CALLBACK_FAILURE;
    return 0;
}

fn h3CliRecvHeader(
    _: ?*c.nghttp3_conn,
    _: i64,
    _: i32,
    name: ?*c.nghttp3_rcbuf,
    value: ?*c.nghttp3_rcbuf,
    _: u8,
    conn_user_data: ?*anyopaque,
    _: ?*anyopaque,
) callconv(.c) c_int {
    const peer: *PeerCtx = @ptrCast(@alignCast(conn_user_data.?));
    const nbuf = c.nghttp3_rcbuf_get_buf(name);
    const vbuf = c.nghttp3_rcbuf_get_buf(value);
    if (std.mem.eql(u8, nbuf.base[0..nbuf.len], ":status")) {
        const n = @min(vbuf.len, peer.resp_status.len);
        @memcpy(peer.resp_status[0..n], vbuf.base[0..n]);
        peer.resp_status_len = n;
    }
    return 0;
}

fn h3CliRecvData(
    _: ?*c.nghttp3_conn,
    _: i64,
    data: [*c]const u8,
    datalen: usize,
    conn_user_data: ?*anyopaque,
    _: ?*anyopaque,
) callconv(.c) c_int {
    const peer: *PeerCtx = @ptrCast(@alignCast(conn_user_data.?));
    const avail = peer.resp_body.len - peer.resp_body_len;
    const n = @min(datalen, avail);
    @memcpy(peer.resp_body[peer.resp_body_len .. peer.resp_body_len + n], data[0..n]);
    peer.resp_body_len += n;
    return 0;
}

fn h3CliEndStream(
    _: ?*c.nghttp3_conn,
    _: i64,
    conn_user_data: ?*anyopaque,
    _: ?*anyopaque,
) callconv(.c) c_int {
    const peer: *PeerCtx = @ptrCast(@alignCast(conn_user_data.?));
    peer.resp_done = true;
    return 0;
}

fn quicRecvStreamData(
    conn: ?*c.ngtcp2_conn,
    flags: u32,
    stream_id: i64,
    _: u64,
    data: [*c]const u8,
    datalen: usize,
    user_data: ?*anyopaque,
    _: ?*anyopaque,
) callconv(.c) c_int {
    const peer: *PeerCtx = @ptrCast(@alignCast(user_data.?));
    const h3 = peer.h3 orelse return 0;
    const fin: c_int = if ((flags & c.NGTCP2_STREAM_DATA_FLAG_FIN) != 0) 1 else 0;
    const consumed = c.nghttp3_conn_read_stream(h3, stream_id, data, datalen, fin);
    if (consumed < 0) return c.NGTCP2_ERR_CALLBACK_FAILURE;
    _ = c.ngtcp2_conn_extend_max_stream_offset(conn, stream_id, @intCast(consumed));
    c.ngtcp2_conn_extend_max_offset(conn, @intCast(consumed));
    return 0;
}

fn quicAckedStreamDataOffset(
    _: ?*c.ngtcp2_conn,
    stream_id: i64,
    _: u64,
    datalen: u64,
    user_data: ?*anyopaque,
    _: ?*anyopaque,
) callconv(.c) c_int {
    const peer: *PeerCtx = @ptrCast(@alignCast(user_data.?));
    const h3 = peer.h3 orelse return 0;
    if (c.nghttp3_conn_add_ack_offset(h3, stream_id, datalen) != 0) {
        return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

fn bindH3ControlStreams(peer: *PeerCtx) !void {
    if (peer.h3_bound) return;
    const conn = peer.conn.?;
    const h3 = peer.h3.?;

    var ctrl_id: i64 = 0;
    var qenc_id: i64 = 0;
    var qdec_id: i64 = 0;
    try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_open_uni_stream(conn, &ctrl_id, null));
    try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_open_uni_stream(conn, &qenc_id, null));
    try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_conn_open_uni_stream(conn, &qdec_id, null));

    try std.testing.expectEqual(@as(c_int, 0), c.nghttp3_conn_bind_control_stream(h3, ctrl_id));
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp3_conn_bind_qpack_streams(h3, qenc_id, qdec_id));
    peer.h3_bound = true;
}

fn accountStreamWrite(peer: *PeerCtx, stream_id: i64, result: isize, consumed: isize) !void {
    if (result < 0 and stream_id < 0) return error.QuicWriteFailed;
    switch (result) {
        c.NGTCP2_ERR_STREAM_DATA_BLOCKED => c.nghttp3_conn_block_stream(peer.h3, stream_id),
        c.NGTCP2_ERR_STREAM_SHUT_WR, c.NGTCP2_ERR_STREAM_NOT_FOUND => {
            c.nghttp3_conn_shutdown_stream_write(peer.h3, stream_id);
            if (peer.request_stream == stream_id) peer.response_stream_closed = true;
        },
        else => {
            if (result < 0 and result != c.NGTCP2_ERR_WRITE_MORE) return error.QuicWriteFailed;
            if (stream_id >= 0 and consumed >= 0 and result != 0) {
                if (c.nghttp3_conn_add_write_offset(peer.h3, stream_id, @intCast(consumed)) != 0)
                    return error.H3WriteFailed;
            }
        },
    }
}

test "QUIC write outcomes retire only the matching HTTP/3 response" {
    if (!build_options.enable_c_cores) return;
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
    if (!build_options.enable_c_cores) return;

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
    var cli_peer = PeerCtx{ .is_server = false };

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
    if (!build_options.enable_c_cores or builtin.os.tag == .windows) return;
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
    var cli_peer = PeerCtx{ .is_server = false };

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

// ============================================================================
// M17: Public Live UDP QUIC v1 + HTTP/3 Server & Client Drivers
// ============================================================================

fn flushPeerToUdp(
    io: std.Io,
    peer: *PeerCtx,
    sock: *const @import("core_io").os_driver.UdpSocket,
    dest_addr: @import("core_io").Address,
    ts: u64,
) !void {
    const core_io = @import("core_io");
    var pkt_buf: [1500]u8 = undefined;
    var pi = std.mem.zeroes(c.ngtcp2_pkt_info);

    for (0..16) |_| {
        var stream_id: i64 = -1;
        var fin: c_int = 0;
        var vecs: [4]c.nghttp3_vec = undefined;
        var veccnt: usize = 0;

        if (peer.h3_bound and peer.h3 != null) {
            const sv = c.nghttp3_conn_writev_stream(peer.h3, &stream_id, &fin, &vecs, vecs.len);
            if (sv < 0) return error.H3WriteFailed;
            veccnt = @intCast(sv);
        }

        var flags: u32 = c.NGTCP2_WRITE_STREAM_FLAG_NONE;
        if (fin != 0) flags |= c.NGTCP2_WRITE_STREAM_FLAG_FIN;

        var pdatalen: isize = -1;
        const n = if (stream_id >= 0 and (veccnt > 0 or fin != 0))
            c.ngtcp2_conn_writev_stream(
                peer.conn,
                null,
                &pi,
                &pkt_buf,
                pkt_buf.len,
                &pdatalen,
                flags,
                stream_id,
                @as([*c]const c.ngtcp2_vec, @ptrCast(&vecs)),
                veccnt,
                ts,
            )
        else
            c.ngtcp2_conn_write_pkt(peer.conn, null, &pi, &pkt_buf, pkt_buf.len, ts);

        try accountStreamWrite(peer, stream_id, n, pdatalen);
        if (n < 0) continue;
        if (n == 0) break;

        const dg = [_]core_io.Datagram{.{ .peer = dest_addr, .data = pkt_buf[0..@intCast(n)] }};
        _ = try sock.sendBatch(io, &dg);
    }
}

pub const quic_min_initial_datagram_bytes: usize = 1200;

pub const DecodedQuicV1Cids = if (build_options.enable_c_cores) struct {
    dcid: c.ngtcp2_cid,
    scid: c.ngtcp2_cid,
} else struct {};

/// Decodes a QUIC v1 Initial long-header packet's DCID and SCID while enforcing
/// RFC 9000 bounds (`NGTCP2_MIN_INITIAL_DCIDLEN <= dcidlen <= NGTCP2_MAX_CIDLEN`,
/// `scidlen <= NGTCP2_MAX_CIDLEN`, Long Header + Fixed Bit + Initial Type) so
/// malformed, non-Initial, or non-v1 headers with >20-byte CIDs cannot overrun
/// `ngtcp2_cid.data`.
pub fn decodeCheckedQuicV1Cids(pkt: []const u8) ?DecodedQuicV1Cids {
    if (comptime !build_options.enable_c_cores) return null;
    // Require Long Header (0x80), Fixed Bit (0x40), and Initial Type (0x00).
    if (pkt.len == 0 or (pkt[0] & 0xF0) != 0xC0) return null;

    var vc: c.ngtcp2_version_cid = undefined;
    if (c.ngtcp2_pkt_decode_version_cid(&vc, pkt.ptr, pkt.len, 8) != 0) return null;

    var dcid = c.ngtcp2_cid{ .datalen = 0, .data = @splat(0) };
    var scid = c.ngtcp2_cid{ .datalen = 0, .data = @splat(0) };
    if (vc.dcidlen < c.NGTCP2_MIN_INITIAL_DCIDLEN or vc.dcidlen > dcid.data.len) return null;
    if (vc.scidlen > scid.data.len) return null;
    if (vc.version != c.NGTCP2_PROTO_VER_V1) return null;
    if (vc.dcid == null) return null;
    if (vc.scidlen > 0 and vc.scid == null) return null;

    dcid.datalen = vc.dcidlen;
    @memcpy(dcid.data[0..vc.dcidlen], vc.dcid[0..vc.dcidlen]);
    scid.datalen = vc.scidlen;
    if (vc.scidlen > 0) {
        @memcpy(scid.data[0..vc.scidlen], vc.scid[0..vc.scidlen]);
    }
    return .{ .dcid = dcid, .scid = scid };
}

/// Validates that `pkt` is a full RFC 9000 QUIC v1 Initial UDP datagram (`>= 1200` bytes)
/// accepted by `ngtcp2_accept` with bounded v1 Connection IDs.
pub fn acceptCheckedQuicV1Initial(pkt: []const u8) ?DecodedQuicV1Cids {
    const hd = acceptCheckedQuicV1InitialHeader(pkt) orelse return null;
    return .{ .dcid = hd.dcid, .scid = hd.scid };
}

fn acceptCheckedQuicV1InitialHeader(pkt: []const u8) ?c.ngtcp2_pkt_hd {
    if (comptime !build_options.enable_c_cores) return null;
    if (pkt.len < quic_min_initial_datagram_bytes) return null;
    _ = decodeCheckedQuicV1Cids(pkt) orelse return null;
    var hd: c.ngtcp2_pkt_hd = undefined;
    if (c.ngtcp2_accept(&hd, pkt.ptr, pkt.len) != 0) return null;
    if (hd.version != c.NGTCP2_PROTO_VER_V1) return null;
    if (hd.dcid.datalen < c.NGTCP2_MIN_INITIAL_DCIDLEN or hd.dcid.datalen > c.NGTCP2_MAX_CIDLEN) return null;
    if (hd.scid.datalen > c.NGTCP2_MAX_CIDLEN) return null;
    return hd;
}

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
    if (!build_options.enable_c_cores) return error.CryptoDisabled;
    const srv_ctx = try initH3ServerContext();
    defer deinitH3ServerContext(srv_ctx);
    const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(srv_ctx));
    if (c.SSL_CTX_use_certificate(ssl_ctx, @ptrCast(cert_ptr)) != 1) return error.CertLoadFailed;
    if (c.SSL_CTX_use_PrivateKey(ssl_ctx, @ptrCast(pkey_ptr)) != 1) return error.KeyLoadFailed;
    return serveOneH3WithContext(io, srv_sock, srv_ctx, if (dispatch_fn) |dfn| .{ .legacy = dfn } else .health, dispatch_ctx);
}

/// The caller configures the certificate chain and client verification before serving.
pub fn initH3ServerContext() !*anyopaque {
    if (!build_options.enable_c_cores) return error.CryptoDisabled;
    const raw_ctx = tls.ctx.createServerCtx(.{}) catch return error.SslCtxInitFailed;
    errdefer tls.ctx.freeCtx(raw_ctx);
    const ctx: *c.SSL_CTX = @ptrCast(@alignCast(raw_ctx));
    if (c.ngtcp2_crypto_boringssl_configure_server_context(ctx) != 0) return error.SslCtxInitFailed;
    c.SSL_CTX_set_alpn_select_cb(ctx, alpnSelectH3, null);
    return raw_ctx;
}

pub fn deinitH3ServerContext(ctx: *anyopaque) void {
    if (build_options.enable_c_cores) c.SSL_CTX_free(@ptrCast(@alignCast(ctx)));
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

fn quicTimestamp(io: std.Io) u64 {
    return @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
}

pub const h3_server_max_peers_cap: usize = 8;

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
};

const h3_server_scid_len: usize = 8;
const h3_retry_token_ttl_ns: u64 = 10 * std.time.ns_per_s;

const H3PeerSlot = struct {
    active: bool = false,
    peer_addr: @import("core_io").Address = undefined,
    cli_sa: c.sockaddr_in = std.mem.zeroes(c.sockaddr_in),
    srv_path: c.ngtcp2_path = undefined,
    scid: c.ngtcp2_cid = .{ .datalen = 0, .data = @splat(0) },
    orig_dcid: c.ngtcp2_cid = .{ .datalen = 0, .data = @splat(0) },
    deadline_ns: u64 = 0,
    handshake_completed_ns: u64 = 0,
    peer: PeerCtx = .{},

    fn deinit(self: *H3PeerSlot) void {
        if (!self.active) return;
        if (self.peer.h3) |h3| c.nghttp3_conn_del(h3);
        if (self.peer.conn) |conn| c.ngtcp2_conn_del(conn);
        if (self.peer.ssl) |ssl| c.SSL_free(ssl);
        if (self.peer.external_body) |body| body.release(body.ctx);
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

    fn matchesDcid(self: *const H3PeerSlot, dcid: []const u8) bool {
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

    fn initInPlace(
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

fn peerSockaddrIn(peer_addr: @import("core_io").Address) c.sockaddr_in {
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
    if (!build_options.enable_c_cores) return error.CryptoDisabled;
    const peer_cap = std.math.clamp(options.max_peers, 1, h3_server_max_peers_cap);

    var rx_buf: [2048]u8 = undefined;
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
    defer for (slots) |*slot| slot.deinit();

    var retry_secret: [32]u8 = undefined;
    io.random(&retry_secret);

    var served: u32 = 0;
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

        // Stop admitting new peers once max_exchanges is reached. Drop incomplete
        // handshakes immediately so a stalled Initial cannot hold the loop open,
        // while still draining handshake-completed healthy peers to completion.
        const quota_reached = options.max_exchanges > 0 and served >= options.max_exchanges;
        if (quota_reached) {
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
            if (active_count == 0) return;
        }

        const timeout: std.Io.Timeout = if (active_count == 0)
            .none
        else
            .{ .deadline = .{
                .clock = .awake,
                .raw = .{ .nanoseconds = @as(i96, next_wakeup_ns) },
            } };

        const pkt = srv_sock.receiveListener(io, &rx_buf, timeout) catch |err| switch (err) {
            error.Timeout => continue,
            else => return err,
        };

        if (findMatchingSlot(slots, rx_buf[0..pkt.len], pkt.peer)) |idx| {
            const slot = &slots[idx];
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
        if (quota_reached) continue;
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

test "an HTTP/3 listener waiting for an Initial skips per-datagram receive errors and returns cancelation" {
    if (!build_options.enable_c_cores) return;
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
    if (!build_options.enable_c_cores) return;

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
    if (!build_options.enable_c_cores) return;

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
        var cli_peer = PeerCtx{ .is_server = false };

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

    if (!build_options.enable_c_cores) return;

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

fn sendStalledClientInitial(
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

fn sendRetryValidatedStalledInitial(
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

test "serveH3WithSource isolates a stalled QUIC peer from a healthy peer and exits on quota" {
    if (!build_options.enable_c_cores) return;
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
    if (!build_options.enable_c_cores) return;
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
    if (!build_options.enable_c_cores) return;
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

    var peer_a = PeerCtx{ .io = io, .is_server = false };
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
    if (!build_options.enable_c_cores) return;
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
    if (!build_options.enable_c_cores) return;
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

    var peer_a = PeerCtx{ .io = io, .is_server = false };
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
    if (!build_options.enable_c_cores) return;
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

    var peer_a = PeerCtx{ .io = io, .is_server = false };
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
    if (!build_options.enable_c_cores) return;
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

    var peer_a = PeerCtx{ .io = io, .is_server = false };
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
    if (!build_options.enable_c_cores) return;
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
    if (!build_options.enable_c_cores) return;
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
