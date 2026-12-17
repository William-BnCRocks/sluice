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
    /// Synthetic requests historically used localhost. The wire decoder always supplies the received value.
    authority: ?[]const u8 = "localhost",
    authorization: ?[]const u8,
    traceparent: ?[]const u8 = null,
    fetch_site: ?[]const u8,
    origin: ?[]const u8,
    preflight: bool,
    early_data: bool,
    ssl: *anyopaque,
};

pub const H3RequestFn = *const fn (?*anyopaque, H3Request, *[8]u8, []u8) H3DispatchResult;

pub const RequestField = struct {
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

    pub fn deinit(self: *RequestField) void {
        if (self.buffer) |buffer| c.nghttp3_rcbuf_decref(buffer);
        self.* = .{};
    }
};

pub const PeerCtx = struct {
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
    authority: RequestField = .{},
    host: RequestField = .{},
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
    resp_body: []u8 = &.{},
    resp_body_len: usize = 0,
    resp_done: bool = false,
    resp_body_overflow: bool = false,
    discard_body: bool = false,
};

pub fn getConnRef(conn_ref: [*c]c.ngtcp2_crypto_conn_ref) callconv(.c) ?*c.ngtcp2_conn {
    const peer: *PeerCtx = @ptrCast(@alignCast(conn_ref.*.user_data.?));
    return peer.conn;
}

pub fn randCb(dest: [*c]u8, destlen: usize, _: [*c]const c.ngtcp2_rand_ctx) callconv(.c) void {
    // ngtcp2's callback cannot return an error. AWS-LC aborts on entropy failure.
    if (destlen != 0 and c.RAND_bytes(dest, destlen) != 1) @panic("QUIC random source failed");
}

pub var global_cid_seq: std.atomic.Value(u64) = .init(1);

pub fn getNewCidCb(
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
    randCb(&cid.*.data, cidlen, null);
    randCb(token, c.NGTCP2_STATELESS_RESET_TOKENLEN, null);
    return 0;
}

pub fn alpnSelectH3(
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

pub fn generateSelfSignedP256() !struct { pkey: *c.EVP_PKEY, cert: *c.X509 } {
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

pub fn makeH3Nv(name: []const u8, value: []const u8) c.nghttp3_nv {
    return .{
        .name = @constCast(name.ptr),
        .value = @constCast(value.ptr),
        .namelen = name.len,
        .valuelen = value.len,
        .flags = c.NGHTTP3_NV_FLAG_NONE,
    };
}

pub fn h3SrvRecvHeader(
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
        if (std.mem.eql(u8, key, ":authority")) peer.authority.set(value.?);
        if (std.mem.eql(u8, key, "host")) peer.host.set(value.?);
        if (std.mem.eql(u8, key, "authorization")) peer.authorization.set(value.?);
        if (std.mem.eql(u8, key, "traceparent")) peer.traceparent.set(value.?);
        if (std.mem.eql(u8, key, "sec-fetch-site")) peer.fetch_site.set(value.?);
        if (std.mem.eql(u8, key, "origin")) peer.origin.set(value.?);
        if (std.mem.eql(u8, key, "access-control-request-method")) peer.preflight = true;
        if (std.mem.eql(u8, key, "early-data") and std.mem.eql(u8, val, "1")) peer.early_data = true;
    }
    return 0;
}

pub fn responseBody(peer: *const PeerCtx) []const u8 {
    return if (peer.external_body) |owned| owned.bytes else if (peer.dispatch_fn != null or peer.request_fn != null or peer.invalid_target)
        peer.srv_resp_body[0..peer.srv_resp_body_len]
    else
        "ok-h3";
}

pub fn h3SrvReadData(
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

pub fn responseStreamClosed(_: ?*c.ngtcp2_conn, _: u32, stream_id: i64, _: u64, ctx: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const peer: *PeerCtx = @ptrCast(@alignCast(ctx.?));
    if (peer.request_stream == stream_id) peer.response_stream_closed = true;
    return 0;
}

pub fn streamCreditExtended(_: ?*c.ngtcp2_conn, stream_id: i64, _: u64, ctx: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const peer: *PeerCtx = @ptrCast(@alignCast(ctx.?));
    if (peer.h3) |h3| _ = c.nghttp3_conn_unblock_stream(h3, stream_id);
    return 0;
}

fn requestAuthority(authority: ?[]const u8, host: ?[]const u8) ?[]const u8 {
    const framing = @import("http_framing");
    const selected = authority orelse host orelse return null;
    if (authority != null and host != null) {
        if (!framing.authoritiesMatch(selected, host.?, 443)) return null;
    } else {
        _ = framing.parseAuthority(selected) catch return null;
    }
    return selected;
}

test "HTTP/3 resolves one valid authority before dispatch" {
    const t = std.testing;
    try t.expectEqualStrings("Example.com", requestAuthority("Example.com", "example.com:443").?);
    try t.expectEqualStrings("[::1]", requestAuthority(null, "[::1]").?);
    try t.expectEqualStrings("example.com", requestAuthority("example.com", null).?);
    try t.expect(requestAuthority("example.com", "other.example") == null);
    try t.expect(requestAuthority("example.com", "example.com:80") == null);
    try t.expect(requestAuthority("", "example.com") == null);
    try t.expect(requestAuthority(null, null) == null);
}

pub fn h3SrvEndStream(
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
    // Only request-aware dispatch retains authority fields. The legacy
    // method/path callback never routes on them.
    const authority = if (peer.request_fn != null) requestAuthority(peer.authority.value(), peer.host.value()) else null;
    if (peer.invalid_target or method.len == 0 or path.len == 0 or peer.origin.duplicate or peer.authority.duplicate or peer.host.duplicate or
        (peer.request_fn != null and authority == null))
    {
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
                .authority = authority,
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

pub fn h3CliRecvHeader(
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

// nghttp3_conn_read_stream excludes DATA and bytes held for QPACK synchronization.
pub fn h3CliConsumed(
    _: ?*c.nghttp3_conn,
    stream_id: i64,
    len: usize,
    conn_user_data: ?*anyopaque,
    _: ?*anyopaque,
) callconv(.c) c_int {
    const peer: *PeerCtx = @ptrCast(@alignCast(conn_user_data.?));
    const conn = peer.conn orelse return 0;
    if (c.ngtcp2_conn_extend_max_stream_offset(conn, stream_id, len) != 0) return c.NGHTTP3_ERR_CALLBACK_FAILURE;
    c.ngtcp2_conn_extend_max_offset(conn, len);
    return 0;
}

pub fn h3CliRecvData(
    h3: ?*c.nghttp3_conn,
    stream_id: i64,
    data: [*c]const u8,
    datalen: usize,
    conn_user_data: ?*anyopaque,
    stream_user_data: ?*anyopaque,
) callconv(.c) c_int {
    const peer: *PeerCtx = @ptrCast(@alignCast(conn_user_data.?));
    if (!peer.discard_body) {
        if (datalen > peer.resp_body.len - peer.resp_body_len) {
            peer.resp_body_overflow = true;
            return c.NGHTTP3_ERR_CALLBACK_FAILURE;
        }
        @memcpy(peer.resp_body[peer.resp_body_len..][0..datalen], data[0..datalen]);
        peer.resp_body_len += datalen;
    }
    return h3CliConsumed(h3, stream_id, datalen, conn_user_data, stream_user_data);
}

pub fn h3CliEndStream(
    _: ?*c.nghttp3_conn,
    _: i64,
    conn_user_data: ?*anyopaque,
    _: ?*anyopaque,
) callconv(.c) c_int {
    const peer: *PeerCtx = @ptrCast(@alignCast(conn_user_data.?));
    peer.resp_done = true;
    return 0;
}

pub fn quicRecvStreamData(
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

pub fn quicAckedStreamDataOffset(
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

pub fn bindH3ControlStreams(peer: *PeerCtx) !void {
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

pub fn accountStreamWrite(peer: *PeerCtx, stream_id: i64, result: isize, consumed: isize) !void {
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

pub fn flushPeerToUdp(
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

pub const DecodedQuicV1Cids = if (build_options.enable_quic) struct {
    dcid: c.ngtcp2_cid,
    scid: c.ngtcp2_cid,
} else struct {};

/// Decodes a QUIC v1 Initial long-header packet's DCID and SCID while enforcing
/// RFC 9000 bounds (`NGTCP2_MIN_INITIAL_DCIDLEN <= dcidlen <= NGTCP2_MAX_CIDLEN`,
/// `scidlen <= NGTCP2_MAX_CIDLEN`, Long Header + Fixed Bit + Initial Type) so
/// malformed, non-Initial, or non-v1 headers with >20-byte CIDs cannot overrun
/// `ngtcp2_cid.data`.
pub fn decodeCheckedQuicV1Cids(pkt: []const u8) ?DecodedQuicV1Cids {
    if (comptime !build_options.enable_quic) return null;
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

pub fn acceptCheckedQuicV1InitialHeader(pkt: []const u8) ?c.ngtcp2_pkt_hd {
    if (comptime !build_options.enable_quic) return null;
    if (pkt.len < quic_min_initial_datagram_bytes) return null;
    _ = decodeCheckedQuicV1Cids(pkt) orelse return null;
    var hd: c.ngtcp2_pkt_hd = undefined;
    if (c.ngtcp2_accept(&hd, pkt.ptr, pkt.len) != 0) return null;
    if (hd.version != c.NGTCP2_PROTO_VER_V1) return null;
    if (hd.dcid.datalen < c.NGTCP2_MIN_INITIAL_DCIDLEN or hd.dcid.datalen > c.NGTCP2_MAX_CIDLEN) return null;
    if (hd.scid.datalen > c.NGTCP2_MAX_CIDLEN) return null;
    return hd;
}

const server = @import("quic_h3_server.zig");
const client = @import("quic_h3_client.zig");

pub const serveOneH3OverUdp = server.serveOneH3OverUdp;
pub const serveOneH3Routed = server.serveOneH3Routed;
pub const initH3ServerContext = server.initH3ServerContext;
pub const deinitH3ServerContext = server.deinitH3ServerContext;
pub const H3Handler = server.H3Handler;
pub const serveOneH3WithContext = server.serveOneH3WithContext;
pub const H3ContextSlot = server.H3ContextSlot;
pub const H3ContextSource = server.H3ContextSource;
pub const h3_server_max_peers_cap = server.h3_server_max_peers_cap;
pub const H3ServerOptions = server.H3ServerOptions;
pub const serveOneH3WithSource = server.serveOneH3WithSource;
pub const serveH3WithSource = server.serveH3WithSource;

pub const H3Response = client.H3Response;
pub const H3ResponseView = client.H3ResponseView;
pub const h3GetInto = client.h3GetInto;
pub const h3GetStatus = client.h3GetStatus;
pub const h3GetOverUdp = client.h3GetOverUdp;
pub const H3ClientContext = client.H3ClientContext;
pub const initH3ClientContext = client.initH3ClientContext;
pub const deinitH3ClientContext = client.deinitH3ClientContext;
pub const H3ClientOptions = client.H3ClientOptions;
pub const h3GetWithOptions = client.h3GetWithOptions;

test {
    _ = @import("quic_h3_test.zig");
    _ = @import("quic_h3_server_test.zig");
}
