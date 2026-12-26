//! quic_h3: Full bidirectional QUIC v1 (RFC 9000, ngtcp2 + ngtcp2_crypto_boringssl)
//! handshake + HTTP/3 (RFC 9114, h3_session) GET /healthz -> 200 ok-h3 exchange
//! over in-memory QUIC UDP datagrams using one shared AWS-LC build.

const std = @import("std");
const assert = std.debug.assert;
const build_options = @import("build_options");
const tls = @import("tls");
const c_cores = @import("c_cores.zig");
const c = c_cores.c;
const h3_session = @import("http_framing").h3_session;

pub const Field = h3_session.Field;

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

/// One request field kept until the request ends, or the fact that it came twice.
pub const RequestField = struct {
    bytes: ?[]u8 = null,
    duplicate: bool = false,

    /// The session bounds the field, so the copy is bounded too.
    fn set(self: *RequestField, bytes: []const u8) error{OutOfMemory}!void {
        if (self.bytes != null) {
            self.duplicate = true;
            return;
        }
        self.bytes = try std.heap.c_allocator.dupe(u8, bytes);
    }

    fn value(self: RequestField) ?[]const u8 {
        return if (self.duplicate) null else self.bytes;
    }

    pub fn deinit(self: *RequestField) void {
        if (self.bytes) |bytes| std.heap.c_allocator.free(bytes);
        self.* = .{};
    }
};

pub const PeerCtx = struct {
    io: ?std.Io = null,
    conn: ?*c.ngtcp2_conn = null,
    h3: ?*h3_session.Connection = null,
    ssl: ?*c.SSL = null,
    conn_ref: c.ngtcp2_crypto_conn_ref = undefined,
    is_server: bool = false,
    h3_bound: bool = false,
    /// The connection window, not a stream's, stopped the last write.
    connection_blocked: bool = false,

    dispatch_fn: ?H3DispatchFn = null,
    request_fn: ?H3RequestFn = null,
    dispatch_ctx: ?*anyopaque = null,
    request_stream: ?i64 = null,
    /// The request stream was reset, so no response will finish it.
    request_failed: bool = false,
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
    /// The response stream failed, or the server will not process the request.
    resp_failed: bool = false,

    pub fn initH3(peer: *PeerCtx) error{OutOfMemory}!void {
        // The transport admits one request stream per connection.
        peer.h3 = try h3_session.Connection.create(std.heap.c_allocator, if (peer.is_server) .server else .client, .{});
    }

    pub fn deinitH3(peer: *PeerCtx) void {
        if (peer.h3) |h3| h3.destroy();
        peer.h3 = null;
        for ([_]*RequestField{ &peer.authority, &peer.host, &peer.authorization, &peer.traceparent, &peer.fetch_site, &peer.origin }) |field| {
            field.deinit();
        }
    }

    /// Sends a request without a body on a stream that the transport opened.
    pub fn sendRequest(peer: *PeerCtx, stream_id: i64, fields: []const Field) h3_session.OpenError!void {
        try peer.h3.?.sendRequest(@intCast(stream_id), fields, true);
        peer.request_stream = stream_id;
    }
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

fn storeRequestField(peer: *PeerCtx, key: []const u8, val: []const u8) error{OutOfMemory}!void {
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
        if (std.mem.eql(u8, key, ":authority")) try peer.authority.set(val);
        if (std.mem.eql(u8, key, "host")) try peer.host.set(val);
        if (std.mem.eql(u8, key, "authorization")) try peer.authorization.set(val);
        if (std.mem.eql(u8, key, "traceparent")) try peer.traceparent.set(val);
        if (std.mem.eql(u8, key, "sec-fetch-site")) try peer.fetch_site.set(val);
        if (std.mem.eql(u8, key, "origin")) try peer.origin.set(val);
        if (std.mem.eql(u8, key, "access-control-request-method")) peer.preflight = true;
        if (std.mem.eql(u8, key, "early-data") and std.mem.eql(u8, val, "1")) peer.early_data = true;
    }
}

pub fn responseBody(peer: *const PeerCtx) []const u8 {
    return if (peer.external_body) |owned| owned.bytes else if (peer.dispatch_fn != null or peer.request_fn != null or peer.invalid_target)
        peer.srv_resp_body[0..peer.srv_resp_body_len]
    else
        "ok-h3";
}

pub fn quicStreamClosed(_: ?*c.ngtcp2_conn, _: u32, stream_id: i64, _: u64, ctx: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const peer: *PeerCtx = @ptrCast(@alignCast(ctx.?));
    if (peer.request_stream == stream_id) peer.response_stream_closed = true;
    const h3 = peer.h3 orelse return 0;
    h3.streamClosed(@intCast(stream_id)) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}

pub fn quicStreamReset(_: ?*c.ngtcp2_conn, stream_id: i64, _: u64, _: u64, ctx: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const peer: *PeerCtx = @ptrCast(@alignCast(ctx.?));
    const h3 = peer.h3 orelse return 0;
    const incomplete = h3.peerReset(@intCast(stream_id)) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    if (incomplete) failStream(peer, stream_id, .request_cancelled) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}

/// ngtcp2 resets the stream itself. A critical stream must not end that way.
pub fn quicStopSending(_: ?*c.ngtcp2_conn, stream_id: i64, _: u64, ctx: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const peer: *PeerCtx = @ptrCast(@alignCast(ctx.?));
    const h3 = peer.h3 orelse return 0;
    h3.writeShut(@intCast(stream_id)) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}

pub fn streamCreditExtended(_: ?*c.ngtcp2_conn, stream_id: i64, _: u64, ctx: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const peer: *PeerCtx = @ptrCast(@alignCast(ctx.?));
    if (peer.h3) |h3| h3.unblocked(@intCast(stream_id));
    return 0;
}

/// Installs the callbacks that connect ngtcp2 streams to the HTTP/3 session.
pub fn setStreamCallbacks(cbs: *c.ngtcp2_callbacks) void {
    cbs.recv_stream_data = quicRecvStreamData;
    cbs.acked_stream_data_offset = quicAckedStreamDataOffset;
    cbs.stream_close = quicStreamClosed;
    cbs.stream_reset = quicStreamReset;
    cbs.recv_stop_sending = quicStopSending;
    cbs.extend_max_stream_data = streamCreditExtended;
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

const EventError = error{ CallbackFailure, OutOfMemory };

/// Resets one stream in both directions. The connection goes on.
fn failStream(peer: *PeerCtx, stream_id: i64, code: h3_session.ErrorCode) EventError!void {
    if (peer.request_stream == null) peer.request_stream = stream_id;
    if (peer.request_stream == stream_id) {
        if (peer.is_server) peer.request_failed = true else peer.resp_failed = true;
    }
    if (c.ngtcp2_conn_shutdown_stream(peer.conn, 0, stream_id, @backingInt(code)) != 0) return error.CallbackFailure;
}

fn serverEvent(peer: *PeerCtx, event: h3_session.Event) EventError!void {
    switch (event) {
        .field => |field| {
            if (peer.request_stream == null) peer.request_stream = @intCast(field.stream);
            if (field.section == .head) try storeRequestField(peer, field.name, field.value);
        },
        .end => |end| try respond(peer, end.stream),
        .section_too_large => |refused| {
            peer.request_stream = @intCast(refused.stream);
            peer.response_submitted = true;
            peer.h3.?.sendResponse(refused.stream, &.{.{ .name = ":status", .value = "431" }}, true) catch
                return failStream(peer, @intCast(refused.stream), .excessive_load);
            // The response does not depend on the rest of the request.
            if (c.ngtcp2_conn_shutdown_stream_read(peer.conn, 0, @intCast(refused.stream), @backingInt(h3_session.ErrorCode.no_error)) != 0)
                return error.CallbackFailure;
        },
        .stream_error => |failed| try failStream(peer, @intCast(failed.stream), failed.code),
        .stop_sending => |unwanted| try stopSending(peer, unwanted.stream, unwanted.code),
        // Request bodies are not used, and their flow control credit is not
        // returned: a body beyond the initial window waits for the deadline.
        .data, .section_end, .settings, .goaway => {},
    }
}

fn stopSending(peer: *PeerCtx, stream: h3_session.StreamId, code: h3_session.ErrorCode) EventError!void {
    if (c.ngtcp2_conn_shutdown_stream_read(peer.conn, 0, @intCast(stream), @backingInt(code)) != 0) return error.CallbackFailure;
}

/// Answers the connection's request, which is complete.
fn respond(peer: *PeerCtx, stream: h3_session.StreamId) EventError!void {
    const h3 = peer.h3.?;
    assert(peer.request_stream == @as(i64, stream) and !peer.response_submitted);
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
        const ssl = peer.ssl orelse return error.CallbackFailure;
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
    var fields: [7]Field = undefined;
    var count: usize = 2;
    fields[0] = .{ .name = ":status", .value = status_slice };
    fields[1] = .{ .name = "content-type", .value = "text/plain" };
    if (metadata.challenge_bearer) {
        fields[count] = .{ .name = "www-authenticate", .value = "Bearer" };
        count += 1;
    }
    if (metadata.allow_origin) |origin| {
        fields[count] = .{ .name = "access-control-allow-origin", .value = origin };
        count += 1;
    }
    if (metadata.preflight) {
        fields[count] = .{ .name = "access-control-allow-headers", .value = "Authorization" };
        count += 1;
        fields[count] = .{ .name = "access-control-allow-methods", .value = "GET, POST, OPTIONS" };
        count += 1;
    }
    if (metadata.retry_after_one_second) {
        fields[count] = .{ .name = "retry-after", .value = "1" };
        count += 1;
    }
    // A HEAD response has no body, whatever the handler returned.
    const body = if (std.mem.eql(u8, method, "HEAD")) "" else responseBody(peer);
    const sent = if (h3.sendResponse(stream, fields[0..count], false)) h3.sendBody(stream, body, true) else |err| err;
    if (metadata.on_handoff) |finish| finish(peer.dispatch_ctx, if (sent) true else |_| false);
    sent catch return failStream(peer, @intCast(stream), .internal_error);
    announceLastRequest(peer);
}

/// The transport admits one request per connection. This tells the client to
/// open a new connection for the next one instead of waiting for stream credit.
fn announceLastRequest(peer: *PeerCtx) void {
    const h3 = peer.h3.?;
    if (!peer.is_server or !peer.h3_bound or !peer.response_submitted or h3.own_goaway != null) return;
    // Only a full control stream stops it, and then the client learns nothing.
    h3.sendGoaway(h3.next_request) catch {};
}

pub fn clientEvent(peer: *PeerCtx, event: h3_session.Event) (EventError || error{H3ResponseTooLarge})!void {
    switch (event) {
        .field => |field| if (field.section == .head and std.mem.eql(u8, field.name, ":status")) {
            const n = @min(field.value.len, peer.resp_status.len);
            @memcpy(peer.resp_status[0..n], field.value[0..n]);
            peer.resp_status_len = n;
        },
        .data => |data| {
            if (!peer.discard_body) {
                if (data.bytes.len > peer.resp_body.len - peer.resp_body_len) {
                    peer.resp_body_overflow = true;
                    return error.H3ResponseTooLarge;
                }
                @memcpy(peer.resp_body[peer.resp_body_len..][0..data.bytes.len], data.bytes);
                peer.resp_body_len += data.bytes.len;
            }
            try returnCredit(peer, @intCast(data.stream), data.bytes.len);
        },
        .end => peer.resp_done = true,
        .stream_error => |failed| try failStream(peer, @intCast(failed.stream), failed.code),
        .stop_sending => |unwanted| try stopSending(peer, unwanted.stream, unwanted.code),
        .goaway => |goaway| if (peer.request_stream) |stream| {
            if (stream >= goaway.id) peer.resp_failed = true;
        },
        .section_end, .section_too_large, .settings => {},
    }
}

/// Lets the peer send `len` more octets, now that these are consumed.
fn returnCredit(peer: *PeerCtx, stream_id: i64, len: usize) error{CallbackFailure}!void {
    const conn = peer.conn orelse return;
    if (c.ngtcp2_conn_extend_max_stream_offset(conn, stream_id, len) != 0) return error.CallbackFailure;
    c.ngtcp2_conn_extend_max_offset(conn, len);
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
    const bytes: []const u8 = if (datalen == 0) "" else data[0..datalen];
    const fin = flags & c.NGTCP2_STREAM_DATA_FLAG_FIN != 0;
    var incoming = h3.receive(c.ngtcp2_conn_get_timestamp(conn), @intCast(stream_id), bytes, fin);
    while (incoming.next() catch return c.NGTCP2_ERR_CALLBACK_FAILURE) |event| {
        (if (peer.is_server) serverEvent(peer, event) else clientEvent(peer, event)) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    }
    returnCredit(peer, stream_id, datalen - incoming.data_octets) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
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
    // Response bodies are released with the connection, not piece by piece.
    _ = h3.acknowledged(@intCast(stream_id), datalen);
    return 0;
}

pub fn bindH3ControlStreams(peer: *PeerCtx) !void {
    if (peer.h3_bound) return;
    const conn = peer.conn.?;
    const h3 = peer.h3.?;

    var ids: [3]i64 = undefined;
    for (&ids) |*id| if (c.ngtcp2_conn_open_uni_stream(conn, id, null) != 0) return error.QuicStreamOpenFailed;
    h3.bind(@intCast(ids[0]), @intCast(ids[1]), @intCast(ids[2]));
    peer.h3_bound = true;
    announceLastRequest(peer);
}

pub fn accountStreamWrite(peer: *PeerCtx, stream_id: i64, result: isize, consumed: isize) !void {
    if (result < 0 and stream_id < 0) return error.QuicWriteFailed;
    const h3 = peer.h3.?;
    switch (result) {
        // Only a stream that ran out of its own credit hears of new credit.
        c.NGTCP2_ERR_STREAM_DATA_BLOCKED => if (peer.conn != null and c.ngtcp2_conn_get_max_data_left2(peer.conn) == 0) {
            peer.connection_blocked = true;
        } else h3.blocked(@intCast(stream_id)),
        c.NGTCP2_ERR_STREAM_SHUT_WR, c.NGTCP2_ERR_STREAM_NOT_FOUND => {
            h3.writeShut(@intCast(stream_id)) catch return error.H3WriteFailed;
            if (peer.request_stream == stream_id) peer.response_stream_closed = true;
        },
        else => {
            if (result < 0 and result != c.NGTCP2_ERR_WRITE_MORE) return error.QuicWriteFailed;
            if (stream_id >= 0 and consumed >= 0 and result != 0) h3.wrote(@intCast(stream_id), @intCast(consumed));
        },
    }
}

/// Writes one packet with HTTP/3 octets if there are any, and accounts for
/// them. Returns its length, or null when a stream could not be written and the
/// caller should try again.
pub fn writePacket(peer: *PeerCtx, packet: []u8, ts: u64) !?usize {
    var pi = std.mem.zeroes(c.ngtcp2_pkt_info);
    var slices: [4][]const u8 = undefined;
    const write = if (peer.h3_bound and !peer.connection_blocked) peer.h3.?.nextWrite(&slices) else null;
    const w = write orelse {
        const n = c.ngtcp2_conn_write_pkt(peer.conn, null, &pi, packet.ptr, packet.len, ts);
        if (n < 0) return error.QuicWriteFailed;
        return @intCast(n);
    };
    var vectors: [slices.len]c.ngtcp2_vec = undefined;
    for (vectors[0..w.count], slices[0..w.count]) |*vector, slice| vector.* = .{ .base = @constCast(slice.ptr), .len = slice.len };
    const flags: u32 = if (w.fin) c.NGTCP2_WRITE_STREAM_FLAG_FIN else c.NGTCP2_WRITE_STREAM_FLAG_NONE;
    const stream_id: i64 = @intCast(w.stream);
    var consumed: isize = -1;
    const n = c.ngtcp2_conn_writev_stream(peer.conn, null, &pi, packet.ptr, packet.len, &consumed, flags, stream_id, &vectors, w.count, ts);
    try accountStreamWrite(peer, stream_id, n, consumed);
    return if (n < 0) null else @intCast(n);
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
    peer.connection_blocked = false;
    for (0..16) |_| {
        const len = try writePacket(peer, &pkt_buf, ts) orelse continue;
        if (len == 0) break;
        const dg = [_]core_io.Datagram{.{ .peer = dest_addr, .data = pkt_buf[0..len] }};
        _ = try sock.sendBatch(io, &dg);
    }
}

/// The reason to close with, once the HTTP/3 session has failed.
pub fn h3CloseReason(peer: *const PeerCtx) ?c.ngtcp2_ccerr {
    const h3 = peer.h3 orelse return null;
    const code = h3.failure orelse return null;
    var reason: c.ngtcp2_ccerr = undefined;
    c.ngtcp2_ccerr_default(&reason);
    c.ngtcp2_ccerr_set_application_error(&reason, @backingInt(code), null, 0);
    return reason;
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
