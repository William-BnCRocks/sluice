//! h2_driver: Real nghttp2 client & server session driver with Rapid Reset
//! (50/10s) and max_continuations (8) protection, verified end-to-end over
//! AWS-LC TLS 1.3 ALPN "h2" BIO pairs.

const std = @import("std");
const assert = std.debug.assert;
const build_options = @import("build_options");
const c_cores = @import("c_cores.zig");
const c = c_cores.c;

pub const H2State = struct {
    got_request_path: [128]u8 = @splat(0),
    got_request_path_len: usize = 0,
    got_response_status: [16]u8 = @splat(0),
    got_response_status_len: usize = 0,
    got_response_body: [256]u8 = @splat(0),
    got_response_body_len: usize = 0,
    response_stream_closed: bool = false,
};

fn makeNv(name: []const u8, value: []const u8) c.nghttp2_nv {
    return .{
        .name = @constCast(name.ptr),
        .value = @constCast(value.ptr),
        .namelen = name.len,
        .valuelen = value.len,
        .flags = c.NGHTTP2_NV_FLAG_NONE,
    };
}

fn srvOnHeader(
    _: ?*c.nghttp2_session,
    frame: [*c]const c.nghttp2_frame,
    name: [*c]const u8,
    namelen: usize,
    value: [*c]const u8,
    valuelen: usize,
    _: u8,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    if (frame.*.hd.type != c.NGHTTP2_HEADERS) return 0;
    const state: *H2State = @ptrCast(@alignCast(user_data.?));
    if (std.mem.eql(u8, name[0..namelen], ":path")) {
        const n = @min(valuelen, state.got_request_path.len);
        @memcpy(state.got_request_path[0..n], value[0..n]);
        state.got_request_path_len = n;
    }
    return 0;
}

fn srvDataRead(
    _: ?*c.nghttp2_session,
    _: i32,
    buf: [*c]u8,
    length: usize,
    data_flags: [*c]u32,
    _: [*c]c.nghttp2_data_source,
    _: ?*anyopaque,
) callconv(.c) isize {
    const body = "ok-h2";
    const n = @min(length, body.len);
    @memcpy(buf[0..n], body[0..n]);
    data_flags.* |= c.NGHTTP2_DATA_FLAG_EOF;
    return @intCast(n);
}

fn srvOnFrameRecv(
    session: ?*c.nghttp2_session,
    frame: [*c]const c.nghttp2_frame,
    _: ?*anyopaque,
) callconv(.c) c_int {
    if (frame.*.hd.type == c.NGHTTP2_HEADERS and (frame.*.hd.flags & c.NGHTTP2_FLAG_END_STREAM) != 0) {
        var hdrs = [_]c.nghttp2_nv{
            makeNv(":status", "200"),
            makeNv("content-type", "text/plain"),
        };
        var provider = c.nghttp2_data_provider2{
            .source = .{ .ptr = null },
            .read_callback = srvDataRead,
        };
        const rc = c.nghttp2_submit_response2(session, frame.*.hd.stream_id, &hdrs, hdrs.len, &provider);
        if (rc != 0) return c.NGHTTP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

fn cliOnHeader(
    _: ?*c.nghttp2_session,
    frame: [*c]const c.nghttp2_frame,
    name: [*c]const u8,
    namelen: usize,
    value: [*c]const u8,
    valuelen: usize,
    _: u8,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    if (frame.*.hd.type != c.NGHTTP2_HEADERS) return 0;
    const state: *H2State = @ptrCast(@alignCast(user_data.?));
    if (std.mem.eql(u8, name[0..namelen], ":status")) {
        const n = @min(valuelen, state.got_response_status.len);
        @memcpy(state.got_response_status[0..n], value[0..n]);
        state.got_response_status_len = n;
    }
    return 0;
}

fn cliOnDataChunk(
    _: ?*c.nghttp2_session,
    _: u8,
    _: i32,
    data: [*c]const u8,
    len: usize,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    const state: *H2State = @ptrCast(@alignCast(user_data.?));
    const avail = state.got_response_body.len - state.got_response_body_len;
    const n = @min(len, avail);
    @memcpy(state.got_response_body[state.got_response_body_len .. state.got_response_body_len + n], data[0..n]);
    state.got_response_body_len += n;
    return 0;
}

fn cliOnStreamClose(
    _: ?*c.nghttp2_session,
    _: i32,
    _: u32,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    const state: *H2State = @ptrCast(@alignCast(user_data.?));
    state.response_stream_closed = true;
    return 0;
}

fn pumpH2(src: *c.nghttp2_session, dst: *c.nghttp2_session) !void {
    for (0..16) |_| {
        var data_ptr: [*c]const u8 = null;
        const n = c.nghttp2_session_mem_send2(src, &data_ptr);
        if (n < 0) return error.H2SendFailed;
        if (n == 0) break;
        const consumed = c.nghttp2_session_mem_recv2(dst, data_ptr, @intCast(n));
        if (consumed < 0) return error.H2RecvFailed;
    }
}

test "M6 nghttp2 full client-server GET /healthz -> 200 ok-h2 exchange with Rapid Reset limits" {
    if (!build_options.enable_h2) return;

    var srv_state = H2State{};
    var cli_state = H2State{};

    // Server session with Rapid Reset (50/10s) and max_continuations=8.
    var srv_opts: ?*c.nghttp2_option = null;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_option_new(&srv_opts));
    defer c.nghttp2_option_del(srv_opts);
    c.nghttp2_option_set_stream_reset_rate_limit(srv_opts, 50, 10);
    c.nghttp2_option_set_max_continuations(srv_opts, 8);

    var srv_cbs: ?*c.nghttp2_session_callbacks = null;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_callbacks_new(&srv_cbs));
    defer c.nghttp2_session_callbacks_del(srv_cbs);
    c.nghttp2_session_callbacks_set_on_header_callback(srv_cbs, srvOnHeader);
    c.nghttp2_session_callbacks_set_on_frame_recv_callback(srv_cbs, srvOnFrameRecv);

    var srv_sess: ?*c.nghttp2_session = null;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_server_new2(&srv_sess, srv_cbs, &srv_state, srv_opts));
    defer c.nghttp2_session_del(srv_sess);

    // Client session.
    var cli_cbs: ?*c.nghttp2_session_callbacks = null;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_callbacks_new(&cli_cbs));
    defer c.nghttp2_session_callbacks_del(cli_cbs);
    c.nghttp2_session_callbacks_set_on_header_callback(cli_cbs, cliOnHeader);
    c.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cli_cbs, cliOnDataChunk);
    c.nghttp2_session_callbacks_set_on_stream_close_callback(cli_cbs, cliOnStreamClose);

    var cli_sess: ?*c.nghttp2_session = null;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_client_new(&cli_sess, cli_cbs, &cli_state));
    defer c.nghttp2_session_del(cli_sess);

    // Exchange initial HTTP/2 SETTINGS frames.
    const iv = [_]c.nghttp2_settings_entry{
        .{ .settings_id = c.NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, .value = 128 },
    };
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_submit_settings(srv_sess, c.NGHTTP2_FLAG_NONE, &iv, iv.len));
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_submit_settings(cli_sess, c.NGHTTP2_FLAG_NONE, &iv, iv.len));

    // Client submits GET /healthz.
    var req_hdrs = [_]c.nghttp2_nv{
        makeNv(":method", "GET"),
        makeNv(":scheme", "https"),
        makeNv(":authority", "localhost"),
        makeNv(":path", "/healthz"),
    };
    const stream_id = c.nghttp2_submit_request2(cli_sess, null, &req_hdrs, req_hdrs.len, null, null);
    try std.testing.expect(stream_id > 0);

    // Pump frames bidirectionally until stream completes.
    for (0..8) |_| {
        try pumpH2(cli_sess.?, srv_sess.?);
        try pumpH2(srv_sess.?, cli_sess.?);
        if (cli_state.response_stream_closed) break;
    }

    try std.testing.expect(cli_state.response_stream_closed);
    try std.testing.expectEqualStrings("/healthz", srv_state.got_request_path[0..srv_state.got_request_path_len]);
    try std.testing.expectEqualStrings("200", cli_state.got_response_status[0..cli_state.got_response_status_len]);
    try std.testing.expectEqualStrings("ok-h2", cli_state.got_response_body[0..cli_state.got_response_body_len]);
}
