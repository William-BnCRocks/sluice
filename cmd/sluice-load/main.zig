//! sluice-load: Multi-threaded single-binary direct-TLS 1.3 load testing CLI
//! supporting HTTP/1.1, HTTP/2 (ALPN `h2` via nghttp2), and HTTP/3 / QUIC v1
//! over UDP (`--proto h3`), persistent connection reuse (`--keep-alive`),
//! optional mTLS client certificates, atomic request work-stealing, and
//! real-time p50/p95/p99 latency reporting via `telemetry.LatencyHistogram`.

const std = @import("std");
const build_options = @import("build_options");
const core_io = @import("core_io");
const tls = @import("tls");
const pki = @import("pki");
const http_wire = @import("http_wire");
const telemetry = @import("telemetry");

const c = http_wire.c_cores.c;

const concurrency_max: u32 = 64;

const Proto = enum { h1, h2, h3 };

var g_next_req: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
var g_ok_2xx: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
var g_status_3xx: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
var g_status_4xx: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
var g_status_429: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
var g_status_5xx: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
var g_errors: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
var g_hist = telemetry.LatencyHistogram{};
var g_hist_lock: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);

fn recordSample(status: u16, dur_ns: u64) void {
    if (status == 429) {
        _ = g_status_429.fetchAdd(1, .monotonic);
    } else if (status >= 200 and status < 300) {
        _ = g_ok_2xx.fetchAdd(1, .monotonic);
    } else if (status >= 300 and status < 400) {
        _ = g_status_3xx.fetchAdd(1, .monotonic);
    } else if (status >= 400 and status < 500) {
        _ = g_status_4xx.fetchAdd(1, .monotonic);
    } else if (status >= 500) {
        _ = g_status_5xx.fetchAdd(1, .monotonic);
    } else {
        _ = g_errors.fetchAdd(1, .monotonic);
    }

    while (g_hist_lock.cmpxchgWeak(0, 1, .acquire, .monotonic) != null) {
        std.atomic.spinLoopHint();
    }
    defer g_hist_lock.store(0, .release);
    g_hist.record(dur_ns);
}

fn parseIpv4(raw: []const u8) ![4]u8 {
    var out: [4]u8 = undefined;
    var it = std.mem.splitScalar(u8, raw, '.');
    var idx: usize = 0;
    while (it.next()) |part| {
        if (idx >= 4) return error.InvalidIpv4;
        out[idx] = std.fmt.parseInt(u8, part, 10) catch return error.InvalidIpv4;
        idx += 1;
    }
    if (idx != 4) return error.InvalidIpv4;
    return out;
}

fn parseH1Status(raw: []const u8) u16 {
    const sp1 = std.mem.indexOfScalar(u8, raw, ' ') orelse return 0;
    if (sp1 + 4 > raw.len) return 0;
    return std.fmt.parseInt(u16, raw[sp1 + 1 .. sp1 + 4], 10) catch 0;
}

fn parseContentLength(head: []const u8) usize {
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        if (line.len == 0) break;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const k = std.mem.trim(u8, line[0..colon], " \t");
        if (std.ascii.eqlIgnoreCase(k, "Content-Length")) {
            const v = std.mem.trim(u8, line[colon + 1 ..], " \t");
            return std.fmt.parseInt(usize, v, 10) catch 0;
        }
    }
    return 0;
}

fn readOneH1Response(ssl: *c.SSL, resp_buf: []u8) u16 {
    var total: usize = 0;
    var header_end: ?usize = null;
    var expected_total: usize = 0;

    for (0..64) |_| {
        if (total >= resp_buf.len) break;
        const n = c.SSL_read(ssl, resp_buf[total..].ptr, @intCast(resp_buf.len - total));
        if (n <= 0) break;
        total += @intCast(n);
        if (header_end == null) {
            if (std.mem.indexOf(u8, resp_buf[0..total], "\r\n\r\n")) |pos| {
                header_end = pos + 4;
                const cl = parseContentLength(resp_buf[0..pos]);
                expected_total = pos + 4 + cl;
            }
        }
        if (header_end != null and total >= expected_total) break;
    }
    if (total == 0) return 0;
    return parseH1Status(resp_buf[0..total]);
}

const H2ClientState = struct {
    status: u16 = 0,
    done: bool = false,
};

fn h2CliOnHeader(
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
    const st: *H2ClientState = @ptrCast(@alignCast(user_data.?));
    if (std.mem.eql(u8, name[0..namelen], ":status")) {
        st.status = std.fmt.parseInt(u16, value[0..valuelen], 10) catch 0;
    }
    return 0;
}

fn h2CliOnStreamClose(
    _: ?*c.nghttp2_session,
    _: i32,
    _: u32,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    const st: *H2ClientState = @ptrCast(@alignCast(user_data.?));
    st.done = true;
    return 0;
}

fn makeH2Nv(name: []const u8, value: []const u8) c.nghttp2_nv {
    return .{
        .name = @constCast(name.ptr),
        .value = @constCast(value.ptr),
        .namelen = name.len,
        .valuelen = value.len,
        .flags = c.NGHTTP2_NV_FLAG_NONE,
    };
}

fn runOneH2OnSession(sess: ?*c.nghttp2_session, ssl: *c.SSL, st: *H2ClientState, sni: []const u8, path: []const u8) u16 {
    st.status = 0;
    st.done = false;
    var hdrs = [_]c.nghttp2_nv{
        makeH2Nv(":method", "GET"),
        makeH2Nv(":scheme", "https"),
        makeH2Nv(":authority", sni),
        makeH2Nv(":path", path),
    };
    if (c.nghttp2_submit_request2(sess, null, &hdrs, hdrs.len, null, null) < 0) return 0;

    var rx_buf: [8192]u8 = undefined;
    for (0..32) |_| {
        while (true) {
            var out_ptr: [*c]const u8 = null;
            const n = c.nghttp2_session_mem_send2(sess, &out_ptr);
            if (n <= 0) break;
            if (c.SSL_write(ssl, out_ptr, @intCast(n)) <= 0) return st.status;
        }
        if (st.done) break;
        const r = c.SSL_read(ssl, &rx_buf, rx_buf.len);
        if (r <= 0) break;
        if (c.nghttp2_session_mem_recv2(sess, &rx_buf, @intCast(r)) < 0) break;
    }
    return st.status;
}

fn runOneH2(ssl: *c.SSL, sni: []const u8, path: []const u8) u16 {
    var st = H2ClientState{};
    var cbs: ?*c.nghttp2_session_callbacks = null;
    if (c.nghttp2_session_callbacks_new(&cbs) != 0) return 0;
    defer c.nghttp2_session_callbacks_del(cbs);
    c.nghttp2_session_callbacks_set_on_header_callback(cbs, h2CliOnHeader);
    c.nghttp2_session_callbacks_set_on_stream_close_callback(cbs, h2CliOnStreamClose);

    var sess: ?*c.nghttp2_session = null;
    if (c.nghttp2_session_client_new(&sess, cbs, &st) != 0) return 0;
    defer c.nghttp2_session_del(sess);

    _ = c.nghttp2_submit_settings(sess, c.NGHTTP2_FLAG_NONE, null, 0);
    return runOneH2OnSession(sess, ssl, &st, sni, path);
}

fn resolveVerifyName(host: []const u8, sni: []const u8, sni_explicit: bool) []const u8 {
    if (sni_explicit) return sni;
    return host;
}

fn buildLoadTlsCtx(
    io: std.Io,
    cacert: ?[]const u8,
    cert: ?[]const u8,
    key: ?[]const u8,
    verify_peer: bool,
) !*anyopaque {
    const ssl_ctx_raw = try tls.ctx.createClientCtx(.{
        .verify_peer = verify_peer,
        .use_default_verify_paths = verify_peer and cacert == null,
        .insecure_skip_verify = !verify_peer,
    });
    errdefer tls.ctx.freeCtx(ssl_ctx_raw);
    try pki.x509.loadPemFilesIntoSslCtx(io, ssl_ctx_raw, cacert, cert, key);
    return ssl_ctx_raw;
}

fn buildLoadH3Ctx(
    io: std.Io,
    cacert: ?[]const u8,
    cert: ?[]const u8,
    key: ?[]const u8,
    verify_peer: bool,
) !http_wire.quic_h3.H3ClientContext {
    const h3_ctx = try http_wire.quic_h3.initH3ClientContext(.{
        .verify_peer = verify_peer,
        .use_default_verify_paths = verify_peer and cacert == null,
        .insecure_skip_verify = !verify_peer,
    });
    errdefer http_wire.quic_h3.deinitH3ClientContext(h3_ctx);
    try pki.x509.loadPemFilesIntoSslCtx(io, h3_ctx.rawCtx(), cacert, cert, key);
    return h3_ctx;
}

const WorkerCtx = struct {
    io: std.Io,
    ip: [4]u8,
    port: u16,
    verify_name: []const u8,
    verify_peer: bool,
    path: []const u8,
    proto: Proto,
    keep_alive: bool,
    total_requests: u32,
    ssl_ctx: ?*c.SSL_CTX = null,
    h3_ctx: ?http_wire.quic_h3.H3ClientContext = null,
};

fn workerH3(ctx: WorkerCtx) void {
    while (true) {
        const idx = g_next_req.fetchAdd(1, .acq_rel);
        if (idx >= ctx.total_requests) break;

        const t0 = std.Io.Clock.awake.now(ctx.io);
        const status = http_wire.quic_h3.h3GetStatus(ctx.io, ctx.port, ctx.path, .{
            .server_ip = ctx.ip,
            .server_name = ctx.verify_name,
            .verify_peer = ctx.verify_peer,
            .insecure_skip_verify = !ctx.verify_peer,
            .client_ctx = ctx.h3_ctx,
        }) catch {
            _ = g_errors.fetchAdd(1, .monotonic);
            continue;
        };
        const t1 = std.Io.Clock.awake.now(ctx.io);
        const dur_ns: u64 = @intCast(@max(1, t0.durationTo(t1).nanoseconds));
        recordSample(status, dur_ns);
    }
}

fn workerKeepAlive(ctx: WorkerCtx) void {
    var req_buf: [1024]u8 = undefined;
    const h1_req = std.fmt.bufPrint(
        &req_buf,
        "GET {s} HTTP/1.1\r\nHost: {s}\r\nConnection: keep-alive\r\n\r\n",
        .{ ctx.path, ctx.verify_name },
    ) catch return;

    var resp_buf: [4096]u8 = undefined;

    var stream = core_io.os_driver.TcpStream.connect(ctx.io, .{ .ip_v4 = ctx.ip, .port = ctx.port }) catch {
        while (g_next_req.fetchAdd(1, .acq_rel) < ctx.total_requests) {
            _ = g_errors.fetchAdd(1, .monotonic);
        }
        return;
    };
    defer stream.close(ctx.io);

    const ssl = c.SSL_new(ctx.ssl_ctx orelse return) orelse return;
    defer c.SSL_free(ssl);
    tls.ctx.bindPeerIdentity(ssl, ctx.verify_name, ctx.verify_peer) catch {
        while (g_next_req.fetchAdd(1, .acq_rel) < ctx.total_requests) {
            _ = g_errors.fetchAdd(1, .monotonic);
        }
        return;
    };
    if (build_options.enable_h2 and ctx.proto == .h2) {
        const alpn = "\x02h2";
        _ = c.SSL_set_alpn_protos(ssl, alpn.ptr, alpn.len);
    } else {
        const alpn = "\x08http/1.1";
        _ = c.SSL_set_alpn_protos(ssl, alpn.ptr, alpn.len);
    }

    if (c.SSL_set_fd(ssl, stream.handle()) != 1 or c.SSL_connect(ssl) != 1) {
        while (g_next_req.fetchAdd(1, .acq_rel) < ctx.total_requests) {
            _ = g_errors.fetchAdd(1, .monotonic);
        }
        return;
    }
    defer _ = c.SSL_shutdown(ssl);

    if (build_options.enable_h2 and ctx.proto == .h2) {
        var st = H2ClientState{};
        var cbs: ?*c.nghttp2_session_callbacks = null;
        if (c.nghttp2_session_callbacks_new(&cbs) != 0) return;
        defer c.nghttp2_session_callbacks_del(cbs);
        c.nghttp2_session_callbacks_set_on_header_callback(cbs, h2CliOnHeader);
        c.nghttp2_session_callbacks_set_on_stream_close_callback(cbs, h2CliOnStreamClose);

        var sess: ?*c.nghttp2_session = null;
        if (c.nghttp2_session_client_new(&sess, cbs, &st) != 0) return;
        defer c.nghttp2_session_del(sess);
        _ = c.nghttp2_submit_settings(sess, c.NGHTTP2_FLAG_NONE, null, 0);

        while (true) {
            const idx = g_next_req.fetchAdd(1, .acq_rel);
            if (idx >= ctx.total_requests) break;

            const t0 = std.Io.Clock.awake.now(ctx.io);
            const status = runOneH2OnSession(sess, ssl, &st, ctx.verify_name, ctx.path);
            const t1 = std.Io.Clock.awake.now(ctx.io);
            const dur_ns: u64 = @intCast(@max(1, t0.durationTo(t1).nanoseconds));
            recordSample(status, dur_ns);
        }
    } else {
        while (true) {
            const idx = g_next_req.fetchAdd(1, .acq_rel);
            if (idx >= ctx.total_requests) break;

            const t0 = std.Io.Clock.awake.now(ctx.io);
            var status: u16 = 0;
            if (c.SSL_write(ssl, h1_req.ptr, @intCast(h1_req.len)) > 0) {
                status = readOneH1Response(ssl, &resp_buf);
            }
            const t1 = std.Io.Clock.awake.now(ctx.io);
            const dur_ns: u64 = @intCast(@max(1, t0.durationTo(t1).nanoseconds));
            recordSample(status, dur_ns);
        }
    }
}

fn workerMain(ctx: WorkerCtx) void {
    if (ctx.proto == .h3) {
        workerH3(ctx);
        return;
    }
    if (ctx.keep_alive) {
        workerKeepAlive(ctx);
        return;
    }

    var req_buf: [1024]u8 = undefined;
    const h1_req = std.fmt.bufPrint(
        &req_buf,
        "GET {s} HTTP/1.1\r\nHost: {s}\r\nConnection: close\r\n\r\n",
        .{ ctx.path, ctx.verify_name },
    ) catch return;

    var resp_buf: [4096]u8 = undefined;

    while (true) {
        const idx = g_next_req.fetchAdd(1, .acq_rel);
        if (idx >= ctx.total_requests) break;

        const t0 = std.Io.Clock.awake.now(ctx.io);
        var stream = core_io.os_driver.TcpStream.connect(ctx.io, .{ .ip_v4 = ctx.ip, .port = ctx.port }) catch {
            _ = g_errors.fetchAdd(1, .monotonic);
            continue;
        };
        defer stream.close(ctx.io);

        const ssl = c.SSL_new(ctx.ssl_ctx orelse {
            _ = g_errors.fetchAdd(1, .monotonic);
            continue;
        }) orelse {
            _ = g_errors.fetchAdd(1, .monotonic);
            continue;
        };
        defer c.SSL_free(ssl);

        tls.ctx.bindPeerIdentity(ssl, ctx.verify_name, ctx.verify_peer) catch {
            _ = g_errors.fetchAdd(1, .monotonic);
            continue;
        };
        if (build_options.enable_h2 and ctx.proto == .h2) {
            const alpn = "\x02h2";
            _ = c.SSL_set_alpn_protos(ssl, alpn.ptr, alpn.len);
        } else {
            const alpn = "\x08http/1.1";
            _ = c.SSL_set_alpn_protos(ssl, alpn.ptr, alpn.len);
        }

        if (c.SSL_set_fd(ssl, stream.handle()) != 1 or c.SSL_connect(ssl) != 1) {
            _ = g_errors.fetchAdd(1, .monotonic);
            continue;
        }

        var status: u16 = 0;
        if (build_options.enable_h2 and ctx.proto == .h2) {
            status = runOneH2(ssl, ctx.verify_name, ctx.path);
        } else {
            if (c.SSL_write(ssl, h1_req.ptr, @intCast(h1_req.len)) > 0) {
                const n = c.SSL_read(ssl, &resp_buf, resp_buf.len);
                if (n > 0) status = parseH1Status(resp_buf[0..@intCast(n)]);
            }
        }
        _ = c.SSL_shutdown(ssl);

        const t1 = std.Io.Clock.awake.now(ctx.io);
        const dur_ns: u64 = @intCast(@max(1, t0.durationTo(t1).nanoseconds));
        recordSample(status, dur_ns);
    }
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var host: []const u8 = "127.0.0.1";
    var port: u16 = 8443;
    var path: []const u8 = "/healthz";
    var sni: []const u8 = "localhost";
    var sni_explicit = false;
    var proto: Proto = .h1;
    var keep_alive = false;
    var concurrency: u32 = 4;
    var total_requests: u32 = 100;
    var insecure = false;
    var cacert: ?[]const u8 = null;
    var cert: ?[]const u8 = null;
    var key: ?[]const u8 = null;
    var show_help = false;

    var arg_buf: [8192]u8 = undefined;
    var arg_fba = std.heap.FixedBufferAllocator.init(&arg_buf);
    var args = try init.minimal.args.iterateAllocator(arg_fba.allocator());
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            show_help = true;
        } else if (std.mem.eql(u8, arg, "--host")) {
            if (args.next()) |v| host = v;
        } else if (std.mem.eql(u8, arg, "--port")) {
            if (args.next()) |v| port = std.fmt.parseInt(u16, v, 10) catch 8443;
        } else if (std.mem.eql(u8, arg, "--path")) {
            if (args.next()) |v| path = v;
        } else if (std.mem.eql(u8, arg, "--sni")) {
            if (args.next()) |v| {
                sni = v;
                sni_explicit = true;
            }
        } else if (std.mem.eql(u8, arg, "--proto")) {
            if (args.next()) |v| {
                if (std.mem.eql(u8, v, "h2")) {
                    proto = .h2;
                } else if (std.mem.eql(u8, v, "h3")) {
                    proto = .h3;
                } else {
                    proto = .h1;
                }
            }
        } else if (std.mem.eql(u8, arg, "--keep-alive") or std.mem.eql(u8, arg, "-k")) {
            keep_alive = true;
        } else if (std.mem.eql(u8, arg, "--concurrency") or std.mem.eql(u8, arg, "-c")) {
            if (args.next()) |v| {
                const parsed = std.fmt.parseInt(u32, v, 10) catch 4;
                concurrency = std.math.clamp(parsed, 1, concurrency_max);
            }
        } else if (std.mem.eql(u8, arg, "--requests") or std.mem.eql(u8, arg, "-n")) {
            if (args.next()) |v| total_requests = @max(1, std.fmt.parseInt(u32, v, 10) catch 100);
        } else if (std.mem.eql(u8, arg, "--insecure")) {
            insecure = true;
        } else if (std.mem.eql(u8, arg, "--cacert")) {
            cacert = args.next();
        } else if (std.mem.eql(u8, arg, "--cert")) {
            cert = args.next();
        } else if (std.mem.eql(u8, arg, "--key")) {
            key = args.next();
        }
    }

    if (show_help) {
        std.debug.print(
            "sluice-load — multi-threaded direct-TLS 1.3 HTTP/1.1, HTTP/2 & HTTP/3 load testing CLI\n" ++
                "Usage: sluice-load --host <ipv4> --port <port> --path <path> [--proto h1|h2|h3]\n" ++
                "                   [-k|--keep-alive] [-c|--concurrency <1..64>] [-n|--requests <n>]\n" ++
                "                   [--insecure] [--cacert <pem>] [--cert <pem>] [--key <pem>]\n",
            .{},
        );
        return;
    }

    if (!build_options.enable_tls) return error.TlsDisabled;
    if (proto == .h2 and !build_options.enable_h2) return error.Http2Disabled;
    if (proto == .h3 and !build_options.enable_quic) return error.QuicDisabled;

    const ip = try parseIpv4(host);
    const verify_peer = (cacert != null or !insecure);
    const verify_name = resolveVerifyName(host, sni, sni_explicit);
    var ssl_ctx_raw: ?*anyopaque = null;
    defer if (ssl_ctx_raw) |raw| tls.ctx.freeCtx(raw);
    var h3_ctx: ?http_wire.quic_h3.H3ClientContext = null;
    defer if (h3_ctx) |cctx| http_wire.quic_h3.deinitH3ClientContext(cctx);
    if (proto == .h3) {
        h3_ctx = try buildLoadH3Ctx(io, cacert, cert, key, verify_peer);
    } else {
        ssl_ctx_raw = try buildLoadTlsCtx(io, cacert, cert, key, verify_peer);
    }

    const start_ts = std.Io.Clock.awake.now(io);

    var threads: [concurrency_max]?std.Thread = @splat(null);
    const wctx = WorkerCtx{
        .io = io,
        .ip = ip,
        .port = port,
        .verify_name = verify_name,
        .verify_peer = verify_peer,
        .path = path,
        .proto = proto,
        .keep_alive = keep_alive,
        .total_requests = total_requests,
        .ssl_ctx = if (ssl_ctx_raw) |raw| @ptrCast(@alignCast(raw)) else null,
        .h3_ctx = h3_ctx,
    };

    for (0..concurrency) |i| {
        threads[i] = try std.Thread.spawn(.{}, workerMain, .{wctx});
    }
    for (0..concurrency) |i| {
        if (threads[i]) |t| t.join();
    }

    const end_ts = std.Io.Clock.awake.now(io);
    const wall_ns: u64 = @intCast(@max(1, start_ts.durationTo(end_ts).nanoseconds));
    const wall_ms_whole = wall_ns / 1_000_000;
    const rps: u64 = (@as(u64, total_requests) * 1_000_000_000) / wall_ns;

    const p50_us = g_hist.percentileUpperNs(50) / 1_000;
    const p95_us = g_hist.percentileUpperNs(95) / 1_000;
    const p99_us = g_hist.percentileUpperNs(99) / 1_000;

    std.debug.print(
        "sluice-load summary ({s}, keep_alive={any}, concurrency={d}, target=https://{s}:{d}{s}):\n" ++
            "  requests : {d} completed in {d} ms ({d} req/sec)\n" ++
            "  status   : 2xx={d} 3xx={d} 4xx={d} 429={d} 5xx={d} errors={d}\n" ++
            "  latency  : p50<={d}us p95<={d}us p99<={d}us\n",
        .{
            @tagName(proto),
            keep_alive,
            concurrency,
            host,
            port,
            path,
            total_requests,
            wall_ms_whole,
            rps,
            g_ok_2xx.load(.monotonic),
            g_status_3xx.load(.monotonic),
            g_status_4xx.load(.monotonic),
            g_status_429.load(.monotonic),
            g_status_5xx.load(.monotonic),
            g_errors.load(.monotonic),
            p50_us,
            p95_us,
            p99_us,
        },
    );
}

test "sluice-load resolveVerifyName uses requested host unless --sni is explicitly supplied" {
    try std.testing.expectEqualStrings("127.0.0.1", resolveVerifyName("127.0.0.1", "localhost", false));
    try std.testing.expectEqualStrings("api.internal", resolveVerifyName("127.0.0.1", "api.internal", true));
}

test "sluice-load buildLoadTlsCtx enforces peer identity verification and pins hybrid PQ groups" {
    if (comptime !build_options.enable_c_cores) return;
    const io = std.testing.io;

    var root_ca = try pki.x509.generateCa("Sluice Load Test Root", null, 1, 86400);
    defer root_ca.deinit();
    var dns_leaf = try pki.x509.issueLeaf(&root_ca, "api.sluice.test", "DNS:api.sluice.test", .server_auth, 10, 3600);
    defer dns_leaf.deinit();
    var ip_leaf = try pki.x509.issueLeaf(&root_ca, "127.0.0.1", "IP:127.0.0.1", .server_auth, 11, 3600);
    defer ip_leaf.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var pem_buf: [8192]u8 = undefined;
    const root_pem = try pki.x509.exportCertPem(root_ca.cert, &pem_buf);
    var ca_file = try tmp.dir.createFile(io, "root.pem", .{});
    try ca_file.writeStreamingAll(io, root_pem);
    ca_file.close(io);
    const ca_path = try tmp.dir.realPathFileAlloc(io, "root.pem", std.testing.allocator);
    defer std.testing.allocator.free(ca_path);

    const cli_raw = try buildLoadTlsCtx(io, ca_path, null, null, true);
    defer tls.ctx.freeCtx(cli_raw);
    const cli_ctx: *c.SSL_CTX = @ptrCast(@alignCast(cli_raw));

    const runPair = struct {
        fn check(srv_leaf: *pki.x509.KeyCertPair, client_ctx: *c.SSL_CTX, verify_name: []const u8) !void {
            const srv_raw = try tls.ctx.createServerCtx(.{});
            defer tls.ctx.freeCtx(srv_raw);
            const srv_ctx: *c.SSL_CTX = @ptrCast(@alignCast(srv_raw));
            try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(srv_ctx, @ptrCast(srv_leaf.cert)));
            try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_PrivateKey(srv_ctx, @ptrCast(srv_leaf.pkey)));

            const srv_ssl = c.SSL_new(srv_ctx) orelse return error.SslInitFailed;
            defer c.SSL_free(srv_ssl);
            const cli_ssl = c.SSL_new(client_ctx) orelse return error.SslInitFailed;
            defer c.SSL_free(cli_ssl);
            try tls.ctx.bindPeerIdentity(cli_ssl, verify_name, true);

            var srv_int: ?*c.BIO = null;
            var srv_net: ?*c.BIO = null;
            var cli_int: ?*c.BIO = null;
            var cli_net: ?*c.BIO = null;
            if (c.BIO_new_bio_pair(&srv_int, 16384, &srv_net, 16384) != 1) return error.BioPairFailed;
            defer _ = c.BIO_free(srv_net);
            if (c.BIO_new_bio_pair(&cli_int, 16384, &cli_net, 16384) != 1) return error.BioPairFailed;
            defer _ = c.BIO_free(cli_net);
            c.SSL_set_bio(srv_ssl, srv_int, srv_int);
            c.SSL_set_bio(cli_ssl, cli_int, cli_int);
            c.SSL_set_accept_state(srv_ssl);
            c.SSL_set_connect_state(cli_ssl);

            var srv_done = false;
            var cli_done = false;
            var buf: [4096]u8 = undefined;
            for (0..64) |_| {
                if (!cli_done) {
                    const rc = c.SSL_do_handshake(cli_ssl);
                    if (rc == 1) {
                        cli_done = true;
                    } else {
                        const err = c.SSL_get_error(cli_ssl, rc);
                        if (err != c.SSL_ERROR_WANT_READ and err != c.SSL_ERROR_WANT_WRITE) return error.TlsHandshakeFailed;
                    }
                }
                while (true) {
                    const n = c.BIO_read(cli_net, &buf, buf.len);
                    if (n <= 0) break;
                    _ = c.BIO_write(srv_net, &buf, n);
                }
                if (!srv_done) {
                    const rc = c.SSL_do_handshake(srv_ssl);
                    if (rc == 1) {
                        srv_done = true;
                    } else {
                        const err = c.SSL_get_error(srv_ssl, rc);
                        if (err != c.SSL_ERROR_WANT_READ and err != c.SSL_ERROR_WANT_WRITE) return error.TlsHandshakeFailed;
                    }
                }
                while (true) {
                    const n = c.BIO_read(srv_net, &buf, buf.len);
                    if (n <= 0) break;
                    _ = c.BIO_write(cli_net, &buf, n);
                }
                if (srv_done and cli_done) break;
            }
            if (!srv_done or !cli_done) return error.TlsHandshakeFailed;
            try std.testing.expectEqual(tls.ctx.hybrid_x25519_mlkem768_id, tls.ctx.negotiatedGroupId(cli_ssl));
        }
    }.check;

    try runPair(&dns_leaf, cli_ctx, "api.sluice.test");
    try std.testing.expectError(error.TlsHandshakeFailed, runPair(&dns_leaf, cli_ctx, "wrong.sluice.test"));
    try runPair(&ip_leaf, cli_ctx, "127.0.0.1");
    try std.testing.expectError(error.TlsHandshakeFailed, runPair(&ip_leaf, cli_ctx, "127.0.0.2"));
}
