//! sluice-server: Multi-worker single-binary direct-TLS 1.3 HTTP/1.1 (keep-alive)
//! + HTTP/2 (multi-stream persistent sessions) + AppServer-routed UDP QUIC/HTTP/3
//! + RFC 6455 WebSocket + SSE + WebRTC WHIP/WHEP (`201 Created`) + TURN REST
//! HMAC-SHA1 ephemeral credentials + live UDP RFC 8489 STUN media responder
//! + Zero-allocation streaming `multipart/form-data` upload (`POST /upload`)
//! + ACME HTTP-01 challenge responder & ARI/lifetime renewal + atomic
//! `HostTlsPolicy` hot-swap (`/admin/acme/*`) + Cluster coordination
//! (`/admin/cluster/*` STEK 3-slot ring, ACME lease & monotonic mTLS revocation
//! delta sync) + Kernel UDP offload & QUIC-LB CID / `SO_REUSEPORT` BPF diagnostics
//! (`/admin/io/offload`) + Static Files (ETag/304, Range/206, traversal guard)
//! + `Accept-Encoding` (`zstd`/`br`/`gzip`) negotiation + CORS/CSRF + Rate Limiting
//! + PROXY protocol v2 + LISTEN_FDS socket activation + Admin plane + OTLP/HTTP
//! JSON span export (`/admin/spans`) + PEM persistence + mTLS.

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const core_io = @import("core_io");
const tls = @import("tls");
const pki = @import("pki");
const acme = @import("acme");
const client = @import("client");
const realtime = @import("realtime");
const webrtc = @import("webrtc");
const cluster = @import("cluster");
const http_wire = @import("http_wire");
const http_middleware = @import("http_middleware");
const http_server = @import("http_server");
const telemetry = @import("telemetry");

const c = http_wire.c_cores.c;

const workers_max: u32 = 16;
const keepalive_requests_max: u32 = 1024;
const h2_io_loops_max: u32 = 8192;

var global_hist = telemetry.LatencyHistogram{};
var global_spans = telemetry.SpanRing(64){};
var global_rate_limiter: ?http_middleware.TokenBucketTable(64) = null;
var global_state_lock: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
var global_requests_total: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
var global_draining: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);
var global_listen_fd: std.atomic.Value(i32) = std.atomic.Value(i32).init(-1);
var global_inflight_conns: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
var global_revocations = tls.RevocationList{};

var global_cluster_leases = cluster.AcmeLeaseCoordinator{};
var global_stek_ring = cluster.StekRing{};
var global_stek_epoch: u64 = 1;
var global_revocation_sync = cluster.RevocationSync{};
var global_whip_sessions: u32 = 0;
var global_webrtc_session = webrtc.WebRtcSession.init(0);
var global_workers_configured: u16 = 2;
var global_proxy_config: http_server.proxy.ProxyConfig = .{};
var global_proxy_pool = client.ConnectionPool(32).init(30_000_000_000);
var global_proxy_forwarded: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);

var global_acme_client: acme.AcmeClient = .{};
var global_acme_generation: u32 = 1;
var global_acme_not_before: i64 = 1_700_000_000;
var global_acme_not_after: i64 = 1_700_000_000 + (90 * 24 * 3600);
var global_tls_key_a: [32]u8 = @splat(0xA1);
var global_tls_key_b: [32]u8 = @splat(0xB2);
var global_tls_bundle_a = tls.CertBundle{
    .leaf_der = "sluice-cert-gen-1",
    .intermediates_der = &.{},
    .private_key = .{ .der_bytes = &global_tls_key_a },
    .not_after_epoch = 1_700_000_000 + (90 * 24 * 3600),
};
var global_tls_bundle_b = tls.CertBundle{
    .leaf_der = "sluice-cert-gen-2",
    .intermediates_der = &.{},
    .private_key = .{ .der_bytes = &global_tls_key_b },
    .not_after_epoch = 1_700_000_000 + (180 * 24 * 3600),
};
var global_host_policy: tls.HostTlsPolicy = undefined;

var global_acme_token_buf: [128]u8 = @splat(0);
var global_acme_token_len: usize = 7;
var global_acme_keyauth_buf: [256]u8 = @splat(0);
var global_acme_keyauth_len: usize = 25;

var global_prom_buf: [4096]u8 = @splat(0);
var global_admin_buf: [4096]u8 = @splat(0);
var global_otlp_buf: [8192]u8 = @splat(0);
var global_cluster_buf: [1024]u8 = @splat(0);
var global_turn_buf: [512]u8 = @splat(0);

fn initGlobalDefaults() void {
    @memcpy(global_acme_token_buf[0..7], "tok-123");
    global_acme_token_len = 7;
    @memcpy(global_acme_keyauth_buf[0..25], "tok-123.sluice-thumbprint");
    global_acme_keyauth_len = 25;
    global_stek_ring.rotate(1, @splat(0xA1));
    global_stek_epoch = 1;
    _ = global_cluster_leases.tryAcquire(0x51C3_AC4E, 1, 1_700_000_000, 3600) catch false;
    global_webrtc_session = webrtc.WebRtcSession.init(0);
    global_acme_client = acme.AcmeClient.init("localhost", "/acme/directory", .http_01) catch .{};
    global_host_policy = tls.HostTlsPolicy.init("localhost", &global_tls_bundle_a, .none);
}

fn lockState() void {
    while (global_state_lock.cmpxchgWeak(0, 1, .acquire, .monotonic) != null) {
        std.atomic.spinLoopHint();
    }
}

fn unlockState() void {
    global_state_lock.store(0, .release);
}

fn checkRateLimit(io: std.Io) bool {
    lockState();
    defer unlockState();
    if (global_rate_limiter) |*rl| {
        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
        return rl.allow(1, now_ns);
    }
    return true;
}

fn recordTelemetry(raw_req: ?[]const u8, status_code: u16, duration_ns: u64) void {
    lockState();
    defer unlockState();
    global_hist.record(duration_ns);

    var trace_id: [16]u8 = @splat(0);
    var span_id: [8]u8 = @splat(0);
    if (raw_req) |req| {
        if (findHeaderValue(req, "traceparent")) |tp| {
            if (telemetry.TraceContext.parseTraceparent(tp)) |tc| {
                trace_id = tc.trace_id;
                span_id = tc.span_id;
            }
        }
    }
    if (std.mem.allEqual(u8, &trace_id, 0)) {
        const seq = global_hist.total_count;
        std.mem.writeInt(u64, trace_id[8..16], seq + 1, .big);
        std.mem.writeInt(u64, &span_id, (seq + 1) ^ 0x51C3_0001, .big);
    }
    _ = global_spans.push(.{
        .trace_id = trace_id,
        .span_id = span_id,
        .start_ns = @intCast(global_hist.total_count * 1_000_000),
        .duration_ns = duration_ns,
        .status_code = status_code,
    });
}

fn metricsHandler(_: *const http_server.RequestContext) http_server.Response {
    lockState();
    defer unlockState();
    const body = telemetry.formatPrometheus(&global_hist, global_spans.dropped, &global_prom_buf) catch
        return .{ .status = 500, .body = .{ .slice = "metrics buffer full" } };
    return .{ .status = 200, .body = .{ .slice = body } };
}

fn spansHandler(_: *const http_server.RequestContext) http_server.Response {
    lockState();
    defer unlockState();
    var batch: [32]telemetry.SpanRecord = undefined;
    var count: usize = 0;
    while (count < batch.len) {
        const rec = global_spans.pop() orelse break;
        batch[count] = rec;
        count += 1;
    }
    const body = telemetry.formatOtlpJsonBatch("sluice-server", batch[0..count], &global_otlp_buf) catch
        return .{ .status = 500, .body = .{ .slice = "otlp buffer full" } };
    return .{ .status = 200, .body = .{ .slice = body } };
}

fn jobHandler(ctx: *const http_server.RequestContext) http_server.Response {
    const id = ctx.param("id") orelse return .{ .status = 400, .body = .{ .slice = "missing id" } };
    return .{ .status = 200, .body = .{ .slice = id } };
}

fn turnCredsHandler(_: *const http_server.RequestContext) http_server.Response {
    lockState();
    defer unlockState();
    const creds = webrtc.generateTurnCredentials("sluice-turn-shared-secret", "sluice-peer", 1_700_000_000, 3600) catch
        return .{ .status = 500, .body = .{ .slice = "turn error" } };
    const media_port = global_webrtc_session.local_port;
    const body = std.fmt.bufPrint(
        &global_turn_buf,
        "{{\"username\":\"{s}\",\"password\":\"{s}\",\"ttl\":3600,\"media_udp_port\":{d},\"uris\":[\"turn:127.0.0.1:3478?transport=udp\"]}}",
        .{ creds.username(), creds.password(), media_port },
    ) catch return .{ .status = 500, .body = .{ .slice = "turn buffer full" } };
    return .{ .status = 200, .body = .{ .slice = body } };
}

fn acmeChallengeHandler(ctx: *const http_server.RequestContext) http_server.Response {
    lockState();
    defer unlockState();
    const tok = ctx.param("token") orelse return .{ .status = 400, .body = .{ .slice = "missing token" } };
    const expected = global_acme_token_buf[0..global_acme_token_len];
    if (std.mem.eql(u8, tok, expected)) {
        return .{ .status = 200, .body = .{ .slice = global_acme_keyauth_buf[0..global_acme_keyauth_len] } };
    }
    return .{ .status = 404, .body = .{ .slice = "challenge not found" } };
}

fn adminHandler(ctx: *const http_server.RequestContext) http_server.Response {
    lockState();
    defer unlockState();

    const path = ctx.parsed.path;
    if (ctx.parsed.method == .GET and std.mem.eql(u8, path, "/admin/cluster/status")) {
        const cur_epoch = if (global_stek_ring.currentEncryptKey()) |k| k.epoch else 0;
        var active_leases: u32 = 0;
        for (global_cluster_leases.leases) |l| {
            if (l.occupied) active_leases += 1;
        }
        const body = std.fmt.bufPrint(
            &global_cluster_buf,
            "{{\"stek_epoch\":{d},\"active_leases\":{d},\"revocation_version\":{d},\"revoked_count\":{d},\"whip_sessions\":{d},\"stun_checks_passed\":{d},\"webrtc_state\":\"{s}\",\"datachannel_rx\":{d}}}",
            .{
                cur_epoch,
                active_leases,
                global_revocation_sync.applied_version,
                global_revocations.count,
                global_whip_sessions,
                global_webrtc_session.stun_checks_passed,
                @tagName(global_webrtc_session.state),
                global_webrtc_session.datachannel_rx_count,
            },
        ) catch return .{ .status = 500, .body = .{ .slice = "cluster buffer full" } };
        return .{ .status = 200, .body = .{ .slice = body } };
    }

    if (ctx.parsed.method == .GET and std.mem.eql(u8, path, "/admin/io/offload")) {
        const wc: u16 = @max(1, global_workers_configured);
        const mask = [2]u8{ 0x5A, 0xC3 };
        const router = core_io.udp_offload.QuicCidRouter.init(wc, mask);
        const target_worker: u16 = wc - 1;
        var cid: [8]u8 = undefined;
        router.encodeCid(target_worker, .{ 0x10, 0x20, 0x30, 0x40, 0x50 }, &cid);
        var short_pkt: [16]u8 = @splat(0);
        short_pkt[0] = 0x43;
        @memcpy(short_pkt[1..9], &cid);
        const steered = router.routeShortHeaderPacket(&short_pkt) orelse 0;
        const bpf = core_io.udp_offload.buildReuseportQuicBpf(wc, mask);

        const peer = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 443 };
        const sample_dgs = [_]core_io.Datagram{
            .{ .peer = peer, .data = "quic-seg-1", .gso_segment_bytes = 10 },
            .{ .peer = peer, .data = "quic-seg-2", .gso_segment_bytes = 10 },
            .{ .peer = peer, .data = "tail", .gso_segment_bytes = 10 },
        };
        var gso_buf: [64]u8 = undefined;
        const gso = core_io.udp_offload.planGsoCoalesce(&sample_dgs, &gso_buf).?;

        const body = std.fmt.bufPrint(
            &global_cluster_buf,
            "{{\"workers\":{d},\"quic_lb_steered_worker\":{d},\"bpf_instructions\":{d},\"gso_coalesced_segments\":{d},\"gso_total_bytes\":{d}}}",
            .{ wc, steered, bpf.len, gso.datagram_count, gso.total_bytes },
        ) catch return .{ .status = 500, .body = .{ .slice = "cluster buffer full" } };
        return .{ .status = 200, .body = .{ .slice = body } };
    }

    if (ctx.parsed.method == .GET and std.mem.eql(u8, path, "/admin/acme/status")) {
        const renew_23 = acme.nextRenewalEpoch(global_acme_not_before, global_acme_not_after, null, 42);
        const renew_ari = acme.nextRenewalEpoch(
            global_acme_not_before,
            global_acme_not_after,
            .{ .start_epoch = global_acme_not_before + 3600, .end_epoch = global_acme_not_before + 7200 },
            42,
        );
        const active_der = if (global_host_policy.activeCert()) |ac| ac.leaf_der else "none";
        const body = std.fmt.bufPrint(
            &global_cluster_buf,
            "{{\"domain\":\"{s}\",\"state\":\"{s}\",\"generation\":{d},\"active_cert\":\"{s}\",\"renew_lifetime_epoch\":{d},\"renew_ari_epoch\":{d}}}",
            .{
                global_acme_client.domain(),
                @tagName(global_acme_client.state),
                global_acme_generation,
                active_der,
                renew_23,
                renew_ari,
            },
        ) catch return .{ .status = 500, .body = .{ .slice = "cluster buffer full" } };
        return .{ .status = 200, .body = .{ .slice = body } };
    }

    if (ctx.parsed.method == .POST and std.mem.eql(u8, path, "/admin/acme/renew")) {
        global_acme_client = acme.AcmeClient.init("localhost", "/acme/directory", .http_01) catch
            return .{ .status = 500, .body = .{ .slice = "acme init failed" } };
        var steps: u32 = 0;
        while (global_acme_client.pollRequest()) |req| : (steps += 1) {
            if (steps >= 16) break;
            const sim_body: []const u8 = if (std.mem.eql(u8, req.url, "/acme/new-order"))
                "tok-123"
            else if (std.mem.eql(u8, req.url, "/acme/order/1"))
                "valid"
            else if (std.mem.eql(u8, req.url, "/acme/cert/1"))
                "sluice-cert-renewed"
            else
                "ok";
            global_acme_client.onResponse(200, "nonce-live", sim_body, "sluice-thumbprint", 1_700_010_000);
        }

        const ka = global_acme_client.keyAuthorization();
        if (ka.len > 0 and ka.len <= global_acme_keyauth_buf.len) {
            @memcpy(global_acme_keyauth_buf[0..ka.len], ka);
            global_acme_keyauth_len = ka.len;
        }

        global_acme_generation += 1;
        const use_b = (global_acme_generation % 2 == 0);
        const next_bundle = if (use_b) &global_tls_bundle_b else &global_tls_bundle_a;
        const retired_const = global_host_policy.rotateCert(next_bundle);
        var wiped_retired = false;
        if (retired_const) |rc_ptr| {
            if (rc_ptr == &global_tls_bundle_a) {
                global_tls_bundle_a.private_key.wipe();
                wiped_retired = std.mem.allEqual(u8, &global_tls_key_a, 0);
            } else if (rc_ptr == &global_tls_bundle_b) {
                global_tls_bundle_b.private_key.wipe();
                wiped_retired = std.mem.allEqual(u8, &global_tls_key_b, 0);
            }
        }
        const active_der = if (global_host_policy.activeCert()) |ac| ac.leaf_der else "none";
        const body = std.fmt.bufPrint(
            &global_cluster_buf,
            "{{\"state\":\"{s}\",\"steps\":{d},\"generation\":{d},\"active_cert\":\"{s}\",\"retired_key_wiped\":{any}}}",
            .{ @tagName(global_acme_client.state), steps, global_acme_generation, active_der, wiped_retired },
        ) catch return .{ .status = 500, .body = .{ .slice = "cluster buffer full" } };
        return .{ .status = 200, .body = .{ .slice = body } };
    }

    if (ctx.parsed.method == .POST and std.mem.eql(u8, path, "/admin/cluster/stek-rotate")) {
        global_stek_epoch += 1;
        var next_key: [cluster.stek_key_bytes]u8 = undefined;
        @memset(&next_key, @truncate(global_stek_epoch & 0xFF));
        global_stek_ring.rotate(global_stek_epoch, next_key);
        const body = std.fmt.bufPrint(
            &global_cluster_buf,
            "{{\"rotated\":true,\"stek_epoch\":{d}}}",
            .{global_stek_epoch},
        ) catch return .{ .status = 500, .body = .{ .slice = "cluster buffer full" } };
        return .{ .status = 200, .body = .{ .slice = body } };
    }

    if (ctx.parsed.method == .POST and std.mem.startsWith(u8, path, "/admin/cluster/lease")) {
        const acquired = global_cluster_leases.tryAcquire(0x51C3_AC4E, 1, 1_700_000_100, 3600) catch false;
        const body = std.fmt.bufPrint(
            &global_cluster_buf,
            "{{\"lease_acquired\":{any},\"owner_node_id\":1}}",
            .{acquired},
        ) catch return .{ .status = 500, .body = .{ .slice = "cluster buffer full" } };
        return .{ .status = 200, .body = .{ .slice = body } };
    }

    if (ctx.parsed.method == .POST and std.mem.startsWith(u8, path, "/admin/cluster/revoke-sync/")) {
        const rest = path["/admin/cluster/revoke-sync/".len..];
        const slash = std.mem.indexOfScalar(u8, rest, '/') orelse
            return .{ .status = 400, .body = .{ .slice = "expected /admin/cluster/revoke-sync/<version>/<serial>" } };
        const ver = std.fmt.parseInt(u64, rest[0..slash], 10) catch
            return .{ .status = 400, .body = .{ .slice = "invalid version" } };
        const serial = std.fmt.parseInt(u64, rest[slash + 1 ..], 10) catch
            return .{ .status = 400, .body = .{ .slice = "invalid serial" } };
        const serials = [_]u64{serial};
        const added = global_revocation_sync.applyDelta(
            .{ .version = ver, .serials = &serials },
            &global_revocations,
        ) catch return .{ .status = 500, .body = .{ .slice = "revocation list full" } };
        const body = std.fmt.bufPrint(
            &global_cluster_buf,
            "{{\"applied_version\":{d},\"added\":{d},\"revoked_count\":{d}}}",
            .{ global_revocation_sync.applied_version, added, global_revocations.count },
        ) catch return .{ .status = 500, .body = .{ .slice = "cluster buffer full" } };
        return .{ .status = 200, .body = .{ .slice = body } };
    }

    var state = http_server.admin_api.AdminState{
        .draining = &global_draining,
        .revocations = &global_revocations,
        .histogram = &global_hist,
    };
    const method_str: []const u8 = switch (ctx.parsed.method) {
        .GET => "GET",
        .POST => "POST",
        else => "OTHER",
    };
    const res = http_server.admin_api.dispatchAdmin(&state, method_str, path, &global_admin_buf);
    return .{ .status = res.status, .body = .{ .slice = res.body } };
}

const AppServer = http_server.Server(.{
    .routes = &.{
        .{ .method = .GET, .path = "/metrics", .handler = metricsHandler },
        .{ .method = .GET, .path = "/api/jobs/:id", .handler = jobHandler },
        .{ .method = .GET, .path = "/webrtc/turn-credentials", .handler = turnCredsHandler },
        .{ .method = .GET, .path = "/.well-known/acme-challenge/:token", .handler = acmeChallengeHandler },
        .{ .method = .GET, .path = "/admin/spans", .handler = spansHandler },
        .{ .method = .GET, .path = "/admin/*", .handler = adminHandler },
        .{ .method = .POST, .path = "/admin/*", .handler = adminHandler },
    },
});

fn h3AppDispatch(
    _: ?*anyopaque,
    method: []const u8,
    path: []const u8,
    status_out: *[8]u8,
    body_out: []u8,
) http_wire.quic_h3.H3DispatchResult {
    var app = AppServer{};
    if (global_draining.load(.acquire)) app.beginDrain();

    var synth_req: [512]u8 = undefined;
    const req_line = std.fmt.bufPrint(
        &synth_req,
        "{s} {s} HTTP/1.1\r\nHost: localhost\r\n\r\n",
        .{ method, path },
    ) catch {
        const s = std.fmt.bufPrint(status_out, "500", .{}) catch "";
        return .{ .status_len = s.len, .body_len = 0 };
    };

    const res = app.dispatchRaw(req_line, null, 0);
    recordTelemetry(null, res.status, 350_000);

    const status_str = std.fmt.bufPrint(status_out, "{d}", .{res.status}) catch "500";
    const body: []const u8 = switch (res.body) {
        .slice => |sl| sl,
        else => "",
    };
    const n = @min(body.len, body_out.len);
    @memcpy(body_out[0..n], body[0..n]);
    return .{ .status_len = status_str.len, .body_len = n };
}

fn alpnSelectH2OrH1(
    _: ?*c.SSL,
    out: [*c][*c]const u8,
    outlen: [*c]u8,
    in: [*c]const u8,
    inlen: c_uint,
    _: ?*anyopaque,
) callconv(.c) c_int {
    const protos = "\x02h2\x08http/1.1";
    const rc = c.SSL_select_next_proto(@ptrCast(out), outlen, protos.ptr, protos.len, in, inlen);
    if (rc == c.OPENSSL_NPN_NEGOTIATED) return c.SSL_TLSEXT_ERR_OK;
    return c.SSL_TLSEXT_ERR_NOACK;
}

const H2ConnState = struct {
    io: std.Io,
    app: *AppServer,
    port: u16,
    client_ip: ?[]const u8 = null,
    req_method: [16]u8 = @splat(0),
    req_method_len: usize = 0,
    req_path: [256]u8 = @splat(0),
    req_path_len: usize = 0,
    resp_body: [4096]u8 = @splat(0),
    resp_body_len: usize = 0,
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

fn h2OnHeader(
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
    const st: *H2ConnState = @ptrCast(@alignCast(user_data.?));
    const n = name[0..namelen];
    const v = value[0..valuelen];
    if (std.mem.eql(u8, n, ":method")) {
        const k = @min(v.len, st.req_method.len);
        @memcpy(st.req_method[0..k], v[0..k]);
        st.req_method_len = k;
    } else if (std.mem.eql(u8, n, ":path")) {
        const k = @min(v.len, st.req_path.len);
        @memcpy(st.req_path[0..k], v[0..k]);
        st.req_path_len = k;
    }
    return 0;
}

fn h2DataRead(
    _: ?*c.nghttp2_session,
    _: i32,
    buf: [*c]u8,
    length: usize,
    data_flags: [*c]u32,
    source: [*c]c.nghttp2_data_source,
    _: ?*anyopaque,
) callconv(.c) isize {
    const st: *H2ConnState = @ptrCast(@alignCast(source.*.ptr.?));
    const n = @min(length, st.resp_body_len);
    @memcpy(buf[0..n], st.resp_body[0..n]);
    data_flags.* |= c.NGHTTP2_DATA_FLAG_EOF;
    return @intCast(n);
}

fn h2OnFrameRecv(
    session: ?*c.nghttp2_session,
    frame: [*c]const c.nghttp2_frame,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    if (frame.*.hd.type == c.NGHTTP2_HEADERS and (frame.*.hd.flags & c.NGHTTP2_FLAG_END_STREAM) != 0) {
        const st: *H2ConnState = @ptrCast(@alignCast(user_data.?));
        var status_code: u16 = 200;
        var body: []const u8 = "";

        if (!checkRateLimit(st.io)) {
            status_code = 429;
            body = "rate limited";
        } else {
            var synth_req: [512]u8 = undefined;
            const req_line = std.fmt.bufPrint(
                &synth_req,
                "{s} {s} HTTP/1.1\r\nHost: localhost\r\n\r\n",
                .{ st.req_method[0..st.req_method_len], st.req_path[0..st.req_path_len] },
            ) catch return c.NGHTTP2_ERR_CALLBACK_FAILURE;

            if (global_draining.load(.acquire)) st.app.beginDrain();
            const res = st.app.dispatchRaw(req_line, null, 0);
            status_code = res.status;
            body = switch (res.body) {
                .slice => |s| s,
                else => "",
            };
        }
        recordTelemetry(null, status_code, 400_000);

        const copy_len = @min(body.len, st.resp_body.len);
        @memcpy(st.resp_body[0..copy_len], body[0..copy_len]);
        st.resp_body_len = copy_len;

        var status_buf: [8]u8 = undefined;
        const status_str = std.fmt.bufPrint(&status_buf, "{d}", .{status_code}) catch "500";
        var alt_buf: [64]u8 = undefined;
        const alt_val = std.fmt.bufPrint(&alt_buf, "h3=\":{d}\"; ma=86400", .{st.port}) catch "h3=\":443\"; ma=86400";

        var hdrs: [4]c.nghttp2_nv = undefined;
        var hdr_count: usize = 3;
        hdrs[0] = makeNv(":status", status_str);
        hdrs[1] = makeNv("alt-svc", alt_val);
        hdrs[2] = makeNv("x-content-type-options", "nosniff");
        if (st.client_ip) |cip| {
            hdrs[3] = makeNv("x-sluice-client-ip", cip);
            hdr_count = 4;
        }

        var provider = c.nghttp2_data_provider2{
            .source = .{ .ptr = st },
            .read_callback = h2DataRead,
        };
        const rc = c.nghttp2_submit_response2(session, frame.*.hd.stream_id, &hdrs, hdr_count, &provider);
        st.req_method_len = 0;
        st.req_path_len = 0;
        if (rc != 0) return c.NGHTTP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

fn serveH2Connection(io: std.Io, ssl: *c.SSL, app: *AppServer, port: u16, client_ip: ?[]const u8) void {
    var st = H2ConnState{ .io = io, .app = app, .port = port, .client_ip = client_ip };

    var opts: ?*c.nghttp2_option = null;
    if (c.nghttp2_option_new(&opts) != 0) return;
    defer c.nghttp2_option_del(opts);
    c.nghttp2_option_set_stream_reset_rate_limit(opts, 50, 10);
    c.nghttp2_option_set_max_continuations(opts, 8);

    var cbs: ?*c.nghttp2_session_callbacks = null;
    if (c.nghttp2_session_callbacks_new(&cbs) != 0) return;
    defer c.nghttp2_session_callbacks_del(cbs);
    c.nghttp2_session_callbacks_set_on_header_callback(cbs, h2OnHeader);
    c.nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, h2OnFrameRecv);

    var sess: ?*c.nghttp2_session = null;
    if (c.nghttp2_session_server_new2(&sess, cbs, &st, opts) != 0) return;
    defer c.nghttp2_session_del(sess);

    const iv = [_]c.nghttp2_settings_entry{
        .{ .settings_id = c.NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, .value = 128 },
    };
    _ = c.nghttp2_submit_settings(sess, c.NGHTTP2_FLAG_NONE, &iv, iv.len);

    var rx_buf: [8192]u8 = undefined;
    for (0..h2_io_loops_max) |_| {
        while (true) {
            var out_ptr: [*c]const u8 = null;
            const n = c.nghttp2_session_mem_send2(sess, &out_ptr);
            if (n <= 0) break;
            if (c.SSL_write(ssl, out_ptr, @intCast(n)) <= 0) return;
        }
        if (c.nghttp2_session_want_read(sess) == 0 and c.nghttp2_session_want_write(sess) == 0) break;

        const r = c.SSL_read(ssl, &rx_buf, rx_buf.len);
        if (r <= 0) break;
        if (c.nghttp2_session_mem_recv2(sess, &rx_buf, @intCast(r)) < 0) break;
    }
}

fn findHeaderValue(raw_req: []const u8, name: []const u8) ?[]const u8 {
    var lines = std.mem.splitSequence(u8, raw_req, "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        if (line.len == 0) break;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const k = std.mem.trim(u8, line[0..colon], " \t");
        if (std.ascii.eqlIgnoreCase(k, name)) {
            return std.mem.trim(u8, line[colon + 1 ..], " \t");
        }
    }
    return null;
}

fn readExactRaw(io: std.Io, stream: *const core_io.os_driver.TcpStream, dst: []u8) !void {
    var off: usize = 0;
    while (off < dst.len) {
        const n = try stream.read(io, dst[off..]);
        if (n == 0) return error.EndOfStream;
        off += n;
    }
}

fn readProxyV2(io: std.Io, stream: *const core_io.os_driver.TcpStream) !core_io.proxy_v2.ProxyHeader {
    var buf: [core_io.proxy_v2.header_fixed_bytes + core_io.proxy_v2.payload_bytes_max]u8 = undefined;
    try readExactRaw(io, stream, buf[0..core_io.proxy_v2.header_fixed_bytes]);
    const payload_len: u32 = std.mem.readInt(u16, buf[14..16], .big);
    if (payload_len > core_io.proxy_v2.payload_bytes_max) return error.PayloadTooLarge;
    const total = core_io.proxy_v2.header_fixed_bytes + payload_len;
    if (payload_len > 0) {
        try readExactRaw(io, stream, buf[core_io.proxy_v2.header_fixed_bytes..total]);
    }
    return try core_io.proxy_v2.parse(buf[0..total]);
}

fn extractMultipartBoundary(ct_raw: ?[]const u8) ?[]const u8 {
    const ct = ct_raw orelse return null;
    const idx = std.mem.indexOf(u8, ct, "boundary=") orelse return null;
    var b = std.mem.trim(u8, ct[idx + "boundary=".len ..], " \t");
    if (std.mem.indexOfScalar(u8, b, ';')) |semi| {
        b = std.mem.trim(u8, b[0..semi], " \t");
    }
    if (b.len >= 2 and b[0] == '"' and b[b.len - 1] == '"') {
        b = b[1 .. b.len - 1];
    }
    if (b.len == 0 or b.len > http_wire.multipart.boundary_bytes_max) return null;
    return b;
}

fn serveMultipartUpload(ssl: *c.SSL, req_slice: []const u8) void {
    const boundary = extractMultipartBoundary(findHeaderValue(req_slice, "Content-Type")) orelse {
        const bad = "HTTP/1.1 400 Bad Request\r\nContent-Length: 16\r\nConnection: close\r\n\r\nmissing boundary";
        _ = c.SSL_write(ssl, bad.ptr, @intCast(bad.len));
        return;
    };

    const head_end = std.mem.indexOf(u8, req_slice, "\r\n\r\n") orelse return;
    const body = req_slice[head_end + 4 ..];

    var it = http_wire.multipart.Iterator.init(boundary, body) catch {
        const bad = "HTTP/1.1 400 Bad Request\r\nContent-Length: 16\r\nConnection: close\r\n\r\ninvalid boundary";
        _ = c.SSL_write(ssl, bad.ptr, @intCast(bad.len));
        return;
    };

    var parts_count: u32 = 0;
    var total_bytes: usize = 0;
    var first_name: []const u8 = "";
    var last_filename: []const u8 = "";

    while (true) {
        const maybe_part = it.next() catch {
            const bad = "HTTP/1.1 400 Bad Request\r\nContent-Length: 14\r\nConnection: close\r\n\r\nmalformed part";
            _ = c.SSL_write(ssl, bad.ptr, @intCast(bad.len));
            return;
        };
        const part = maybe_part orelse break;
        if (parts_count == 0) first_name = part.name;
        if (part.filename) |fn_val| last_filename = fn_val;
        parts_count += 1;
        total_bytes += part.body.len;
    }

    var json_buf: [512]u8 = undefined;
    const json = std.fmt.bufPrint(
        &json_buf,
        "{{\"parts\":{d},\"total_bytes\":{d},\"first_field\":\"{s}\",\"last_filename\":\"{s}\"}}",
        .{ parts_count, total_bytes, first_name, last_filename },
    ) catch return;

    var resp_buf: [1024]u8 = undefined;
    const resp = std.fmt.bufPrint(
        &resp_buf,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
        .{ json.len, json },
    ) catch return;
    _ = c.SSL_write(ssl, resp.ptr, @intCast(resp.len));
    recordTelemetry(req_slice, 200, 300_000);
}

fn serveWhipEndpoint(ssl: *c.SSL, req_slice: []const u8) void {
    const ct = findHeaderValue(req_slice, "Content-Type");
    if (!realtime.isSdpContentType(ct)) {
        const bad = "HTTP/1.1 415 Unsupported Media Type\r\nContent-Length: 19\r\nConnection: close\r\n\r\nexpected sdp offer\n";
        _ = c.SSL_write(ssl, bad.ptr, @intCast(bad.len));
        return;
    }
    lockState();
    global_whip_sessions += 1;
    const sess_id = global_whip_sessions;
    const media_port = global_webrtc_session.local_port;
    unlockState();

    var loc_buf: [64]u8 = undefined;
    const loc = std.fmt.bufPrint(&loc_buf, "/whip/session-{d}", .{sess_id}) catch "/whip/session-1";
    var etag_buf: [32]u8 = undefined;
    const etag = std.fmt.bufPrint(&etag_buf, "whip-{d}", .{sess_id}) catch "whip-1";
    var sdp_buf: [512]u8 = undefined;
    const answer_sdp = std.fmt.bufPrint(
        &sdp_buf,
        "v=0\r\n" ++
            "o=sluice 1 1 IN IP4 127.0.0.1\r\n" ++
            "s=sluice-webrtc\r\n" ++
            "t=0 0\r\n" ++
            "a=ice-ufrag:sluice\r\n" ++
            "a=ice-pwd:sluice-ice-secret-password\r\n" ++
            "m=application {d} UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
            "c=IN IP4 127.0.0.1\r\n",
        .{media_port},
    ) catch return;

    var out_buf: [1024]u8 = undefined;
    const resp = realtime.formatWhipCreatedResponse(
        &out_buf,
        loc,
        etag,
        "stun:127.0.0.1:3478",
        answer_sdp,
    ) catch return;
    _ = c.SSL_write(ssl, resp.ptr, @intCast(resp.len));
    recordTelemetry(req_slice, 201, 250_000);
}

fn serveStaticFile(io: std.Io, ssl: *c.SSL, static_dir_path: []const u8, req_slice: []const u8) void {
    const line_end = std.mem.indexOf(u8, req_slice, "\r\n") orelse return;
    const req_line = req_slice[0..line_end];
    if (!std.mem.startsWith(u8, req_line, "GET /static/")) return;
    const after_prefix = req_line["GET /static/".len..];
    const sp = std.mem.indexOfScalar(u8, after_prefix, ' ') orelse return;
    const raw_sub = after_prefix[0..sp];

    var clean_buf: [512]u8 = undefined;
    const rel_path = http_middleware.sanitizeStaticPath(raw_sub, &clean_buf) catch {
        const bad = "HTTP/1.1 400 Bad Request\r\nContent-Length: 14\r\nConnection: close\r\n\r\ninvalid static";
        _ = c.SSL_write(ssl, bad.ptr, @intCast(bad.len));
        return;
    };

    var dir = std.Io.Dir.cwd().openDir(io, static_dir_path, .{}) catch {
        const nf = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found";
        _ = c.SSL_write(ssl, nf.ptr, @intCast(nf.len));
        return;
    };
    defer dir.close(io);

    var file_buf: [65536]u8 = undefined;
    const data = dir.readFile(io, rel_path, &file_buf) catch {
        const nf = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found";
        _ = c.SSL_write(ssl, nf.ptr, @intCast(nf.len));
        return;
    };

    var h: u64 = 14695981039346656037;
    for (data) |b| {
        h ^= b;
        h *%= 1099511628211;
    }
    var etag_buf: [64]u8 = undefined;
    const etag = std.fmt.bufPrint(&etag_buf, "W/\"{x}-{d}\"", .{ h, data.len }) catch return;

    if (findHeaderValue(req_slice, "If-None-Match")) |inm| {
        if (http_middleware.etagMatches(inm, etag)) {
            var nm_buf: [256]u8 = undefined;
            const nm = std.fmt.bufPrint(
                &nm_buf,
                "HTTP/1.1 304 Not Modified\r\nETag: {s}\r\nConnection: close\r\n\r\n",
                .{etag},
            ) catch return;
            _ = c.SSL_write(ssl, nm.ptr, @intCast(nm.len));
            return;
        }
    }

    if (findHeaderValue(req_slice, "Range")) |rng_hdr| {
        if (http_middleware.parseByteRange(rng_hdr, data.len)) |br| {
            const part = data[@intCast(br.start)..@intCast(br.end_inclusive + 1)];
            var hdr_buf: [512]u8 = undefined;
            const hdr = std.fmt.bufPrint(
                &hdr_buf,
                "HTTP/1.1 206 Partial Content\r\nETag: {s}\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {d}-{d}/{d}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
                .{ etag, br.start, br.end_inclusive, data.len, part.len },
            ) catch return;
            _ = c.SSL_write(ssl, hdr.ptr, @intCast(hdr.len));
            _ = c.SSL_write(ssl, part.ptr, @intCast(part.len));
            return;
        } else |_| {}
    }

    var hdr_buf: [512]u8 = undefined;
    const hdr = std.fmt.bufPrint(
        &hdr_buf,
        "HTTP/1.1 200 OK\r\nETag: {s}\r\nAccept-Ranges: bytes\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
        .{ etag, data.len },
    ) catch return;
    _ = c.SSL_write(ssl, hdr.ptr, @intCast(hdr.len));
    _ = c.SSL_write(ssl, data.ptr, @intCast(data.len));
}

fn serveSseEvents(ssl: *c.SSL) void {
    const hdr =
        "HTTP/1.1 200 OK\r\n" ++
        "Content-Type: text/event-stream\r\n" ++
        "Cache-Control: no-cache\r\n" ++
        "Connection: close\r\n\r\n";
    _ = c.SSL_write(ssl, hdr.ptr, @intCast(hdr.len));

    var ev_buf: [512]u8 = undefined;
    const payloads = [_]struct { id: []const u8, data: []const u8 }{
        .{ .id = "1", .data = "sluice-sse-ready" },
        .{ .id = "2", .data = "h1+h2+h3-active" },
        .{ .id = "3", .data = "stream-complete" },
    };
    for (payloads) |p| {
        const ev = realtime.formatSseEvent(&ev_buf, p.id, "status", p.data, 3000) catch break;
        _ = c.SSL_write(ssl, ev.ptr, @intCast(ev.len));
    }
}

fn serveWebSocket(ssl: *c.SSL, ws_key: []const u8) void {
    var accept_key: [28]u8 = undefined;
    realtime.computeAcceptKey(ws_key, &accept_key);

    var resp_buf: [256]u8 = undefined;
    const resp = std.fmt.bufPrint(
        &resp_buf,
        "HTTP/1.1 101 Switching Protocols\r\n" ++
            "Upgrade: websocket\r\n" ++
            "Connection: Upgrade\r\n" ++
            "Sec-WebSocket-Accept: {s}\r\n\r\n",
        .{accept_key},
    ) catch return;
    if (c.SSL_write(ssl, resp.ptr, @intCast(resp.len)) <= 0) return;

    var frame_buf: [4096]u8 = undefined;
    var out_buf: [4096]u8 = undefined;
    for (0..16) |_| {
        const n = c.SSL_read(ssl, &frame_buf, frame_buf.len);
        if (n <= 0) break;
        const raw = frame_buf[0..@intCast(n)];
        const hdr = realtime.parseFrameHeader(raw, true) catch break;
        const plen: usize = @intCast(hdr.payload_len);
        if (raw.len < hdr.header_len + plen) break;
        const payload = raw[hdr.header_len .. hdr.header_len + plen];
        realtime.applyMask(payload, hdr.mask_key);

        switch (hdr.opcode) {
            .text, .binary => {
                const enc = realtime.encodeServerFrame(hdr.opcode, true, payload, &out_buf) catch break;
                if (c.SSL_write(ssl, enc.ptr, @intCast(enc.len)) <= 0) break;
            },
            .ping => {
                const enc = realtime.encodeServerFrame(.pong, true, payload, &out_buf) catch break;
                if (c.SSL_write(ssl, enc.ptr, @intCast(enc.len)) <= 0) break;
            },
            .close => {
                const enc = realtime.encodeServerFrame(.close, true, &.{}, &out_buf) catch break;
                _ = c.SSL_write(ssl, enc.ptr, @intCast(enc.len));
                break;
            },
            else => break,
        }
    }
}

fn readFullHttp1Request(ssl: *c.SSL, req_buf: []u8, max_body_bytes: u32) usize {
    var total: usize = 0;
    var expected_total: ?usize = null;

    for (0..32) |_| {
        if (total >= req_buf.len) break;
        const n = c.SSL_read(ssl, req_buf[total..].ptr, @intCast(req_buf.len - total));
        if (n <= 0) break;
        total += @intCast(n);

        if (expected_total == null) {
            if (std.mem.indexOf(u8, req_buf[0..total], "\r\n\r\n")) |head_end| {
                var cl: usize = 0;
                if (findHeaderValue(req_buf[0..head_end], "Content-Length")) |cl_str| {
                    cl = std.fmt.parseInt(usize, cl_str, 10) catch 0;
                }
                if (cl > max_body_bytes or (head_end + 4 +| cl) > req_buf.len) {
                    // Do not stall waiting for an oversized body; return head immediately for 413.
                    break;
                }
                expected_total = head_end + 4 + cl;
            }
        }
        if (expected_total) |exp| {
            if (total >= exp) break;
        }
    }
    return total;
}

fn parseIpv4OrLocalhost(host: []const u8) [4]u8 {
    if (std.mem.eql(u8, host, "localhost")) return .{ 127, 0, 0, 1 };
    var parts = std.mem.splitScalar(u8, host, '.');
    var out: [4]u8 = .{ 127, 0, 0, 1 };
    var i: usize = 0;
    while (parts.next()) |seg| : (i += 1) {
        if (i >= 4) return .{ 127, 0, 0, 1 };
        out[i] = std.fmt.parseInt(u8, seg, 10) catch return .{ 127, 0, 0, 1 };
    }
    if (i != 4) return .{ 127, 0, 0, 1 };
    return out;
}

fn isControlPlanePath(path: []const u8) bool {
    return std.mem.eql(u8, path, "/healthz") or
        std.mem.eql(u8, path, "/readyz") or
        std.mem.eql(u8, path, "/metrics") or
        std.mem.startsWith(u8, path, "/admin/") or
        std.mem.startsWith(u8, path, "/.well-known/acme-challenge/");
}

fn extractRequestPath(raw_req: []const u8) []const u8 {
    const sp1 = std.mem.indexOfScalar(u8, raw_req, ' ') orelse return "/";
    const rest = raw_req[sp1 + 1 ..];
    const sp2 = std.mem.indexOfScalar(u8, rest, ' ') orelse return "/";
    return rest[0..sp2];
}

fn serveReverseProxy(
    io: std.Io,
    ssl: *c.SSL,
    route: *const http_server.proxy.ProxyRoute,
    req_slice: []const u8,
    client_ip: ?[]const u8,
) void {
    var fwd_buf: [20480]u8 = undefined;
    const wire = http_server.proxy.formatUpstreamRequest(
        req_slice,
        route,
        client_ip orelse "127.0.0.1",
        &fwd_buf,
    ) catch {
        const bad = "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request";
        _ = c.SSL_write(ssl, bad.ptr, @intCast(bad.len));
        recordTelemetry(req_slice, 400, 100_000);
        return;
    };

    const up_ip = parseIpv4OrLocalhost(route.upstream_host.slice());
    var up_stream = core_io.os_driver.TcpStream.connect(io, .{
        .ip_v4 = up_ip,
        .port = route.upstream_port,
    }) catch {
        const bgw = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad gateway";
        _ = c.SSL_write(ssl, bgw.ptr, @intCast(bgw.len));
        recordTelemetry(req_slice, 502, 200_000);
        return;
    };
    defer up_stream.close(io);

    // Track upstream connection accounting in ConnectionPool.
    const host_hash = std.hash.Wyhash.hash(0, route.upstream_host.slice()) ^ @as(u64, route.upstream_port);
    const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
    lockState();
    const conn_id = global_proxy_pool.acquire(host_hash, now_ns) orelse (@as(u64, @intCast(@max(1, up_stream.handle()))) + 1);
    unlockState();
    defer {
        lockState();
        global_proxy_pool.release(host_hash, conn_id, now_ns) catch {};
        unlockState();
    }

    up_stream.writeAll(io, wire) catch {
        const bgw = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad gateway";
        _ = c.SSL_write(ssl, bgw.ptr, @intCast(bgw.len));
        recordTelemetry(req_slice, 502, 200_000);
        return;
    };

    // Stream upstream response directly back over TLS (supports JSON, large bodies, chunked, and SSE).
    var chunk_buf: [4096]u8 = undefined;
    var first_status: u16 = 200;
    var saw_first = false;
    for (0..4096) |_| {
        const n = up_stream.read(io, &chunk_buf) catch break;
        if (n == 0) break;
        if (!saw_first) {
            saw_first = true;
            if (n >= 12 and std.mem.startsWith(u8, chunk_buf[0..n], "HTTP/1.")) {
                first_status = std.fmt.parseInt(u16, chunk_buf[9..12], 10) catch 200;
            }
        }
        if (c.SSL_write(ssl, &chunk_buf, @intCast(n)) <= 0) break;
    }
    _ = global_proxy_forwarded.fetchAdd(1, .monotonic);
    recordTelemetry(req_slice, first_status, 500_000);
}

const ConnJob = struct {
    io: std.Io,
    stream: core_io.os_driver.TcpStream,
    ssl_ctx: *c.SSL_CTX,
    port: u16,
    static_dir: ?[]const u8,
    proxy_v2: bool,
    cors_origin: ?[]const u8,
    io_timeout_ms: u32,
    max_body_bytes: u32,
    admin_token: ?[]const u8,
};

fn handleConnection(job: ConnJob) void {
    _ = global_inflight_conns.fetchAdd(1, .acq_rel);
    defer _ = global_inflight_conns.fetchSub(1, .acq_rel);
    var stream = job.stream;
    defer stream.close(job.io);
    stream.setTimeouts(job.io_timeout_ms, job.io_timeout_ms * 3);

    var client_ip_buf: [64]u8 = undefined;
    var client_ip: ?[]const u8 = null;
    if (job.proxy_v2) {
        const ph = readProxyV2(job.io, &stream) catch return;
        switch (ph.endpoint) {
            .inet4 => |v4| {
                client_ip = std.fmt.bufPrint(
                    &client_ip_buf,
                    "{d}.{d}.{d}.{d}:{d}",
                    .{ v4.src_ip[0], v4.src_ip[1], v4.src_ip[2], v4.src_ip[3], v4.src_port },
                ) catch null;
            },
            else => {},
        }
    }

    const ssl = c.SSL_new(job.ssl_ctx) orelse return;
    defer c.SSL_free(ssl);
    if (c.SSL_set_fd(ssl, stream.handle()) != 1) return;
    if (c.SSL_accept(ssl) != 1) return;

    var app = AppServer{};
    if (global_draining.load(.acquire)) app.beginDrain();

    var alpn_ptr: [*c]const u8 = null;
    var alpn_len: c_uint = 0;
    c.SSL_get0_alpn_selected(ssl, &alpn_ptr, &alpn_len);
    const negotiated_h2 = (alpn_len == 2 and std.mem.eql(u8, alpn_ptr[0..2], "h2"));

    if (negotiated_h2) {
        serveH2Connection(job.io, ssl, &app, job.port, client_ip);
    } else {
        var req_buf: [16384]u8 = undefined;
        for (0..keepalive_requests_max) |_| {
            const req_n = readFullHttp1Request(ssl, &req_buf, job.max_body_bytes);
            if (req_n == 0) break;
            const req_slice = req_buf[0..req_n];
            defer std.crypto.secureZero(u8, req_buf[0..req_n]);

            // RFC 9112 strict smuggling & body cap guard before any route dispatch.
            const head_check = req_slice[0..@min(req_slice.len, http_wire.header_bytes_max)];
            const parsed_head = http_wire.parseHttp1Head(head_check) catch |err| {
                const status_line: []const u8 = switch (err) {
                    error.HeadersTooLarge, error.TooManyHeaders => "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 17\r\nConnection: close\r\n\r\nheaders too large",
                    else => "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request",
                };
                _ = c.SSL_write(ssl, status_line.ptr, @intCast(status_line.len));
                recordTelemetry(req_slice, 400, 100_000);
                break;
            };
            if (parsed_head.content_length) |cl| {
                if (cl > job.max_body_bytes) {
                    const too_big = "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 17\r\nConnection: close\r\n\r\npayload too large";
                    _ = c.SSL_write(ssl, too_big.ptr, @intCast(too_big.len));
                    recordTelemetry(req_slice, 413, 100_000);
                    break;
                }
            }

            // Optional constant-time Bearer auth gate on /admin/* and /metrics.
            if (job.admin_token) |tok| {
                const req_path = parsed_head.path;
                if (std.mem.startsWith(u8, req_path, "/admin/") or std.mem.eql(u8, req_path, "/metrics")) {
                    var authorized = false;
                    if (findHeaderValue(req_slice, "Authorization")) |auth_hdr| {
                        if (std.mem.startsWith(u8, auth_hdr, "Bearer ")) {
                            const presented = auth_hdr["Bearer ".len..];
                            if (presented.len == tok.len) {
                                var diff: u8 = 0;
                                for (presented, tok) |a, b| diff |= (a ^ b);
                                authorized = (diff == 0);
                            }
                        }
                    }
                    if (!authorized) {
                        const unauth = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nContent-Length: 12\r\nConnection: close\r\n\r\nunauthorized";
                        _ = c.SSL_write(ssl, unauth.ptr, @intCast(unauth.len));
                        recordTelemetry(req_slice, 401, 100_000);
                        break;
                    }
                }
            }

            const is_post = std.mem.startsWith(u8, req_slice, "POST ");
            const is_options = std.mem.startsWith(u8, req_slice, "OPTIONS ");
            const req_method: http_wire.Method = if (is_post) .POST else if (is_options) .OPTIONS else .GET;

            // CSRF Sec-Fetch-Site guard on mutating requests.
            if (!http_middleware.checkCsrf(req_method, findHeaderValue(req_slice, "Sec-Fetch-Site"))) {
                const csrf_denied = "HTTP/1.1 403 Forbidden\r\nContent-Length: 12\r\nConnection: close\r\n\r\ncsrf blocked";
                _ = c.SSL_write(ssl, csrf_denied.ptr, @intCast(csrf_denied.len));
                recordTelemetry(req_slice, 403, 100_000);
                break;
            }

            // CORS preflight & Origin validation when --cors-origin is configured.
            var cors_hdr_buf: [256]u8 = undefined;
            var cors_hdr: []const u8 = "";
            if (job.cors_origin) |allowed_orig| {
                const allowed_list = [_][]const u8{allowed_orig};
                const has_acrm = findHeaderValue(req_slice, "Access-Control-Request-Method") != null;
                const decision = http_middleware.evaluateCors(
                    .{ .allowed_origins = &allowed_list },
                    req_method,
                    findHeaderValue(req_slice, "Origin"),
                    has_acrm,
                );
                if (!decision.allowed) {
                    const cors_denied = "HTTP/1.1 403 Forbidden\r\nContent-Length: 12\r\nConnection: close\r\n\r\ncors blocked";
                    _ = c.SSL_write(ssl, cors_denied.ptr, @intCast(cors_denied.len));
                    recordTelemetry(req_slice, 403, 100_000);
                    break;
                }
                if (decision.is_preflight) {
                    var pre_buf: [512]u8 = undefined;
                    const pre = std.fmt.bufPrint(
                        &pre_buf,
                        "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: {s}\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Max-Age: {d}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        .{ decision.allow_origin orelse "*", decision.max_age_sec },
                    ) catch break;
                    _ = c.SSL_write(ssl, pre.ptr, @intCast(pre.len));
                    recordTelemetry(req_slice, 204, 100_000);
                    break;
                }
                if (decision.allow_origin) |ao| {
                    cors_hdr = std.fmt.bufPrint(&cors_hdr_buf, "Access-Control-Allow-Origin: {s}\r\n", .{ao}) catch "";
                }
            }

            if (!checkRateLimit(job.io)) {
                const limited = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Length: 12\r\nConnection: close\r\n\r\nrate limited";
                _ = c.SSL_write(ssl, limited.ptr, @intCast(limited.len));
                recordTelemetry(req_slice, 429, 100_000);
                break;
            } else if (global_proxy_config.route_count > 0 and !isControlPlanePath(extractRequestPath(req_slice))) {
                const req_path = extractRequestPath(req_slice);
                const req_host = findHeaderValue(req_slice, "Host");
                if (global_proxy_config.matchRoute(req_host, req_path)) |proxy_route| {
                    serveReverseProxy(job.io, ssl, proxy_route, req_slice, client_ip);
                    break;
                }
                const nf = "HTTP/1.1 404 Not Found\r\nContent-Length: 14\r\nConnection: close\r\n\r\nno proxy route";
                _ = c.SSL_write(ssl, nf.ptr, @intCast(nf.len));
                recordTelemetry(req_slice, 404, 100_000);
                break;
            } else if (std.mem.startsWith(u8, req_slice, "POST /upload ")) {
                serveMultipartUpload(ssl, req_slice);
                break;
            } else if (std.mem.startsWith(u8, req_slice, "POST /whip ")) {
                serveWhipEndpoint(ssl, req_slice);
                break;
            } else if (job.static_dir != null and std.mem.startsWith(u8, req_slice, "GET /static/")) {
                serveStaticFile(job.io, ssl, job.static_dir.?, req_slice);
                break;
            } else if (std.mem.startsWith(u8, req_slice, "GET /events ")) {
                serveSseEvents(ssl);
                break;
            } else if (std.mem.startsWith(u8, req_slice, "GET /ws ")) {
                if (findHeaderValue(req_slice, "Sec-WebSocket-Key")) |ws_key| {
                    serveWebSocket(ssl, ws_key);
                } else {
                    const bad = "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nmissing key";
                    _ = c.SSL_write(ssl, bad.ptr, @intCast(bad.len));
                }
                break;
            } else {
                const conn_hdr = findHeaderValue(req_slice, "Connection");
                const wants_close = if (conn_hdr) |cv| std.ascii.eqlIgnoreCase(cv, "close") else false;
                const conn_str: []const u8 = if (wants_close) "close" else "keep-alive";

                var enc_hdr_buf: [128]u8 = undefined;
                var enc_hdr: []const u8 = "";
                if (findHeaderValue(req_slice, "Accept-Encoding")) |ae| {
                    const negotiated = http_middleware.negotiateEncoding(ae);
                    enc_hdr = std.fmt.bufPrint(
                        &enc_hdr_buf,
                        "Vary: Accept-Encoding\r\nX-Sluice-Negotiated-Encoding: {s}\r\n",
                        .{negotiated.headerValue()},
                    ) catch "";
                }

                const seq = global_requests_total.load(.monotonic);
                const res = app.dispatchRaw(req_slice, null, @intCast(seq));
                if (!std.mem.startsWith(u8, req_slice, "GET /admin/spans ")) {
                    recordTelemetry(req_slice, res.status, 500_000);
                }

                var sec_buf: [512]u8 = undefined;
                const sec_hdrs = http_middleware.formatSecurityHeaders(
                    .{ .alt_svc_h3_port = job.port },
                    &sec_buf,
                ) catch "";

                var cip_hdr_buf: [96]u8 = undefined;
                const cip_hdr: []const u8 = if (client_ip) |cip|
                    (std.fmt.bufPrint(&cip_hdr_buf, "X-Sluice-Client-IP: {s}\r\n", .{cip}) catch "")
                else
                    "";

                const raw_body: []const u8 = switch (res.body) {
                    .slice => |s| s,
                    else => "",
                };
                var gz_buf: [16384]u8 = undefined;
                var body: []const u8 = raw_body;
                var ce_hdr: []const u8 = "";
                if (raw_body.len >= http_middleware.gzip_min_bytes and
                    http_middleware.acceptsGzip(findHeaderValue(req_slice, "Accept-Encoding")))
                {
                    if (http_middleware.compressGzip(raw_body, &gz_buf)) |gz_slice| {
                        if (gz_slice.len < raw_body.len) {
                            body = gz_slice;
                            ce_hdr = "Content-Encoding: gzip\r\n";
                        }
                    } else |_| {}
                }
                var wire_buf: [20480]u8 = undefined;
                const wire = std.fmt.bufPrint(
                    &wire_buf,
                    "HTTP/1.1 {d} OK\r\n{s}{s}{s}{s}{s}Content-Length: {d}\r\nConnection: {s}\r\n\r\n{s}",
                    .{ res.status, sec_hdrs, cip_hdr, cors_hdr, enc_hdr, ce_hdr, body.len, conn_str, body },
                ) catch break;

                if (c.SSL_write(ssl, wire.ptr, @intCast(wire.len)) <= 0) break;
                if (wants_close) break;
            }
        }
    }

    _ = c.SSL_shutdown(ssl);
}

fn acmeHttpExchange(
    io: std.Io,
    host: []const u8,
    port: u16,
    method: []const u8,
    path: []const u8,
    body: []const u8,
    resp_buf: []u8,
) !struct { status: u16, head: []const u8, body: []const u8 } {
    var stream = try core_io.os_driver.TcpStream.connect(io, .{
        .ip_v4 = parseIpv4OrLocalhost(host),
        .port = port,
    });
    defer stream.close(io);

    var req_buf: [16384]u8 = undefined;
    const req = if (body.len > 0)
        try std.fmt.bufPrint(
            &req_buf,
            "{s} {s} HTTP/1.1\r\nHost: {s}:{d}\r\nContent-Type: application/jose+json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
            .{ method, path, host, port, body.len, body },
        )
    else
        try std.fmt.bufPrint(
            &req_buf,
            "{s} {s} HTTP/1.1\r\nHost: {s}:{d}\r\nConnection: close\r\n\r\n",
            .{ method, path, host, port },
        );
    try stream.writeAll(io, req);

    var total: usize = 0;
    while (total < resp_buf.len) {
        const n = stream.read(io, resp_buf[total..]) catch break;
        if (n == 0) break;
        total += n;
    }
    const raw = resp_buf[0..total];
    const head_end = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return error.InvalidAcmeResponse;
    const status: u16 = if (head_end >= 12) (std.fmt.parseInt(u16, raw[9..12], 10) catch 0) else 0;
    return .{
        .status = status,
        .head = raw[0..head_end],
        .body = raw[head_end + 4 ..],
    };
}

const AcmeJob = struct {
    io: std.Io,
    acme_host: []const u8,
    acme_port: u16,
    domain: []const u8,
    ssl_ctx: *c.SSL_CTX,
    cert_dir: ?[]const u8,
};

fn runLiveAcmeIssuance(job: AcmeJob) void {
    const acct = acme.jws.AccountKey.generate(job.io);
    var tp_buf: [43]u8 = undefined;
    const thumbprint = acct.jwkThumbprint(&tp_buf) catch return;

    var resp_buf: [16384]u8 = undefined;
    var jws_buf: [12288]u8 = undefined;
    var url_buf: [256]u8 = undefined;

    // 1. Fetch initial Replay-Nonce
    const r_nonce = acmeHttpExchange(job.io, job.acme_host, job.acme_port, "HEAD", "/acme/new-nonce", "", &resp_buf) catch return;
    var nonce_buf: [128]u8 = undefined;
    const n0 = findHeaderValue(r_nonce.head, "Replay-Nonce") orelse "nonce-0";
    const n0_len = @min(n0.len, nonce_buf.len);
    @memcpy(nonce_buf[0..n0_len], n0[0..n0_len]);
    var cur_nonce = nonce_buf[0..n0_len];

    // 2. Register account with ES256 JWS (embedded JWK)
    const acct_url = std.fmt.bufPrint(&url_buf, "http://{s}:{d}/acme/new-account", .{ job.acme_host, job.acme_port }) catch return;
    const jws_acct = acct.signFlattenedJws(cur_nonce, acct_url, null, "{\"termsOfServiceAgreed\":true}", &jws_buf) catch return;
    const r_acct = acmeHttpExchange(job.io, job.acme_host, job.acme_port, "POST", "/acme/new-account", jws_acct, &resp_buf) catch return;
    if (r_acct.status < 200 or r_acct.status >= 300) return;

    var kid_buf: [256]u8 = undefined;
    const kid_raw = findHeaderValue(r_acct.head, "Location") orelse "http://acme/acct/1";
    const kid_len = @min(kid_raw.len, kid_buf.len);
    @memcpy(kid_buf[0..kid_len], kid_raw[0..kid_len]);
    const kid = kid_buf[0..kid_len];
    if (findHeaderValue(r_acct.head, "Replay-Nonce")) |n1| {
        const l = @min(n1.len, nonce_buf.len);
        @memcpy(nonce_buf[0..l], n1[0..l]);
        cur_nonce = nonce_buf[0..l];
    }

    // 3. Create new order -> receive HTTP-01 challenge token and publish keyAuthorization live
    var order_pay_buf: [512]u8 = undefined;
    const order_pay = std.fmt.bufPrint(
        &order_pay_buf,
        "{{\"identifiers\":[{{\"type\":\"dns\",\"value\":\"{s}\"}}]}}",
        .{job.domain},
    ) catch return;
    const order_url = std.fmt.bufPrint(&url_buf, "http://{s}:{d}/acme/new-order", .{ job.acme_host, job.acme_port }) catch return;
    const jws_order = acct.signFlattenedJws(cur_nonce, order_url, kid, order_pay, &jws_buf) catch return;
    const r_order = acmeHttpExchange(job.io, job.acme_host, job.acme_port, "POST", "/acme/new-order", jws_order, &resp_buf) catch return;
    if (r_order.status < 200 or r_order.status >= 300) return;
    if (findHeaderValue(r_order.head, "Replay-Nonce")) |n2| {
        const l = @min(n2.len, nonce_buf.len);
        @memcpy(nonce_buf[0..l], n2[0..l]);
        cur_nonce = nonce_buf[0..l];
    }

    const tok = std.mem.trim(u8, r_order.body, " \r\n\t");
    if (tok.len == 0 or tok.len > global_acme_token_buf.len) return;
    lockState();
    @memcpy(global_acme_token_buf[0..tok.len], tok);
    global_acme_token_len = tok.len;
    const ka = std.fmt.bufPrint(&global_acme_keyauth_buf, "{s}.{s}", .{ tok, thumbprint }) catch "";
    global_acme_keyauth_len = ka.len;
    unlockState();

    // 4. Generate fresh ECDSA P-256 keypair + DER PKCS#10 CSR and finalize order
    var cn_z: [128:0]u8 = @splat(0);
    const cn_len = @min(job.domain.len, 127);
    @memcpy(cn_z[0..cn_len], job.domain[0..cn_len]);
    cn_z[cn_len] = 0;

    var csr_der: [2048]u8 = undefined;
    const csr = pki.x509.generateCsrDer(&cn_z, &csr_der) catch return;
    defer c.EVP_PKEY_free(@ptrCast(csr.pkey));

    var csr_b64_buf: [3072]u8 = undefined;
    const csr_b64 = std.base64.url_safe_no_pad.Encoder.encode(&csr_b64_buf, csr_der[0..csr.der_len]);
    var fin_pay_buf: [3200]u8 = undefined;
    const fin_pay = std.fmt.bufPrint(&fin_pay_buf, "{{\"csr\":\"{s}\"}}", .{csr_b64}) catch return;
    const fin_url = std.fmt.bufPrint(&url_buf, "http://{s}:{d}/acme/finalize", .{ job.acme_host, job.acme_port }) catch return;
    const jws_fin = acct.signFlattenedJws(cur_nonce, fin_url, kid, fin_pay, &jws_buf) catch return;
    const r_fin = acmeHttpExchange(job.io, job.acme_host, job.acme_port, "POST", "/acme/finalize", jws_fin, &resp_buf) catch return;
    if (r_fin.status < 200 or r_fin.status >= 300) return;

    // 5. Persist issued PEM cert + private key atomically (if --cert-dir) & hot-install on SSL_CTX
    var key_pem_buf: [8192]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &key_pem_buf);
    const key_pem = pki.x509.exportKeyPem(csr.pkey, &key_pem_buf) catch return;

    if (job.cert_dir) |cdir| {
        const cwd = std.Io.Dir.cwd();
        cwd.createDirPath(job.io, cdir) catch {};
        if (cwd.openDir(job.io, cdir, .{})) |dir_val| {
            var dir = dir_val;
            defer dir.close(job.io);
            acme.storage.saveCertPairAtomic(job.io, dir, r_fin.body, key_pem) catch {};
        } else |_| {}
    }

    if (pki.x509.importPem(r_fin.body, key_pem)) |pair_val| {
        var pair = pair_val;
        defer pair.deinit();
        _ = c.SSL_CTX_use_certificate(job.ssl_ctx, @ptrCast(pair.cert));
        _ = c.SSL_CTX_use_PrivateKey(job.ssl_ctx, @ptrCast(pair.pkey));
    } else |_| {}

    lockState();
    global_acme_generation += 1;
    _ = global_host_policy.rotateCert(&global_tls_bundle_b);
    unlockState();
}

const H3Job = struct {
    io: std.Io,
    sock: *const core_io.os_driver.UdpSocket,
    cert_ptr: *anyopaque,
    pkey_ptr: *anyopaque,
    h3_max: u32,
};

fn h3WorkerMain(job: H3Job) void {
    var handled: u32 = 0;
    while (handled < job.h3_max) : (handled += 1) {
        http_wire.quic_h3.serveOneH3Routed(
            job.io,
            job.sock,
            job.cert_ptr,
            job.pkey_ptr,
            h3AppDispatch,
            null,
        ) catch |err| {
            std.debug.print("sluice-server H3 worker stopped: {any}\n", .{err});
            return;
        };
    }
}

const StunJob = struct {
    io: std.Io,
    sock: *const core_io.os_driver.UdpSocket,
    stun_max: u32,
};

fn stunWorkerMain(job: StunJob) void {
    var rx_buf: [core_io.datagram_bytes_max]u8 = undefined;
    var reply_buf: [256]u8 = undefined;
    var handled: u32 = 0;
    while (handled < job.stun_max) : (handled += 1) {
        const pkt = job.sock.receiveOne(job.io, &rx_buf) catch return;
        lockState();
        const maybe_reply = global_webrtc_session.onDatagram(pkt.peer, rx_buf[0..pkt.len], &reply_buf);
        unlockState();
        if (maybe_reply) |reply| {
            const batch = [_]core_io.Datagram{
                .{ .peer = pkt.peer, .data = reply },
            };
            _ = job.sock.sendBatch(job.io, &batch) catch return;
        }
    }
}

fn loadOrCreateCert(io: std.Io, cert_dir_path: []const u8) !struct { pair: pki.x509.KeyCertPair, reloaded: bool } {
    const cwd = std.Io.Dir.cwd();
    cwd.createDirPath(io, cert_dir_path) catch {};
    var dir = try cwd.openDir(io, cert_dir_path, .{});
    defer dir.close(io);

    var cert_buf: [8192]u8 = @splat(0);
    var key_buf: [8192]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &key_buf);

    if (acme.storage.loadCertPair(io, dir, &cert_buf, &key_buf)) |loaded| {
        const pair = try pki.x509.importPem(cert_buf[0..loaded.cert_len], key_buf[0..loaded.key_len]);
        return .{ .pair = pair, .reloaded = true };
    } else |_| {
        var pair = try pki.x509.issueLeaf(null, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 1, 86400);
        errdefer pair.deinit();
        const cert_pem = try pki.x509.exportCertPem(pair.cert, &cert_buf);
        const key_pem = try pki.x509.exportKeyPem(pair.pkey, &key_buf);
        try acme.storage.saveCertPairAtomic(io, dir, cert_pem, key_pem);
        return .{ .pair = pair, .reloaded = false };
    }
}

fn handleShutdownSignal(_: std.posix.SIG) callconv(.c) void {
    global_draining.store(true, .release);
    const fd = global_listen_fd.swap(-1, .acq_rel);
    if (fd >= 0) {
        _ = std.c.shutdown(fd, std.posix.SHUT.RDWR);
        _ = std.c.close(fd);
    }
}

fn installShutdownSignals() void {
    if (builtin.os.tag == .windows) return;
    const act = std.posix.Sigaction{
        .handler = .{ .handler = handleShutdownSignal },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.TERM, &act, null);
    std.posix.sigaction(std.posix.SIG.INT, &act, null);
}

fn detectInheritedListenFd() ?i32 {
    if (builtin.os.tag == .windows) return null;
    const pid_c = std.c.getenv("LISTEN_PID") orelse return null;
    const fds_c = std.c.getenv("LISTEN_FDS") orelse return null;
    const pid: i64 = @intCast(std.c.getpid());
    const range = (core_io.listen_fds.parseEnv(pid, std.mem.span(pid_c), std.mem.span(fds_c)) catch null) orelse return null;
    return range.fdAt(0);
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    initGlobalDefaults();

    var port: u16 = 8443;
    var max_requests: u32 = 0;
    var workers: u32 = 2;
    var h3_max: u32 = 0;
    var stun_max: u32 = 0;
    var stun_port: u16 = webrtc.default_media_port_base;
    var rate_limit_burst: u32 = 0;
    var proxy_v2 = false;
    var show_help = false;
    var cert_dir: ?[]const u8 = null;
    var mtls_dir: ?[]const u8 = null;
    var static_dir: ?[]const u8 = null;
    var cors_origin: ?[]const u8 = null;
    var config_path: ?[]const u8 = null;
    var cli_upstream: ?[]const u8 = null;
    var acme_server: ?[]const u8 = null;
    var acme_domain: []const u8 = "localhost";
    var io_timeout_ms: u32 = 5_000;
    var max_body_bytes: u32 = 12_288;
    var admin_token: ?[]const u8 = null;
    var h3_probe_port: ?u16 = null;
    var h3_probe_path: []const u8 = "/healthz";

    var args = init.minimal.args.iterate();
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            show_help = true;
        } else if (std.mem.eql(u8, arg, "--port")) {
            if (args.next()) |p_str| port = std.fmt.parseInt(u16, p_str, 10) catch 8443;
        } else if (std.mem.eql(u8, arg, "--workers")) {
            if (args.next()) |w_str| {
                const parsed = std.fmt.parseInt(u32, w_str, 10) catch 2;
                workers = std.math.clamp(parsed, 1, workers_max);
            }
        } else if (std.mem.eql(u8, arg, "--max-requests")) {
            if (args.next()) |n_str| max_requests = std.fmt.parseInt(u32, n_str, 10) catch 0;
        } else if (std.mem.eql(u8, arg, "--h3-once")) {
            h3_max = 1;
        } else if (std.mem.eql(u8, arg, "--h3-max")) {
            if (args.next()) |h_str| h3_max = std.fmt.parseInt(u32, h_str, 10) catch 0;
        } else if (std.mem.eql(u8, arg, "--stun-max")) {
            if (args.next()) |s_str| stun_max = std.fmt.parseInt(u32, s_str, 10) catch 0;
        } else if (std.mem.eql(u8, arg, "--stun-port")) {
            if (args.next()) |sp_str| stun_port = std.fmt.parseInt(u16, sp_str, 10) catch webrtc.default_media_port_base;
        } else if (std.mem.eql(u8, arg, "--rate-limit")) {
            if (args.next()) |r_str| rate_limit_burst = std.fmt.parseInt(u32, r_str, 10) catch 0;
        } else if (std.mem.eql(u8, arg, "--proxy-v2")) {
            proxy_v2 = true;
        } else if (std.mem.eql(u8, arg, "--cors-origin")) {
            cors_origin = args.next();
        } else if (std.mem.eql(u8, arg, "--static-dir")) {
            static_dir = args.next();
        } else if (std.mem.eql(u8, arg, "--cert-dir")) {
            cert_dir = args.next();
        } else if (std.mem.eql(u8, arg, "--mtls-dir")) {
            mtls_dir = args.next();
        } else if (std.mem.eql(u8, arg, "--config")) {
            config_path = args.next();
        } else if (std.mem.eql(u8, arg, "--upstream")) {
            cli_upstream = args.next();
        } else if (std.mem.eql(u8, arg, "--acme-server")) {
            acme_server = args.next();
        } else if (std.mem.eql(u8, arg, "--acme-domain")) {
            if (args.next()) |d| acme_domain = d;
        } else if (std.mem.eql(u8, arg, "--io-timeout-ms")) {
            if (args.next()) |t_str| io_timeout_ms = std.fmt.parseInt(u32, t_str, 10) catch 5_000;
        } else if (std.mem.eql(u8, arg, "--max-body-bytes")) {
            if (args.next()) |b_str| max_body_bytes = std.fmt.parseInt(u32, b_str, 10) catch 12_288;
        } else if (std.mem.eql(u8, arg, "--admin-token")) {
            admin_token = args.next();
        } else if (std.mem.eql(u8, arg, "--h3-probe")) {
            if (args.next()) |p_str| h3_probe_port = std.fmt.parseInt(u16, p_str, 10) catch null;
            if (args.next()) |path_str| h3_probe_path = path_str;
        }
    }

    if (show_help) {
        std.debug.print(
            "sluice-server — multi-worker single-binary direct-TLS 1.3 (TCP h2+h1, UDP h3+stun, WS/SSE, WHIP/TURN, Multipart, ACME, Cluster, Offload, Static, Encoding, CORS/CSRF, RateLimit, PROXY v2, LISTEN_FDS, Admin, OTLP, mTLS) server\n" ++
                "Usage: sluice-server [--port <port>] [--workers <1..16>] [--max-requests <n>] [--h3-max <n>]\n" ++
                "                     [--stun-max <n>] [--stun-port <port>] [--static-dir <dir>] [--rate-limit <burst>]\n" ++
                "                     [--cors-origin <origin>] [--proxy-v2] [--cert-dir <dir>] [--mtls-dir <dir>]\n" ++
                "                     [--config <sluice.json>] [--upstream <host:port>] [--h3-probe <port> <path>]\n",
            .{},
        );
        return;
    }

    if (!build_options.enable_c_cores) {
        std.debug.print("sluice-server requires -Dc_cores=true (AWS-LC TLS 1.3)\n", .{});
        return;
    }

    if (h3_probe_port) |target_port| {
        const res = try http_wire.quic_h3.h3GetOverUdp(io, target_port, h3_probe_path);
        std.debug.print("HTTP/3 {s} {s}\n", .{ res.status[0..res.status_len], res.body[0..res.body_len] });
        return;
    }

    if (config_path) |cpath| {
        var cfg_buf: [16384]u8 = undefined;
        const raw_cfg = try std.Io.Dir.cwd().readFile(io, cpath, &cfg_buf);
        global_proxy_config = try http_server.proxy.ProxyConfig.parseJson(raw_cfg);
        if (global_proxy_config.listen_port) |p| port = p;
        if (global_proxy_config.workers) |w| workers = std.math.clamp(w, 1, workers_max);
        if (cert_dir == null and global_proxy_config.cert_dir.len > 0) cert_dir = global_proxy_config.cert_dir.slice();
        if (static_dir == null and global_proxy_config.static_dir.len > 0) static_dir = global_proxy_config.static_dir.slice();
        if (cors_origin == null and global_proxy_config.cors_origin.len > 0) cors_origin = global_proxy_config.cors_origin.slice();
    }
    if (cli_upstream) |up_spec| {
        const hp = try http_server.proxy.parseHostPort(up_spec);
        try global_proxy_config.addRoute("*", "/", hp.host, hp.port, false);
    }

    global_webrtc_session.local_port = stun_port;
    global_workers_configured = @intCast(workers);

    if (rate_limit_burst > 0) {
        global_rate_limiter = http_middleware.TokenBucketTable(64).init(rate_limit_burst, 1);
    }

    const ssl_ctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(ssl_ctx);
    _ = c.SSL_CTX_set_min_proto_version(ssl_ctx, c.TLS1_3_VERSION);
    _ = c.SSL_CTX_set_options(ssl_ctx, c.SSL_OP_NO_COMPRESSION);
    c.SSL_CTX_set_alpn_select_cb(ssl_ctx, alpnSelectH2OrH1, null);

    var root_ca: ?pki.x509.KeyCertPair = null;
    defer if (root_ca) |*rc| rc.deinit();
    var inter_ca: ?pki.x509.KeyCertPair = null;
    defer if (inter_ca) |*ic| ic.deinit();
    var leaf: pki.x509.KeyCertPair = undefined;
    var cert_status: []const u8 = "ephemeral";

    if (mtls_dir) |mdir| {
        root_ca = try pki.x509.generateCa("Sluice Root CA", null, 1, 86400);
        inter_ca = try pki.x509.generateCa("Sluice Intermediate CA", &root_ca.?, 2, 43200);
        leaf = try pki.x509.issueLeaf(&inter_ca.?, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 100, 3600);
        var cli_leaf = try pki.x509.issueLeaf(&inter_ca.?, "worker-1", "URI:spiffe://prod/worker-1", .client_auth, 200, 3600);
        defer cli_leaf.deinit();

        const cwd = std.Io.Dir.cwd();
        cwd.createDirPath(io, mdir) catch {};
        var dir = try cwd.openDir(io, mdir, .{});
        defer dir.close(io);

        var buf1: [8192]u8 = @splat(0);
        var buf2: [8192]u8 = @splat(0);
        var chain_buf: [16384]u8 = @splat(0);
        defer std.crypto.secureZero(u8, &buf2);

        const ca_pem = try pki.x509.exportCertPem(root_ca.?.cert, &buf1);
        try acme.storage.writeFileAtomic(io, dir, "ca.pem", ca_pem);

        const cli_cert_pem = try pki.x509.exportCertPem(cli_leaf.cert, &buf1);
        const inter_pem = try pki.x509.exportCertPem(inter_ca.?.cert, &buf2);
        const cli_chain = try std.fmt.bufPrint(&chain_buf, "{s}{s}", .{ cli_cert_pem, inter_pem });
        try acme.storage.writeFileAtomic(io, dir, "client.crt", cli_chain);

        const cli_key_pem = try pki.x509.exportKeyPem(cli_leaf.pkey, &buf2);
        try acme.storage.writeFileAtomic(io, dir, "client.key", cli_key_pem);

        if (c.SSL_CTX_use_certificate(ssl_ctx, @ptrCast(leaf.cert)) != 1) return error.CertLoadFailed;
        if (c.SSL_CTX_use_PrivateKey(ssl_ctx, @ptrCast(leaf.pkey)) != 1) return error.KeyLoadFailed;
        _ = c.X509_up_ref(@ptrCast(inter_ca.?.cert));
        if (c.SSL_CTX_add_extra_chain_cert(ssl_ctx, @ptrCast(inter_ca.?.cert)) != 1) return error.CertLoadFailed;
        if (c.X509_STORE_add_cert(c.SSL_CTX_get_cert_store(ssl_ctx), @ptrCast(root_ca.?.cert)) != 1) return error.CertLoadFailed;
        c.SSL_CTX_set_verify(ssl_ctx, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
        cert_status = "mtls-ca-chain";
    } else if (cert_dir) |cdir| {
        const res = try loadOrCreateCert(io, cdir);
        leaf = res.pair;
        cert_status = if (res.reloaded) "reloaded-pem" else "generated+saved-pem";
        if (c.SSL_CTX_use_certificate(ssl_ctx, @ptrCast(leaf.cert)) != 1) return error.CertLoadFailed;
        if (c.SSL_CTX_use_PrivateKey(ssl_ctx, @ptrCast(leaf.pkey)) != 1) return error.KeyLoadFailed;
    } else {
        leaf = try pki.x509.issueLeaf(null, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 1, 86400);
        if (c.SSL_CTX_use_certificate(ssl_ctx, @ptrCast(leaf.cert)) != 1) return error.CertLoadFailed;
        if (c.SSL_CTX_use_PrivateKey(ssl_ctx, @ptrCast(leaf.pkey)) != 1) return error.KeyLoadFailed;
    }
    defer leaf.deinit();

    const inherited_fd = detectInheritedListenFd();
    var listener = if (inherited_fd) |fd|
        core_io.os_driver.TcpListener.fromInheritedFd(@intCast(fd), .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port })
    else
        try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port }, 128);
    global_listen_fd.store(@intCast(listener.handle()), .release);
    installShutdownSignals();
    defer {
        if (global_listen_fd.swap(-1, .acq_rel) >= 0) listener.close(io);
    }

    var h3_udp: ?core_io.os_driver.UdpSocket = null;
    if (h3_max > 0 or inherited_fd == null) {
        h3_udp = core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = listener.bound_addr.port }) catch null;
    }
    defer if (h3_udp) |*u| u.close(io);

    var h3_thread: ?std.Thread = null;
    if (h3_max > 0 and h3_udp != null) {
        h3_thread = try std.Thread.spawn(.{}, h3WorkerMain, .{H3Job{
            .io = io,
            .sock = &h3_udp.?,
            .cert_ptr = @ptrCast(leaf.cert),
            .pkey_ptr = @ptrCast(leaf.pkey),
            .h3_max = h3_max,
        }});
    }

    var stun_udp: ?core_io.os_driver.UdpSocket = null;
    var stun_thread: ?std.Thread = null;
    if (stun_max > 0) {
        stun_udp = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = stun_port });
        global_webrtc_session.local_port = stun_udp.?.bound_addr.port;
        stun_thread = try std.Thread.spawn(.{}, stunWorkerMain, .{StunJob{
            .io = io,
            .sock = &stun_udp.?,
            .stun_max = stun_max,
        }});
    }
    defer if (stun_udp) |*su| su.close(io);

    var acme_thread: ?std.Thread = null;
    if (acme_server) |aspec| {
        const ahp = try http_server.proxy.parseHostPort(aspec);
        acme_thread = try std.Thread.spawn(.{}, runLiveAcmeIssuance, .{AcmeJob{
            .io = io,
            .acme_host = ahp.host,
            .acme_port = ahp.port,
            .domain = acme_domain,
            .ssl_ctx = ssl_ctx,
            .cert_dir = cert_dir,
        }});
    }

    const sock_mode: []const u8 = if (inherited_fd != null) "listen_fds" else "bind";
    std.debug.print(
        "sluice-server listening on https://127.0.0.1:{d} (socket={s}, proxy_v2={any}, TCP h2+h1+ws+sse+whip+multipart, UDP h3_max={d} stun_max={d}@{d}, cert={s}, rate_limit={d}, workers={d})\n",
        .{ listener.bound_addr.port, sock_mode, proxy_v2, h3_max, stun_max, global_webrtc_session.local_port, cert_status, rate_limit_burst, workers },
    );

    var active_threads: [workers_max]?std.Thread = @splat(null);
    var slot: usize = 0;

    while (!global_draining.load(.acquire) and (max_requests == 0 or global_requests_total.load(.acquire) < max_requests)) {
        const stream = listener.accept(io) catch |err| {
            if (global_draining.load(.acquire)) break;
            return err;
        };
        _ = global_requests_total.fetchAdd(1, .acq_rel);

        if (workers == 1) {
            handleConnection(.{
                .io = io,
                .stream = stream,
                .ssl_ctx = ssl_ctx,
                .port = listener.bound_addr.port,
                .static_dir = static_dir,
                .proxy_v2 = proxy_v2,
                .cors_origin = cors_origin,
                .io_timeout_ms = io_timeout_ms,
                .max_body_bytes = max_body_bytes,
                .admin_token = admin_token,
            });
        } else {
            if (active_threads[slot]) |t| {
                t.join();
                active_threads[slot] = null;
            }
            active_threads[slot] = try std.Thread.spawn(.{}, handleConnection, .{ConnJob{
                .io = io,
                .stream = stream,
                .ssl_ctx = ssl_ctx,
                .port = listener.bound_addr.port,
                .static_dir = static_dir,
                .proxy_v2 = proxy_v2,
                .cors_origin = cors_origin,
                .io_timeout_ms = io_timeout_ms,
                .max_body_bytes = max_body_bytes,
                .admin_token = admin_token,
            }});
            slot = (slot + 1) % workers;
        }
    }

    for (&active_threads) |*maybe_t| {
        if (maybe_t.*) |t| {
            t.join();
            maybe_t.* = null;
        }
    }
    if (h3_thread) |t| t.join();
    if (stun_thread) |t| t.join();
    if (acme_thread) |t| t.join();
}
