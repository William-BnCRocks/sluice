//! Application, telemetry, and admin HTTP/HTTP3 handlers for sluice-server.

const std = @import("std");
const build_options = @import("build_options");
const core_io = @import("core_io");
const tls = @import("tls");
const acme = @import("acme");
const webrtc = @import("webrtc");
const cluster = @import("cluster");
const http_wire = @import("http_wire");
const http_middleware = @import("http_middleware");
const http_server = @import("http_server");
const telemetry = @import("telemetry");
const state = @import("server_state.zig");
const endpoints = @import("endpoints.zig");

pub fn metricsHandler(ctx: *const http_server.RequestContext) http_server.Response {
    state.Observation.selected(ctx, .metrics);
    const result = state.buildMetricsScrape() catch return .{ .status = 503, .body = .{ .slice = "metrics scrape unavailable" } };
    return .{ .status = 200, .content_type = "text/plain; version=0.0.4", .body = .{ .stream = .{
        .ctx = result,
        .nextFn = state.meters.Scrape.next,
        .releaseFn = state.meters.Scrape.release,
    } } };
}

pub fn spansHandler(ctx: *const http_server.RequestContext) http_server.Response {
    state.Observation.selected(ctx, .spans);
    state.lockState();
    defer state.unlockState();
    var batch: [16]telemetry.SpanRecord = undefined;
    var count: usize = 0;
    while (count < batch.len) {
        const rec = state.global_spans.pop() orelse break;
        batch[count] = rec;
        count += 1;
    }
    const body = telemetry.formatOtlpJsonBatch("sluice-server", batch[0..count], ctx.scratch) catch
        return .{ .status = 500, .body = .{ .slice = "otlp buffer full" } };
    return .{ .status = 200, .body = .{ .slice = body } };
}

pub fn jobHandler(ctx: *const http_server.RequestContext) http_server.Response {
    state.Observation.selected(ctx, .jobs);
    const id = ctx.param("id") orelse return .{ .status = 400, .body = .{ .slice = "missing id" } };
    return .{ .status = 200, .body = .{ .slice = id } };
}

pub fn turnCredsHandler(ctx: *const http_server.RequestContext) http_server.Response {
    state.Observation.selected(ctx, .turn);
    state.lockState();
    defer state.unlockState();
    const creds = webrtc.generateTurnCredentials("sluice-turn-shared-secret", "sluice-peer", 1_700_000_000, 3600) catch
        return .{ .status = 500, .body = .{ .slice = "turn error" } };
    const media_port = state.global_webrtc_session.local_port;
    const body = std.fmt.bufPrint(
        ctx.scratch,
        "{{\"username\":\"{s}\",\"password\":\"{s}\",\"ttl\":3600,\"media_udp_port\":{d},\"uris\":[\"turn:127.0.0.1:3478?transport=udp\"]}}",
        .{ creds.username(), creds.password(), media_port },
    ) catch return .{ .status = 500, .body = .{ .slice = "turn buffer full" } };
    return .{ .status = 200, .body = .{ .slice = body } };
}

pub fn acmeChallengeHandler(ctx: *const http_server.RequestContext) http_server.Response {
    state.Observation.selected(ctx, .acme);
    state.lockState();
    defer state.unlockState();
    const tok = ctx.param("token") orelse return .{ .status = 400, .body = .{ .slice = "missing token" } };
    const expected = state.global_acme_token_buf[0..state.global_acme_token_len];
    if (std.mem.eql(u8, tok, expected)) {
        if (state.global_acme_keyauth_len > ctx.scratch.len) return .{ .status = 500 };
        const reply = ctx.scratch[0..state.global_acme_keyauth_len];
        @memcpy(reply, state.global_acme_keyauth_buf[0..state.global_acme_keyauth_len]);
        return .{ .status = 200, .body = .{ .slice = reply } };
    }
    return .{ .status = 404, .body = .{ .slice = "challenge not found" } };
}

pub fn adminHandler(ctx: *const http_server.RequestContext) http_server.Response {
    state.Observation.selected(ctx, .admin);
    state.lockState();
    defer state.unlockState();

    const path = ctx.parsed.path;
    if (ctx.parsed.method == .GET and std.mem.eql(u8, path, "/admin/health")) {
        const draining = state.global_draining.load(.acquire);
        const active_conns = state.global_inflight_conns.load(.acquire);
        const req_total = state.global_requests_total.load(.acquire);
        const routes_count: usize = if (state.managed_routes) |*ctrl|
            ctrl.active.table.exact_count + @as(usize, @intFromBool(ctrl.active.table.has_wildcard))
        else
            state.global_proxy_config.route_count;
        const body = std.fmt.bufPrint(
            ctx.scratch,
            "{{\"status\":\"{s}\",\"draining\":{any},\"active_connections\":{d},\"requests_total\":{d},\"routes_configured\":{d}}}",
            .{ if (draining) "draining" else "ok", draining, active_conns, req_total, routes_count },
        ) catch return .{ .status = 500, .body = .{ .slice = "health buffer full" } };
        return .{ .status = if (draining) 503 else 200, .content_type = "application/json", .body = .{ .slice = body } };
    }

    if (ctx.parsed.method == .GET and std.mem.eql(u8, path, "/admin/cluster/status")) {
        const cur_epoch = if (state.global_stek_ring.currentEncryptKey()) |k| k.epoch else 0;
        var active_leases: u32 = 0;
        for (state.global_cluster_leases.leases) |l| {
            if (l.occupied) active_leases += 1;
        }
        const body = std.fmt.bufPrint(
            ctx.scratch,
            "{{\"stek_epoch\":{d},\"active_leases\":{d},\"revocation_version\":{d},\"revoked_count\":{d},\"whip_sessions\":{d},\"stun_checks_passed\":{d},\"webrtc_state\":\"{s}\",\"datachannel_rx\":{d}}}",
            .{
                cur_epoch,
                active_leases,
                state.global_revocation_sync.applied_version,
                state.global_revocations.count,
                state.global_whip_sessions,
                state.global_webrtc_session.stun_checks_passed,
                @tagName(state.global_webrtc_session.state),
                state.global_webrtc_session.datachannel_rx_count,
            },
        ) catch return .{ .status = 500, .body = .{ .slice = "cluster buffer full" } };
        return .{ .status = 200, .body = .{ .slice = body } };
    }

    if (ctx.parsed.method == .GET and std.mem.eql(u8, path, "/admin/io/offload")) {
        const wc: u16 = @max(1, state.global_workers_configured);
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
            ctx.scratch,
            "{{\"workers\":{d},\"quic_lb_steered_worker\":{d},\"bpf_instructions\":{d},\"gso_coalesced_segments\":{d},\"gso_total_bytes\":{d}}}",
            .{ wc, steered, bpf.len, gso.datagram_count, gso.total_bytes },
        ) catch return .{ .status = 500, .body = .{ .slice = "cluster buffer full" } };
        return .{ .status = 200, .body = .{ .slice = body } };
    }

    if (ctx.parsed.method == .GET and std.mem.eql(u8, path, "/admin/acme/status")) {
        if (state.global_provisioned) |prov| return prov.respond(ctx, 200, "");
        const renew_23 = acme.nextRenewalEpoch(state.global_acme_not_before, state.global_acme_not_after, null, 42);
        const renew_ari = acme.nextRenewalEpoch(
            state.global_acme_not_before,
            state.global_acme_not_after,
            .{ .start_epoch = state.global_acme_not_before + 3600, .end_epoch = state.global_acme_not_before + 7200 },
            42,
        );
        const active_der = if (state.global_host_policy.activeCert()) |ac| ac.leaf_der else "none";
        const body = std.fmt.bufPrint(
            ctx.scratch,
            "{{\"domain\":\"{s}\",\"state\":\"{s}\",\"generation\":{d},\"active_cert\":\"{s}\",\"renew_lifetime_epoch\":{d},\"renew_ari_epoch\":{d}}}",
            .{
                state.global_acme_client.domain(),
                @tagName(state.global_acme_client.state),
                state.global_acme_generation,
                active_der,
                renew_23,
                renew_ari,
            },
        ) catch return .{ .status = 500, .body = .{ .slice = "cluster buffer full" } };
        return .{ .status = 200, .body = .{ .slice = body } };
    }

    if (ctx.parsed.method == .POST and std.mem.eql(u8, path, "/admin/acme/renew")) {
        if (state.global_provisioned) |*prov| {
            // The server loop rereads the directory; status reports the outcome.
            prov.rotations_requested += 1;
            state.global_ephemeral_rotate_pending.store(true, .release);
            return prov.respond(ctx, 202, "\"queued\":true,");
        }
        state.global_acme_client = acme.AcmeClient.init("localhost", "/acme/directory", .http_01) catch
            return .{ .status = 500, .body = .{ .slice = "acme init failed" } };
        var steps: u32 = 0;
        while (state.global_acme_client.pollRequest()) |req| : (steps += 1) {
            if (steps >= 16) break;
            const sim_body: []const u8 = if (std.mem.eql(u8, req.url, "/acme/new-order"))
                "tok-123"
            else if (std.mem.eql(u8, req.url, "/acme/order/1"))
                "valid"
            else if (std.mem.eql(u8, req.url, "/acme/cert/1"))
                "sluice-cert-renewed"
            else
                "ok";
            state.global_acme_client.onResponse(200, "nonce-live", sim_body, "sluice-thumbprint", 1_700_010_000);
        }

        const ka = state.global_acme_client.keyAuthorization();
        if (ka.len > 0 and ka.len <= state.global_acme_keyauth_buf.len) {
            @memcpy(state.global_acme_keyauth_buf[0..ka.len], ka);
            state.global_acme_keyauth_len = ka.len;
        }

        state.global_acme_generation += 1;
        state.global_ephemeral_rotate_pending.store(true, .release);
        const use_b = (state.global_acme_generation % 2 == 0);
        const next_bundle = if (use_b) &state.global_tls_bundle_b else &state.global_tls_bundle_a;
        const retired_const = state.global_host_policy.rotateCert(next_bundle);
        var wiped_retired = false;
        if (retired_const) |rc_ptr| {
            if (rc_ptr == &state.global_tls_bundle_a) {
                state.global_tls_bundle_a.private_key.wipe();
                wiped_retired = std.mem.allEqual(u8, &state.global_tls_key_a, 0);
            } else if (rc_ptr == &state.global_tls_bundle_b) {
                state.global_tls_bundle_b.private_key.wipe();
                wiped_retired = std.mem.allEqual(u8, &state.global_tls_key_b, 0);
            }
        }
        const active_der = if (state.global_host_policy.activeCert()) |ac| ac.leaf_der else "none";
        const body = std.fmt.bufPrint(
            ctx.scratch,
            "{{\"state\":\"{s}\",\"steps\":{d},\"generation\":{d},\"active_cert\":\"{s}\",\"retired_key_wiped\":{any}}}",
            .{ @tagName(state.global_acme_client.state), steps, state.global_acme_generation, active_der, wiped_retired },
        ) catch return .{ .status = 500, .body = .{ .slice = "cluster buffer full" } };
        return .{ .status = 200, .body = .{ .slice = body } };
    }

    if (ctx.parsed.method == .POST and std.mem.eql(u8, path, "/admin/cluster/stek-rotate")) {
        state.global_stek_epoch += 1;
        var next_key: [cluster.stek_key_bytes]u8 = undefined;
        @memset(&next_key, @truncate(state.global_stek_epoch & 0xFF));
        state.global_stek_ring.rotate(state.global_stek_epoch, next_key);
        const body = std.fmt.bufPrint(
            ctx.scratch,
            "{{\"rotated\":true,\"stek_epoch\":{d}}}",
            .{state.global_stek_epoch},
        ) catch return .{ .status = 500, .body = .{ .slice = "cluster buffer full" } };
        return .{ .status = 200, .body = .{ .slice = body } };
    }

    if (ctx.parsed.method == .POST and std.mem.startsWith(u8, path, "/admin/cluster/lease")) {
        const acquired = state.global_cluster_leases.tryAcquire(0x51C3_AC4E, 1, 1_700_000_100, 3600) catch false;
        const body = std.fmt.bufPrint(
            ctx.scratch,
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
        // The same serial forms as /admin/revocations/add, checked before the list or version changes.
        var serial_buf: [tls.serial_bytes_max]u8 = undefined;
        const serial = tls.RevocationList.parseSerialText(rest[slash + 1 ..], &serial_buf) catch
            return .{ .status = 400, .body = .{ .slice = "invalid serial" } };
        const added = state.global_revocation_sync.applyCheckedDelta(
            .{ .version = ver, .serial_bytes = &.{serial} },
            &state.global_revocations,
        ) catch |err| switch (err) {
            error.InvalidSerial => return .{ .status = 400, .body = .{ .slice = "invalid serial" } },
            error.RevocationListFull => return .{ .status = 500, .body = .{ .slice = "revocation list full" } },
        };
        const body = std.fmt.bufPrint(
            ctx.scratch,
            "{{\"applied_version\":{d},\"added\":{d},\"revoked_count\":{d}}}",
            .{ state.global_revocation_sync.applied_version, added, state.global_revocations.count },
        ) catch return .{ .status = 500, .body = .{ .slice = "cluster buffer full" } };
        return .{ .status = 200, .body = .{ .slice = body } };
    }

    var admin_state = http_server.admin_api.AdminState{
        .draining = &state.global_draining,
        .revocations = &state.global_revocations,
        .histogram = &state.global_hist,
    };
    const method_str: []const u8 = switch (ctx.parsed.method) {
        .GET => "GET",
        .POST => "POST",
        else => "OTHER",
    };
    const res = http_server.admin_api.dispatchAdmin(&admin_state, method_str, path, ctx.scratch);
    return .{ .status = res.status, .body = .{ .slice = res.body } };
}

pub const AppServer = http_server.Server(.{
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

pub const H3Auth = struct {
    io: std.Io,
    token: ?[]const u8,
    require_client_cert: bool,
    cors_origin: ?[]const u8,
    // Each worker dispatches and submits one response synchronously.
    pending: ?state.Observation = null,

    fn finishHandoff(ctx: ?*anyopaque, submitted: bool) void {
        const self: *H3Auth = @ptrCast(@alignCast(ctx.?));
        var observation = self.pending.?;
        self.pending = null;
        if (!submitted) observation.status = null;
        observation.finish(self.io);
    }
};

pub fn h3AppDispatch(
    ctx: ?*anyopaque,
    request: http_wire.quic_h3.H3Request,
    status_out: *[8]u8,
    body_out: []u8,
) http_wire.quic_h3.H3DispatchResult {
    const policy: *H3Auth = @ptrCast(@alignCast(ctx.?));
    std.debug.assert(policy.pending == null);
    var observation = state.Observation.begin(policy.io);
    if (request.traceparent) |tp| observation.admission.parent = telemetry.TraceContext.parseTraceparent(tp);
    var app = AppServer{};
    if (state.global_draining.load(.acquire)) app.beginDrain();
    var synth_req: [512]u8 = undefined;
    var cors: http_middleware.CorsDecision = .{ .allowed = true };
    var cn: [state.peer_cn_bytes_max]u8 = undefined;
    var san: [state.peer_san_bytes_max]u8 = undefined;
    var reply_scratch: [8192]u8 = undefined;
    var decision: state.admin_policy.Decision = .forbidden;
    const res: http_server.Response = dispatch: {
        observation.method = if (http_wire.isValidMethodToken(request.method))
            (http_wire.Method.parse(request.method) orelse .OTHER)
        else
            null;
        // Each new request rechecks the verified peer, before CORS,
        // authorization, rate limiting or any handler runs for it. As on TCP,
        // a name too long for the buffers keeps the request served but out
        // of the handler's view.
        var peer: ?http_server.tls_filter.VerifiedPeer = null;
        if (policy.require_client_cert) {
            const is_head = std.mem.eql(u8, request.method, "HEAD");
            peer = http_server.tls_filter.extractVerifiedPeerFromSsl(@ptrCast(@alignCast(request.ssl)), &cn, &san) orelse
                break :dispatch .{ .status = 403, .body = if (is_head) .empty else .{ .slice = "client certificate unavailable" } };
            if (state.isRevokedPeer(&peer.?.cert)) break :dispatch .{ .status = 403, .body = if (is_head) .empty else .{ .slice = "client certificate revoked" } };
        }
        const operation = state.admin_policy.resolve(request.path, .application);
        if (state.global_admin_isolated.load(.acquire) and (operation == .admin or operation == .route_control or operation == .sni_control)) {
            break :dispatch .{ .status = 404 };
        }
        decision = state.admin_policy.authorize(operation, policy.token, request.authorization);
        const method = observation.method orelse break :dispatch .{ .status = 400 };
        for (request.path) |ch| if (ch <= 0x20 or ch == 0x7f) break :dispatch .{ .status = 400 };
        const req_line = std.fmt.bufPrint(&synth_req, "{s} {s} HTTP/1.1\r\nHost: localhost\r\n\r\n", .{ request.method, request.path }) catch
            break :dispatch .{ .status = 414 };
        cors = endpoints.requestCors(policy.cors_origin, method, request.origin, request.preflight);
        if (!cors.allowed) break :dispatch .{ .status = 403 };
        if (cors.is_preflight) break :dispatch .{ .status = 204 };
        switch (decision) {
            .forbidden => break :dispatch .{ .status = 403 },
            .challenge => break :dispatch .{ .status = 401 },
            .allow => {},
        }
        if (!state.checkRateLimit(policy.io)) break :dispatch .{ .status = 429 };
        // Managed publication stays on its single TCP dispatcher.
        if (operation == .route_control or operation == .sni_control) break :dispatch .{ .status = 404 };
        if (request.early_data and !method.isIdempotent()) break :dispatch .{ .status = 425 };
        if (!http_middleware.checkCsrf(method, request.fetch_site)) break :dispatch .{ .status = 403 };
        observation.enterApplication(method, http_server.route_preview.pathWithoutQuery(request.path));
        break :dispatch app.dispatchRawWithContext(req_line, if (peer) |*verified| verified.forApplication() else null, 0, &observation, &reply_scratch);
    };
    observation.status = res.status;
    policy.pending = observation;
    const status_str = std.fmt.bufPrint(status_out, "{d}", .{res.status}) catch unreachable;
    var external: ?http_wire.quic_h3.OwnedBody = null;
    const body: []const u8 = switch (res.body) {
        .slice => |bytes| bytes,
        .stream => |stream| blk: {
            // Metrics uses a bounded, owned snapshot on both listeners.
            std.debug.assert(stream.nextFn == state.meters.Scrape.next);
            const scrape: *state.meters.Scrape = @ptrCast(@alignCast(stream.ctx));
            external = .{ .bytes = scrape.bytes.written(), .ctx = scrape, .release = state.meters.Scrape.release };
            break :blk scrape.bytes.written();
        },
        else => "",
    };
    const n = @min(body.len, body_out.len);
    // A scrape can exceed the peer's stream credit even when it fits inline.
    if (external == null) @memcpy(body_out[0..n], body[0..n]);
    return .{
        .status_len = status_str.len,
        .body_len = n,
        .external_body = external,
        .on_handoff = H3Auth.finishHandoff,
        .challenge_bearer = res.status == 401 and decision == .challenge,
        .allow_origin = cors.allow_origin,
        .preflight = cors.is_preflight,
        .retry_after_one_second = res.status == 429,
    };
}
