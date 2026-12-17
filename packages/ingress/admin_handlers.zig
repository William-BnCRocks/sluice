//! Application, telemetry, and admin HTTP/HTTP3 handlers for sluice-server.

const std = @import("std");
const build_options = @import("build_options");
const core_io = @import("core_io");
const tls = @import("tls");
const webrtc = @import("webrtc");
const cluster = @import("cluster");
const http_wire = @import("http_wire");
const http_middleware = @import("http_middleware");
const http_server = @import("http_server");
const telemetry = @import("telemetry");
const state = @import("server_state.zig");
const endpoints = @import("endpoints.zig");

fn trafficFor(ctx: *const http_server.RequestContext) *state.Traffic {
    return if (ctx.appState(state.Observation)) |obs| obs.traffic else &state.default_traffic;
}

fn controlFor(ctx: *const http_server.RequestContext) *state.Control {
    return if (ctx.appState(state.Observation)) |obs| obs.control else &state.default_control;
}

pub fn metricsHandler(ctx: *const http_server.RequestContext) http_server.Response {
    state.Observation.selected(ctx, .metrics);
    const result = trafficFor(ctx).buildMetricsScrape() catch return .{ .status = 503, .body = .{ .slice = "metrics scrape unavailable" } };
    return .{ .status = 200, .content_type = "text/plain; version=0.0.4", .body = .{ .stream = .{
        .ctx = result,
        .nextFn = state.meters.Scrape.next,
        .releaseFn = state.meters.Scrape.release,
    } } };
}

pub fn spansHandler(ctx: *const http_server.RequestContext) http_server.Response {
    state.Observation.selected(ctx, .spans);
    const traffic = trafficFor(ctx);
    traffic.lock();
    var batch: [16]telemetry.SpanRecord = undefined;
    var count: usize = 0;
    while (count < batch.len) {
        const rec = traffic.spans.pop() orelse break;
        batch[count] = rec;
        count += 1;
    }
    traffic.unlock();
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
    const observation = ctx.appState(state.Observation) orelse
        return .{ .status = 503, .body = .{ .slice = "request time unavailable" } };
    const now = @divFloor(observation.admission.epoch_ns, std.time.ns_per_s);
    const ttl = 3600;
    const control = observation.control;
    control.lockState();
    if (!control.turn_fixture_ready) {
        control.unlockState();
        return .{ .status = 503, .body = .{ .slice = "turn fixture unavailable" } };
    }
    var key = control.turn_fixture_key;
    defer std.crypto.secureZero(u8, &key);
    const media_port = control.webrtc_session.local_port;
    control.unlockState();
    const creds = webrtc.generateTurnCredentials(&key, "sluice-peer", now, ttl) catch
        return .{ .status = 500, .body = .{ .slice = "turn error" } };
    const body = std.fmt.bufPrint(
        ctx.scratch,
        "{{\"fixture\":true,\"username\":\"{s}\",\"password\":\"{s}\",\"ttl\":{d},\"media_udp_port\":{d},\"uris\":[\"turn:127.0.0.1:3478?transport=udp\"]}}",
        .{ creds.username(), creds.password(), ttl, media_port },
    ) catch return .{ .status = 500, .body = .{ .slice = "turn buffer full" } };
    return .{ .status = 200, .content_type = "application/json", .body = .{ .slice = body } };
}

pub fn acmeChallengeHandler(ctx: *const http_server.RequestContext) http_server.Response {
    state.Observation.selected(ctx, .acme);
    const control = controlFor(ctx);
    if (control.issuance.responder) |responder| {
        const reply = responder.serveInto(.GET, ctx.clean_path, ctx.header("Host"), ctx.now_ns, ctx.scratch);
        return .{ .status = reply.status, .body = .{ .slice = reply.body } };
    }
    return .{ .status = 404, .body = .{ .slice = "challenge not found" } };
}

pub fn adminHandler(ctx: *const http_server.RequestContext) http_server.Response {
    state.Observation.selected(ctx, .admin);
    const control = controlFor(ctx);
    control.lockState();
    defer control.unlockState();

    const path = ctx.parsed.path;
    const clean_path = http_server.route_preview.pathWithoutQuery(path);
    if (ctx.parsed.method == .GET and std.mem.eql(u8, clean_path, "/admin/health")) {
        const draining = control.isDraining();
        if (!draining and control.isPaused())
            return .{ .status = 503, .content_type = "application/json", .body = .{ .slice = "{\"status\":\"paused\"}" } };
        const body = if (draining) "{\"status\":\"draining\"}" else "{\"status\":\"ok\"}";
        return .{ .status = if (draining) 503 else 200, .content_type = "application/json", .body = .{ .slice = body } };
    }

    if (ctx.parsed.method == .GET and std.mem.eql(u8, path, "/admin/cluster/status")) {
        const cur_epoch = if (control.stek_ring.currentEncryptKey()) |k| k.epoch else 0;
        var active_leases: u32 = 0;
        for (control.cluster_leases.leases) |l| {
            if (l.occupied) active_leases += 1;
        }
        const body = std.fmt.bufPrint(
            ctx.scratch,
            "{{\"stek_epoch\":{d},\"active_leases\":{d},\"revocation_version\":{d},\"revoked_count\":{d},\"whip_sessions\":{d},\"stun_checks_passed\":{d},\"webrtc_state\":\"{s}\",\"datachannel_rx\":{d}}}",
            .{
                cur_epoch,
                active_leases,
                control.revocation_sync.applied_version,
                control.revocations.count,
                control.whip_sessions,
                control.webrtc_session.stun_checks_passed,
                @tagName(control.webrtc_session.state),
                control.webrtc_session.datachannel_rx_count,
            },
        ) catch return .{ .status = 500, .body = .{ .slice = "cluster buffer full" } };
        return .{ .status = 200, .body = .{ .slice = body } };
    }

    if (ctx.parsed.method == .GET and std.mem.eql(u8, path, "/admin/io/offload")) {
        const wc: u16 = @max(1, control.workers_configured);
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
            "{{\"simulation\":true,\"workers\":{d},\"quic_lb_steered_worker\":{d},\"bpf_instructions\":{d},\"gso_coalesced_segments\":{d},\"gso_total_bytes\":{d}}}",
            .{ wc, steered, bpf.len, gso.datagram_count, gso.total_bytes },
        ) catch return .{ .status = 500, .body = .{ .slice = "cluster buffer full" } };
        return .{ .status = 200, .body = .{ .slice = body } };
    }

    if (ctx.parsed.method == .GET and std.mem.eql(u8, path, "/admin/acme/status")) {
        if (control.provisioned) |prov| return prov.respond(ctx, 200, "");
        return control.issuance.respond(ctx);
    }

    if (ctx.parsed.method == .POST and std.mem.eql(u8, path, "/admin/acme/renew")) {
        if (control.isDraining() or control.renewals_stopped.load(.acquire))
            return .{ .status = 503, .body = .{ .slice = "draining" } };
        if (control.provisioned) |*prov| {
            // The server loop rereads the directory; status reports the outcome.
            prov.rotations_requested += 1;
            control.ephemeral_rotate_pending.store(true, .release);
            return prov.respond(ctx, 202, "\"queued\":true,");
        }
        return control.issuance.request();
    }

    if (ctx.parsed.method == .POST and std.mem.eql(u8, path, "/admin/cluster/stek-rotate")) {
        control.stek_epoch += 1;
        var next_key: [cluster.stek_key_bytes]u8 = undefined;
        @memset(&next_key, @truncate(control.stek_epoch & 0xFF));
        control.stek_ring.rotate(control.stek_epoch, next_key);
        const body = std.fmt.bufPrint(
            ctx.scratch,
            "{{\"rotated\":true,\"stek_epoch\":{d}}}",
            .{control.stek_epoch},
        ) catch return .{ .status = 500, .body = .{ .slice = "cluster buffer full" } };
        return .{ .status = 200, .body = .{ .slice = body } };
    }

    if (ctx.parsed.method == .POST and std.mem.startsWith(u8, path, "/admin/cluster/lease")) {
        const acquired = control.cluster_leases.tryAcquire(0x51C3_AC4E, 1, 1_700_000_100, 3600) catch false;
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
        const added = control.revocation_sync.applyCheckedDelta(
            .{ .version = ver, .serial_bytes = &.{serial} },
            &control.revocations,
        ) catch |err| switch (err) {
            error.VersionGap => {
                const applied = control.revocation_sync.applied_version;
                const body = std.fmt.bufPrint(
                    ctx.scratch,
                    "{{\"applied_version\":{d},\"expected_version\":{d}}}",
                    .{ applied, applied + 1 },
                ) catch return .{ .status = 500, .body = .{ .slice = "cluster buffer full" } };
                return .{ .status = 409, .content_type = "application/json", .body = .{ .slice = body } };
            },
            error.InvalidSerial => return .{ .status = 400, .body = .{ .slice = "invalid serial" } },
            error.RevocationListFull => return .{ .status = 500, .body = .{ .slice = "revocation list full" } },
        };
        const body = std.fmt.bufPrint(
            ctx.scratch,
            "{{\"applied_version\":{d},\"added\":{d},\"revoked_count\":{d}}}",
            .{ control.revocation_sync.applied_version, added, control.revocations.count },
        ) catch return .{ .status = 500, .body = .{ .slice = "cluster buffer full" } };
        return .{ .status = 200, .body = .{ .slice = body } };
    }

    const traffic = trafficFor(ctx);
    traffic.lock();
    defer traffic.unlock();
    var admin_state = http_server.admin_api.AdminState{
        .draining = &control.draining,
        .revocations = &control.revocations,
        .histogram = &traffic.hist,
    };
    const method_str: []const u8 = switch (ctx.parsed.method) {
        .GET => "GET",
        .POST => "POST",
        else => "OTHER",
    };
    const res = http_server.admin_api.dispatchAdmin(&admin_state, method_str, path, ctx.scratch);
    const ct: ?[]const u8 = if (ctx.parsed.method == .GET and std.mem.eql(u8, clean_path, "/admin/metrics") and res.status == 200)
        "text/plain; version=0.0.4"
    else
        null;
    return .{ .status = res.status, .content_type = ct, .body = .{ .slice = res.body } };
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
    control: *state.Control = &state.default_control,
    traffic: *state.Traffic = &state.default_traffic,
    stop_requested: ?*const std.atomic.Value(bool) = null,
    io: std.Io,
    token: ?[]const u8,
    require_client_cert: bool,
    cors_origin: ?[]const u8,
    // Each worker dispatches and submits one response synchronously.
    pending: ?state.Observation = null,

    pub fn drainRequested(ctx: ?*anyopaque) bool {
        const policy: *const H3Auth = @ptrCast(@alignCast(ctx.?));
        if (policy.stop_requested) |stop| if (stop.load(.acquire)) return true;
        return policy.control.isDraining();
    }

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
    var observation = state.Observation.start(policy.io, policy.traffic, policy.control);
    if (request.traceparent) |tp| observation.admission.parent = telemetry.TraceContext.parseTraceparent(tp);
    var app = AppServer{};
    if (H3Auth.drainRequested(ctx)) app.beginDrain();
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
            if (policy.control.isRevokedPeer(&peer.?.cert)) break :dispatch .{ .status = 403, .body = if (is_head) .empty else .{ .slice = "client certificate revoked" } };
        }
        const operation = state.admin_policy.resolve(request.path, .application);
        if (policy.control.admin_isolated.load(.acquire) and (operation == .admin or operation == .route_control or operation == .sni_control)) {
            break :dispatch .{ .status = 404 };
        }
        decision = state.admin_policy.authorize(operation, policy.token, request.authorization);
        const method = observation.method orelse break :dispatch .{ .status = 400 };
        for (request.path) |ch| if (ch <= 0x20 or ch == 0x7f) break :dispatch .{ .status = 400 };
        const authority = request.authority orelse break :dispatch .{ .status = 400 };
        if (authority.len == 0) break :dispatch .{ .status = 400 };
        for (authority) |ch| if (ch <= 0x20 or ch == 0x7f) break :dispatch .{ .status = 400 };
        const req_line = std.fmt.bufPrint(&synth_req, "{s} {s} HTTP/1.1\r\nHost: {s}\r\n\r\n", .{ request.method, request.path, authority }) catch
            break :dispatch .{ .status = 414 };
        cors = endpoints.requestCors(policy.cors_origin, method, request.origin, request.preflight);
        if (!cors.allowed) break :dispatch .{ .status = 403 };
        if (cors.is_preflight) break :dispatch .{ .status = 204 };
        switch (decision) {
            .forbidden => break :dispatch .{ .status = 403 },
            .challenge => break :dispatch .{ .status = 401 },
            .allow => {},
        }
        if (!policy.control.checkRateLimit(policy.io)) break :dispatch .{ .status = 429 };
        // Managed publication stays on its single TCP dispatcher.
        if (operation == .route_control or operation == .sni_control) break :dispatch .{ .status = 404 };
        if (request.early_data and !method.isIdempotent()) break :dispatch .{ .status = 425 };
        if (!http_middleware.checkCsrf(method, request.fetch_site)) break :dispatch .{ .status = 403 };
        observation.enterApplication(method, http_server.route_preview.pathWithoutQuery(request.path));
        const now_ns: i64 = @intCast(@max(0, observation.admission.started.nanoseconds));
        break :dispatch app.dispatchRawWithContext(req_line, if (peer) |*verified| verified.forApplication() else null, now_ns, &observation, &reply_scratch);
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
