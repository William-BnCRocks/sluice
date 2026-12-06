//! sluice-server: Direct-TLS 1.3 HTTP/1.1, HTTP/2, HTTP/3, WebSocket/SSE, and reverse-proxy server.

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

const routes = @import("route_control.zig");
const meters = @import("request_metrics.zig");
const admin_policy = @import("admin_policy.zig");
var managed_routes: ?routes.Control = null;

const workers_max: u32 = 16;
const ServerPump = http_server.tls_pump.TlsPump(64, 128);
var global_pump: ServerPump = undefined;
const StaticBufSlot = struct {
    in_use: bool = false,
    data: [65536]u8 = undefined,
    start: usize = 0,
    len: usize = 0,
    off: usize = 0,

    fn nextFn(ctx: *anyopaque, out: []u8) anyerror!?u32 {
        const self: *StaticBufSlot = @ptrCast(@alignCast(ctx));
        if (self.off >= self.len) return null;
        const avail = self.len - self.off;
        const n = @min(avail, out.len);
        @memcpy(out[0..n], self.data[self.start + self.off .. self.start + self.off + n]);
        self.off += n;
        return @intCast(n);
    }

    fn releaseFn(ctx: *anyopaque) void {
        const self: *StaticBufSlot = @ptrCast(@alignCast(ctx));
        self.start = 0;
        self.len = 0;
        self.off = 0;
        self.in_use = false;
    }
};

var global_static_buf_pool: [16]StaticBufSlot = @splat(.{});

fn acquireStaticBufSlot() ?*StaticBufSlot {
    for (&global_static_buf_pool) |*slot| {
        if (!slot.in_use) {
            slot.in_use = true;
            slot.start = 0;
            slot.len = 0;
            slot.off = 0;
            return slot;
        }
    }
    return null;
}

fn isHopByHopHeader(name: []const u8) bool {
    const hop = [_][]const u8{
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "te",
        "trailer",
        "proxy-authenticate",
        "proxy-authorization",
        "content-length",
        "content-type",
    };
    for (hop) |h| {
        if (std.ascii.eqlIgnoreCase(name, h)) return true;
    }
    return false;
}

var global_acme_reload_pending: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);
var global_ephemeral_rotate_pending: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);

var global_hist = telemetry.LatencyHistogram{};
var global_meters: meters.Registry = .{};
var global_spans = telemetry.SpanRing(64){};
const SpanExporter = telemetry.otlp_export.SpanExporter(1024, 64);
/// Private first argument that turns this executable into the exporter's
/// short-lived resolver helper: `__otlp-resolve HOST LIFETIME_MS`.
const otlp_resolve_subcommand = "__otlp-resolve";
// Set before listeners start and cleared after they stop; null keeps push disabled.
var global_span_exporter: ?*SpanExporter = null;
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

/// Identity installed from --mtls-provisioned-dir, guarded by
/// `global_state_lock`. In that mode the ACME admin endpoints report and
/// request this state and leave the demo ACME state untouched.
const ProvisionedIdentity = struct {
    /// Rotations requested through POST /admin/acme/renew.
    rotations_requested: u64 = 0,
    /// Requested rotations the server loop has finished, applied or refused.
    rotations_completed: u64 = 0,
    /// TLS generation installed on both listeners.
    generation: u64,
    /// SHA-256 of the installed leaf certificate.
    leaf_sha256: [32]u8,
    /// SHA-256 of the installed client CA bundle, from
    /// `pki.x509.MtlsServerIdentity.client_ca_sha256`.
    client_ca_sha256: [32]u8,

    fn respond(self: ProvisionedIdentity, ctx: *const http_server.RequestContext, status: u16, queued: []const u8) http_server.Response {
        const body = std.fmt.bufPrint(
            ctx.scratch,
            "{{{s}\"source\":\"provisioned\",\"rotations_requested\":{d},\"rotations_completed\":{d},\"generation\":{d},\"active_cert\":\"sha256:{x}\",\"client_ca\":\"sha256:{x}\"}}",
            .{ queued, self.rotations_requested, self.rotations_completed, self.generation, &self.leaf_sha256, &self.client_ca_sha256 },
        ) catch return .{ .status = 500, .body = .{ .slice = "cluster buffer full" } };
        return .{ .status = status, .body = .{ .slice = body } };
    }
};
var global_provisioned: ?ProvisionedIdentity = null;

var global_acme_token_buf: [128]u8 = @splat(0);
var global_acme_token_len: usize = 7;
var global_acme_keyauth_buf: [256]u8 = @splat(0);
var global_acme_keyauth_len: usize = 25;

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

/// Claims a queued reload and its request count together. A renewal enqueued
/// during installation stays pending for the next pass of the server loop.
fn takeRequestedRotation() ?u64 {
    if (!global_ephemeral_rotate_pending.load(.acquire)) return null;
    lockState();
    defer unlockState();
    if (!global_ephemeral_rotate_pending.swap(false, .acq_rel)) return null;
    return if (global_provisioned) |state| state.rotations_requested else 0;
}

/// Buffers for a verified client's CN and first URI SAN. A longer name does
/// not change the revocation check, which uses the full serial and issuer.
const peer_cn_bytes_max = 128;
const peer_san_bytes_max = 256;

/// Reports whether `peer` is in the revocation list. Admin handlers change the
/// list while holding `global_state_lock`, so call this without holding it.
fn isRevokedPeer(peer: *const tls.PeerCert) bool {
    lockState();
    defer unlockState();
    return global_revocations.isPeerRevoked(peer);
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

const Observation = struct {
    admission: meters.Admission,
    status: ?u16 = null,
    /// Null until the request line parses; the span is then named "HTTP".
    method: ?http_wire.Method = null,

    fn selected(ctx: *const http_server.RequestContext, local: meters.Local) void {
        const raw = ctx.app_ctx orelse return;
        const self: *Observation = @ptrCast(@alignCast(raw));
        self.admission.route = .{ .local = local };
    }

    fn enterApplication(self: *Observation, method: http_wire.Method, path: []const u8) void {
        // The generic server intercepts these probes before invoking route handlers.
        self.admission.route = .{ .local = if (method == .GET and std.mem.eql(u8, path, "/healthz")) .health else if (method == .GET and std.mem.eql(u8, path, "/readyz")) .ready else .unmatched };
    }

    fn begin(io: std.Io) Observation {
        return .{ .admission = .{ .started = std.Io.Clock.awake.now(io), .epoch_ns = @intCast(std.Io.Clock.real.now(io).nanoseconds) } };
    }

    /// Low-cardinality OTLP span name: `"{method} {route}"` for named local
    /// routes, otherwise the method alone.
    fn spanName(self: Observation) telemetry.SpanName {
        const method = self.method orelse return .{};
        const route: ?[]const u8 = switch (self.admission.route) {
            .local => |local| if (std.mem.startsWith(u8, local.label(), "/")) local.label() else null,
            .proxy => null,
        };
        return .init(@tagName(method), route);
    }

    fn finish(self: Observation, io: std.Io) void {
        const elapsed: u64 = @intCast(@max(0, self.admission.started.durationTo(std.Io.Clock.awake.now(io)).nanoseconds));
        var span_id: [8]u8 = undefined;
        var trace_id: [16]u8 = undefined;
        if (self.status != null) {
            io.random(&span_id);
            if (std.mem.allEqual(u8, &span_id, 0)) span_id[7] = 1;
            if (self.admission.parent) |p| {
                trace_id = p.trace_id;
            } else {
                io.random(&trace_id);
                if (std.mem.allEqual(u8, &trace_id, 0)) trace_id[15] = 1;
            }
        }
        const rec: telemetry.SpanRecord = blk: {
            lockState();
            defer unlockState();
            global_meters.finish(self.admission.route, elapsed, self.status == null);
            const status = self.status orelse return;
            global_hist.record(elapsed);
            const span: telemetry.SpanRecord = .{
                .trace_id = trace_id,
                .span_id = span_id,
                .parent_span_id = if (self.admission.parent) |p| p.span_id else null,
                .name = self.spanName(),
                .start_ns = self.admission.epoch_ns,
                .duration_ns = elapsed,
                .status_code = status,
            };
            _ = global_spans.push(span);
            break :blk span;
        };
        // The push queue is independent of the pull ring and never blocks.
        if (global_span_exporter) |exporter| _ = exporter.offer(io, rec);
    }

    fn respond(self: *Observation, pump: *ServerPump, ev: http_server.stream_pump.HttpRequestEvent, resp: *const http_server.Response) !void {
        self.status = try pump.respondStreamWithStatus(ev.conn_id, ev.stream_id, resp);
    }

    fn respondRaw(self: *Observation, pump: *ServerPump, ev: http_server.stream_pump.HttpRequestEvent, wire: []const u8, status: u16) !void {
        try pump.respondRaw(ev.conn_id, wire);
        self.status = status;
    }
};

fn installRouteMeters() void {
    var keys: [meters.max_routes]meters.Key = undefined;
    var len: usize = 0;
    if (managed_routes) |*control| {
        const table = control.active.table;
        for (table.exact_routes[0..table.exact_count]) |*route| {
            keys[len] = meters.Key.init(route.host.slice(), route.path_prefix.slice(), route.upstream_host.slice(), route.upstream_port);
            len += 1;
        }
        if (table.has_wildcard) {
            const route = &table.wildcard_route;
            keys[len] = meters.Key.init(route.host.slice(), route.path_prefix.slice(), route.upstream_host.slice(), route.upstream_port);
            len += 1;
        }
    } else {
        for (global_proxy_config.routes[0..global_proxy_config.route_count]) |*route| {
            keys[len] = meters.Key.init(route.host.slice(), route.path_prefix.slice(), route.upstream_host.slice(), route.upstream_port);
            len += 1;
        }
    }
    lockState();
    defer unlockState();
    global_meters.install(keys[0..len]);
}

fn buildMetricsScrape() !*meters.Scrape {
    const result = try meters.Scrape.create();
    errdefer meters.Scrape.release(result);
    const snapshot = try std.heap.page_allocator.create(meters.Registry);
    defer std.heap.page_allocator.destroy(snapshot);
    lockState();
    snapshot.* = global_meters;
    const aggregate = global_hist;
    const dropped = global_spans.dropped;
    const active = global_inflight_conns.load(.acquire);
    unlockState();
    try snapshot.format(&aggregate, dropped, active, &result.bytes.writer);
    if (global_span_exporter) |exporter| try telemetry.otlp_export.formatMetrics(exporter.stats(), &result.bytes.writer);
    return result;
}

fn metricsHandler(ctx: *const http_server.RequestContext) http_server.Response {
    Observation.selected(ctx, .metrics);
    const result = buildMetricsScrape() catch return .{ .status = 503, .body = .{ .slice = "metrics scrape unavailable" } };
    return .{ .status = 200, .content_type = "text/plain; version=0.0.4", .body = .{ .stream = .{
        .ctx = result,
        .nextFn = meters.Scrape.next,
        .releaseFn = meters.Scrape.release,
    } } };
}

fn spansHandler(ctx: *const http_server.RequestContext) http_server.Response {
    Observation.selected(ctx, .spans);
    lockState();
    defer unlockState();
    var batch: [16]telemetry.SpanRecord = undefined;
    var count: usize = 0;
    while (count < batch.len) {
        const rec = global_spans.pop() orelse break;
        batch[count] = rec;
        count += 1;
    }
    const body = telemetry.formatOtlpJsonBatch("sluice-server", batch[0..count], ctx.scratch) catch
        return .{ .status = 500, .body = .{ .slice = "otlp buffer full" } };
    return .{ .status = 200, .body = .{ .slice = body } };
}

fn jobHandler(ctx: *const http_server.RequestContext) http_server.Response {
    Observation.selected(ctx, .jobs);
    const id = ctx.param("id") orelse return .{ .status = 400, .body = .{ .slice = "missing id" } };
    return .{ .status = 200, .body = .{ .slice = id } };
}

fn turnCredsHandler(ctx: *const http_server.RequestContext) http_server.Response {
    Observation.selected(ctx, .turn);
    lockState();
    defer unlockState();
    const creds = webrtc.generateTurnCredentials("sluice-turn-shared-secret", "sluice-peer", 1_700_000_000, 3600) catch
        return .{ .status = 500, .body = .{ .slice = "turn error" } };
    const media_port = global_webrtc_session.local_port;
    const body = std.fmt.bufPrint(
        ctx.scratch,
        "{{\"username\":\"{s}\",\"password\":\"{s}\",\"ttl\":3600,\"media_udp_port\":{d},\"uris\":[\"turn:127.0.0.1:3478?transport=udp\"]}}",
        .{ creds.username(), creds.password(), media_port },
    ) catch return .{ .status = 500, .body = .{ .slice = "turn buffer full" } };
    return .{ .status = 200, .body = .{ .slice = body } };
}

fn acmeChallengeHandler(ctx: *const http_server.RequestContext) http_server.Response {
    Observation.selected(ctx, .acme);
    lockState();
    defer unlockState();
    const tok = ctx.param("token") orelse return .{ .status = 400, .body = .{ .slice = "missing token" } };
    const expected = global_acme_token_buf[0..global_acme_token_len];
    if (std.mem.eql(u8, tok, expected)) {
        if (global_acme_keyauth_len > ctx.scratch.len) return .{ .status = 500 };
        const reply = ctx.scratch[0..global_acme_keyauth_len];
        @memcpy(reply, global_acme_keyauth_buf[0..global_acme_keyauth_len]);
        return .{ .status = 200, .body = .{ .slice = reply } };
    }
    return .{ .status = 404, .body = .{ .slice = "challenge not found" } };
}

fn adminHandler(ctx: *const http_server.RequestContext) http_server.Response {
    Observation.selected(ctx, .admin);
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
            ctx.scratch,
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
            ctx.scratch,
            "{{\"workers\":{d},\"quic_lb_steered_worker\":{d},\"bpf_instructions\":{d},\"gso_coalesced_segments\":{d},\"gso_total_bytes\":{d}}}",
            .{ wc, steered, bpf.len, gso.datagram_count, gso.total_bytes },
        ) catch return .{ .status = 500, .body = .{ .slice = "cluster buffer full" } };
        return .{ .status = 200, .body = .{ .slice = body } };
    }

    if (ctx.parsed.method == .GET and std.mem.eql(u8, path, "/admin/acme/status")) {
        if (global_provisioned) |state| return state.respond(ctx, 200, "");
        const renew_23 = acme.nextRenewalEpoch(global_acme_not_before, global_acme_not_after, null, 42);
        const renew_ari = acme.nextRenewalEpoch(
            global_acme_not_before,
            global_acme_not_after,
            .{ .start_epoch = global_acme_not_before + 3600, .end_epoch = global_acme_not_before + 7200 },
            42,
        );
        const active_der = if (global_host_policy.activeCert()) |ac| ac.leaf_der else "none";
        const body = std.fmt.bufPrint(
            ctx.scratch,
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
        if (global_provisioned) |*state| {
            // The server loop rereads the directory; status reports the outcome.
            state.rotations_requested += 1;
            global_ephemeral_rotate_pending.store(true, .release);
            return state.respond(ctx, 202, "\"queued\":true,");
        }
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
        global_ephemeral_rotate_pending.store(true, .release);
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
            ctx.scratch,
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
            ctx.scratch,
            "{{\"rotated\":true,\"stek_epoch\":{d}}}",
            .{global_stek_epoch},
        ) catch return .{ .status = 500, .body = .{ .slice = "cluster buffer full" } };
        return .{ .status = 200, .body = .{ .slice = body } };
    }

    if (ctx.parsed.method == .POST and std.mem.startsWith(u8, path, "/admin/cluster/lease")) {
        const acquired = global_cluster_leases.tryAcquire(0x51C3_AC4E, 1, 1_700_000_100, 3600) catch false;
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
        const added = global_revocation_sync.applyCheckedDelta(
            .{ .version = ver, .serial_bytes = &.{serial} },
            &global_revocations,
        ) catch |err| switch (err) {
            error.InvalidSerial => return .{ .status = 400, .body = .{ .slice = "invalid serial" } },
            error.RevocationListFull => return .{ .status = 500, .body = .{ .slice = "revocation list full" } },
        };
        const body = std.fmt.bufPrint(
            ctx.scratch,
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
    const res = http_server.admin_api.dispatchAdmin(&state, method_str, path, ctx.scratch);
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

// The HTTP/1 request can carry the origin twice, in Origin and Referer.
// Reserve 1 KiB for the request line, field names and other preflight fields.
// The response echoes it once and needs room for its other fields.
const h1_cors_origin_bytes_max = @min(
    (http_wire.header_bytes_max - 1024) / 2,
    http_server.stream_pump.h1_resp_head_bytes - 4096,
);
const cors_origin_bytes_max: usize = if (build_options.enable_h2)
    @min(
        h1_cors_origin_bytes_max,
        (http_server.stream_pump.h2_extra_header_bytes - http_server.stream_pump.h2_extra_header_reserve_bytes) / 2,
    )
else
    h1_cors_origin_bytes_max;

const CorsOriginError = error{ EmptyCorsOrigin, InvalidCorsOrigin, CorsOriginTooLong };

/// Rejects an origin that could never be echoed whole, before any traffic is accepted.
fn validateCorsOrigin(origin: []const u8) CorsOriginError!void {
    if (origin.len == 0) return error.EmptyCorsOrigin;
    if (origin.len > cors_origin_bytes_max) return error.CorsOriginTooLong;
    // A serialized origin has no whitespace or controls, and inbound Origin values are trimmed.
    for (origin) |ch| if (ch <= 0x20 or ch >= 0x7f) return error.InvalidCorsOrigin;
}

fn checkConfiguredCorsOrigin(origin: []const u8) CorsOriginError!void {
    validateCorsOrigin(origin) catch |err| {
        switch (err) {
            error.CorsOriginTooLong => std.debug.print("--cors-origin is {d} bytes; the limit is {d} bytes for this build\n", .{ origin.len, cors_origin_bytes_max }),
            error.EmptyCorsOrigin, error.InvalidCorsOrigin => std.debug.print("--cors-origin must be one origin or *, using printable ASCII without spaces\n", .{}),
        }
        return err;
    };
}

fn requestCors(allowed: ?[]const u8, method: http_wire.Method, origin: ?[]const u8, preflight: bool) http_middleware.CorsDecision {
    const origins = [_][]const u8{allowed orelse return .{ .allowed = true }};
    return http_middleware.evaluateCors(.{ .allowed_origins = &origins }, method, origin, preflight);
}

const H3Auth = struct {
    io: std.Io,
    token: ?[]const u8,
    require_client_cert: bool,
    cors_origin: ?[]const u8,
    // Each worker dispatches and submits one response synchronously.
    pending: ?Observation = null,

    fn finishHandoff(ctx: ?*anyopaque, submitted: bool) void {
        const self: *H3Auth = @ptrCast(@alignCast(ctx.?));
        var observation = self.pending.?;
        self.pending = null;
        if (!submitted) observation.status = null;
        observation.finish(self.io);
    }
};

fn h3AppDispatch(
    ctx: ?*anyopaque,
    request: http_wire.quic_h3.H3Request,
    status_out: *[8]u8,
    body_out: []u8,
) http_wire.quic_h3.H3DispatchResult {
    const policy: *H3Auth = @ptrCast(@alignCast(ctx.?));
    std.debug.assert(policy.pending == null);
    var observation = Observation.begin(policy.io);
    if (request.traceparent) |tp| observation.admission.parent = telemetry.TraceContext.parseTraceparent(tp);
    var app = AppServer{};
    if (global_draining.load(.acquire)) app.beginDrain();
    var synth_req: [512]u8 = undefined;
    var cors: http_middleware.CorsDecision = .{ .allowed = true };
    var cn: [peer_cn_bytes_max]u8 = undefined;
    var san: [peer_san_bytes_max]u8 = undefined;
    var reply_scratch: [8192]u8 = undefined;
    var decision: admin_policy.Decision = .forbidden;
    const res: http_server.Response = dispatch: {
        observation.method = http_wire.Method.parse(request.method);
        // Each new request rechecks the verified peer, before CORS,
        // authorization, rate limiting or any handler runs for it. As on TCP,
        // a name too long for the buffers keeps the request served but out
        // of the handler's view.
        var peer: ?http_server.tls_filter.VerifiedPeer = null;
        if (policy.require_client_cert) {
            const is_head = std.mem.eql(u8, request.method, "HEAD");
            peer = http_server.tls_filter.extractVerifiedPeerFromSsl(@ptrCast(@alignCast(request.ssl)), &cn, &san) orelse
                break :dispatch .{ .status = 403, .body = if (is_head) .empty else .{ .slice = "client certificate unavailable" } };
            if (isRevokedPeer(&peer.?.cert)) break :dispatch .{ .status = 403, .body = if (is_head) .empty else .{ .slice = "client certificate revoked" } };
        }
        const operation = admin_policy.resolve(request.path, .application);
        decision = admin_policy.authorize(operation, policy.token, request.authorization);
        const method = observation.method orelse break :dispatch .{ .status = 400 };
        for (request.path) |ch| if (ch <= 0x20 or ch == 0x7f) break :dispatch .{ .status = 400 };
        const req_line = std.fmt.bufPrint(&synth_req, "{s} {s} HTTP/1.1\r\nHost: localhost\r\n\r\n", .{ request.method, request.path }) catch
            break :dispatch .{ .status = 414 };
        cors = requestCors(policy.cors_origin, method, request.origin, request.preflight);
        if (!cors.allowed) break :dispatch .{ .status = 403 };
        if (cors.is_preflight) break :dispatch .{ .status = 204 };
        switch (decision) {
            .forbidden => break :dispatch .{ .status = 403 },
            .challenge => break :dispatch .{ .status = 401 },
            .allow => {},
        }
        if (!checkRateLimit(policy.io)) break :dispatch .{ .status = 429 };
        // Managed publication stays on its single TCP dispatcher.
        if (operation == .route_control) break :dispatch .{ .status = 404 };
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
            std.debug.assert(stream.nextFn == meters.Scrape.next);
            const scrape: *meters.Scrape = @ptrCast(@alignCast(stream.ctx));
            external = .{ .bytes = scrape.bytes.written(), .ctx = scrape, .release = meters.Scrape.release };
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

fn findHeaderValue(raw_req: []const u8, name: []const u8) ?[]const u8 {
    var it = std.mem.splitSequence(u8, raw_req, "\r\n");
    _ = it.next();
    while (it.next()) |line| {
        if (line.len == 0) break;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const k = std.mem.trim(u8, line[0..colon], " \t");
        if (std.ascii.eqlIgnoreCase(k, name)) {
            return std.mem.trim(u8, line[colon + 1 ..], " \t");
        }
    }
    return null;
}

fn extractMultipartBoundary(ct_raw: ?[]const u8) ?[]const u8 {
    const ct = ct_raw orelse return null;
    const key = "boundary=";
    const idx = std.mem.indexOf(u8, ct, key) orelse return null;
    var b = std.mem.trim(u8, ct[idx + key.len ..], " \t");
    if (std.mem.indexOfScalar(u8, b, ';')) |semi| b = std.mem.trim(u8, b[0..semi], " \t");
    if (b.len >= 2 and b[0] == '"' and b[b.len - 1] == '"') {
        b = b[1 .. b.len - 1];
    }
    if (b.len == 0 or b.len > http_wire.multipart.boundary_bytes_max) return null;
    return b;
}

/// /upload echoes two raw metadata strings: the first part's name and the last filename.
/// Their combined raw length is capped; larger summaries are refused with 413 rather than
/// failing JSON formatting with a 500.
const upload_metadata_bytes_max: usize = 512;
/// std.json escapes a raw byte to at most 6 bytes (`\u00XX` for control bytes).
const upload_json_escape_bytes_max: usize = 6;
/// Keys, quotes, punctuation and both decimal counts (u32 + usize ≤ 30 digits) fit in this.
const upload_json_envelope_bytes_max: usize = 128;
/// Production /upload response buffer: worst-case escaped metadata plus the envelope.
const upload_json_bytes_max: usize =
    upload_metadata_bytes_max * upload_json_escape_bytes_max + upload_json_envelope_bytes_max;

fn handleMultipartUpload(req_slice: []const u8, out_buf: []u8) http_server.Response {
    const boundary = extractMultipartBoundary(findHeaderValue(req_slice, "Content-Type")) orelse
        return .{ .status = 400, .body = .{ .slice = "missing boundary" } };

    const head_end = std.mem.indexOf(u8, req_slice, "\r\n\r\n") orelse
        return .{ .status = 400, .body = .{ .slice = "malformed request" } };
    const body = req_slice[head_end + 4 ..];

    var it = http_wire.multipart.Iterator.init(boundary, body) catch
        return .{ .status = 400, .body = .{ .slice = "invalid boundary" } };

    var parts_count: u32 = 0;
    var total_bytes: usize = 0;
    var first_name: []const u8 = "";
    var last_filename: []const u8 = "";

    while (true) {
        const maybe_part = it.next() catch
            return .{ .status = 400, .body = .{ .slice = "malformed part" } };
        const part = maybe_part orelse break;
        if (parts_count == 0) first_name = part.name;
        if (part.filename) |fn_val| last_filename = fn_val;
        parts_count += 1;
        total_bytes += part.body.len;
    }

    // Both lengths are slices of req_slice, so this sum cannot overflow; the first comparison
    // also keeps the subtraction from underflowing.
    if (first_name.len > upload_metadata_bytes_max or
        last_filename.len > upload_metadata_bytes_max - first_name.len)
    {
        return .{ .status = 413, .body = .{ .slice = "upload metadata too large" } };
    }
    // The values are raw form bytes; std.json would write invalid UTF-8 as a number array.
    if (!std.unicode.utf8ValidateSlice(first_name) or !std.unicode.utf8ValidateSlice(last_filename)) {
        return .{ .status = 400, .body = .{ .slice = "field is not utf-8" } };
    }
    // Only a caller buffer smaller than upload_json_bytes_max can make this fail (500).
    var json: std.Io.Writer = .fixed(out_buf);
    std.json.Stringify.value(.{
        .parts = parts_count,
        .total_bytes = total_bytes,
        .first_field = first_name,
        .last_filename = last_filename,
    }, .{}, &json) catch return .{ .status = 500, .body = .{ .slice = "format error" } };
    return .{ .status = 200, .content_type = "application/json", .body = .{ .slice = json.buffered() } };
}

test "upload summary is valid JSON holding raw browser backslash values" {
    const head = "POST /upload HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=b\r\n\r\n";
    const req = head ++
        "--b\r\nContent-Disposition: form-data; name=\"C:\\dir\\\"\r\n\r\nab\r\n" ++
        "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\\b.txt\\\"\r\n" ++
        "Content-Type: text/plain\r\n\r\ncde\r\n--b--\r\n";
    var out: [upload_json_bytes_max]u8 = undefined;
    const resp = handleMultipartUpload(req, &out);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqualStrings("application/json", resp.content_type.?);
    const json = resp.body.slice;
    try std.testing.expectEqualStrings(
        "{\"parts\":2,\"total_bytes\":5,\"first_field\":\"C:\\\\dir\\\\\",\"last_filename\":\"a\\\\b.txt\\\\\"}",
        json,
    );
    const Summary = struct { parts: u32, total_bytes: usize, first_field: []const u8, last_filename: []const u8 };
    const parsed = try std.json.parseFromSlice(Summary, std.testing.allocator, json, .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(u32, 2), parsed.value.parts);
    try std.testing.expectEqual(@as(usize, 5), parsed.value.total_bytes);
    try std.testing.expectEqualStrings("C:\\dir\\", parsed.value.first_field);
    try std.testing.expectEqualStrings("a\\b.txt\\", parsed.value.last_filename);

    var small: [16]u8 = undefined;
    try std.testing.expectEqual(@as(u16, 500), handleMultipartUpload(req, &small).status);
    const latin1 = head ++ "--b\r\nContent-Disposition: form-data; name=\"caf\xe9\"\r\n\r\nx\r\n--b--\r\n";
    try std.testing.expectEqual(@as(u16, 400), handleMultipartUpload(latin1, &out).status);
}

const UploadSummary = struct { parts: u32, total_bytes: usize, first_field: []const u8, last_filename: []const u8 };

/// Writes a multipart /upload request into `buf`. Each part is (name byte, name length,
/// optional filename byte and length, body length); names and filenames are runs of one byte.
fn writeUploadRequest(buf: []u8, parts: []const struct {
    name: u8,
    name_len: usize,
    filename: ?struct { byte: u8, len: usize } = null,
    body_len: usize = 1,
}) ![]const u8 {
    var w: std.Io.Writer = .fixed(buf);
    try w.writeAll("POST /upload HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=b\r\n\r\n");
    for (parts) |part| {
        try w.writeAll("--b\r\nContent-Disposition: form-data; name=\"");
        try w.splatByteAll(part.name, part.name_len);
        try w.writeByte('"');
        if (part.filename) |f| {
            try w.writeAll("; filename=\"");
            try w.splatByteAll(f.byte, f.len);
            try w.writeByte('"');
        }
        try w.writeAll("\r\n\r\n");
        try w.splatByteAll('x', part.body_len);
        try w.writeAll("\r\n");
    }
    try w.writeAll("--b--\r\n");
    return w.buffered();
}

test "upload JSON envelope with maximal counts fits its reserved bytes" {
    var buf: [upload_json_envelope_bytes_max]u8 = undefined;
    var json: std.Io.Writer = .fixed(&buf);
    try std.json.Stringify.value(UploadSummary{
        .parts = std.math.maxInt(u32),
        .total_bytes = std.math.maxInt(usize),
        .first_field = "",
        .last_filename = "",
    }, .{}, &json);
    try std.testing.expect(json.buffered().len <= upload_json_envelope_bytes_max);
}

test "upload 240-backslash first name fits the production buffer" {
    var req_buf: [1024]u8 = undefined;
    const req = try writeUploadRequest(&req_buf, &.{.{ .name = '\\', .name_len = 240, .body_len = 7 }});
    var out: [upload_json_bytes_max]u8 = undefined;
    const resp = handleMultipartUpload(req, &out);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqualStrings("application/json", resp.content_type.?);
    const parsed = try std.json.parseFromSlice(UploadSummary, std.testing.allocator, resp.body.slice, .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(u32, 1), parsed.value.parts);
    try std.testing.expectEqual(@as(usize, 7), parsed.value.total_bytes);
    const backslashes: [240]u8 = @splat('\\');
    try std.testing.expectEqualStrings(&backslashes, parsed.value.first_field);
    try std.testing.expectEqualStrings("", parsed.value.last_filename);
}

test "upload metadata at the combined limit with worst-case escapes is accepted" {
    // 0x01 escapes to `\u0001` (6 bytes), the widest std.json escape; the HTML pass admits it.
    // The limit is split between the two emitted strings. The middle part's long filename and
    // body are not emitted, so they do not count toward the limit.
    const first_len = 300;
    const last_len = upload_metadata_bytes_max - first_len;
    var req_buf: [8192]u8 = undefined;
    const req = try writeUploadRequest(&req_buf, &.{
        .{ .name = 0x01, .name_len = first_len },
        .{ .name = 'm', .name_len = 1, .filename = .{ .byte = 'z', .len = 2000 }, .body_len = 4000 },
        .{ .name = '\t', .name_len = 3, .filename = .{ .byte = 0x01, .len = last_len }, .body_len = 2 },
    });
    var out: [upload_json_bytes_max]u8 = undefined;
    const resp = handleMultipartUpload(req, &out);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expect(resp.body.slice.len > upload_metadata_bytes_max * upload_json_escape_bytes_max);
    const parsed = try std.json.parseFromSlice(UploadSummary, std.testing.allocator, resp.body.slice, .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(u32, 3), parsed.value.parts);
    try std.testing.expectEqual(@as(usize, 1 + 4000 + 2), parsed.value.total_bytes);
    const first_expected: [first_len]u8 = @splat(0x01);
    const last_expected: [last_len]u8 = @splat(0x01);
    try std.testing.expectEqualStrings(&first_expected, parsed.value.first_field);
    try std.testing.expectEqualStrings(&last_expected, parsed.value.last_filename);
}

test "upload metadata one byte over the combined limit is 413" {
    var req_buf: [2048]u8 = undefined;
    var out: [upload_json_bytes_max]u8 = undefined;
    const split = try writeUploadRequest(&req_buf, &.{
        .{ .name = 0x01, .name_len = 300 },
        .{ .name = 'f', .name_len = 1, .filename = .{ .byte = 0x01, .len = upload_metadata_bytes_max - 300 + 1 } },
    });
    const resp = handleMultipartUpload(split, &out);
    try std.testing.expectEqual(@as(u16, 413), resp.status);
    try std.testing.expectEqualStrings("upload metadata too large", resp.body.slice);

    const single = try writeUploadRequest(&req_buf, &.{.{ .name = '\\', .name_len = upload_metadata_bytes_max + 1 }});
    try std.testing.expectEqual(@as(u16, 413), handleMultipartUpload(single, &out).status);
}

fn handleWhipEndpoint(
    req_slice: []const u8,
    loc_buf: *[64]u8,
    etag_buf: *[32]u8,
    sdp_buf: *[512]u8,
) http_server.Response {
    const ct = findHeaderValue(req_slice, "Content-Type");
    if (!realtime.isSdpContentType(ct)) {
        return .{ .status = 415, .content_type = "text/plain", .body = .{ .slice = "expected sdp offer\n" } };
    }
    lockState();
    global_whip_sessions += 1;
    const sess_id = global_whip_sessions;
    const media_port = global_webrtc_session.local_port;
    unlockState();

    const loc = std.fmt.bufPrint(loc_buf, "/whip/session-{d}", .{sess_id}) catch "/whip/session-1";
    const etag = std.fmt.bufPrint(etag_buf, "\"whip-{d}\"", .{sess_id}) catch "\"whip-1\"";
    const answer_sdp = std.fmt.bufPrint(
        sdp_buf,
        "v=0\r\n" ++
            "o=sluice 1 1 IN IP4 127.0.0.1\r\n" ++
            "s=sluice-webrtc\r\n" ++
            "t=0 0\r\n" ++
            "a=ice-ufrag:sluice\r\n" ++
            "a=ice-pwd:sluice-ice-secret-password\r\n" ++
            "m=application {d} UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
            "c=IN IP4 127.0.0.1\r\n",
        .{media_port},
    ) catch return .{ .status = 500, .body = .{ .slice = "error" } };

    var resp = http_server.Response{
        .status = 201,
        .content_type = "application/sdp",
        .body = .{ .slice = answer_sdp },
    };
    _ = resp.addHeader("Location", loc);
    _ = resp.addHeader("ETag", etag);
    _ = resp.addHeader("Link", "<stun:127.0.0.1:3478>; rel=\"ice-server\"");
    return resp;
}

fn addCorsResponseHeaders(resp: *http_server.Response, allow_origin: ?[]const u8, vary_origin: bool) void {
    // Vary also belongs on the ordinary GET which can warm a browser's cache.
    if (vary_origin) _ = resp.addHeader("Vary", "Origin");
    if (allow_origin) |origin| _ = resp.addHeader("Access-Control-Allow-Origin", origin);
}

fn inlineResponseLimit(stream_id: i32, allow_origin: ?[]const u8) usize {
    if (stream_id > 0) return http_server.stream_pump.h2_resp_buf_bytes;
    // The H1 pump copies small bodies only when headers and body fit together.
    if (allow_origin) |origin| if (origin.len > 2048) return 0;
    return 8192;
}

fn handleStaticFile(
    io: std.Io,
    static_dir_path: []const u8,
    req_slice: []const u8,
    file_buf: []u8,
    etag_buf: *[64]u8,
    range_buf: *[64]u8,
) http_server.Response {
    const line_end = std.mem.indexOf(u8, req_slice, "\r\n") orelse
        return .{ .status = 400, .body = .{ .slice = "bad request" } };
    const req_line = req_slice[0..line_end];
    if (!std.mem.startsWith(u8, req_line, "GET /static/"))
        return .{ .status = 404, .body = .{ .slice = "not found" } };
    const after_prefix = req_line["GET /static/".len..];
    const sp = std.mem.indexOfScalar(u8, after_prefix, ' ') orelse
        return .{ .status = 400, .body = .{ .slice = "bad request" } };
    const raw_sub = after_prefix[0..sp];

    var clean_buf: [512]u8 = undefined;
    const rel_path = http_middleware.sanitizeStaticPath(raw_sub, &clean_buf) catch
        return .{ .status = 400, .body = .{ .slice = "invalid static" } };

    var dir = std.Io.Dir.cwd().openDir(io, static_dir_path, .{}) catch
        return .{ .status = 404, .body = .{ .slice = "not found" } };
    defer dir.close(io);

    const file = dir.openFile(io, rel_path, .{}) catch
        return .{ .status = 404, .body = .{ .slice = "not found" } };
    defer file.close(io);
    const len = file.readPositionalAll(io, file_buf, 0) catch
        return .{ .status = 404, .body = .{ .slice = "not found" } };
    if (len == file_buf.len) {
        var extra: [1]u8 = undefined;
        const extra_len = file.readPositionalAll(io, &extra, len) catch
            return .{ .status = 404, .body = .{ .slice = "not found" } };
        if (extra_len != 0) return .{ .status = 413, .body = .{ .slice = "static file too large" } };
    }
    const data = file_buf[0..len];

    var h: u64 = 14695981039346656037;
    for (data) |b| {
        h ^= b;
        h *%= 1099511628211;
    }
    const etag = std.fmt.bufPrint(etag_buf, "W/\"{x}-{d}\"", .{ h, data.len }) catch "\"0\"";

    if (findHeaderValue(req_slice, "If-None-Match")) |inm| {
        if (http_middleware.etagMatches(inm, etag)) {
            var resp = http_server.Response{ .status = 304 };
            _ = resp.addHeader("ETag", etag);
            return resp;
        }
    }

    if (findHeaderValue(req_slice, "Range")) |rng_hdr| {
        if (http_middleware.parseByteRange(rng_hdr, data.len)) |br| {
            const part = data[@intCast(br.start)..@intCast(br.end_inclusive + 1)];
            const cr = std.fmt.bufPrint(range_buf, "bytes {d}-{d}/{d}", .{ br.start, br.end_inclusive, data.len }) catch "";
            var resp = http_server.Response{ .status = 206, .body = .{ .slice = part } };
            _ = resp.addHeader("ETag", etag);
            _ = resp.addHeader("Accept-Ranges", "bytes");
            if (cr.len > 0) _ = resp.addHeader("Content-Range", cr);
            return resp;
        } else |_| {}
    }

    var resp = http_server.Response{ .status = 200, .body = .{ .slice = data } };
    _ = resp.addHeader("ETag", etag);
    _ = resp.addHeader("Accept-Ranges", "bytes");
    return resp;
}

fn parseIpv4OrLocalhost(host: []const u8) [4]u8 {
    if (std.mem.eql(u8, host, "localhost")) return .{ 127, 0, 0, 1 };
    var out: [4]u8 = .{ 127, 0, 0, 1 };
    var it = std.mem.splitScalar(u8, host, '.');
    var idx: usize = 0;
    while (it.next()) |part| : (idx += 1) {
        if (idx >= 4) return .{ 127, 0, 0, 1 };
        out[idx] = std.fmt.parseInt(u8, part, 10) catch return .{ 127, 0, 0, 1 };
    }
    return if (idx == 4) out else .{ 127, 0, 0, 1 };
}

const origin_queue = @import("origin_queue.zig");
var queued_origins: ?*origin_queue.Scheduler = null;

const ProxyResult = struct { wire: []const u8, status: u16, valid_upstream: bool };

fn relayProxyResult(observation: *Observation, pump: *ServerPump, ev: http_server.stream_pump.HttpRequestEvent, method: http_wire.Method, slot: *StaticBufSlot, res: ProxyResult, allow_origin: ?[]const u8) void {
    if (!res.valid_upstream) {
        StaticBufSlot.releaseFn(slot);
        if (ev.stream_id > 0) {
            const sep = std.mem.indexOf(u8, res.wire, "\r\n\r\n");
            const err_body = if (sep) |s| res.wire[s + 4 ..] else "bad gateway";
            const bad = http_server.Response{ .status = res.status, .body = .{ .slice = err_body } };
            observation.respond(pump, ev, &bad) catch {};
        } else {
            observation.respondRaw(pump, ev, res.wire, res.status) catch {};
        }
        return;
    }
    if (ev.stream_id > 0) {
        const sep = std.mem.indexOf(u8, res.wire, "\r\n\r\n") orelse {
            StaticBufSlot.releaseFn(slot);
            proxyFailure(observation, pump, ev, method, 502, "incomplete upstream headers");
            return;
        };
        const up_head = res.wire[0..sep];
        const body_start: usize = sep + 4;
        const raw_body_len: usize = res.wire.len - body_start;
        const wire_ptr = @intFromPtr(res.wire.ptr);
        const slot_base = @intFromPtr(&slot.data[0]);
        const wire_in_slot = (wire_ptr >= slot_base and wire_ptr < slot_base + slot.data.len);
        const wire_slot_off: usize = if (wire_in_slot) (wire_ptr - slot_base) else 0;
        const slot_body_start: usize = wire_slot_off + body_start;

        var resp = http_server.Response{
            .status = res.status,
            .content_type = if (http_server.proxy.isNamedInAnyConnectionHeader(up_head, "Content-Type")) null else findHeaderValue(up_head, "Content-Type"),
        };

        var is_chunked = false;
        var bad_framing = false;

        const first_crlf_opt = std.mem.indexOf(u8, up_head, "\r\n");
        const hdr_section = if (first_crlf_opt) |idx| up_head[idx + 2 ..] else "";
        if (hdr_section.len > 0) {
            var hdr_it = std.mem.splitSequence(u8, hdr_section, "\r\n");
            while (hdr_it.next()) |line| {
                if (line.len == 0) continue;
                const colon = std.mem.indexOfScalar(u8, line, ':') orelse {
                    bad_framing = true;
                    break;
                };
                const hname = std.mem.trim(u8, line[0..colon], " \t");
                const hval = std.mem.trim(u8, line[colon + 1 ..], " \t");
                if (std.ascii.eqlIgnoreCase(hname, "Transfer-Encoding")) {
                    is_chunked = true;
                    continue;
                }
                if (std.ascii.eqlIgnoreCase(hname, "Content-Length")) continue;
                if (isHopByHopHeader(hname) or http_server.proxy.isNamedInAnyConnectionHeader(up_head, hname)) continue;
                if (!resp.addHeader(hname, hval)) {
                    bad_framing = true;
                    break;
                }
            }
        }

        const is_bodyless = (method == .HEAD or (res.status >= 100 and res.status < 200) or res.status == 204 or res.status == 304);
        var decoded_slice: []const u8 = res.wire[body_start..];
        if (is_bodyless) {
            decoded_slice = "";
        } else if (!bad_framing and is_chunked) {
            if (wire_in_slot and raw_body_len > 0 and slot_body_start + raw_body_len <= slot.data.len) {
                decoded_slice = origin_queue.decodeChunkedBodyInPlace(slot.data[slot_body_start .. slot_body_start + raw_body_len]) catch blk: {
                    bad_framing = true;
                    break :blk "";
                };
            } else {
                bad_framing = true;
            }
        }

        if (bad_framing) {
            StaticBufSlot.releaseFn(slot);
            proxyFailure(observation, pump, ev, method, 502, "bad upstream response framing");
            return;
        }
        resp.body = .{ .slice = decoded_slice };
        if (allow_origin) |ao| {
            if (findHeaderValue(up_head, "Access-Control-Allow-Origin") == null) {
                _ = resp.addHeader("Access-Control-Allow-Origin", ao);
            }
        }

        const h2_inline_limit: usize = http_server.stream_pump.h2_resp_buf_bytes;
        if (wire_in_slot and decoded_slice.len > h2_inline_limit) {
            slot.start = slot_body_start;
            slot.len = decoded_slice.len;
            slot.off = 0;
            resp.body = .{ .stream = .{
                .ctx = slot,
                .nextFn = StaticBufSlot.nextFn,
                .releaseFn = StaticBufSlot.releaseFn,
            } };
            observation.respond(pump, ev, &resp) catch |err| {
                if (err != error.H2SubmitFailed) StaticBufSlot.releaseFn(slot);
            };
        } else {
            observation.respond(pump, ev, &resp) catch {};
            StaticBufSlot.releaseFn(slot);
        }
    } else {
        observation.respondRaw(pump, ev, res.wire, res.status) catch {};
        StaticBufSlot.releaseFn(slot);
    }
}

fn handleReverseProxy(
    io: std.Io,
    route: *const http_server.proxy.ProxyRoute,
    req_slice: []const u8,
    req_method: http_wire.Method,
    client_ip_v4: [4]u8,
    raw_out: []u8,
) ProxyResult {
    var client_ip_buf: [24]u8 = undefined;
    const client_ip_str = std.fmt.bufPrint(
        &client_ip_buf,
        "{d}.{d}.{d}.{d}",
        .{ client_ip_v4[0], client_ip_v4[1], client_ip_v4[2], client_ip_v4[3] },
    ) catch "127.0.0.1";

    var fwd_buf: [20480]u8 = undefined;
    const wire = http_server.proxy.formatUpstreamRequest(req_slice, route, client_ip_str, &fwd_buf) catch {
        return .{
            .wire = "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request",
            .status = 400,
            .valid_upstream = false,
        };
    };

    const up_ip = parseIpv4OrLocalhost(route.upstream_host.slice());
    var up_stream = core_io.os_driver.TcpStream.connect(io, .{
        .ip_v4 = up_ip,
        .port = route.upstream_port,
    }) catch {
        return .{
            .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad gateway",
            .status = 502,
            .valid_upstream = false,
        };
    };
    defer up_stream.close(io);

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
        return .{
            .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad gateway",
            .status = 502,
            .valid_upstream = false,
        };
    };

    var total: usize = 0;
    while (total < raw_out.len) {
        const n = up_stream.read(io, raw_out[total..]) catch break;
        if (n == 0) break;
        total += n;
    }
    if (total == raw_out.len) {
        var extra: [1]u8 = undefined;
        const more = up_stream.read(io, &extra) catch 0;
        if (more > 0) {
            return .{
                .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 27\r\nConnection: close\r\n\r\nupstream response too large",
                .status = 502,
                .valid_upstream = false,
            };
        }
    }
    if (total == 0) {
        return .{
            .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad gateway",
            .status = 502,
            .valid_upstream = false,
        };
    }

    // Validate HTTP/1.1 response framing from upstream before relaying (SF-013: no smuggling either direction),
    // skipping up to 8 1xx interim response heads (except 101 Switching Protocols).
    var resp_start: usize = 0;
    var parsed_resp: http_wire.ParsedResponse = undefined;
    var interim_seen: u32 = 0;
    while (true) {
        if (resp_start >= total) {
            return .{
                .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 29\r\nConnection: close\r\n\r\nbad upstream response framing",
                .status = 502,
                .valid_upstream = false,
            };
        }
        const rem_len = total - resp_start;
        const head_check = raw_out[resp_start .. resp_start + @min(rem_len, http_wire.header_bytes_max)];
        parsed_resp = http_wire.parseHttp1ResponseHead(head_check) catch {
            return .{
                .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 29\r\nConnection: close\r\n\r\nbad upstream response framing",
                .status = 502,
                .valid_upstream = false,
            };
        };
        if (parsed_resp.status >= 100 and parsed_resp.status < 200 and parsed_resp.status != 101) {
            interim_seen += 1;
            if (interim_seen > 8) {
                return .{
                    .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 29\r\nConnection: close\r\n\r\nbad upstream response framing",
                    .status = 502,
                    .valid_upstream = false,
                };
            }
            resp_start += parsed_resp.body_offset;
            continue;
        }
        break;
    }
    const body_start: usize = resp_start + parsed_resp.body_offset;
    const raw_body_len: usize = total - body_start;
    const is_bodyless = (req_method == .HEAD or (parsed_resp.status >= 100 and parsed_resp.status < 200) or parsed_resp.status == 204 or parsed_resp.status == 304);
    if (is_bodyless) {
        if (raw_body_len != 0) {
            return .{
                .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 29\r\nConnection: close\r\n\r\nbad upstream response framing",
                .status = 502,
                .valid_upstream = false,
            };
        }
    } else if (parsed_resp.chunked) {
        var dec = http_wire.ChunkedDecoder{};
        var tmp: [4096]u8 = undefined;
        var rpos: usize = 0;
        const enc = raw_out[body_start..total];
        while (!dec.isDone()) {
            if (rpos >= enc.len) {
                return .{
                    .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 29\r\nConnection: close\r\n\r\nbad upstream response framing",
                    .status = 502,
                    .valid_upstream = false,
                };
            }
            const step = dec.feed(enc[rpos..], &tmp) catch {
                return .{
                    .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 29\r\nConnection: close\r\n\r\nbad upstream response framing",
                    .status = 502,
                    .valid_upstream = false,
                };
            };
            if (step.consumed == 0 and step.written == 0 and !dec.isDone()) {
                return .{
                    .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 29\r\nConnection: close\r\n\r\nbad upstream response framing",
                    .status = 502,
                    .valid_upstream = false,
                };
            }
            rpos += step.consumed;
        }
        if (rpos != enc.len) {
            return .{
                .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 29\r\nConnection: close\r\n\r\nbad upstream response framing",
                .status = 502,
                .valid_upstream = false,
            };
        }
    } else if (parsed_resp.content_length) |cl| {
        if (raw_body_len != @as(usize, @intCast(cl))) {
            return .{
                .wire = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 29\r\nConnection: close\r\n\r\nbad upstream response framing",
                .status = 502,
                .valid_upstream = false,
            };
        }
    }

    _ = global_proxy_forwarded.fetchAdd(1, .monotonic);
    return .{ .wire = raw_out[resp_start..total], .status = parsed_resp.status, .valid_upstream = true };
}

fn acmeHttpExchange(
    io: std.Io,
    host: []const u8,
    port: u16,
    method: []const u8,
    path: []const u8,
    body: []const u8,
    out_buf: []u8,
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
    while (total < out_buf.len) {
        const n = stream.read(io, out_buf[total..]) catch break;
        if (n == 0) break;
        total += n;
    }
    if (total < 12) return error.InvalidAcmeResponse;
    const status = std.fmt.parseInt(u16, out_buf[9..12], 10) catch return error.InvalidAcmeResponse;
    const sep = std.mem.indexOf(u8, out_buf[0..total], "\r\n\r\n") orelse return error.InvalidAcmeResponse;
    const head = out_buf[0..sep];
    const resp_body = if (sep + 4 <= total) out_buf[sep + 4 .. total] else "";
    return .{ .status = status, .head = head, .body = resp_body };
}

const AcmeJob = struct {
    io: std.Io,
    acme_host: []const u8,
    acme_port: u16,
    domain: []const u8,
    cert_dir: []const u8,
};

fn runLiveAcmeIssuance(job: AcmeJob) void {
    const acct = acme.jws.AccountKey.generate(job.io);
    var tp_buf: [43]u8 = undefined;
    const thumbprint = acct.jwkThumbprint(&tp_buf) catch return;

    var resp_buf: [16384]u8 = undefined;
    var jws_buf: [12288]u8 = undefined;
    var url_buf: [256]u8 = undefined;

    const r_nonce = acmeHttpExchange(job.io, job.acme_host, job.acme_port, "HEAD", "/acme/new-nonce", "", &resp_buf) catch return;
    var nonce_buf: [128]u8 = undefined;
    const n0 = findHeaderValue(r_nonce.head, "Replay-Nonce") orelse "nonce-0";
    const n0_len = @min(n0.len, nonce_buf.len);
    @memcpy(nonce_buf[0..n0_len], n0[0..n0_len]);
    var cur_nonce = nonce_buf[0..n0_len];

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

    // Persist issued PEM cert + private key atomically, then signal TlsPump to hot-swap via reloadPemFiles.
    var key_pem_buf: [8192]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &key_pem_buf);
    const key_pem = pki.x509.exportKeyPem(csr.pkey, &key_pem_buf) catch return;

    if (openSecureKeyDir(job.io, job.cert_dir)) |dir_val| {
        var dir = dir_val;
        defer dir.close(job.io);
        acme.storage.saveCertPairAtomic(job.io, dir, r_fin.body, key_pem) catch return;
    } else |_| return;

    lockState();
    global_acme_generation += 1;
    _ = global_host_policy.rotateCert(&global_tls_bundle_b);
    unlockState();
    global_acme_reload_pending.store(true, .release);
}

fn initH3Tls(io: std.Io, ca_path: ?[]const u8, cert_path: ?[]const u8, key_path: ?[]const u8, serial: c_long) !*anyopaque {
    if (!build_options.enable_c_cores) return error.CryptoDisabled;
    const raw_ctx = try http_wire.quic_h3.initH3ServerContext();
    errdefer http_wire.quic_h3.deinitH3ServerContext(raw_ctx);
    const ctx: *c.SSL_CTX = @ptrCast(@alignCast(raw_ctx));
    if (cert_path != null) {
        try pki.x509.loadPemFilesIntoSslCtx(io, raw_ctx, ca_path, cert_path, key_path);
    } else {
        var leaf = try pki.x509.issueLeaf(null, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, serial, 86400);
        defer leaf.deinit();
        if (c.SSL_CTX_use_certificate(ctx, @ptrCast(leaf.cert)) != 1 or c.SSL_CTX_use_PrivateKey(ctx, @ptrCast(leaf.pkey)) != 1)
            return error.CertLoadFailed;
    }
    if (ca_path != null) c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
    return raw_ctx;
}

// Prepare both contexts before replacing either listener's credentials. The
// TCP pump owns the reload; established QUIC handshakes retain their old context.
fn reloadListenerTls(io: std.Io, pump: *ServerPump, h3: ?*http_wire.quic_h3.H3ContextSlot, ca: ?[]const u8, cert: ?[]const u8, key: ?[]const u8, serial: c_long) !u64 {
    if (cert != null and key == null) return error.CertLoadFailed;
    if (h3) |slot| {
        const next = try initH3Tls(io, ca, cert, key, serial);
        errdefer http_wire.quic_h3.deinitH3ServerContext(next);
        const generation = try pump.filter_ctx.reloadServerCredentials(next);
        slot.replace(io, next);
        return generation;
    }
    return if (cert) |path|
        pump.reloadPemFiles(io, ca, path, key.?)
    else
        pump.rotateEphemeralLeaf("localhost", "DNS:localhost,IP:127.0.0.1", serial);
}

// Installs one prepared identity on fresh TCP and QUIC contexts. A failure
// before either replacement leaves both listeners on their current generation.
fn reloadListenerIdentity(io: std.Io, pump: *ServerPump, h3: ?*http_wire.quic_h3.H3ContextSlot, identity: *anyopaque) !u64 {
    const slot = h3 orelse return pump.filter_ctx.reloadServerCredentials(identity);
    if (!build_options.enable_c_cores) return error.CryptoDisabled;
    const next = try http_wire.quic_h3.initH3ServerContext();
    errdefer http_wire.quic_h3.deinitH3ServerContext(next);
    try pki.x509.copyServerCredentials(identity, next);
    const generation = try pump.filter_ctx.reloadServerCredentials(identity);
    slot.replace(io, next);
    return generation;
}

/// Reads, checks and installs one provisioned snapshot on both listeners and
/// returns the state to publish. A refused snapshot changes neither listener.
fn rotateProvisionedIdentity(io: std.Io, pump: *ServerPump, h3: ?*http_wire.quic_h3.H3ContextSlot, dir_path: []const u8) !ProvisionedIdentity {
    var identity = loadProvisionedIdentity(io, dir_path) catch |err| {
        std.debug.print("--mtls-provisioned-dir {s}: reload refused, keeping certificate generation {d}\n", .{ dir_path, pump.filter_ctx.cert_generation });
        return err;
    };
    defer identity.deinit();
    const generation = reloadListenerIdentity(io, pump, h3, identity.ctx) catch |err| {
        std.debug.print("--mtls-provisioned-dir {s}: reload failed: {t}\n", .{ dir_path, err });
        return err;
    };
    return .{ .generation = generation, .leaf_sha256 = identity.leaf_sha256, .client_ca_sha256 = identity.client_ca_sha256 };
}

const H3Job = struct {
    io: std.Io,
    sock: *const core_io.os_driver.UdpSocket,
    tls_slot: *http_wire.quic_h3.H3ContextSlot,
    auth: H3Auth,
    h3_max: u32,
};

fn h3WorkerMain(job: H3Job) void {
    if (job.h3_max == 0) return;
    var auth = job.auth;
    http_wire.quic_h3.serveH3WithSource(
        job.io,
        job.sock,
        .{ .reloadable = job.tls_slot },
        .{ .request = h3AppDispatch },
        &auth,
        .{ .max_exchanges = job.h3_max },
    ) catch {};
}

test "admin replies retain their own formatted response until consumed" {
    var app = AppServer{};
    var first_buf: [512]u8 = undefined;
    var second_buf: [512]u8 = undefined;
    const first = app.dispatchRawWithContext("GET /admin/cluster/status HTTP/1.1\r\nHost: localhost\r\n\r\n", null, 0, null, &first_buf);
    try std.testing.expectEqual(@as(u16, 200), first.status);
    const saved = try std.testing.allocator.dupe(u8, first.body.slice);
    defer std.testing.allocator.free(saved);
    const second = app.dispatchRawWithContext("GET /admin/io/offload HTTP/1.1\r\nHost: localhost\r\n\r\n", null, 0, null, &second_buf);
    try std.testing.expectEqual(@as(u16, 200), second.status);
    try std.testing.expect(!std.mem.eql(u8, first.body.slice, second.body.slice));
    try std.testing.expectEqualStrings(saved, first.body.slice);
}

test "provisioned renewals are queued and report the installed identity" {
    var app = AppServer{};
    global_provisioned = .{ .generation = 3, .leaf_sha256 = @splat(0xab), .client_ca_sha256 = @splat(0xcd) };
    defer global_provisioned = null;
    defer global_ephemeral_rotate_pending.store(false, .release);
    const demo_generation = global_acme_generation;
    const demo_state = global_acme_client.state;
    const installed = "\"generation\":3,\"active_cert\":\"sha256:abababababababababababababababababababababababababababababababab\"," ++
        "\"client_ca\":\"sha256:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\"}";

    var buf: [512]u8 = undefined;
    const queued = app.dispatchRawWithContext("POST /admin/acme/renew HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n", null, 0, null, &buf);
    try std.testing.expectEqual(@as(u16, 202), queued.status);
    try std.testing.expectEqualStrings("{\"queued\":true,\"source\":\"provisioned\",\"rotations_requested\":1,\"rotations_completed\":0," ++ installed, queued.body.slice);
    try std.testing.expect(global_ephemeral_rotate_pending.load(.acquire));
    const status = app.dispatchRawWithContext("GET /admin/acme/status HTTP/1.1\r\nHost: localhost\r\n\r\n", null, 0, null, &buf);
    try std.testing.expectEqual(@as(u16, 200), status.status);
    try std.testing.expectEqualStrings("{\"source\":\"provisioned\",\"rotations_requested\":1,\"rotations_completed\":0," ++ installed, status.body.slice);
    try std.testing.expectEqual(demo_generation, global_acme_generation);
    try std.testing.expectEqual(demo_state, global_acme_client.state);

    const renew = "POST /admin/acme/renew HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n";
    _ = app.dispatchRawWithContext(renew, null, 0, null, &buf);
    try std.testing.expectEqual(@as(?u64, 2), takeRequestedRotation());
    try std.testing.expectEqual(@as(?u64, null), takeRequestedRotation());
    _ = app.dispatchRawWithContext(renew, null, 0, null, &buf);
    try std.testing.expectEqual(@as(?u64, 3), takeRequestedRotation());
}

test "admin revocations reach the per-request peer check" {
    defer global_revocations = .{};
    defer global_revocation_sync = .{};
    var app = AppServer{};
    var buf: [512]u8 = undefined;
    const long_serial = [_]u8{ 0x7f, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    var long_peer: tls.PeerCert = .{
        .subject_cn = "long",
        .san_uri = "",
        .serial = 0x51C3,
        .serial_len = long_serial.len,
        .issuer_sha256 = @splat(0x11),
        .sha256 = @splat(0),
        .not_after_epoch = 0,
    };
    @memcpy(long_peer.serial_bytes[0..long_serial.len], &long_serial);
    const synced_peer: tls.PeerCert = .{ .subject_cn = "synced", .san_uri = "", .serial = 701, .issuer_sha256 = @splat(0x22), .sha256 = @splat(0), .not_after_epoch = 0 };
    const valid_peer: tls.PeerCert = .{ .subject_cn = "valid", .san_uri = "", .serial = 702, .issuer_sha256 = @splat(0x22), .sha256 = @splat(0), .not_after_epoch = 0 };
    try std.testing.expect(!isRevokedPeer(&long_peer));

    // Leading zero octets in the admin text match the canonical certificate serial.
    const add = app.dispatchRawWithContext("POST /admin/revocations/add?serial=0x00007f0102030405060708090a0b0c0d0e0f HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n", null, 0, null, &buf);
    try std.testing.expectEqual(@as(u16, 200), add.status);
    try std.testing.expect(isRevokedPeer(&long_peer));
    try std.testing.expect(!isRevokedPeer(&synced_peer));

    const sync = app.dispatchRawWithContext("POST /admin/cluster/revoke-sync/1/701 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n", null, 0, null, &buf);
    try std.testing.expectEqual(@as(u16, 200), sync.status);
    try std.testing.expect(isRevokedPeer(&synced_peer));
    try std.testing.expect(!isRevokedPeer(&valid_peer));
    try std.testing.expectEqual(@as(u32, 2), global_revocations.count);
}

test "revocation sync takes the operator serial forms and refuses invalid serials before any change" {
    defer global_revocations = .{};
    defer global_revocation_sync = .{};
    var app = AppServer{};
    var buf: [512]u8 = undefined;
    const Case = struct { target: []const u8, status: u16, body: []const u8 };
    for ([_]Case{
        .{ .target = "/admin/cluster/revoke-sync/1/0", .status = 400, .body = "invalid serial" },
        .{ .target = "/admin/cluster/revoke-sync/1/0x", .status = 400, .body = "invalid serial" },
        .{ .target = "/admin/cluster/revoke-sync/1/0x0000", .status = 400, .body = "invalid serial" },
        .{ .target = "/admin/cluster/revoke-sync/1/5q", .status = 400, .body = "invalid serial" },
        .{ .target = "/admin/cluster/revoke-sync/1/18446744073709551616", .status = 400, .body = "invalid serial" },
        .{ .target = "/admin/cluster/revoke-sync/1/0x7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f", .status = 400, .body = "invalid serial" },
        .{ .target = "/admin/cluster/revoke-sync/1/701", .status = 200, .body = "{\"applied_version\":1,\"added\":1,\"revoked_count\":1}" },
        .{ .target = "/admin/cluster/revoke-sync/2/0", .status = 400, .body = "invalid serial" },
        // A full 20-byte serial in hex.
        .{ .target = "/admin/cluster/revoke-sync/2/0x7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f", .status = 200, .body = "{\"applied_version\":2,\"added\":1,\"revoked_count\":2}" },
        // Stale and repeated deltas are acknowledged without change.
        .{ .target = "/admin/cluster/revoke-sync/2/702", .status = 200, .body = "{\"applied_version\":2,\"added\":0,\"revoked_count\":2}" },
        .{ .target = "/admin/cluster/revoke-sync/3/0x00000000000002BD", .status = 200, .body = "{\"applied_version\":3,\"added\":0,\"revoked_count\":2}" },
    }) |case| {
        var request: [256]u8 = undefined;
        const raw = try std.fmt.bufPrint(&request, "POST {s} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n", .{case.target});
        const res = app.dispatchRawWithContext(raw, null, 0, null, &buf);
        try std.testing.expectEqual(case.status, res.status);
        try std.testing.expectEqualStrings(case.body, res.body.slice);
    }
    const s20: [tls.serial_bytes_max]u8 = @splat(0x7f);
    try std.testing.expect(global_revocations.isRevokedBytesWildcard(&s20));
    try std.testing.expect(global_revocations.isRevokedWildcard(701));
    try std.testing.expect(!global_revocations.isRevoked(702));
}

test "option values never consume the identity-source option" {
    const Args = struct {
        items: []const []const u8,
        fn next(self: *@This()) ?[]const u8 {
            if (self.items.len == 0) return null;
            defer self.items = self.items[1..];
            return self.items[0];
        }
    };
    var args: Args = .{ .items = &.{ "8444", "-token-", "--mtls-provisioned-dir", "operator" } };
    try std.testing.expectEqualStrings("8444", (try nextOperand(&args)).?);
    // Other values keep their existing syntax, including a leading '-'.
    try std.testing.expectEqualStrings("-token-", (try nextOperand(&args)).?);
    try std.testing.expectError(error.MissingOptionValue, nextOperand(&args));
    try std.testing.expectEqualStrings("operator", args.next().?);
    try std.testing.expectEqual(null, try nextOperand(&args));
}

test "authenticated HTTP/3 requests use the deployed trust and route policy" {
    if (!build_options.enable_c_cores) return error.SkipZigTest;
    var auth: H3Auth = .{ .io = std.testing.io, .token = "fixture-token", .require_client_cert = true, .cors_origin = "https://ops.example" };
    try @import("h3_auth_test.zig").run(initH3Tls, h3AppDispatch, &auth);
}

test "HTTP/3 admission refuses guarded state changes before invoking the handler" {
    if (!build_options.enable_c_cores) return error.SkipZigTest;
    const io = std.testing.io;
    var auth: H3Auth = .{ .io = io, .token = "fixture-token", .require_client_cert = false, .cors_origin = "https://ops.example" };
    // No TLS fields are consulted by the handler in bearer-only mode.
    var placeholder: u8 = 0;
    var request: http_wire.quic_h3.H3Request = .{
        .method = "POST",
        .path = "/admin/drain",
        .authorization = "Bearer fixture-token",
        .ssl = &placeholder,
        .fetch_site = null,
        .early_data = false,
        .preflight = false,
        .origin = "https://outside.example",
    };
    var status: [8]u8 = undefined;
    var body: [256]u8 = undefined;
    const preflight = h3AppDispatch(&auth, .{
        .method = "OPTIONS",
        .path = "/admin/health",
        .authorization = null,
        .ssl = &placeholder,
        .fetch_site = null,
        .early_data = false,
        .preflight = true,
        .origin = "https://ops.example",
    }, &status, &body);
    try std.testing.expectEqualStrings("204", status[0..preflight.status_len]);
    try std.testing.expect(preflight.preflight);
    preflight.on_handoff.?(&auth, true);
    const origin = h3AppDispatch(&auth, request, &status, &body);
    try std.testing.expectEqualStrings("403", status[0..origin.status_len]);
    const canceled_before = global_meters.locals[@backingInt(meters.Local.rejected)].canceled;
    origin.on_handoff.?(&auth, false);
    try std.testing.expectEqual(canceled_before + 1, global_meters.locals[@backingInt(meters.Local.rejected)].canceled);
    try std.testing.expect(!global_draining.load(.acquire));

    global_rate_limiter = http_middleware.TokenBucketTable(64).init(1, 1);
    defer global_rate_limiter = null;
    // Exhaust this bucket at a future test timestamp so machine speed cannot refill it.
    try std.testing.expect(global_rate_limiter.?.allow(1, std.math.maxInt(i64)));
    request.origin = "https://ops.example";
    const limited = h3AppDispatch(&auth, request, &status, &body);
    try std.testing.expectEqualStrings("429", status[0..limited.status_len]);
    try std.testing.expect(limited.retry_after_one_second);
    limited.on_handoff.?(&auth, true);
    try std.testing.expect(!global_draining.load(.acquire));
}

test "startup CORS origin bound admits ordinary and maximal origins only" {
    try validateCorsOrigin("https://app.example");
    try validateCorsOrigin("*");
    const longest: [cors_origin_bytes_max + 1]u8 = @splat('a');
    try validateCorsOrigin(longest[0..cors_origin_bytes_max]);
    try std.testing.expectError(error.CorsOriginTooLong, validateCorsOrigin(&longest));
    try std.testing.expectError(error.EmptyCorsOrigin, validateCorsOrigin(""));
    try std.testing.expectError(error.InvalidCorsOrigin, validateCorsOrigin("https://app.example\r\nX: y"));
    try std.testing.expectError(error.InvalidCorsOrigin, validateCorsOrigin(" https://app.example"));
}

test "completed HTTP/3 responses reach both the push queue and the pull ring" {
    if (!build_options.enable_c_cores) return error.SkipZigTest;
    const io = std.testing.io;
    const exporter = try std.testing.allocator.create(SpanExporter);
    defer std.testing.allocator.destroy(exporter);
    try exporter.configure(std.testing.allocator, try telemetry.otlp_export.Endpoint.parse("http://127.0.0.1:9/v1/traces"), .{});
    global_span_exporter = exporter;
    defer global_span_exporter = null;
    while (global_spans.pop()) |_| {}

    var auth: H3Auth = .{ .io = io, .token = "fixture-token", .require_client_cert = false, .cors_origin = null };
    var placeholder: u8 = 0;
    var request: http_wire.quic_h3.H3Request = .{
        .method = "GET",
        .path = "/healthz",
        .authorization = null,
        .ssl = &placeholder,
        .fetch_site = null,
        .early_data = false,
        .preflight = false,
        .origin = null,
        .traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    };
    var status: [8]u8 = undefined;
    var body: [4096]u8 = undefined;
    const before_ns: i64 = @intCast(std.Io.Clock.real.now(io).nanoseconds);
    const health = h3AppDispatch(&auth, request, &status, &body);
    try std.testing.expectEqualStrings("200", status[0..health.status_len]);
    health.on_handoff.?(&auth, true);
    // A failed handoff counts as canceled and produces no span.
    const dropped = h3AppDispatch(&auth, request, &status, &body);
    dropped.on_handoff.?(&auth, false);

    const s = exporter.stats();
    try std.testing.expectEqual(@as(u64, 1), s.accepted);
    try std.testing.expectEqual(@as(u32, 1), s.queued);
    const rec = exporter.items[0];
    try std.testing.expectEqualStrings("4bf92f3577b34da6a3ce929d0e0e4736", &std.fmt.bytesToHex(rec.trace_id, .lower));
    try std.testing.expectEqualStrings("00f067aa0ba902b7", &std.fmt.bytesToHex(rec.parent_span_id.?, .lower));
    try std.testing.expect(!std.mem.eql(u8, &rec.span_id, &rec.parent_span_id.?));
    try std.testing.expect(rec.start_ns >= before_ns);
    try std.testing.expectEqual(@as(u16, 200), rec.status_code);
    try std.testing.expectEqualStrings("GET /healthz", rec.name.slice());

    request.path = "/admin/spans";
    request.authorization = "Bearer fixture-token";
    request.traceparent = null;
    const pull = h3AppDispatch(&auth, request, &status, &body);
    try std.testing.expectEqualStrings("200", status[0..pull.status_len]);
    try std.testing.expect(std.mem.indexOf(u8, body[0..pull.body_len], "\"parentSpanId\":\"00f067aa0ba902b7\",\"name\":\"GET /healthz\"") != null);
    pull.on_handoff.?(&auth, true);
    try std.testing.expectEqual(@as(u32, 2), exporter.stats().queued);
    try std.testing.expectEqualStrings("GET /admin/spans", exporter.items[1].name.slice());
}

test "a stalled collector lookup leaves requests, metrics and pulls responsive and is reaped on shutdown" {
    if (!build_options.enable_c_cores) return error.SkipZigTest;
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    const exporter = try gpa.create(SpanExporter);
    defer gpa.destroy(exporter);
    // The fixture helper stalls for 20 s, far beyond the 300 ms attempt timeout.
    const command = [_][]const u8{ @import("otlp_test_options").resolver_fixture, "stall" };
    try exporter.configure(gpa, try telemetry.otlp_export.Endpoint.parse("http://collector.test:4318/v1/traces"), .{
        .flush_interval_ms = 10,
        .attempt_timeout_ms = 300,
        .shutdown_timeout_ms = 300,
        .resolver_command = &command,
    });
    var worker = try io.concurrent(SpanExporter.run, .{ exporter, io });
    var worker_live = true;
    defer if (worker_live) exporter.shutdown(io, &worker);
    global_span_exporter = exporter;
    defer global_span_exporter = null;
    while (global_spans.pop()) |_| {}

    var auth: H3Auth = .{ .io = io, .token = "fixture-token", .require_client_cert = false, .cors_origin = null };
    var placeholder: u8 = 0;
    var request: http_wire.quic_h3.H3Request = .{
        .method = "GET",
        .path = "/healthz",
        .authorization = null,
        .ssl = &placeholder,
        .fetch_site = null,
        .early_data = false,
        .preflight = false,
        .origin = null,
        .traceparent = null,
    };
    var status: [8]u8 = undefined;
    var body: [8192]u8 = undefined;
    const first = h3AppDispatch(&auth, request, &status, &body);
    first.on_handoff.?(&auth, true);
    for (0..500) |_| {
        if (exporter.resolver.launches.load(.acquire) != 0) break;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try std.testing.expect(exporter.resolver.launches.load(.acquire) != 0);

    // Local work completes while lookups stall and are killed at each deadline.
    const started = std.Io.Clock.awake.now(io);
    for (0..20) |_| {
        const health = h3AppDispatch(&auth, request, &status, &body);
        try std.testing.expectEqualStrings("200", status[0..health.status_len]);
        health.on_handoff.?(&auth, true);
        try io.sleep(.fromMilliseconds(40), .awake);
    }
    request.authorization = "Bearer fixture-token";
    request.path = "/metrics";
    const metrics = h3AppDispatch(&auth, request, &status, &body);
    try std.testing.expectEqualStrings("200", status[0..metrics.status_len]);
    const scrape = metrics.external_body.?;
    try std.testing.expect(std.mem.indexOf(u8, scrape.bytes, "sluice_otlp_export_failed_attempts_total ") != null);
    scrape.release(scrape.ctx);
    metrics.on_handoff.?(&auth, true);
    request.path = "/admin/spans";
    const pull = h3AppDispatch(&auth, request, &status, &body);
    try std.testing.expectEqualStrings("200", status[0..pull.status_len]);
    try std.testing.expect(std.mem.indexOf(u8, body[0..pull.body_len], "\"name\":\"GET /healthz\"") != null);
    pull.on_handoff.?(&auth, true);
    try std.testing.expect(started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() < 3_000);
    try std.testing.expect(exporter.stats().failed_attempts >= 1);
    try std.testing.expectEqual(@as(u64, 0), exporter.stats().exported);

    const stopping = std.Io.Clock.awake.now(io);
    worker_live = false;
    exporter.shutdown(io, &worker);
    try std.testing.expect(stopping.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() < 2_000);
    try std.testing.expect(telemetry.otlp_resolve.helperReleased(exporter.resolver.last_helper.load(.acquire)));
    try std.testing.expect(!telemetry.otlp_resolve.unreapedChildExists());
    const s = exporter.stats();
    try std.testing.expectEqual(s.accepted, s.dropped_export_failed);
    try std.testing.expectEqual(@as(u64, 23), s.accepted);
}

test {
    _ = meters;
    _ = admin_policy;
    _ = routes;
}

const StunJob = struct {
    io: std.Io,
    sock: *const core_io.os_driver.UdpSocket,
    stun_max: u32,
};

fn stunWorkerMain(job: StunJob) void {
    var rx_buf: [1500]u8 = undefined;
    var tx_buf: [256]u8 = undefined;
    var served: u32 = 0;
    while (served < job.stun_max) : (served += 1) {
        // Per-datagram receive errors are skipped inside and do not spend the budget;
        // cancelation and descriptor or resource errors end the worker.
        const pkt = job.sock.receiveListener(job.io, &rx_buf, .none) catch break;
        lockState();
        const maybe_resp = global_webrtc_session.onDatagram(pkt.peer, rx_buf[0..pkt.len], &tx_buf);
        unlockState();
        if (maybe_resp) |resp| {
            const dgram = core_io.Datagram{ .peer = pkt.peer, .data = resp };
            _ = job.sock.sendBatch(job.io, &.{dgram}) catch |err| switch (err) {
                // Cancelation is reported once; the next receive would block shutdown.
                error.Canceled => break,
                else => continue,
            };
        }
    }
}

/// Drives `stunWorkerMain` without a socket. Receive outcomes play in order; null delivers one
/// binding request. Every receive is counted, and one past the script is canceled.
const ScriptedStun = struct {
    outcomes: []const ?std.Io.net.Socket.ReceiveError,
    cancel_sends: bool = false,
    receives: usize = 0,
    sends: usize = 0,

    fn operate(userdata: ?*anyopaque, operation: std.Io.Operation) std.Io.Cancelable!std.Io.Operation.Result {
        const self: *ScriptedStun = @ptrCast(@alignCast(userdata.?));
        switch (operation) {
            .net_receive => |op| {
                self.receives += 1;
                // A worker that swallowed a cancelation would block here forever in production.
                if (self.receives > self.outcomes.len) return error.Canceled;
                if (self.outcomes[self.receives - 1]) |err| return .{ .net_receive = .{ err, 0 } };
                var request: [20]u8 = @splat(0x5a);
                request[0..8].* = .{ 0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42 };
                @memcpy(op.data_buffer[0..request.len], &request);
                op.message_buffer[0].from = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 40000 } };
                op.message_buffer[0].data = op.data_buffer[0..request.len];
                op.message_buffer[0].flags = .{ .eor = false, .trunc = false, .ctrunc = false, .oob = false, .errqueue = false };
                return .{ .net_receive = .{ null, 1 } };
            },
            .net_send => {
                self.sends += 1;
                if (self.cancel_sends) return error.Canceled;
                return .{ .net_send = .{ null, 1 } };
            },
            else => unreachable,
        }
    }

    fn run(self: *ScriptedStun, stun_max: u32) void {
        const saved_session = global_webrtc_session;
        defer global_webrtc_session = saved_session;
        global_webrtc_session = webrtc.WebRtcSession.init(0);

        var vtable = std.Io.failing.vtable.*;
        vtable.operate = operate;
        const scripted_io: std.Io = .{ .userdata = self, .vtable = &vtable };
        const sock: core_io.os_driver.UdpSocket = .{
            .socket = .{ .handle = undefined, .address = .{ .ip4 = .loopback(3478) } },
            .bound_addr = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 3478 },
        };
        stunWorkerMain(.{ .io = scripted_io, .sock = &sock, .stun_max = stun_max });
    }
};

test "a STUN worker canceled while it answers a datagram exits instead of waiting for the next one" {
    var script: ScriptedStun = .{ .outcomes = &.{null}, .cancel_sends = true };
    script.run(4);
    try std.testing.expectEqual(@as(usize, 1), script.sends);
    try std.testing.expectEqual(@as(usize, 1), script.receives);
}

test "a STUN worker skips per-datagram receive errors without spending its budget, and stops on fatal ones" {
    // A budget of one still answers the request behind two per-datagram errors, then stops.
    var transient: ScriptedStun = .{ .outcomes = &.{ error.PortUnreachable, error.MessageOversize, null, null } };
    transient.run(1);
    try std.testing.expectEqual(@as(usize, 3), transient.receives);
    try std.testing.expectEqual(@as(usize, 1), transient.sends);

    // A descriptor or resource error ends the worker on the spot, budget left or not.
    var fatal: ScriptedStun = .{ .outcomes = &.{ error.MessageOversize, error.SystemResources, null } };
    fatal.run(4);
    try std.testing.expectEqual(@as(usize, 2), fatal.receives);
    try std.testing.expectEqual(@as(usize, 0), fatal.sends);
}

fn openSecureKeyDir(io: std.Io, dir_path: []const u8) !std.Io.Dir {
    const cwd = std.Io.Dir.cwd();
    const dir_perms: std.Io.File.Permissions = if (comptime builtin.os.tag == .windows)
        .default_dir
    else
        .fromMode(0o700);
    _ = try cwd.createDirPathStatus(io, dir_path, dir_perms);
    // Creation sets a private mode. Existing operator mounts keep their permissions.
    return cwd.openDir(io, dir_path, .{});
}

fn ensureCertDirPemFiles(io: std.Io, cert_dir_path: []const u8) !bool {
    var dir = try openSecureKeyDir(io, cert_dir_path);
    defer dir.close(io);

    var cert_buf: [acme.storage.pem_bytes_max]u8 = @splat(0);
    var key_buf: [acme.storage.pem_bytes_max]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &key_buf);
    return acme.storage.loadOrCreateCertPair(io, dir, &cert_buf, &key_buf, generateLocalCertPair);
}

/// Each load reads at most this many bytes of a provisioned PEM file.
const provisioned_pem_bytes_max: usize = 16 * 1024;

/// Reads one coherent, bounded snapshot of an operator-provisioned mTLS
/// directory and prepares the server identity that both listeners install. A
/// set replaced while it is read is read again (see
/// `acme.storage.ProvisionedSet`). The directory is only read and is never
/// created or modified; no client key is read or written. Private key bytes
/// are wiped before return.
fn loadProvisionedIdentity(io: std.Io, dir_path: []const u8) !pki.x509.MtlsServerIdentity {
    var ca_buf: [provisioned_pem_bytes_max]u8 = undefined;
    var chain_buf: [provisioned_pem_bytes_max]u8 = undefined;
    var key_buf: [provisioned_pem_bytes_max]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &key_buf);
    var members = [_]acme.storage.ProvisionedMember{
        .{ .name = "ca.pem", .kind = .certificate, .out = &ca_buf },
        .{ .name = "server.crt", .kind = .certificate, .out = &chain_buf },
        .{ .name = "server.key", .kind = .private_key, .out = &key_buf },
    };
    var set: acme.storage.ProvisionedSet = .{ .members = &members };
    set.read(io, std.Io.Dir.cwd(), dir_path) catch |err| {
        if (set.failed) |name| {
            std.debug.print("--mtls-provisioned-dir {s}/{s}: {t}\n", .{ dir_path, name, err });
        } else {
            std.debug.print("--mtls-provisioned-dir {s}: {t}\n", .{ dir_path, err });
        }
        return err;
    };
    const now = std.Io.Clock.real.now(io).toSeconds();
    return pki.x509.initMtlsServerIdentity(members[0].bytes, members[1].bytes, members[2].bytes, now) catch |err| {
        std.debug.print("--mtls-provisioned-dir {s}: {t}\n", .{ dir_path, err });
        return err;
    };
}

fn generateLocalCertPair(cert: *[acme.storage.pem_bytes_max]u8, key: *[acme.storage.pem_bytes_max]u8) !acme.storage.LoadedCertPair {
    var pair = try pki.x509.issueLeaf(null, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 1, 86400);
    defer pair.deinit();
    return .{
        .cert_len = (try pki.x509.exportCertPem(pair.cert, cert)).len,
        .key_len = (try pki.x509.exportKeyPem(pair.pkey, key)).len,
    };
}

fn handleShutdownSignal(_: std.posix.SIG) callconv(.c) void {
    global_draining.store(true, .release);
    const fd = global_listen_fd.swap(-1, .acq_rel);
    if (fd >= 0) {
        _ = std.posix.system.close(fd);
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
    const raw_fds = std.c.getenv("LISTEN_FDS") orelse return null;
    const raw_pid = std.c.getenv("LISTEN_PID");
    const fds_slice = std.mem.span(raw_fds);
    const pid_slice: ?[]const u8 = if (raw_pid) |p| std.mem.span(p) else null;
    const self_pid: i32 = @intCast(std.c.getpid());
    const range = (core_io.listen_fds.parseEnv(@intCast(self_pid), pid_slice, fds_slice) catch return null) orelse return null;
    if (range.count == 0) return null;
    return range.fdAt(0);
}

fn proxyFailure(observation: *Observation, pump: *ServerPump, ev: http_server.stream_pump.HttpRequestEvent, method: http_wire.Method, status: u16, message: []const u8) void {
    if (method == .HEAD and ev.stream_id == 0) {
        var buffer: [128]u8 = undefined;
        const code: std.http.Status = @fromBackingInt(@intCast(status));
        const head = std.fmt.bufPrint(&buffer, "HTTP/1.1 {d} {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{ status, code.phrase() orelse "Proxy Error", message.len }) catch unreachable;
        observation.respondRaw(pump, ev, head, status) catch {};
    } else {
        const response = http_server.Response{ .status = status, .body = if (method == .HEAD) .empty else .{ .slice = message } };
        observation.respond(pump, ev, &response) catch {};
    }
}

const QueuedProxyHandoff = struct {
    io: std.Io,
    pump: *ServerPump,

    pub fn live(self: QueuedProxyHandoff, ev: http_server.stream_pump.HttpRequestEvent) bool {
        return self.pump.requestBytes(ev) != null;
    }

    pub fn complete(self: QueuedProxyHandoff, job: *const origin_queue.Job, result: origin_queue.Result) void {
        var observation: Observation = .{ .admission = job.admission, .method = job.method };
        defer observation.finish(self.io);
        switch (result) {
            .canceled => {},
            .failed => |status| proxyFailure(&observation, self.pump, job.ev, job.method, status, if (status == 504) "gateway timeout" else "bad gateway"),
            .response => |response| {
                const slot = acquireStaticBufSlot() orelse {
                    proxyFailure(&observation, self.pump, job.ev, job.method, 503, "proxy buffers busy");
                    return;
                };
                if (job.ev.stream_id == 0) {
                    const downstream = origin_queue.http1Response(response.bytes, job.method, job.allow_origin, &slot.data) catch {
                        StaticBufSlot.releaseFn(slot);
                        proxyFailure(&observation, self.pump, job.ev, job.method, 502, "invalid upstream response");
                        return;
                    };
                    self.pump.respondRawOwned(job.ev.conn_id, downstream, slot, StaticBufSlot.releaseFn) catch {
                        StaticBufSlot.releaseFn(slot);
                        return;
                    };
                    observation.status = response.status;
                } else {
                    @memcpy(slot.data[0..response.bytes.len], response.bytes);
                    relayProxyResult(&observation, self.pump, job.ev, job.method, slot, .{ .wire = slot.data[0..response.bytes.len], .status = response.status, .valid_upstream = true }, job.allow_origin);
                }
                _ = global_proxy_forwarded.fetchAdd(1, .monotonic);
            },
        }
    }
};

fn dispatchPumpRequest(
    io: std.Io,
    pump: *ServerPump,
    app: *AppServer,
    ev: http_server.stream_pump.HttpRequestEvent,
    static_dir: ?[]const u8,
    cors_origin: ?[]const u8,
    admin_token: ?[]const u8,
    require_client_cert: bool,
) void {
    const req_slice = pump.requestBytes(ev) orelse return;
    var observation = Observation.begin(io);
    var queued = false;
    defer if (!queued) observation.finish(io);
    _ = global_requests_total.fetchAdd(1, .acq_rel);

    // Read the verified peer once; the same certificate is used for routing.
    // Its full serial and issuer decide revocation even when a name is too
    // long for the buffers, but such a certificate is not passed to handlers.
    var peer_cn_buf: [peer_cn_bytes_max]u8 = undefined;
    var peer_san_buf: [peer_san_bytes_max]u8 = undefined;
    const maybe_peer = pump.extractVerifiedPeer(ev.conn_id, &peer_cn_buf, &peer_san_buf);
    const peer_cert_ptr: ?*const tls.PeerCert = if (maybe_peer) |*peer| peer.forApplication() else null;
    const missing_peer = require_client_cert and maybe_peer == null;
    const revoked_peer = if (maybe_peer) |*peer| isRevokedPeer(&peer.cert) else false;
    if (missing_peer or revoked_peer) {
        // Recover tracing where possible without letting route resolution,
        // operator authorization, or any handler run for this client.
        const rejected_head = req_slice[0..@min(req_slice.len, http_wire.header_bytes_max)];
        if (http_wire.parseHttp1Head(rejected_head)) |parsed| {
            observation.method = parsed.method;
            var saw_traceparent = false;
            for (parsed.headers[0..parsed.header_count]) |header| {
                if (std.ascii.eqlIgnoreCase(header.name, "traceparent")) {
                    observation.admission.parent = if (saw_traceparent) null else telemetry.TraceContext.parseTraceparent(header.value);
                    saw_traceparent = true;
                }
            }
        } else |_| {}
        const resp = http_server.Response{
            .status = 403,
            .body = .{ .slice = if (missing_peer) "client certificate unavailable" else "client certificate revoked" },
        };
        observation.respond(pump, ev, &resp) catch {};
        return;
    }

    const head_check = req_slice[0..@min(req_slice.len, http_wire.header_bytes_max)];
    const parsed_head = http_wire.parseHttp1Head(head_check) catch {
        const resp = http_server.Response{ .status = 400, .body = .{ .slice = "bad request" } };
        observation.respond(pump, ev, &resp) catch {};
        return;
    };

    observation.method = parsed_head.method;
    const request_path = http_server.route_preview.pathWithoutQuery(parsed_head.path);
    const routing: admin_policy.Routing = if (managed_routes != null) .managed_proxy else if (global_proxy_config.route_count != 0) .legacy_proxy else .application;
    const operation = admin_policy.resolve(parsed_head.path, routing);
    var authorization: ?[]const u8 = null;
    var proxy_operator_credential = false;
    var authorization_count: usize = 0;
    var saw_traceparent = false;
    for (parsed_head.headers[0..parsed_head.header_count]) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, "traceparent")) {
            observation.admission.parent = if (saw_traceparent) null else telemetry.TraceContext.parseTraceparent(header.value);
            saw_traceparent = true;
        }
        if (std.ascii.eqlIgnoreCase(header.name, "Authorization")) {
            authorization_count += 1;
            authorization = if (authorization_count == 1) header.value else null;
            if (operation == .upstream and admin_policy.authorize(.admin, admin_token, header.value) == .allow) proxy_operator_credential = true;
        }
    }
    const auth_decision: admin_policy.Decision = if (proxy_operator_credential) .forbidden else admin_policy.authorize(operation, admin_token, authorization);
    const vary_static_origin = cors_origin != null and operation == .application and std.mem.startsWith(u8, request_path, "/static/");
    // CORS preflight & Origin validation when --cors-origin is configured.
    var allow_origin: ?[]const u8 = null;
    if (cors_origin) |allowed_orig| {
        const has_acrm = parsed_head.getHeader("Access-Control-Request-Method") != null;
        const decision = requestCors(allowed_orig, parsed_head.method, parsed_head.getHeader("Origin"), has_acrm);
        if (!decision.allowed) {
            var resp = http_server.Response{ .status = 403, .body = .{ .slice = "cors blocked" } };
            addCorsResponseHeaders(&resp, null, vary_static_origin);
            observation.respond(pump, ev, &resp) catch {};
            return;
        }
        if (decision.is_preflight) {
            var resp = http_server.Response{ .status = 204 };
            addCorsResponseHeaders(&resp, decision.allow_origin, vary_static_origin);
            _ = resp.addHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
            const allowed_headers = if (operation == .route_control)
                "Authorization, Content-Type, If-Match, Idempotency-Key, Sluice-Route-File-SHA256"
            else
                "Authorization";
            _ = resp.addHeader("Access-Control-Allow-Headers", allowed_headers);
            observation.respond(pump, ev, &resp) catch {};
            return;
        }
        allow_origin = decision.allow_origin;
    }

    if (auth_decision != .allow) {
        const status: u16 = if (auth_decision == .challenge) 401 else 403;
        var resp = http_server.Response{ .status = status };
        if (auth_decision == .challenge) _ = resp.addHeader("WWW-Authenticate", "Bearer");
        if (allow_origin) |origin| _ = resp.addHeader("Access-Control-Allow-Origin", origin);
        observation.respond(pump, ev, &resp) catch {};
        return;
    }

    if (!checkRateLimit(io)) {
        var resp = http_server.Response{ .status = 429, .retry_after_sec = 1, .body = .{ .slice = "rate limited" } };
        addCorsResponseHeaders(&resp, allow_origin, vary_static_origin);
        observation.respond(pump, ev, &resp) catch {};
        return;
    }

    if (managed_routes) |*control| {
        if (operation == .route_control) {
            if (!pump.isLocalControlPeer(ev.conn_id) or
                !http_middleware.checkCsrf(parsed_head.method, findHeaderValue(req_slice, "Sec-Fetch-Site")))
            {
                observation.respond(pump, ev, &.{ .status = 403 }) catch {};
                return;
            }
            if (parsed_head.early_data and !parsed_head.method.isIdempotent()) {
                observation.respond(pump, ev, &.{ .status = 425 }) catch {};
                return;
            }
            const slot = acquireStaticBufSlot() orelse {
                observation.respond(pump, ev, &.{ .status = 503 }) catch {};
                return;
            };
            observation.admission.route = .{ .local = .routes };
            const prior_tag = control.tag;
            var diagnostic: [192]u8 = undefined;
            const reply = control.handle(io, @tagName(parsed_head.method), request_path, req_slice[parsed_head.body_offset..], .{
                .file_digest = findHeaderValue(req_slice, "Sluice-Route-File-SHA256"),
                .base = findHeaderValue(req_slice, "If-Match"),
                .operation_id = findHeaderValue(req_slice, "Idempotency-Key"),
            }, &diagnostic);
            if (!std.mem.eql(u8, &prior_tag, &control.tag)) installRouteMeters();
            @memcpy(slot.data[0..reply.body.len], reply.body);
            slot.len = reply.body.len;
            var response = http_server.Response{
                .status = reply.status,
                .content_type = "application/json",
                .body = .{ .stream = .{ .ctx = slot, .nextFn = StaticBufSlot.nextFn, .releaseFn = StaticBufSlot.releaseFn } },
            };
            if (allow_origin) |origin| {
                _ = response.addHeader("Access-Control-Allow-Origin", origin);
                _ = response.addHeader("Access-Control-Expose-Headers", "ETag, Idempotency-Key");
            }
            _ = response.addHeader("ETag", &control.tag);
            _ = response.addHeader("Cache-Control", "no-store");
            if (control.operation_len != 0) _ = response.addHeader("Idempotency-Key", control.operation());
            observation.respond(pump, ev, &response) catch {
                StaticBufSlot.releaseFn(slot);
            };
            return;
        }
    }

    // Reverse proxy traffic is dispatched BEFORE Sluice's own CSRF check (SF-011) so upstream apps
    // manage their own CSRF policies while receiving verified client IP and original Host headers.
    if (operation == .upstream) {
        var route_index: usize = undefined;
        const selected: ?http_server.proxy.ProxyRoute = blk: {
            const host = parsed_head.getHeader("Host");
            if (managed_routes) |*control| break :blk control.matchWithIndex(host, parsed_head.path, &route_index);
            const route = global_proxy_config.matchRoute(host, parsed_head.path) orelse break :blk null;
            route_index = (@intFromPtr(route) - @intFromPtr(&global_proxy_config.routes[0])) / @sizeOf(http_server.proxy.ProxyRoute);
            break :blk route.*;
        };
        if (selected != null) {
            lockState();
            observation.admission.route = global_meters.borrow(route_index);
            unlockState();
        } else observation.admission.route = .{ .local = .unmatched };
        if (selected) |*proxy_route| {
            if (queued_origins) |scheduler| {
                if (global_draining.load(.acquire)) {
                    proxyFailure(&observation, pump, ev, parsed_head.method, 503, "server draining");
                    return;
                }
                // A successful CORS match is either the configured origin or the configured wildcard.
                scheduler.submit(proxy_route, managed_routes.?.tag, ev, parsed_head.method, req_slice, if (allow_origin != null) cors_origin else null, observation.admission) catch |err| {
                    const status: u16 = if (err == error.QueueFull) 503 else 400;
                    proxyFailure(&observation, pump, ev, parsed_head.method, status, if (status == 503) "origin queue full" else "invalid proxy request");
                    return;
                };
                queued = true;
                return;
            }
            const slot = acquireStaticBufSlot() orelse {
                const busy = http_server.Response{ .status = 503, .body = .{ .slice = "proxy buffers busy" } };
                observation.respond(pump, ev, &busy) catch {};
                return;
            };
            const res = handleReverseProxy(
                io,
                proxy_route,
                req_slice,
                parsed_head.method,
                ev.peer_addr.ip_v4,
                slot.data[0..32768],
            );
            relayProxyResult(&observation, pump, ev, parsed_head.method, slot, res, allow_origin);
            return;
        }
        const nf = http_server.Response{ .status = 404, .body = .{ .slice = "no proxy route" } };
        observation.respond(pump, ev, &nf) catch {};
        return;
    }

    // CSRF Sec-Fetch-Site guard on Sluice's own mutating endpoints (/admin/*, /whip, /upload, app routes).
    if (!http_middleware.checkCsrf(parsed_head.method, findHeaderValue(req_slice, "Sec-Fetch-Site"))) {
        var resp = http_server.Response{ .status = 403, .body = .{ .slice = "csrf blocked" } };
        if (vary_static_origin) addCorsResponseHeaders(&resp, allow_origin, true);
        observation.respond(pump, ev, &resp) catch {};
        return;
    }

    if (parsed_head.method == .POST and std.mem.eql(u8, parsed_head.path, "/upload")) {
        observation.admission.route = .{ .local = .multipart };
        var json_buf: [upload_json_bytes_max]u8 = undefined;
        const resp = handleMultipartUpload(req_slice, &json_buf);
        observation.respond(pump, ev, &resp) catch {};
        return;
    }

    if (parsed_head.method == .POST and std.mem.eql(u8, parsed_head.path, "/whip")) {
        observation.admission.route = .{ .local = .whip };
        var loc_buf: [64]u8 = undefined;
        var etag_buf: [32]u8 = undefined;
        var sdp_buf: [512]u8 = undefined;
        const resp = handleWhipEndpoint(req_slice, &loc_buf, &etag_buf, &sdp_buf);
        observation.respond(pump, ev, &resp) catch {};
        return;
    }

    if (std.mem.startsWith(u8, parsed_head.path, "/static/")) {
        observation.admission.route = .{ .local = .static };
        if (static_dir) |sdir| {
            const slot = acquireStaticBufSlot() orelse {
                var busy = http_server.Response{ .status = 503, .body = .{ .slice = "static buffers busy" } };
                addCorsResponseHeaders(&busy, allow_origin, vary_static_origin);
                observation.respond(pump, ev, &busy) catch {};
                return;
            };
            var etag_buf: [64]u8 = undefined;
            var range_buf: [64]u8 = undefined;
            var resp = handleStaticFile(io, sdir, req_slice, &slot.data, &etag_buf, &range_buf);
            addCorsResponseHeaders(&resp, allow_origin, vary_static_origin);
            const inline_limit = inlineResponseLimit(ev.stream_id, allow_origin);
            const retained = blk: {
                if (resp.body == .slice) {
                    const sl = resp.body.slice;
                    const s_ptr = @intFromPtr(sl.ptr);
                    const b_start = @intFromPtr(&slot.data[0]);
                    const b_end = b_start + slot.data.len;
                    if (sl.len > inline_limit and s_ptr >= b_start and s_ptr < b_end) {
                        slot.start = s_ptr - b_start;
                        slot.len = sl.len;
                        slot.off = 0;
                        resp.body = .{ .stream = .{
                            .ctx = slot,
                            .nextFn = StaticBufSlot.nextFn,
                            .releaseFn = StaticBufSlot.releaseFn,
                        } };
                        break :blk true;
                    }
                }
                break :blk false;
            };
            if (retained) {
                observation.respond(pump, ev, &resp) catch {
                    StaticBufSlot.releaseFn(slot);
                };
            } else {
                observation.respond(pump, ev, &resp) catch {};
                StaticBufSlot.releaseFn(slot);
            }
        } else {
            var clean_buf: [512]u8 = undefined;
            const status: u16 = if (http_middleware.sanitizeStaticPath(parsed_head.path["/static/".len..], &clean_buf)) |_| 404 else |_| 400;
            var resp = http_server.Response{ .status = status, .body = .{ .slice = "not found" } };
            addCorsResponseHeaders(&resp, allow_origin, vary_static_origin);
            observation.respond(pump, ev, &resp) catch {};
        }
        return;
    }

    if (parsed_head.method == .GET and std.mem.eql(u8, parsed_head.path, "/events")) {
        observation.admission.route = .{ .local = .sse };
        if (ev.stream_id > 0) {
            const sse_payload = "id: 1\nevent: tick\ndata: hello-sse\n\nid: 2\nevent: tick\ndata: world-sse\n\n";
            var resp = http_server.Response{
                .status = 200,
                .content_type = "text/event-stream",
                .body = .{ .slice = sse_payload },
            };
            _ = resp.addHeader("Cache-Control", "no-cache");
            observation.respond(pump, ev, &resp) catch {};
        } else {
            pump.beginSse(ev.conn_id) catch return;
            observation.status = 200;
            pump.sendSseEvent(ev.conn_id, "1", "tick", "hello-sse", null) catch {};
            pump.sendSseEvent(ev.conn_id, "2", "tick", "world-sse", null) catch {};
        }
        return;
    }

    if (parsed_head.method == .GET and std.mem.eql(u8, parsed_head.path, "/ws")) {
        observation.admission.route = .{ .local = .websocket };
        if (ev.stream_id > 0) {
            const bad = http_server.Response{ .status = 400, .body = .{ .slice = "websocket upgrade requires HTTP/1.1" } };
            observation.respond(pump, ev, &bad) catch {};
            return;
        }
        if (findHeaderValue(req_slice, "Sec-WebSocket-Key")) |ws_key| {
            pump.upgradeWebSocket(ev.conn_id, ws_key) catch return;
            observation.status = 101;
        } else {
            const bad = http_server.Response{ .status = 400, .body = .{ .slice = "missing key" } };
            observation.respond(pump, ev, &bad) catch {};
        }
        return;
    }

    var reply_scratch: [8192]u8 = undefined;
    observation.enterApplication(parsed_head.method, request_path);
    var resp = app.dispatchRawWithContext(req_slice, peer_cert_ptr, ev.now_ns, &observation, &reply_scratch);
    if (resp.status == 425) observation.admission.route = .{ .local = .rejected };
    if (allow_origin) |ao| {
        _ = resp.addHeader("Access-Control-Allow-Origin", ao);
    }
    const app_inline_limit = inlineResponseLimit(ev.stream_id, allow_origin);
    if (resp.body == .slice and resp.body.slice.len > app_inline_limit) {
        const sl = resp.body.slice;
        const slot = acquireStaticBufSlot() orelse {
            const busy = http_server.Response{ .status = 503, .body = .{ .slice = "response buffers busy" } };
            observation.respond(pump, ev, &busy) catch {};
            return;
        };
        if (sl.len > slot.data.len) {
            StaticBufSlot.releaseFn(slot);
            const too_large = http_server.Response{ .status = 500, .body = .{ .slice = "response too large" } };
            observation.respond(pump, ev, &too_large) catch {};
            return;
        }
        @memcpy(slot.data[0..sl.len], sl);
        slot.start = 0;
        slot.len = sl.len;
        slot.off = 0;
        resp.body = .{ .stream = .{
            .ctx = slot,
            .nextFn = StaticBufSlot.nextFn,
            .releaseFn = StaticBufSlot.releaseFn,
        } };
        observation.respond(pump, ev, &resp) catch {
            StaticBufSlot.releaseFn(slot);
        };
        return;
    }
    observation.respond(pump, ev, &resp) catch |err| {
        // H2 clears an adopted stream itself if submission fails.
        if (err != error.H2SubmitFailed and resp.body == .stream) {
            if (resp.body.stream.releaseFn) |release| release(resp.body.stream.ctx);
        }
    };
}

/// Options that select the served identity. A value-taking option never takes
/// one of these as its value, so a missing value cannot drop the identity
/// source the operator asked for.
const identity_source_options = [_][]const u8{"--mtls-provisioned-dir"};

/// Returns the value for the option just read, or null when the arguments end.
/// Values are otherwise returned as given, including ones that begin with '-';
/// an identity-source option in that position is refused, not consumed.
fn nextOperand(args: anytype) error{MissingOptionValue}!?[]const u8 {
    const operand = args.next() orelse return null;
    for (identity_source_options) |source| {
        if (std.mem.eql(u8, operand, source)) return error.MissingOptionValue;
    }
    return operand;
}

/// Threaded I/O interrupts a canceled worker's blocking syscall with SIGIO,
/// and each worker inherits the signal mask of the thread that spawned it.
/// A SIGIO blocked by the parent process would leave an idle UDP receive
/// uncancelable, so shutdown would wait for a datagram that may never come.
/// Linux and macOS both cancel with SIGIO; other targets are left alone.
const CancelationSignalMask = struct {
    /// Only Linux and macOS change the mask; other targets keep theirs.
    const supported = switch (builtin.os.tag) {
        .linux, .macos => true,
        else => false,
    };

    /// The mask in place before `unblock`.
    previous: if (supported) std.posix.sigset_t else void,

    fn unblock() CancelationSignalMask {
        if (!supported) return .{ .previous = {} };
        var set = std.posix.sigemptyset();
        std.posix.sigaddset(&set, .IO);
        var previous: std.posix.sigset_t = undefined;
        std.posix.sigprocmask(std.posix.SIG.UNBLOCK, &set, &previous);
        return .{ .previous = previous };
    }

    /// Hands the inherited mask back once every worker that needed SIGIO is gone.
    fn restore(self: CancelationSignalMask) void {
        if (!supported) return;
        std.posix.sigprocmask(std.posix.SIG.SETMASK, &self.previous, null);
    }
};

test "the cancelation signal mask is unblocked for workers and restored as inherited" {
    if (!CancelationSignalMask.supported) return error.SkipZigTest;
    // The mask is per thread, so this changes only the test runner's own thread, and the
    // runner's mask is put back on every path. No signal is raised.
    var original: std.posix.sigset_t = undefined;
    std.posix.sigprocmask(std.posix.SIG.SETMASK, null, &original);
    defer std.posix.sigprocmask(std.posix.SIG.SETMASK, &original, null);

    var io_only = std.posix.sigemptyset();
    std.posix.sigaddset(&io_only, .IO);
    for ([_]bool{ true, false }) |inherited_blocked| {
        const how: u32 = if (inherited_blocked) std.posix.SIG.BLOCK else std.posix.SIG.UNBLOCK;
        std.posix.sigprocmask(how, &io_only, null);

        const mask = CancelationSignalMask.unblock();
        var current: std.posix.sigset_t = undefined;
        std.posix.sigprocmask(std.posix.SIG.SETMASK, null, &current);
        try std.testing.expect(!std.posix.sigismember(&current, .IO));

        mask.restore();
        std.posix.sigprocmask(std.posix.SIG.SETMASK, null, &current);
        try std.testing.expectEqual(inherited_blocked, std.posix.sigismember(&current, .IO));
    }
}

pub fn main(init: std.process.Init) !void {
    // Deferred first so it runs last: after the UDP worker cancel defers below,
    // and before the runtime restores signal dispositions when main returns.
    const cancelation_mask = CancelationSignalMask.unblock();
    defer cancelation_mask.restore();
    const io = init.io;
    initGlobalDefaults();

    var port: u16 = 8443;
    var max_requests: u32 = 0;
    var workers: u32 = 1;
    var h3_max: u32 = 0;
    var stun_max: u32 = 0;
    var stun_port: u16 = webrtc.default_media_port_base;
    var rate_limit_burst: u32 = 0;
    var proxy_v2 = false;
    var show_help = false;
    var cert_dir: ?[]const u8 = null;
    var mtls_dir: ?[]const u8 = null;
    var mtls_provisioned_dir: ?[]const u8 = null;
    var static_dir: ?[]const u8 = null;
    var cors_origin: ?[]const u8 = null;
    var origin_queue_prototype = false;
    var routes_path: ?[]const u8 = null;
    var config_path: ?[]const u8 = null;
    var cli_upstream: ?[]const u8 = null;
    var acme_server: ?[]const u8 = null;
    var acme_domain: []const u8 = "localhost";
    var io_timeout_ms: u32 = 5_000;
    var max_body_bytes: u32 = 12_288;
    var admin_token: ?[]const u8 = null;
    var admin_token_path: ?[]const u8 = null;
    var h3_probe_port: ?u16 = null;
    var h3_probe_path: []const u8 = "/healthz";
    var otlp_endpoint: ?[]const u8 = null;
    var otlp_timeout_ms: u32 = 2_000;

    // Parsed once. Option values point into the iterator's storage on
    // Windows, so it lives until main returns, after every consumer.
    var args = try init.minimal.args.iterateAllocator(init.gpa);
    defer args.deinit();
    _ = args.next();
    var first_arg = true;
    while (args.next()) |arg| {
        if (first_arg and std.mem.eql(u8, arg, otlp_resolve_subcommand)) {
            const host = args.next() orelse return error.MissingResolverHost;
            const lifetime_ms = args.next() orelse return error.MissingResolverLifetime;
            if (args.next() != null) return error.UnexpectedArgument;
            return telemetry.otlp_resolve.helperMain(io, host, lifetime_ms);
        }
        if (first_arg and std.mem.eql(u8, arg, "routes")) {
            if (!std.mem.eql(u8, args.next() orelse "", "diff")) return error.ExpectedRoutesDiff;
            const old = args.next() orelse return error.MissingOldTable;
            const new = args.next() orelse return error.MissingCandidateTable;
            if (args.next() != null) return error.UnexpectedArgument;
            return routes.offlineDiff(init, old, new);
        }
        first_arg = false;
        // Every error below is an option without a usable value.
        errdefer std.debug.print("{s} requires a value\n", .{arg});
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            show_help = true;
        } else if (std.mem.eql(u8, arg, "--port")) {
            if (try nextOperand(&args)) |p_str| port = std.fmt.parseInt(u16, p_str, 10) catch 8443;
        } else if (std.mem.eql(u8, arg, "--workers")) {
            if (try nextOperand(&args)) |w_str| {
                const parsed = std.fmt.parseInt(u32, w_str, 10) catch 1;
                workers = std.math.clamp(parsed, 1, workers_max);
            }
        } else if (std.mem.eql(u8, arg, "--max-requests")) {
            if (try nextOperand(&args)) |n_str| max_requests = std.fmt.parseInt(u32, n_str, 10) catch 0;
        } else if (std.mem.eql(u8, arg, "--h3-once")) {
            h3_max = 1;
        } else if (std.mem.eql(u8, arg, "--h3-max")) {
            if (try nextOperand(&args)) |h_str| h3_max = std.fmt.parseInt(u32, h_str, 10) catch 0;
        } else if (std.mem.eql(u8, arg, "--stun-max")) {
            if (try nextOperand(&args)) |s_str| stun_max = std.fmt.parseInt(u32, s_str, 10) catch 0;
        } else if (std.mem.eql(u8, arg, "--stun-port")) {
            if (try nextOperand(&args)) |sp_str| stun_port = std.fmt.parseInt(u16, sp_str, 10) catch webrtc.default_media_port_base;
        } else if (std.mem.eql(u8, arg, "--rate-limit")) {
            if (try nextOperand(&args)) |r_str| rate_limit_burst = std.fmt.parseInt(u32, r_str, 10) catch 0;
        } else if (std.mem.eql(u8, arg, "--proxy-v2")) {
            proxy_v2 = true;
        } else if (std.mem.eql(u8, arg, "--cors-origin")) {
            const value = args.next() orelse return error.MissingCorsOrigin;
            if (value.len != 0 and value[0] == '-') return error.MissingCorsOrigin;
            cors_origin = value;
        } else if (std.mem.eql(u8, arg, "--static-dir")) {
            static_dir = try nextOperand(&args);
        } else if (std.mem.eql(u8, arg, "--cert-dir")) {
            const value = args.next() orelse return error.MissingCertDir;
            if (value.len == 0 or value[0] == '-') return error.MissingCertDir;
            cert_dir = value;
        } else if (std.mem.eql(u8, arg, "--mtls-dir")) {
            const value = args.next() orelse return error.MissingMtlsDir;
            if (value.len == 0 or value[0] == '-') return error.MissingMtlsDir;
            mtls_dir = value;
        } else if (std.mem.eql(u8, arg, "--mtls-provisioned-dir")) {
            const dir_arg = args.next() orelse return error.MissingMtlsProvisionedDir;
            if (dir_arg.len == 0) return error.EmptyMtlsProvisionedDir;
            if (dir_arg[0] == '-') return error.MissingMtlsProvisionedDir;
            mtls_provisioned_dir = dir_arg;
        } else if (std.mem.eql(u8, arg, "--origin-queue-prototype")) {
            origin_queue_prototype = true;
        } else if (std.mem.eql(u8, arg, "--routes-file")) {
            routes_path = try nextOperand(&args) orelse return error.MissingRouteTable;
        } else if (std.mem.eql(u8, arg, "--config")) {
            config_path = try nextOperand(&args);
        } else if (std.mem.eql(u8, arg, "--upstream")) {
            cli_upstream = try nextOperand(&args);
        } else if (std.mem.eql(u8, arg, "--acme-server")) {
            const value = args.next() orelse return error.MissingAcmeServer;
            if (value.len == 0 or value[0] == '-') return error.MissingAcmeServer;
            acme_server = value;
        } else if (std.mem.eql(u8, arg, "--acme-domain")) {
            if (try nextOperand(&args)) |d| acme_domain = d;
        } else if (std.mem.eql(u8, arg, "--io-timeout-ms")) {
            if (try nextOperand(&args)) |t_str| io_timeout_ms = std.fmt.parseInt(u32, t_str, 10) catch 5_000;
        } else if (std.mem.eql(u8, arg, "--max-body-bytes")) {
            if (try nextOperand(&args)) |b_str| max_body_bytes = std.fmt.parseInt(u32, b_str, 10) catch 12_288;
        } else if (std.mem.eql(u8, arg, "--admin-token-file")) {
            admin_token_path = try nextOperand(&args) orelse return error.MissingAdminTokenFile;
        } else if (std.mem.eql(u8, arg, "--admin-token")) {
            admin_token = try nextOperand(&args) orelse return error.MissingAdminToken;
            if (admin_token.?.len == 0) return error.EmptyAdminToken;
        } else if (std.mem.eql(u8, arg, "--h3-probe")) {
            if ((try nextOperand(&args))) |p_str| h3_probe_port = std.fmt.parseInt(u16, p_str, 10) catch null;
            if ((try nextOperand(&args))) |path_str| h3_probe_path = path_str;
        } else if (std.mem.eql(u8, arg, "--otlp-endpoint")) {
            otlp_endpoint = (try nextOperand(&args)) orelse return error.MissingOtlpEndpoint;
        } else if (std.mem.eql(u8, arg, "--otlp-timeout-ms")) {
            const t_str = (try nextOperand(&args)) orelse return error.MissingOtlpTimeout;
            otlp_timeout_ms = std.fmt.parseInt(u32, t_str, 10) catch return error.InvalidOtlpTimeout;
            if (otlp_timeout_ms == 0) return error.InvalidOtlpTimeout;
        }
    }

    if (cors_origin) |origin| try checkConfiguredCorsOrigin(origin);
    if (show_help) {
        std.debug.print(
            "sluice-server — TlsPump-powered single-binary direct-TLS 1.3 (TCP h2+h1+ws+sse, UDP h3+stun, ACME hot-swap, mTLS, Proxy, Static, Admin) server\n" ++
                "Usage: sluice-server routes diff OLD.json NEW.json\n" ++
                "       sluice-server [--routes-file TABLE.json --admin-token TOKEN] [--origin-queue-prototype]\n" ++
                "       sluice-server [--port <port>] [--workers <1..16>] [--max-requests <n>] [--h3-max <n>]\n" ++
                "                     [--stun-max <n>] [--stun-port <port>] [--static-dir <dir>] [--rate-limit <burst>]\n" ++
                "                     [--cors-origin <origin>] [--proxy-v2] [--cert-dir <dir>]\n" ++
                "                     [--mtls-dir <dir> | --mtls-provisioned-dir <dir>]\n" ++
                "                     [--config <sluice.json>] [--upstream <host:port>] [--acme-server <host:port>]\n" ++
                "                     [--acme-domain <host>] [--admin-token <token> | --admin-token-file <file>] [--h3-probe <port> <path>]\n" ++
                "                     [--otlp-endpoint http[s]://<host>[:port][/path]] [--otlp-timeout-ms <n>]\n" ++
                "  --cors-origin      one exact origin or *, printable ASCII without spaces, at most {d} bytes\n" ++
                "  --mtls-dir              generate a loopback test CA, server identity and client identity into <dir>\n" ++
                "  --mtls-provisioned-dir  read ca.pem (client CA), server.crt (leaf and issuers) and server.key from <dir>;\n" ++
                "                          nothing is generated or written there\n",
            .{cors_origin_bytes_max},
        );
        return;
    }

    if (!build_options.enable_tls) {
        std.debug.print("sluice-server requires -Dprofile=tls, h2, or full (AWS-LC TLS 1.3)\n", .{});
        return;
    }

    var token_storage: ?[]u8 = null;
    defer if (token_storage) |bytes| {
        std.crypto.secureZero(u8, bytes);
        init.gpa.free(bytes);
    };
    if (admin_token_path) |path| {
        if (admin_token != null) return error.ConflictingAdminCredentials;
        token_storage = try std.Io.Dir.cwd().readFileAlloc(io, path, init.gpa, .limited(http_wire.header_bytes_max));
        admin_token = std.mem.trimEnd(u8, token_storage.?, "\r\n");
        if (admin_token.?.len == 0) return error.EmptyAdminToken;
    }
    if (admin_token) |token| {
        if (!admin_policy.validToken(token)) return error.InvalidAdminToken;
    }

    if (h3_probe_port) |target_port| {
        const res = try http_wire.quic_h3.h3GetWithOptions(io, target_port, h3_probe_path, .{
            .verify_peer = false,
            .insecure_skip_verify = true,
        });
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
        if (cors_origin == null and global_proxy_config.cors_origin.len > 0) {
            const origin = global_proxy_config.cors_origin.slice();
            try checkConfiguredCorsOrigin(origin);
            cors_origin = origin;
        }
    }
    if (mtls_provisioned_dir != null) {
        if (mtls_dir != null) return error.ConflictingMtlsDirectories;
        if (cert_dir != null or acme_server != null) return error.ConflictingCertificateSources;
    }
    if (cli_upstream) |up_spec| {
        const hp = try http_server.proxy.parseHostPort(up_spec);
        try global_proxy_config.addRoute("*", "/", hp.host, hp.port, false);
    }

    if (routes_path) |path| {
        if (global_proxy_config.route_count != 0) return error.CompetingProxyTables;
        if (admin_token == null or admin_token.?.len == 0) return error.ManagedRoutesRequireAdminToken;
        const raw = try routes.readDocument(init.gpa, io, path);
        defer init.gpa.free(raw);
        var why: ?http_server.route_preview.Diagnostic = null;
        managed_routes = routes.Control.init(init.gpa, io, path, raw, &why) catch |err| {
            if (why) |v| std.debug.print("route {d}: {s}\n", .{ v.route_index, v.reason });
            return err;
        };
    }
    defer if (managed_routes) |*control| control.deinit();
    installRouteMeters();

    // The resolver helper re-executes this binary. On Linux `/proc/self/exe`
    // still names the running image after the file is replaced on disk.
    var self_exe_buf: [std.fs.max_path_bytes]u8 = undefined;
    const self_exe: []const u8 = if (builtin.os.tag == .linux)
        "/proc/self/exe"
    else if (otlp_endpoint != null)
        self_exe_buf[0..try std.process.executablePath(io, &self_exe_buf)]
    else
        "";
    const otlp_resolver_command = [_][]const u8{ self_exe, otlp_resolve_subcommand };
    // Declared before the listeners so its shutdown runs after every request path stops.
    var otlp_worker: ?std.Io.Future(void) = null;
    defer if (otlp_worker) |*worker| {
        const exporter = global_span_exporter.?;
        exporter.shutdown(io, worker);
        global_span_exporter = null;
        init.gpa.destroy(exporter);
    };
    if (otlp_endpoint) |text| {
        const endpoint = try telemetry.otlp_export.Endpoint.parse(text);
        const exporter = try init.gpa.create(SpanExporter);
        errdefer init.gpa.destroy(exporter);
        try exporter.configure(init.gpa, endpoint, .{
            .attempt_timeout_ms = otlp_timeout_ms,
            .shutdown_timeout_ms = otlp_timeout_ms,
            .resolver_command = &otlp_resolver_command,
            .resolver_environ = init.minimal.environ,
        });
        otlp_worker = try io.concurrent(SpanExporter.run, .{ exporter, io });
        global_span_exporter = exporter;
        std.debug.print("sluice-server exporting spans to {s} (OTLP/HTTP JSON)\n", .{text});
    }

    const handoff = QueuedProxyHandoff{ .io = io, .pump = &global_pump };
    if (origin_queue_prototype) {
        if (builtin.os.tag != .linux) return error.OriginQueuePrototypeRequiresLinux;
        if (managed_routes == null) return error.OriginQueuePrototypeRequiresManagedRoutes;
        const scheduler = try init.gpa.create(origin_queue.Scheduler);
        scheduler.* = .{};
        queued_origins = scheduler;
    }
    defer if (queued_origins) |scheduler| {
        scheduler.deinit(handoff);
        init.gpa.destroy(scheduler);
        queued_origins = null;
    };

    global_webrtc_session.local_port = stun_port;
    global_workers_configured = @intCast(workers);

    if (rate_limit_burst > 0) {
        global_rate_limiter = http_middleware.TokenBucketTable(64).init(rate_limit_burst, 1);
    }

    var ca_path_buf: [512]u8 = undefined;
    var cert_path_buf: [512]u8 = undefined;
    var key_path_buf: [512]u8 = undefined;
    var cacert_pem_path: ?[]const u8 = null;
    var cert_pem_path: ?[]const u8 = null;
    var key_pem_path: ?[]const u8 = null;
    var cert_status: []const u8 = "ephemeral";
    var provisioned_identity: ?pki.x509.MtlsServerIdentity = null;
    defer if (provisioned_identity) |*identity| identity.deinit();

    if (mtls_dir) |mdir| {
        var root_ca = try pki.x509.generateCa("Sluice Root CA", null, 1, 86400);
        defer root_ca.deinit();
        var inter_ca = try pki.x509.generateCa("Sluice Intermediate CA", &root_ca, 2, 43200);
        defer inter_ca.deinit();
        var srv_leaf = try pki.x509.issueLeaf(&inter_ca, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 100, 3600);
        defer srv_leaf.deinit();
        var cli_leaf = try pki.x509.issueLeaf(&inter_ca, "worker-1", "URI:spiffe://prod/worker-1", .client_auth, 200, 3600);
        defer cli_leaf.deinit();

        var dir = try openSecureKeyDir(io, mdir);
        defer dir.close(io);

        var buf1: [8192]u8 = @splat(0);
        var buf2: [8192]u8 = @splat(0);
        var chain_buf: [16384]u8 = @splat(0);
        defer std.crypto.secureZero(u8, &buf2);

        const ca_pem = try pki.x509.exportCertPem(root_ca.cert, &buf1);
        try acme.storage.writeFileAtomic(io, dir, "ca.pem", ca_pem);

        const inter_pem = try pki.x509.exportCertPem(inter_ca.cert, &buf2);
        const srv_cert_pem = try pki.x509.exportCertPem(srv_leaf.cert, &buf1);
        const srv_chain = try std.fmt.bufPrint(&chain_buf, "{s}{s}", .{ srv_cert_pem, inter_pem });
        try acme.storage.writeFileAtomic(io, dir, "server.crt", srv_chain);

        const cli_cert_pem = try pki.x509.exportCertPem(cli_leaf.cert, &buf1);
        const cli_chain = try std.fmt.bufPrint(&chain_buf, "{s}{s}", .{ cli_cert_pem, inter_pem });
        try acme.storage.writeFileAtomic(io, dir, "client.crt", cli_chain);

        const srv_key_pem = try pki.x509.exportKeyPem(srv_leaf.pkey, &buf2);
        try acme.storage.writeKeyFileAtomic(io, dir, "server.key", srv_key_pem);
        const cli_key_pem = try pki.x509.exportKeyPem(cli_leaf.pkey, &buf2);
        try acme.storage.writeKeyFileAtomic(io, dir, "client.key", cli_key_pem);

        cacert_pem_path = try std.fmt.bufPrint(&ca_path_buf, "{s}/ca.pem", .{mdir});
        cert_pem_path = try std.fmt.bufPrint(&cert_path_buf, "{s}/server.crt", .{mdir});
        key_pem_path = try std.fmt.bufPrint(&key_path_buf, "{s}/server.key", .{mdir});
        cert_status = "mtls-ca-chain";
    } else if (mtls_provisioned_dir) |pdir| {
        provisioned_identity = try loadProvisionedIdentity(io, pdir);
        cert_status = "mtls-provisioned";
    } else if (cert_dir) |cdir| {
        const reloaded = try ensureCertDirPemFiles(io, cdir);
        var dir = try openSecureKeyDir(io, cdir);
        defer dir.close(io);
        const resolved = try acme.storage.resolveActiveCertPaths(io, dir, cdir, &cert_path_buf, &key_path_buf);
        cert_pem_path = resolved.cert_path;
        key_pem_path = resolved.key_path;
        cert_status = if (reloaded) "reloaded-pem" else "generated+saved-pem";
    }

    const effective_max_body_bytes: u32 = @min(
        if (max_body_bytes == 0) 12_288 else max_body_bytes,
        @as(u32, @intCast(http_server.stream_pump.req_buf_bytes)),
    );
    const pump = &global_pump;
    try pump.initInPlace(io, .{
        .cacert_pem_path = cacert_pem_path,
        .cert_pem_path = cert_pem_path,
        .key_pem_path = key_pem_path,
        .idle_timeout_ns = @as(i64, io_timeout_ms) * 1_000_000,
        .max_body_bytes = effective_max_body_bytes,
        .enable_h2 = build_options.enable_h2,
    });
    defer pump.deinit();
    if (provisioned_identity) |*identity| {
        defer {
            identity.deinit();
            provisioned_identity = null;
        }
        global_provisioned = .{
            .generation = try pump.filter_ctx.reloadServerCredentials(identity.ctx),
            .leaf_sha256 = identity.leaf_sha256,
            .client_ca_sha256 = identity.client_ca_sha256,
        };
    }
    const require_client_cert = cacert_pem_path != null or mtls_provisioned_dir != null;
    if (proxy_v2) {
        pump.setProxyV2Mode(.required);
        // Trust loopback proxy peers (127.0.0.0/8) on the local listener by default.
        try pump.allowTrustedProxyIpv4(.{ 127, 0, 0, 1 }, 8);
    }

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

    var h3_slot: ?http_wire.quic_h3.H3ContextSlot = null;
    defer if (h3_slot) |slot| http_wire.quic_h3.deinitH3ServerContext(slot.current);
    var h3_udp: ?core_io.os_driver.UdpSocket = null;
    if (h3_max > 0 or inherited_fd == null) {
        h3_udp = core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = listener.bound_addr.port }) catch null;
    }
    defer if (h3_udp) |*u| u.close(io);

    var h3_task: ?std.Io.Future(void) = null;
    defer if (h3_task) |*task| task.cancel(io);
    if (h3_max > 0 and h3_udp != null) {
        if (comptime !build_options.enable_c_cores) return error.CryptoDisabled;
        h3_slot = .{ .current = try http_wire.quic_h3.initH3ServerContext() };
        try pki.x509.copyServerCredentials(pump.filter_ctx.ssl_ctx.?, h3_slot.?.current);
        h3_task = try io.concurrent(h3WorkerMain, .{H3Job{
            .io = io,
            .sock = &h3_udp.?,
            .tls_slot = &h3_slot.?,
            .auth = .{ .io = io, .token = admin_token, .require_client_cert = require_client_cert, .cors_origin = cors_origin },
            .h3_max = h3_max,
        }});
    }

    var stun_udp: ?core_io.os_driver.UdpSocket = null;
    var stun_task: ?std.Io.Future(void) = null;
    defer if (stun_udp) |*u| u.close(io);
    defer if (stun_task) |*task| task.cancel(io);
    if (stun_max > 0) {
        stun_udp = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = stun_port });
        global_webrtc_session.local_port = stun_udp.?.bound_addr.port;
        stun_task = try io.concurrent(stunWorkerMain, .{StunJob{
            .io = io,
            .sock = &stun_udp.?,
            .stun_max = stun_max,
        }});
    }

    var acme_cert_path_buf: [512]u8 = undefined;
    var acme_key_path_buf: [512]u8 = undefined;
    const effective_acme_dir = cert_dir orelse ".sluice-acme";

    var acme_thread: ?std.Thread = null;
    defer if (acme_thread) |t| t.join();
    if (acme_server) |aspec| {
        var check_dir = try openSecureKeyDir(io, effective_acme_dir);
        check_dir.close(io);
        const ahp = try http_server.proxy.parseHostPort(aspec);
        acme_thread = try std.Thread.spawn(.{}, runLiveAcmeIssuance, .{AcmeJob{
            .io = io,
            .acme_host = ahp.host,
            .acme_port = ahp.port,
            .domain = acme_domain,
            .cert_dir = effective_acme_dir,
        }});
    }

    const sock_mode: []const u8 = if (inherited_fd != null) "listen_fds" else "bind";
    std.debug.print(
        "sluice-server listening on https://127.0.0.1:{d} (pump=TlsPump, socket={s}, proxy_v2={any}, TCP h2+h1+ws+sse+whip+multipart, UDP h3_max={d} stun_max={d}@{d}, cert={s}, rate_limit={d})\n",
        .{ listener.bound_addr.port, sock_mode, proxy_v2, h3_max, stun_max, global_webrtc_session.local_port, cert_status, rate_limit_burst },
    );

    var app = AppServer{};
    const h3_reload: ?*http_wire.quic_h3.H3ContextSlot = if (h3_slot) |*slot| slot else null;
    var rotate_serial: c_long = 2;

    var drain_deadline_ns: ?i96 = null;
    var listener_invalid_draining = false;
    while (true) {
        const is_draining = global_draining.load(.acquire);
        const hit_max = (max_requests > 0 and global_requests_total.load(.acquire) >= max_requests);
        if (is_draining) app.beginDrain();

        if (is_draining or hit_max or listener_invalid_draining) {
            pump.stopAccepting();
            const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
            if (drain_deadline_ns == null) {
                const admitted = if (queued_origins) |scheduler| scheduler.latestDeadline(now_ns) else now_ns;
                drain_deadline_ns = admitted + 500 * std.time.ns_per_ms;
            }
            if (pump.activeCount() == 0 or now_ns >= drain_deadline_ns.?) {
                if (listener_invalid_draining and !is_draining and !hit_max) {
                    return error.AcceptFailed;
                }
                break;
            }
        }

        // Race-free live ACME PEM hot-swap on the pump's own thread.
        if (global_acme_reload_pending.swap(false, .acq_rel)) {
            if (openSecureKeyDir(io, effective_acme_dir)) |opened| {
                var adir = opened;
                defer adir.close(io);
                if (acme.storage.resolveActiveCertPaths(io, adir, effective_acme_dir, &acme_cert_path_buf, &acme_key_path_buf)) |paths| {
                    if (reloadListenerTls(io, pump, h3_reload, cacert_pem_path, paths.cert_path, paths.key_path, rotate_serial)) |gen| {
                        lockState();
                        global_acme_generation = @intCast(gen);
                        unlockState();
                    } else |_| {}
                } else |_| {}
            } else |_| {}
        }
        if (takeRequestedRotation()) |requested| {
            if (mtls_provisioned_dir) |pdir| {
                // Each rotation reads a fresh checked snapshot; a refused one keeps the
                // current certificate. Requests that arrive during the reload queue another.
                const installed = rotateProvisionedIdentity(io, pump, h3_reload, pdir);
                lockState();
                const state = &global_provisioned.?;
                if (installed) |next| {
                    state.generation = next.generation;
                    state.leaf_sha256 = next.leaf_sha256;
                    state.client_ca_sha256 = next.client_ca_sha256;
                } else |_| {}
                state.rotations_completed = requested;
                unlockState();
            } else if (mtls_dir == null and cert_dir != null) {
                const cdir = cert_dir.?;
                if (openSecureKeyDir(io, cdir)) |opened| {
                    var cdir_handle = opened;
                    defer cdir_handle.close(io);
                    if (acme.storage.resolveActiveCertPaths(io, cdir_handle, cdir, &cert_path_buf, &key_path_buf)) |paths| {
                        cert_pem_path = paths.cert_path;
                        key_pem_path = paths.key_path;
                        if (reloadListenerTls(io, pump, h3_reload, cacert_pem_path, paths.cert_path, paths.key_path, rotate_serial)) |gen| {
                            lockState();
                            global_acme_generation = @intCast(gen);
                            unlockState();
                        } else |_| {}
                    } else |_| {}
                } else |_| {}
            } else if (cert_pem_path != null and key_pem_path != null) {
                if (reloadListenerTls(io, pump, h3_reload, cacert_pem_path, cert_pem_path, key_pem_path, rotate_serial)) |gen| {
                    lockState();
                    global_acme_generation = @intCast(gen);
                    unlockState();
                } else |_| {}
            } else if (reloadListenerTls(io, pump, h3_reload, null, null, null, rotate_serial)) |gen| {
                rotate_serial += 1;
                lockState();
                global_acme_generation = @intCast(gen);
                unlockState();
            } else |_| {}
        }

        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
        const poll_ms: i32 = if (queued_origins != null and queued_origins.?.busy()) 2 else 20;
        pump.stepPoll(io, &listener, poll_ms, now_ns);
        global_inflight_conns.store(pump.activeCount(), .release);

        while (pump.pollEvent()) |ev| {
            switch (ev) {
                .http_request => |req_ev| {
                    if (max_requests == 0 or global_requests_total.load(.acquire) < max_requests) {
                        dispatchPumpRequest(io, pump, &app, req_ev, static_dir, cors_origin, admin_token, require_client_cert);
                    } else {
                        var observation = Observation.begin(io);
                        if (req_ev.stream_id > 0) {
                            const busy = http_server.Response{ .status = 503, .body = .{ .slice = "draining" } };
                            observation.respond(pump, req_ev, &busy) catch {};
                        } else {
                            pump.closeConn(req_ev.conn_id);
                        }
                        observation.finish(io);
                    }
                },
                .ws_frame => |ws_ev| {
                    pump.sendWsFrame(ws_ev.conn_id, ws_ev.opcode, ws_ev.slice()) catch {};
                },
                .closed => |closed| if (queued_origins) |scheduler| scheduler.cancel(closed.conn_id, handoff),
                else => {},
            }
        }
        if (queued_origins) |scheduler| scheduler.tick(@intCast(std.Io.Clock.awake.now(io).nanoseconds), managed_routes.?.tag, handoff);
        _ = pump.tick(now_ns);
        const now_draining = global_draining.load(.acquire);
        const now_hit_max = (max_requests > 0 and global_requests_total.load(.acquire) >= max_requests);
        if (!now_draining and !now_hit_max and !listener_invalid_draining and pump.isListenerInvalid()) {
            listener_invalid_draining = true;
            pump.stopAccepting();
            const fail_now_ns = std.Io.Clock.awake.now(io).nanoseconds;
            if (drain_deadline_ns == null) {
                const admitted = if (queued_origins) |scheduler| scheduler.latestDeadline(fail_now_ns) else fail_now_ns;
                drain_deadline_ns = admitted + 500 * std.time.ns_per_ms;
            }
        }
    }
}
