//! Shared runtime state, static response buffer pool, and request observation for sluice-server.

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const core_io = @import("core_io");
const tls = @import("tls");
const pki = @import("pki");
const acme = @import("acme");
const realtime = @import("realtime");
const webrtc = @import("webrtc");
const cluster = @import("cluster");
const http_wire = @import("http_wire");
const http_middleware = @import("http_middleware");
const http_server = @import("http_server");
const telemetry = @import("telemetry");

pub const routes = @import("route_control.zig");
pub const sni = @import("sni_control.zig");
pub const meters = @import("request_metrics.zig");
pub const admin_policy = @import("admin_policy.zig");
pub const origin_queue = @import("origin_queue.zig");

pub var queued_origins: ?*origin_queue.Scheduler = null;
pub const identity_source_options = [_][]const u8{"--mtls-provisioned-dir"};

pub var managed_routes: ?routes.Control = null;

pub const workers_max: u32 = 16;
pub const ServerPump = http_server.tls_pump.TlsPump(64, 128);
pub var global_pump: ServerPump = undefined;
pub const StaticBufSlot = struct {
    in_use: bool = false,
    data: [65536]u8 = undefined,
    start: usize = 0,
    len: usize = 0,
    off: usize = 0,

    pub fn nextFn(ctx: *anyopaque, out: []u8) anyerror!?u32 {
        const self: *StaticBufSlot = @ptrCast(@alignCast(ctx));
        if (self.off >= self.len) return null;
        const avail = self.len - self.off;
        const n = @min(avail, out.len);
        @memcpy(out[0..n], self.data[self.start + self.off .. self.start + self.off + n]);
        self.off += n;
        return @intCast(n);
    }

    pub fn releaseFn(ctx: *anyopaque) void {
        const self: *StaticBufSlot = @ptrCast(@alignCast(ctx));
        self.start = 0;
        self.len = 0;
        self.off = 0;
        self.in_use = false;
    }
};

pub var global_static_buf_pool: [16]StaticBufSlot = @splat(.{});

pub fn acquireStaticBufSlot() ?*StaticBufSlot {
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

pub fn isHopByHopHeader(name: []const u8) bool {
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

pub var global_ephemeral_rotate_pending: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);

pub var global_hist = telemetry.LatencyHistogram{};
pub var global_meters: meters.Registry = .{};
pub var global_spans = telemetry.SpanRing(64){};
pub const SpanExporter = telemetry.otlp_export.SpanExporter(1024, 64);
/// Private first argument that turns this executable into the exporter's
/// short-lived resolver helper: `__otlp-resolve HOST LIFETIME_MS`.
pub const otlp_resolve_subcommand = "__otlp-resolve";
// Set before listeners start and cleared after they stop; null keeps push disabled.
pub var global_span_exporter: ?*SpanExporter = null;
pub var global_rate_limiter: ?http_middleware.TokenBucketTable(64) = null;
pub var global_state_lock: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
pub var global_requests_total: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
pub var global_draining: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);
pub var global_admin_isolated: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);
pub var global_inflight_conns: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
pub var global_revocations = tls.RevocationList{};

pub var global_cluster_leases = cluster.AcmeLeaseCoordinator{};
pub var global_stek_ring = cluster.StekRing{};
pub var global_stek_epoch: u64 = 1;
pub var global_revocation_sync = cluster.RevocationSync{};
pub var global_whip_sessions: u32 = 0;
pub var global_webrtc_session = webrtc.WebRtcSession.init(0);
pub var global_workers_configured: u16 = 2;
pub var global_proxy_config: http_server.proxy.ProxyConfig = .{};
pub var global_proxy_forwarded: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);

/// Admin and the pump share status under global_state_lock. The worker
/// only borrows the separately synchronized HTTP-01 responder.
pub const Issuance = struct {
    phase: enum { disabled, queued, issuing, ready, failed } = .disabled,
    domain: []const u8 = "",
    responder: ?*acme.rfc8555.Http01Responder = null,
    generation: u64 = 0,
    leaf_sha256: [32]u8 = @splat(0),
    failure: ?anyerror = null,
    next_attempt_epoch: ?i64 = null,
    retry_seconds: u16 = retry_min,

    const retry_min = 60;
    const retry_max = 3600;

    pub fn schedule(self: *Issuance, cert: acme.activation.ValidatedCert, now: i64, source: enum { restored, installed }) void {
        const seed = std.mem.readInt(u64, cert.leaf_sha256[0..8], .big);
        const due = acme.nextRenewalEpoch(cert.not_before_epoch, cert.not_after_epoch, null, seed);
        self.failure = null;
        self.retry_seconds = retry_min;
        // A CA returning an already-due replacement must not cause a tight loop.
        const delay = std.math.clamp(@divTrunc(cert.not_after_epoch - now, 2), 1, retry_min);
        self.next_attempt_epoch = if (source == .installed and due <= now) now +| delay else due;
        self.phase = .ready;
    }

    pub fn failed(self: *Issuance, err: anyerror, now: i64) void {
        self.phase = .failed;
        self.failure = err;
        self.next_attempt_epoch = now +| self.retry_seconds;
        self.retry_seconds = @min(self.retry_seconds * 2, retry_max);
    }

    pub fn beginIfDue(self: *Issuance, now: i64) bool {
        switch (self.phase) {
            .disabled, .issuing => return false,
            .queued => {},
            .ready, .failed => if (now < self.next_attempt_epoch.?) return false,
        }
        self.phase = .issuing;
        self.failure = null;
        self.next_attempt_epoch = null;
        return true;
    }

    pub fn respond(self: *const Issuance, ctx: *const http_server.RequestContext) http_server.Response {
        const body = std.fmt.bufPrint(
            ctx.scratch,
            "{{\"domain\":\"{s}\",\"state\":\"{t}\",\"generation\":{d},\"active_cert\":\"sha256:{x}\",\"error\":\"{s}\",\"next_attempt_epoch\":{?d}}}",
            .{ self.domain, self.phase, self.generation, &self.leaf_sha256, if (self.failure) |err| @errorName(err) else "", self.next_attempt_epoch },
        ) catch return .{ .status = 500 };
        return .{ .status = 200, .content_type = "application/json", .body = .{ .slice = body } };
    }

    pub fn request(self: *Issuance) http_server.Response {
        switch (self.phase) {
            .disabled => return .{ .status = 501, .content_type = "application/json", .body = .{ .slice = "{\"error\":\"issuer not configured\"}" } },
            .queued, .issuing => return .{ .status = 409, .content_type = "application/json", .body = .{ .slice = "{\"error\":\"issuance in progress\"}" } },
            .ready, .failed => {
                self.phase = .queued;
                self.failure = null;
                self.next_attempt_epoch = null;
                return .{ .status = 202, .content_type = "application/json", .body = .{ .slice = "{\"queued\":true}" } };
            },
        }
    }
};
pub var global_issuance: Issuance = .{};

/// Identity installed from --mtls-provisioned-dir, guarded by global_state_lock.
pub const ProvisionedIdentity = struct {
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

    pub fn respond(self: ProvisionedIdentity, ctx: *const http_server.RequestContext, status: u16, queued: []const u8) http_server.Response {
        const body = std.fmt.bufPrint(
            ctx.scratch,
            "{{{s}\"source\":\"provisioned\",\"rotations_requested\":{d},\"rotations_completed\":{d},\"generation\":{d},\"active_cert\":\"sha256:{x}\",\"client_ca\":\"sha256:{x}\"}}",
            .{ queued, self.rotations_requested, self.rotations_completed, self.generation, &self.leaf_sha256, &self.client_ca_sha256 },
        ) catch return .{ .status = 500, .body = .{ .slice = "cluster buffer full" } };
        return .{ .status = status, .body = .{ .slice = body } };
    }
};
pub var global_provisioned: ?ProvisionedIdentity = null;

pub fn initGlobalDefaults() void {
    global_draining.store(false, .release);
    global_admin_isolated.store(false, .release);
    global_requests_total.store(0, .release);
    global_inflight_conns.store(0, .release);
    global_hist = .{};
    global_meters = .{};
    global_spans = .{};
    global_whip_sessions = 0;
    global_proxy_forwarded.store(0, .release);
    global_issuance = .{};
    global_ephemeral_rotate_pending.store(false, .release);
    managed_routes = null;
    global_rate_limiter = null;
    global_proxy_config = .{};
    global_provisioned = null;
    global_revocations = .{};
    global_revocation_sync = .{};
    global_stek_ring = .{};
    global_stek_ring.rotate(1, @splat(0xA1));
    global_stek_epoch = 1;
    global_cluster_leases = .{};
    _ = global_cluster_leases.tryAcquire(0x51C3_AC4E, 1, 1_700_000_000, 3600) catch false;
    global_webrtc_session = webrtc.WebRtcSession.init(0);
}

pub fn lockState() void {
    while (global_state_lock.cmpxchgWeak(0, 1, .acquire, .monotonic) != null) {
        std.atomic.spinLoopHint();
    }
}

pub fn unlockState() void {
    global_state_lock.store(0, .release);
}

/// Claims a queued reload and its request count together. A renewal enqueued
/// during installation stays pending for the next pass of the server loop.
pub fn takeRequestedRotation() ?u64 {
    if (!global_ephemeral_rotate_pending.load(.acquire)) return null;
    lockState();
    defer unlockState();
    if (!global_ephemeral_rotate_pending.swap(false, .acq_rel)) return null;
    return if (global_provisioned) |state| state.rotations_requested else 0;
}

/// Buffers for a verified client's CN and first URI SAN. A longer name does
/// not change the revocation check, which uses the full serial and issuer.
pub const peer_cn_bytes_max = 128;
pub const peer_san_bytes_max = 256;

/// Reports whether `peer` is in the revocation list. Admin handlers change the
/// list while holding `global_state_lock`, so call this without holding it.
pub fn isRevokedPeer(peer: *const tls.PeerCert) bool {
    lockState();
    defer unlockState();
    return global_revocations.isPeerRevoked(peer);
}

pub fn checkRateLimit(io: std.Io) bool {
    lockState();
    defer unlockState();
    if (global_rate_limiter) |*rl| {
        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
        return rl.allow(1, now_ns);
    }
    return true;
}

pub const Observation = struct {
    admission: meters.Admission,
    status: ?u16 = null,
    /// Null until the request line parses; the span is then named "HTTP".
    method: ?http_wire.Method = null,

    pub fn selected(ctx: *const http_server.RequestContext, local: meters.Local) void {
        const raw = ctx.app_ctx orelse return;
        const self: *Observation = @ptrCast(@alignCast(raw));
        self.admission.route = .{ .local = local };
    }

    pub fn enterApplication(self: *Observation, method: http_wire.Method, path: []const u8) void {
        // The generic server intercepts these probes before invoking route handlers.
        self.admission.route = .{ .local = if (method == .GET and std.mem.eql(u8, path, "/healthz")) .health else if (method == .GET and std.mem.eql(u8, path, "/readyz")) .ready else .unmatched };
    }

    pub fn begin(io: std.Io) Observation {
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

    pub fn finish(self: Observation, io: std.Io) void {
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

    pub fn respond(self: *Observation, pump: *ServerPump, ev: http_server.stream_pump.HttpRequestEvent, resp: *const http_server.Response) !void {
        self.status = try pump.respondStreamWithStatus(ev.conn_id, ev.stream_id, resp);
    }

    pub fn respondRaw(self: *Observation, pump: *ServerPump, ev: http_server.stream_pump.HttpRequestEvent, wire: []const u8, status: u16) !void {
        try pump.respondRaw(ev.conn_id, wire);
        self.status = status;
    }
};

pub fn installRouteMeters() void {
    var keys: [meters.max_routes]meters.Key = undefined;
    var len: usize = 0;
    if (managed_routes) |*control| {
        const table = control.active.table;
        for (table.exact_routes[0..table.exact_count]) |*route| {
            keys[len] = if (route.is_static)
                meters.Key.initStatic(route.host.slice(), route.path_prefix.slice(), route.static_dir.slice())
            else
                meters.Key.init(route.host.slice(), route.path_prefix.slice(), route.upstream_host.slice(), route.upstream_port);
            len += 1;
        }
        if (table.has_wildcard) {
            const route = &table.wildcard_route;
            keys[len] = if (route.is_static)
                meters.Key.initStatic(route.host.slice(), route.path_prefix.slice(), route.static_dir.slice())
            else
                meters.Key.init(route.host.slice(), route.path_prefix.slice(), route.upstream_host.slice(), route.upstream_port);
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

pub fn buildMetricsScrape() !*meters.Scrape {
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
