//! Per-server control and route state. Only the compatibility entry points use
//! the default owners. The pump and its callbacks borrow them until shutdown.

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

pub const routes = @import("route_control.zig");
pub const sni = @import("sni_control.zig");
pub const meters = @import("request_metrics.zig");
pub const admin_policy = @import("admin_policy.zig");
pub const origin_queue = @import("origin_queue.zig");

const request_telemetry = @import("request_telemetry.zig");
pub const Traffic = request_telemetry.Traffic;
pub const SpanExporter = request_telemetry.SpanExporter;
pub const Responses = @import("response_pool.zig").ResponsePool(struct {}, 16);
pub const StaticBufSlot = Responses.Slot;
const ingress_clients = if (@hasDecl(build_options, "ingress_clients")) build_options.ingress_clients else 64;
pub const ServerPump = http_server.tls_pump.TlsPump(ingress_clients, 2 * ingress_clients);
pub const workers_max: u32 = 16;
pub const identity_source_options = [_][]const u8{"--mtls-provisioned-dir"};
/// Private first argument that turns this executable into the exporter's
/// short-lived resolver helper: `__otlp-resolve HOST LIFETIME_MS`.
pub const otlp_resolve_subcommand = "__otlp-resolve";

pub var default_control: Control = .{};
pub var default_traffic: Traffic = .{};
pub var default_routing: Routing = .{};
pub var default_responses: Responses = .{};

/// Standalone helpers and tests use the same initialization as the default run.
pub fn initGlobalDefaults() void {
    default_control.reset();
    default_routing = .{};
    default_traffic.reset();
}

pub const Routing = struct {
    proxy_config: http_server.proxy.ProxyConfig = .{},
    managed_routes: ?routes.Control = null,
    queued_origins: ?*origin_queue.Scheduler = null,
    // One pending upgrade per pump slot. Route publication may replace the
    // matched route while the origin is still sending its response.
    upgrades: [ServerPump.max_conns_count]Upgrade = undefined,

    pub const Upgrade = struct {
        observation: Observation,
        io: std.Io,

        pub fn finish(ctx: *anyopaque, status: ?u16, forwarded: bool) void {
            const self: *Upgrade = @ptrCast(@alignCast(ctx));
            if (forwarded) _ = self.observation.traffic.proxy_forwarded.fetchAdd(1, .monotonic);
            self.observation.status = status;
            self.observation.finish(self.io);
        }
    };

    pub fn installRouteMeters(self: *Routing, traffic: *Traffic) void {
        var keys: [meters.max_routes]meters.Key = undefined;
        var len: usize = 0;
        if (self.managed_routes) |*control| {
            const table = control.active.table;
            for (table.exact_routes[0..table.exact_count]) |*route| {
                keys[len] = meters.Key.initManaged(route);
                len += 1;
            }
            if (table.has_wildcard) {
                keys[len] = meters.Key.initManaged(&table.wildcard_route);
                len += 1;
            }
        } else {
            for (self.proxy_config.routes[0..self.proxy_config.route_count]) |*route| {
                keys[len] = meters.Key.init(route.host.slice(), route.path_prefix.slice(), route.upstream_host.slice(), route.upstream_port);
                len += 1;
            }
        }
        traffic.install(keys[0..len]);
    }
};

pub const Lifecycle = struct {
    const Phase = enum(u8) { idle, running, draining };
    phase: std.atomic.Value(Phase) = .init(.idle),

    pub fn enter(self: *Lifecycle) error{AlreadyRunning}!void {
        if (self.phase.cmpxchgStrong(.idle, .running, .acq_rel, .acquire) != null) return error.AlreadyRunning;
    }

    pub fn requestDrain(self: *Lifecycle) void {
        _ = self.phase.cmpxchgStrong(.running, .draining, .acq_rel, .acquire);
    }

    pub fn leave(self: *Lifecycle) void {
        self.phase.store(.idle, .release);
    }

    pub fn isDraining(self: *const Lifecycle) bool {
        return self.phase.load(.acquire) == .draining;
    }
};

/// Shared between the event loop and the server's companion workers.
/// Shutdown joins the workers before this storage can be initialized again.
pub const Control = struct {
    lifecycle: Lifecycle = .{},
    ephemeral_rotate_pending: std.atomic.Value(bool) = .init(false),
    rate_limiter: ?http_middleware.TokenBucketTable(64) = null,
    state_lock: std.atomic.Value(u32) = .init(0),
    draining: std.atomic.Value(bool) = .init(false),
    paused: std.atomic.Value(bool) = .init(false),
    renewals_stopped: std.atomic.Value(bool) = .init(false),
    admin_isolated: std.atomic.Value(bool) = .init(false),
    revocations: tls.RevocationList = .{},
    cluster_leases: cluster.AcmeLeaseCoordinator = .{},
    stek_ring: cluster.StekRing = .{},
    stek_epoch: u64 = 1,
    revocation_sync: cluster.RevocationSync = .{},
    whip_sessions: u32 = 0,
    turn_fixture_key: [32]u8 = @splat(0),
    turn_fixture_ready: bool = false,
    webrtc_session: webrtc.WebRtcSession = webrtc.WebRtcSession.init(0),
    workers_configured: u16 = 2,
    issuance: Issuance = .{},
    provisioned: ?ProvisionedIdentity = null,

    pub fn startTurnFixture(self: *Control, io: std.Io) !void {
        var key: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &key);
        try io.randomSecure(&key);
        self.lockState();
        defer self.unlockState();
        self.turn_fixture_key = key;
        self.turn_fixture_ready = true;
    }

    pub fn stopTurnFixture(self: *Control) void {
        self.lockState();
        defer self.unlockState();
        self.clearTurnFixture();
    }

    fn clearTurnFixture(self: *Control) void {
        std.crypto.secureZero(u8, &self.turn_fixture_key);
        self.turn_fixture_ready = false;
    }

    /// The default adapter also serves standalone handlers. Never overwrite
    /// a held lock, or the lifecycle that a concurrent drain just signaled.
    pub fn reset(self: *Control) void {
        self.lockState();
        defer self.unlockState();
        self.ephemeral_rotate_pending.store(false, .release);
        self.rate_limiter = null;
        self.draining.store(false, .release);
        self.setPaused(false);
        self.renewals_stopped.store(false, .release);
        self.admin_isolated.store(false, .release);
        self.revocations = .{};
        self.cluster_leases = .{};
        self.stek_ring = .{};
        self.stek_epoch = 1;
        self.revocation_sync = .{};
        self.whip_sessions = 0;
        self.webrtc_session = webrtc.WebRtcSession.init(0);
        self.clearTurnFixture();
        self.workers_configured = 2;
        self.issuance = .{};
        self.provisioned = null;
        self.stek_ring.rotate(1, @splat(0xA1));
        _ = self.cluster_leases.tryAcquire(0x51C3_AC4E, 1, 1_700_000_000, 3600) catch false;
    }

    /// Admin requests set the local flag. A cross-thread drain can arrive
    /// during startup or mid-poll, so every admission also checks the guard.
    pub fn isDraining(self: *const Control) bool {
        return self.draining.load(.acquire) or self.lifecycle.isDraining();
    }

    pub fn isPaused(self: *const Control) bool {
        return self.paused.load(.acquire);
    }

    /// Only the owning dispatcher changes this gate, after initialization
    /// or after validating both publications in the same dispatcher turn.
    pub fn setPaused(self: *Control, paused: bool) void {
        self.paused.store(paused, .release);
    }

    pub fn lockState(self: *Control) void {
        while (self.state_lock.cmpxchgWeak(0, 1, .acquire, .monotonic) != null) {
            std.atomic.spinLoopHint();
        }
    }

    pub fn unlockState(self: *Control) void {
        self.state_lock.store(0, .release);
    }

    /// Claims a queued reload and its request count together. A renewal enqueued
    /// during installation stays pending for the next pass of the server loop.
    pub fn takeRequestedRotation(self: *Control) ?u64 {
        if (!self.ephemeral_rotate_pending.load(.acquire)) return null;
        self.lockState();
        defer self.unlockState();
        if (!self.ephemeral_rotate_pending.swap(false, .acq_rel)) return null;
        return if (self.provisioned) |state| state.rotations_requested else 0;
    }

    /// Reports whether `peer` is in the revocation list. Admin handlers change the
    /// list while holding `self.state_lock`, so call this without holding it.
    pub fn isRevokedPeer(self: *Control, peer: *const tls.PeerCert) bool {
        self.lockState();
        defer self.unlockState();
        return self.revocations.isPeerRevoked(peer);
    }

    pub fn checkRateLimit(self: *Control, io: std.Io) bool {
        self.lockState();
        defer self.unlockState();
        if (self.rate_limiter) |*rl| {
            const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
            return rl.allow(1, now_ns);
        }
        return true;
    }
};

/// Buffers for a verified client's CN and first URI SAN. A longer name does
/// not change the revocation check, which uses the full serial and issuer.
pub const peer_cn_bytes_max = 128;
pub const peer_san_bytes_max = 256;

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

/// Admin and the pump share status under the control lock. The worker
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

/// Identity installed from --mtls-provisioned-dir, guarded by the control lock.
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

pub const Observation = struct {
    traffic: *Traffic = &default_traffic,
    control: *Control = &default_control,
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
        return start(io, &default_traffic, &default_control);
    }

    pub fn start(io: std.Io, traffic: *Traffic, control: *Control) Observation {
        return .{ .traffic = traffic, .control = control, .admission = traffic.admit(io) };
    }

    pub fn finish(self: Observation, io: std.Io) void {
        self.traffic.finish(io, self.admission, self.method, self.status);
    }

    /// Counts a refused response by reason before returning the error, so a
    /// caller with nothing left to send may discard it.
    pub fn respond(self: *Observation, pump: *ServerPump, ev: http_server.stream_pump.HttpRequestEvent, resp: *const http_server.Response) !void {
        self.status = pump.respondStreamWithStatus(ev.conn_id, ev.stream_id, resp) catch |err| {
            self.traffic.responseFailed(self.admission.run_epoch, err);
            return err;
        };
    }

    /// Failed HTTP/2 submission clears a stream it already adopted. All
    /// earlier rejections leave ownership with the caller.
    pub fn respondOwned(self: *Observation, pump: *ServerPump, ev: http_server.stream_pump.HttpRequestEvent, resp: *const http_server.Response) void {
        self.respond(pump, ev, resp) catch |err| releaseRejected(resp, err);
    }

    fn releaseRejected(resp: *const http_server.Response, err: anyerror) void {
        if (err == error.H2SubmitFailed or resp.body != .stream) return;
        if (resp.body.stream.releaseFn) |release| release(resp.body.stream.ctx);
    }

    pub fn respondRaw(self: *Observation, pump: *ServerPump, ev: http_server.stream_pump.HttpRequestEvent, wire: []const u8, status: u16) !void {
        pump.respondRaw(ev.conn_id, wire) catch |err| {
            self.traffic.responseFailed(self.admission.run_epoch, err);
            return err;
        };
        self.status = status;
    }
};

/// An empty connection table is all a connection lookup reads; full setup needs TLS.
pub fn testEmptyConnectionTable(pump: *ServerPump) void {
    comptime std.debug.assert(@import("builtin").is_test);
    @memset(&pump.slot_hint, 0);
    for (&pump.slots) |*conn| conn.active = false;
}

test "failed submission cannot release a reissued slot" {
    var pool: @import("response_pool.zig").ResponsePool(struct {}, 1) = .{};
    const slot = pool.acquire().?;
    const Slot = @TypeOf(slot.*);
    const response: http_server.Response = .{ .status = 200, .body = .{ .stream = .{
        .ctx = slot,
        .nextFn = Slot.nextFn,
        .releaseFn = Slot.releaseFn,
    } } };
    Slot.releaseFn(slot);
    const next = pool.acquire().?;
    Observation.releaseRejected(&response, error.H2SubmitFailed);
    try std.testing.expectEqual(1, pool.inUse());
    try std.testing.expect(next == slot);
    Observation.releaseRejected(&response, error.UnknownConn);
    try std.testing.expectEqual(0, pool.inUse());
}
