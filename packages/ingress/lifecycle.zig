//! Typed embedded lifecycle interface for paused candidate startup without an
//! admin listener.
//!
//! Invoked synchronously on the server's dispatch owner thread while the
//! adopted HTTPS listener is paused and before the event loop starts. Callers
//! receive a borrowed, bounded `Candidate` view for route validation,
//! publication, and readback, validated SNI installation, ordered revocation
//! replay, snapshot inspection, and generation-fenced activation through
//! `handover.Snapshot.activate`. No raw mutable server state is exposed, and
//! the callback is never invoked on the request hot path.
//!
//! Because this hook runs only at startup without an admin listener, activated
//! generations have no live revocation path; applications requiring immediate
//! in-place revocation should retain managed admin mode.

const std = @import("std");
const cluster = @import("cluster");
const http_server = @import("http_server");
const handover = @import("handover.zig");
const state = @import("server_state.zig");

pub const route_document_bytes_max: usize = http_server.route_preview.document_bytes_max;
pub const operation_id_bytes_max: usize = state.routes.operation_id_bytes_max;
pub const sni_chain_pem_bytes_max: usize = 16 * 1024;
pub const sni_key_pem_bytes_max: usize = 8 * 1024;
pub const sni_hosts_max: usize = http_server.tls_filter.sni_hosts_max;

pub const Preconditions = handover.Preconditions;
pub const RevocationDelta = cluster.RevocationDelta;

pub const ActivationError = error{
    InvalidActivation,
    AlreadyActive,
    PublicationIncomplete,
    StaleGeneration,
    Draining,
};

pub const RouteValidationError = error{
    ManagedRoutesNotEnabled,
    DocumentTooLarge,
    InvalidStagedDigest,
    CannotReadStagedTable,
    StagedContentChanged,
    InvalidRoute,
    OutOfMemory,
};

pub const RoutePublicationError = error{
    AlreadyActive,
    ManagedRoutesNotEnabled,
    DocumentTooLarge,
    InvalidStagedDigest,
    InvalidOperationId,
    OperationConflict,
    StaleGeneration,
    CannotReadStagedTable,
    StagedContentChanged,
    InvalidRoute,
    GenerationUnavailable,
    OutOfMemory,
};

pub const RevocationReplayError = error{
    AlreadyActive,
    InvalidSerial,
    RevocationListFull,
    VersionGap,
};

/// Input source for route validation or publication.
pub const RouteSource = state.routes.Source;

pub const RoutePublication = struct {
    /// Unquoted 32-byte lowercase hex route generation identifier.
    generation: [32]u8,
    route_count: u32,
};

pub const RouteReadback = struct {
    /// Unquoted 32-byte lowercase hex route generation identifier.
    generation: [32]u8,
    applied: bool,
    route_count: u32,
    /// Slice inside the caller-provided readback buffer.
    document: []const u8,
    last_operation: [operation_id_bytes_max]u8,
    last_operation_len: usize,

    pub fn operation(self: *const RouteReadback) []const u8 {
        return self.last_operation[0..self.last_operation_len];
    }
};

pub const SniInstallResult = struct {
    generation: u64,
    host_count: usize,
};

pub const RevocationReplayResult = struct {
    applied_version: u64,
    added: u32,
    revoked_count: u32,
};

/// Immutable point-in-time view of candidate readiness and generation fences.
pub const Status = struct {
    paused: bool,
    draining: bool,
    /// Unquoted 32-byte lowercase hex route generation identifier, or null when
    /// managed routes are not configured.
    routes_generation: ?[32]u8,
    routes_applied: bool,
    route_count: u32,
    sni_generation: u64,
    sni_host_count: usize,
    identity_sha256: ?[32]u8,
    revocation_version: u64,
    revoked_count: u32,

    /// Builds activation preconditions pinned to every inspected generation,
    /// identity digest, and revocation version in this status snapshot.
    /// Fails explicitly rather than leaving identity unchecked when unavailable.
    pub fn preconditions(self: Status, min_sni_hosts: usize) error{ MissingRoutesGeneration, MissingIdentityDigest }!Preconditions {
        const gen = self.routes_generation orelse return error.MissingRoutesGeneration;
        const identity = self.identity_sha256 orelse return error.MissingIdentityDigest;
        return .{
            .routes_generation = gen,
            .sni_generation = self.sni_generation,
            .min_sni_hosts = min_sni_hosts,
            .identity_sha256 = identity,
            .revocation_version = self.revocation_version,
        };
    }
};

/// Synchronous startup hook executed on the dispatch owner thread while the
/// server is paused and before it enters the event loop.
pub const StartupHook = struct {
    ctx: ?*anyopaque = null,
    runFn: *const fn (ctx: ?*anyopaque, candidate: *Candidate) anyerror!void,

    pub fn bind(comptime T: type, owner: *T, comptime callback: fn (*T, *Candidate) anyerror!void) StartupHook {
        return .{
            .ctx = owner,
            .runFn = struct {
                fn call(ctx: ?*anyopaque, candidate: *Candidate) anyerror!void {
                    return callback(@ptrCast(@alignCast(ctx.?)), candidate);
                }
            }.call,
        };
    }

    pub fn init(comptime callback: fn (*Candidate) anyerror!void) StartupHook {
        return .{
            .ctx = null,
            .runFn = struct {
                fn call(_: ?*anyopaque, candidate: *Candidate) anyerror!void {
                    return callback(candidate);
                }
            }.call,
        };
    }

    pub fn run(self: StartupHook, candidate: *Candidate) anyerror!void {
        return self.runFn(self.ctx, candidate);
    }
};

/// Borrowed, bounded startup view valid only for the synchronous duration of
/// `StartupHook.run`. Never stash or pass `*Candidate` to another thread.
pub const Candidate = struct {
    io: std.Io,
    control: *state.Control,
    traffic: *state.Traffic,
    routing: *state.Routing,
    pump: *state.ServerPump,
    stop_requested: ?*const std.atomic.Value(bool) = null,

    pub fn init(
        io: std.Io,
        control: *state.Control,
        traffic: *state.Traffic,
        routing: *state.Routing,
        pump: *state.ServerPump,
        stop_requested: ?*const std.atomic.Value(bool),
    ) Candidate {
        return .{
            .io = io,
            .control = control,
            .traffic = traffic,
            .routing = routing,
            .pump = pump,
            .stop_requested = stop_requested,
        };
    }

    /// Captures a point-in-time snapshot of route, SNI, identity, revocation,
    /// and lifecycle state.
    pub fn snapshot(self: *const Candidate) Status {
        const raw = handover.Snapshot.capture(self.routing, self.pump);
        self.control.lockState();
        const revocation_version = self.control.revocation_sync.applied_version;
        const revoked_count = self.control.revocations.count;
        self.control.unlockState();
        return .{
            .paused = self.control.isPaused(),
            .draining = self.isDraining(),
            .routes_generation = if (raw.tag) |tag| tag[1..33].* else null,
            .routes_applied = raw.routes_applied,
            .route_count = raw.route_count,
            .sni_generation = raw.sni_generation,
            .sni_host_count = raw.sni_host_count,
            .identity_sha256 = raw.identity_sha256,
            .revocation_version = revocation_version,
            .revoked_count = revoked_count,
        };
    }

    /// Reads the currently applied revocation sync version under the control lock.
    pub fn revocationVersion(self: *const Candidate) u64 {
        self.control.lockState();
        defer self.control.unlockState();
        return self.control.revocation_sync.applied_version;
    }

    /// Copies the currently active managed route table document and metadata
    /// into caller-owned storage via `route_control`.
    pub fn readRoutes(self: *Candidate, out: []u8) error{ ManagedRoutesNotEnabled, BufferTooSmall }!RouteReadback {
        const routes_control = if (self.routing.managed_routes) |*ctrl| ctrl else return error.ManagedRoutesNotEnabled;
        const raw = routes_control.activeDocument();
        if (raw.len > out.len) return error.BufferTooSmall;
        @memcpy(out[0..raw.len], raw);

        var readback = RouteReadback{
            .generation = routes_control.generation(),
            .applied = routes_control.operation_len != 0,
            .route_count = routes_control.routeCount(),
            .document = out[0..raw.len],
            .last_operation = @splat(0),
            .last_operation_len = routes_control.operation_len,
        };
        @memcpy(readback.last_operation[0..routes_control.operation_len], routes_control.operation());
        return readback;
    }

    /// Validates a candidate route table through `route_control` without
    /// modifying the active table or generation tag.
    pub fn validateRoutes(self: *Candidate, source: RouteSource) RouteValidationError!void {
        const routes_control = if (self.routing.managed_routes) |*ctrl| ctrl else return error.ManagedRoutesNotEnabled;
        try routes_control.validate(self.io, source, null);
    }

    /// Validates and atomically publishes a managed route table through
    /// `route_control`, updating per-route metrics on generation change.
    /// Retrying with the exact same `(expected_generation, operation_id, source)`
    /// is idempotent only for the latest publication (returning the confirmed
    /// publication); once a newer publication succeeds, retrying an earlier
    /// operation returns `error.StaleGeneration`.
    pub fn applyRoutes(
        self: *Candidate,
        expected_generation: [32]u8,
        operation_id: []const u8,
        source: RouteSource,
    ) RoutePublicationError!RoutePublication {
        if (!self.control.isPaused()) return error.AlreadyActive;
        const routes_control = if (self.routing.managed_routes) |*ctrl| ctrl else return error.ManagedRoutesNotEnabled;
        const result = try routes_control.apply(self.io, expected_generation, operation_id, source, null);
        if (result.changed) {
            self.routing.installRouteMeters(self.traffic);
        }
        return .{
            .generation = result.generation,
            .route_count = result.route_count,
        };
    }

    /// Validates and installs or replaces a per-host SNI certificate chain and
    /// private key through the TLS filter's validated PEM path. On any error,
    /// the SNI table and generation remain unchanged.
    pub fn installSniPem(
        self: *Candidate,
        hostname: []const u8,
        chain_pem: []const u8,
        key_pem: []const u8,
    ) !SniInstallResult {
        if (!self.control.isPaused()) return error.AlreadyActive;
        if (chain_pem.len == 0) return error.MissingCertificate;
        if (key_pem.len == 0) return error.MissingPrivateKey;
        if (chain_pem.len > sni_chain_pem_bytes_max or key_pem.len > sni_key_pem_bytes_max) {
            return error.PayloadTooLarge;
        }
        const now_epoch = std.Io.Clock.real.now(self.io).toSeconds();
        const generation = try self.pump.filter_ctx.setSniPem(hostname, chain_pem, key_pem, now_epoch);
        return .{
            .generation = generation,
            .host_count = self.pump.filter_ctx.sniHostCount(),
        };
    }

    /// Removes a per-host SNI certificate before activation.
    pub fn removeSniHost(self: *Candidate, hostname: []const u8) error{AlreadyActive}!bool {
        if (!self.control.isPaused()) return error.AlreadyActive;
        return self.pump.filter_ctx.removeSniHost(hostname);
    }

    /// Reports whether `hostname` has a registered SNI certificate.
    pub fn hasSniHost(self: *const Candidate, hostname: []const u8) bool {
        return self.pump.filter_ctx.hasSniHost(hostname);
    }

    /// Applies one ordered revocation delta under the control lock.
    pub fn applyRevocationDelta(
        self: *Candidate,
        delta: RevocationDelta,
    ) RevocationReplayError!RevocationReplayResult {
        return self.replayRevocations(&.{delta});
    }

    /// Atomically replays an ordered sequence of app-provided revocation deltas
    /// under the control lock. Already-applied versions are idempotent no-ops.
    /// On `VersionGap`, `InvalidSerial`, or `RevocationListFull`, neither the
    /// revocation list nor `applied_version` is modified.
    pub fn replayRevocations(
        self: *Candidate,
        deltas: []const RevocationDelta,
    ) RevocationReplayError!RevocationReplayResult {
        if (!self.control.isPaused()) return error.AlreadyActive;
        self.control.lockState();
        defer self.control.unlockState();
        if (deltas.len == 0) {
            return .{
                .applied_version = self.control.revocation_sync.applied_version,
                .added = 0,
                .revoked_count = self.control.revocations.count,
            };
        }
        if (deltas.len == 1) {
            const added = try self.control.revocation_sync.applyCheckedDelta(deltas[0], &self.control.revocations);
            return .{
                .applied_version = self.control.revocation_sync.applied_version,
                .added = added,
                .revoked_count = self.control.revocations.count,
            };
        }
        var staged_sync = self.control.revocation_sync;
        var staged_list = self.control.revocations;
        var total_added: u32 = 0;
        for (deltas) |delta| {
            total_added += try staged_sync.applyCheckedDelta(delta, &staged_list);
        }
        self.control.revocation_sync = staged_sync;
        self.control.revocations = staged_list;
        return .{
            .applied_version = self.control.revocation_sync.applied_version,
            .added = total_added,
            .revoked_count = self.control.revocations.count,
        };
    }

    /// Performs the single checked paused -> active transition via the shared
    /// `handover.Snapshot.activate` contract. Any precondition failure leaves
    /// the candidate paused.
    pub fn activate(self: *Candidate, expected: Preconditions) ActivationError!Status {
        _ = self.syncStopRequested();
        const raw = handover.Snapshot.capture(self.routing, self.pump);
        // Recheck stop_requested after identity digest capture and before transition.
        _ = self.syncStopRequested();
        try raw.activate(self.control, expected);
        if (self.syncStopRequested()) {
            self.control.lockState();
            self.control.setPaused(true);
            self.control.unlockState();
            return error.Draining;
        }
        return self.snapshot();
    }

    fn syncStopRequested(self: *const Candidate) bool {
        if (self.stop_requested) |stop| {
            if (stop.load(.acquire)) {
                self.control.draining.store(true, .release);
                return true;
            }
        }
        return false;
    }

    fn isDraining(self: *const Candidate) bool {
        if (self.stop_requested) |stop| {
            if (stop.load(.acquire)) return true;
        }
        return self.control.isDraining();
    }
};

test {
    _ = state.routes;
}

test "Candidate route operations propagate precise typed errors and preserve generation" {
    const t = std.testing;
    const io = t.io;
    const initial = "{\"routes\":[]}";
    const candidate_doc = "{\"routes\":[{\"host\":\"life.example\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":8091}]}";
    const staged_doc = "{\"routes\":[{\"host\":\"staged.example\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":8092}]}";

    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "routes.json", .data = staged_doc });
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const staged_path = path_buf[0..try tmp.dir.realPathFile(io, "routes.json", &path_buf)];

    var ctrl_state = state.Control{};
    ctrl_state.reset();
    ctrl_state.setPaused(true);
    const traffic = try t.allocator.create(state.Traffic);
    defer t.allocator.destroy(traffic);
    traffic.* = .{};
    var routing = state.Routing{};
    const pump = try t.allocator.create(state.ServerPump);
    defer t.allocator.destroy(pump);

    var cand = Candidate.init(io, &ctrl_state, traffic, &routing, pump, null);
    var read_buf: [256]u8 = undefined;
    const zero_gen: [32]u8 = @splat('0');

    // Without managed routes configured, all route operations return ManagedRoutesNotEnabled.
    try t.expectError(error.ManagedRoutesNotEnabled, cand.readRoutes(&read_buf));
    try t.expectError(error.ManagedRoutesNotEnabled, cand.validateRoutes(.{ .document = candidate_doc }));
    try t.expectError(error.ManagedRoutesNotEnabled, cand.applyRoutes(zero_gen, "op-1", .{ .document = candidate_doc }));

    var failing = t.FailingAllocator.init(t.allocator, .{});
    var why: ?http_server.route_preview.Diagnostic = null;
    routing.managed_routes = try state.routes.Control.init(failing.allocator(), io, staged_path, initial, &why);
    defer routing.managed_routes.?.deinit();

    var small_buf: [4]u8 = undefined;
    try t.expectError(error.BufferTooSmall, cand.readRoutes(&small_buf));
    const rb0 = try cand.readRoutes(&read_buf);
    try t.expectEqualStrings(initial, rb0.document);
    try t.expect(!rb0.applied);
    try t.expectEqual(@as(u32, 0), rb0.route_count);
    try t.expectEqualStrings("", rb0.operation());

    // DocumentTooLarge for oversized inline documents, and bounded staged-file rejection.
    const oversized = try t.allocator.alloc(u8, route_document_bytes_max + 1);
    defer t.allocator.free(oversized);
    @memset(oversized, ' ');
    try t.expectError(error.DocumentTooLarge, cand.validateRoutes(.{ .document = oversized }));
    try t.expectError(error.DocumentTooLarge, cand.applyRoutes(rb0.generation, "op-big", .{ .document = oversized }));

    var oversized_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(oversized, &oversized_digest, .{});
    try tmp.dir.writeFile(io, .{ .sub_path = "routes.json", .data = oversized });
    try t.expectError(error.CannotReadStagedTable, cand.validateRoutes(.{ .staged_file_sha256 = oversized_digest }));
    try t.expectError(error.CannotReadStagedTable, cand.applyRoutes(rb0.generation, "op-big-staged", .{ .staged_file_sha256 = oversized_digest }));
    try tmp.dir.writeFile(io, .{ .sub_path = "routes.json", .data = staged_doc });

    // InvalidRoute, InvalidOperationId, StaleGeneration, StagedContentChanged, CannotReadStagedTable.
    try t.expectError(error.InvalidRoute, cand.validateRoutes(.{ .document = "{}" }));
    try t.expectError(error.InvalidRoute, cand.applyRoutes(rb0.generation, "op-bad-doc", .{ .document = "{}" }));
    try t.expectError(error.InvalidOperationId, cand.applyRoutes(rb0.generation, "", .{ .document = candidate_doc }));
    try t.expectError(error.InvalidOperationId, cand.applyRoutes(rb0.generation, "bad/op", .{ .document = candidate_doc }));
    try t.expectError(error.StaleGeneration, cand.applyRoutes(zero_gen, "op-stale", .{ .document = candidate_doc }));

    var staged_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(staged_doc, &staged_digest, .{});
    var bad_digest = staged_digest;
    bad_digest[0] ^= 0xff;
    try t.expectError(error.StagedContentChanged, cand.validateRoutes(.{ .staged_file_sha256 = bad_digest }));
    try t.expectError(error.StagedContentChanged, cand.applyRoutes(rb0.generation, "op-bad-digest", .{ .staged_file_sha256 = bad_digest }));

    const saved_path = routing.managed_routes.?.startup_path;
    routing.managed_routes.?.startup_path = "/nonexistent-sluice-lifecycle-routes.json";
    try t.expectError(error.CannotReadStagedTable, cand.validateRoutes(.{ .staged_file_sha256 = staged_digest }));
    try t.expectError(error.CannotReadStagedTable, cand.applyRoutes(rb0.generation, "op-missing", .{ .staged_file_sha256 = staged_digest }));
    routing.managed_routes.?.startup_path = saved_path;

    // OutOfMemory and GenerationUnavailable preserve generation and active document.
    failing.fail_index = failing.alloc_index;
    try t.expectError(error.OutOfMemory, cand.validateRoutes(.{ .document = candidate_doc }));
    failing.fail_index = failing.alloc_index;
    try t.expectError(error.OutOfMemory, cand.applyRoutes(rb0.generation, "op-oom", .{ .document = candidate_doc }));
    failing.fail_index = std.math.maxInt(usize);

    var bad_vtable = io.vtable.*;
    bad_vtable.randomSecure = struct {
        fn fail(_: ?*anyopaque, _: []u8) std.Io.RandomSecureError!void {
            return error.EntropyUnavailable;
        }
    }.fail;
    cand.io = .{ .userdata = io.userdata, .vtable = &bad_vtable };
    try t.expectError(error.GenerationUnavailable, cand.applyRoutes(rb0.generation, "op-entropy", .{ .document = candidate_doc }));
    cand.io = io;

    const rb_unchanged = try cand.readRoutes(&read_buf);
    try t.expectEqual(rb0.generation, rb_unchanged.generation);
    try t.expectEqualStrings(initial, rb_unchanged.document);
    try t.expect(!rb_unchanged.applied);
    try t.expectEqual(@as(u32, 0), rb_unchanged.route_count);

    // Inline apply, idempotent replay, conflict, and staged apply + replay.
    const pub1 = try cand.applyRoutes(rb0.generation, "op-1", .{ .document = candidate_doc });
    try t.expect(!std.mem.eql(u8, &rb0.generation, &pub1.generation));
    try t.expectEqual(@as(u32, 1), pub1.route_count);
    const replay1 = try cand.applyRoutes(rb0.generation, "op-1", .{ .document = candidate_doc });
    try t.expectEqual(pub1.generation, replay1.generation);
    try t.expectError(error.OperationConflict, cand.applyRoutes(rb0.generation, "op-1", .{ .document = initial }));

    try cand.validateRoutes(.{ .staged_file_sha256 = staged_digest });
    const pub2 = try cand.applyRoutes(pub1.generation, "op-2", .{ .staged_file_sha256 = staged_digest });
    try t.expect(!std.mem.eql(u8, &pub1.generation, &pub2.generation));
    try tmp.dir.writeFile(io, .{ .sub_path = "routes.json", .data = initial });
    const replay2 = try cand.applyRoutes(pub1.generation, "op-2", .{ .staged_file_sha256 = staged_digest });
    try t.expectEqual(pub2.generation, replay2.generation);
    // Replay applies only to the latest publication; earlier operations fail with StaleGeneration.
    try t.expectError(error.StaleGeneration, cand.applyRoutes(rb0.generation, "op-1", .{ .document = candidate_doc }));

    const rb2 = try cand.readRoutes(&read_buf);
    try t.expectEqual(pub2.generation, rb2.generation);
    try t.expectEqualStrings(staged_doc, rb2.document);
    try t.expect(rb2.applied);
    try t.expectEqualStrings("op-2", rb2.operation());

    // Once active, applyRoutes fails closed with AlreadyActive without touching generation.
    ctrl_state.setPaused(false);
    try t.expectError(error.AlreadyActive, cand.applyRoutes(pub2.generation, "op-late", .{ .document = candidate_doc }));
    try t.expectEqual(pub2.generation, (try cand.readRoutes(&read_buf)).generation);
}

test "Candidate.activate rechecks stop_requested across digest capture and drain races" {
    const build_options = @import("build_options");
    if (comptime !build_options.enable_tls) return;
    const pki = @import("pki");
    const t = std.testing;
    const io = t.io;

    var ctrl_state = state.Control{};
    ctrl_state.reset();
    ctrl_state.setPaused(true);
    const traffic = try t.allocator.create(state.Traffic);
    defer t.allocator.destroy(traffic);
    traffic.* = .{};
    var routing = state.Routing{};
    var why: ?http_server.route_preview.Diagnostic = null;
    const initial = "{\"routes\":[]}";
    const active_doc = "{\"routes\":[{\"host\":\"stop.example\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":8093}]}";
    routing.managed_routes = try state.routes.Control.init(t.allocator, io, "", initial, &why);
    defer routing.managed_routes.?.deinit();

    const pump = try t.allocator.create(state.ServerPump);
    defer t.allocator.destroy(pump);
    try pump.initInPlace(io, .{ .unknown_sni = .reject_uncovered });
    defer pump.deinit();

    var stop = std.atomic.Value(bool).init(false);
    var cand = Candidate.init(io, &ctrl_state, traffic, &routing, pump, &stop);

    const gen0 = cand.snapshot().routes_generation.?;
    _ = try cand.applyRoutes(gen0, "op-activate", .{ .document = active_doc });

    var leaf = try pki.x509.issueLeaf(null, "stop.example", "DNS:stop.example", .server_auth, 701, 3600);
    defer leaf.deinit();
    var cert_buf: [4096]u8 = undefined;
    var key_buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &key_buf);
    const cert_pem = try pki.x509.exportCertPem(leaf.cert, &cert_buf);
    const key_pem = try pki.x509.exportKeyPem(leaf.pkey, &key_buf);
    _ = try cand.installSniPem("stop.example", cert_pem, key_pem);

    const expected = try cand.snapshot().preconditions(1);

    // Precondition error precedence (StaleGeneration) holds even when stop_requested is set.
    var stale = expected;
    stale.sni_generation +%= 1;
    stop.store(true, .release);
    try t.expectError(error.StaleGeneration, cand.activate(stale));
    try t.expect(ctrl_state.isPaused());
    try t.expectError(error.Draining, cand.activate(expected));
    try t.expect(ctrl_state.isPaused());
    try t.expect(ctrl_state.isDraining());

    // Racing stop_requested against activate (including digest capture) never leaves
    // paused=false on Draining and always mirrors stop into control.draining.
    for (0..32) |_| {
        ctrl_state.setPaused(true);
        ctrl_state.draining.store(false, .release);
        stop.store(false, .release);
        var start = std.atomic.Value(bool).init(false);

        const StopWorker = struct {
            fn run(go: *const std.atomic.Value(bool), flag: *std.atomic.Value(bool)) void {
                while (!go.load(.acquire)) std.atomic.spinLoopHint();
                flag.store(true, .release);
            }
        };

        var thr = try std.Thread.spawn(.{}, StopWorker.run, .{ &start, &stop });
        start.store(true, .release);
        const res = cand.activate(expected);
        thr.join();
        if (res) |status| {
            try t.expect(!status.paused);
            try t.expect(!ctrl_state.isPaused());
        } else |err| {
            try t.expectEqual(error.Draining, err);
            try t.expect(ctrl_state.isPaused());
            try t.expect(ctrl_state.isDraining());
        }
    }
}
