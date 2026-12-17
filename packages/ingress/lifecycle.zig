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

const std = @import("std");
const cluster = @import("cluster");
const http_server = @import("http_server");
const handover = @import("handover.zig");
const state = @import("server_state.zig");

pub const route_document_bytes_max: usize = http_server.route_preview.document_bytes_max;
pub const operation_id_bytes_max: usize = 64;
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
pub const RouteSource = union(enum) {
    /// Inline JSON route table document.
    document: []const u8,
    /// Expected SHA-256 digest of the configured startup routes file
    /// (`Config.routes_path`), verified atomically before compilation.
    staged_file_sha256: [32]u8,
};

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
        var scratch: [256]u8 = undefined;
        const reply = routes_control.handle(self.io, "GET", "/admin/routes", "", .{
            .file_digest = null,
            .base = null,
            .operation_id = null,
        }, &scratch);
        std.debug.assert(reply.status == 200);
        if (reply.body.len > out.len) return error.BufferTooSmall;
        @memcpy(out[0..reply.body.len], reply.body);

        var readback = RouteReadback{
            .generation = routes_control.tag[1..33].*,
            .applied = routes_control.operation_len != 0,
            .route_count = activeRouteCount(routes_control),
            .document = out[0..reply.body.len],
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
        var digest_hex: [64]u8 = undefined;
        const body, const file_digest = prepareRouteSource(source, &digest_hex) catch |err| return err;
        var scratch: [256]u8 = undefined;
        const reply = routes_control.handle(self.io, "POST", "/admin/routes/validate", body, .{
            .file_digest = file_digest,
            .base = null,
            .operation_id = null,
        }, &scratch);
        if (reply.status == 200) return;
        return mapRouteValidationError(reply);
    }

    /// Validates and atomically publishes a managed route table through
    /// `route_control`, updating per-route metrics on generation change.
    /// Retrying with the exact same `(expected_generation, operation_id, source)`
    /// is idempotent and returns the confirmed publication.
    pub fn applyRoutes(
        self: *Candidate,
        expected_generation: [32]u8,
        operation_id: []const u8,
        source: RouteSource,
    ) RoutePublicationError!RoutePublication {
        if (!self.control.isPaused()) return error.AlreadyActive;
        const routes_control = if (self.routing.managed_routes) |*ctrl| ctrl else return error.ManagedRoutesNotEnabled;
        var digest_hex: [64]u8 = undefined;
        const body, const file_digest = prepareRouteSource(source, &digest_hex) catch |err| return err;
        var base_tag: [34]u8 = undefined;
        base_tag[0] = '"';
        base_tag[1..33].* = expected_generation;
        base_tag[33] = '"';

        const prior_tag = routes_control.tag;
        var scratch: [256]u8 = undefined;
        const reply = routes_control.handle(self.io, "POST", "/admin/routes/apply", body, .{
            .file_digest = file_digest,
            .base = &base_tag,
            .operation_id = operation_id,
        }, &scratch);
        if (reply.status != 200) return mapRoutePublicationError(reply);
        if (!std.mem.eql(u8, &prior_tag, &routes_control.tag)) {
            self.routing.installRouteMeters(self.traffic);
        }
        return .{
            .generation = routes_control.tag[1..33].*,
            .route_count = activeRouteCount(routes_control),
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
        if (self.stop_requested) |stop| {
            if (stop.load(.acquire)) self.control.draining.store(true, .release);
        }
        const raw = handover.Snapshot.capture(self.routing, self.pump);
        try raw.activate(self.control, expected);
        return self.snapshot();
    }

    fn isDraining(self: *const Candidate) bool {
        if (self.stop_requested) |stop| {
            if (stop.load(.acquire)) return true;
        }
        return self.control.isDraining();
    }
};

fn activeRouteCount(routes_control: *const state.routes.Control) u32 {
    const active = routes_control.active.table;
    return active.exact_count + @as(u32, @intFromBool(active.has_wildcard));
}

fn prepareRouteSource(
    source: RouteSource,
    digest_hex: *[64]u8,
) error{DocumentTooLarge}!struct { []const u8, ?[]const u8 } {
    return switch (source) {
        .document => |doc| blk: {
            if (doc.len > route_document_bytes_max) return error.DocumentTooLarge;
            break :blk .{ doc, null };
        },
        .staged_file_sha256 => |digest| blk: {
            digest_hex.* = std.fmt.bytesToHex(digest, .lower);
            break :blk .{ "", digest_hex[0..] };
        },
    };
}

fn mapRouteValidationError(reply: state.routes.Reply) RouteValidationError {
    return switch (reply.status) {
        400 => blk: {
            if (std.mem.eql(u8, reply.body, "{\"error\":\"invalid_staged_digest\"}")) break :blk error.InvalidStagedDigest;
            if (std.mem.eql(u8, reply.body, "{\"error\":\"cannot_read_staged_table\"}")) break :blk error.CannotReadStagedTable;
            if (std.mem.eql(u8, reply.body, "{\"error\":\"DocumentTooLarge\"}")) break :blk error.DocumentTooLarge;
            break :blk error.InvalidRoute;
        },
        409 => error.StagedContentChanged,
        503 => error.OutOfMemory,
        else => error.InvalidRoute,
    };
}

fn mapRoutePublicationError(reply: state.routes.Reply) RoutePublicationError {
    return switch (reply.status) {
        400 => blk: {
            if (std.mem.eql(u8, reply.body, "{\"error\":\"invalid_staged_digest\"}")) break :blk error.InvalidStagedDigest;
            if (std.mem.eql(u8, reply.body, "{\"error\":\"invalid_idempotency_key\"}")) break :blk error.InvalidOperationId;
            if (std.mem.eql(u8, reply.body, "{\"error\":\"cannot_read_staged_table\"}")) break :blk error.CannotReadStagedTable;
            if (std.mem.eql(u8, reply.body, "{\"error\":\"DocumentTooLarge\"}")) break :blk error.DocumentTooLarge;
            break :blk error.InvalidRoute;
        },
        409 => if (std.mem.eql(u8, reply.body, "{\"error\":\"staged_content_changed\"}"))
            error.StagedContentChanged
        else
            error.OperationConflict,
        412, 428 => error.StaleGeneration,
        503 => if (std.mem.eql(u8, reply.body, "{\"error\":\"generation_unavailable\"}"))
            error.GenerationUnavailable
        else
            error.OutOfMemory,
        else => error.InvalidRoute,
    };
}
