const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const core_io = @import("core_io");
const pki = @import("pki");
const acme = @import("acme");
const client = @import("client");
const http_server = @import("http_server");
const ingress = @import("root.zig");
const lifecycle = ingress.lifecycle;
const handover = @import("handover.zig");
const state = @import("server_state.zig");
const testing = std.testing;

const TestCert = struct {
    cert_buf: [4096]u8 = undefined,
    key_buf: [4096]u8 = undefined,
    cert_len: usize = 0,
    key_len: usize = 0,
    leaf_sha256: [32]u8 = @splat(0),

    fn issue(io: std.Io, ca: *pki.x509.KeyCertPair, cn: [*:0]const u8, san: [*:0]const u8, serial: c_long) !TestCert {
        var leaf = try pki.x509.issueLeaf(ca, cn, san, .server_auth, serial, 3600);
        defer leaf.deinit();
        var out = TestCert{};
        const cert_pem = try pki.x509.exportCertPem(leaf.cert, &out.cert_buf);
        const key_pem = try pki.x509.exportKeyPem(leaf.pkey, &out.key_buf);
        out.cert_len = cert_pem.len;
        out.key_len = key_pem.len;
        const now_epoch = std.Io.Clock.real.now(io).toSeconds();
        var id = try pki.x509.initServerIdentity(cert_pem, key_pem, now_epoch);
        defer id.deinit();
        out.leaf_sha256 = id.leaf_sha256;
        return out;
    }

    fn certPem(self: *const TestCert) []const u8 {
        return self.cert_buf[0..self.cert_len];
    }

    fn keyPem(self: *const TestCert) []const u8 {
        return self.key_buf[0..self.key_len];
    }

    fn deinit(self: *TestCert) void {
        std.crypto.secureZero(u8, &self.key_buf);
    }
};

fn bindDetachedLoopbackTcpFd(io: std.Io) !struct { fd: i32, port: u16 } {
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 32);
    defer listener.close(io);
    const port = listener.bound_addr.port;
    const dup_fd = try core_io.listen_fds.dupFdPosix(@intCast(listener.handle()));
    return .{ .fd = dup_fd, .port = port };
}

fn waitUntilPortOrDone(
    io: std.Io,
    port: *const std.atomic.Value(u16),
    done: *const std.atomic.Value(bool),
) !void {
    for (0..400) |_| {
        if (port.load(.acquire) != 0 or done.load(.acquire)) return;
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    return error.ServerStartTimeout;
}

fn waitUntilDone(io: std.Io, done: *const std.atomic.Value(bool)) !void {
    for (0..400) |_| {
        if (done.load(.acquire)) return;
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    return error.ServerDrainTimeout;
}

fn setFileMode(io: std.Io, parent: std.Io.Dir, sub_path: []const u8, mode: std.posix.mode_t) !void {
    var file = try parent.openFile(io, sub_path, .{});
    defer file.close(io);
    try file.setPermissions(io, .fromMode(mode));
}

test "embedded lifecycle exports shared preconditions and typed StartupHook adapters" {
    comptime {
        std.debug.assert(lifecycle.Preconditions == handover.Preconditions);
        std.debug.assert(@hasDecl(ingress, "lifecycle"));
        std.debug.assert(!@hasDecl(ingress, "handover"));
        std.debug.assert(!@hasDecl(lifecycle.Status, "activate"));
    }

    const State = struct {
        called: bool = false,
        fn onStart(self: *@This(), _: *lifecycle.Candidate) anyerror!void {
            self.called = true;
        }
    };
    const Stateless = struct {
        fn onStart(_: *lifecycle.Candidate) anyerror!void {}
    };

    var app = State{};
    const bound = lifecycle.StartupHook.bind(State, &app, State.onStart);
    const plain = lifecycle.StartupHook.init(Stateless.onStart);
    try testing.expect(bound.ctx != null);
    try testing.expect(plain.ctx == null);

    // Status.preconditions fails explicitly when routes generation or identity digest is absent.
    const no_routes = lifecycle.Status{
        .paused = true,
        .draining = false,
        .routes_generation = null,
        .routes_applied = false,
        .route_count = 0,
        .sni_generation = 1,
        .sni_host_count = 1,
        .identity_sha256 = @splat(0xaa),
        .revocation_version = 0,
        .revoked_count = 0,
    };
    try testing.expectError(error.MissingRoutesGeneration, no_routes.preconditions(1));

    const no_identity = lifecycle.Status{
        .paused = true,
        .draining = false,
        .routes_generation = "0123456789abcdef0123456789abcdef".*,
        .routes_applied = true,
        .route_count = 1,
        .sni_generation = 2,
        .sni_host_count = 1,
        .identity_sha256 = null,
        .revocation_version = 3,
        .revoked_count = 1,
    };
    try testing.expectError(error.MissingIdentityDigest, no_identity.preconditions(1));

    var complete = no_identity;
    complete.identity_sha256 = @splat(0xbb);
    const pinned = try complete.preconditions(1);
    try testing.expectEqual(@as([32]u8, @splat(0xbb)), pinned.identity_sha256.?);
    try testing.expectEqual(@as(u64, 3), pinned.revocation_version.?);
}

test "embedded startup configuration enforces paused guards without weakening CLI restrictions" {
    if (!build_options.enable_tls or builtin.os.tag == .windows) return error.SkipZigTest;
    const io = testing.io;
    const server = try testing.allocator.create(ingress.Server);
    defer testing.allocator.destroy(server);
    server.init();

    const Noop = struct {
        fn run(_: *lifecycle.Candidate) anyerror!void {}
    };
    const hook = lifecycle.StartupHook.init(Noop.run);

    // 1. startup_lifecycle requires start_paused = true.
    try testing.expectError(error.InvalidPausedConfiguration, server.run(testing.allocator, io, .{
        .start_paused = false,
        .routes_path = "routes.json",
        .startup_lifecycle = hook,
    }));

    // 2. startup_lifecycle requires routes_path.
    {
        const sock = try bindDetachedLoopbackTcpFd(io);
        const set = try core_io.listen_fds.ActivationSet.fromSlice(&.{.{ .fd = sock.fd, .name = "https" }});
        try testing.expectError(error.InvalidPausedConfiguration, server.run(testing.allocator, io, .{
            .start_paused = true,
            .inherited_fds = set,
            .startup_lifecycle = hook,
        }));
    }

    // 3. startup_lifecycle forbids admin listeners, admin credentials, companion HTTP, H3, and STUN.
    const ForbiddenCase = struct {
        admin_unix: ?[]const u8 = null,
        admin_listen: ?[]const u8 = null,
        admin_token: ?[]const u8 = null,
        admin_token_path: ?[]const u8 = null,
        http_listen: ?[]const u8 = null,
        h3_max: u32 = 0,
        stun_max: u32 = 0,
    };
    for ([_]ForbiddenCase{
        .{ .admin_unix = "private.sock" },
        .{ .admin_listen = "127.0.0.1:0" },
        .{ .admin_token = "fixture-token" },
        .{ .admin_token_path = "token.txt" },
        .{ .http_listen = "127.0.0.1:0" },
        .{ .h3_max = 1 },
        .{ .stun_max = 1 },
    }) |case| {
        const sock = try bindDetachedLoopbackTcpFd(io);
        const set = try core_io.listen_fds.ActivationSet.fromSlice(&.{.{ .fd = sock.fd, .name = "https" }});
        try testing.expectError(error.InvalidPausedConfiguration, server.run(testing.allocator, io, .{
            .start_paused = true,
            .routes_path = "routes.json",
            .admin_unix = case.admin_unix,
            .admin_listen = case.admin_listen,
            .admin_token = case.admin_token,
            .admin_token_path = case.admin_token_path,
            .http_listen = case.http_listen,
            .h3_max = case.h3_max,
            .stun_max = case.stun_max,
            .inherited_fds = set,
            .startup_lifecycle = hook,
        }));
    }

    // 4. startup_lifecycle still requires a single named inherited "https" listening socket.
    try testing.expectError(error.MissingInheritedHttpsListener, server.run(testing.allocator, io, .{
        .start_paused = true,
        .routes_path = "routes.json",
        .startup_lifecycle = hook,
    }));
    {
        const sock = try bindDetachedLoopbackTcpFd(io);
        const set = try core_io.listen_fds.ActivationSet.fromSlice(&.{.{ .fd = sock.fd }});
        try testing.expectError(error.InvalidInheritedSocket, server.run(testing.allocator, io, .{
            .start_paused = true,
            .routes_path = "routes.json",
            .inherited_fds = set,
            .startup_lifecycle = hook,
        }));
    }
    {
        const s1 = try bindDetachedLoopbackTcpFd(io);
        const s2 = try bindDetachedLoopbackTcpFd(io);
        const set = try core_io.listen_fds.ActivationSet.fromSlice(&.{
            .{ .fd = s1.fd, .name = "https" },
            .{ .fd = s2.fd, .name = "admin" },
        });
        try testing.expectError(error.InvalidInheritedSocket, server.run(testing.allocator, io, .{
            .start_paused = true,
            .routes_path = "routes.json",
            .inherited_fds = set,
            .startup_lifecycle = hook,
        }));
    }

    // 5. Existing guards remain intact: unknown_sni=.reject and non-embedded managed routes without token.
    {
        const sock = try bindDetachedLoopbackTcpFd(io);
        const set = try core_io.listen_fds.ActivationSet.fromSlice(&.{.{ .fd = sock.fd, .name = "https" }});
        try testing.expectError(error.UnsupportedUnknownSniBootstrap, server.run(testing.allocator, io, .{
            .start_paused = true,
            .routes_path = "routes.json",
            .unknown_sni = .reject,
            .inherited_fds = set,
            .startup_lifecycle = hook,
        }));
    }
    {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        try tmp.dir.writeFile(io, .{ .sub_path = "routes.json", .data = "{\"routes\":[]}" });
        var path_buf: [std.fs.max_path_bytes]u8 = undefined;
        const path_len = try tmp.dir.realPathFile(io, "routes.json", &path_buf);
        try testing.expectError(error.ManagedRoutesRequireAdminToken, server.run(testing.allocator, io, .{
            .port = 0,
            .routes_path = path_buf[0..path_len],
        }));
    }
}

test "Candidate exercises route validation, publication, replay, SNI, revocation replay, and fenced activation" {
    if (!build_options.enable_tls or builtin.os.tag == .windows) return error.SkipZigTest;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const initial_doc = "{\"routes\":[]}";
    const valid_doc = "{\"routes\":[{\"host\":\"app.embed.test\",\"path_prefix\":\"/\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":9001}]}";
    const staged_doc = "{\"routes\":[{\"host\":\"staged.embed.test\",\"path_prefix\":\"/\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":9002}]}";
    const forbidden_static = "{\"routes\":[{\"host\":\"docs.embed.test\",\"path_prefix\":\"/\",\"static_dir\":\"site\"}]}";
    try tmp.dir.writeFile(io, .{ .sub_path = "routes.json", .data = initial_doc });
    var routes_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const routes_len = try tmp.dir.realPathFile(io, "routes.json", &routes_path_buf);
    const routes_path = routes_path_buf[0..routes_len];

    var control = state.Control{};
    control.reset();
    control.setPaused(true);
    const traffic = try testing.allocator.create(state.Traffic);
    defer testing.allocator.destroy(traffic);
    traffic.* = .{};
    var routing = state.Routing{};
    var why: ?http_server.route_preview.Diagnostic = null;
    routing.managed_routes = try state.routes.Control.initWithOptions(
        testing.allocator,
        io,
        routes_path,
        initial_doc,
        &why,
        .{ .allow_static_routes = false, .allow_admission_routes = false },
    );
    defer routing.managed_routes.?.deinit();
    routing.installRouteMeters(traffic);

    const pump = try testing.allocator.create(state.ServerPump);
    defer testing.allocator.destroy(pump);
    try pump.initInPlace(io, .{ .unknown_sni = .reject_uncovered });
    defer pump.deinit();

    var stop = std.atomic.Value(bool).init(false);
    var cand = lifecycle.Candidate.init(io, &control, traffic, &routing, pump, &stop);

    // 1. Initial readback and snapshot inspection.
    var small_buf: [4]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, cand.readRoutes(&small_buf));
    var read_buf: [512]u8 = undefined;
    const initial_rb = try cand.readRoutes(&read_buf);
    try testing.expectEqualStrings(initial_doc, initial_rb.document);
    try testing.expect(!initial_rb.applied);
    try testing.expectEqual(@as(u32, 0), initial_rb.route_count);
    try testing.expectEqualStrings("", initial_rb.operation());

    const initial_snap = cand.snapshot();
    try testing.expect(initial_snap.paused);
    try testing.expect(!initial_snap.draining);
    try testing.expect(!initial_snap.routes_applied);
    try testing.expectEqual(initial_rb.generation, initial_snap.routes_generation.?);
    try testing.expectEqual(@as(usize, 0), initial_snap.sni_host_count);
    try testing.expectEqual(@as(u64, 0), initial_snap.revocation_version);
    try testing.expect(initial_snap.identity_sha256 != null);

    // 2. Route validation leaves state untouched on valid and invalid candidates.
    try cand.validateRoutes(.{ .document = valid_doc });
    try testing.expectError(error.InvalidRoute, cand.validateRoutes(.{ .document = "{}" }));
    try testing.expectError(error.InvalidRoute, cand.validateRoutes(.{ .document = forbidden_static }));
    try testing.expectEqual(initial_rb.generation, cand.snapshot().routes_generation.?);

    // 3. Route publication atomic rejection and idempotent replay.
    const wrong_gen: [32]u8 = @splat('0');
    try testing.expectError(error.InvalidOperationId, cand.applyRoutes(initial_rb.generation, "", .{ .document = valid_doc }));
    try testing.expectError(error.InvalidOperationId, cand.applyRoutes(initial_rb.generation, "bad/id", .{ .document = valid_doc }));
    try testing.expectError(error.StaleGeneration, cand.applyRoutes(wrong_gen, "op-1", .{ .document = valid_doc }));
    try testing.expectError(error.InvalidRoute, cand.applyRoutes(initial_rb.generation, "op-1", .{ .document = forbidden_static }));
    try testing.expectEqual(initial_rb.generation, cand.snapshot().routes_generation.?);

    const pub1 = try cand.applyRoutes(initial_rb.generation, "op-1", .{ .document = valid_doc });
    try testing.expect(!std.mem.eql(u8, &initial_rb.generation, &pub1.generation));
    try testing.expectEqual(@as(u32, 1), pub1.route_count);

    // Exact retry is idempotent; conflicting retry is rejected atomically.
    const retry1 = try cand.applyRoutes(initial_rb.generation, "op-1", .{ .document = valid_doc });
    try testing.expectEqual(pub1.generation, retry1.generation);
    try testing.expectError(error.OperationConflict, cand.applyRoutes(initial_rb.generation, "op-1", .{ .document = initial_doc }));
    try testing.expectEqual(pub1.generation, cand.snapshot().routes_generation.?);

    // Staged file SHA-256 validation & publication.
    try tmp.dir.writeFile(io, .{ .sub_path = "routes.json", .data = staged_doc });
    var staged_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(staged_doc, &staged_digest, .{});
    var bad_digest = staged_digest;
    bad_digest[0] ^= 0xff;
    try testing.expectError(error.StagedContentChanged, cand.validateRoutes(.{ .staged_file_sha256 = bad_digest }));
    try cand.validateRoutes(.{ .staged_file_sha256 = staged_digest });
    try testing.expectError(error.StagedContentChanged, cand.applyRoutes(pub1.generation, "op-staged", .{ .staged_file_sha256 = bad_digest }));
    const pub2 = try cand.applyRoutes(pub1.generation, "op-staged", .{ .staged_file_sha256 = staged_digest });
    try testing.expect(!std.mem.eql(u8, &pub1.generation, &pub2.generation));
    const rb2 = try cand.readRoutes(&read_buf);
    try testing.expectEqualStrings(staged_doc, rb2.document);
    try testing.expectEqualStrings("op-staged", rb2.operation());
    try testing.expect(rb2.applied);

    // 4. SNI installation through validated path, rejection leaves state unchanged.
    var ca = try pki.x509.generateCa("Embedded Lifecycle CA", null, 1, 86400);
    defer ca.deinit();
    var cert_a = try TestCert.issue(io, &ca, "staged.embed.test", "DNS:staged.embed.test", 10);
    defer cert_a.deinit();
    var cert_b = try TestCert.issue(io, &ca, "other.embed.test", "DNS:other.embed.test", 11);
    defer cert_b.deinit();

    const gen_before_sni = cand.snapshot().sni_generation;
    try testing.expectError(error.MissingCertificate, cand.installSniPem("staged.embed.test", "", cert_a.keyPem()));
    try testing.expectError(error.MissingPrivateKey, cand.installSniPem("staged.embed.test", cert_a.certPem(), ""));
    try testing.expectError(error.CertHostMismatch, cand.installSniPem("wrong.embed.test", cert_a.certPem(), cert_a.keyPem()));
    try testing.expectEqual(gen_before_sni, cand.snapshot().sni_generation);
    try testing.expectEqual(@as(usize, 0), cand.snapshot().sni_host_count);

    const sni1 = try cand.installSniPem("staged.embed.test", cert_a.certPem(), cert_a.keyPem());
    try testing.expectEqual(gen_before_sni + 1, sni1.generation);
    try testing.expectEqual(@as(usize, 1), sni1.host_count);
    try testing.expect(cand.hasSniHost("STAGED.EMBED.TEST."));

    const sni2 = try cand.installSniPem("other.embed.test", cert_b.certPem(), cert_b.keyPem());
    try testing.expectEqual(@as(usize, 2), sni2.host_count);
    try testing.expect(try cand.removeSniHost("other.embed.test"));
    try testing.expect(!try cand.removeSniHost("other.embed.test"));
    try testing.expectEqual(@as(usize, 1), cand.snapshot().sni_host_count);

    // 5. Ordered revocation replay: atomic rejection on gap / invalid serial + idempotent replay.
    const empty_rev = try cand.replayRevocations(&.{});
    try testing.expectEqual(@as(u64, 0), empty_rev.applied_version);
    try testing.expectError(error.VersionGap, cand.applyRevocationDelta(.{ .version = 2, .serials = &.{200} }));
    try testing.expectError(error.VersionGap, cand.replayRevocations(&.{
        .{ .version = 1, .serials = &.{100} },
        .{ .version = 3, .serials = &.{300} },
    }));
    try testing.expectError(error.InvalidSerial, cand.replayRevocations(&.{
        .{ .version = 1, .serials = &.{100} },
        .{ .version = 2, .serials = &.{0} },
    }));
    // Atomic rejection: nothing was committed by either failing batch.
    try testing.expectEqual(@as(u64, 0), cand.revocationVersion());
    try testing.expectEqual(@as(u32, 0), cand.snapshot().revoked_count);

    const long_serial = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09 };
    const rev1 = try cand.replayRevocations(&.{
        .{ .version = 1, .serials = &.{100} },
        .{ .version = 2, .serial_bytes = &.{&long_serial} },
    });
    try testing.expectEqual(@as(u64, 2), rev1.applied_version);
    try testing.expectEqual(@as(u32, 2), rev1.added);
    try testing.expectEqual(@as(u32, 2), rev1.revoked_count);
    // Replaying v1 and v2 is idempotent while v3 advances.
    const rev2 = try cand.replayRevocations(&.{
        .{ .version = 1, .serials = &.{100} },
        .{ .version = 2, .serial_bytes = &.{&long_serial} },
        .{ .version = 3, .serials = &.{300} },
    });
    try testing.expectEqual(@as(u64, 3), rev2.applied_version);
    try testing.expectEqual(@as(u32, 1), rev2.added);
    try testing.expectEqual(@as(u32, 3), rev2.revoked_count);
    try testing.expectEqual(@as(u64, 3), cand.revocationVersion());

    // 6. Checked activation via handover.Snapshot.activate fences every precondition.
    const ready = cand.snapshot();
    const expected = try ready.preconditions(1);

    var bad_min = expected;
    bad_min.min_sni_hosts = 0;
    try testing.expectError(error.InvalidActivation, cand.activate(bad_min));
    try testing.expect(control.isPaused());

    var high_min = expected;
    high_min.min_sni_hosts = 2;
    try testing.expectError(error.PublicationIncomplete, cand.activate(high_min));
    try testing.expect(control.isPaused());

    var stale_routes = expected;
    stale_routes.routes_generation = pub1.generation;
    try testing.expectError(error.StaleGeneration, cand.activate(stale_routes));
    try testing.expect(control.isPaused());

    var stale_sni = expected;
    stale_sni.sni_generation -= 1;
    try testing.expectError(error.StaleGeneration, cand.activate(stale_sni));
    try testing.expect(control.isPaused());

    var stale_id = expected;
    stale_id.identity_sha256.?[0] ^= 0x55;
    try testing.expectError(error.StaleGeneration, cand.activate(stale_id));
    try testing.expect(control.isPaused());

    var stale_rev = expected;
    stale_rev.revocation_version = 2;
    try testing.expectError(error.StaleGeneration, cand.activate(stale_rev));
    try testing.expect(control.isPaused());

    stop.store(true, .release);
    try testing.expectError(error.Draining, cand.activate(expected));
    try testing.expect(control.isPaused());
    stop.store(false, .release);
    control.draining.store(false, .release);

    const active = try cand.activate(expected);
    try testing.expect(!active.paused);
    try testing.expect(!control.isPaused());

    // 7. Activation is a one-shot fence: repeated activation and post-activation mutations fail closed.
    try testing.expectError(error.AlreadyActive, cand.activate(expected));
    try testing.expectError(error.AlreadyActive, cand.applyRoutes(pub2.generation, "op-late", .{ .document = valid_doc }));
    try testing.expectError(error.AlreadyActive, cand.installSniPem("other.embed.test", cert_b.certPem(), cert_b.keyPem()));
    try testing.expectError(error.AlreadyActive, cand.removeSniHost("staged.embed.test"));
    try testing.expectError(error.AlreadyActive, cand.applyRevocationDelta(.{ .version = 4, .serials = &.{400} }));
}

test "Candidate rejects prior snapshot and stale identity with fresh generations after same-host cert swap" {
    if (!build_options.enable_tls or builtin.os.tag == .windows) return error.SkipZigTest;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const initial_doc = "{\"routes\":[]}";
    const route_doc = "{\"routes\":[{\"host\":\"svc.embed.test\",\"path_prefix\":\"/\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":9010}]}";
    try tmp.dir.writeFile(io, .{ .sub_path = "routes.json", .data = initial_doc });
    var routes_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const routes_len = try tmp.dir.realPathFile(io, "routes.json", &routes_path_buf);
    const routes_path = routes_path_buf[0..routes_len];

    var control = state.Control{};
    control.reset();
    control.setPaused(true);
    const traffic = try testing.allocator.create(state.Traffic);
    defer testing.allocator.destroy(traffic);
    traffic.* = .{};
    var routing = state.Routing{};
    var why: ?http_server.route_preview.Diagnostic = null;
    routing.managed_routes = try state.routes.Control.initWithOptions(
        testing.allocator,
        io,
        routes_path,
        initial_doc,
        &why,
        .{ .allow_static_routes = false, .allow_admission_routes = false },
    );
    defer routing.managed_routes.?.deinit();
    routing.installRouteMeters(traffic);

    const pump = try testing.allocator.create(state.ServerPump);
    defer testing.allocator.destroy(pump);
    try pump.initInPlace(io, .{ .unknown_sni = .reject_uncovered });
    defer pump.deinit();

    var cand = lifecycle.Candidate.init(io, &control, traffic, &routing, pump, null);

    var ca = try pki.x509.generateCa("Same-Host Swap CA", null, 1, 86400);
    defer ca.deinit();
    var cert_v1 = try TestCert.issue(io, &ca, "svc.embed.test", "DNS:svc.embed.test", 601);
    defer cert_v1.deinit();
    var cert_v2 = try TestCert.issue(io, &ca, "svc.embed.test", "DNS:svc.embed.test", 602);
    defer cert_v2.deinit();

    const init_gen = cand.snapshot().routes_generation.?;
    _ = try cand.applyRoutes(init_gen, "swap-op", .{ .document = route_doc });
    _ = try cand.installSniPem("svc.embed.test", cert_v1.certPem(), cert_v1.keyPem());
    _ = try cand.applyRevocationDelta(.{ .version = 1, .serials = &.{701} });

    const before_swap = cand.snapshot();
    try testing.expect(before_swap.identity_sha256 != null);
    const prior_preconditions = try before_swap.preconditions(1);

    // Replace certificate for the same hostname; host count stays 1, generation increments, identity changes.
    _ = try cand.installSniPem("svc.embed.test", cert_v2.certPem(), cert_v2.keyPem());
    const after_swap = cand.snapshot();
    try testing.expectEqual(before_swap.sni_host_count, after_swap.sni_host_count);
    try testing.expectEqual(before_swap.sni_generation + 1, after_swap.sni_generation);
    try testing.expect(after_swap.identity_sha256 != null);
    try testing.expect(!std.mem.eql(u8, &before_swap.identity_sha256.?, &after_swap.identity_sha256.?));

    // Prior snapshot preconditions cannot activate through Candidate after the swap.
    try testing.expectError(error.StaleGeneration, cand.activate(prior_preconditions));
    try testing.expect(control.isPaused());

    // Combining the prior snapshot's stale identity with fresh routes/SNI/revocation generations still fails closed.
    var stale_identity_fresh_gens = try after_swap.preconditions(1);
    stale_identity_fresh_gens.identity_sha256 = before_swap.identity_sha256.?;
    try testing.expectError(error.StaleGeneration, cand.activate(stale_identity_fresh_gens));
    try testing.expect(control.isPaused());

    // Current measured identity and generations activate cleanly once; replay returns AlreadyActive.
    const current_preconditions = try after_swap.preconditions(1);
    const active = try cand.activate(current_preconditions);
    try testing.expect(!active.paused);
    try testing.expect(!control.isPaused());
    try testing.expectError(error.AlreadyActive, cand.activate(current_preconditions));
}

test "Server.run never serves traffic on startup callback failure or omitted activation" {
    if (!build_options.enable_tls or builtin.os.tag == .windows) return error.SkipZigTest;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "routes.json", .data = "{\"routes\":[]}" });
    var routes_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const routes_len = try tmp.dir.realPathFile(io, "routes.json", &routes_path_buf);
    const routes_path = routes_path_buf[0..routes_len];

    var supervisor = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
    defer supervisor.close(io);

    // Queue a client on the shared supervisor socket; failed/unactivated runs must never accept it.
    var queued_peer = try core_io.os_driver.TcpStream.connectIp(io, supervisor.boundIp());
    defer queued_peer.close(io);
    try testing.expect(supervisor.waitReadable(1000));

    const server = try testing.allocator.create(ingress.Server);
    defer testing.allocator.destroy(server);
    server.init();

    // 1. Callback returns an explicit application error.
    {
        const Failing = struct {
            fn onStart(_: *lifecycle.Candidate) anyerror!void {
                return error.SimulatedStartupAbort;
            }
        };
        var port = std.atomic.Value(u16).init(0);
        const dup_fd = try core_io.listen_fds.dupFdPosix(@intCast(supervisor.handle()));
        const set = try core_io.listen_fds.ActivationSet.fromSlice(&.{.{ .fd = dup_fd, .name = "https" }});
        try testing.expectError(error.SimulatedStartupAbort, server.run(testing.allocator, io, .{
            .start_paused = true,
            .routes_path = routes_path,
            .inherited_fds = set,
            .bound_port = &port,
            .startup_lifecycle = lifecycle.StartupHook.init(Failing.onStart),
        }));
        try testing.expectEqual(@as(u16, 0), port.load(.acquire));
    }

    // 2. Callback returns void without calling activate(): fails closed with StartupNotActivated.
    {
        const Omitted = struct {
            fn onStart(_: *lifecycle.Candidate) anyerror!void {}
        };
        var port = std.atomic.Value(u16).init(0);
        const dup_fd = try core_io.listen_fds.dupFdPosix(@intCast(supervisor.handle()));
        const set = try core_io.listen_fds.ActivationSet.fromSlice(&.{.{ .fd = dup_fd, .name = "https" }});
        try testing.expectError(error.StartupNotActivated, server.run(testing.allocator, io, .{
            .start_paused = true,
            .routes_path = routes_path,
            .inherited_fds = set,
            .bound_port = &port,
            .startup_lifecycle = lifecycle.StartupHook.init(Omitted.onStart),
        }));
        try testing.expectEqual(@as(u16, 0), port.load(.acquire));
    }

    // 3. Callback activates successfully and then returns an error: never serves traffic and re-pauses.
    {
        var ca = try pki.x509.generateCa("Post-Activate Abort CA", null, 1, 86400);
        defer ca.deinit();
        var cert = try TestCert.issue(io, &ca, "abort.embed.test", "DNS:abort.embed.test", 31);
        defer cert.deinit();

        const AbortAfterActivate = struct {
            cert: *const TestCert,
            fn onStart(self: *@This(), cand: *lifecycle.Candidate) anyerror!void {
                const init_snap = cand.snapshot();
                const doc = "{\"routes\":[{\"host\":\"abort.embed.test\",\"path_prefix\":\"/\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":9001}]}";
                _ = try cand.applyRoutes(init_snap.routes_generation.?, "abort-op", .{ .document = doc });
                _ = try cand.installSniPem("abort.embed.test", self.cert.certPem(), self.cert.keyPem());
                const activated = try cand.activate(try cand.snapshot().preconditions(1));
                if (activated.paused) return error.ExpectedActivated;
                return error.PostActivationAbort;
            }
        };
        var ctx = AbortAfterActivate{ .cert = &cert };
        var port = std.atomic.Value(u16).init(0);
        const dup_fd = try core_io.listen_fds.dupFdPosix(@intCast(supervisor.handle()));
        const set = try core_io.listen_fds.ActivationSet.fromSlice(&.{.{ .fd = dup_fd, .name = "https" }});
        try testing.expectError(error.PostActivationAbort, server.run(testing.allocator, io, .{
            .start_paused = true,
            .routes_path = routes_path,
            .inherited_fds = set,
            .bound_port = &port,
            .startup_lifecycle = lifecycle.StartupHook.bind(AbortAfterActivate, &ctx, AbortAfterActivate.onStart),
        }));
        try testing.expectEqual(@as(u16, 0), port.load(.acquire));
        try testing.expect(server.control.isPaused());
    }

    // 4. stop_requested set before run aborts paused activation cleanly with Draining.
    {
        var ca = try pki.x509.generateCa("Pre-Stop CA", null, 1, 86400);
        defer ca.deinit();
        var cert = try TestCert.issue(io, &ca, "stop.embed.test", "DNS:stop.embed.test", 32);
        defer cert.deinit();

        const ActivateOnStart = struct {
            cert: *const TestCert,
            fn onStart(self: *@This(), cand: *lifecycle.Candidate) anyerror!void {
                const init_snap = cand.snapshot();
                const doc = "{\"routes\":[{\"host\":\"stop.embed.test\",\"path_prefix\":\"/\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":9001}]}";
                _ = try cand.applyRoutes(init_snap.routes_generation.?, "stop-op", .{ .document = doc });
                _ = try cand.installSniPem("stop.embed.test", self.cert.certPem(), self.cert.keyPem());
                _ = try cand.activate(try cand.snapshot().preconditions(1));
            }
        };
        var ctx = ActivateOnStart{ .cert = &cert };
        var port = std.atomic.Value(u16).init(0);
        const stop = std.atomic.Value(bool).init(true);
        const dup_fd = try core_io.listen_fds.dupFdPosix(@intCast(supervisor.handle()));
        const set = try core_io.listen_fds.ActivationSet.fromSlice(&.{.{ .fd = dup_fd, .name = "https" }});
        try testing.expectError(error.Draining, server.run(testing.allocator, io, .{
            .start_paused = true,
            .routes_path = routes_path,
            .inherited_fds = set,
            .bound_port = &port,
            .stop_requested = &stop,
            .startup_lifecycle = lifecycle.StartupHook.bind(ActivateOnStart, &ctx, ActivateOnStart.onStart),
        }));
        try testing.expectEqual(@as(u16, 0), port.load(.acquire));
        try testing.expect(server.control.isPaused());
    }

    // The queued client must still be untouched in the supervisor's accept queue.
    var accepted = try supervisor.acceptIfReady() orelse return error.QueuedClientLost;
    defer accepted.close(io);
    try queued_peer.writeAll(io, "ok");
    var probe: [2]u8 = undefined;
    try testing.expectEqualStrings("ok", probe[0..try accepted.read(io, &probe)]);
}

test "Server.run supports embedded paused startup, zero-downtime handover, and beginDrain without admin listener" {
    if (!build_options.enable_tls or builtin.os.tag == .windows) return error.SkipZigTest;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "root/gen-a");
    try tmp.dir.createDirPath(io, "root/gen-b");
    try tmp.dir.writeFile(io, .{ .sub_path = "root/gen-a/index.html", .data = "generation-a" });
    try tmp.dir.writeFile(io, .{ .sub_path = "root/gen-b/index.html", .data = "generation-b" });
    try tmp.dir.writeFile(io, .{ .sub_path = "routes.json", .data = "{\"routes\":[]}" });

    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPathFile(io, "root", &root_buf);
    const static_root = root_buf[0..root_len];

    var routes_buf: [std.fs.max_path_bytes]u8 = undefined;
    const routes_len = try tmp.dir.realPathFile(io, "routes.json", &routes_buf);
    const routes_path = routes_buf[0..routes_len];

    var ca = try pki.x509.generateCa("Embedded Handover CA", null, 1, 86400);
    defer ca.deinit();
    var sni_cert = try TestCert.issue(io, &ca, "app.embed.test", "DNS:app.embed.test", 20);
    defer sni_cert.deinit();

    var supervisor = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 32);
    defer supervisor.close(io);
    const port = supervisor.bound_addr.port;

    const GenRunner = struct {
        server: *ingress.Server,
        routes_path: []const u8,
        static_root: []const u8,
        routes_doc: []const u8,
        op_id: []const u8,
        cert: *const TestCert,
        set: core_io.listen_fds.ActivationSet,
        bound_port: std.atomic.Value(u16) = .init(0),
        stop_requested: std.atomic.Value(bool) = .init(false),
        done: std.atomic.Value(bool) = .init(false),
        hook_calls: std.atomic.Value(u32) = .init(0),
        run_thread_id: std.atomic.Value(u64) = .init(0),
        hook_thread_id: std.atomic.Value(u64) = .init(0),
        started: bool = false,
        result: anyerror!void = {},
        thread: ?std.Thread = null,

        fn onStartup(self: *@This(), cand: *lifecycle.Candidate) anyerror!void {
            _ = self.hook_calls.fetchAdd(1, .acq_rel);
            self.hook_thread_id.store(@intCast(std.Thread.getCurrentId()), .release);

            var buf: [512]u8 = undefined;
            const initial = try cand.readRoutes(&buf);
            try cand.validateRoutes(.{ .document = self.routes_doc });
            const published = try cand.applyRoutes(initial.generation, self.op_id, .{ .document = self.routes_doc });
            // Idempotent replay of the same operation succeeds with the same generation.
            const replayed = try cand.applyRoutes(initial.generation, self.op_id, .{ .document = self.routes_doc });
            if (!std.mem.eql(u8, &published.generation, &replayed.generation)) return error.UnexpectedGenerationDrift;
            _ = try cand.installSniPem("app.embed.test", self.cert.certPem(), self.cert.keyPem());

            const snap = cand.snapshot();
            if (!snap.paused or !snap.routes_applied or snap.identity_sha256 == null) return error.UnexpectedSnapshotState;
            const activated = try cand.activate(try snap.preconditions(1));
            if (activated.paused) return error.StillPaused;
        }

        fn serve(self: *@This()) void {
            self.run_thread_id.store(@intCast(std.Thread.getCurrentId()), .release);
            self.result = self.server.run(testing.allocator, testing.io, .{
                .start_paused = true,
                .drain_timeout_ms = 2_000,
                .routes_path = self.routes_path,
                .static_root = self.static_root,
                .unknown_sni = .reject_uncovered,
                .inherited_fds = self.set,
                .bound_port = &self.bound_port,
                .stop_requested = &self.stop_requested,
                .startup_lifecycle = lifecycle.StartupHook.bind(@This(), self, onStartup),
            });
            self.done.store(true, .release);
        }

        fn stop(self: *@This()) void {
            self.stop_requested.store(true, .release);
            self.server.beginDrain();
        }

        fn joinThread(self: *@This()) void {
            if (self.thread) |thr| {
                self.thread = null;
                thr.join();
            }
        }

        fn start(self: *@This()) !void {
            if (self.started) return error.AlreadyRunning;
            self.thread = std.Thread.spawn(.{}, serve, .{self}) catch |err| {
                _ = self.set.closeUnusedPosix();
                return err;
            };
            self.started = true;
            errdefer self.deinit();
            try waitUntilPortOrDone(testing.io, &self.bound_port, &self.done);
            if (self.done.load(.acquire)) {
                try self.join();
                return error.ServerExitedEarly;
            }
        }

        fn join(self: *@This()) !void {
            if (!self.started) return error.ServerNotStarted;
            if (self.thread == null) return self.result;
            waitUntilDone(testing.io, &self.done) catch |err| {
                self.stop();
                self.joinThread();
                return err;
            };
            self.joinThread();
            return self.result;
        }

        fn deinit(self: *@This()) void {
            if (!self.started) {
                _ = self.set.closeUnusedPosix();
                return;
            }
            if (self.thread == null) return;
            self.stop();
            self.joinThread();
        }
    };

    const server_a = try testing.allocator.create(ingress.Server);
    defer testing.allocator.destroy(server_a);
    server_a.init();
    const server_b = try testing.allocator.create(ingress.Server);
    defer testing.allocator.destroy(server_b);
    server_b.init();

    const set_a = try core_io.listen_fds.ActivationSet.fromSlice(&.{
        .{ .fd = try core_io.listen_fds.dupFdPosix(@intCast(supervisor.handle())), .name = "https" },
    });
    var gen_a = GenRunner{
        .server = server_a,
        .routes_path = routes_path,
        .static_root = static_root,
        .routes_doc = "{\"routes\":[{\"host\":\"app.embed.test\",\"path_prefix\":\"/\",\"static_dir\":\"gen-a\"}]}",
        .op_id = "boot-gen-a",
        .cert = &sni_cert,
        .set = set_a,
    };
    defer gen_a.deinit();
    try gen_a.start();

    try testing.expectEqual(port, gen_a.bound_port.load(.acquire));
    try testing.expectEqual(gen_a.run_thread_id.load(.acquire), gen_a.hook_thread_id.load(.acquire));

    const addr = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port };
    const allow_local = client.SsrfPolicy{ .allow_loopback = true };
    var wire_scratch: [16384]u8 = undefined;
    var resp_buf: [4096]u8 = undefined;

    // 1. Live TLS 1.3 traffic served via installed SNI cert and published routes.
    const r_a = try client.requestTls13(io, addr, .{
        .request = .{ .host = "app.embed.test", .path = "/index.html", .ssrf_policy = allow_local, .read_timeout_ms = 2_000 },
        .server_name = "app.embed.test",
        .verify_peer = false,
    }, &wire_scratch, &resp_buf);
    try testing.expectEqual(@as(u16, 200), r_a.status);
    try testing.expectEqualStrings("generation-a", r_a.body);

    // 2. Public listener isolates all admin paths (404) without any admin listener/token.
    for ([_][]const u8{ "/admin/health", "/admin/handover", "/admin/routes", "/admin/sni" }) |admin_path| {
        const r_admin = try client.requestTls13(io, addr, .{
            .request = .{ .host = "app.embed.test", .path = admin_path, .ssrf_policy = allow_local, .read_timeout_ms = 2_000 },
            .server_name = "app.embed.test",
            .verify_peer = false,
        }, &wire_scratch, &resp_buf);
        try testing.expectEqual(@as(u16, 404), r_admin.status);
    }

    // 3. Startup callback ran exactly once (never on request hot path).
    try testing.expectEqual(@as(u32, 1), gen_a.hook_calls.load(.acquire));

    // 4. Handover to Generation B on the same supervisor socket, then drain Generation A.
    const set_b = try core_io.listen_fds.ActivationSet.fromSlice(&.{
        .{ .fd = try core_io.listen_fds.dupFdPosix(@intCast(supervisor.handle())), .name = "https" },
    });
    var gen_b = GenRunner{
        .server = server_b,
        .routes_path = routes_path,
        .static_root = static_root,
        .routes_doc = "{\"routes\":[{\"host\":\"app.embed.test\",\"path_prefix\":\"/\",\"static_dir\":\"gen-b\"}]}",
        .op_id = "boot-gen-b",
        .cert = &sni_cert,
        .set = set_b,
    };
    defer gen_b.deinit();
    try gen_b.start();

    server_a.beginDrain();
    try gen_a.join();

    const r_b = try client.requestTls13(io, addr, .{
        .request = .{ .host = "app.embed.test", .path = "/index.html", .ssrf_policy = allow_local, .read_timeout_ms = 2_000 },
        .server_name = "app.embed.test",
        .verify_peer = false,
    }, &wire_scratch, &resp_buf);
    try testing.expectEqual(@as(u16, 200), r_b.status);
    try testing.expectEqualStrings("generation-b", r_b.body);
    try testing.expectEqual(@as(u32, 1), gen_b.hook_calls.load(.acquire));

    server_b.beginDrain();
    try gen_b.join();
}

test "Server.run embedded startup enforces identity and revocation version fences on live mTLS traffic" {
    if (!build_options.enable_tls or builtin.os.tag == .windows) return error.SkipZigTest;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "prov");
    try tmp.dir.createDirPath(io, "root/app");
    try tmp.dir.writeFile(io, .{ .sub_path = "root/app/index.html", .data = "mtls-ok" });
    try tmp.dir.writeFile(io, .{ .sub_path = "routes.json", .data = "{\"routes\":[]}" });

    var ca = try pki.x509.generateCa("Embedded mTLS Root CA", null, 1, 86400);
    defer ca.deinit();
    var srv_leaf = try pki.x509.issueLeaf(&ca, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 100, 3600);
    defer srv_leaf.deinit();
    var cli_revoked = try pki.x509.issueLeaf(&ca, "revoked-peer", "URI:spiffe://embed/revoked", .client_auth, 200, 3600);
    defer cli_revoked.deinit();
    var cli_allowed = try pki.x509.issueLeaf(&ca, "allowed-peer", "URI:spiffe://embed/allowed", .client_auth, 201, 3600);
    defer cli_allowed.deinit();
    var sni_cert = try TestCert.issue(io, &ca, "mtls.embed.test", "DNS:mtls.embed.test", 101);
    defer sni_cert.deinit();

    var ca_buf: [4096]u8 = undefined;
    var srv_cert_buf: [4096]u8 = undefined;
    var srv_key_buf: [4096]u8 = undefined;
    var rev_cert_buf: [4096]u8 = undefined;
    var rev_key_buf: [4096]u8 = undefined;
    var ok_cert_buf: [4096]u8 = undefined;
    var ok_key_buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &srv_key_buf);
    defer std.crypto.secureZero(u8, &rev_key_buf);
    defer std.crypto.secureZero(u8, &ok_key_buf);

    const ca_pem = try pki.x509.exportCertPem(ca.cert, &ca_buf);
    const srv_cert_pem = try pki.x509.exportCertPem(srv_leaf.cert, &srv_cert_buf);
    const srv_key_pem = try pki.x509.exportKeyPem(srv_leaf.pkey, &srv_key_buf);
    const rev_cert_pem = try pki.x509.exportCertPem(cli_revoked.cert, &rev_cert_buf);
    const rev_key_pem = try pki.x509.exportKeyPem(cli_revoked.pkey, &rev_key_buf);
    const ok_cert_pem = try pki.x509.exportCertPem(cli_allowed.cert, &ok_cert_buf);
    const ok_key_pem = try pki.x509.exportKeyPem(cli_allowed.pkey, &ok_key_buf);

    var prov_dir = try tmp.dir.openDir(io, "prov", .{ .iterate = true });
    defer prov_dir.close(io);
    try prov_dir.setPermissions(io, .fromMode(0o755));
    try acme.storage.writeFileAtomic(io, prov_dir, "ca.pem", ca_pem);
    try setFileMode(io, prov_dir, "ca.pem", 0o644);
    try acme.storage.writeFileAtomic(io, prov_dir, "server.crt", srv_cert_pem);
    try setFileMode(io, prov_dir, "server.crt", 0o644);
    try acme.storage.writeKeyFileAtomic(io, prov_dir, "server.key", srv_key_pem);
    try acme.storage.writeFileAtomic(io, tmp.dir, "ca.pem", ca_pem);
    try acme.storage.writeFileAtomic(io, tmp.dir, "revoked.crt", rev_cert_pem);
    try acme.storage.writeKeyFileAtomic(io, tmp.dir, "revoked.key", rev_key_pem);
    try acme.storage.writeFileAtomic(io, tmp.dir, "allowed.crt", ok_cert_pem);
    try acme.storage.writeKeyFileAtomic(io, tmp.dir, "allowed.key", ok_key_pem);

    var prov_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    var root_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    var routes_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    var ca_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    var rev_cert_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    var rev_key_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    var ok_cert_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    var ok_key_path_buf: [std.fs.max_path_bytes]u8 = undefined;

    const prov_path = prov_path_buf[0..try tmp.dir.realPathFile(io, "prov", &prov_path_buf)];
    const static_root = root_path_buf[0..try tmp.dir.realPathFile(io, "root", &root_path_buf)];
    const routes_path = routes_path_buf[0..try tmp.dir.realPathFile(io, "routes.json", &routes_path_buf)];
    const ca_path = ca_path_buf[0..try tmp.dir.realPathFile(io, "ca.pem", &ca_path_buf)];
    const rev_cert_path = rev_cert_path_buf[0..try tmp.dir.realPathFile(io, "revoked.crt", &rev_cert_path_buf)];
    const rev_key_path = rev_key_path_buf[0..try tmp.dir.realPathFile(io, "revoked.key", &rev_key_path_buf)];
    const ok_cert_path = ok_cert_path_buf[0..try tmp.dir.realPathFile(io, "allowed.crt", &ok_cert_path_buf)];
    const ok_key_path = ok_key_path_buf[0..try tmp.dir.realPathFile(io, "allowed.key", &ok_key_path_buf)];

    var supervisor = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
    defer supervisor.close(io);

    const server = try testing.allocator.create(ingress.Server);
    defer testing.allocator.destroy(server);
    server.init();

    const MtlsRunner = struct {
        server: *ingress.Server,
        prov_path: []const u8,
        static_root: []const u8,
        routes_path: []const u8,
        sni_cert: *const TestCert,
        set: core_io.listen_fds.ActivationSet,
        bound_port: std.atomic.Value(u16) = .init(0),
        stop_requested: std.atomic.Value(bool) = .init(false),
        done: std.atomic.Value(bool) = .init(false),
        started: bool = false,
        result: anyerror!void = {},
        thread: ?std.Thread = null,

        fn onStartup(self: *@This(), cand: *lifecycle.Candidate) anyerror!void {
            const init_snap = cand.snapshot();
            const pre_sni_identity = init_snap.identity_sha256 orelse return error.MissingIdentityDigest;
            const doc = "{\"routes\":[{\"host\":\"mtls.embed.test\",\"path_prefix\":\"/\",\"static_dir\":\"app\"}]}";
            const pub_res = try cand.applyRoutes(init_snap.routes_generation.?, "mtls-boot", .{ .document = doc });
            const sni_res = try cand.installSniPem("mtls.embed.test", self.sni_cert.certPem(), self.sni_cert.keyPem());

            // Complete public identity covers the SNI table too, so SNI insertion changes the measured digest.
            const post_sni_snap = cand.snapshot();
            const post_sni_identity = post_sni_snap.identity_sha256 orelse return error.MissingIdentityDigest;
            if (std.mem.eql(u8, &pre_sni_identity, &post_sni_identity)) return error.IdentityUnchangedAfterSniInsert;

            // Replay ordered revocations (serial 200 revoked in v1, serial 999 in v2) plus idempotent replay of v1.
            const replay = try cand.replayRevocations(&.{
                .{ .version = 1, .serials = &.{200} },
                .{ .version = 2, .serials = &.{999} },
                .{ .version = 1, .serials = &.{200} },
            });
            if (replay.applied_version != 2 or replay.revoked_count != 2) return error.UnexpectedRevocationState;

            // Stale pre-insertion identity digest must fail with StaleGeneration even with current generations and version.
            const stale_pre_sni: lifecycle.Preconditions = .{
                .routes_generation = pub_res.generation,
                .sni_generation = sni_res.generation,
                .min_sni_hosts = 1,
                .identity_sha256 = pre_sni_identity,
                .revocation_version = 2,
            };
            if (cand.activate(stale_pre_sni)) |_| return error.ExpectedStaleGeneration else |err| {
                if (err != error.StaleGeneration) return err;
            }
            if (!cand.snapshot().paused) return error.UnexpectedUnpaused;

            // Mismatched revocation version with current post-insertion identity must fail closed and stay paused.
            const wrong_rev: lifecycle.Preconditions = .{
                .routes_generation = pub_res.generation,
                .sni_generation = sni_res.generation,
                .min_sni_hosts = 1,
                .identity_sha256 = post_sni_identity,
                .revocation_version = 1,
            };
            if (cand.activate(wrong_rev)) |_| return error.ExpectedStaleGeneration else |err| {
                if (err != error.StaleGeneration) return err;
            }
            if (!cand.snapshot().paused) return error.UnexpectedUnpaused;

            // Matching post-insertion identity + revocation version + routes + SNI activates cleanly.
            const activated = try cand.activate(.{
                .routes_generation = pub_res.generation,
                .sni_generation = sni_res.generation,
                .min_sni_hosts = 1,
                .identity_sha256 = post_sni_identity,
                .revocation_version = 2,
            });
            if (activated.paused) return error.StillPaused;
        }

        fn serve(self: *@This()) void {
            self.result = self.server.run(testing.allocator, testing.io, .{
                .start_paused = true,
                .drain_timeout_ms = 2_000,
                .mtls_provisioned_dir = self.prov_path,
                .routes_path = self.routes_path,
                .static_root = self.static_root,
                .unknown_sni = .reject_uncovered,
                .inherited_fds = self.set,
                .bound_port = &self.bound_port,
                .stop_requested = &self.stop_requested,
                .startup_lifecycle = lifecycle.StartupHook.bind(@This(), self, onStartup),
            });
            self.done.store(true, .release);
        }

        fn stop(self: *@This()) void {
            self.stop_requested.store(true, .release);
            self.server.beginDrain();
        }

        fn joinThread(self: *@This()) void {
            if (self.thread) |thr| {
                self.thread = null;
                thr.join();
            }
        }

        fn start(self: *@This()) !void {
            if (self.started) return error.AlreadyRunning;
            self.thread = std.Thread.spawn(.{}, serve, .{self}) catch |err| {
                _ = self.set.closeUnusedPosix();
                return err;
            };
            self.started = true;
            errdefer self.deinit();
            try waitUntilPortOrDone(testing.io, &self.bound_port, &self.done);
            if (self.done.load(.acquire)) {
                try self.join();
                return error.ServerExitedEarly;
            }
        }

        fn join(self: *@This()) !void {
            if (!self.started) return error.ServerNotStarted;
            if (self.thread == null) return self.result;
            waitUntilDone(testing.io, &self.done) catch |err| {
                self.stop();
                self.joinThread();
                return err;
            };
            self.joinThread();
            return self.result;
        }

        fn deinit(self: *@This()) void {
            if (!self.started) {
                _ = self.set.closeUnusedPosix();
                return;
            }
            if (self.thread == null) return;
            self.stop();
            self.joinThread();
        }
    };

    const set = try core_io.listen_fds.ActivationSet.fromSlice(&.{
        .{ .fd = try core_io.listen_fds.dupFdPosix(@intCast(supervisor.handle())), .name = "https" },
    });
    var runner = MtlsRunner{
        .server = server,
        .prov_path = prov_path,
        .static_root = static_root,
        .routes_path = routes_path,
        .sni_cert = &sni_cert,
        .set = set,
    };
    defer runner.deinit();
    try runner.start();

    const addr = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = supervisor.bound_addr.port };
    const allow_local = client.SsrfPolicy{ .allow_loopback = true };
    var wire_scratch: [16384]u8 = undefined;
    var resp_buf: [4096]u8 = undefined;

    // 1. Revoked client certificate (replayed during startup) is rejected with 403.
    const r_revoked = try client.requestTls13(io, addr, .{
        .request = .{ .host = "mtls.embed.test", .path = "/index.html", .ssrf_policy = allow_local, .read_timeout_ms = 2_000 },
        .server_name = "mtls.embed.test",
        .cacert_pem_path = ca_path,
        .cert_pem_path = rev_cert_path,
        .key_pem_path = rev_key_path,
    }, &wire_scratch, &resp_buf);
    try testing.expectEqual(@as(u16, 403), r_revoked.status);
    try testing.expectEqualStrings("client certificate revoked", r_revoked.body);

    // 2. Non-revoked client certificate is served normally.
    const r_allowed = try client.requestTls13(io, addr, .{
        .request = .{ .host = "mtls.embed.test", .path = "/index.html", .ssrf_policy = allow_local, .read_timeout_ms = 2_000 },
        .server_name = "mtls.embed.test",
        .cacert_pem_path = ca_path,
        .cert_pem_path = ok_cert_path,
        .key_pem_path = ok_key_path,
    }, &wire_scratch, &resp_buf);
    try testing.expectEqual(@as(u16, 200), r_allowed.status);
    try testing.expectEqualStrings("mtls-ok", r_allowed.body);

    server.beginDrain();
    try runner.join();
}

test "Server.run aborts before readiness if stop_requested or beginDrain wins after activate inside startup_lifecycle" {
    if (!build_options.enable_tls or builtin.os.tag == .windows) return error.SkipZigTest;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "root/incumbent");
    try tmp.dir.createDirPath(io, "root/candidate");
    try tmp.dir.writeFile(io, .{ .sub_path = "root/incumbent/index.html", .data = "incumbent" });
    try tmp.dir.writeFile(io, .{ .sub_path = "root/candidate/index.html", .data = "candidate" });
    try tmp.dir.writeFile(io, .{ .sub_path = "routes.json", .data = "{\"routes\":[]}" });

    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const static_root = root_buf[0..try tmp.dir.realPathFile(io, "root", &root_buf)];
    var routes_buf: [std.fs.max_path_bytes]u8 = undefined;
    const routes_path = routes_buf[0..try tmp.dir.realPathFile(io, "routes.json", &routes_buf)];

    var ca = try pki.x509.generateCa("Post-Activate Cancel CA", null, 1, 86400);
    defer ca.deinit();
    var sni_cert = try TestCert.issue(io, &ca, "app.embed.test", "DNS:app.embed.test", 40);
    defer sni_cert.deinit();

    var supervisor = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 32);
    defer supervisor.close(io);
    const port = supervisor.bound_addr.port;

    const IncumbentRunner = struct {
        server: *ingress.Server,
        routes_path: []const u8,
        static_root: []const u8,
        cert: *const TestCert,
        set: core_io.listen_fds.ActivationSet,
        bound_port: std.atomic.Value(u16) = .init(0),
        stop_requested: std.atomic.Value(bool) = .init(false),
        done: std.atomic.Value(bool) = .init(false),
        started: bool = false,
        result: anyerror!void = {},
        thread: ?std.Thread = null,

        fn onStartup(self: *@This(), cand: *lifecycle.Candidate) anyerror!void {
            const init_snap = cand.snapshot();
            const doc = "{\"routes\":[{\"host\":\"app.embed.test\",\"path_prefix\":\"/\",\"static_dir\":\"incumbent\"}]}";
            _ = try cand.applyRoutes(init_snap.routes_generation.?, "incumbent-boot", .{ .document = doc });
            _ = try cand.installSniPem("app.embed.test", self.cert.certPem(), self.cert.keyPem());
            _ = try cand.activate(try cand.snapshot().preconditions(1));
        }

        fn serve(self: *@This()) void {
            self.result = self.server.run(testing.allocator, testing.io, .{
                .start_paused = true,
                .drain_timeout_ms = 2_000,
                .routes_path = self.routes_path,
                .static_root = self.static_root,
                .unknown_sni = .reject_uncovered,
                .inherited_fds = self.set,
                .bound_port = &self.bound_port,
                .stop_requested = &self.stop_requested,
                .startup_lifecycle = lifecycle.StartupHook.bind(@This(), self, onStartup),
            });
            self.done.store(true, .release);
        }

        fn stop(self: *@This()) void {
            self.stop_requested.store(true, .release);
            self.server.beginDrain();
        }

        fn joinThread(self: *@This()) void {
            if (self.thread) |thr| {
                self.thread = null;
                thr.join();
            }
        }

        fn start(self: *@This()) !void {
            if (self.started) return error.AlreadyRunning;
            self.thread = std.Thread.spawn(.{}, serve, .{self}) catch |err| {
                _ = self.set.closeUnusedPosix();
                return err;
            };
            self.started = true;
            errdefer self.deinit();
            try waitUntilPortOrDone(testing.io, &self.bound_port, &self.done);
            if (self.done.load(.acquire)) {
                try self.join();
                return error.ServerExitedEarly;
            }
        }

        fn join(self: *@This()) !void {
            if (!self.started) return error.ServerNotStarted;
            if (self.thread == null) return self.result;
            waitUntilDone(testing.io, &self.done) catch |err| {
                self.stop();
                self.joinThread();
                return err;
            };
            self.joinThread();
            return self.result;
        }

        fn deinit(self: *@This()) void {
            if (!self.started) {
                _ = self.set.closeUnusedPosix();
                return;
            }
            if (self.thread == null) return;
            self.stop();
            self.joinThread();
        }
    };

    const CancelCandidateRunner = struct {
        server: *ingress.Server,
        routes_path: []const u8,
        static_root: []const u8,
        cert: *const TestCert,
        set: core_io.listen_fds.ActivationSet,
        bound_port: std.atomic.Value(u16) = .init(0),
        stop_requested: std.atomic.Value(bool) = .init(false),
        activated: std.atomic.Value(bool) = .init(false),
        release_hook: std.atomic.Value(bool) = .init(false),
        done: std.atomic.Value(bool) = .init(false),
        started: bool = false,
        result: anyerror!void = {},
        thread: ?std.Thread = null,

        fn onStartup(self: *@This(), cand: *lifecycle.Candidate) anyerror!void {
            const init_snap = cand.snapshot();
            const doc = "{\"routes\":[{\"host\":\"app.embed.test\",\"path_prefix\":\"/\",\"static_dir\":\"candidate\"}]}";
            _ = try cand.applyRoutes(init_snap.routes_generation.?, "cand-boot", .{ .document = doc });
            _ = try cand.installSniPem("app.embed.test", self.cert.certPem(), self.cert.keyPem());
            const active = try cand.activate(try cand.snapshot().preconditions(1));
            if (active.paused) return error.StillPaused;
            self.activated.store(true, .release);
            while (!self.release_hook.load(.acquire)) {
                testing.io.sleep(.fromMilliseconds(1), .awake) catch std.atomic.spinLoopHint();
            }
        }

        fn serve(self: *@This()) void {
            self.result = self.server.run(testing.allocator, testing.io, .{
                .start_paused = true,
                .drain_timeout_ms = 2_000,
                .routes_path = self.routes_path,
                .static_root = self.static_root,
                .unknown_sni = .reject_uncovered,
                .inherited_fds = self.set,
                .bound_port = &self.bound_port,
                .stop_requested = &self.stop_requested,
                .startup_lifecycle = lifecycle.StartupHook.bind(@This(), self, onStartup),
            });
            self.done.store(true, .release);
        }

        fn stop(self: *@This()) void {
            self.stop_requested.store(true, .release);
            self.server.beginDrain();
            self.release_hook.store(true, .release);
        }

        fn joinThread(self: *@This()) void {
            if (self.thread) |thr| {
                self.thread = null;
                thr.join();
            }
        }

        fn spawn(self: *@This()) !void {
            if (self.started) return error.AlreadyRunning;
            self.thread = std.Thread.spawn(.{}, serve, .{self}) catch |err| {
                _ = self.set.closeUnusedPosix();
                return err;
            };
            self.started = true;
        }

        fn waitActivated(self: *@This()) !void {
            for (0..400) |_| {
                if (self.activated.load(.acquire) or self.done.load(.acquire)) return;
                try testing.io.sleep(.fromMilliseconds(5), .awake);
            }
            return error.ServerStartTimeout;
        }

        fn join(self: *@This()) !void {
            if (!self.started) return error.ServerNotStarted;
            if (self.thread == null) return self.result;
            waitUntilDone(testing.io, &self.done) catch |err| {
                self.stop();
                self.joinThread();
                return err;
            };
            self.joinThread();
            return self.result;
        }

        fn deinit(self: *@This()) void {
            if (!self.started) {
                _ = self.set.closeUnusedPosix();
                return;
            }
            if (self.thread == null) return;
            self.stop();
            self.joinThread();
        }
    };

    // Start a healthy incumbent serving live TLS traffic on the shared supervisor socket.
    const incumbent_server = try testing.allocator.create(ingress.Server);
    defer testing.allocator.destroy(incumbent_server);
    incumbent_server.init();

    const inc_set = try core_io.listen_fds.ActivationSet.fromSlice(&.{
        .{ .fd = try core_io.listen_fds.dupFdPosix(@intCast(supervisor.handle())), .name = "https" },
    });
    var incumbent = IncumbentRunner{
        .server = incumbent_server,
        .routes_path = routes_path,
        .static_root = static_root,
        .cert = &sni_cert,
        .set = inc_set,
    };
    defer incumbent.deinit();
    try incumbent.start();

    const addr = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port };
    const allow_local = client.SsrfPolicy{ .allow_loopback = true };
    var wire_scratch: [16384]u8 = undefined;
    var resp_buf: [4096]u8 = undefined;

    const r0 = try client.requestTls13(io, addr, .{
        .request = .{ .host = "app.embed.test", .path = "/index.html", .ssrf_policy = allow_local, .read_timeout_ms = 2_000 },
        .server_name = "app.embed.test",
        .verify_peer = false,
    }, &wire_scratch, &resp_buf);
    try testing.expectEqual(@as(u16, 200), r0.status);
    try testing.expectEqualStrings("incumbent", r0.body);

    const cand_server = try testing.allocator.create(ingress.Server);
    defer testing.allocator.destroy(cand_server);
    cand_server.init();

    const CancelMode = enum { stop_flag, begin_drain };
    for ([_]CancelMode{ .stop_flag, .begin_drain }) |mode| {
        const cand_set = try core_io.listen_fds.ActivationSet.fromSlice(&.{
            .{ .fd = try core_io.listen_fds.dupFdPosix(@intCast(supervisor.handle())), .name = "https" },
        });
        var cand = CancelCandidateRunner{
            .server = cand_server,
            .routes_path = routes_path,
            .static_root = static_root,
            .cert = &sni_cert,
            .set = cand_set,
        };
        defer cand.deinit();
        try cand.spawn();
        try cand.waitActivated();
        try testing.expect(cand.activated.load(.acquire));
        try testing.expect(!cand.done.load(.acquire));
        try testing.expectEqual(@as(u16, 0), cand.bound_port.load(.acquire));

        switch (mode) {
            .stop_flag => cand.stop_requested.store(true, .release),
            .begin_drain => cand_server.beginDrain(),
        }
        cand.release_hook.store(true, .release);

        try testing.expectError(error.Draining, cand.join());
        try testing.expectEqual(@as(u16, 0), cand.bound_port.load(.acquire));
        try testing.expect(cand_server.control.isPaused());

        // The healthy incumbent remains unaffected and continues serving traffic.
        const r_inc = try client.requestTls13(io, addr, .{
            .request = .{ .host = "app.embed.test", .path = "/index.html", .ssrf_policy = allow_local, .read_timeout_ms = 2_000 },
            .server_name = "app.embed.test",
            .verify_peer = false,
        }, &wire_scratch, &resp_buf);
        try testing.expectEqual(@as(u16, 200), r_inc.status);
        try testing.expectEqualStrings("incumbent", r_inc.body);
    }

    incumbent_server.beginDrain();
    try incumbent.join();
}
