//! One in-flight ACME order. The worker publishes to disk after the pump
//! prepares both listener contexts. Only the pump may change live listeners.
const std = @import("std");
const core_io = @import("core_io");
const acme = @import("acme");
const client = @import("client");
const http_server = @import("http_server");
const h3 = @import("http_wire").quic_h3;
const x509 = @import("pki").x509;
const state = @import("server_state.zig");
const TlsContext = http_server.tls_filter.Tls13BioFilter.Context;

pub const Endpoint = struct {
    host: []const u8,
    address: core_io.Address,
    domain: []const u8,

    pub fn init(spec: []const u8, domain: []const u8) !Endpoint {
        const hp = http_server.proxy.parseHostPort(spec) catch return error.InvalidAcmeHost;
        const name = try http_server.tls_filter.validateSniHost(domain);
        if (name[0] == '*' or name.len > acme.rfc8555.domain_bytes_max) return error.InvalidHost;
        return .{
            .host = hp.host,
            .address = .{ .ip_v4 = http_server.proxy.parseIpv4OrLocalhost(hp.host) orelse return error.InvalidAcmeHost, .port = hp.port },
            .domain = name,
        };
    }

    // Only the configured authority may receive signed requests.
    fn resolve(ctx: *anyopaque, host: []const u8, port: u16) !core_io.Address {
        const self: *const Endpoint = @ptrCast(@alignCast(ctx));
        if (self.address.port != port or !std.ascii.eqlIgnoreCase(self.host, host)) return error.UnexpectedAuthority;
        return self.address;
    }
};

const Candidate = struct {
    chain: [acme.rfc8555.cert_chain_bytes_max]u8 = undefined,
    chain_len: usize = 0,
    key: [acme.account_key.pem_bytes_max]u8 = undefined,
    key_len: usize = 0,
    valid: acme.activation.ValidatedCert = undefined,
    identity: ?x509.ServerIdentity = null,
    published: ?acme.storage.Rollback = null,

    fn wipe(self: *Candidate) void {
        if (self.identity) |*identity| identity.deinit();
        self.identity = null;
        self.published = null;
        std.crypto.secureZero(u8, &self.key);
        self.key_len = 0;
        self.chain_len = 0;
    }

    fn validate(self: *const Candidate, domain: []const u8, now: i64) !acme.activation.ValidatedCert {
        const cert = try acme.activation.validateCertPair(
            self.chain[0..self.chain_len],
            self.key[0..self.key_len],
            &.{domain},
            now,
            .{ .reject_self_issued = true },
        );
        if (cert.publicationDeadline() <= now) return error.CertificateExpired;
        return cert;
    }

    fn stage(self: *Candidate, io: std.Io, domain: []const u8) !void {
        const now = std.Io.Clock.real.now(io).toSeconds();
        self.valid = try self.validate(domain, now);
        self.identity = try x509.initServerIdentity(self.chain[0..self.chain_len], self.key[0..self.key_len], now);
        if (!std.mem.eql(u8, &self.valid.leaf_sha256, &self.identity.?.leaf_sha256)) return error.IdentityMismatch;
    }
};

const Prepared = struct {
    tcp: TlsContext.PreparedServer,
    quic: ?*anyopaque,

    fn init(ctx: *TlsContext, identity: *const x509.ServerIdentity, enable_quic: bool) !Prepared {
        const tcp = try ctx.prepareServerIdentity(identity);
        errdefer tcp.discard();
        const quic = if (enable_quic) try h3.initH3ServerContext() else null;
        errdefer if (quic) |next| h3.deinitH3ServerContext(next);
        if (quic) |next| try x509.copyServerCredentials(identity.ctx, next);
        return .{ .tcp = tcp, .quic = quic };
    }

    fn discard(self: Prepared) void {
        self.tcp.discard();
        if (self.quic) |next| h3.deinitH3ServerContext(next);
    }

    fn install(self: Prepared, control: *state.Control, io: std.Io, ctx: *TlsContext, slot: ?*h3.H3ContextSlot, valid: acme.activation.ValidatedCert) void {
        const generation = self.tcp.install(ctx);
        if (self.quic) |next| slot.?.replace(io, next);
        control.lockState();
        defer control.unlockState();
        control.issuance.generation = generation;
        control.issuance.leaf_sha256 = valid.leaf_sha256;
        control.issuance.schedule(valid, std.Io.Clock.real.now(io).toSeconds(), .installed);
    }
};

pub const Issuer = struct {
    const Phase = enum(u8) { ordering, ready, done };

    control: *state.Control,
    endpoint: Endpoint,
    dir: std.Io.Dir,
    ca_file: ?[]const u8,
    responder: acme.rfc8555.Http01Responder = .{},
    candidate: Candidate = .{},
    task: ?std.Io.Future(anyerror!void) = null,
    // Only the worker advances phase. The pump answers exactly once per
    // candidate. Neither side mutates the candidate until the worker joins.
    phase: std.atomic.Value(Phase) = .init(.ordering),
    answered: std.Io.Event = .unset,
    rejected: ?anyerror = null,
    prepared: ?Prepared = null,
    rollback: ?acme.storage.Rollback = null,
    retry_restore_ns: i96 = 0,
    driver: acme.driver.Driver = undefined,

    /// Called before listeners start. The pointer can change between loading
    /// the listener and reading the pair, so compare the installed leaf too.
    pub fn restoreSchedule(self: *Issuer, io: std.Io) void {
        const status = &self.control.issuance;
        status.phase = .queued;
        const candidate = &self.candidate;
        defer candidate.wipe();
        const pair = acme.storage.loadCertPair(io, self.dir, &candidate.chain, &candidate.key) catch return;
        candidate.chain_len = pair.cert_len;
        candidate.key_len = pair.key_len;
        const now = std.Io.Clock.real.now(io).toSeconds();
        const cert = candidate.validate(self.endpoint.domain, now) catch return;
        if (std.mem.eql(u8, &cert.leaf_sha256, &status.leaf_sha256)) status.schedule(cert, now, .restored);
    }

    pub fn deinit(self: *Issuer, io: std.Io, ctx: *TlsContext, slot: ?*h3.H3ContextSlot) void {
        // A canceled future can still return success if publication won
        // the race. The listener owners must remain alive through this join.
        if (self.task) |*task| {
            const result = if (self.rollback != null) task.await(io) else task.cancel(io);
            self.finish(io, ctx, slot, result);
        }
        // No pump is running now. A late join may itself require rollback,
        // even when the worker pool is unavailable during shutdown.
        if (self.rollback) |token| self.finishRollback(io, token.restore(io, self.dir));
        self.candidate.wipe();
        self.dir.close(io);
    }

    pub fn publishing(self: *const Issuer) bool {
        return self.prepared != null or self.rollback != null;
    }

    pub fn tick(self: *Issuer, io: std.Io, ctx: *TlsContext, slot: ?*h3.H3ContextSlot) void {
        if (self.task) |*task| {
            switch (self.phase.load(.acquire)) {
                .ordering => {},
                .ready => {
                    if (self.prepared != null or self.rejected != null) return;
                    defer self.answered.set(io);
                    self.prepared = Prepared.init(ctx, &self.candidate.identity.?, slot != null) catch |err| {
                        self.rejected = err;
                        return;
                    };
                },
                .done => self.finish(io, ctx, slot, task.await(io)),
            }
            return;
        }
        // Reuse the single task slot. While it is unavailable, keep the
        // rollback pending and defer both new orders and manual reloads.
        if (self.rollback) |token| {
            if (std.Io.Clock.awake.now(io).nanoseconds < self.retry_restore_ns) return;
            self.phase.store(.ordering, .monotonic);
            self.task = io.concurrent(restore, .{ self, io, token }) catch return self.retryRestore(io);
            return;
        }
        const now = std.Io.Clock.real.now(io).toSeconds();
        self.control.lockState();
        const start = self.control.issuance.beginIfDue(now);
        self.control.unlockState();
        if (!start) return;
        self.phase.store(.ordering, .monotonic);
        self.answered = .unset;
        self.task = io.concurrent(issue, .{ self, io, self.control.issuance.responder.? }) catch |err| return self.fail(io, err);
    }

    fn finish(self: *Issuer, io: std.Io, ctx: *TlsContext, slot: ?*h3.H3ContextSlot, result: anyerror!void) void {
        self.task = null;
        if (self.rollback != null) {
            result catch |err| {
                if (err == error.WouldBlock) return self.retryRestore(io);
            };
            return self.finishRollback(io, result);
        }
        defer self.candidate.wipe();
        defer self.prepared = null;
        defer self.rejected = null;
        result catch |err| {
            if (self.prepared) |prepared| prepared.discard();
            if (err != error.Canceled) self.fail(io, err);
            return;
        };
        // Directory sync and pump pickup both happen after the rename.
        // Keep the old listeners if the verified path expired in between.
        if (std.Io.Clock.real.now(io).toSeconds() >= self.candidate.valid.publicationDeadline()) {
            self.prepared.?.discard();
            self.rollback = self.candidate.published.?;
            return;
        }
        self.prepared.?.install(self.control, io, ctx, slot, self.candidate.valid);
    }

    fn restore(self: *Issuer, io: std.Io, token: acme.storage.Rollback) anyerror!void {
        defer self.phase.store(.done, .release);
        try token.restore(io, self.dir);
    }

    fn retryRestore(self: *Issuer, io: std.Io) void {
        self.retry_restore_ns = std.Io.Clock.awake.now(io).nanoseconds +| 100 * std.time.ns_per_ms;
    }

    fn finishRollback(self: *Issuer, io: std.Io, result: anyerror!void) void {
        self.rollback = null;
        self.retry_restore_ns = 0;
        result catch |err| return self.fail(io, err);
        self.fail(io, error.CertificateExpired);
    }

    fn fail(self: *Issuer, io: std.Io, err: anyerror) void {
        std.debug.print("ACME issuance failed: {t}\n", .{err});
        self.control.lockState();
        defer self.control.unlockState();
        self.control.issuance.failed(err, std.Io.Clock.real.now(io).toSeconds());
    }

    fn issue(self: *Issuer, io: std.Io, responder: *acme.rfc8555.Http01Responder) anyerror!void {
        defer self.phase.store(.done, .release);
        try self.order(io, responder);
        try self.publish(io);
    }

    fn publish(self: *Issuer, io: std.Io) !void {
        const candidate = &self.candidate;
        try candidate.stage(io, self.endpoint.domain);
        self.phase.store(.ready, .release);
        try self.answered.wait(io);
        if (self.rejected) |err| return err;
        const published = try acme.storage.publishCertPairBefore(
            io,
            self.dir,
            candidate.chain[0..candidate.chain_len],
            candidate.key[0..candidate.key_len],
            candidate.valid.publicationDeadline(),
        );
        candidate.published = published.rollback;
        // Once the pointer moved, even cancellation during directory sync
        // must report success so that the pump swaps both prepared contexts.
        if (published.sync_error) |err|
            std.debug.print("ACME generation published but directory sync failed: {t}\n", .{err});
    }

    fn order(self: *Issuer, io: std.Io, responder: *acme.rfc8555.Http01Responder) !void {
        var account = try acme.storage.loadOrCreateAccountKey(io, self.dir);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&account));
        var domain_buf: [acme.rfc8555.domain_bytes_max + 1]u8 = undefined;
        const domain = try std.fmt.bufPrintSentinel(&domain_buf, "{s}", .{self.endpoint.domain}, 0);
        var der: [acme.rfc8555.csr_der_bytes_max]u8 = undefined;
        const csr = try x509.generateCsrDer(domain.ptr, &der);
        defer x509.c.EVP_PKEY_free(csr.pkey);

        var url: [acme.rfc8555.url_bytes_max]u8 = undefined;
        const directory = try std.fmt.bufPrint(&url, "https://{s}:{d}/directory", .{ self.endpoint.host, self.endpoint.address.port });
        var transport = acme.tls_transport.ClientTlsTransport(client){
            .io = io,
            .resolver = .{ .ctx = &self.endpoint, .resolveFn = Endpoint.resolve },
            .options = .{
                .cacert_pem_path = self.ca_file,
                .ssrf_policy = .{ .allow_loopback = true, .allow_rfc1918 = true },
                .total_timeout_ms = 5000,
            },
        };
        var order_id: u64 = undefined;
        io.random(std.mem.asBytes(&order_id));
        var challenges = acme.challenge.Http01ResponderSink{
            .responder = responder,
            .order_id = order_id,
            .deadline_ns = std.math.maxInt(i64),
        };
        var pacer = acme.pacer.IoPacer{ .io = io };
        try self.driver.init(.{
            .directory_url = directory,
            .identifiers = &.{domain},
            .csr_der = der[0..csr.der_len],
            .account_key = &account,
        }, transport.transport(), challenges.sink(), pacer.pacer());
        const result = self.driver.run() catch |err| {
            if (self.driver.last_transport_error) |cause| return cause;
            if (self.driver.last_challenge_error) |cause| return cause;
            return err;
        };
        const chain = result.certificate_chain_pem;
        @memcpy(self.candidate.chain[0..chain.len], chain);
        self.candidate.chain_len = chain.len;
        self.candidate.key_len = (try x509.exportKeyPem(csr.pkey, &self.candidate.key)).len;
    }
};

pub fn recordInstalled(control: *state.Control, pump: *state.ServerPump, generation: u64) !void {
    const hash = try x509.serverIdentityLeafSha256(pump.filter_ctx.ssl_ctx.?);
    control.lockState();
    defer control.unlockState();
    control.issuance.generation = generation;
    control.issuance.leaf_sha256 = hash;
}

test "ACME clock uses leaf jitter, restores overdue orders and throttles late replacements" {
    const t = std.testing;
    var cert = acme.activation.ValidatedCert{
        .not_before_epoch = 1000,
        .not_after_epoch = 4000,
        .chain_not_after_epoch = 3500,
        .chain_len = 1,
        .leaf_sha256 = @splat(0),
    };
    var status = state.Issuance{};
    try t.expect(!status.beginIfDue(2000));
    status.schedule(cert, 2000, .installed);
    try t.expectEqual(@as(i64, 3000), status.next_attempt_epoch.?);
    cert.leaf_sha256[7] = 23;
    status.schedule(cert, 2000, .installed);
    try t.expectEqual(@as(i64, 2977), status.next_attempt_epoch.?);
    try t.expect(!status.beginIfDue(2976));
    try t.expect(status.beginIfDue(2977));
    try t.expect(!status.beginIfDue(2978));
    try t.expect(status.next_attempt_epoch == null);
    status.schedule(cert, 3100, .installed);
    try t.expect(!status.beginIfDue(3159));
    try t.expect(status.beginIfDue(3160));
    status.schedule(cert, 3980, .installed);
    try t.expect(!status.beginIfDue(3989));
    try t.expect(status.beginIfDue(3990));
    status.schedule(cert, 3100, .restored);
    try t.expect(status.beginIfDue(3100));
}

test "ACME retries back off to one hour, permit manual override and reset after success" {
    const t = std.testing;
    var status = state.Issuance{ .phase = .queued };
    var now: i64 = 1000;
    for ([_]i64{ 60, 120, 240, 480, 960, 1920, 3600, 3600 }) |delay| {
        try t.expect(status.beginIfDue(now));
        try t.expect(status.failure == null);
        status.failed(error.AcmeFailed, now);
        now += delay;
        try t.expectEqual(now, status.next_attempt_epoch.?);
        try t.expect(!status.beginIfDue(now - 1));
    }
    try t.expectEqual(@as(u16, 202), status.request().status);
    try t.expect(status.next_attempt_epoch == null);
    try t.expect(status.beginIfDue(now - 100));
    try t.expectEqual(@as(u16, 409), status.request().status);
    status.schedule(.{
        .not_before_epoch = now - 100,
        .not_after_epoch = now + 1000,
        .chain_len = 1,
        .leaf_sha256 = @splat(0),
    }, now, .installed);
    try t.expectEqual(@as(u16, 202), status.request().status);
    try t.expect(status.beginIfDue(now));
    status.failed(error.AcmeFailed, now);
    try t.expectEqual(now + 60, status.next_attempt_epoch.?);
}

test "IPv6 proxy authority syntax does not enable IPv6 ACME issuers" {
    try std.testing.expectError(error.InvalidAcmeHost, Endpoint.init("[::1]:14000", "app.test"));
}

test "matching localhost bootstrap certificate still needs issuance" {
    if (!@import("build_options").enable_tls) return;
    var pair = try x509.issueLeaf(null, "localhost", "DNS:localhost", .server_auth, 1, 86400);
    defer pair.deinit();
    var candidate = Candidate{};
    defer candidate.wipe();
    candidate.chain_len = (try x509.exportCertPem(pair.cert, &candidate.chain)).len;
    candidate.key_len = (try x509.exportKeyPem(pair.pkey, &candidate.key)).len;
    const now = std.Io.Clock.real.now(std.testing.io).toSeconds();
    try std.testing.expectError(error.UntrustedIssuer, candidate.validate("localhost", now));
}

test "ACME preserves the live pair on cancellation or expiry and installs a valid publication" {
    if (!@import("build_options").enable_tls) return;
    const t = std.testing;
    const io = t.io;
    const Worker = struct {
        fn run(owner: *Issuer, worker_io: std.Io) anyerror!void {
            defer owner.phase.store(.done, .release);
            try owner.publish(worker_io);
        }

        fn wait(owner: *Issuer, phase: Issuer.Phase) !void {
            for (0..5000) |_| {
                const current = owner.phase.load(.acquire);
                if (current == phase) return;
                if (current == .done) return error.UnexpectedWorkerExit;
                try std.testing.io.sleep(.fromMilliseconds(1), .awake);
            }
            return error.WorkerTimeout;
        }
    };
    var ca = try x509.generateCa("issuer", null, 1, 86400);
    defer ca.deinit();
    var leaf = try x509.issueLeaf(&ca, "example.test", "DNS:example.test", .server_auth, 2, 3600);
    defer leaf.deinit();
    const control = try t.allocator.create(state.Control);
    defer t.allocator.destroy(control);
    control.* = .{};
    const owner = try t.allocator.create(Issuer);
    defer t.allocator.destroy(owner);
    var ctx = try TlsContext.init(io, .{ .enable_h2 = false });
    defer ctx.deinit();
    var quic: ?h3.H3ContextSlot = if (@import("build_options").enable_quic) .{ .current = try h3.initH3ServerContext() } else null;
    defer if (quic) |slot| h3.deinitH3ServerContext(slot.current);
    const slot: ?*h3.H3ContextSlot = if (quic) |*s| s else null;
    const initial = ctx.cert_generation;
    const Scenario = enum { cancel, expired_chain, expired_at_shutdown, install };
    for ([_]Scenario{ .cancel, .expired_chain, .expired_at_shutdown, .install }) |scenario| {
        control.issuance = .{ .phase = .issuing };
        const prior_quic = if (slot) |live| live.current else null;
        const prior_tcp = ctx.ssl_ctx;
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try acme.storage.saveCertPairAtomic(io, tmp.dir, "old-cert", "old-key");
        owner.* = .{
            .control = control,
            .endpoint = try Endpoint.init("127.0.0.1:443", "example.test"),
            .ca_file = null,
            .dir = try tmp.dir.openDir(io, ".", .{}),
        };
        const candidate = &owner.candidate;
        {
            defer owner.deinit(io, &ctx, slot);
            candidate.chain_len = (try x509.exportCertPem(leaf.cert, &candidate.chain)).len;
            candidate.key_len = (try x509.exportKeyPem(leaf.pkey, &candidate.key)).len;
            owner.task = try io.concurrent(Worker.run, .{ owner, io });
            try Worker.wait(owner, .ready);
            if (scenario != .cancel) {
                owner.tick(io, &ctx, slot);
                try t.expect(owner.publishing());
                try Worker.wait(owner, .done);
                // Simulate expiry after the rename without sleeping until
                // a real certificate expires. The worker has finished writing.
                if (scenario == .expired_chain) {
                    candidate.valid.chain_not_after_epoch = 0;
                    owner.tick(io, &ctx, slot);
                    try t.expect(owner.rollback != null and owner.publishing());
                    // Contention must retain the same rollback and keep
                    // manual reloads deferred until the next attempt.
                    const token = owner.rollback.?;
                    owner.finish(io, &ctx, slot, error.WouldBlock);
                    try t.expectEqual(token, owner.rollback.?);
                    try t.expect(owner.retry_restore_ns != 0 and owner.publishing());
                    owner.retry_restore_ns = 0;
                    owner.tick(io, &ctx, slot);
                    try Worker.wait(owner, .done);
                    owner.tick(io, &ctx, slot);
                    try t.expect(!owner.publishing());
                } else if (scenario == .expired_at_shutdown) {
                    candidate.valid.not_after_epoch = 0;
                }
            }
            // Neither the worker nor the preparation step can swap a listener.
            try t.expectEqual(initial, ctx.cert_generation);
        }
        try t.expect(owner.task == null and !owner.publishing());
        try t.expect(candidate.identity == null and std.mem.allEqual(u8, &candidate.key, 0));
        var pem: [4096]u8 = undefined;
        var key: [4096]u8 = undefined;
        defer std.crypto.secureZero(u8, &key);
        const pair = try acme.storage.loadCertPair(io, tmp.dir, &pem, &key);
        if (scenario == .install) {
            try t.expectEqual(initial + 1, ctx.cert_generation);
            try t.expectEqualStrings(candidate.chain[0..pair.cert_len], pem[0..pair.cert_len]);
            try t.expectEqual(candidate.valid.leaf_sha256, try x509.serverIdentityLeafSha256(ctx.ssl_ctx.?));
            if (slot) |live| try t.expectEqual(candidate.valid.leaf_sha256, try x509.serverIdentityLeafSha256(live.current));
        } else {
            try t.expectEqual(initial, ctx.cert_generation);
            try t.expect(ctx.ssl_ctx == prior_tcp);
            if (slot) |live| try t.expect(live.current == prior_quic.?);
            try t.expectEqualStrings("old-cert", pem[0..pair.cert_len]);
            try t.expectEqualStrings("old-key", key[0..pair.key_len]);
            if (scenario != .cancel) {
                try t.expectEqual(.failed, control.issuance.phase);
                const failure = control.issuance.failure orelse return error.MissingIssuanceFailure;
                try t.expect(failure == error.CertificateExpired);
                try t.expect(control.issuance.next_attempt_epoch != null);
            }
        }
    }
}
