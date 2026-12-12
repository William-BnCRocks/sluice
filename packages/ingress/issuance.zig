//! One in-flight ACME order. Only the pump may publish its result.
const std = @import("std");
const core_io = @import("core_io");
const acme = @import("acme");
const client = @import("client");
const http_server = @import("http_server");
const h3 = @import("http_wire").quic_h3;
const x509 = @import("pki").x509;
const state = @import("server_state.zig");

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
            .address = .{ .ip_v4 = http_server.proxy.parseIpv4OrLocalhost(hp.host).?, .port = hp.port },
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

    fn wipe(self: *Candidate) void {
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
        if (cert.not_after_epoch <= now) return error.CertificateExpired;
        return cert;
    }

    fn install(self: *const Candidate, control: *state.Control, io: std.Io, dir: std.Io.Dir, domain: []const u8, pump: *state.ServerPump, slot: ?*h3.H3ContextSlot) !void {
        const now = std.Io.Clock.real.now(io).toSeconds();
        const chain = self.chain[0..self.chain_len];
        const key = self.key[0..self.key_len];
        const valid = try self.validate(domain, now);
        var identity = try x509.initServerIdentity(chain, key, now);
        defer identity.deinit();
        if (!std.mem.eql(u8, &valid.leaf_sha256, &identity.leaf_sha256)) return error.IdentityMismatch;

        const tcp = try pump.filter_ctx.prepareServerIdentity(&identity);
        errdefer tcp.discard();
        const quic = if (slot != null) try h3.initH3ServerContext() else null;
        errdefer if (quic) |ctx| h3.deinitH3ServerContext(ctx);
        if (quic) |ctx| try x509.copyServerCredentials(identity.ctx, ctx);

        // A post-rename sync failure cannot undo visibility. Finish both swaps.
        const published = try acme.storage.publishCertPairBefore(io, dir, chain, key, valid.not_after_epoch);
        if (published.sync_error) |err|
            std.debug.print("ACME generation published but directory sync failed: {t}\n", .{err});
        const generation = tcp.install(&pump.filter_ctx);
        if (quic) |ctx| slot.?.replace(io, ctx);
        control.lockState();
        defer control.unlockState();
        control.issuance.generation = generation;
        control.issuance.leaf_sha256 = valid.leaf_sha256;
        control.issuance.schedule(valid, std.Io.Clock.real.now(io).toSeconds(), .installed);
    }
};

pub const Issuer = struct {
    control: *state.Control,
    endpoint: Endpoint,
    dir: std.Io.Dir,
    ca_file: ?[]const u8,
    responder: acme.rfc8555.Http01Responder = .{},
    candidate: Candidate = .{},
    task: ?std.Io.Future(anyerror!void) = null,
    done: std.atomic.Value(bool) = .init(false),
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

    pub fn deinit(self: *Issuer, io: std.Io) void {
        if (self.task) |*task| task.cancel(io) catch {};
        self.candidate.wipe();
        self.dir.close(io);
    }

    pub fn tick(self: *Issuer, io: std.Io, pump: *state.ServerPump, slot: ?*h3.H3ContextSlot) void {
        if (self.task) |*task| {
            if (!self.done.load(.acquire)) return;
            defer self.candidate.wipe();
            const result = task.await(io);
            self.task = null;
            result catch |err| return self.fail(io, err);
            self.candidate.install(self.control, io, self.dir, self.endpoint.domain, pump, slot) catch |err| return self.fail(io, err);
            return;
        }
        const now = std.Io.Clock.real.now(io).toSeconds();
        self.control.lockState();
        const start = self.control.issuance.beginIfDue(now);
        self.control.unlockState();
        if (!start) return;
        self.done.store(false, .monotonic);
        self.task = io.concurrent(issue, .{ self, io, self.control.issuance.responder.? }) catch |err| return self.fail(io, err);
    }

    fn fail(self: *Issuer, io: std.Io, err: anyerror) void {
        std.debug.print("ACME issuance failed: {t}\n", .{err});
        self.control.lockState();
        defer self.control.unlockState();
        self.control.issuance.failed(err, std.Io.Clock.real.now(io).toSeconds());
    }

    fn issue(self: *Issuer, io: std.Io, responder: *acme.rfc8555.Http01Responder) anyerror!void {
        defer self.done.store(true, .release);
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
