const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const core_io = @import("core_io");
const http_server = @import("http_server");
const http_wire = @import("http_wire");
const pki = @import("pki");
const tls = @import("tls");
const tls_stream = @import("tls_stream.zig");

const t = std.testing;
const net = std.Io.net;
const listen_fds = core_io.listen_fds;
const Tls13BioFilter = http_server.tls_filter.Tls13BioFilter;
const Listener = tls_stream.Listener(4);
const c = if (build_options.enable_tls) http_wire.c_cores.c else struct {};

const posix = builtin.os.tag != .windows and builtin.os.tag != .freestanding;
const sni_host = "svc.test";
const upstream: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 9 } };

const Pem = struct {
    cert_buf: [4096]u8 = undefined,
    key_buf: [4096]u8 = undefined,
    cert: []const u8 = "",
    key: []const u8 = "",

    fn issue(self: *Pem, cn: [*:0]const u8, san: [*:0]const u8, serial: c_long) !void {
        var leaf = try pki.x509.issueLeaf(null, cn, san, .server_auth, serial, 3600);
        defer leaf.deinit();
        self.cert = try pki.x509.exportCertPem(leaf.cert, &self.cert_buf);
        self.key = try pki.x509.exportKeyPem(leaf.pkey, &self.key_buf);
    }

    /// A leaf valid for an hour followed by an issuer that expires after `issuer_ttl` seconds.
    fn issueChained(self: *Pem, san: [*:0]const u8, serial: c_long, issuer_ttl: c_long) !void {
        var issuer = try pki.x509.generateCa("stream issuer", null, serial, issuer_ttl);
        defer issuer.deinit();
        var leaf = try pki.x509.issueLeaf(&issuer, sni_host, san, .server_auth, serial + 1, 3600);
        defer leaf.deinit();
        const leaf_pem = try pki.x509.exportCertPem(leaf.cert, &self.cert_buf);
        var issuer_buf: [2048]u8 = undefined;
        const issuer_pem = try pki.x509.exportCertPem(issuer.cert, &issuer_buf);
        if (leaf_pem.len + issuer_pem.len > self.cert_buf.len) return error.NoSpaceLeft;
        @memcpy(self.cert_buf[leaf_pem.len..][0..issuer_pem.len], issuer_pem);
        self.cert = self.cert_buf[0 .. leaf_pem.len + issuer_pem.len];
        self.key = try pki.x509.exportKeyPem(leaf.pkey, &self.key_buf);
    }

    fn wipe(self: *Pem) void {
        std.crypto.secureZero(u8, &self.key_buf);
    }
};

fn loopback(port: u16) net.IpAddress {
    return .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = port } };
}

fn config(name: []const u8, listen: net.IpAddress) tls_stream.Config {
    return .{ .name = name, .listen = listen, .upstream = upstream, .sni_host = sni_host };
}

/// A listening loopback socket the test owns, standing in for an inherited one.
const Shared = struct {
    owner: core_io.os_driver.TcpListener,

    fn open(io: std.Io) !Shared {
        return .{ .owner = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16) };
    }

    fn ip(self: *const Shared) net.IpAddress {
        return self.owner.boundIp();
    }

    fn dup(self: *const Shared) !i32 {
        return listen_fds.dupFdPosix(@intCast(self.owner.handle()));
    }

    fn close(self: *Shared, io: std.Io) void {
        self.owner.close(io);
    }
};

/// Completes an in-memory handshake against `ctx` and reports whether it was served.
fn handshakeServed(ctx: *Tls13BioFilter.Context, sni: ?[:0]const u8) !bool {
    var srv = try Tls13BioFilter.ConnState.init(ctx);
    defer srv.deinit();
    const cli_ctx_raw = try tls.ctx.createClientCtx(.{ .verify_peer = false, .insecure_skip_verify = true });
    defer tls.ctx.freeCtx(cli_ctx_raw);
    const cli_ssl = c.SSL_new(@ptrCast(@alignCast(cli_ctx_raw))) orelse return error.SslInitFailed;
    defer c.SSL_free(cli_ssl);
    if (sni) |name| _ = c.SSL_set_tlsext_host_name(cli_ssl, name.ptr);
    var cli_int: ?*c.BIO = null;
    var cli_net: ?*c.BIO = null;
    if (c.BIO_new_bio_pair(&cli_int, 16384, &cli_net, 16384) != 1) return error.BioInitFailed;
    defer _ = c.BIO_free(cli_net);
    c.SSL_set_bio(cli_ssl, cli_int, cli_int);
    c.SSL_set_connect_state(cli_ssl);

    var buf: [4096]u8 = undefined;
    var srv_done = false;
    var cli_done = false;
    for (0..64) |_| {
        if (!cli_done and c.SSL_do_handshake(cli_ssl) == 1) cli_done = true;
        while (true) {
            const n = c.BIO_read(cli_net, &buf, buf.len);
            if (n <= 0) break;
            _ = srv.feedRaw(buf[0..@intCast(n)]);
        }
        if (!srv_done) switch (srv.stepHandshake()) {
            .ready => srv_done = true,
            .want_io => {},
            .err => return false,
        };
        while (true) {
            const n = srv.drainRaw(&buf);
            if (n == 0) break;
            _ = c.BIO_write(cli_net, &buf, @intCast(n));
        }
        if (srv_done and cli_done) return true;
    }
    return false;
}

fn stepBoth(io: std.Io, a: *Listener, b: *Listener, rounds: usize) !void {
    for (0..rounds) |_| {
        try a.step(io, 5);
        try b.step(io, 5);
    }
}

fn stepUntilActive(io: std.Io, l: *Listener, want: usize) !void {
    for (0..400) |_| {
        if (l.activeCount() == want) return;
        try l.step(io, 5);
    }
    return error.Timeout;
}

test "configuration is validated before any socket or TLS state exists" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    const io = t.io;
    var pem: Pem = .{};
    defer pem.wipe();
    try pem.issue(sni_host, "DNS:svc.test,DNS:*.wild.test", 1);
    const l = try t.allocator.create(Listener);
    defer t.allocator.destroy(l);

    const Case = struct { cfg: tls_stream.Config, err: anyerror };
    const base = config("edge", loopback(0));
    var cases: [20]Case = undefined;
    for (&cases) |*case| case.* = .{ .cfg = base, .err = error.Unset };
    cases[0].cfg.name = "";
    cases[0].err = error.InvalidName;
    cases[1].cfg.name = "a:b";
    cases[1].err = error.InvalidName;
    cases[2].cfg.name = "a\nb";
    cases[2].err = error.InvalidName;
    const long_name: [256]u8 = @splat('n');
    cases[3].cfg.name = &long_name;
    cases[3].err = error.InvalidName;
    cases[4].cfg.sni_host = "*.wild.test";
    cases[4].err = error.InvalidSniHost;
    cases[5].cfg.sni_host = "bad_host";
    cases[5].err = error.InvalidSniHost;
    cases[6].cfg.upstream = loopback(0);
    cases[6].err = error.InvalidUpstream;
    cases[7].cfg.upstream = .{ .ip6 = .{ .bytes = @splat(0), .port = 80 } };
    cases[7].err = error.InvalidUpstream;
    cases[8].cfg.listen = upstream;
    cases[8].err = error.UpstreamIsListener;
    cases[9].cfg.timeouts.handshake_ms = 0;
    cases[9].err = error.InvalidTimeouts;
    cases[10].cfg.timeouts.connect_ms = 0;
    cases[10].err = error.InvalidTimeouts;
    cases[11].cfg.timeouts.idle_ms = std.math.maxInt(u32);
    cases[11].err = error.InvalidTimeouts;
    cases[12].cfg.drain_timeout_ms = 0;
    cases[12].err = error.InvalidDrainTimeout;
    cases[13].cfg.sni_host = "other.test";
    cases[13].err = error.CertHostMismatch;
    cases[14].cfg.sni_host = "";
    cases[14].err = error.InvalidSniHost;
    cases[15].cfg.timeouts.shutdown_ms = 0;
    cases[15].err = error.InvalidTimeouts;
    cases[16].cfg.listen = .{ .ip4 = .{ .bytes = @splat(0), .port = upstream.getPort() } };
    cases[16].err = error.UpstreamIsListener;
    cases[17].cfg.listen = .{ .ip6 = .{ .bytes = @splat(0), .port = 465 } };
    cases[17].cfg.upstream = .{ .ip6 = .loopback(465) };
    cases[17].err = error.UpstreamIsListener;
    cases[18].cfg.listen = loopback(995);
    cases[18].cfg.upstream = .{ .ip6 = .{
        .bytes = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 127, 0, 0, 1 },
        .port = 995,
    } };
    cases[18].err = error.UpstreamIsListener;
    // A ::1 listener with scope 0 also accepts ::1 addressed with a scope.
    cases[19].cfg.listen = .{ .ip6 = .loopback(993) };
    cases[19].cfg.upstream = .{ .ip6 = .{ .bytes = net.Ip6Address.loopback(0).bytes, .port = 993, .interface = .{ .index = 1 } } };
    cases[19].err = error.UpstreamIsListener;
    for (cases) |case| {
        try t.expectError(case.err, l.initInPlace(io, case.cfg, null, pem.cert, pem.key));
    }
    // A key that does not match the chain is refused.
    var other: Pem = .{};
    defer other.wipe();
    try other.issue(sni_host, "DNS:svc.test", 2);
    try t.expect(std.meta.isError(l.initInPlace(io, base, null, pem.cert, other.key)));
}

test "only the exact configured name is served; absent and other names are refused" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    const io = t.io;
    var pem: Pem = .{};
    defer pem.wipe();
    try pem.issue(sni_host, "DNS:svc.test,DNS:alt.test,DNS:*.wild.test", 3);
    const l = try t.allocator.create(Listener);
    defer t.allocator.destroy(l);
    // Trailing dot and case are canonicalized; borrowed slices are not retained.
    var name_buf = "edge".*;
    var host_buf = "SVC.Test.".*;
    var cfg = config(&name_buf, loopback(0));
    cfg.sni_host = &host_buf;
    try l.initInPlace(io, cfg, null, pem.cert, pem.key);
    defer l.deinit(io);
    const before = try l.stamp();
    @memset(&name_buf, 'x');
    @memset(&host_buf, 'x');
    try t.expectEqual(before, try l.stamp());

    try t.expectEqual(@as(usize, 1), l.ctx.sniHostCount());
    try t.expect(try handshakeServed(&l.ctx, "svc.test"));
    try t.expect(try handshakeServed(&l.ctx, "SVC.TEST"));
    try t.expect(!try handshakeServed(&l.ctx, null));
    try t.expect(!try handshakeServed(&l.ctx, "alt.test"));
    try t.expect(!try handshakeServed(&l.ctx, "a.wild.test"));
    try t.expect(!try handshakeServed(&l.ctx, "*.svc.test"));
    try t.expect(!try handshakeServed(&l.ctx, "x.svc.test"));

    // A wildcard certificate may cover the exact configured name.
    const w = try t.allocator.create(Listener);
    defer t.allocator.destroy(w);
    var wcfg = config("wild", loopback(0));
    wcfg.sni_host = "a.wild.test";
    try w.initInPlace(io, wcfg, null, pem.cert, pem.key);
    defer w.deinit(io);
    try t.expect(try handshakeServed(&w.ctx, "a.wild.test"));
    try t.expect(!try handshakeServed(&w.ctx, "b.wild.test"));
}

test "bound listener starts paused, accepts nothing until activated, and pauses independently" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    const io = t.io;
    var pem: Pem = .{};
    defer pem.wipe();
    try pem.issue(sni_host, "DNS:svc.test", 4);
    const a = try t.allocator.create(Listener);
    defer t.allocator.destroy(a);
    const b = try t.allocator.create(Listener);
    defer t.allocator.destroy(b);
    try a.initInPlace(io, config("a", loopback(0)), null, pem.cert, pem.key);
    defer a.deinit(io);
    try b.initInPlace(io, config("b", loopback(0)), null, pem.cert, pem.key);
    defer b.deinit(io);
    try t.expect(a.boundIp().getPort() != 0);
    try t.expect(a.boundIp().getPort() != b.boundIp().getPort());

    var to_a = try core_io.os_driver.TcpStream.connectIp(io, a.boundIp());
    defer to_a.close(io);
    var to_b = try core_io.os_driver.TcpStream.connectIp(io, b.boundIp());
    defer to_b.close(io);
    try stepBoth(io, a, b, 10);
    try t.expectEqual(@as(usize, 0), a.activeCount());
    try t.expectEqual(@as(usize, 0), b.activeCount());

    try a.activate(io, try a.stamp());
    try stepUntilActive(io, a, 1);
    try stepBoth(io, a, b, 10);
    try t.expectEqual(@as(usize, 0), b.activeCount());

    // Pausing stops accepts but keeps the established session.
    a.pause();
    var late = try core_io.os_driver.TcpStream.connectIp(io, a.boundIp());
    defer late.close(io);
    try stepBoth(io, a, b, 10);
    try t.expectEqual(@as(usize, 1), a.activeCount());
    try b.activate(io, try b.stamp());
    try stepUntilActive(io, b, 1);
    try t.expectEqual(@as(usize, 1), a.activeCount());
    try a.activate(io, try a.stamp());
    try stepUntilActive(io, a, 2);

    // Each listener's stamp is bound to its own name and endpoint.
    try t.expect(!std.mem.eql(u8, &(try a.stamp()), &(try b.stamp())));
    a.pause();
    try t.expectError(error.StampMismatch, a.activate(io, try b.stamp()));
}

test "independent preparations on one inherited socket share a stamp and hand over by drain" {
    if (comptime !build_options.enable_tls or !posix) return error.SkipZigTest;
    const io = t.io;
    var pem: Pem = .{};
    defer pem.wipe();
    try pem.issue(sni_host, "DNS:svc.test,DNS:alt.test", 5);
    var shared = try Shared.open(io);
    defer shared.close(io);
    const cfg = config("edge", shared.ip());

    const old = try t.allocator.create(Listener);
    defer t.allocator.destroy(old);
    const new = try t.allocator.create(Listener);
    defer t.allocator.destroy(new);
    const old_fd = try shared.dup();
    var old_set = try listen_fds.ActivationSet.fromSlice(&.{.{ .fd = old_fd, .name = "edge" }});
    defer _ = old_set.closeUnusedPosix();
    try old.initInPlace(io, cfg, &old_set, pem.cert, pem.key);
    defer old.deinit(io);
    try t.expect(old_set.isAdopted(0));
    try t.expectEqual(@as(u32, 0), old_set.closeUnusedPosix());
    const new_fd = try shared.dup();
    var new_set = try listen_fds.ActivationSet.fromSlice(&.{.{ .fd = new_fd, .name = "edge" }});
    defer _ = new_set.closeUnusedPosix();
    try new.initInPlace(io, cfg, &new_set, pem.cert, pem.key);
    defer new.deinit(io);
    try t.expectEqual(try old.stamp(), try new.stamp());
    try t.expectEqualDeep(shared.ip(), new.boundIp());

    try old.activate(io, try old.stamp());
    var first = try core_io.os_driver.TcpStream.connectIp(io, shared.ip());
    var first_open = true;
    defer if (first_open) first.close(io);
    try stepUntilActive(io, old, 1);
    try stepBoth(io, old, new, 5);
    try t.expectEqual(@as(usize, 0), new.activeCount());

    // Both generations must leave the next connection in the backlog until
    // the candidate takes ownership with the predecessor's stamp.
    old.pause();
    var second = try core_io.os_driver.TcpStream.connectIp(io, shared.ip());
    defer second.close(io);
    try stepBoth(io, old, new, 5);
    try t.expectEqual(@as(usize, 1), old.activeCount());
    try t.expectEqual(@as(usize, 0), new.activeCount());
    try new.activate(io, try old.stamp());
    old.beginDrain(io);
    try t.expect(!core_io.listen_fds.isFdOpenPosix(old_fd) or old_fd == new_fd);
    try t.expect(!old.isDrained());
    try t.expectError(error.Draining, old.activate(io, try old.stamp()));
    old.pause();
    try stepUntilActive(io, new, 1);
    try stepBoth(io, old, new, 5);
    try t.expectEqual(@as(usize, 1), old.activeCount());
    try t.expectEqual(@as(usize, 1), new.activeCount());
    first.close(io);
    first_open = false;
    for (0..400) |_| {
        if (old.isDrained()) break;
        try old.step(io, 5);
    } else return error.Timeout;
    try t.expect(!new.isDrained());
    try t.expectEqual(@as(usize, 1), new.activeCount());
}

test "stamp changes with every identity input and activation refuses a changed identity" {
    if (comptime !build_options.enable_tls or !posix) return error.SkipZigTest;
    const io = t.io;
    var pem: Pem = .{};
    defer pem.wipe();
    try pem.issue(sni_host, "DNS:svc.test,DNS:alt.test", 6);
    var rotated: Pem = .{};
    defer rotated.wipe();
    try rotated.issue(sni_host, "DNS:svc.test,DNS:alt.test", 7);
    var shared = try Shared.open(io);
    defer shared.close(io);
    const base = config("edge", shared.ip());

    const candidate = try t.allocator.create(Listener);
    defer t.allocator.destroy(candidate);
    var cand_set = try listen_fds.ActivationSet.fromSlice(&.{.{ .fd = try shared.dup(), .name = "edge" }});
    defer _ = cand_set.closeUnusedPosix();
    try candidate.initInPlace(io, base, &cand_set, pem.cert, pem.key);
    defer candidate.deinit(io);
    const expected = try candidate.stamp();

    const Variant = struct { cfg: tls_stream.Config, rotated: bool = false };
    var variants: [11]Variant = undefined;
    for (&variants) |*v| v.* = .{ .cfg = base };
    variants[0].cfg.name = "edge2";
    variants[1].cfg.upstream = loopback(10);
    variants[2].cfg.sni_host = "alt.test";
    variants[3].cfg.tls_min_version = .tls1_2;
    variants[4].cfg.timeouts.handshake_ms += 1;
    variants[5].cfg.timeouts.connect_ms += 1;
    variants[6].cfg.timeouts.idle_ms += 1;
    variants[7].cfg.drain_timeout_ms += 1;
    variants[8].rotated = true;
    variants[9].cfg.listen = loopback(0);
    variants[10].cfg.timeouts.shutdown_ms += 1;

    const other = try t.allocator.create(Listener);
    defer t.allocator.destroy(other);
    var seen: [variants.len]tls_stream.Stamp = undefined;
    for (variants, 0..) |v, i| {
        var set = try listen_fds.ActivationSet.fromSlice(&.{.{ .fd = try shared.dup(), .name = v.cfg.name }});
        defer _ = set.closeUnusedPosix();
        const chain = if (v.rotated) rotated.cert else pem.cert;
        const key = if (v.rotated) rotated.key else pem.key;
        try other.initInPlace(io, v.cfg, if (v.cfg.listen.getPort() == 0) null else &set, chain, key);
        defer other.deinit(io);
        seen[i] = try other.stamp();
        try t.expect(!std.mem.eql(u8, &seen[i], &expected));
        for (seen[0..i]) |prev| try t.expect(!std.mem.eql(u8, &prev, &seen[i]));
        try t.expectError(error.StampMismatch, candidate.activate(io, seen[i]));
        try t.expectError(error.StampMismatch, other.activate(io, expected));
    }

    // A refused activation leaves the candidate paused.
    var client = try core_io.os_driver.TcpStream.connectIp(io, shared.ip());
    defer client.close(io);
    for (0..10) |_| try candidate.step(io, 5);
    try t.expectEqual(@as(usize, 0), candidate.activeCount());
    try candidate.activate(io, expected);
    try stepUntilActive(io, candidate, 1);
}

test "activation rechecks certificate validity at the current wall time" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    const io = t.io;
    var pem: Pem = .{};
    defer pem.wipe();
    try pem.issue(sni_host, "DNS:svc.test", 20);
    const now = std.Io.Clock.real.now(io).toSeconds();
    const expired = now + 7200;
    const rolled_back = now - 3600;

    const old = try t.allocator.create(Listener);
    defer t.allocator.destroy(old);
    try old.initInPlace(io, config("old", loopback(0)), null, pem.cert, pem.key);
    defer old.deinit(io);
    const old_stamp = try old.stamp();
    try old.activate(io, old_stamp);

    // A prepared candidate with a matching stamp is refused once its leaf is
    // expired or not yet valid, and stays paused.
    const cand = try t.allocator.create(Listener);
    defer t.allocator.destroy(cand);
    try cand.initInPlace(io, config("cand", loopback(0)), null, pem.cert, pem.key);
    defer cand.deinit(io);
    const expected = try cand.stamp();
    old.pause();
    for ([_]i64{ expired, rolled_back }) |epoch| {
        cand.test_wall_epoch = epoch;
        try t.expectError(error.CertNotCurrentlyValid, cand.activate(io, expected));
        try t.expectEqual(expected, try cand.stamp());
        try t.expectError(error.StampMismatch, cand.activate(io, old_stamp));
    }
    var refused = try core_io.os_driver.TcpStream.connectIp(io, cand.boundIp());
    defer refused.close(io);
    for (0..10) |_| try cand.step(io, 5);
    try t.expectEqual(@as(usize, 0), cand.activeCount());

    // Rollback: the valid old generation resumes and serves.
    try old.activate(io, old_stamp);
    var client = try core_io.os_driver.TcpStream.connectIp(io, old.boundIp());
    defer client.close(io);
    try stepUntilActive(io, old, 1);

    // Resuming is checked too; a refused resume leaves the listener paused.
    cand.test_wall_epoch = null;
    try cand.activate(io, expected);
    cand.pause();
    cand.test_wall_epoch = expired;
    try t.expectError(error.CertNotCurrentlyValid, cand.activate(io, expected));
    for (0..10) |_| try cand.step(io, 5);
    try t.expectEqual(@as(usize, 0), cand.activeCount());

    // An expired issuer in the chain is refused although the leaf is current.
    var chained: Pem = .{};
    defer chained.wipe();
    try chained.issueChained("DNS:svc.test", 21, 600);
    const chain_l = try t.allocator.create(Listener);
    defer t.allocator.destroy(chain_l);
    try chain_l.initInPlace(io, config("chain", loopback(0)), null, chained.cert, chained.key);
    defer chain_l.deinit(io);
    const chain_stamp = try chain_l.stamp();
    chain_l.test_wall_epoch = now + 1800;
    try t.expectError(error.CertNotCurrentlyValid, chain_l.activate(io, chain_stamp));
    chain_l.test_wall_epoch = now;
    try chain_l.activate(io, chain_stamp);

    // The SNI entry is measured and checked apart from the default: replacing
    // it breaks the measured stamp, and an expired entry is refused even when
    // its new stamp matches and the default is current.
    var other: Pem = .{};
    defer other.wipe();
    try other.issueChained("DNS:svc.test", 23, 600);
    var leaf_only: Pem = .{};
    defer leaf_only.wipe();
    try leaf_only.issue(sni_host, "DNS:svc.test", 25);
    const mixed = try t.allocator.create(Listener);
    defer t.allocator.destroy(mixed);
    try mixed.initInPlace(io, config("mixed", loopback(0)), null, leaf_only.cert, leaf_only.key);
    defer mixed.deinit(io);
    const mixed_stamp = try mixed.stamp();
    _ = try mixed.ctx.setSniPem(sni_host, other.cert, other.key, now);
    try t.expectError(error.StampMismatch, mixed.activate(io, mixed_stamp));
    const remeasured = try mixed.stamp();
    mixed.test_wall_epoch = now + 1800;
    try t.expectError(error.CertNotCurrentlyValid, mixed.activate(io, remeasured));
    mixed.test_wall_epoch = now;
    try mixed.activate(io, remeasured);

    // Draining keeps precedence and is never reactivated.
    cand.beginDrain(io);
    try t.expectError(error.Draining, cand.activate(io, expected));
    cand.test_wall_epoch = null;
    try t.expectError(error.Draining, cand.activate(io, expected));
}

test "inherited adoption takes only one exact, matching, listening descriptor" {
    if (comptime !build_options.enable_tls or !posix) return error.SkipZigTest;
    const io = t.io;
    var pem: Pem = .{};
    defer pem.wipe();
    try pem.issue(sni_host, "DNS:svc.test", 8);
    var shared = try Shared.open(io);
    defer shared.close(io);
    const l = try t.allocator.create(Listener);
    defer t.allocator.destroy(l);
    const fd = try shared.dup();
    const spare = try shared.dup();
    defer listen_fds.closeFdPosix(spare);
    const cfg = config("edge", shared.ip());

    const Case = struct { items: []const listen_fds.NamedFd, cfg: tls_stream.Config, err: anyerror };
    var wrong_port = cfg;
    wrong_port.listen = loopback(shared.ip().getPort() +% 1);
    var wrong_family = cfg;
    wrong_family.listen = .{ .ip6 = .{ .bytes = net.Ip6Address.loopback(0).bytes, .port = shared.ip().getPort() } };
    var client = try core_io.os_driver.TcpStream.connectIp(io, shared.ip());
    defer client.close(io);
    const client_fd: i32 = @intCast(client.handle());
    var udp = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer udp.close(io);
    const udp_fd: i32 = @intCast(udp.socket.handle);
    const cases = [_]Case{
        .{ .items = &.{.{ .fd = fd, .name = "other" }}, .cfg = cfg, .err = error.MissingInheritedListener },
        .{ .items = &.{.{ .fd = fd, .name = "EDGE" }}, .cfg = cfg, .err = error.MissingInheritedListener },
        .{ .items = &.{.{ .fd = fd }}, .cfg = cfg, .err = error.MissingInheritedListener },
        .{ .items = &.{ .{ .fd = fd, .name = "edge" }, .{ .fd = spare, .name = "edge" } }, .cfg = cfg, .err = error.DuplicateInheritedListener },
        .{ .items = &.{ .{ .fd = fd, .name = "edge" }, .{ .fd = spare, .name = "Edge" } }, .cfg = cfg, .err = error.DuplicateInheritedListener },
        .{ .items = &.{.{ .fd = fd, .name = "edge" }}, .cfg = wrong_port, .err = error.InheritedAddressMismatch },
        .{ .items = &.{.{ .fd = fd, .name = "edge" }}, .cfg = wrong_family, .err = error.InheritedSocketMismatch },
        .{ .items = &.{.{ .fd = client_fd, .name = "edge" }}, .cfg = cfg, .err = error.InheritedSocketNotListening },
        .{ .items = &.{.{ .fd = udp_fd, .name = "edge" }}, .cfg = cfg, .err = error.InheritedSocketMismatch },
    };
    for (cases) |case| {
        var set = try listen_fds.ActivationSet.fromSlice(case.items);
        try t.expectError(case.err, l.initInPlace(io, case.cfg, &set, pem.cert, pem.key));
        try t.expectEqual(@as(u64, 0), set.adopted_mask);
        for (case.items) |item| try t.expect(listen_fds.isFdOpenPosix(item.fd));
    }

    // Duplicate descriptors in the set are refused as a whole.
    var dup_set = listen_fds.ActivationSet{ .count = 2 };
    dup_set.entries[0] = .{ .fd = fd, .name = "edge" };
    dup_set.entries[1] = .{ .fd = fd, .name = "other" };
    try t.expectError(error.InvalidFd, l.initInPlace(io, cfg, &dup_set, pem.cert, pem.key));

    // A TLS failure never adopts the descriptor.
    var tls_set = try listen_fds.ActivationSet.fromSlice(&.{.{ .fd = fd, .name = "edge" }});
    var mismatch = cfg;
    mismatch.sni_host = "other.test";
    try t.expectError(error.CertHostMismatch, l.initInPlace(io, mismatch, &tls_set, pem.cert, pem.key));
    try t.expect(!tls_set.isAdopted(0));

    // Success adopts only the named descriptor and leaves the unrelated one alone.
    var set = try listen_fds.ActivationSet.fromSlice(&.{ .{ .fd = spare, .name = "other" }, .{ .fd = fd, .name = "edge" } });
    try l.initInPlace(io, cfg, &set, pem.cert, pem.key);
    try t.expect(!set.isAdopted(0));
    try t.expect(set.isAdopted(1));
    try t.expectError(error.InheritedListenerAdopted, blk: {
        const again = try t.allocator.create(Listener);
        defer t.allocator.destroy(again);
        break :blk again.initInPlace(io, cfg, &set, pem.cert, pem.key);
    });
    try t.expect(listen_fds.isFdOpenPosix(fd));
    l.deinit(io);
    try t.expect(!listen_fds.isFdOpenPosix(fd));
    try t.expect(listen_fds.isFdOpenPosix(spare));
}

test "drain is irreversible and closes remaining sessions at the hard deadline" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    const io = t.io;
    var pem: Pem = .{};
    defer pem.wipe();
    try pem.issue(sni_host, "DNS:svc.test", 9);
    const l = try t.allocator.create(Listener);
    defer t.allocator.destroy(l);
    var cfg = config("edge", loopback(0));
    cfg.drain_timeout_ms = 50;
    try l.initInPlace(io, cfg, null, pem.cert, pem.key);
    defer l.deinit(io);

    // Draining a paused listener with no sessions is drained at once.
    const idle = try t.allocator.create(Listener);
    defer t.allocator.destroy(idle);
    try idle.initInPlace(io, config("idle", loopback(0)), null, pem.cert, pem.key);
    defer idle.deinit(io);
    try t.expect(!idle.isDrained());
    idle.beginDrain(io);
    try t.expect(idle.isDrained());
    try idle.step(io, 5);
    try t.expectEqualDeep(tls_stream.Stats{}, idle.stats());

    try l.activate(io, try l.stamp());
    var client = try core_io.os_driver.TcpStream.connectIp(io, l.boundIp());
    defer client.close(io);
    try stepUntilActive(io, l, 1);
    l.beginDrain(io);
    l.beginDrain(io);
    try t.expect(!l.isDrained());
    const start = std.Io.Clock.awake.now(io).nanoseconds;
    // A negative wait still returns by the hard deadline.
    try l.step(io, -1);
    try t.expect(l.isDrained());
    try t.expectEqualDeep(tls_stream.Stats{ .accepted = 1, .forced_drain = 1 }, l.stats());
    try l.step(io, 0);
    try t.expectEqual(@as(u64, 1), l.stats().forced_drain);
    const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - start, std.time.ns_per_ms);
    try t.expect(elapsed_ms < 2000);
    try t.expectError(error.Draining, l.activate(io, try l.stamp()));
    l.pause();
    try t.expect(l.isDrained());
    var buf: [8]u8 = undefined;
    try t.expectEqual(@as(usize, 0), try client.read(io, &buf));
}
