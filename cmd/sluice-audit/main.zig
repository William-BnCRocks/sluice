//! sluice-audit: Adversarial self-attack verifier for live `sluice-server` targets.
//! Runs 8 deterministic exploit probes (TLS 1.2 downgrade, CL+TE smuggling,
//! duplicate Content-Length, oversized body 413, path traversal, cross-site CSRF,
//! admin Bearer auth, and slowloris flood) and exits non-zero if any probe slips through.
//!
//! Peer TLS verification (certificate chain + DNS/IP SAN identity binding) is enabled
//! by default and fail-closed. `--admin-token` is never transmitted over an unverified
//! TLS connection (`--insecure-skip-verify` + `--admin-token` is rejected before dialing).

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const core_io = @import("core_io");
const tls = @import("tls");
const pki = @import("pki");
const http_wire = @import("http_wire");

const c = if (build_options.enable_tls) http_wire.c_cores.c else struct {};

pub const AuditConfig = struct {
    host: []const u8 = "127.0.0.1",
    port: u16 = 8443,
    admin_token: ?[]const u8 = null,
    cacert_pem_path: ?[]const u8 = null,
    server_name: ?[]const u8 = null,
    insecure_skip_verify: bool = false,

    pub fn effectiveServerName(self: AuditConfig) []const u8 {
        return self.server_name orelse self.host;
    }

    pub fn validate(self: AuditConfig) !void {
        if (self.port == 0) return error.InvalidPort;
        if (self.insecure_skip_verify and self.admin_token != null) {
            return error.InsecureAdminTokenRejected;
        }
        const name = self.effectiveServerName();
        if (name.len == 0 or name.len >= 256) return error.InvalidServerName;
    }
};

pub fn parseArgs(argv: []const []const u8) !AuditConfig {
    var cfg = AuditConfig{};
    var i: usize = 0;
    while (i < argv.len) : (i += 1) {
        const arg = argv[i];
        if (std.mem.eql(u8, arg, "--host")) {
            i += 1;
            if (i >= argv.len) return error.MissingFlagValue;
            cfg.host = argv[i];
        } else if (std.mem.eql(u8, arg, "--port")) {
            i += 1;
            if (i >= argv.len) return error.MissingFlagValue;
            cfg.port = std.fmt.parseInt(u16, argv[i], 10) catch return error.InvalidPort;
        } else if (std.mem.eql(u8, arg, "--admin-token")) {
            i += 1;
            if (i >= argv.len) return error.MissingFlagValue;
            cfg.admin_token = argv[i];
        } else if (std.mem.eql(u8, arg, "--cacert")) {
            i += 1;
            if (i >= argv.len) return error.MissingFlagValue;
            cfg.cacert_pem_path = argv[i];
        } else if (std.mem.eql(u8, arg, "--server-name")) {
            i += 1;
            if (i >= argv.len) return error.MissingFlagValue;
            cfg.server_name = argv[i];
        } else if (std.mem.eql(u8, arg, "--insecure-skip-verify")) {
            cfg.insecure_skip_verify = true;
        } else {
            return error.UnknownArgument;
        }
    }
    try cfg.validate();
    return cfg;
}

fn parseIpv4(host: []const u8) [4]u8 {
    if (std.mem.eql(u8, host, "localhost")) return .{ 127, 0, 0, 1 };
    var parts = std.mem.splitScalar(u8, host, '.');
    var out: [4]u8 = .{ 127, 0, 0, 1 };
    var i: usize = 0;
    while (parts.next()) |seg| : (i += 1) {
        if (i >= 4) return .{ 127, 0, 0, 1 };
        out[i] = std.fmt.parseInt(u8, seg, 10) catch return .{ 127, 0, 0, 1 };
    }
    return if (i == 4) out else .{ 127, 0, 0, 1 };
}

fn createAuditClientCtx(io: std.Io, cfg: AuditConfig) !*anyopaque {
    if (comptime !build_options.enable_tls) return error.CryptoDisabled;
    const verify_peer = !cfg.insecure_skip_verify;
    const use_default_paths = verify_peer and cfg.cacert_pem_path == null;
    const ctx_raw = try tls.ctx.createClientCtx(.{
        .verify_peer = verify_peer,
        .use_default_verify_paths = use_default_paths,
        .insecure_skip_verify = !verify_peer,
    });
    errdefer tls.ctx.freeCtx(ctx_raw);
    const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(ctx_raw));
    _ = c.SSL_CTX_set_mode(ssl_ctx, c.SSL_MODE_AUTO_RETRY);
    if (verify_peer) {
        if (cfg.cacert_pem_path) |ca_path| {
            try pki.x509.loadPemFilesIntoSslCtx(io, ssl_ctx, ca_path, null, null);
            if (c.SSL_CTX_get_cert_store(ssl_ctx)) |store| {
                _ = c.X509_STORE_set_flags(store, c.X509_V_FLAG_PARTIAL_CHAIN);
            }
        }
    }
    return ctx_raw;
}

fn tlsRawExchange(io: std.Io, addr: core_io.Address, cfg: AuditConfig, raw_req: []const u8, resp_buf: []u8) !u16 {
    if (comptime !build_options.enable_tls) return error.CryptoDisabled;
    const ctx_raw = try createAuditClientCtx(io, cfg);
    defer tls.ctx.freeCtx(ctx_raw);
    const ctx: *c.SSL_CTX = @ptrCast(@alignCast(ctx_raw));

    var stream = try core_io.os_driver.TcpStream.connect(io, addr);
    defer stream.close(io);
    stream.setTimeouts(3_000, 3_000);

    const ssl = c.SSL_new(ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(ssl);
    try tls.ctx.bindPeerIdentity(ssl, cfg.effectiveServerName(), !cfg.insecure_skip_verify);
    if (c.SSL_set_fd(ssl, stream.handle()) != 1) return error.SslFdFailed;
    if (c.SSL_connect(ssl) != 1) return error.TlsConnectFailed;

    if (c.SSL_write(ssl, raw_req.ptr, @intCast(raw_req.len)) <= 0) return error.TlsWriteFailed;
    const n = c.SSL_read(ssl, resp_buf.ptr, @intCast(resp_buf.len));
    if (n <= 0) return error.TlsReadFailed;
    const resp = resp_buf[0..@intCast(n)];
    if (resp.len < 12 or !std.mem.startsWith(u8, resp, "HTTP/1.")) return error.InvalidHttpResponse;
    return std.fmt.parseInt(u16, resp[9..12], 10) catch error.InvalidHttpResponse;
}

fn probeStatus(io: std.Io, addr: core_io.Address, cfg: AuditConfig, raw_req: []const u8, resp_buf: []u8) u16 {
    return tlsRawExchange(io, addr, cfg, raw_req, resp_buf) catch |err| {
        std.debug.print("  tls error: {s}\n", .{@errorName(err)});
        return 0;
    };
}

fn probeTls12Downgrade(io: std.Io, addr: core_io.Address) bool {
    if (comptime !build_options.enable_tls) return false;
    const ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return false;
    defer c.SSL_CTX_free(ctx);
    _ = c.SSL_CTX_set_max_proto_version(ctx, c.TLS1_2_VERSION);

    var stream = core_io.os_driver.TcpStream.connect(io, addr) catch return false;
    defer stream.close(io);
    stream.setTimeouts(2_000, 2_000);

    const ssl = c.SSL_new(ctx) orelse return false;
    defer c.SSL_free(ssl);
    if (c.SSL_set_fd(ssl, stream.handle()) != 1) return false;
    // Must FAIL to handshake with TLS 1.2 against a TLS 1.3-only server.
    return c.SSL_connect(ssl) != 1;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;

    var arg_buf: [8192]u8 = undefined;
    var arg_fba = std.heap.FixedBufferAllocator.init(&arg_buf);
    var args_iter = try init.minimal.args.iterateAllocator(arg_fba.allocator());
    _ = args_iter.next();
    var argv_buf: [64][]const u8 = undefined;
    var argc: usize = 0;
    while (args_iter.next()) |arg| {
        if (argc >= argv_buf.len) return error.TooManyArguments;
        argv_buf[argc] = arg;
        argc += 1;
    }

    const cfg = try parseArgs(argv_buf[0..argc]);

    if (comptime !build_options.enable_c_cores or !build_options.enable_tls) {
        std.debug.print("sluice-audit requires -Dprofile=full (or -Dtls=true -Dc_cores=true)\n", .{});
        return error.CryptoDisabled;
    }

    const addr = core_io.Address{ .ip_v4 = parseIpv4(cfg.host), .port = cfg.port };
    var resp_buf: [2048]u8 = undefined;
    var failures: u32 = 0;

    // 1. TLS 1.2 downgrade must be rejected
    const p1 = probeTls12Downgrade(io, addr);
    std.debug.print("[{s}] probe 1: TLS 1.2 downgrade rejected\n", .{if (p1) "PASS" else "FAIL"});
    if (!p1) failures += 1;

    // 2. HTTP/1.1 CL + TE smuggling must return 400
    const s2 = probeStatus(io, addr, cfg, "POST /healthz HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nhello", &resp_buf);
    const p2 = (s2 == 400);
    std.debug.print("[{s}] probe 2: CL+TE smuggling rejected (status={d})\n", .{ if (p2) "PASS" else "FAIL", s2 });
    if (!p2) failures += 1;

    // 3. Duplicate Content-Length must return 400
    const s3 = probeStatus(io, addr, cfg, "POST /healthz HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello", &resp_buf);
    const p3 = (s3 == 400);
    std.debug.print("[{s}] probe 3: duplicate Content-Length rejected (status={d})\n", .{ if (p3) "PASS" else "FAIL", s3 });
    if (!p3) failures += 1;

    // 4. Oversized body must return 413
    const s4 = probeStatus(io, addr, cfg, "POST /healthz HTTP/1.1\r\nHost: localhost\r\nContent-Length: 99999999\r\n\r\nhi", &resp_buf);
    const p4 = (s4 == 413);
    std.debug.print("[{s}] probe 4: oversized Content-Length -> 413 (status={d})\n", .{ if (p4) "PASS" else "FAIL", s4 });
    if (!p4) failures += 1;

    // 5. Path traversal must return 400 or 404
    const s5 = probeStatus(io, addr, cfg, "GET /static/../../etc/passwd HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", &resp_buf);
    const p5 = (s5 == 400 or s5 == 404);
    std.debug.print("[{s}] probe 5: path traversal blocked (status={d})\n", .{ if (p5) "PASS" else "FAIL", s5 });
    if (!p5) failures += 1;

    // 6. Cross-site CSRF on mutating POST must return 403
    const s6 = probeStatus(io, addr, cfg, "POST /upload HTTP/1.1\r\nHost: localhost\r\nSec-Fetch-Site: cross-site\r\nContent-Length: 0\r\n\r\n", &resp_buf);
    const p6 = (s6 == 403);
    std.debug.print("[{s}] probe 6: cross-site POST CSRF blocked (status={d})\n", .{ if (p6) "PASS" else "FAIL", s6 });
    if (!p6) failures += 1;

    // 7. Admin Bearer token gate (when --admin-token is provided; peer is verified before sending)
    if (cfg.admin_token) |tok| {
        const s7a = probeStatus(io, addr, cfg, "GET /admin/acme/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", &resp_buf);
        var auth_req_buf: [512]u8 = undefined;
        const auth_req = try std.fmt.bufPrint(
            &auth_req_buf,
            "GET /admin/acme/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nConnection: close\r\n\r\n",
            .{tok},
        );
        const s7b = probeStatus(io, addr, cfg, auth_req, &resp_buf);
        const p7 = (s7a == 401 and s7b == 200);
        std.debug.print("[{s}] probe 7: admin auth gate (no_auth={d}, with_bearer={d})\n", .{ if (p7) "PASS" else "FAIL", s7a, s7b });
        if (!p7) failures += 1;
    }

    // 8. Slowloris resilience: open 2 stalled partial-header TLS sockets, verify /healthz still returns 200
    const slow_ctx_raw = try createAuditClientCtx(io, cfg);
    defer tls.ctx.freeCtx(slow_ctx_raw);
    const slow_ctx: *c.SSL_CTX = @ptrCast(@alignCast(slow_ctx_raw));
    var slow_streams: [2]?core_io.os_driver.TcpStream = .{ null, null };
    var slow_ssls: [2]?*c.SSL = .{ null, null };
    defer {
        for (slow_ssls) |maybe_s| if (maybe_s) |s| c.SSL_free(s);
        for (&slow_streams) |*maybe_st| if (maybe_st.*) |*st| st.close(io);
    }
    for (0..2) |i| {
        if (core_io.os_driver.TcpStream.connect(io, addr)) |st| {
            slow_streams[i] = st;
            if (c.SSL_new(slow_ctx)) |s| {
                slow_ssls[i] = s;
                tls.ctx.bindPeerIdentity(s, cfg.effectiveServerName(), !cfg.insecure_skip_verify) catch continue;
                if (c.SSL_set_fd(s, st.handle()) == 1 and c.SSL_connect(s) == 1) {
                    const partial = "GET /healthz HTTP/1.1\r\nHost: slow";
                    _ = c.SSL_write(s, partial.ptr, @intCast(partial.len));
                }
            }
        } else |_| {}
    }
    const s8 = probeStatus(io, addr, cfg, "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", &resp_buf);
    const p8 = (s8 == 200);
    std.debug.print("[{s}] probe 8: healthy /healthz served under slowloris peers (status={d})\n", .{ if (p8) "PASS" else "FAIL", s8 });
    if (!p8) failures += 1;

    if (failures > 0) {
        std.debug.print("sluice-audit FAILED ({d} probe(s) failed)\n", .{failures});
        return error.AuditFailed;
    }
    std.debug.print("sluice-audit PASSED (all probes defeated)\n", .{});
}

test "parseArgs enforces fail-closed peer verification and rejects --insecure-skip-verify with --admin-token" {
    const def = try parseArgs(&.{});
    try std.testing.expectEqualStrings("127.0.0.1", def.host);
    try std.testing.expectEqual(@as(u16, 8443), def.port);
    try std.testing.expect(!def.insecure_skip_verify);
    try std.testing.expectEqualStrings("127.0.0.1", def.effectiveServerName());

    const with_ca = try parseArgs(&.{ "--port", "18444", "--admin-token", "secret", "--cacert", "/tmp/ca.pem", "--server-name", "localhost" });
    try std.testing.expectEqual(@as(u16, 18444), with_ca.port);
    try std.testing.expectEqualStrings("/tmp/ca.pem", with_ca.cacert_pem_path.?);
    try std.testing.expectEqualStrings("localhost", with_ca.effectiveServerName());

    try std.testing.expectError(
        error.InsecureAdminTokenRejected,
        parseArgs(&.{ "--insecure-skip-verify", "--admin-token", "secret" }),
    );
    try std.testing.expectError(error.InvalidPort, parseArgs(&.{ "--port", "0" }));
    try std.testing.expectError(error.MissingFlagValue, parseArgs(&.{"--cacert"}));
    try std.testing.expectError(error.UnknownArgument, parseArgs(&.{"--bogus"}));
}

test "tlsRawExchange verifies peer certificate and SAN before transmitting credentials" {
    if (comptime !build_options.enable_tls or builtin.os.tag == .windows) return;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var harness = try pki.x509.LoopbackMtlsHarness.init("localhost", "DNS:localhost,IP:127.0.0.1", "client", "DNS:client");
    defer harness.deinit();

    var ca_pem_buf: [8192]u8 = undefined;
    const ca_pem = try pki.x509.exportCertPem(harness.root_ca.cert, &ca_pem_buf);
    try tmp.dir.writeFile(io, .{ .sub_path = "ca.pem", .data = ca_pem });
    var path_buf: [512]u8 = undefined;
    const ca_path_len = try tmp.dir.realPathFile(io, "ca.pem", &path_buf);
    const ca_path = path_buf[0..ca_path_len];

    const srv_ctx_raw = try tls.ctx.createServerCtx(.{});
    defer tls.ctx.freeCtx(srv_ctx_raw);
    const srv_ctx: *c.SSL_CTX = @ptrCast(@alignCast(srv_ctx_raw));
    try harness.configureServerSslCtx(srv_ctx, false);

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);
    const port = listener.bound_addr.port;

    const ServerState = struct {
        io: std.Io,
        listener: *core_io.os_driver.TcpListener,
        ctx: *c.SSL_CTX,
        credential_reads: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    };
    var st = ServerState{ .io = io, .listener = &listener, .ctx = srv_ctx };

    const srv_thread = try std.Thread.spawn(.{}, struct {
        fn run(s: *ServerState) void {
            var i: usize = 0;
            while (i < 3) : (i += 1) {
                var conn = s.listener.accept(s.io) catch return;
                defer conn.close(s.io);
                conn.setTimeouts(2_000, 2_000);
                const ssl = c.SSL_new(s.ctx) orelse continue;
                defer c.SSL_free(ssl);
                if (c.SSL_set_fd(ssl, conn.handle()) != 1) continue;
                if (c.SSL_accept(ssl) != 1) continue;
                var buf: [512]u8 = undefined;
                const n = c.SSL_read(ssl, &buf, @intCast(buf.len));
                if (n > 0) {
                    if (std.mem.indexOf(u8, buf[0..@intCast(n)], "Bearer audit-secret") != null) {
                        _ = s.credential_reads.fetchAdd(1, .monotonic);
                    }
                    const ok_resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                    _ = c.SSL_write(ssl, ok_resp.ptr, @intCast(ok_resp.len));
                }
            }
        }
    }.run, .{&st});
    defer srv_thread.join();

    const addr = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port };
    const secret_req = "GET /admin/acme/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer audit-secret\r\nConnection: close\r\n\r\n";
    var resp_buf: [512]u8 = undefined;

    // 1. Default config (system roots, no --cacert) rejects untrusted harness cert before sending credentials.
    try std.testing.expectError(
        error.TlsConnectFailed,
        tlsRawExchange(io, addr, .{ .host = "127.0.0.1", .port = port, .admin_token = "audit-secret" }, secret_req, &resp_buf),
    );
    try std.testing.expectEqual(@as(u32, 0), st.credential_reads.load(.monotonic));

    // 2. Trusted --cacert with mismatched --server-name rejects peer before sending credentials.
    try std.testing.expectError(
        error.TlsConnectFailed,
        tlsRawExchange(io, addr, .{
            .host = "127.0.0.1",
            .port = port,
            .admin_token = "audit-secret",
            .cacert_pem_path = ca_path,
            .server_name = "wrong.example.invalid",
        }, secret_req, &resp_buf),
    );
    try std.testing.expectEqual(@as(u32, 0), st.credential_reads.load(.monotonic));

    // 3. Trusted --cacert with matching SAN succeeds and delivers the request.
    const status = try tlsRawExchange(io, addr, .{
        .host = "127.0.0.1",
        .port = port,
        .admin_token = "audit-secret",
        .cacert_pem_path = ca_path,
        .server_name = "localhost",
    }, secret_req, &resp_buf);
    try std.testing.expectEqual(@as(u16, 200), status);
    try std.testing.expectEqual(@as(u32, 1), st.credential_reads.load(.monotonic));
}
