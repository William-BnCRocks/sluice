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
        if (self.host.len == 0 or self.host.len >= 256) return error.InvalidHost;
        for (self.host) |ch| {
            if (ch == 0 or ch == '\r' or ch == '\n' or ch == ' ' or ch == '\t') return error.InvalidHost;
        }
        const name = self.effectiveServerName();
        if (name.len == 0 or name.len >= 256) return error.InvalidServerName;
        for (name) |ch| {
            if (ch == 0 or ch == '\r' or ch == '\n' or ch == ' ' or ch == '\t') return error.InvalidServerName;
        }
        if (self.admin_token) |tok| {
            for (tok) |ch| {
                if (ch == 0 or ch == '\r' or ch == '\n') return error.InvalidAdminToken;
            }
        }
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

/// Formats an HTTP/1.1 `Host` header value from `cfg.effectiveServerName()` and `cfg.port`,
/// bracketing IPv6 literals and appending `:port` when non-default (not 443).
pub fn formatHostHeader(cfg: AuditConfig, buf: []u8) ![]const u8 {
    const name = cfg.effectiveServerName();
    const raw = if (name.len >= 2 and name[0] == '[' and name[name.len - 1] == ']')
        name[1 .. name.len - 1]
    else
        name;
    const is_ipv6 = std.mem.indexOfScalar(u8, raw, ':') != null;
    if (cfg.port == 443) {
        return if (is_ipv6)
            try std.fmt.bufPrint(buf, "[{s}]", .{raw})
        else
            try std.fmt.bufPrint(buf, "{s}", .{raw});
    }
    return if (is_ipv6)
        try std.fmt.bufPrint(buf, "[{s}]:{d}", .{ raw, cfg.port })
    else
        try std.fmt.bufPrint(buf, "{s}:{d}", .{ raw, cfg.port });
}

pub const probe_req_buf_size: usize = 2048;
pub const max_resolved_addrs: usize = 16;

pub const ResolvedTargets = struct {
    addrs: [max_resolved_addrs]std.Io.net.IpAddress = undefined,
    len: usize = 0,

    pub fn slice(self: *const ResolvedTargets) []const std.Io.net.IpAddress {
        return self.addrs[0..self.len];
    }

    pub fn append(self: *ResolvedTargets, addr: std.Io.net.IpAddress) void {
        if (self.len < self.addrs.len) {
            self.addrs[self.len] = addr;
            self.len += 1;
        }
    }
};

pub fn formatAdminProbeRequest(host_hdr: []const u8, token: []const u8, buf: []u8) ![]const u8 {
    return std.fmt.bufPrint(
        buf,
        "GET /admin/acme/status HTTP/1.1\r\nHost: {s}\r\nAuthorization: Bearer {s}\r\nConnection: close\r\n\r\n",
        .{ host_hdr, token },
    );
}

/// Parses an IPv4/IPv6 literal or resolves a DNS hostname to a bounded list of dial targets.
/// Never falls back silently to loopback on unparseable or unresolvable inputs.
pub fn resolveTargetIps(io: std.Io, host: []const u8, port: u16) !ResolvedTargets {
    if (host.len == 0 or host.len >= 256) return error.InvalidHost;
    var targets = ResolvedTargets{};
    if (host.len >= 2 and host[0] == '[' and host[host.len - 1] == ']') {
        const ip6 = std.Io.net.IpAddress.parseIp6(host[1 .. host.len - 1], port) catch return error.InvalidHost;
        targets.append(ip6);
        return targets;
    }
    if (std.Io.net.IpAddress.parse(host, port)) |ip| {
        targets.append(ip);
        return targets;
    } else |_| {}
    if (std.mem.eql(u8, host, "localhost")) {
        targets.append(.{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = port } });
        targets.append(.{ .ip6 = .{ .bytes = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, .port = port } });
        return targets;
    }

    const hostname = std.Io.net.HostName.init(host) catch return error.InvalidHost;
    var results: [max_resolved_addrs]std.Io.net.HostName.LookupResult = undefined;
    var queue: std.Io.Queue(std.Io.net.HostName.LookupResult) = .init(&results);
    var future = io.async(std.Io.net.HostName.lookup, .{ hostname, io, &queue, .{ .port = port } });
    defer future.cancel(io) catch {};

    while (queue.getOne(io)) |result| switch (result) {
        .address => |address| targets.append(address),
        .canonical_name => {},
    } else |err| switch (err) {
        error.Canceled => |e| return e,
        error.Closed => try future.await(io),
    }
    if (targets.len == 0) return error.UnknownHostName;
    return targets;
}

/// Parses an IPv4/IPv6 literal or resolves a DNS hostname to its first concrete dial target.
/// Never falls back silently to loopback on unparseable or unresolvable inputs.
pub fn resolveTargetIp(io: std.Io, host: []const u8, port: u16) !std.Io.net.IpAddress {
    const targets = try resolveTargetIps(io, host, port);
    return targets.addrs[0];
}

fn connectAny(io: std.Io, addrs: []const std.Io.net.IpAddress) !core_io.os_driver.TcpStream {
    if (addrs.len == 0) return error.UnknownHostName;
    var last_err: anyerror = error.UnknownHostName;
    for (addrs) |addr| {
        if (core_io.os_driver.TcpStream.connectIp(io, addr)) |stream| {
            return stream;
        } else |err| {
            last_err = err;
        }
    }
    return last_err;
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

fn tlsRawExchangeAddrs(io: std.Io, addrs: []const std.Io.net.IpAddress, cfg: AuditConfig, raw_req: []const u8, resp_buf: []u8) !u16 {
    if (comptime !build_options.enable_tls) return error.CryptoDisabled;
    const ctx_raw = try createAuditClientCtx(io, cfg);
    defer tls.ctx.freeCtx(ctx_raw);
    const ctx: *c.SSL_CTX = @ptrCast(@alignCast(ctx_raw));

    var stream = try connectAny(io, addrs);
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

fn tlsRawExchange(io: std.Io, addr: std.Io.net.IpAddress, cfg: AuditConfig, raw_req: []const u8, resp_buf: []u8) !u16 {
    return tlsRawExchangeAddrs(io, &.{addr}, cfg, raw_req, resp_buf);
}

fn probeStatus(io: std.Io, addrs: []const std.Io.net.IpAddress, cfg: AuditConfig, raw_req: []const u8, resp_buf: []u8) u16 {
    return tlsRawExchangeAddrs(io, addrs, cfg, raw_req, resp_buf) catch |err| {
        std.debug.print("  tls error: {s}\n", .{@errorName(err)});
        return 0;
    };
}

fn probeTls12Downgrade(io: std.Io, addrs: []const std.Io.net.IpAddress) bool {
    if (comptime !build_options.enable_tls) return false;
    const ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return false;
    defer c.SSL_CTX_free(ctx);
    _ = c.SSL_CTX_set_max_proto_version(ctx, c.TLS1_2_VERSION);

    var stream = connectAny(io, addrs) catch return false;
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

    const targets = try resolveTargetIps(io, cfg.host, cfg.port);
    const addrs = targets.slice();
    var host_hdr_buf: [280]u8 = undefined;
    const host_hdr = try formatHostHeader(cfg, &host_hdr_buf);
    var req_buf: [probe_req_buf_size]u8 = undefined;
    var resp_buf: [2048]u8 = undefined;
    var failures: u32 = 0;

    // 1. TLS 1.2 downgrade must be rejected
    const p1 = probeTls12Downgrade(io, addrs);
    std.debug.print("[{s}] probe 1: TLS 1.2 downgrade rejected\n", .{if (p1) "PASS" else "FAIL"});
    if (!p1) failures += 1;

    // 2. HTTP/1.1 CL + TE smuggling must return 400
    const req2 = try std.fmt.bufPrint(&req_buf, "POST /healthz HTTP/1.1\r\nHost: {s}\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nhello", .{host_hdr});
    const s2 = probeStatus(io, addrs, cfg, req2, &resp_buf);
    const p2 = (s2 == 400);
    std.debug.print("[{s}] probe 2: CL+TE smuggling rejected (status={d})\n", .{ if (p2) "PASS" else "FAIL", s2 });
    if (!p2) failures += 1;

    // 3. Duplicate Content-Length must return 400
    const req3 = try std.fmt.bufPrint(&req_buf, "POST /healthz HTTP/1.1\r\nHost: {s}\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello", .{host_hdr});
    const s3 = probeStatus(io, addrs, cfg, req3, &resp_buf);
    const p3 = (s3 == 400);
    std.debug.print("[{s}] probe 3: duplicate Content-Length rejected (status={d})\n", .{ if (p3) "PASS" else "FAIL", s3 });
    if (!p3) failures += 1;

    // 4. Oversized body must return 413
    const req4 = try std.fmt.bufPrint(&req_buf, "POST /healthz HTTP/1.1\r\nHost: {s}\r\nContent-Length: 99999999\r\n\r\nhi", .{host_hdr});
    const s4 = probeStatus(io, addrs, cfg, req4, &resp_buf);
    const p4 = (s4 == 413);
    std.debug.print("[{s}] probe 4: oversized Content-Length -> 413 (status={d})\n", .{ if (p4) "PASS" else "FAIL", s4 });
    if (!p4) failures += 1;

    // 5. Path traversal must return 400 or 404
    const req5 = try std.fmt.bufPrint(&req_buf, "GET /static/../../etc/passwd HTTP/1.1\r\nHost: {s}\r\nConnection: close\r\n\r\n", .{host_hdr});
    const s5 = probeStatus(io, addrs, cfg, req5, &resp_buf);
    const p5 = (s5 == 400 or s5 == 404);
    std.debug.print("[{s}] probe 5: path traversal blocked (status={d})\n", .{ if (p5) "PASS" else "FAIL", s5 });
    if (!p5) failures += 1;

    // 6. Cross-site CSRF on mutating POST must return 403
    const req6 = try std.fmt.bufPrint(&req_buf, "POST /upload HTTP/1.1\r\nHost: {s}\r\nSec-Fetch-Site: cross-site\r\nContent-Length: 0\r\n\r\n", .{host_hdr});
    const s6 = probeStatus(io, addrs, cfg, req6, &resp_buf);
    const p6 = (s6 == 403);
    std.debug.print("[{s}] probe 6: cross-site POST CSRF blocked (status={d})\n", .{ if (p6) "PASS" else "FAIL", s6 });
    if (!p6) failures += 1;

    // 7. Admin Bearer token gate (when --admin-token is provided; peer is verified before sending)
    if (cfg.admin_token) |tok| {
        const req7a = try std.fmt.bufPrint(&req_buf, "GET /admin/acme/status HTTP/1.1\r\nHost: {s}\r\nConnection: close\r\n\r\n", .{host_hdr});
        const s7a = probeStatus(io, addrs, cfg, req7a, &resp_buf);
        const req7b = try formatAdminProbeRequest(host_hdr, tok, &req_buf);
        const s7b = probeStatus(io, addrs, cfg, req7b, &resp_buf);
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
        if (connectAny(io, addrs)) |st| {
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
    const req8 = try std.fmt.bufPrint(&req_buf, "GET /healthz HTTP/1.1\r\nHost: {s}\r\nConnection: close\r\n\r\n", .{host_hdr});
    const s8 = probeStatus(io, addrs, cfg, req8, &resp_buf);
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

test "formatHostHeader and resolveTargetIp handle IPv4, IPv6, and reject invalid hosts" {
    var buf: [128]u8 = undefined;
    try std.testing.expectEqualStrings(
        "api.example.test",
        try formatHostHeader(.{ .host = "127.0.0.1", .port = 443, .server_name = "api.example.test" }, &buf),
    );
    try std.testing.expectEqualStrings(
        "api.example.test:8443",
        try formatHostHeader(.{ .host = "127.0.0.1", .port = 8443, .server_name = "api.example.test" }, &buf),
    );
    try std.testing.expectEqualStrings(
        "[::1]",
        try formatHostHeader(.{ .host = "::1", .port = 443 }, &buf),
    );
    try std.testing.expectEqualStrings(
        "[::1]:18444",
        try formatHostHeader(.{ .host = "[::1]", .port = 18444 }, &buf),
    );

    const io = std.testing.io;
    const ip4 = try resolveTargetIp(io, "127.0.0.1", 8443);
    try std.testing.expectEqual(@as(u16, 8443), ip4.getPort());
    const ip6 = try resolveTargetIp(io, "[::1]", 8443);
    try std.testing.expectEqual(@as(u16, 8443), ip6.getPort());
    const local = try resolveTargetIp(io, "localhost", 8443);
    try std.testing.expectEqual(@as(u16, 8443), local.getPort());
    try std.testing.expectError(error.InvalidHost, resolveTargetIp(io, "[not-an-ip6]", 8443));
    try std.testing.expectError(error.InvalidHost, resolveTargetIp(io, "bad host name!", 8443));
}

test "formatAdminProbeRequest handles max server-name, port, and long admin-token within probe_req_buf_size" {
    const long_name: [250]u8 = @splat('a');
    const long_token: [1024]u8 = @splat('t');
    const cfg = AuditConfig{
        .host = "127.0.0.1",
        .port = 18444,
        .server_name = &long_name,
        .admin_token = &long_token,
    };
    try cfg.validate();

    var host_hdr_buf: [280]u8 = undefined;
    const host_hdr = try formatHostHeader(cfg, &host_hdr_buf);
    var req_buf: [probe_req_buf_size]u8 = undefined;
    const req = try formatAdminProbeRequest(host_hdr, cfg.admin_token.?, &req_buf);
    try std.testing.expect(req.len > 1024 and req.len <= probe_req_buf_size);
    try std.testing.expect(std.mem.indexOf(u8, req, ":18444\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, req, "Authorization: Bearer ") != null);
}

test "resolveTargetIps and connectAny fall back across multiple resolved addresses" {
    const io = std.testing.io;
    const local_targets = try resolveTargetIps(io, "localhost", 8443);
    try std.testing.expectEqual(@as(usize, 2), local_targets.len);
    try std.testing.expectEqual(@as(u16, 8443), local_targets.addrs[0].getPort());
    try std.testing.expectEqual(@as(u16, 8443), local_targets.addrs[1].getPort());

    if (comptime builtin.os.tag == .windows) return;

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
    defer listener.close(io);
    const live_port = listener.bound_addr.port;

    // First address is unreachable (closed/unlistening IPv6 loopback on live_port),
    // second address is the listening IPv4 loopback socket.
    const candidates = [_]std.Io.net.IpAddress{
        .{ .ip6 = .{ .bytes = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, .port = live_port } },
        .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = live_port } },
    };
    var stream = try connectAny(io, &candidates);
    defer stream.close(io);
    var accepted = try listener.accept(io);
    accepted.close(io);
}

test "tlsRawExchange verifies peer certificate and SAN (rejecting CN-only) before transmitting credentials" {
    if (comptime !build_options.enable_tls or builtin.os.tag == .windows) return;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Case A: Cert has DNS:localhost and IP:127.0.0.1 SANs.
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
    const addr: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = port } };

    const ServerState = struct {
        io: std.Io,
        listener: *core_io.os_driver.TcpListener,
        ctx: *c.SSL_CTX,
        stop: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        credential_reads: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    };
    var st = ServerState{ .io = io, .listener = &listener, .ctx = srv_ctx };

    const srv_thread = try std.Thread.spawn(.{}, struct {
        fn run(s: *ServerState) void {
            var iter: usize = 0;
            while (!s.stop.load(.acquire) and iter < 16) : (iter += 1) {
                var conn = s.listener.accept(s.io) catch return;
                defer conn.close(s.io);
                if (s.stop.load(.acquire)) return;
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
    defer {
        st.stop.store(true, .release);
        if (core_io.os_driver.TcpStream.connectIp(io, addr)) |wake| {
            var w = wake;
            w.close(io);
        } else |_| {}
        srv_thread.join();
    }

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

    // Case B: Cert has CN=localhost but SAN contains only IP:127.0.0.1 (no DNS:localhost SAN).
    // DNS verification must reject CN-only fallback and send zero credential bytes.
    var cn_only = try pki.x509.LoopbackMtlsHarness.init("localhost", "IP:127.0.0.1", "client", "DNS:client");
    defer cn_only.deinit();

    var cn_ca_buf: [8192]u8 = undefined;
    const cn_ca_pem = try pki.x509.exportCertPem(cn_only.root_ca.cert, &cn_ca_buf);
    try tmp.dir.writeFile(io, .{ .sub_path = "cn_ca.pem", .data = cn_ca_pem });
    var cn_path_buf: [512]u8 = undefined;
    const cn_ca_len = try tmp.dir.realPathFile(io, "cn_ca.pem", &cn_path_buf);
    const cn_ca_path = cn_path_buf[0..cn_ca_len];

    const cn_srv_ctx_raw = try tls.ctx.createServerCtx(.{});
    defer tls.ctx.freeCtx(cn_srv_ctx_raw);
    const cn_srv_ctx: *c.SSL_CTX = @ptrCast(@alignCast(cn_srv_ctx_raw));
    try cn_only.configureServerSslCtx(cn_srv_ctx, false);

    var cn_listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer cn_listener.close(io);
    const cn_port = cn_listener.bound_addr.port;
    const cn_addr: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = cn_port } };

    var cn_st = ServerState{ .io = io, .listener = &cn_listener, .ctx = cn_srv_ctx };
    const cn_thread = try std.Thread.spawn(.{}, struct {
        fn run(s: *ServerState) void {
            var iter: usize = 0;
            while (!s.stop.load(.acquire) and iter < 8) : (iter += 1) {
                var conn = s.listener.accept(s.io) catch return;
                defer conn.close(s.io);
                if (s.stop.load(.acquire)) return;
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
    }.run, .{&cn_st});
    defer {
        cn_st.stop.store(true, .release);
        if (core_io.os_driver.TcpStream.connectIp(io, cn_addr)) |wake| {
            var w = wake;
            w.close(io);
        } else |_| {}
        cn_thread.join();
    }

    // CN=localhost with IP-only SAN must fail when verified as DNS "localhost".
    try std.testing.expectError(
        error.TlsConnectFailed,
        tlsRawExchange(io, cn_addr, .{
            .host = "127.0.0.1",
            .port = cn_port,
            .admin_token = "audit-secret",
            .cacert_pem_path = cn_ca_path,
            .server_name = "localhost",
        }, secret_req, &resp_buf),
    );
    try std.testing.expectEqual(@as(u32, 0), cn_st.credential_reads.load(.monotonic));

    // Same cert succeeds when verified against its matching IP:127.0.0.1 SAN.
    const ip_status = try tlsRawExchange(io, cn_addr, .{
        .host = "127.0.0.1",
        .port = cn_port,
        .admin_token = "audit-secret",
        .cacert_pem_path = cn_ca_path,
        .server_name = "127.0.0.1",
    }, secret_req, &resp_buf);
    try std.testing.expectEqual(@as(u16, 200), ip_status);
    try std.testing.expectEqual(@as(u32, 1), cn_st.credential_reads.load(.monotonic));
}
