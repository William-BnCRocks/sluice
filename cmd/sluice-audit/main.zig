//! sluice-audit: Adversarial self-attack verifier for live `sluice-server` targets.
//! Runs 8 deterministic exploit probes (TLS 1.2 downgrade, CL+TE smuggling,
//! duplicate Content-Length, oversized body 413, path traversal, cross-site CSRF,
//! admin Bearer auth, and slowloris flood) and exits non-zero if any probe slips through.

const std = @import("std");
const build_options = @import("build_options");
const core_io = @import("core_io");
const http_wire = @import("http_wire");

const c = http_wire.c_cores.c;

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

fn tlsRawExchange(io: std.Io, addr: core_io.Address, raw_req: []const u8, resp_buf: []u8) !u16 {
    const ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
    defer c.SSL_CTX_free(ctx);

    var stream = try core_io.os_driver.TcpStream.connect(io, addr);
    defer stream.close(io);
    stream.setTimeouts(3_000, 3_000);

    const ssl = c.SSL_new(ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(ssl);
    if (c.SSL_set_fd(ssl, stream.handle()) != 1) return error.SslFdFailed;
    if (c.SSL_connect(ssl) != 1) return error.TlsConnectFailed;

    if (c.SSL_write(ssl, raw_req.ptr, @intCast(raw_req.len)) <= 0) return error.TlsWriteFailed;
    const n = c.SSL_read(ssl, resp_buf.ptr, @intCast(resp_buf.len));
    if (n <= 0) return error.TlsReadFailed;
    const resp = resp_buf[0..@intCast(n)];
    if (resp.len < 12 or !std.mem.startsWith(u8, resp, "HTTP/1.")) return error.InvalidHttpResponse;
    return std.fmt.parseInt(u16, resp[9..12], 10) catch error.InvalidHttpResponse;
}

fn probeTls12Downgrade(io: std.Io, addr: core_io.Address) bool {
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
    var host: []const u8 = "127.0.0.1";
    var port: u16 = 8443;
    var admin_token: ?[]const u8 = null;

    var arg_buf: [8192]u8 = undefined;
    var arg_fba = std.heap.FixedBufferAllocator.init(&arg_buf);
    var args = try init.minimal.args.iterateAllocator(arg_fba.allocator());
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--host")) {
            if (args.next()) |h| host = h;
        } else if (std.mem.eql(u8, arg, "--port")) {
            if (args.next()) |p| port = std.fmt.parseInt(u16, p, 10) catch 8443;
        } else if (std.mem.eql(u8, arg, "--admin-token")) {
            admin_token = args.next();
        }
    }

    if (!build_options.enable_c_cores) {
        std.debug.print("sluice-audit requires -Dc_cores=true\n", .{});
        return error.CryptoDisabled;
    }

    const addr = core_io.Address{ .ip_v4 = parseIpv4(host), .port = port };
    var resp_buf: [2048]u8 = undefined;
    var failures: u32 = 0;

    // 1. TLS 1.2 downgrade must be rejected
    const p1 = probeTls12Downgrade(io, addr);
    std.debug.print("[{s}] probe 1: TLS 1.2 downgrade rejected\n", .{if (p1) "PASS" else "FAIL"});
    if (!p1) failures += 1;

    // 2. HTTP/1.1 CL + TE smuggling must return 400
    const s2 = tlsRawExchange(io, addr, "POST /healthz HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nhello", &resp_buf) catch 0;
    const p2 = (s2 == 400);
    std.debug.print("[{s}] probe 2: CL+TE smuggling rejected (status={d})\n", .{ if (p2) "PASS" else "FAIL", s2 });
    if (!p2) failures += 1;

    // 3. Duplicate Content-Length must return 400
    const s3 = tlsRawExchange(io, addr, "POST /healthz HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello", &resp_buf) catch 0;
    const p3 = (s3 == 400);
    std.debug.print("[{s}] probe 3: duplicate Content-Length rejected (status={d})\n", .{ if (p3) "PASS" else "FAIL", s3 });
    if (!p3) failures += 1;

    // 4. Oversized body must return 413
    const s4 = tlsRawExchange(io, addr, "POST /healthz HTTP/1.1\r\nHost: localhost\r\nContent-Length: 99999999\r\n\r\nhi", &resp_buf) catch 0;
    const p4 = (s4 == 413);
    std.debug.print("[{s}] probe 4: oversized Content-Length -> 413 (status={d})\n", .{ if (p4) "PASS" else "FAIL", s4 });
    if (!p4) failures += 1;

    // 5. Path traversal must return 400 or 404
    const s5 = tlsRawExchange(io, addr, "GET /static/../../etc/passwd HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", &resp_buf) catch 0;
    const p5 = (s5 == 400 or s5 == 404);
    std.debug.print("[{s}] probe 5: path traversal blocked (status={d})\n", .{ if (p5) "PASS" else "FAIL", s5 });
    if (!p5) failures += 1;

    // 6. Cross-site CSRF on mutating POST must return 403
    const s6 = tlsRawExchange(io, addr, "POST /upload HTTP/1.1\r\nHost: localhost\r\nSec-Fetch-Site: cross-site\r\nContent-Length: 0\r\n\r\n", &resp_buf) catch 0;
    const p6 = (s6 == 403);
    std.debug.print("[{s}] probe 6: cross-site POST CSRF blocked (status={d})\n", .{ if (p6) "PASS" else "FAIL", s6 });
    if (!p6) failures += 1;

    // 7. Admin Bearer token gate (when --admin-token is provided)
    if (admin_token) |tok| {
        const s7a = tlsRawExchange(io, addr, "GET /admin/acme/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", &resp_buf) catch 0;
        var auth_req_buf: [512]u8 = undefined;
        const auth_req = try std.fmt.bufPrint(
            &auth_req_buf,
            "GET /admin/acme/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nConnection: close\r\n\r\n",
            .{tok},
        );
        const s7b = tlsRawExchange(io, addr, auth_req, &resp_buf) catch 0;
        const p7 = (s7a == 401 and s7b == 200);
        std.debug.print("[{s}] probe 7: admin auth gate (no_auth={d}, with_bearer={d})\n", .{ if (p7) "PASS" else "FAIL", s7a, s7b });
        if (!p7) failures += 1;
    }

    // 8. Slowloris resilience: open 2 stalled partial-header TLS sockets, verify /healthz still returns 200
    const slow_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
    defer c.SSL_CTX_free(slow_ctx);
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
                if (c.SSL_set_fd(s, st.handle()) == 1 and c.SSL_connect(s) == 1) {
                    const partial = "GET /healthz HTTP/1.1\r\nHost: slow";
                    _ = c.SSL_write(s, partial.ptr, @intCast(partial.len));
                }
            }
        } else |_| {}
    }
    const s8 = tlsRawExchange(io, addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", &resp_buf) catch 0;
    const p8 = (s8 == 200);
    std.debug.print("[{s}] probe 8: healthy /healthz served under slowloris peers (status={d})\n", .{ if (p8) "PASS" else "FAIL", s8 });
    if (!p8) failures += 1;

    if (failures > 0) {
        std.debug.print("sluice-audit FAILED ({d} probe(s) failed)\n", .{failures});
        return error.AuditFailed;
    }
    std.debug.print("sluice-audit PASSED (all probes defeated)\n", .{});
}
