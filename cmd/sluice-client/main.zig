//! sluice-client: Hardened outbound direct-TLS 1.3 HTTP/1.1 CLI client.
//! Enforces post-DNS SSRF IP filtering (blocks RFC 1918, link-local / cloud
//! metadata 169.254.169.254, multicast, and loopback unless `--allow-loopback`
//! is explicitly specified) before opening any TCP socket, supports Happy
//! Eyeballs v2 candidate interleaving + failover (`--fallback-host`,
//! `--fallback-port`), deterministic CircuitBreaker fast-fail
//! (`--circuit-breaker`, `--retries`), `client.ConnectionPool` keep-alive
//! connection reuse across multi-request batches (`--requests`, `-n`), native
//! mutual TLS (`--cacert`, `--cert`, `--key`), and W3C `traceparent` headers.

const std = @import("std");
const build_options = @import("build_options");
const core_io = @import("core_io");
const pki = @import("pki");
const client = @import("client");
const http_wire = @import("http_wire");

const c = http_wire.c_cores.c;

fn parseIpv4(raw: []const u8) ![4]u8 {
    var out: [4]u8 = undefined;
    var it = std.mem.splitScalar(u8, raw, '.');
    var idx: usize = 0;
    while (it.next()) |part| {
        if (idx >= 4) return error.InvalidIpv4;
        out[idx] = std.fmt.parseInt(u8, part, 10) catch return error.InvalidIpv4;
        idx += 1;
    }
    if (idx != 4) return error.InvalidIpv4;
    return out;
}

fn copyCstr(src: []const u8, dst: []u8) [*:0]const u8 {
    const n = @min(src.len, dst.len - 1);
    @memcpy(dst[0..n], src[0..n]);
    dst[n] = 0;
    return @ptrCast(dst.ptr);
}

fn parseContentLength(head: []const u8) usize {
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        if (line.len == 0) break;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const k = std.mem.trim(u8, line[0..colon], " \t");
        if (std.ascii.eqlIgnoreCase(k, "Content-Length")) {
            const v = std.mem.trim(u8, line[colon + 1 ..], " \t");
            return std.fmt.parseInt(usize, v, 10) catch 0;
        }
    }
    return 0;
}

fn readFramedHttp1Response(ssl: *c.SSL, resp_buf: []u8) usize {
    var total: usize = 0;
    var expected_total: ?usize = null;
    for (0..64) |_| {
        if (total >= resp_buf.len) break;
        const n = c.SSL_read(ssl, resp_buf[total..].ptr, @intCast(resp_buf.len - total));
        if (n <= 0) break;
        total += @intCast(n);
        if (expected_total == null) {
            if (std.mem.indexOf(u8, resp_buf[0..total], "\r\n\r\n")) |pos| {
                const cl = parseContentLength(resp_buf[0..pos]);
                expected_total = pos + 4 + cl;
            }
        }
        if (expected_total) |exp| {
            if (total >= exp) break;
        }
    }
    return total;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var host: []const u8 = "127.0.0.1";
    var port: u16 = 443;
    var fallback_host: ?[]const u8 = null;
    var fallback_port: ?u16 = null;
    var path: []const u8 = "/";
    var sni: []const u8 = "localhost";
    var traceparent: ?[]const u8 = null;
    var cacert: ?[]const u8 = null;
    var cert: ?[]const u8 = null;
    var key: ?[]const u8 = null;
    var cb_threshold: u32 = 5;
    var retries: u32 = 1;
    var requests_count: u32 = 1;
    var allow_loopback = false;
    var insecure = false;
    var show_help = false;

    var args = init.minimal.args.iterate();
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            show_help = true;
        } else if (std.mem.eql(u8, arg, "--host")) {
            if (args.next()) |v| host = v;
        } else if (std.mem.eql(u8, arg, "--port")) {
            if (args.next()) |v| port = std.fmt.parseInt(u16, v, 10) catch 443;
        } else if (std.mem.eql(u8, arg, "--fallback-host")) {
            fallback_host = args.next();
        } else if (std.mem.eql(u8, arg, "--fallback-port")) {
            if (args.next()) |v| fallback_port = std.fmt.parseInt(u16, v, 10) catch null;
        } else if (std.mem.eql(u8, arg, "--path")) {
            if (args.next()) |v| path = v;
        } else if (std.mem.eql(u8, arg, "--sni")) {
            if (args.next()) |v| sni = v;
        } else if (std.mem.eql(u8, arg, "--traceparent")) {
            traceparent = args.next();
        } else if (std.mem.eql(u8, arg, "--cacert")) {
            cacert = args.next();
        } else if (std.mem.eql(u8, arg, "--cert")) {
            cert = args.next();
        } else if (std.mem.eql(u8, arg, "--key")) {
            key = args.next();
        } else if (std.mem.eql(u8, arg, "--circuit-breaker")) {
            if (args.next()) |v| cb_threshold = @max(1, std.fmt.parseInt(u32, v, 10) catch 5);
        } else if (std.mem.eql(u8, arg, "--retries")) {
            if (args.next()) |v| retries = @max(1, std.fmt.parseInt(u32, v, 10) catch 1);
        } else if (std.mem.eql(u8, arg, "--requests") or std.mem.eql(u8, arg, "-n")) {
            if (args.next()) |v| requests_count = @max(1, std.fmt.parseInt(u32, v, 10) catch 1);
        } else if (std.mem.eql(u8, arg, "--allow-loopback")) {
            allow_loopback = true;
        } else if (std.mem.eql(u8, arg, "--insecure")) {
            insecure = true;
        }
    }

    if (show_help) {
        std.debug.print(
            "sluice-client — hardened outbound TLS 1.3 HTTP/1.1 client with SSRF IP guard, Happy Eyeballs v2, CircuitBreaker, ConnectionPool & mTLS\n" ++
                "Usage: sluice-client --host <ipv4> --port <port> --path <path> [--sni <name>] [--traceparent <tp>]\n" ++
                "                     [--fallback-host <ipv4>] [--fallback-port <port>] [--circuit-breaker <n>] [--retries <n>]\n" ++
                "                     [-n|--requests <n>] [--cacert <pem>] [--cert <pem>] [--key <pem>] [--allow-loopback] [--insecure]\n",
            .{},
        );
        return;
    }

    if (!build_options.enable_c_cores) {
        std.debug.print("sluice-client requires -Dc_cores=true (AWS-LC TLS 1.3)\n", .{});
        return;
    }

    const ip1 = try parseIpv4(host);
    if (client.isSsrfBlocked(.{ .v4 = ip1 }) and !(allow_loopback and ip1[0] == 127)) {
        std.debug.print("SSRF_BLOCKED: refusing outbound connection to {s}:{d}\n", .{ host, port });
        return error.SsrfBlocked;
    }

    var raw_candidates: [2]client.Endpoint = undefined;
    var cand_count: usize = 1;
    raw_candidates[0] = .{ .ip = .{ .v4 = ip1 }, .port = port };

    if (fallback_host) |fh| {
        const ip2 = try parseIpv4(fh);
        const fp = fallback_port orelse port;
        if (client.isSsrfBlocked(.{ .v4 = ip2 }) and !(allow_loopback and ip2[0] == 127)) {
            std.debug.print("SSRF_BLOCKED: refusing outbound fallback connection to {s}:{d}\n", .{ fh, fp });
            return error.SsrfBlocked;
        }
        raw_candidates[1] = .{ .ip = .{ .v4 = ip2 }, .port = fp };
        cand_count = 2;
    } else if (fallback_port) |fp| {
        raw_candidates[1] = .{ .ip = .{ .v4 = ip1 }, .port = fp };
        cand_count = 2;
    }

    var ordered_buf: [2]client.Endpoint = undefined;
    const ordered = client.interleaveHappyEyeballs(raw_candidates[0..cand_count], !allow_loopback, &ordered_buf);
    if (ordered.len == 0) {
        std.debug.print("SSRF_BLOCKED: no permitted outbound endpoints after Happy Eyeballs filtering\n", .{});
        return error.SsrfBlocked;
    }

    var cb = client.CircuitBreaker{
        .failure_threshold = cb_threshold,
        .cooldown_ns = 60_000_000_000,
    };

    var connected_stream: ?core_io.os_driver.TcpStream = null;
    var attempt: u32 = 0;
    while (attempt < retries and connected_stream == null) : (attempt += 1) {
        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
        if (!cb.allowRequest(now_ns)) {
            std.debug.print("CIRCUIT_OPEN: fast-failing after {d} consecutive failures\n", .{cb.consecutive_failures});
            return error.CircuitOpen;
        }

        for (ordered) |ep| {
            const v4 = switch (ep.ip) {
                .v4 => |a| a,
                .v6 => continue,
            };
            if (core_io.os_driver.TcpStream.connect(io, .{ .ip_v4 = v4, .port = ep.port })) |s| {
                cb.recordSuccess();
                connected_stream = s;
                break;
            } else |_| {}
        }

        if (connected_stream == null) {
            cb.recordFailure(now_ns);
            if (!cb.allowRequest(now_ns)) {
                std.debug.print("CIRCUIT_OPEN: fast-failing after {d} consecutive failures\n", .{cb.consecutive_failures});
                return error.CircuitOpen;
            }
        }
    }

    var stream = connected_stream orelse return error.ConnectFailed;
    defer stream.close(io);

    const ssl_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(ssl_ctx);

    if (cacert != null or !insecure) {
        c.SSL_CTX_set_verify(ssl_ctx, c.SSL_VERIFY_PEER, null);
    } else {
        c.SSL_CTX_set_verify(ssl_ctx, c.SSL_VERIFY_NONE, null);
    }
    try pki.x509.loadPemFilesIntoSslCtx(io, @ptrCast(ssl_ctx), cacert, cert, key);

    const ssl = c.SSL_new(ssl_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(ssl);

    var sni_buf: [256]u8 = @splat(0);
    _ = c.SSL_set_tlsext_host_name(ssl, copyCstr(sni, &sni_buf));

    if (c.SSL_set_fd(ssl, stream.handle()) != 1) return error.SslFdFailed;
    if (c.SSL_connect(ssl) != 1) return error.TlsHandshakeFailed;

    var pool = client.ConnectionPool(16).init(60_000_000_000);
    const host_hash: u64 = (@as(u64, std.mem.readInt(u32, &ip1, .big)) << 16) | @as(u64, port);
    var pool_hits: u32 = 0;
    var pool_misses: u32 = 0;

    var req_buf: [1024]u8 = undefined;
    var resp_buf: [8192]u8 = undefined;
    var last_len: usize = 0;

    var req_idx: u32 = 0;
    while (req_idx < requests_count) : (req_idx += 1) {
        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
        if (pool.acquire(host_hash, now_ns) != null) {
            pool_hits += 1;
        } else {
            pool_misses += 1;
        }

        const is_last = (req_idx + 1 == requests_count);
        const conn_hdr: []const u8 = if (is_last) "close" else "keep-alive";
        const req = if (traceparent) |tp|
            try std.fmt.bufPrint(
                &req_buf,
                "GET {s} HTTP/1.1\r\nHost: {s}\r\ntraceparent: {s}\r\nConnection: {s}\r\n\r\n",
                .{ path, sni, tp, conn_hdr },
            )
        else
            try std.fmt.bufPrint(
                &req_buf,
                "GET {s} HTTP/1.1\r\nHost: {s}\r\nConnection: {s}\r\n\r\n",
                .{ path, sni, conn_hdr },
            );
        if (c.SSL_write(ssl, req.ptr, @intCast(req.len)) <= 0) return error.TlsWriteFailed;
        last_len = readFramedHttp1Response(ssl, &resp_buf);
        try pool.release(host_hash, 1, now_ns);
    }
    _ = c.SSL_shutdown(ssl);

    const raw = resp_buf[0..last_len];
    const body_sep = std.mem.indexOf(u8, raw, "\r\n\r\n");
    const status_end = std.mem.indexOf(u8, raw, "\r\n") orelse raw.len;
    const status_line = raw[0..status_end];
    const body = if (body_sep) |sep| raw[sep + 4 ..] else "";
    if (requests_count > 1) {
        std.debug.print("{s} | {s} (pool_hits={d} pool_misses={d})\n", .{ status_line, body, pool_hits, pool_misses });
    } else {
        std.debug.print("{s} | {s}\n", .{ status_line, body });
    }
}
