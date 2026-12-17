//! Loopback tests for reusable `TlsClientContext` and persistent HTTP/1.1
//! keep-alive `TlsClientConnection` over `tls.bio_pipe.BioPipe`.

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const core_io = @import("core_io");
const tls = @import("tls");
const pki = @import("pki");
const http_wire = @import("http_wire");
const root = @import("root.zig");
const tls_conn = @import("tls_conn.zig");
const tls_transport = @import("tls_transport.zig");
const budget_mod = @import("budget.zig");

const c = if (build_options.enable_tls) http_wire.c_cores.c else struct {};
const TlsClientContext = tls_conn.TlsClientContext;
const TlsClientConnection = tls_conn.TlsClientConnection;
const TlsTransportCtx = tls_transport.TlsTransportCtx;
const TransferBudget = budget_mod.TransferBudget;

const ServerBehavior = enum {
    keep_alive_echo,
    unsolicited_plaintext_after_first,
    close_header_on_first,
    clean_eof_after_first,
    stall_on_second,
    http10_default_close,
    http10_explicit_keep_alive,
    early_413_upload_reject,
};

fn waitFlagBounded(io: std.Io, flag: *const std.atomic.Value(bool), max_ms: u32) !void {
    const step_ms: u32 = 5;
    var waited: u32 = 0;
    while (!flag.load(.acquire)) : (waited += step_ms) {
        if (waited >= max_ms) return error.TestTimeout;
        io.sleep(.fromMilliseconds(step_ms), .awake) catch {};
    }
}

fn acceptBounded(
    listener: *core_io.os_driver.TcpListener,
    stop_flag: *const std.atomic.Value(bool),
) ?core_io.os_driver.TcpStream {
    _ = listener.setListenerNonBlocking();
    while (!stop_flag.load(.acquire)) {
        if (!listener.waitReadable(50)) continue;
        const maybe_peer = listener.acceptIfReady() catch return null;
        if (maybe_peer) |peer| return peer;
    }
    return null;
}

fn runLoopbackTlsServer(
    io: std.Io,
    listener: *core_io.os_driver.TcpListener,
    srv_ctx: *c.SSL_CTX,
    behavior: ServerBehavior,
    max_conns: u32,
    accept_count: *std.atomic.Value(u32),
    request_count: *std.atomic.Value(u32),
    stop_flag: *std.atomic.Value(bool),
    ready_flag: ?*std.atomic.Value(bool),
) void {
    var accepted: u32 = 0;
    while (accepted < max_conns and !stop_flag.load(.acquire)) : (accepted += 1) {
        var peer = acceptBounded(listener, stop_flag) orelse return;
        defer peer.close(io);
        _ = accept_count.fetchAdd(1, .release);
        peer.setTimeouts(3_000, 3_000);
        if (!peer.setNonBlocking()) return;

        const ssl = c.SSL_new(srv_ctx) orelse return;
        defer c.SSL_free(ssl);
        var int_bio_opt: ?*c.BIO = null;
        var net_bio_opt: ?*c.BIO = null;
        if (c.BIO_new_bio_pair(&int_bio_opt, tls.bio_pipe.bio_buf_bytes, &net_bio_opt, tls.bio_pipe.bio_buf_bytes) != 1) return;
        const net_bio = net_bio_opt orelse return;
        defer _ = c.BIO_free(net_bio);
        c.SSL_set_bio(ssl, int_bio_opt, int_bio_opt);

        var tctx = TlsTransportCtx.fromBudget(&peer, ssl, net_bio, TransferBudget.init(io, .{
            .read_timeout_ms = 3_000,
            .write_timeout_ms = 3_000,
        }));

        // Server-side TLS 1.3 accept loop over memory BIO pair.
        var hs_ok = false;
        while (!stop_flag.load(.acquire)) {
            const rc = c.SSL_accept(ssl);
            tctx.flushNetBio(null, true, null) catch break;
            if (rc == 1) {
                hs_ok = true;
                break;
            }
            const ssl_err = c.SSL_get_error(ssl, rc);
            if (ssl_err == c.SSL_ERROR_WANT_WRITE) continue;
            if (ssl_err == c.SSL_ERROR_WANT_READ) {
                const pulled = tctx.pullAvailableCiphertext() catch break;
                if (pulled) continue;
                if (tctx.peer_eof or tctx.rx_err) break;
                const dl = budget_mod.computeDeadlineFromTimeoutMs(io, 100);
                peer.waitReady(io, true, false, dl, null) catch continue;
                _ = tctx.pullAvailableCiphertext() catch break;
                continue;
            }
            break;
        }
        if (!hs_ok) continue;

        var req_idx: u32 = 0;
        var req_buf: [4096]u8 = undefined;
        while (!stop_flag.load(.acquire)) {
            const n = TlsTransportCtx.read(&tctx, &req_buf) catch break;
            if (n == 0) break;
            req_idx += 1;
            _ = request_count.fetchAdd(1, .release);

            switch (behavior) {
                .keep_alive_echo => {
                    var resp_buf: [256]u8 = undefined;
                    var body_buf: [32]u8 = undefined;
                    const body = std.fmt.bufPrint(&body_buf, "req-{d}", .{req_idx}) catch break;
                    const resp = std.fmt.bufPrint(
                        &resp_buf,
                        "HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nConnection: keep-alive\r\n\r\n{s}",
                        .{ body.len, body },
                    ) catch break;
                    TlsTransportCtx.writeAll(&tctx, resp) catch break;
                },
                .unsolicited_plaintext_after_first => {
                    const resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                    TlsTransportCtx.writeAll(&tctx, resp) catch break;
                    TlsTransportCtx.writeAll(&tctx, "UNSOLICITED-FRAME\r\n") catch break;
                    if (ready_flag) |rf| rf.store(true, .release);
                    var wait_buf: [16]u8 = undefined;
                    _ = TlsTransportCtx.read(&tctx, &wait_buf) catch {};
                    break;
                },
                .close_header_on_first => {
                    const resp = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone";
                    TlsTransportCtx.writeAll(&tctx, resp) catch break;
                    var wait_buf: [16]u8 = undefined;
                    _ = TlsTransportCtx.read(&tctx, &wait_buf) catch {};
                    break;
                },
                .clean_eof_after_first => {
                    const resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                    TlsTransportCtx.writeAll(&tctx, resp) catch break;
                    tctx.shutdownBestEffort();
                    if (ready_flag) |rf| rf.store(true, .release);
                    break;
                },
                .stall_on_second => {
                    if (req_idx == 1) {
                        const resp = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nfirst";
                        TlsTransportCtx.writeAll(&tctx, resp) catch break;
                    } else {
                        var waited: u32 = 0;
                        while (!stop_flag.load(.acquire) and waited < 50) : (waited += 1) {
                            io.sleep(.fromMilliseconds(20), .awake) catch break;
                        }
                        break;
                    }
                },
                .http10_default_close => {
                    const resp = "HTTP/1.0 200 OK\r\nContent-Length: 4\r\n\r\nv1.0";
                    TlsTransportCtx.writeAll(&tctx, resp) catch break;
                    var wait_buf: [16]u8 = undefined;
                    _ = TlsTransportCtx.read(&tctx, &wait_buf) catch {};
                    break;
                },
                .http10_explicit_keep_alive => {
                    const resp = "HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 4\r\n\r\nv1.0";
                    TlsTransportCtx.writeAll(&tctx, resp) catch break;
                },
                .early_413_upload_reject => {
                    // Reject immediately upon receiving request headers before upload body finishes.
                    const resp = "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                    TlsTransportCtx.writeAll(&tctx, resp) catch break;
                    if (ready_flag) |rf| rf.store(true, .release);
                    var wait_buf: [16]u8 = undefined;
                    _ = TlsTransportCtx.read(&tctx, &wait_buf) catch {};
                    break;
                },
            }
        }
    }
}

test "TlsClientConnection TLS-disabled stub methods compile cleanly" {
    if (comptime build_options.enable_tls) return;
    const io = std.testing.io;
    var ctx = TlsClientContext{};
    const addr = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 443 };
    try std.testing.expectError(error.TlsCoresDisabled, TlsClientConnection.connect(io, &ctx, addr, .{}));
    var budget = TransferBudget.init(io, .{});
    try std.testing.expectError(error.TlsCoresDisabled, TlsClientConnection.connectWithBudget(io, &ctx, addr, .{}, &budget));
    var conn: TlsClientConnection = .{};
    defer conn.deinit();
    try std.testing.expect(conn.isExpired());
    try std.testing.expect(!conn.isReusable());
    try std.testing.expectError(error.TlsCoresDisabled, conn.assertIdleClean());
    var scratch: [64]u8 = undefined;
    var resp_buf: [64]u8 = undefined;
    switch (conn.exchange(.{}, &scratch, &resp_buf)) {
        .retryable_before_write => |err| try std.testing.expectEqual(error.TlsCoresDisabled, err),
        else => return error.TestUnexpectedResult,
    }
    switch (conn.exchangeWithBudget(.{}, budget, &scratch, &resp_buf)) {
        .retryable_before_write => |err| try std.testing.expectEqual(error.TlsCoresDisabled, err),
        else => return error.TestUnexpectedResult,
    }
}

test "TlsClientContext and TlsClientConnection reuse one TLS 1.3 connection across keep-alive exchanges" {
    if (comptime builtin.os.tag == .windows or !build_options.enable_tls) return;

    const io = std.testing.io;
    var harness = try pki.x509.LoopbackMtlsHarness.init("localhost", "DNS:localhost,IP:127.0.0.1", "worker-1", "URI:spiffe://sluice/worker-1");
    defer harness.deinit();

    const srv_ctx_raw = try tls.ctx.createServerCtx(.{ .min_version = .tls1_3 });
    defer tls.ctx.freeCtx(srv_ctx_raw);
    const srv_ctx: *c.SSL_CTX = @ptrCast(@alignCast(srv_ctx_raw));
    try harness.configureServerSslCtx(srv_ctx, true);

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
    defer listener.close(io);
    const port = listener.bound_addr.port;

    var accept_count = std.atomic.Value(u32).init(0);
    var request_count = std.atomic.Value(u32).init(0);
    var stop_flag = std.atomic.Value(bool).init(false);

    const SrvArgs = struct {
        io: std.Io,
        listener: *core_io.os_driver.TcpListener,
        srv_ctx: *c.SSL_CTX,
        accept_count: *std.atomic.Value(u32),
        request_count: *std.atomic.Value(u32),
        stop_flag: *std.atomic.Value(bool),
    };
    const srv_thread = try std.Thread.spawn(.{}, struct {
        fn run(a: SrvArgs) void {
            runLoopbackTlsServer(a.io, a.listener, a.srv_ctx, .keep_alive_echo, 2, a.accept_count, a.request_count, a.stop_flag, null);
        }
    }.run, .{SrvArgs{
        .io = io,
        .listener = &listener,
        .srv_ctx = srv_ctx,
        .accept_count = &accept_count,
        .request_count = &request_count,
        .stop_flag = &stop_flag,
    }});
    defer {
        stop_flag.store(true, .release);
        srv_thread.join();
    }

    const pins = [_][32]u8{harness.server_spki_sha256};
    var tls_ctx = try TlsClientContext.init(io, .{
        .trust_mode = .spki_pin_only,
        .verify_peer = true,
        .harness = &harness,
        .present_harness_client_cert = true,
        .expected_spki_sha256_pins = &pins,
        .disable_session_resumption = true,
    });
    defer tls_ctx.deinit();

    const addr = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port };
    var scratch: [2048]u8 = undefined;
    var resp_buf: [2048]u8 = undefined;

    // First persistent connection executes 3 sequential keep-alive exchanges on 1 TLS handshake.
    {
        var conn = try TlsClientConnection.connect(io, &tls_ctx, addr, .{
            .server_name = "localhost",
            .enforce_ssrf = false,
            .read_timeout_ms = 2_000,
            .write_timeout_ms = 2_000,
        });
        defer conn.deinit();

        try std.testing.expect(conn.negotiatedGroupId() != null);
        const expected_bodies = [_][]const u8{ "req-1", "req-2", "req-3" };
        for (expected_bodies, 0..) |expected, idx| {
            var reach: root.AbortReach = .after_request_write;
            const outcome = conn.exchange(.{
                .method = if (idx == 1) .POST else .GET,
                .path = "/keepalive",
                .host = "localhost",
                .body = if (idx == 1) "payload" else "",
                .enforce_ssrf = false,
                .keep_alive = true,
                .read_timeout_ms = 2_000,
                .write_timeout_ms = 2_000,
                .abort_reach = &reach,
            }, &scratch, &resp_buf);
            switch (outcome) {
                .ok => |resp| {
                    try std.testing.expectEqual(@as(u16, 200), resp.status);
                    try std.testing.expectEqualStrings(expected, resp.body);
                },
                else => return error.TestUnexpectedResult,
            }
            try std.testing.expectEqual(root.AbortReach.after_request_write, reach);
            try std.testing.expect(conn.isReusable());
        }
        try std.testing.expectEqual(@as(u64, 3), conn.exchanges_completed);
        try std.testing.expectEqual(@as(u32, 1), accept_count.load(.acquire));
    }

    // Reuse the same TlsClientContext for a second independent connection.
    {
        var conn2 = try TlsClientConnection.connect(io, &tls_ctx, addr, .{
            .server_name = "localhost",
            .enforce_ssrf = false,
            .read_timeout_ms = 2_000,
            .write_timeout_ms = 2_000,
        });
        defer conn2.deinit();

        const outcome = conn2.exchange(.{
            .method = .GET,
            .path = "/second-conn",
            .host = "localhost",
            .enforce_ssrf = false,
            .keep_alive = true,
            .read_timeout_ms = 2_000,
            .write_timeout_ms = 2_000,
        }, &scratch, &resp_buf);
        switch (outcome) {
            .ok => |resp| {
                try std.testing.expectEqual(@as(u16, 200), resp.status);
                try std.testing.expectEqualStrings("req-1", resp.body);
            },
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expectEqual(@as(u32, 2), accept_count.load(.acquire));
    }
}

test "TlsClientConnection rejects unsolicited plaintext, peer close, Connection: close, HTTP/1.0 default-close, early upload reject, and max-age expiry" {
    if (comptime builtin.os.tag == .windows or !build_options.enable_tls) return;

    const io = std.testing.io;
    var harness = try pki.x509.LoopbackMtlsHarness.init("localhost", "DNS:localhost,IP:127.0.0.1", "worker-1", "URI:spiffe://sluice/worker-1");
    defer harness.deinit();

    const srv_ctx_raw = try tls.ctx.createServerCtx(.{ .min_version = .tls1_3 });
    defer tls.ctx.freeCtx(srv_ctx_raw);
    const srv_ctx: *c.SSL_CTX = @ptrCast(@alignCast(srv_ctx_raw));
    try harness.configureServerSslCtx(srv_ctx, false);

    var tls_ctx = try TlsClientContext.init(io, .{
        .verify_peer = true,
        .harness = &harness,
    });
    defer tls_ctx.deinit();

    var scratch: [2048]u8 = undefined;
    var resp_buf: [2048]u8 = undefined;

    // 1. Unsolicited plaintext on idle keep-alive channel fails closed before writing next request.
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
        defer listener.close(io);
        var ac = std.atomic.Value(u32).init(0);
        var rc = std.atomic.Value(u32).init(0);
        var stop = std.atomic.Value(bool).init(false);
        var ready = std.atomic.Value(bool).init(false);

        const t = try std.Thread.spawn(.{}, struct {
            fn run(i: std.Io, l: *core_io.os_driver.TcpListener, sc: *c.SSL_CTX, a: *std.atomic.Value(u32), r: *std.atomic.Value(u32), s: *std.atomic.Value(bool), rf: *std.atomic.Value(bool)) void {
                runLoopbackTlsServer(i, l, sc, .unsolicited_plaintext_after_first, 1, a, r, s, rf);
            }
        }.run, .{ io, &listener, srv_ctx, &ac, &rc, &stop, &ready });
        defer {
            stop.store(true, .release);
            t.join();
        }

        var conn = try TlsClientConnection.connect(io, &tls_ctx, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = listener.bound_addr.port }, .{
            .server_name = "localhost",
            .enforce_ssrf = false,
        });
        defer conn.deinit();

        switch (conn.exchange(.{ .enforce_ssrf = false, .keep_alive = true }, &scratch, &resp_buf)) {
            .ok => |resp| try std.testing.expectEqualStrings("ok", resp.body),
            else => return error.TestUnexpectedResult,
        }

        try waitFlagBounded(io, &ready, 2_000);
        // Ensure loopback kernel socket has delivered the unsolicited record to our receive buffer.
        const dl = budget_mod.computeDeadlineFromTimeoutMs(io, 1_000);
        _ = conn.stream.waitReady(io, true, false, dl, null) catch {};

        var reach: root.AbortReach = .after_request_write;
        switch (conn.exchange(.{ .enforce_ssrf = false, .keep_alive = true, .abort_reach = &reach }, &scratch, &resp_buf)) {
            .retryable_before_write => |err| try std.testing.expectEqual(error.UnexpectedPlaintext, err),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expectEqual(root.AbortReach.before_request_write, reach);
        try std.testing.expect(!conn.isReusable());
    }

    // 2. Server sending `Connection: close` marks connection non-reusable after clean exchange.
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
        defer listener.close(io);
        var ac = std.atomic.Value(u32).init(0);
        var rc = std.atomic.Value(u32).init(0);
        var stop = std.atomic.Value(bool).init(false);

        const t = try std.Thread.spawn(.{}, struct {
            fn run(i: std.Io, l: *core_io.os_driver.TcpListener, sc: *c.SSL_CTX, a: *std.atomic.Value(u32), r: *std.atomic.Value(u32), s: *std.atomic.Value(bool)) void {
                runLoopbackTlsServer(i, l, sc, .close_header_on_first, 1, a, r, s, null);
            }
        }.run, .{ io, &listener, srv_ctx, &ac, &rc, &stop });
        defer {
            stop.store(true, .release);
            t.join();
        }

        var conn = try TlsClientConnection.connect(io, &tls_ctx, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = listener.bound_addr.port }, .{
            .server_name = "localhost",
            .enforce_ssrf = false,
        });
        defer conn.deinit();

        switch (conn.exchange(.{ .enforce_ssrf = false, .keep_alive = true }, &scratch, &resp_buf)) {
            .ok => |resp| try std.testing.expectEqualStrings("done", resp.body),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expect(!conn.isReusable());
        switch (conn.exchange(.{ .enforce_ssrf = false, .keep_alive = true }, &scratch, &resp_buf)) {
            .retryable_before_write => |err| try std.testing.expectEqual(error.ConnectionPoisoned, err),
            else => return error.TestUnexpectedResult,
        }
    }

    // 3. Peer closing idle keep-alive channel cleanly is detected before writing next request.
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
        defer listener.close(io);
        var ac = std.atomic.Value(u32).init(0);
        var rc = std.atomic.Value(u32).init(0);
        var stop = std.atomic.Value(bool).init(false);
        var ready = std.atomic.Value(bool).init(false);

        const t = try std.Thread.spawn(.{}, struct {
            fn run(i: std.Io, l: *core_io.os_driver.TcpListener, sc: *c.SSL_CTX, a: *std.atomic.Value(u32), r: *std.atomic.Value(u32), s: *std.atomic.Value(bool), rf: *std.atomic.Value(bool)) void {
                runLoopbackTlsServer(i, l, sc, .clean_eof_after_first, 1, a, r, s, rf);
            }
        }.run, .{ io, &listener, srv_ctx, &ac, &rc, &stop, &ready });
        defer {
            stop.store(true, .release);
            t.join();
        }

        var conn = try TlsClientConnection.connect(io, &tls_ctx, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = listener.bound_addr.port }, .{
            .server_name = "localhost",
            .enforce_ssrf = false,
        });
        defer conn.deinit();

        switch (conn.exchange(.{ .enforce_ssrf = false, .keep_alive = true }, &scratch, &resp_buf)) {
            .ok => |resp| try std.testing.expectEqualStrings("ok", resp.body),
            else => return error.TestUnexpectedResult,
        }

        try waitFlagBounded(io, &ready, 2_000);
        const dl = budget_mod.computeDeadlineFromTimeoutMs(io, 1_000);
        _ = conn.stream.waitReady(io, true, false, dl, null) catch {};

        switch (conn.exchange(.{ .enforce_ssrf = false, .keep_alive = true }, &scratch, &resp_buf)) {
            .retryable_before_write => |err| try std.testing.expectEqual(error.PeerClosed, err),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expect(!conn.isReusable());
    }

    // 4. HTTP/1.0 response without `Connection: keep-alive` defaults to close (poisoned).
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
        defer listener.close(io);
        var ac = std.atomic.Value(u32).init(0);
        var rc = std.atomic.Value(u32).init(0);
        var stop = std.atomic.Value(bool).init(false);

        const t = try std.Thread.spawn(.{}, struct {
            fn run(i: std.Io, l: *core_io.os_driver.TcpListener, sc: *c.SSL_CTX, a: *std.atomic.Value(u32), r: *std.atomic.Value(u32), s: *std.atomic.Value(bool)) void {
                runLoopbackTlsServer(i, l, sc, .http10_default_close, 1, a, r, s, null);
            }
        }.run, .{ io, &listener, srv_ctx, &ac, &rc, &stop });
        defer {
            stop.store(true, .release);
            t.join();
        }

        var conn = try TlsClientConnection.connect(io, &tls_ctx, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = listener.bound_addr.port }, .{
            .server_name = "localhost",
            .enforce_ssrf = false,
        });
        defer conn.deinit();

        switch (conn.exchange(.{ .enforce_ssrf = false, .keep_alive = true }, &scratch, &resp_buf)) {
            .ok => |resp| {
                try std.testing.expectEqual(@as(u8, 0), resp.parsed.http_minor);
                try std.testing.expectEqualStrings("v1.0", resp.body);
            },
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expect(!conn.isReusable());
    }

    // 5. HTTP/1.0 response WITH `Connection: keep-alive` remains reusable.
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
        defer listener.close(io);
        var ac = std.atomic.Value(u32).init(0);
        var rc = std.atomic.Value(u32).init(0);
        var stop = std.atomic.Value(bool).init(false);

        const t = try std.Thread.spawn(.{}, struct {
            fn run(i: std.Io, l: *core_io.os_driver.TcpListener, sc: *c.SSL_CTX, a: *std.atomic.Value(u32), r: *std.atomic.Value(u32), s: *std.atomic.Value(bool)) void {
                runLoopbackTlsServer(i, l, sc, .http10_explicit_keep_alive, 1, a, r, s, null);
            }
        }.run, .{ io, &listener, srv_ctx, &ac, &rc, &stop });
        defer {
            stop.store(true, .release);
            t.join();
        }

        var conn = try TlsClientConnection.connect(io, &tls_ctx, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = listener.bound_addr.port }, .{
            .server_name = "localhost",
            .enforce_ssrf = false,
        });
        defer conn.deinit();

        switch (conn.exchange(.{ .enforce_ssrf = false, .keep_alive = true }, &scratch, &resp_buf)) {
            .ok => |resp| try std.testing.expectEqualStrings("v1.0", resp.body),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expect(conn.isReusable());
    }

    // 6. Early 413 rejection during streaming upload returns 413 but keeps connection poisoned.
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
        defer listener.close(io);
        var ac = std.atomic.Value(u32).init(0);
        var rc = std.atomic.Value(u32).init(0);
        var stop = std.atomic.Value(bool).init(false);
        var srv_wrote_413 = std.atomic.Value(bool).init(false);

        const t = try std.Thread.spawn(.{}, struct {
            fn run(i: std.Io, l: *core_io.os_driver.TcpListener, sc: *c.SSL_CTX, a: *std.atomic.Value(u32), r: *std.atomic.Value(u32), s: *std.atomic.Value(bool), rf: *std.atomic.Value(bool)) void {
                runLoopbackTlsServer(i, l, sc, .early_413_upload_reject, 1, a, r, s, rf);
            }
        }.run, .{ io, &listener, srv_ctx, &ac, &rc, &stop, &srv_wrote_413 });
        defer {
            stop.store(true, .release);
            t.join();
        }

        var conn = try TlsClientConnection.connect(io, &tls_ctx, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = listener.bound_addr.port }, .{
            .server_name = "localhost",
            .enforce_ssrf = false,
        });
        defer conn.deinit();

        // Synchronize the first upload block with the server's 413 write so the upload loop
        // deterministically observes the early response before the second block is read.
        const SyncUpload = struct {
            io: std.Io,
            ready: *const std.atomic.Value(bool),
            waited: bool = false,
            remaining: usize,
            reader: std.Io.Reader,

            fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
                const self: *@This() = @fieldParentPtr("reader", r);
                if (!self.waited) {
                    self.waited = true;
                    waitFlagBounded(self.io, self.ready, 2000) catch {};
                }
                if (self.remaining == 0) return error.EndOfStream;
                const chunk_len = @min(self.remaining, limit.toInt() orelse self.remaining);
                var buf: [512]u8 = @splat('A');
                const n = @min(chunk_len, buf.len);
                try w.writeAll(buf[0..n]);
                self.remaining -= n;
                return n;
            }
        };
        const upload_total: usize = 4096;
        var sync_upload = SyncUpload{
            .io = io,
            .ready = &srv_wrote_413,
            .remaining = upload_total,
            .reader = .{ .vtable = &.{ .stream = SyncUpload.stream }, .buffer = &.{}, .seek = 0, .end = 0 },
        };
        var small_scratch: [512]u8 = undefined;
        switch (conn.exchange(.{
            .method = .POST,
            .path = "/upload",
            .host = "localhost",
            .enforce_ssrf = false,
            .keep_alive = true,
            .upload = .{ .reader = &sync_upload.reader, .length = upload_total },
        }, &small_scratch, &resp_buf)) {
            .ok => |resp| {
                try std.testing.expectEqual(@as(u16, 413), resp.status);
                try std.testing.expect(resp.early_upload_response);
            },
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expect(!conn.isReusable());
    }

    // 7. Connection max-age expiry fails closed before writing.
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
        defer listener.close(io);
        var ac = std.atomic.Value(u32).init(0);
        var rc = std.atomic.Value(u32).init(0);
        var stop = std.atomic.Value(bool).init(false);

        const t = try std.Thread.spawn(.{}, struct {
            fn run(i: std.Io, l: *core_io.os_driver.TcpListener, sc: *c.SSL_CTX, a: *std.atomic.Value(u32), r: *std.atomic.Value(u32), s: *std.atomic.Value(bool)) void {
                runLoopbackTlsServer(i, l, sc, .keep_alive_echo, 1, a, r, s, null);
            }
        }.run, .{ io, &listener, srv_ctx, &ac, &rc, &stop });
        defer {
            stop.store(true, .release);
            t.join();
        }

        var conn = try TlsClientConnection.connect(io, &tls_ctx, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = listener.bound_addr.port }, .{
            .server_name = "localhost",
            .enforce_ssrf = false,
            .max_age_ms = 25,
        });
        defer conn.deinit();

        io.sleep(.fromMilliseconds(40), .awake) catch {};
        try std.testing.expect(conn.isExpired());
        try std.testing.expect(!conn.isReusable());

        switch (conn.exchange(.{ .enforce_ssrf = false, .keep_alive = true }, &scratch, &resp_buf)) {
            .retryable_before_write => |err| try std.testing.expectEqual(error.ConnectionExpired, err),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expectEqual(@as(u32, 0), rc.load(.acquire));
    }
}

test "TlsClientConnection enforces pre-write CancelToken and per-exchange read timeout with send-fate clarity" {
    if (comptime builtin.os.tag == .windows or !build_options.enable_tls) return;

    const io = std.testing.io;
    var harness = try pki.x509.LoopbackMtlsHarness.init("localhost", "DNS:localhost,IP:127.0.0.1", "worker-1", "URI:spiffe://sluice/worker-1");
    defer harness.deinit();

    const srv_ctx_raw = try tls.ctx.createServerCtx(.{ .min_version = .tls1_3 });
    defer tls.ctx.freeCtx(srv_ctx_raw);
    const srv_ctx: *c.SSL_CTX = @ptrCast(@alignCast(srv_ctx_raw));
    try harness.configureServerSslCtx(srv_ctx, false);

    var tls_ctx = try TlsClientContext.init(io, .{
        .verify_peer = true,
        .harness = &harness,
    });
    defer tls_ctx.deinit();

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
    defer listener.close(io);
    var ac = std.atomic.Value(u32).init(0);
    var rc = std.atomic.Value(u32).init(0);
    var stop = std.atomic.Value(bool).init(false);

    const t = try std.Thread.spawn(.{}, struct {
        fn run(i: std.Io, l: *core_io.os_driver.TcpListener, sc: *c.SSL_CTX, a: *std.atomic.Value(u32), r: *std.atomic.Value(u32), s: *std.atomic.Value(bool)) void {
            runLoopbackTlsServer(i, l, sc, .stall_on_second, 1, a, r, s, null);
        }
    }.run, .{ io, &listener, srv_ctx, &ac, &rc, &stop });
    defer {
        stop.store(true, .release);
        t.join();
    }

    var conn = try TlsClientConnection.connect(io, &tls_ctx, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = listener.bound_addr.port }, .{
        .server_name = "localhost",
        .enforce_ssrf = false,
    });
    defer conn.deinit();

    var scratch: [2048]u8 = undefined;
    var resp_buf: [2048]u8 = undefined;

    // Exchange 1 succeeds.
    switch (conn.exchange(.{ .enforce_ssrf = false, .keep_alive = true }, &scratch, &resp_buf)) {
        .ok => |resp| try std.testing.expectEqualStrings("first", resp.body),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expect(conn.isReusable());

    // Pre-write cancellation stops before writing any bytes and leaves connection intact.
    var cancel = core_io.CancelToken{};
    cancel.cancel();
    var cancel_reach: root.AbortReach = .after_request_write;
    switch (conn.exchange(.{
        .enforce_ssrf = false,
        .keep_alive = true,
        .cancel_token = &cancel,
        .abort_reach = &cancel_reach,
    }, &scratch, &resp_buf)) {
        .retryable_before_write => |err| try std.testing.expectEqual(error.Canceled, err),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(root.AbortReach.before_request_write, cancel_reach);
    try std.testing.expectEqual(@as(u32, 1), rc.load(.acquire));
    try std.testing.expect(conn.isReusable());

    // Exchange 2 writes the request, then stalls on server -> per-exchange ReadTimeout -> failed_after_write + poisoned.
    var timeout_reach: root.AbortReach = .before_request_write;
    switch (conn.exchange(.{
        .enforce_ssrf = false,
        .keep_alive = true,
        .read_timeout_ms = 120,
        .total_timeout_ms = 500,
        .abort_reach = &timeout_reach,
    }, &scratch, &resp_buf)) {
        .failed_after_write => |err| try std.testing.expectEqual(error.ReadTimeout, err),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(root.AbortReach.after_request_write, timeout_reach);
    try std.testing.expect(!conn.isReusable());
}
