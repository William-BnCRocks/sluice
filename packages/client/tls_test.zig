//! Live-loopback TLS 1.3 and mTLS tests for the outbound client.

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const core_io = @import("core_io");
const tls = @import("tls");
const pki = @import("pki");
const http_wire = @import("http_wire");
const budget_mod = @import("budget.zig");
const tls_transport = @import("tls_transport.zig");
const root = @import("root.zig");

const c = if (build_options.enable_tls) http_wire.c_cores.c else struct {};
const CancelToken = root.CancelToken;
const Upload = root.Upload;
const ResponseSink = root.ResponseSink;
const ResponseHead = root.ResponseHead;
const RequestOptions = root.RequestOptions;
const TlsRequestOptions = root.TlsRequestOptions;
const requestTls13 = root.requestTls13;
const TlsTransportCtx = tls_transport.TlsTransportCtx;
const TransferBudget = budget_mod.TransferBudget;
const computeDeadlineFromTimeoutMs = budget_mod.computeDeadlineFromTimeoutMs;

test "requestTls13 pins hybrid PQ groups and rejects P-384-only TLS 1.3 servers" {
    if (!build_options.enable_tls or builtin.os.tag == .windows) return;
    const io = std.testing.io;

    var leaf = try pki.x509.issueLeaf(null, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 1, 3600);
    defer leaf.deinit();

    const Srv = struct {
        io: std.Io,
        listener: *core_io.os_driver.TcpListener,
        leaf: *pki.x509.KeyCertPair,
        groups: [:0]const u8,
        out_group: *std.atomic.Value(u16),

        fn run(ctx: @This()) void {
            const ssl_ctx_raw = tls.ctx.createServerCtx(.{ .groups = ctx.groups }) catch return;
            defer tls.ctx.freeCtx(ssl_ctx_raw);
            const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(ssl_ctx_raw));
            // Clear server group preference so the server follows the client's group order,
            // proving that requestTls13 offers X25519MLKEM768 ahead of classical X25519.
            _ = c.SSL_CTX_clear_options(ssl_ctx, c.SSL_OP_CIPHER_SERVER_PREFERENCE);
            if (c.SSL_CTX_use_certificate(ssl_ctx, @ptrCast(@alignCast(ctx.leaf.cert))) != 1) return;
            if (c.SSL_CTX_use_PrivateKey(ssl_ctx, @ptrCast(@alignCast(ctx.leaf.pkey))) != 1) return;
            var peer = ctx.listener.accept(ctx.io) catch return;
            defer peer.close(ctx.io);
            const ssl = c.SSL_new(ssl_ctx) orelse return;
            defer c.SSL_free(ssl);
            if (c.SSL_set_fd(ssl, @intCast(peer.handle())) != 1) return;
            if (c.SSL_accept(ssl) != 1) return;
            ctx.out_group.store(tls.ctx.negotiatedGroupId(ssl), .release);
            var req_buf: [512]u8 = undefined;
            const n = c.SSL_read(ssl, &req_buf, req_buf.len);
            if (n > 0) {
                const resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                _ = c.SSL_write(ssl, resp.ptr, @intCast(resp.len));
            }
            _ = c.SSL_shutdown(ssl);
        }
    };

    // 1. Server offering only P-384 is rejected by requestTls13.
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
        defer listener.close(io);
        var neg_group = std.atomic.Value(u16).init(0);
        const th = try std.Thread.spawn(.{}, Srv.run, .{Srv{
            .io = io,
            .listener = &listener,
            .leaf = &leaf,
            .groups = "P-384",
            .out_group = &neg_group,
        }});
        defer th.join();

        var wire: [1024]u8 = undefined;
        var rbuf: [1024]u8 = undefined;
        try std.testing.expectError(
            error.TlsHandshakeFailed,
            requestTls13(
                io,
                listener.bound_addr,
                .{
                    .verify_peer = false,
                    .request = .{ .enforce_ssrf = false, .read_timeout_ms = 2000, .total_timeout_ms = 5000 },
                },
                &wire,
                &rbuf,
            ),
        );
        try std.testing.expectEqual(@as(u16, 0), neg_group.load(.acquire));
    }

    // Default client preference and a caller's explicit classical-only pin.
    for ([_]struct { groups: [:0]const u8, expected: u16 }{
        .{ .groups = tls.ctx.default_pq_groups, .expected = tls.ctx.hybrid_x25519_mlkem768_id },
        .{ .groups = "X25519", .expected = 0x001d },
    }) |case| {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
        defer listener.close(io);
        var neg_group = std.atomic.Value(u16).init(0);
        const th = try std.Thread.spawn(.{}, Srv.run, .{Srv{
            .io = io,
            .listener = &listener,
            .leaf = &leaf,
            .groups = "X25519:X25519MLKEM768",
            .out_group = &neg_group,
        }});
        defer th.join();

        var wire: [1024]u8 = undefined;
        var rbuf: [1024]u8 = undefined;
        const res = try requestTls13(
            io,
            listener.bound_addr,
            .{
                .groups = case.groups,
                .verify_peer = false,
                .request = .{ .enforce_ssrf = false, .read_timeout_ms = 2000, .total_timeout_ms = 5000 },
            },
            &wire,
            &rbuf,
        );
        try std.testing.expectEqual(@as(u16, 200), res.status);
        try std.testing.expectEqual(case.expected, neg_group.load(.acquire));
    }
}

test "requestTls13 enforces issuer-scoped RevocationList across two CAs sharing a leaf serial" {
    if (comptime builtin.os.tag == .windows or !build_options.enable_tls) return;
    const io = std.testing.io;

    var ca_a = try pki.x509.generateCa("client-rev-ca-a", null, 1, 3600);
    defer ca_a.deinit();
    var leaf_a = try pki.x509.issueLeaf(&ca_a, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 100, 3600);
    defer leaf_a.deinit();

    var ca_b = try pki.x509.generateCa("client-rev-ca-b", null, 1, 3600);
    defer ca_b.deinit();
    var leaf_b = try pki.x509.issueLeaf(&ca_b, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 100, 3600);
    defer leaf_b.deinit();

    var rev = tls.RevocationList{};
    const ca_a_digest = try pki.x509.computeSubjectSha256(ca_a.cert);
    try rev.revokeForIssuer(ca_a_digest, 100);

    const SrvCtx = struct {
        io: std.Io,
        listener: *core_io.os_driver.TcpListener,
        leaf: *pki.x509.KeyCertPair,

        fn run(ctx: @This()) void {
            const ssl_ctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return;
            defer c.SSL_CTX_free(ssl_ctx);
            if (c.SSL_CTX_use_certificate(ssl_ctx, @ptrCast(@alignCast(ctx.leaf.cert))) != 1) return;
            if (c.SSL_CTX_use_PrivateKey(ssl_ctx, @ptrCast(@alignCast(ctx.leaf.pkey))) != 1) return;
            var peer = ctx.listener.accept(ctx.io) catch return;
            defer peer.close(ctx.io);
            const ssl = c.SSL_new(ssl_ctx) orelse return;
            defer c.SSL_free(ssl);
            var int_bio: ?*c.BIO = null;
            var net_bio_opt: ?*c.BIO = null;
            if (c.BIO_new_bio_pair(&int_bio, 32 * 1024, &net_bio_opt, 32 * 1024) != 1) return;
            const net_bio = net_bio_opt orelse return;
            defer _ = c.BIO_free(net_bio);
            c.SSL_set_bio(ssl, int_bio, int_bio);
            var tctx = TlsTransportCtx.fromBudget(&peer, ssl, net_bio, TransferBudget.init(ctx.io, .{ .read_timeout_ms = 3_000, .write_timeout_ms = 3_000 }));
            if (!peer.setNonBlocking()) return;
            while (true) {
                const rc = c.SSL_accept(ssl);
                tctx.flushNetBio(null, true, null) catch return;
                if (rc == 1) break;
                const ssl_err = c.SSL_get_error(ssl, rc);
                if (ssl_err == c.SSL_ERROR_WANT_WRITE) continue;
                if (ssl_err == c.SSL_ERROR_WANT_READ) {
                    const pulled = tctx.pullAvailableCiphertext() catch return;
                    if (pulled) continue;
                    if (tctx.peer_eof or tctx.rx_err) return;
                    peer.waitReady(ctx.io, true, false, tctx.budgetView().effectiveReadDeadline(), null) catch return;
                    _ = tctx.pullAvailableCiphertext() catch return;
                    continue;
                }
                return;
            }
            var req_buf: [512]u8 = undefined;
            const n = TlsTransportCtx.read(&tctx, &req_buf) catch 0;
            if (n > 0) {
                const resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                TlsTransportCtx.writeAll(&tctx, resp) catch {};
            }
            tctx.shutdownBestEffort();
        }
    };

    // Server A (CA A, serial 100) must be rejected as PeerCertificateRevoked.
    {
        var listener_a = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
        defer listener_a.close(io);
        const th_a = try std.Thread.spawn(.{}, SrvCtx.run, .{SrvCtx{ .io = io, .listener = &listener_a, .leaf = &leaf_a }});
        defer th_a.join();

        var wire: [1024]u8 = undefined;
        var rbuf: [1024]u8 = undefined;
        try std.testing.expectError(
            error.PeerCertificateRevoked,
            requestTls13(
                io,
                listener_a.bound_addr,
                .{
                    .verify_peer = false,
                    .revocations = &rev,
                    .request = .{ .enforce_ssrf = false, .read_timeout_ms = 2000, .total_timeout_ms = 5000 },
                },
                &wire,
                &rbuf,
            ),
        );
    }

    // Server B (CA B, same serial 100) must succeed because revocation is scoped to CA A.
    for ([_]bool{ false, true }) |stream_response| {
        var listener_b = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
        defer listener_b.close(io);
        const th_b = try std.Thread.spawn(.{}, SrvCtx.run, .{SrvCtx{ .io = io, .listener = &listener_b, .leaf = &leaf_b }});
        defer th_b.join();

        var wire: [1024]u8 = undefined;
        var rbuf: [1024]u8 = undefined;
        var body: [2]u8 = undefined;
        var writer: std.Io.Writer = .fixed(&body);
        const sink = ResponseSink{
            .ctx = &writer,
            .selectWriter = struct {
                fn select(ctx: *anyopaque, head: *const ResponseHead) !*std.Io.Writer {
                    if (head.status != 200 or head.parsed.content_length != 2) return error.UnexpectedResponse;
                    return @ptrCast(@alignCast(ctx));
                }
            }.select,
        };
        const resp = try requestTls13(
            io,
            listener_b.bound_addr,
            .{
                .verify_peer = false,
                .revocations = &rev,
                .request = .{
                    .enforce_ssrf = false,
                    .read_timeout_ms = 2000,
                    .total_timeout_ms = 5000,
                    .response_sink = if (stream_response) sink else null,
                },
            },
            &wire,
            &rbuf,
        );
        try std.testing.expectEqual(@as(u16, 200), resp.status);
        if (stream_response) {
            try std.testing.expectEqual(2, resp.streamed_bytes.?);
            try std.testing.expectEqualStrings("ok", writer.buffered());
        } else try std.testing.expectEqualStrings("ok", resp.body);
    }
}

test "requestTls13 enforces idle_timeout_ms and CancelToken during stalled TLS negotiation" {
    if (!build_options.enable_tls) return error.SkipZigTest;
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
    var listener_closed = false;
    defer if (!listener_closed) listener.close(io);

    var stop = std.atomic.Value(bool).init(false);
    var accepted_count = std.atomic.Value(u32).init(0);
    const SilentTlsPeer = struct {
        fn run(
            srv_io: std.Io,
            l: *core_io.os_driver.TcpListener,
            done: *std.atomic.Value(bool),
            accepted: *std.atomic.Value(u32),
        ) void {
            _ = l.setListenerNonBlocking();
            for (0..2) |_| {
                var accepted_peer: ?core_io.os_driver.TcpStream = null;
                while (!done.load(.acquire)) {
                    accepted_peer = l.acceptIfReady() catch return;
                    if (accepted_peer != null) break;
                    srv_io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch return;
                }
                var peer = accepted_peer orelse return;
                defer peer.close(srv_io);
                _ = peer.setNonBlocking();
                _ = accepted.fetchAdd(1, .acq_rel);
                var buf: [512]u8 = undefined;
                while (!done.load(.acquire)) {
                    srv_io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch break;
                    if (peer.recvNonBlocking(&buf) == .eof) break;
                }
            }
        }
    };
    const thr = try std.Thread.spawn(.{}, SilentTlsPeer.run, .{ io, &listener, &stop, &accepted_count });
    defer {
        stop.store(true, .release);
        thr.join();
        if (!listener_closed) {
            listener.close(io);
            listener_closed = true;
        }
    }

    var wire: [512]u8 = undefined;
    var resp: [512]u8 = undefined;

    // 1. Stalled TLS handshake hits IdleTimeout.
    const start_ns = std.Io.Clock.awake.now(io).nanoseconds;
    try std.testing.expectError(error.IdleTimeout, requestTls13(io, listener.bound_addr, .{
        .server_name = "localhost",
        .verify_peer = false,
        .request = .{
            .method = .GET,
            .path = "/tls-idle",
            .host = "localhost",
            .enforce_ssrf = false,
            .read_timeout_ms = 5_000,
            .write_timeout_ms = 5_000,
            .total_timeout_ms = 5_000,
            .idle_timeout_ms = 100,
        },
    }, &wire, &resp));
    const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - start_ns, std.time.ns_per_ms);
    try std.testing.expect(elapsed_ms < 1_500);

    // 2. Explicit CancelToken aborts stalled TLS handshake promptly.
    var token = CancelToken{};
    const Canceler = struct {
        fn run(c_io: std.Io, tok: *CancelToken, accepted: *std.atomic.Value(u32), done: *std.atomic.Value(bool)) void {
            while (accepted.load(.acquire) < 2 and !done.load(.acquire)) {
                c_io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch return;
            }
            if (done.load(.acquire)) return;
            c_io.sleep(std.Io.Duration.fromMilliseconds(25), .awake) catch {};
            tok.cancel();
        }
    };
    const cancel_thr = try std.Thread.spawn(.{}, Canceler.run, .{ io, &token, &accepted_count, &stop });
    defer {
        stop.store(true, .release);
        cancel_thr.join();
    }

    const cancel_start = std.Io.Clock.awake.now(io).nanoseconds;
    try std.testing.expectError(error.Canceled, requestTls13(io, listener.bound_addr, .{
        .server_name = "localhost",
        .verify_peer = false,
        .request = .{
            .method = .GET,
            .path = "/tls-cancel",
            .host = "localhost",
            .enforce_ssrf = false,
            .read_timeout_ms = 5_000,
            .write_timeout_ms = 5_000,
            .total_timeout_ms = 5_000,
            .cancel_token = &token,
        },
    }, &wire, &resp));
    const cancel_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - cancel_start, std.time.ns_per_ms);
    try std.testing.expect(cancel_ms < 1_000);
}

test "requestTls13 requires TLS close_notify for close-delimited responses and rejects raw TCP EOF" {
    if (!build_options.enable_tls) return error.SkipZigTest;
    const io = std.testing.io;
    var ca = try pki.x509.generateCa("client-eof-ca", null, 1, 3600);
    defer ca.deinit();
    var leaf = try pki.x509.issueLeaf(&ca, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 200, 3600);
    defer leaf.deinit();

    const CloseDelimitSrv = struct {
        io: std.Io,
        listener: *core_io.os_driver.TcpListener,
        leaf: *pki.x509.KeyCertPair,
        send_close_notify: bool,

        fn run(ctx: @This()) void {
            const ssl_ctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return;
            defer c.SSL_CTX_free(ssl_ctx);
            if (c.SSL_CTX_use_certificate(ssl_ctx, @ptrCast(@alignCast(ctx.leaf.cert))) != 1) return;
            if (c.SSL_CTX_use_PrivateKey(ssl_ctx, @ptrCast(@alignCast(ctx.leaf.pkey))) != 1) return;
            var peer = ctx.listener.accept(ctx.io) catch return;
            defer peer.close(ctx.io);
            const ssl = c.SSL_new(ssl_ctx) orelse return;
            defer c.SSL_free(ssl);
            var int_bio: ?*c.BIO = null;
            var net_bio_opt: ?*c.BIO = null;
            if (c.BIO_new_bio_pair(&int_bio, 32 * 1024, &net_bio_opt, 32 * 1024) != 1) return;
            const net_bio = net_bio_opt orelse return;
            defer _ = c.BIO_free(net_bio);
            c.SSL_set_bio(ssl, int_bio, int_bio);
            var tctx = TlsTransportCtx.fromBudget(&peer, ssl, net_bio, TransferBudget.init(ctx.io, .{ .read_timeout_ms = 3_000, .write_timeout_ms = 3_000 }));
            if (!peer.setNonBlocking()) return;
            while (true) {
                const rc = c.SSL_accept(ssl);
                tctx.flushNetBio(null, true, null) catch return;
                if (rc == 1) break;
                const ssl_err = c.SSL_get_error(ssl, rc);
                if (ssl_err == c.SSL_ERROR_WANT_WRITE) continue;
                if (ssl_err == c.SSL_ERROR_WANT_READ) {
                    const pulled = tctx.pullAvailableCiphertext() catch return;
                    if (pulled) continue;
                    if (tctx.peer_eof or tctx.rx_err) return;
                    peer.waitReady(ctx.io, true, false, tctx.budgetView().effectiveReadDeadline(), null) catch return;
                    _ = tctx.pullAvailableCiphertext() catch return;
                    continue;
                }
                return;
            }
            var req_buf: [512]u8 = undefined;
            const n = TlsTransportCtx.read(&tctx, &req_buf) catch 0;
            if (n > 0) {
                const resp = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nclose-delimited-ok";
                TlsTransportCtx.writeAll(&tctx, resp) catch {};
            }
            if (ctx.send_close_notify) {
                tctx.shutdownBestEffort();
            }
        }
    };

    var wire: [1024]u8 = undefined;
    var rbuf: [1024]u8 = undefined;

    // 1. Raw TCP FIN without TLS close_notify must fail with error.TlsReadFailed.
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
        defer listener.close(io);
        const th = try std.Thread.spawn(.{}, CloseDelimitSrv.run, .{CloseDelimitSrv{
            .io = io,
            .listener = &listener,
            .leaf = &leaf,
            .send_close_notify = false,
        }});
        defer th.join();

        try std.testing.expectError(error.TlsReadFailed, requestTls13(io, listener.bound_addr, .{
            .verify_peer = false,
            .request = .{ .enforce_ssrf = false, .read_timeout_ms = 2_000, .total_timeout_ms = 5_000 },
        }, &wire, &rbuf));
    }

    // 2. Clean TLS close_notify completes the close-delimited response with status 200.
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
        defer listener.close(io);
        const th = try std.Thread.spawn(.{}, CloseDelimitSrv.run, .{CloseDelimitSrv{
            .io = io,
            .listener = &listener,
            .leaf = &leaf,
            .send_close_notify = true,
        }});
        defer th.join();

        const resp = try requestTls13(io, listener.bound_addr, .{
            .verify_peer = false,
            .request = .{ .enforce_ssrf = false, .read_timeout_ms = 2_000, .total_timeout_ms = 5_000 },
        }, &wire, &rbuf);
        try std.testing.expectEqual(@as(u16, 200), resp.status);
        try std.testing.expectEqualStrings("close-delimited-ok", resp.body);
    }
}

test "requestTls13 reads multi-record early 413 response while upload socket is backpressured" {
    if (builtin.os.tag == .windows or !build_options.enable_tls) return error.SkipZigTest;
    const io = std.testing.io;

    var ca = try pki.x509.generateCa("client-413-ca", null, 1, 3600);
    defer ca.deinit();
    var leaf = try pki.x509.issueLeaf(&ca, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 201, 3600);
    defer leaf.deinit();

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
    defer listener.close(io);

    const body_len: usize = 20 * 1024;
    const ServerCtx = struct {
        io: std.Io,
        listener: *core_io.os_driver.TcpListener,
        leaf: *pki.x509.KeyCertPair,
        client_done: std.Io.Event = .unset,

        fn run(ctx: *@This()) void {
            const ssl_ctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return;
            defer c.SSL_CTX_free(ssl_ctx);
            _ = c.SSL_CTX_set_min_proto_version(ssl_ctx, c.TLS1_3_VERSION);
            if (c.SSL_CTX_use_certificate(ssl_ctx, @ptrCast(@alignCast(ctx.leaf.cert))) != 1) return;
            if (c.SSL_CTX_use_PrivateKey(ssl_ctx, @ptrCast(@alignCast(ctx.leaf.pkey))) != 1) return;

            var conn = ctx.listener.accept(ctx.io) catch return;
            defer conn.close(ctx.io);

            const ssl = c.SSL_new(ssl_ctx) orelse return;
            defer c.SSL_free(ssl);
            var int_bio: ?*c.BIO = null;
            var net_bio_opt: ?*c.BIO = null;
            if (c.BIO_new_bio_pair(&int_bio, 32 * 1024, &net_bio_opt, 32 * 1024) != 1) return;
            const net_bio = net_bio_opt orelse return;
            defer _ = c.BIO_free(net_bio);
            c.SSL_set_bio(ssl, int_bio, int_bio);

            _ = conn.setNonBlocking();
            var raw_buf: [16 * 1024]u8 = undefined;
            const dl = computeDeadlineFromTimeoutMs(ctx.io, 5_000);
            while (true) {
                const rc = c.SSL_accept(ssl);
                while (c.BIO_ctrl_pending(net_bio) > 0) {
                    const out_n = c.BIO_read(net_bio, &raw_buf, raw_buf.len);
                    if (out_n <= 0) break;
                    var off: usize = 0;
                    const total: usize = @intCast(out_n);
                    while (off < total) {
                        switch (conn.sendNonBlocking(raw_buf[off..total])) {
                            .bytes => |sent| off += sent,
                            .would_block => conn.waitReady(ctx.io, false, true, dl, null) catch return,
                            .err => return,
                        }
                    }
                }
                if (rc == 1) break;
                const err = c.SSL_get_error(ssl, rc);
                if (err == c.SSL_ERROR_WANT_WRITE) continue;
                if (err == c.SSL_ERROR_WANT_READ) {
                    const space = c.BIO_ctrl_get_write_guarantee(net_bio);
                    if (space == 0) return;
                    switch (conn.recvNonBlocking(raw_buf[0..@min(raw_buf.len, space)])) {
                        .bytes => |n| {
                            if (n > 0) _ = c.BIO_write(net_bio, &raw_buf, @intCast(n));
                        },
                        .would_block => conn.waitReady(ctx.io, true, false, dl, null) catch return,
                        .eof, .err => return,
                    }
                    continue;
                }
                return;
            }

            // Do not drain the client's 4 MiB upload body; let the client's send buffer fill,
            // then send a multi-record (>16 KiB) 413 response so follow-up reads must run while
            // upload ciphertext remains queued on the client side.
            ctx.io.sleep(std.Io.Duration.fromMilliseconds(80), .awake) catch {};

            var resp_head: [128]u8 = undefined;
            const head = std.fmt.bufPrint(
                &resp_head,
                "HTTP/1.1 413 Payload Too Large\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
                .{body_len},
            ) catch return;
            var payload: [body_len]u8 = @splat('R');

            const parts = [_][]const u8{ head, &payload };
            for (parts) |part| {
                var off: usize = 0;
                while (off < part.len) {
                    const wn = c.SSL_write(ssl, part.ptr + off, @intCast(@min(part.len - off, 8192)));
                    while (c.BIO_ctrl_pending(net_bio) > 0) {
                        const out_n = c.BIO_read(net_bio, &raw_buf, raw_buf.len);
                        if (out_n <= 0) break;
                        var boff: usize = 0;
                        const total: usize = @intCast(out_n);
                        while (boff < total) {
                            switch (conn.sendNonBlocking(raw_buf[boff..total])) {
                                .bytes => |sent| boff += sent,
                                .would_block => conn.waitReady(ctx.io, false, true, dl, null) catch return,
                                .err => return,
                            }
                        }
                    }
                    if (wn > 0) {
                        off += @intCast(wn);
                    } else {
                        const err = c.SSL_get_error(ssl, wn);
                        if (err == c.SSL_ERROR_WANT_WRITE) continue;
                        return;
                    }
                }
            }
            _ = c.SSL_shutdown(ssl);
            while (c.BIO_ctrl_pending(net_bio) > 0) {
                const out_n = c.BIO_read(net_bio, &raw_buf, raw_buf.len);
                if (out_n <= 0) break;
                var boff: usize = 0;
                const total: usize = @intCast(out_n);
                while (boff < total) {
                    switch (conn.sendNonBlocking(raw_buf[boff..total])) {
                        .bytes => |sent| boff += sent,
                        .would_block => break,
                        .err => return,
                    }
                }
            }
            // Closing with unread upload bytes can reset the connection before
            // the last response record reaches the client. Keep backpressure
            // intact until the client's bounded exchange finishes.
            ctx.client_done.wait(ctx.io) catch return;
        }
    };

    var sctx = ServerCtx{ .io = io, .listener = &listener, .leaf = &leaf };
    var th = try std.Thread.spawn(.{}, ServerCtx.run, .{&sctx});
    defer th.join();
    defer sctx.client_done.set(io);

    const upload_buf = try std.testing.allocator.alloc(u8, 4 * 1024 * 1024);
    defer std.testing.allocator.free(upload_buf);
    @memset(upload_buf, 'U');
    var fixed_reader = std.Io.Reader.fixed(upload_buf);

    var resp_buf: [body_len + 4096]u8 = undefined;
    var wire_scratch: [4096]u8 = undefined;
    const resp = try requestTls13(
        io,
        listener.bound_addr,
        .{
            .verify_peer = false,
            .request = .{
                .method = .POST,
                .host = "localhost",
                .path = "/upload",
                .upload = .{
                    .reader = &fixed_reader,
                    .length = upload_buf.len,
                },
                .enforce_ssrf = false,
                .read_timeout_ms = 2_000,
                .write_timeout_ms = 2_000,
                .total_timeout_ms = 5_000,
                .max_body_bytes = body_len,
            },
        },
        &wire_scratch,
        &resp_buf,
    );
    try std.testing.expectEqual(@as(u16, 413), resp.status);
    try std.testing.expectEqual(body_len, resp.body.len);
    try std.testing.expect(std.mem.allEqual(u8, resp.body, 'R'));
}

test "requestTls13 enforces multi-pin SPKI rotation, no-resumption mTLS, and pre-write AbortReach" {
    if (comptime builtin.os.tag == .windows or !build_options.enable_tls) return;
    const io = std.testing.io;

    var harness = try pki.x509.LoopbackMtlsHarness.init(
        "localhost",
        "DNS:localhost,IP:127.0.0.1",
        "worker-1",
        "URI:spiffe://sluice/worker-1",
    );
    defer harness.deinit();

    const Srv = struct {
        io: std.Io,
        listener: *core_io.os_driver.TcpListener,
        harness: *const pki.x509.LoopbackMtlsHarness,
        accept_count: usize,
        reused_sessions: *std.atomic.Value(u32),
        stop: *std.atomic.Value(bool),

        fn run(ctx: @This()) void {
            const ssl_ctx_raw = tls.ctx.createServerCtx(.{}) catch return;
            defer tls.ctx.freeCtx(ssl_ctx_raw);
            const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(ssl_ctx_raw));
            ctx.harness.configureServerSslCtx(ssl_ctx, true) catch return;
            _ = ctx.listener.setListenerNonBlocking();

            for (0..ctx.accept_count) |_| {
                var accepted_peer: ?core_io.os_driver.TcpStream = null;
                while (!ctx.stop.load(.acquire)) {
                    accepted_peer = ctx.listener.acceptIfReady() catch return;
                    if (accepted_peer != null) break;
                    ctx.io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch return;
                }
                var peer = accepted_peer orelse return;
                defer peer.close(ctx.io);
                peer.setTimeouts(2_000, 2_000);
                const ssl = c.SSL_new(ssl_ctx) orelse return;
                defer c.SSL_free(ssl);
                if (c.SSL_set_fd(ssl, @intCast(peer.handle())) != 1) return;
                if (c.SSL_accept(ssl) != 1) continue;
                if (c.SSL_session_reused(ssl) != 0) {
                    _ = ctx.reused_sessions.fetchAdd(1, .monotonic);
                }
                var req_buf: [512]u8 = undefined;
                const n = c.SSL_read(ssl, &req_buf, req_buf.len);
                if (n > 0) {
                    const resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                    _ = c.SSL_write(ssl, resp.ptr, @intCast(resp.len));
                }
                _ = c.SSL_shutdown(ssl);
            }
        }
    };

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    var listener_closed = false;
    defer if (!listener_closed) listener.close(io);

    var reused_sessions = std.atomic.Value(u32).init(0);
    var stop = std.atomic.Value(bool).init(false);
    const th = try std.Thread.spawn(.{}, Srv.run, .{Srv{
        .io = io,
        .listener = &listener,
        .harness = &harness,
        .accept_count = 3,
        .reused_sessions = &reused_sessions,
        .stop = &stop,
    }});
    defer {
        stop.store(true, .release);
        th.join();
        if (!listener_closed) {
            listener.close(io);
            listener_closed = true;
        }
    }

    var wire: [1024]u8 = undefined;
    var rbuf: [1024]u8 = undefined;

    const wrong_pin_a: [32]u8 = @splat(0xAA);
    const wrong_pin_b: [32]u8 = @splat(0xBB);

    // 1. Multi-pin rotation set containing the active server SPKI succeeds with mTLS + no resumption.
    var reach_ok: root.AbortReach = .before_request_write;
    const rotation_pins = [_][32]u8{ wrong_pin_a, harness.server_spki_sha256 };
    const res = try requestTls13(io, listener.bound_addr, .{
        .server_name = "localhost",
        .verify_peer = true,
        .harness = &harness,
        .present_harness_client_cert = true,
        .expected_spki_sha256_pins = &rotation_pins,
        .disable_session_resumption = true,
        .request = .{
            .enforce_ssrf = false,
            .read_timeout_ms = 2_000,
            .total_timeout_ms = 5_000,
            .abort_reach = &reach_ok,
        },
    }, &wire, &rbuf);
    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expectEqualStrings("ok", res.body);
    try std.testing.expectEqual(root.AbortReach.after_request_write, reach_ok);

    // 2. Pin mismatch fails closed before any request byte is written.
    var reach_pin: root.AbortReach = .after_request_write;
    const bad_pins = [_][32]u8{ wrong_pin_a, wrong_pin_b };
    try std.testing.expectError(error.SpkiPinMismatch, requestTls13(io, listener.bound_addr, .{
        .server_name = "localhost",
        .verify_peer = true,
        .harness = &harness,
        .present_harness_client_cert = true,
        .expected_spki_sha256_pins = &bad_pins,
        .disable_session_resumption = true,
        .request = .{
            .enforce_ssrf = false,
            .read_timeout_ms = 2_000,
            .total_timeout_ms = 5_000,
            .abort_reach = &reach_pin,
        },
    }, &wire, &rbuf));
    try std.testing.expectEqual(root.AbortReach.before_request_write, reach_pin);

    // 3. Pre-canceled token aborts before dialing with abort_reach == .before_request_write.
    var canceled = CancelToken{};
    canceled.cancel();
    var reach_cancel: root.AbortReach = .after_request_write;
    try std.testing.expectError(error.Canceled, requestTls13(io, listener.bound_addr, .{
        .server_name = "localhost",
        .verify_peer = true,
        .harness = &harness,
        .present_harness_client_cert = true,
        .expected_spki_sha256_pins = &rotation_pins,
        .disable_session_resumption = true,
        .request = .{
            .enforce_ssrf = false,
            .cancel_token = &canceled,
            .abort_reach = &reach_cancel,
        },
    }, &wire, &rbuf));
    try std.testing.expectEqual(root.AbortReach.before_request_write, reach_cancel);

    // 4. Empty non-null rotation pin list fails closed before dialing.
    var reach_empty: root.AbortReach = .after_request_write;
    const empty_pins = [_][32]u8{};
    try std.testing.expectError(error.EmptySpkiPinSet, requestTls13(io, listener.bound_addr, .{
        .server_name = "localhost",
        .verify_peer = true,
        .harness = &harness,
        .present_harness_client_cert = true,
        .expected_spki_sha256_pins = &empty_pins,
        .disable_session_resumption = true,
        .request = .{
            .enforce_ssrf = false,
            .abort_reach = &reach_empty,
        },
    }, &wire, &rbuf));
    try std.testing.expectEqual(root.AbortReach.before_request_write, reach_empty);

    // 5. Second full mTLS handshake with disable_session_resumption = true completes with zero resumed sessions.
    const res2 = try requestTls13(io, listener.bound_addr, .{
        .server_name = "localhost",
        .verify_peer = true,
        .harness = &harness,
        .present_harness_client_cert = true,
        .expected_spki_sha256_pins = &rotation_pins,
        .disable_session_resumption = true,
        .request = .{
            .enforce_ssrf = false,
            .read_timeout_ms = 2_000,
            .total_timeout_ms = 5_000,
        },
    }, &wire, &rbuf);
    try std.testing.expectEqual(@as(u16, 200), res2.status);
    try std.testing.expectEqual(@as(u32, 0), reused_sessions.load(.monotonic));
}

var test_wrong_signing_key: if (build_options.enable_tls) ?*c.EVP_PKEY else void = if (build_options.enable_tls) null else {};

fn wrongKeySignCb(
    _: ?*c.SSL,
    out: [*c]u8,
    out_len: [*c]usize,
    max_out: usize,
    _: u16,
    in: [*c]const u8,
    in_len: usize,
) callconv(.c) c.ssl_private_key_result_t {
    if (comptime !build_options.enable_tls) return c.ssl_private_key_failure;
    const pkey = test_wrong_signing_key orelse return c.ssl_private_key_failure;
    const md_ctx = c.EVP_MD_CTX_new() orelse return c.ssl_private_key_failure;
    defer c.EVP_MD_CTX_free(md_ctx);
    if (c.EVP_DigestSignInit(md_ctx, null, c.EVP_sha256(), null, pkey) != 1) return c.ssl_private_key_failure;
    var sig_len: usize = max_out;
    if (c.EVP_DigestSign(md_ctx, out, &sig_len, in, in_len) != 1) return c.ssl_private_key_failure;
    out_len.* = sig_len;
    return c.ssl_private_key_success;
}

fn wrongKeyDecryptCb(
    _: ?*c.SSL,
    _: [*c]u8,
    _: [*c]usize,
    _: usize,
    _: [*c]const u8,
    _: usize,
) callconv(.c) c.ssl_private_key_result_t {
    return c.ssl_private_key_failure;
}

fn wrongKeyCompleteCb(
    _: ?*c.SSL,
    _: [*c]u8,
    _: [*c]usize,
    _: usize,
) callconv(.c) c.ssl_private_key_result_t {
    return c.ssl_private_key_failure;
}

test "requestTls13 spki_pin_only authenticates via pin set, ignores CA/SAN/expiry, and rejects mismatched private key" {
    if (comptime !build_options.enable_tls or builtin.os.tag == .windows) return;
    const io = std.testing.io;

    // Issue a self-signed leaf with a mismatched SAN and an expired validity window.
    var leaf = try pki.x509.issueLeaf(null, "wrong-host.invalid", "DNS:wrong-host.invalid", .server_auth, 701, 3600);
    defer leaf.deinit();
    const leaf_cert: *c.X509 = @ptrCast(leaf.cert);
    const leaf_pkey: *c.EVP_PKEY = @ptrCast(leaf.pkey);
    _ = c.X509_gmtime_adj(c.X509_getm_notBefore(leaf_cert), -7200);
    _ = c.X509_gmtime_adj(c.X509_getm_notAfter(leaf_cert), -3600);
    try std.testing.expect(c.X509_sign(leaf_cert, leaf_pkey, c.EVP_sha256()) > 0);
    const leaf_pin = try pki.x509.computeSpkiSha256(leaf_cert);

    // Second independent keypair used to forge CertificateVerify with a mismatched private key.
    var wrong_leaf = try pki.x509.issueLeaf(null, "wrong-key.invalid", "DNS:wrong-key.invalid", .server_auth, 702, 3600);
    defer wrong_leaf.deinit();

    const PinSrv = struct {
        io: std.Io,
        listener: *core_io.os_driver.TcpListener,
        cert: *c.X509,
        pkey: ?*c.EVP_PKEY,
        use_wrong_key_method: bool,
        accept_count: u32,
        stop: *std.atomic.Value(bool),

        fn run(s: @This()) void {
            const srv_ctx_raw = tls.ctx.createServerCtx(.{}) catch return;
            defer tls.ctx.freeCtx(srv_ctx_raw);
            const srv_ctx: *c.SSL_CTX = @ptrCast(@alignCast(srv_ctx_raw));
            if (c.SSL_CTX_use_certificate(srv_ctx, s.cert) != 1) return;
            const wrong_method = c.SSL_PRIVATE_KEY_METHOD{
                .sign = wrongKeySignCb,
                .decrypt = wrongKeyDecryptCb,
                .complete = wrongKeyCompleteCb,
            };
            if (s.use_wrong_key_method) {
                c.SSL_CTX_set_private_key_method(srv_ctx, &wrong_method);
            } else {
                const pk = s.pkey orelse return;
                if (c.SSL_CTX_use_PrivateKey(srv_ctx, pk) != 1) return;
            }

            var handled: u32 = 0;
            while (handled < s.accept_count and !s.stop.load(.acquire)) {
                if (!s.listener.waitReadable(50)) continue;
                var stream = s.listener.accept(s.io) catch return;
                defer stream.close(s.io);
                handled += 1;
                stream.setTimeouts(2_000, 2_000);
                const ssl = c.SSL_new(srv_ctx) orelse continue;
                defer c.SSL_free(ssl);
                if (c.SSL_set_fd(ssl, stream.handle()) != 1) continue;
                if (c.SSL_accept(ssl) != 1) continue;
                var rbuf: [1024]u8 = undefined;
                const n = c.SSL_read(ssl, &rbuf, rbuf.len);
                if (n > 0) {
                    const resp = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\npin-ok";
                    _ = c.SSL_write(ssl, resp.ptr, @intCast(resp.len));
                }
                _ = c.SSL_shutdown(ssl);
            }
        }
    };

    var wire: [1024]u8 = undefined;
    var rbuf: [1024]u8 = undefined;
    const other_pin_a: [32]u8 = @splat(0x11);
    const other_pin_b: [32]u8 = @splat(0x22);

    // 1. Fail-closed config checks before dialing.
    const dummy_addr = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 1 };
    const empty_pins = [_][32]u8{};
    var reach_cfg: root.AbortReach = .after_request_write;
    try std.testing.expectError(error.EmptySpkiPinSet, requestTls13(io, dummy_addr, .{
        .server_name = "localhost",
        .trust_mode = .spki_pin_only,
        .request = .{ .enforce_ssrf = false, .abort_reach = &reach_cfg },
    }, &wire, &rbuf));
    try std.testing.expectEqual(root.AbortReach.before_request_write, reach_cfg);

    try std.testing.expectError(error.EmptySpkiPinSet, requestTls13(io, dummy_addr, .{
        .server_name = "localhost",
        .trust_mode = .spki_pin_only,
        .expected_spki_sha256_pins = &empty_pins,
        .request = .{ .enforce_ssrf = false },
    }, &wire, &rbuf));

    try std.testing.expectError(error.InvalidVerifyConfig, requestTls13(io, dummy_addr, .{
        .server_name = "localhost",
        .trust_mode = .spki_pin_only,
        .verify_peer = false,
        .expected_spki_sha256 = leaf_pin,
        .request = .{ .enforce_ssrf = false },
    }, &wire, &rbuf));

    // 2. Live loopback server with expired, untrusted, mismatched-SAN leaf.
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);
        var stop = std.atomic.Value(bool).init(false);
        const th = try std.Thread.spawn(.{}, PinSrv.run, .{PinSrv{
            .io = io,
            .listener = &listener,
            .cert = leaf_cert,
            .pkey = leaf_pkey,
            .use_wrong_key_method = false,
            .accept_count = 3,
            .stop = &stop,
        }});
        defer {
            stop.store(true, .release);
            th.join();
        }

        // Primary pin matches: succeeds despite untrusted CA, wrong SAN, and expired cert.
        const primary_pins = [_][32]u8{ leaf_pin, other_pin_a };
        const res1 = try requestTls13(io, listener.bound_addr, .{
            .server_name = "localhost",
            .trust_mode = .spki_pin_only,
            .expected_spki_sha256_pins = &primary_pins,
            .request = .{ .enforce_ssrf = false, .read_timeout_ms = 2_000, .total_timeout_ms = 5_000 },
        }, &wire, &rbuf);
        try std.testing.expectEqual(@as(u16, 200), res1.status);
        try std.testing.expectEqualStrings("pin-ok", res1.body);

        // Rotated secondary pin matches: succeeds.
        const rotated_pins = [_][32]u8{ other_pin_a, leaf_pin };
        const res2 = try requestTls13(io, listener.bound_addr, .{
            .server_name = "localhost",
            .trust_mode = .spki_pin_only,
            .expected_spki_sha256_pins = &rotated_pins,
            .request = .{ .enforce_ssrf = false, .read_timeout_ms = 2_000, .total_timeout_ms = 5_000 },
        }, &wire, &rbuf);
        try std.testing.expectEqual(@as(u16, 200), res2.status);
        try std.testing.expectEqualStrings("pin-ok", res2.body);

        // Wrong pin fails closed with SpkiPinMismatch before writing request bytes.
        var reach_bad: root.AbortReach = .after_request_write;
        const bad_pins = [_][32]u8{ other_pin_a, other_pin_b };
        try std.testing.expectError(error.SpkiPinMismatch, requestTls13(io, listener.bound_addr, .{
            .server_name = "localhost",
            .trust_mode = .spki_pin_only,
            .expected_spki_sha256_pins = &bad_pins,
            .request = .{ .enforce_ssrf = false, .read_timeout_ms = 2_000, .total_timeout_ms = 5_000, .abort_reach = &reach_bad },
        }, &wire, &rbuf));
        try std.testing.expectEqual(root.AbortReach.before_request_write, reach_bad);
    }

    // 3. Server presenting the pinned leaf cert but signing TLS 1.3 CertificateVerify with a mismatched private key fails handshake.
    {
        test_wrong_signing_key = @ptrCast(wrong_leaf.pkey);
        defer test_wrong_signing_key = null;

        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);
        var stop = std.atomic.Value(bool).init(false);
        const th = try std.Thread.spawn(.{}, PinSrv.run, .{PinSrv{
            .io = io,
            .listener = &listener,
            .cert = leaf_cert,
            .pkey = null,
            .use_wrong_key_method = true,
            .accept_count = 1,
            .stop = &stop,
        }});
        defer {
            stop.store(true, .release);
            th.join();
        }

        var reach_key: root.AbortReach = .after_request_write;
        try std.testing.expectError(error.TlsHandshakeFailed, requestTls13(io, listener.bound_addr, .{
            .server_name = "localhost",
            .trust_mode = .spki_pin_only,
            .expected_spki_sha256 = leaf_pin,
            .request = .{ .enforce_ssrf = false, .read_timeout_ms = 2_000, .total_timeout_ms = 5_000, .abort_reach = &reach_key },
        }, &wire, &rbuf));
        try std.testing.expectEqual(root.AbortReach.before_request_write, reach_key);
    }

    // 4. Unpinned attacker server requesting a client certificate (mTLS) never receives the client's certificate.
    {
        var harness = try pki.x509.LoopbackMtlsHarness.init(
            "localhost",
            "DNS:localhost,IP:127.0.0.1",
            "worker-pin-test",
            "URI:spiffe://sluice/worker-pin-test",
        );
        defer harness.deinit();

        const AttackerSrv = struct {
            io: std.Io,
            listener: *core_io.os_driver.TcpListener,
            cert: *c.X509,
            pkey: *c.EVP_PKEY,
            saw_client_cert: *std.atomic.Value(bool),

            fn run(s: @This()) void {
                const srv_ctx_raw = tls.ctx.createServerCtx(.{}) catch return;
                defer tls.ctx.freeCtx(srv_ctx_raw);
                const srv_ctx: *c.SSL_CTX = @ptrCast(@alignCast(srv_ctx_raw));
                if (c.SSL_CTX_use_certificate(srv_ctx, s.cert) != 1) return;
                if (c.SSL_CTX_use_PrivateKey(srv_ctx, s.pkey) != 1) return;
                // Request a client certificate (accepting any cert if sent) to detect credential leakage.
                const acceptAnyClient = struct {
                    fn cb(_: c_int, _: ?*c.X509_STORE_CTX) callconv(.c) c_int {
                        return 1;
                    }
                }.cb;
                c.SSL_CTX_set_verify(srv_ctx, c.SSL_VERIFY_PEER, acceptAnyClient);

                var stream = s.listener.accept(s.io) catch return;
                defer stream.close(s.io);
                stream.setTimeouts(2_000, 2_000);
                const ssl = c.SSL_new(srv_ctx) orelse return;
                defer c.SSL_free(ssl);
                if (c.SSL_set_fd(ssl, stream.handle()) != 1) return;
                _ = c.SSL_accept(ssl);
                if (c.SSL_get_peer_certificate(ssl)) |peer_cert| {
                    c.X509_free(peer_cert);
                    s.saw_client_cert.store(true, .release);
                }
            }
        };

        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
        defer listener.close(io);
        var saw_client_cert = std.atomic.Value(bool).init(false);
        const th = try std.Thread.spawn(.{}, AttackerSrv.run, .{AttackerSrv{
            .io = io,
            .listener = &listener,
            .cert = leaf_cert,
            .pkey = leaf_pkey,
            .saw_client_cert = &saw_client_cert,
        }});
        var joined = false;
        defer if (!joined) th.join();

        var reach_mtls: root.AbortReach = .after_request_write;
        const wrong_pins = [_][32]u8{ other_pin_a, other_pin_b };
        try std.testing.expectError(error.SpkiPinMismatch, requestTls13(io, listener.bound_addr, .{
            .server_name = "localhost",
            .trust_mode = .spki_pin_only,
            .harness = &harness,
            .present_harness_client_cert = true,
            .expected_spki_sha256_pins = &wrong_pins,
            .request = .{ .enforce_ssrf = false, .read_timeout_ms = 2_000, .total_timeout_ms = 5_000, .abort_reach = &reach_mtls },
        }, &wire, &rbuf));
        th.join();
        joined = true;
        try std.testing.expectEqual(root.AbortReach.before_request_write, reach_mtls);
        try std.testing.expect(!saw_client_cert.load(.acquire));
    }
}
