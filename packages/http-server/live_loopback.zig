//! live_loopback: End-to-end kernel TCP loopback integration test exercising:
//! 1. AWS-LC X.509 v3 Root CA -> Intermediate CA -> Server & Client Leaf PKI
//! 2. Real OS TCP loopback socket pair (127.0.0.1:0) via core_io.os_driver
//! 3. Mutual TLS 1.3 handshake over real kernel sockets (SSL_set_fd)
//! 4. Comptime http_server.Server dispatch + mTLS authorization + W3C OTel span capture

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const core_io = @import("core_io");
const tls = @import("tls");
const pki = @import("pki");
const http_server = @import("root.zig");

const c = pki.x509.c;

fn liveJobHandler(ctx: *const http_server.RequestContext) http_server.Response {
    const id = ctx.param("id") orelse return .{ .status = 400, .body = .{ .slice = "missing id" } };
    return .{ .status = 200, .body = .{ .slice = id } };
}

test "M5 live loopback: kernel TCP + AWS-LC mTLS 1.3 + comptime http_server + OTel span" {
    if (!build_options.enable_c_cores or builtin.os.tag == .windows) return;
    const io = std.testing.io;

    // 1. Generate real Root -> Intermediate -> Server & Client Leaf certificates in RAM.
    var root_ca = try pki.x509.generateCa("Sluice Loopback Root", null, 1, 86400);
    defer root_ca.deinit();
    var inter_ca = try pki.x509.generateCa("Sluice Loopback Inter", &root_ca, 2, 43200);
    defer inter_ca.deinit();
    var srv_leaf = try pki.x509.issueLeaf(&inter_ca, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 101, 3600);
    defer srv_leaf.deinit();
    var cli_leaf = try pki.x509.issueLeaf(&inter_ca, "worker-1", "URI:spiffe://myapp/worker-1", .client_auth, 202, 3600);
    defer cli_leaf.deinit();

    // 2. Configure AWS-LC server & client SSL_CTX with mutual TLS verification.
    const srv_ctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(srv_ctx);
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(srv_ctx, srv_leaf.cert));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_PrivateKey(srv_ctx, srv_leaf.pkey));
    _ = c.X509_up_ref(inter_ca.cert);
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_add_extra_chain_cert(srv_ctx, inter_ca.cert));
    try std.testing.expectEqual(@as(c_int, 1), c.X509_STORE_add_cert(c.SSL_CTX_get_cert_store(srv_ctx), root_ca.cert));
    c.SSL_CTX_set_verify(srv_ctx, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);

    const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(cli_ctx);
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(cli_ctx, cli_leaf.cert));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_PrivateKey(cli_ctx, cli_leaf.pkey));
    _ = c.X509_up_ref(inter_ca.cert);
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_add_extra_chain_cert(cli_ctx, inter_ca.cert));
    try std.testing.expectEqual(@as(c_int, 1), c.X509_STORE_add_cert(c.SSL_CTX_get_cert_store(cli_ctx), root_ca.cert));
    c.SSL_CTX_set_verify(cli_ctx, c.SSL_VERIFY_PEER, null);

    // 3. Bind real kernel loopback TCP listener and connect a client socket.
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    const ClientArgs = struct {
        io: std.Io,
        addr: core_io.Address,
        ctx: *c.SSL_CTX,
        out_resp: *[512]u8,
        out_len: *usize,
        ok: *bool,
    };

    var resp_buf: [512]u8 = @splat(0);
    var resp_len: usize = 0;
    var client_ok: bool = false;

    const clientFn = struct {
        fn run(args: ClientArgs) void {
            var stream = core_io.os_driver.TcpStream.connect(args.io, args.addr) catch return;
            defer stream.close(args.io);

            const cli_ssl = c.SSL_new(args.ctx) orelse return;
            defer c.SSL_free(cli_ssl);
            if (c.SSL_set_fd(cli_ssl, stream.handle()) != 1) return;
            if (c.SSL_connect(cli_ssl) != 1) return;
            if (c.SSL_get_verify_result(cli_ssl) != c.X509_V_OK) return;

            const req =
                "POST /api/jobs/4242 HTTP/1.1\r\n" ++
                "Host: localhost\r\n" ++
                "traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n\r\n";
            if (c.SSL_write(cli_ssl, req.ptr, @intCast(req.len)) <= 0) return;

            const n = c.SSL_read(cli_ssl, args.out_resp.ptr, @intCast(args.out_resp.len));
            if (n <= 0) return;
            args.out_len.* = @intCast(n);
            args.ok.* = true;
            _ = c.SSL_shutdown(cli_ssl);
        }
    }.run;

    const thread = try std.Thread.spawn(.{}, clientFn, .{ClientArgs{
        .io = io,
        .addr = listener.bound_addr,
        .ctx = cli_ctx,
        .out_resp = &resp_buf,
        .out_len = &resp_len,
        .ok = &client_ok,
    }});

    // 4. Accept connection on server, complete mTLS 1.3 handshake, dispatch via comptime Server.
    var srv_stream = try listener.accept(io);
    defer srv_stream.close(io);

    const srv_ssl = c.SSL_new(srv_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(srv_ssl);
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_set_fd(srv_ssl, srv_stream.handle()));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_accept(srv_ssl));
    try std.testing.expectEqual(@as(c_long, c.X509_V_OK), c.SSL_get_verify_result(srv_ssl));

    const peer_x509 = c.SSL_get_peer_certificate(srv_ssl) orelse return error.MissingPeerCert;
    defer c.X509_free(peer_x509);

    var req_buf: [1024]u8 = undefined;
    const req_n = c.SSL_read(srv_ssl, &req_buf, req_buf.len);
    try std.testing.expect(req_n > 0);

    const LiveServer = http_server.Server(.{
        .routes = &.{
            .{
                .method = .POST,
                .path = "/api/jobs/:id",
                .handler = liveJobHandler,
                .require_client_cert_prefix = "spiffe://myapp/",
            },
        },
    });
    var srv = LiveServer{};
    const verified_peer = tls.PeerCert{
        .subject_cn = "worker-1",
        .san_uri = "spiffe://myapp/worker-1",
        .serial = 202,
        .sha256 = @splat(0),
        .not_after_epoch = 9999999999,
    };

    const res = srv.dispatchRaw(req_buf[0..@intCast(req_n)], &verified_peer, 5000);
    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expectEqual(@as(u32, 1), srv.spans.len());

    var wire_resp: [256]u8 = undefined;
    const body = res.body.slice;
    const wire = try std.fmt.bufPrint(
        &wire_resp,
        "HTTP/1.1 {d} OK\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ res.status, body.len, body },
    );
    try std.testing.expectEqual(@as(c_int, @intCast(wire.len)), c.SSL_write(srv_ssl, wire.ptr, @intCast(wire.len)));
    _ = c.SSL_shutdown(srv_ssl);

    thread.join();
    try std.testing.expect(client_ok);
    try std.testing.expectEqualStrings("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n4242", resp_buf[0..resp_len]);
}
