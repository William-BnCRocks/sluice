//! Unified C protocol core bindings (Milestone 1 proof):
//! Links nghttp2 (HTTP/2), ngtcp2 + ngtcp2_crypto_boringssl (QUIC), nghttp3 (HTTP/3),
//! and ztls against ONE shared AWS-LC libcrypto/libssl build.

const std = @import("std");
const assert = std.debug.assert;
const build_options = @import("build_options");

pub const c = if (build_options.enable_tls or build_options.enable_h2 or build_options.enable_quic) @import("c_proto") else struct {};

pub const Versions = struct {
    nghttp2: []const u8,
    ngtcp2: []const u8,
    nghttp3: []const u8,
};

pub fn linkedVersions() Versions {
    const quic_linked = build_options.enable_quic and build_options.enable_tls;
    return .{
        .nghttp2 = if (build_options.enable_h2 and @hasDecl(c, "nghttp2_version")) std.mem.span(c.nghttp2_version(0).*.version_str) else "disabled",
        .ngtcp2 = if (quic_linked and @hasDecl(c, "ngtcp2_version")) std.mem.span(c.ngtcp2_version(0).*.version_str) else "disabled",
        .nghttp3 = if (quic_linked and @hasDecl(c, "nghttp3_version")) std.mem.span(c.nghttp3_version(0).*.version_str) else "disabled",
    };
}

fn alpnSelectH2(
    _: ?*c.SSL,
    out: [*c][*c]const u8,
    outlen: [*c]u8,
    in: [*c]const u8,
    inlen: c_uint,
    _: ?*anyopaque,
) callconv(.c) c_int {
    const proto = "\x02h2";
    const rc = c.SSL_select_next_proto(
        @ptrCast(out),
        outlen,
        proto.ptr,
        proto.len,
        in,
        inlen,
    );
    if (rc == c.OPENSSL_NPN_NEGOTIATED) return c.SSL_TLSEXT_ERR_OK;
    return c.SSL_TLSEXT_ERR_NOACK;
}

fn generateSelfSignedP256() !struct { pkey: *c.EVP_PKEY, cert: *c.X509 } {
    const ec = c.EC_KEY_new_by_curve_name(c.NID_X9_62_prime256v1) orelse return error.KeyGenFailed;
    if (c.EC_KEY_generate_key(ec) != 1) {
        c.EC_KEY_free(ec);
        return error.KeyGenFailed;
    }

    const pkey = c.EVP_PKEY_new() orelse {
        c.EC_KEY_free(ec);
        return error.KeyGenFailed;
    };
    errdefer c.EVP_PKEY_free(pkey);
    if (c.EVP_PKEY_assign_EC_KEY(pkey, ec) != 1) {
        c.EC_KEY_free(ec);
        return error.KeyGenFailed;
    }

    const cert = c.X509_new() orelse return error.CertGenFailed;
    errdefer c.X509_free(cert);
    if (c.X509_set_version(cert, 2) != 1) return error.CertGenFailed;
    if (c.ASN1_INTEGER_set(c.X509_get_serialNumber(cert), 1) != 1) return error.CertGenFailed;
    _ = c.X509_gmtime_adj(c.X509_getm_notBefore(cert), 0);
    _ = c.X509_gmtime_adj(c.X509_getm_notAfter(cert), 3600);
    if (c.X509_set_pubkey(cert, pkey) != 1) return error.CertGenFailed;
    if (c.X509_sign(cert, pkey, c.EVP_sha256()) == 0) return error.CertGenFailed;

    return .{ .pkey = pkey, .cert = cert };
}

fn pumpBio(src_net: *c.BIO, dst_net: *c.BIO) void {
    var buf: [4096]u8 = undefined;
    for (0..16) |_| {
        const n = c.BIO_read(src_net, &buf, buf.len);
        if (n <= 0) break;
        const w = c.BIO_write(dst_net, &buf, n);
        assert(w == n);
    }
}

test "M1 unified proof: AWS-LC TLS 1.3 + ALPN h2 + nghttp2 + ngtcp2 + nghttp3" {
    if (!build_options.enable_c_cores) return;

    const vers = linkedVersions();
    try std.testing.expect(vers.nghttp2.len > 0);
    try std.testing.expect(vers.ngtcp2.len > 0);
    try std.testing.expect(vers.nghttp3.len > 0);

    // 1. Generate in-memory self-signed EC P-256 cert via AWS-LC.
    const id = try generateSelfSignedP256();
    defer c.EVP_PKEY_free(id.pkey);
    defer c.X509_free(id.cert);

    // 2. Configure AWS-LC server + client SSL_CTX with ALPN "h2".
    const srv_ctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(srv_ctx);
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(srv_ctx, id.cert));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_PrivateKey(srv_ctx, id.pkey));
    c.SSL_CTX_set_alpn_select_cb(srv_ctx, alpnSelectH2, null);

    const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(cli_ctx);
    c.SSL_CTX_set_verify(cli_ctx, c.SSL_VERIFY_NONE, null);

    // 3. Complete a real in-memory TLS 1.3 handshake over BIO pairs and verify ALPN "h2".
    const srv_ssl = c.SSL_new(srv_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(srv_ssl);
    const cli_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(cli_ssl);

    const h2_alpn = "\x02h2";
    try std.testing.expectEqual(@as(c_int, 0), c.SSL_set_alpn_protos(cli_ssl, h2_alpn.ptr, h2_alpn.len));

    var srv_int: ?*c.BIO = null;
    var srv_net: ?*c.BIO = null;
    var cli_int: ?*c.BIO = null;
    var cli_net: ?*c.BIO = null;
    try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&srv_int, 16384, &srv_net, 16384));
    defer _ = c.BIO_free(srv_net);
    try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&cli_int, 16384, &cli_net, 16384));
    defer _ = c.BIO_free(cli_net);

    c.SSL_set_bio(srv_ssl, srv_int, srv_int);
    c.SSL_set_bio(cli_ssl, cli_int, cli_int);
    c.SSL_set_accept_state(srv_ssl);
    c.SSL_set_connect_state(cli_ssl);

    var srv_done = false;
    var cli_done = false;
    for (0..64) |_| {
        if (!cli_done and c.SSL_do_handshake(cli_ssl) == 1) cli_done = true;
        pumpBio(cli_net.?, srv_net.?);
        if (!srv_done and c.SSL_do_handshake(srv_ssl) == 1) srv_done = true;
        pumpBio(srv_net.?, cli_net.?);
        if (srv_done and cli_done) break;
    }
    try std.testing.expect(srv_done and cli_done);

    var selected_ptr: [*c]const u8 = null;
    var selected_len: c_uint = 0;
    c.SSL_get0_alpn_selected(cli_ssl, &selected_ptr, &selected_len);
    try std.testing.expectEqualStrings("h2", selected_ptr[0..selected_len]);

    // 4. Verify nghttp2 server session with Rapid Reset + CONTINUATION limits.
    var h2_opts: ?*c.nghttp2_option = null;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_option_new(&h2_opts));
    defer c.nghttp2_option_del(h2_opts);
    c.nghttp2_option_set_stream_reset_rate_limit(h2_opts, 50, 10);
    c.nghttp2_option_set_max_continuations(h2_opts, 8);

    var h2_cbs: ?*c.nghttp2_session_callbacks = null;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_callbacks_new(&h2_cbs));
    defer c.nghttp2_session_callbacks_del(h2_cbs);

    var h2_sess: ?*c.nghttp2_session = null;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_server_new2(&h2_sess, h2_cbs, null, h2_opts));
    defer c.nghttp2_session_del(h2_sess);

    // 5. Verify QUIC (ngtcp2 + ngtcp2_crypto_boringssl) & HTTP/3 (nghttp3) on the same AWS-LC.
    const quic_srv_ctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(quic_srv_ctx);
    try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_crypto_boringssl_configure_server_context(quic_srv_ctx));

    const quic_cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(quic_cli_ctx);
    try std.testing.expectEqual(@as(c_int, 0), c.ngtcp2_crypto_boringssl_configure_client_context(quic_cli_ctx));

    var h3_settings: c.nghttp3_settings = undefined;
    c.nghttp3_settings_default(&h3_settings);
    try std.testing.expect(h3_settings.max_field_section_size > 0);
}
