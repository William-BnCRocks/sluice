//! tls_filter: AWS-LC TLS 1.3 Memory-BIO (`BIO_new_bio_pair`) `ByteFilter`
//! implementation for `StreamPump(Tls13BioFilter, ...)` (`TlsPump`).
//! Supports ALPN `h2` / `http/1.1` negotiation and zero-downtime `SSL_CTX`
//! certificate hot-swap (`reloadPemFiles` / `rotateEphemeralLeaf`).

const std = @import("std");
const build_options = @import("build_options");
const http_wire = @import("http_wire");
const pki = @import("pki");
const stream_pump = @import("stream_pump.zig");

const c = if (build_options.enable_tls) http_wire.c_cores.c else struct {};

pub const bio_buf_bytes: usize = 32 * 1024;

pub const TlsPumpConfig = struct {
    cacert_pem_path: ?[]const u8 = null,
    cert_pem_path: ?[]const u8 = null,
    key_pem_path: ?[]const u8 = null,
    ephemeral_cn: [:0]const u8 = "localhost",
    ephemeral_san: [:0]const u8 = "DNS:localhost,IP:127.0.0.1",
    idle_timeout_ns: i64 = 5_000_000_000,
    max_body_bytes: u32 = 12 * 1024,
    enable_h2: bool = true,
};

fn alpnSelectH2OrHttp1(
    _: ?*c.SSL,
    out: [*c][*c]const u8,
    outlen: [*c]u8,
    in: [*c]const u8,
    inlen: c_uint,
    _: ?*anyopaque,
) callconv(.c) c_int {
    const protos = "\x02h2\x08http/1.1";
    const rc = c.SSL_select_next_proto(
        @ptrCast(out),
        outlen,
        protos.ptr,
        protos.len,
        in,
        inlen,
    );
    if (rc == c.OPENSSL_NPN_NEGOTIATED) return c.SSL_TLSEXT_ERR_OK;
    return c.SSL_TLSEXT_ERR_NOACK;
}

pub const Tls13BioFilter = struct {
    pub const Config = TlsPumpConfig;

    pub const Context = struct {
        ssl_ctx: if (build_options.enable_tls) ?*c.SSL_CTX else void = if (build_options.enable_tls) null else {},
        ephemeral_leaf: ?pki.x509.KeyCertPair = null,
        cert_generation: u64 = 1,
        enable_h2: bool = true,

        fn buildBaseSslCtx(enable_h2: bool) !*c.SSL_CTX {
            const ssl_ctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.SslCtxInitFailed;
            _ = c.SSL_CTX_set_min_proto_version(ssl_ctx, c.TLS1_3_VERSION);
            _ = c.SSL_CTX_set_options(ssl_ctx, c.SSL_OP_NO_COMPRESSION);
            if (build_options.enable_h2 and enable_h2) {
                c.SSL_CTX_set_alpn_select_cb(ssl_ctx, alpnSelectH2OrHttp1, null);
            }
            return ssl_ctx;
        }

        pub fn init(io: std.Io, cfg: Config) !Context {
            if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
            const ssl_ctx = try buildBaseSslCtx(cfg.enable_h2);
            errdefer c.SSL_CTX_free(ssl_ctx);

            var leaf: ?pki.x509.KeyCertPair = null;
            errdefer if (leaf) |*l| l.deinit();

            if (cfg.cert_pem_path != null and cfg.key_pem_path != null) {
                try pki.x509.loadPemFilesIntoSslCtx(io, ssl_ctx, cfg.cacert_pem_path, cfg.cert_pem_path, cfg.key_pem_path);
                if (cfg.cacert_pem_path != null) {
                    c.SSL_CTX_set_verify(ssl_ctx, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
                }
            } else {
                leaf = try pki.x509.issueLeaf(null, cfg.ephemeral_cn.ptr, cfg.ephemeral_san.ptr, .server_auth, 1, 86400);
                if (c.SSL_CTX_use_certificate(ssl_ctx, @ptrCast(leaf.?.cert)) != 1) return error.CertLoadFailed;
                if (c.SSL_CTX_use_PrivateKey(ssl_ctx, @ptrCast(leaf.?.pkey)) != 1) return error.KeyLoadFailed;
            }

            return .{
                .ssl_ctx = ssl_ctx,
                .ephemeral_leaf = leaf,
                .cert_generation = 1,
                .enable_h2 = cfg.enable_h2,
            };
        }

        pub fn deinit(self: *Context) void {
            if (comptime !build_options.enable_tls) return;
            if (self.ephemeral_leaf) |*l| {
                l.deinit();
                self.ephemeral_leaf = null;
            }
            if (self.ssl_ctx) |ctx| {
                c.SSL_CTX_free(ctx);
                self.ssl_ctx = null;
            }
        }

        /// Zero-downtime PEM certificate hot-swap.
        pub fn reloadPemFiles(
            self: *Context,
            io: std.Io,
            cacert_pem_path: ?[]const u8,
            cert_pem_path: []const u8,
            key_pem_path: []const u8,
        ) !u64 {
            if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
            const new_ctx = try buildBaseSslCtx(self.enable_h2);
            errdefer c.SSL_CTX_free(new_ctx);
            try pki.x509.loadPemFilesIntoSslCtx(io, new_ctx, cacert_pem_path, cert_pem_path, key_pem_path);
            if (cacert_pem_path != null) {
                c.SSL_CTX_set_verify(new_ctx, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
            }

            if (self.ssl_ctx) |old_ctx| c.SSL_CTX_free(old_ctx);
            if (self.ephemeral_leaf) |*old_leaf| {
                old_leaf.deinit();
                self.ephemeral_leaf = null;
            }
            self.ssl_ctx = new_ctx;
            self.cert_generation += 1;
            return self.cert_generation;
        }

        /// Zero-downtime ephemeral leaf rotation.
        pub fn rotateEphemeralLeaf(self: *Context, cn: [:0]const u8, san: [:0]const u8, serial: c_long) !u64 {
            if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
            const new_ctx = try buildBaseSslCtx(self.enable_h2);
            errdefer c.SSL_CTX_free(new_ctx);

            var new_leaf = try pki.x509.issueLeaf(null, cn.ptr, san.ptr, .server_auth, serial, 86400);
            errdefer new_leaf.deinit();
            if (c.SSL_CTX_use_certificate(new_ctx, @ptrCast(new_leaf.cert)) != 1) return error.CertLoadFailed;
            if (c.SSL_CTX_use_PrivateKey(new_ctx, @ptrCast(new_leaf.pkey)) != 1) return error.KeyLoadFailed;

            if (self.ssl_ctx) |old_ctx| c.SSL_CTX_free(old_ctx);
            if (self.ephemeral_leaf) |*old_leaf| old_leaf.deinit();
            self.ssl_ctx = new_ctx;
            self.ephemeral_leaf = new_leaf;
            self.cert_generation += 1;
            return self.cert_generation;
        }
    };

    pub const ConnState = struct {
        ssl: if (build_options.enable_tls) ?*c.SSL else void = if (build_options.enable_tls) null else {},
        net_bio: if (build_options.enable_tls) ?*c.BIO else void = if (build_options.enable_tls) null else {},

        pub fn init(ctx: *Context) !ConnState {
            if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
            const ssl_ctx = ctx.ssl_ctx orelse return error.SslCtxNotInitialized;
            const ssl = c.SSL_new(ssl_ctx) orelse return error.SslInitFailed;
            errdefer c.SSL_free(ssl);

            var int_bio: ?*c.BIO = null;
            var net_bio: ?*c.BIO = null;
            if (c.BIO_new_bio_pair(&int_bio, bio_buf_bytes, &net_bio, bio_buf_bytes) != 1) {
                return error.BioPairFailed;
            }
            errdefer _ = c.BIO_free(net_bio);

            c.SSL_set_bio(ssl, int_bio, int_bio);
            c.SSL_set_accept_state(ssl);
            return .{ .ssl = ssl, .net_bio = net_bio };
        }

        pub fn deinit(self: *ConnState) void {
            if (comptime !build_options.enable_tls) return;
            if (self.ssl) |s| {
                c.SSL_free(s);
                self.ssl = null;
            }
            if (self.net_bio) |nb| {
                _ = c.BIO_free(nb);
                self.net_bio = null;
            }
        }

        pub fn feedRaw(self: *ConnState, raw: []const u8) usize {
            if (comptime !build_options.enable_tls) return 0;
            const nb = self.net_bio orelse return 0;
            const written = c.BIO_write(nb, raw.ptr, @intCast(raw.len));
            return if (written > 0) @intCast(written) else 0;
        }

        pub fn stepHandshake(self: *ConnState) stream_pump.HandshakeResult {
            if (comptime !build_options.enable_tls) return .err;
            const ssl = self.ssl orelse return .err;
            const rc = c.SSL_do_handshake(ssl);
            if (rc == 1) return .ready;
            const err = c.SSL_get_error(ssl, rc);
            if (err == c.SSL_ERROR_WANT_READ or err == c.SSL_ERROR_WANT_WRITE) return .want_io;
            return .err;
        }

        pub fn selectedAlpn(self: *const ConnState) []const u8 {
            if (comptime !build_options.enable_tls) return "";
            const ssl = self.ssl orelse return "";
            var proto_ptr: [*c]const u8 = null;
            var proto_len: c_uint = 0;
            c.SSL_get0_alpn_selected(ssl, &proto_ptr, &proto_len);
            if (proto_len == 0 or proto_ptr == null) return "";
            return proto_ptr[0..proto_len];
        }

        pub fn readPlain(self: *ConnState, out: []u8) stream_pump.ReadResult {
            if (comptime !build_options.enable_tls) return .err;
            const ssl = self.ssl orelse return .err;
            const n = c.SSL_read(ssl, out.ptr, @intCast(out.len));
            if (n > 0) return .{ .bytes = @intCast(n) };
            const err = c.SSL_get_error(ssl, n);
            if (err == c.SSL_ERROR_WANT_READ or err == c.SSL_ERROR_WANT_WRITE) return .want_io;
            return .eof;
        }

        pub fn writePlain(self: *ConnState, plain: []const u8) void {
            if (comptime !build_options.enable_tls) return;
            const ssl = self.ssl orelse return;
            var off: usize = 0;
            var iters: u32 = 0;
            while (off < plain.len and iters < 64) : (iters += 1) {
                const n = c.SSL_write(ssl, plain.ptr + off, @intCast(plain.len - off));
                if (n <= 0) break;
                off += @intCast(n);
            }
        }

        pub fn writePlainPartial(self: *ConnState, plain: []const u8) error{TlsWriteFailed}!usize {
            if (comptime !build_options.enable_tls) return 0;
            if (plain.len == 0) return 0;
            const ssl = self.ssl orelse return error.TlsWriteFailed;
            const nb = self.net_bio orelse return error.TlsWriteFailed;
            const pending = c.BIO_ctrl_pending(nb);
            const max_chunk = @min(plain.len, 4096);
            if (pending + max_chunk + 256 > bio_buf_bytes) return 0;
            const n = c.SSL_write(ssl, plain.ptr, @intCast(max_chunk));
            if (n > 0) return @intCast(n);
            const err = c.SSL_get_error(ssl, n);
            if (err == c.SSL_ERROR_WANT_READ or err == c.SSL_ERROR_WANT_WRITE) return 0;
            return error.TlsWriteFailed;
        }

        pub fn shutdown(self: *ConnState) void {
            if (comptime !build_options.enable_tls) return;
            if (self.ssl) |ssl| {
                _ = c.SSL_shutdown(ssl);
            }
        }

        pub fn drainRaw(self: *ConnState, out: []u8) usize {
            if (comptime !build_options.enable_tls) return 0;
            const nb = self.net_bio orelse return 0;
            const n = c.BIO_read(nb, out.ptr, @intCast(out.len));
            return if (n > 0) @intCast(n) else 0;
        }

        pub fn pendingRawBytes(self: *const ConnState) usize {
            if (comptime !build_options.enable_tls) return 0;
            const nb = self.net_bio orelse return 0;
            return c.BIO_ctrl_pending(nb);
        }
    };
};

pub const TlsClientConfig = struct {
    cacert_pem_path: ?[]const u8 = null,
    cert_pem_path: ?[]const u8 = null,
    key_pem_path: ?[]const u8 = null,
    server_name: ?[:0]const u8 = null,
    verify_peer: bool = true,
    idle_timeout_ns: i64 = 5_000_000_000,
    max_body_bytes: u32 = 16 * 1024,
};

/// AWS-LC TLS 1.3 outbound client Memory-BIO (`BIO_new_bio_pair`) `ByteFilter`
/// for `ClientPump(Tls13ClientBioFilter, ...)`.
pub const Tls13ClientBioFilter = struct {
    pub const Config = TlsClientConfig;

    pub const Context = struct {
        ssl_ctx: if (build_options.enable_tls) ?*c.SSL_CTX else void = if (build_options.enable_tls) null else {},
        server_name: ?[:0]const u8 = null,

        pub fn init(io: std.Io, cfg: Config) !Context {
            if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
            const ssl_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxInitFailed;
            errdefer c.SSL_CTX_free(ssl_ctx);

            _ = c.SSL_CTX_set_min_proto_version(ssl_ctx, c.TLS1_3_VERSION);
            _ = c.SSL_CTX_set_options(ssl_ctx, c.SSL_OP_NO_COMPRESSION);

            if (cfg.cacert_pem_path != null or (cfg.cert_pem_path != null and cfg.key_pem_path != null)) {
                try pki.x509.loadPemFilesIntoSslCtx(io, ssl_ctx, cfg.cacert_pem_path, cfg.cert_pem_path, cfg.key_pem_path);
            }
            if (cfg.verify_peer) {
                c.SSL_CTX_set_verify(ssl_ctx, c.SSL_VERIFY_PEER, null);
            } else {
                c.SSL_CTX_set_verify(ssl_ctx, c.SSL_VERIFY_NONE, null);
            }

            return .{
                .ssl_ctx = ssl_ctx,
                .server_name = cfg.server_name,
            };
        }

        pub fn deinit(self: *Context) void {
            if (comptime !build_options.enable_tls) return;
            if (self.ssl_ctx) |ctx| {
                c.SSL_CTX_free(ctx);
                self.ssl_ctx = null;
            }
        }
    };

    pub const ConnState = struct {
        ssl: if (build_options.enable_tls) ?*c.SSL else void = if (build_options.enable_tls) null else {},
        net_bio: if (build_options.enable_tls) ?*c.BIO else void = if (build_options.enable_tls) null else {},

        pub fn init(ctx: *Context) !ConnState {
            if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
            const ssl_ctx = ctx.ssl_ctx orelse return error.SslCtxNotInitialized;
            const ssl = c.SSL_new(ssl_ctx) orelse return error.SslInitFailed;
            errdefer c.SSL_free(ssl);

            var int_bio: ?*c.BIO = null;
            var net_bio: ?*c.BIO = null;
            if (c.BIO_new_bio_pair(&int_bio, bio_buf_bytes, &net_bio, bio_buf_bytes) != 1) {
                return error.BioPairFailed;
            }
            errdefer _ = c.BIO_free(net_bio);

            c.SSL_set_bio(ssl, int_bio, int_bio);
            if (ctx.server_name) |sni| {
                _ = c.SSL_set_tlsext_host_name(ssl, sni.ptr);
            }
            c.SSL_set_connect_state(ssl);
            return .{ .ssl = ssl, .net_bio = net_bio };
        }

        pub fn deinit(self: *ConnState) void {
            if (comptime !build_options.enable_tls) return;
            if (self.ssl) |s| {
                c.SSL_free(s);
                self.ssl = null;
            }
            if (self.net_bio) |nb| {
                _ = c.BIO_free(nb);
                self.net_bio = null;
            }
        }

        pub fn feedRaw(self: *ConnState, raw: []const u8) usize {
            if (comptime !build_options.enable_tls) return 0;
            const nb = self.net_bio orelse return 0;
            const written = c.BIO_write(nb, raw.ptr, @intCast(raw.len));
            return if (written > 0) @intCast(written) else 0;
        }

        pub fn stepHandshake(self: *ConnState) stream_pump.HandshakeResult {
            if (comptime !build_options.enable_tls) return .err;
            const ssl = self.ssl orelse return .err;
            const rc = c.SSL_do_handshake(ssl);
            if (rc == 1) return .ready;
            const err = c.SSL_get_error(ssl, rc);
            if (err == c.SSL_ERROR_WANT_READ or err == c.SSL_ERROR_WANT_WRITE) return .want_io;
            return .err;
        }

        pub fn selectedAlpn(self: *const ConnState) []const u8 {
            if (comptime !build_options.enable_tls) return "";
            const ssl = self.ssl orelse return "";
            var proto_ptr: [*c]const u8 = null;
            var proto_len: c_uint = 0;
            c.SSL_get0_alpn_selected(ssl, &proto_ptr, &proto_len);
            if (proto_len == 0 or proto_ptr == null) return "";
            return proto_ptr[0..proto_len];
        }

        pub fn readPlain(self: *ConnState, out: []u8) stream_pump.ReadResult {
            if (comptime !build_options.enable_tls) return .err;
            const ssl = self.ssl orelse return .err;
            const n = c.SSL_read(ssl, out.ptr, @intCast(out.len));
            if (n > 0) return .{ .bytes = @intCast(n) };
            const err = c.SSL_get_error(ssl, n);
            if (err == c.SSL_ERROR_WANT_READ or err == c.SSL_ERROR_WANT_WRITE) return .want_io;
            return .eof;
        }

        pub fn writePlain(self: *ConnState, plain: []const u8) void {
            if (comptime !build_options.enable_tls) return;
            const ssl = self.ssl orelse return;
            var off: usize = 0;
            var iters: u32 = 0;
            while (off < plain.len and iters < 64) : (iters += 1) {
                const n = c.SSL_write(ssl, plain.ptr + off, @intCast(plain.len - off));
                if (n <= 0) break;
                off += @intCast(n);
            }
        }

        pub fn writePlainPartial(self: *ConnState, plain: []const u8) error{TlsWriteFailed}!usize {
            if (comptime !build_options.enable_tls) return 0;
            if (plain.len == 0) return 0;
            const ssl = self.ssl orelse return error.TlsWriteFailed;
            const nb = self.net_bio orelse return error.TlsWriteFailed;
            const pending = c.BIO_ctrl_pending(nb);
            const max_chunk = @min(plain.len, 4096);
            if (pending + max_chunk + 256 > bio_buf_bytes) return 0;
            const n = c.SSL_write(ssl, plain.ptr, @intCast(max_chunk));
            if (n > 0) return @intCast(n);
            const err = c.SSL_get_error(ssl, n);
            if (err == c.SSL_ERROR_WANT_READ or err == c.SSL_ERROR_WANT_WRITE) return 0;
            return error.TlsWriteFailed;
        }

        pub fn shutdown(self: *ConnState) void {
            if (comptime !build_options.enable_tls) return;
            if (self.ssl) |ssl| {
                _ = c.SSL_shutdown(ssl);
            }
        }

        pub fn drainRaw(self: *ConnState, out: []u8) usize {
            if (comptime !build_options.enable_tls) return 0;
            const nb = self.net_bio orelse return 0;
            const n = c.BIO_read(nb, out.ptr, @intCast(out.len));
            return if (n > 0) @intCast(n) else 0;
        }

        pub fn pendingRawBytes(self: *const ConnState) usize {
            if (comptime !build_options.enable_tls) return 0;
            const nb = self.net_bio orelse return 0;
            return c.BIO_ctrl_pending(nb);
        }
    };
};
