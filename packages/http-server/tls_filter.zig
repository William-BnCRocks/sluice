//! tls_filter: AWS-LC TLS 1.2 / 1.3 Memory-BIO (`BIO_new_bio_pair`) `ByteFilter`
//! implementation for `StreamPump(Tls13BioFilter, ...)` (`TlsPump`).
//! Supports ALPN `h2` / `http/1.1` negotiation, configurable TLS 1.2 + ECDHE AEAD
//! cipher list, per-name SNI `SSL_CTX` selection (with unknown-SNI rejection),
//! verified mTLS `PeerCert` extraction, and zero-downtime cert hot-swap.

const std = @import("std");
const build_options = @import("build_options");
const http_wire = @import("http_wire");
const pki = @import("pki");
const tls = @import("tls");
const snapshot = @import("snapshot.zig");
const stream_pump = @import("stream_pump.zig");

const c = if (build_options.enable_tls) http_wire.c_cores.c else struct {};

pub const bio_buf_bytes: usize = 32 * 1024;
pub const sni_hosts_max: usize = 64;
pub const sni_name_bytes_max: usize = 253;

pub const TlsMinVersion = enum(u8) {
    tls1_2 = 0,
    tls1_3 = 1,
};

/// Curated TLS 1.2 ECDHE AEAD cipher suite list (6 suites).
pub const default_tls12_cipher_list: [:0]const u8 =
    "ECDHE-ECDSA-AES128-GCM-SHA256:" ++
    "ECDHE-RSA-AES128-GCM-SHA256:" ++
    "ECDHE-ECDSA-AES256-GCM-SHA384:" ++
    "ECDHE-RSA-AES256-GCM-SHA384:" ++
    "ECDHE-ECDSA-CHACHA20-POLY1305:" ++
    "ECDHE-RSA-CHACHA20-POLY1305";

pub const TlsPumpConfig = struct {
    cacert_pem_path: ?[]const u8 = null,
    cert_pem_path: ?[]const u8 = null,
    key_pem_path: ?[]const u8 = null,
    ephemeral_cn: [:0]const u8 = "localhost",
    ephemeral_san: [:0]const u8 = "DNS:localhost,IP:127.0.0.1",
    idle_timeout_ns: i64 = 5_000_000_000,
    max_body_bytes: u32 = 12 * 1024,
    enable_h2: bool = true,
    min_version: TlsMinVersion = .tls1_3,
    tls12_cipher_list: [:0]const u8 = default_tls12_cipher_list,
    /// When true, handshakes with an unknown or missing SNI are rejected with a fatal alert.
    reject_unknown_sni: bool = false,
};

/// A verified client certificate whose identity was read in full.
pub const VerifiedPeer = struct {
    /// Serial, issuer digest, fingerprint and expiry are always complete.
    /// `subject_cn` and `san_uri` are empty unless `names_complete`.
    cert: tls.PeerCert,
    /// False when the CN or URI SAN did not fit the caller's buffer.
    names_complete: bool,

    /// The certificate for application code, which may decide on its names:
    /// null unless both names were read in full, so no handler sees a cut or
    /// missing name as the client's identity.
    pub fn forApplication(self: *const VerifiedPeer) ?*const tls.PeerCert {
        return if (self.names_complete) &self.cert else null;
    }
};

/// Extracts verified mTLS client certificate identity (`PeerCert`) from a live `*c.SSL`
/// into caller-owned `cn_buf` and `san_buf`. Fails closed (`null`) if no verified peer
/// certificate was presented or if CN/SAN exceeds the caller's buffers.
pub fn extractPeerCertFromSsl(
    ssl: if (build_options.enable_tls) *c.SSL else *anyopaque,
    cn_buf: []u8,
    san_buf: []u8,
) ?tls.PeerCert {
    const verified = extractVerifiedPeerFromSsl(ssl, cn_buf, san_buf) orelse return null;
    return if (verified.names_complete) verified.cert else null;
}

/// Extracts the verified mTLS client certificate from a live `*c.SSL`, reading
/// its CN and first URI SAN into caller-owned `cn_buf` and `san_buf`. Returns
/// null if no verified certificate was presented or if its serial, issuer,
/// fingerprint, expiry or names cannot be read. A name longer than its buffer
/// does not hide the certificate: the result then has `names_complete` false
/// and both names empty.
pub fn extractVerifiedPeerFromSsl(
    ssl: if (build_options.enable_tls) *c.SSL else *anyopaque,
    cn_buf: []u8,
    san_buf: []u8,
) ?VerifiedPeer {
    if (comptime !build_options.enable_tls) return null;
    if (c.SSL_get_verify_result(ssl) != c.X509_V_OK) return null;
    const peer = c.SSL_get_peer_certificate(ssl) orelse return null;
    defer c.X509_free(peer);

    const serial = pki.x509.extractCertSerialForPeer(peer) catch return null;
    const raw_serial = pki.x509.extractCertSerialBytes(peer) catch return null;
    const issuer_sha256 = pki.x509.computeIssuerSha256(peer) catch return null;
    const sha256 = pki.x509.computeCertSha256(peer) catch return null;
    const not_after_epoch = pki.x509.extractCertNotAfterEpoch(peer) catch return null;

    const cn = readCommonName(peer, cn_buf);
    const san = readUriSan(peer, san_buf);
    if (cn == .unreadable or san == .unreadable) return null;
    const names_complete = cn != .too_long and san != .too_long;
    return .{
        .cert = .{
            .subject_cn = if (names_complete) cn_buf[0..cn.text] else "",
            .san_uri = if (names_complete) san_buf[0..san.text] else "",
            .serial = serial,
            .serial_bytes = raw_serial.bytes,
            .serial_len = raw_serial.len,
            .issuer_sha256 = issuer_sha256,
            .sha256 = sha256,
            .not_after_epoch = not_after_epoch,
        },
        .names_complete = names_complete,
    };
}

/// Outcome of copying one certificate name into a caller buffer.
const NameRead = union(enum) {
    /// Bytes written; 0 when the certificate has no such name.
    text: usize,
    too_long,
    unreadable,
};

fn readCommonName(peer: *c.X509, buf: []u8) NameRead {
    const subject = c.X509_get_subject_name(peer) orelse return .{ .text = 0 };
    const len = c.X509_NAME_get_text_by_NID(subject, c.NID_commonName, null, 0);
    if (len <= 0) return .{ .text = 0 };
    // The copy is NUL-terminated, so the buffer needs one spare byte.
    if (@as(usize, @intCast(len)) >= buf.len) return .too_long;
    const copied = c.X509_NAME_get_text_by_NID(subject, c.NID_commonName, buf.ptr, @intCast(buf.len));
    if (copied != len) return .unreadable;
    return .{ .text = @intCast(copied) };
}

fn readUriSan(peer: *c.X509, buf: []u8) NameRead {
    const raw_sans = c.X509_get_ext_d2i(peer, c.NID_subject_alt_name, null, null) orelse return .{ .text = 0 };
    const sans: *c.GENERAL_NAMES = @ptrCast(@alignCast(raw_sans));
    defer c.GENERAL_NAMES_free(sans);
    const count = c.sk_GENERAL_NAME_num(sans);
    var i: usize = 0;
    while (i < count) : (i += 1) {
        const gn = c.sk_GENERAL_NAME_value(sans, i) orelse continue;
        if (gn.*.type != c.GEN_URI) continue;
        const ia5 = gn.*.d.uniformResourceIdentifier orelse continue;
        const data_ptr = c.ASN1_STRING_get0_data(ia5) orelse continue;
        const data_len_i = c.ASN1_STRING_length(ia5);
        if (data_len_i < 0) return .unreadable;
        if (data_len_i == 0) continue;
        const data_len: usize = @intCast(data_len_i);
        if (data_len > buf.len) return .too_long;
        @memcpy(buf[0..data_len], data_ptr[0..data_len]);
        return .{ .text = data_len };
    }
    return .{ .text = 0 };
}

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

fn stripTrailingDot(s: []const u8) []const u8 {
    if (s.len > 1 and s[s.len - 1] == '.') return s[0 .. s.len - 1];
    return s;
}

fn computeSessionIdCtx(hostname: []const u8, generation: u64, out: *[32]u8) void {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update(hostname);
    var gen_bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &gen_bytes, generation, .big);
    h.update(&gen_bytes);
    h.final(out);
}

pub const SniEntry = struct {
    occupied: bool = false,
    host_buf: [sni_name_bytes_max]u8 = @splat(0),
    host_len: u16 = 0,
    sid_ctx: [32]u8 = @splat(0),
    ssl_ctx: if (build_options.enable_tls) ?*c.SSL_CTX else void = if (build_options.enable_tls) null else {},
    ephemeral_leaf: ?pki.x509.KeyCertPair = null,

    pub fn hostSlice(self: *const SniEntry) []const u8 {
        return self.host_buf[0..self.host_len];
    }

    pub fn deinit(self: *SniEntry) void {
        if (comptime !build_options.enable_tls) return;
        if (self.ephemeral_leaf) |*l| {
            l.deinit();
            self.ephemeral_leaf = null;
        }
        if (self.ssl_ctx) |ctx| {
            c.SSL_CTX_free(ctx);
            self.ssl_ctx = null;
        }
        self.occupied = false;
        self.host_len = 0;
    }
};

fn applySelectedSniEntry(s: *c.SSL, entry: *const SniEntry) c_int {
    if (comptime !build_options.enable_tls) return c.SSL_TLSEXT_ERR_NOACK;
    if (entry.ssl_ctx) |target_ctx| {
        _ = c.SSL_set_SSL_CTX(s, target_ctx);
        c.SSL_set_verify(
            s,
            c.SSL_CTX_get_verify_mode(target_ctx),
            c.SSL_CTX_get_verify_callback(target_ctx),
        );
        _ = c.SSL_set_session_id_context(s, &entry.sid_ctx, entry.sid_ctx.len);
        return c.SSL_TLSEXT_ERR_OK;
    }
    return c.SSL_TLSEXT_ERR_NOACK;
}

fn sniSelectCallback(ssl: ?*c.SSL, _: [*c]c_int, arg: ?*anyopaque) callconv(.c) c_int {
    if (comptime !build_options.enable_tls) return c.SSL_TLSEXT_ERR_NOACK;
    const s = ssl orelse return c.SSL_TLSEXT_ERR_ALERT_FATAL;
    const ctx: *Tls13BioFilter.Context = @ptrCast(@alignCast(arg orelse return c.SSL_TLSEXT_ERR_NOACK));

    const name_c = c.SSL_get_servername(s, c.TLSEXT_NAMETYPE_host_name);
    if (name_c == null) {
        return if (ctx.reject_unknown_sni) c.SSL_TLSEXT_ERR_ALERT_FATAL else c.SSL_TLSEXT_ERR_NOACK;
    }
    const sni_name = stripTrailingDot(std.mem.span(name_c));
    // Pass 1: exact hostname match.
    for (&ctx.sni_entries) |*entry| {
        if (!entry.occupied) continue;
        const h = entry.hostSlice();
        if (std.mem.startsWith(u8, h, "*.")) continue;
        if (std.ascii.eqlIgnoreCase(h, sni_name)) {
            return applySelectedSniEntry(s, entry);
        }
    }
    // Pass 2: one-label wildcard match ("*.example.com").
    for (&ctx.sni_entries) |*entry| {
        if (!entry.occupied) continue;
        const h = entry.hostSlice();
        if (std.mem.startsWith(u8, h, "*.") and snapshot.matchesOneLabelWildcard(h, sni_name)) {
            return applySelectedSniEntry(s, entry);
        }
    }
    return if (ctx.reject_unknown_sni) c.SSL_TLSEXT_ERR_ALERT_FATAL else c.SSL_TLSEXT_ERR_NOACK;
}

pub const Tls13BioFilter = struct {
    pub const Config = TlsPumpConfig;

    /// Single-thread-owned TLS context table (bound to the pump thread).
    pub const Context = struct {
        ssl_ctx: if (build_options.enable_tls) ?*c.SSL_CTX else void = if (build_options.enable_tls) null else {},
        ephemeral_leaf: ?pki.x509.KeyCertPair = null,
        cert_generation: u64 = 1,
        enable_h2: bool = true,
        min_version: TlsMinVersion = .tls1_3,
        tls12_cipher_list: [:0]const u8 = default_tls12_cipher_list,
        reject_unknown_sni: bool = false,
        sni_entries: [sni_hosts_max]SniEntry = @splat(.{}),

        fn buildBaseSslCtx(enable_h2: bool, min_version: TlsMinVersion, tls12_ciphers: [:0]const u8) !*c.SSL_CTX {
            const ssl_ctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.SslCtxInitFailed;
            errdefer c.SSL_CTX_free(ssl_ctx);
            const min_proto: u16 = switch (min_version) {
                .tls1_2 => c.TLS1_2_VERSION,
                .tls1_3 => c.TLS1_3_VERSION,
            };
            if (c.SSL_CTX_set_min_proto_version(ssl_ctx, min_proto) != 1) return error.SslCtxInitFailed;
            if (min_version == .tls1_2) {
                if (c.SSL_CTX_set_cipher_list(ssl_ctx, tls12_ciphers.ptr) != 1) return error.SslCtxInitFailed;
            }
            _ = c.SSL_CTX_set_options(ssl_ctx, c.SSL_OP_NO_COMPRESSION);
            if (build_options.enable_h2 and enable_h2) {
                c.SSL_CTX_set_alpn_select_cb(ssl_ctx, alpnSelectH2OrHttp1, null);
            }
            return ssl_ctx;
        }

        pub fn init(io: std.Io, cfg: Config) !Context {
            if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
            const ssl_ctx = try buildBaseSslCtx(cfg.enable_h2, cfg.min_version, cfg.tls12_cipher_list);
            errdefer c.SSL_CTX_free(ssl_ctx);

            var default_sid: [32]u8 = undefined;
            computeSessionIdCtx("__default__", 1, &default_sid);
            _ = c.SSL_CTX_set_session_id_context(ssl_ctx, &default_sid, default_sid.len);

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
                .min_version = cfg.min_version,
                .tls12_cipher_list = cfg.tls12_cipher_list,
                .reject_unknown_sni = cfg.reject_unknown_sni,
            };
        }

        pub fn deinit(self: *Context) void {
            if (comptime !build_options.enable_tls) return;
            for (&self.sni_entries) |*entry| {
                if (entry.occupied) entry.deinit();
            }
            if (self.ephemeral_leaf) |*l| {
                l.deinit();
                self.ephemeral_leaf = null;
            }
            if (self.ssl_ctx) |ctx| {
                c.SSL_CTX_free(ctx);
                self.ssl_ctx = null;
            }
        }

        /// Installs the SNI servername callback pointing to `self`. Must be called on
        /// the stable address of `Context` (automatically ensured in `ConnState.init`).
        pub fn bindSniCallback(self: *Context) void {
            if (comptime !build_options.enable_tls) return;
            const ctx = self.ssl_ctx orelse return;
            _ = c.SSL_CTX_set_tlsext_servername_callback(ctx, sniSelectCallback);
            _ = c.SSL_CTX_set_tlsext_servername_arg(ctx, self);
        }

        /// Registers or replaces a per-hostname SNI certificate from PEM files.
        pub fn setSniPemFiles(
            self: *Context,
            io: std.Io,
            hostname: []const u8,
            cacert_pem_path: ?[]const u8,
            cert_pem_path: []const u8,
            key_pem_path: []const u8,
        ) !u64 {
            if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
            const clean_host = stripTrailingDot(hostname);
            if (clean_host.len == 0 or clean_host.len > sni_name_bytes_max) return error.InvalidHost;

            const new_ctx = try buildBaseSslCtx(self.enable_h2, self.min_version, self.tls12_cipher_list);
            errdefer c.SSL_CTX_free(new_ctx);
            try pki.x509.loadPemFilesIntoSslCtx(io, new_ctx, cacert_pem_path, cert_pem_path, key_pem_path);
            if (cacert_pem_path != null) {
                c.SSL_CTX_set_verify(new_ctx, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
            }

            return self.installSniSlot(clean_host, new_ctx, null);
        }

        /// Registers or replaces a per-hostname SNI certificate using an in-memory ephemeral leaf.
        pub fn setSniEphemeralLeaf(
            self: *Context,
            hostname: []const u8,
            cn: [:0]const u8,
            san: [:0]const u8,
            serial: c_long,
        ) !u64 {
            if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
            const clean_host = stripTrailingDot(hostname);
            if (clean_host.len == 0 or clean_host.len > sni_name_bytes_max) return error.InvalidHost;

            const new_ctx = try buildBaseSslCtx(self.enable_h2, self.min_version, self.tls12_cipher_list);
            errdefer c.SSL_CTX_free(new_ctx);
            var leaf = try pki.x509.issueLeaf(null, cn.ptr, san.ptr, .server_auth, serial, 86400);
            errdefer leaf.deinit();
            if (c.SSL_CTX_use_certificate(new_ctx, @ptrCast(leaf.cert)) != 1) return error.CertLoadFailed;
            if (c.SSL_CTX_use_PrivateKey(new_ctx, @ptrCast(leaf.pkey)) != 1) return error.KeyLoadFailed;

            return self.installSniSlot(clean_host, new_ctx, leaf);
        }

        fn installSniSlot(
            self: *Context,
            hostname: []const u8,
            new_ctx: *c.SSL_CTX,
            new_leaf: ?pki.x509.KeyCertPair,
        ) !u64 {
            const clean_host = stripTrailingDot(hostname);
            var target: ?*SniEntry = null;
            for (&self.sni_entries) |*entry| {
                if (entry.occupied and std.ascii.eqlIgnoreCase(entry.hostSlice(), clean_host)) {
                    target = entry;
                    break;
                }
            }
            if (target == null) {
                for (&self.sni_entries) |*entry| {
                    if (!entry.occupied) {
                        target = entry;
                        break;
                    }
                }
            }
            const slot = target orelse return error.SniTableFull;
            if (slot.occupied) slot.deinit();
            self.cert_generation += 1;
            @memcpy(slot.host_buf[0..clean_host.len], clean_host);
            slot.host_len = @intCast(clean_host.len);
            computeSessionIdCtx(clean_host, self.cert_generation, &slot.sid_ctx);
            _ = c.SSL_CTX_set_session_id_context(new_ctx, &slot.sid_ctx, slot.sid_ctx.len);
            slot.ssl_ctx = new_ctx;
            slot.ephemeral_leaf = new_leaf;
            slot.occupied = true;
            return self.cert_generation;
        }

        /// Removes a per-hostname SNI entry.
        pub fn removeSniHost(self: *Context, hostname: []const u8) bool {
            if (comptime !build_options.enable_tls) return false;
            const clean_host = stripTrailingDot(hostname);
            for (&self.sni_entries) |*entry| {
                if (entry.occupied and std.ascii.eqlIgnoreCase(entry.hostSlice(), clean_host)) {
                    entry.deinit();
                    self.cert_generation += 1;
                    return true;
                }
            }
            return false;
        }

        /// Zero-downtime PEM certificate hot-swap for the default context.
        pub fn reloadPemFiles(
            self: *Context,
            io: std.Io,
            cacert_pem_path: ?[]const u8,
            cert_pem_path: []const u8,
            key_pem_path: []const u8,
        ) !u64 {
            if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
            const new_ctx = try buildBaseSslCtx(self.enable_h2, self.min_version, self.tls12_cipher_list);
            errdefer c.SSL_CTX_free(new_ctx);
            try pki.x509.loadPemFilesIntoSslCtx(io, new_ctx, cacert_pem_path, cert_pem_path, key_pem_path);
            if (cacert_pem_path != null) {
                c.SSL_CTX_set_verify(new_ctx, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
            }

            return self.installDefaultContext(new_ctx);
        }

        pub fn reloadServerCredentials(self: *Context, source: *anyopaque) !u64 {
            if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
            const new_ctx = try buildBaseSslCtx(self.enable_h2, self.min_version, self.tls12_cipher_list);
            errdefer c.SSL_CTX_free(new_ctx);
            try pki.x509.copyServerCredentials(source, new_ctx);
            return self.installDefaultContext(new_ctx);
        }

        fn installDefaultContext(self: *Context, new_ctx: *c.SSL_CTX) u64 {
            if (self.ssl_ctx) |old_ctx| c.SSL_CTX_free(old_ctx);
            if (self.ephemeral_leaf) |*old_leaf| {
                old_leaf.deinit();
                self.ephemeral_leaf = null;
            }
            self.cert_generation += 1;
            var default_sid: [32]u8 = undefined;
            computeSessionIdCtx("__default__", self.cert_generation, &default_sid);
            _ = c.SSL_CTX_set_session_id_context(new_ctx, &default_sid, default_sid.len);
            self.ssl_ctx = new_ctx;
            return self.cert_generation;
        }

        /// Zero-downtime ephemeral leaf rotation.
        pub fn rotateEphemeralLeaf(self: *Context, cn: [:0]const u8, san: [:0]const u8, serial: c_long) !u64 {
            if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
            const new_ctx = try buildBaseSslCtx(self.enable_h2, self.min_version, self.tls12_cipher_list);
            errdefer c.SSL_CTX_free(new_ctx);

            var new_leaf = try pki.x509.issueLeaf(null, cn.ptr, san.ptr, .server_auth, serial, 86400);
            errdefer new_leaf.deinit();
            if (c.SSL_CTX_use_certificate(new_ctx, @ptrCast(new_leaf.cert)) != 1) return error.CertLoadFailed;
            if (c.SSL_CTX_use_PrivateKey(new_ctx, @ptrCast(new_leaf.pkey)) != 1) return error.KeyLoadFailed;

            if (self.ssl_ctx) |old_ctx| c.SSL_CTX_free(old_ctx);
            if (self.ephemeral_leaf) |*old_leaf| old_leaf.deinit();
            self.cert_generation += 1;
            var default_sid: [32]u8 = undefined;
            computeSessionIdCtx("__default__", self.cert_generation, &default_sid);
            _ = c.SSL_CTX_set_session_id_context(new_ctx, &default_sid, default_sid.len);
            self.ssl_ctx = new_ctx;
            self.ephemeral_leaf = new_leaf;
            return self.cert_generation;
        }
    };

    pub const ConnState = struct {
        ssl: if (build_options.enable_tls) ?*c.SSL else void = if (build_options.enable_tls) null else {},
        net_bio: if (build_options.enable_tls) ?*c.BIO else void = if (build_options.enable_tls) null else {},

        pub fn init(ctx: *Context) !ConnState {
            if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
            ctx.bindSniCallback();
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

        /// Extracts verified mTLS client certificate identity (`PeerCert`) into caller-owned
        /// `cn_buf` and `san_buf` after a successful handshake. Fails closed (`null`) if no
        /// verified peer certificate was presented or if CN/SAN exceeds the caller's buffers.
        pub fn extractPeerCert(self: *const ConnState, cn_buf: []u8, san_buf: []u8) ?tls.PeerCert {
            if (comptime !build_options.enable_tls) return null;
            const ssl = self.ssl orelse return null;
            return extractPeerCertFromSsl(ssl, cn_buf, san_buf);
        }

        /// Extracts the verified client certificate after a successful
        /// handshake; see `extractVerifiedPeerFromSsl`.
        pub fn extractVerifiedPeer(self: *const ConnState, cn_buf: []u8, san_buf: []u8) ?VerifiedPeer {
            if (comptime !build_options.enable_tls) return null;
            const ssl = self.ssl orelse return null;
            return extractVerifiedPeerFromSsl(ssl, cn_buf, san_buf);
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

fn runMemoryBioHandshake(
    srv: *Tls13BioFilter.ConnState,
    cli_ssl: *c.SSL,
    cli_net: *c.BIO,
) bool {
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
        if (!srv_done) {
            switch (srv.stepHandshake()) {
                .ready => srv_done = true,
                .want_io => {},
                .err => return false,
            }
        }
        while (true) {
            const n = srv.drainRaw(&buf);
            if (n == 0) break;
            _ = c.BIO_write(cli_net, &buf, @intCast(n));
        }
        if (srv_done and cli_done) return true;
    }
    return false;
}

test "Tls13BioFilter selects per-name SNI cert, propagates per-SNI mTLS verify mode, rejects unknown SNI, and supports configurable TLS 1.2" {
    if (comptime !build_options.enable_tls) return;
    const io = std.testing.io;

    var ctx = try Tls13BioFilter.Context.init(io, .{
        .min_version = .tls1_2,
        .reject_unknown_sni = true,
        .enable_h2 = false,
    });
    defer ctx.deinit();

    _ = try ctx.setSniEphemeralLeaf("alpha.test", "alpha.test", "DNS:alpha.test", 101);
    _ = try ctx.setSniEphemeralLeaf("*.wild.test", "wild.test", "DNS:*.wild.test", 202);

    // Install a per-SNI entry ("mtls.test") requiring client certificates while default ctx does not.
    var mtls_harness = try pki.x509.LoopbackMtlsHarness.init(
        "mtls.test",
        "DNS:mtls.test",
        "sni-client-1",
        "URI:spiffe://cluster.local/sni-client-1",
    );
    defer mtls_harness.deinit();
    const mtls_sni_ctx = try Tls13BioFilter.Context.buildBaseSslCtx(false, .tls1_3, default_tls12_cipher_list);
    try mtls_harness.configureServerSslCtx(mtls_sni_ctx, true);
    _ = try ctx.installSniSlot("mtls.test", mtls_sni_ctx, null);

    // 1. Handshake for alpha.test. (with trailing dot) selects serial 101 (even over TLS 1.2) and wildcard *.wild.test selects 202.
    {
        var srv = try Tls13BioFilter.ConnState.init(&ctx);
        defer srv.deinit();
        const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxInitFailed;
        defer c.SSL_CTX_free(cli_ctx);
        _ = c.SSL_CTX_set_max_proto_version(cli_ctx, c.TLS1_2_VERSION);
        const cli_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(cli_ssl);
        _ = c.SSL_set_tlsext_host_name(cli_ssl, "alpha.test.");
        var cli_int: ?*c.BIO = null;
        var cli_net: ?*c.BIO = null;
        try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&cli_int, 16384, &cli_net, 16384));
        defer _ = c.BIO_free(cli_net);
        c.SSL_set_bio(cli_ssl, cli_int, cli_int);
        c.SSL_set_connect_state(cli_ssl);

        try std.testing.expect(runMemoryBioHandshake(&srv, cli_ssl, cli_net.?));
        const peer = c.SSL_get_peer_certificate(cli_ssl) orelse return error.MissingPeerCert;
        defer c.X509_free(peer);
        try std.testing.expectEqual(@as(u64, 101), try pki.x509.extractCertSerial(peer));
    }
    {
        var srv = try Tls13BioFilter.ConnState.init(&ctx);
        defer srv.deinit();
        const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxInitFailed;
        defer c.SSL_CTX_free(cli_ctx);
        const cli_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(cli_ssl);
        _ = c.SSL_set_tlsext_host_name(cli_ssl, "app.wild.test");
        var cli_int: ?*c.BIO = null;
        var cli_net: ?*c.BIO = null;
        try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&cli_int, 16384, &cli_net, 16384));
        defer _ = c.BIO_free(cli_net);
        c.SSL_set_bio(cli_ssl, cli_int, cli_int);
        c.SSL_set_connect_state(cli_ssl);

        try std.testing.expect(runMemoryBioHandshake(&srv, cli_ssl, cli_net.?));
        const peer = c.SSL_get_peer_certificate(cli_ssl) orelse return error.MissingPeerCert;
        defer c.X509_free(peer);
        try std.testing.expectEqual(@as(u64, 202), try pki.x509.extractCertSerial(peer));
    }

    // 2. Handshake for mtls.test without a client cert fails because sniSelectCallback propagates SSL_VERIFY_FAIL_IF_NO_PEER_CERT.
    {
        var srv = try Tls13BioFilter.ConnState.init(&ctx);
        defer srv.deinit();
        const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxInitFailed;
        defer c.SSL_CTX_free(cli_ctx);
        try mtls_harness.configureClientSslCtx(cli_ctx, false);
        const cli_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(cli_ssl);
        _ = c.SSL_set_tlsext_host_name(cli_ssl, "mtls.test");
        var cli_int: ?*c.BIO = null;
        var cli_net: ?*c.BIO = null;
        try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&cli_int, 16384, &cli_net, 16384));
        defer _ = c.BIO_free(cli_net);
        c.SSL_set_bio(cli_ssl, cli_int, cli_int);
        c.SSL_set_connect_state(cli_ssl);

        try std.testing.expect(!runMemoryBioHandshake(&srv, cli_ssl, cli_net.?));
    }

    // 3. Handshake for mtls.test WITH a valid client cert succeeds.
    {
        var srv = try Tls13BioFilter.ConnState.init(&ctx);
        defer srv.deinit();
        const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxInitFailed;
        defer c.SSL_CTX_free(cli_ctx);
        try mtls_harness.configureClientSslCtx(cli_ctx, true);
        const cli_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(cli_ssl);
        _ = c.SSL_set_tlsext_host_name(cli_ssl, "mtls.test");
        var cli_int: ?*c.BIO = null;
        var cli_net: ?*c.BIO = null;
        try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&cli_int, 16384, &cli_net, 16384));
        defer _ = c.BIO_free(cli_net);
        c.SSL_set_bio(cli_ssl, cli_int, cli_int);
        c.SSL_set_connect_state(cli_ssl);

        try std.testing.expect(runMemoryBioHandshake(&srv, cli_ssl, cli_net.?));
    }

    // 4. Handshake for unknown.test is rejected with fatal alert.
    {
        var srv = try Tls13BioFilter.ConnState.init(&ctx);
        defer srv.deinit();
        const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxInitFailed;
        defer c.SSL_CTX_free(cli_ctx);
        const cli_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(cli_ssl);
        _ = c.SSL_set_tlsext_host_name(cli_ssl, "unknown.test");
        var cli_int: ?*c.BIO = null;
        var cli_net: ?*c.BIO = null;
        try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&cli_int, 16384, &cli_net, 16384));
        defer _ = c.BIO_free(cli_net);
        c.SSL_set_bio(cli_ssl, cli_int, cli_int);
        c.SSL_set_connect_state(cli_ssl);

        try std.testing.expect(!runMemoryBioHandshake(&srv, cli_ssl, cli_net.?));
    }
}

test "Tls13BioFilter.ConnState.extractPeerCert returns verified mTLS CN, SPIFFE SAN, serial, SHA-256, and not_after_epoch" {
    if (comptime !build_options.enable_tls) return;
    var harness = try pki.x509.LoopbackMtlsHarness.init(
        "localhost",
        "DNS:localhost,IP:127.0.0.1",
        "agent-7",
        "URI:spiffe://cluster.local/agent-7",
    );
    defer harness.deinit();

    const srv_ssl_ctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(srv_ssl_ctx);
    try harness.configureServerSslCtx(srv_ssl_ctx, true);

    var ctx = Tls13BioFilter.Context{ .ssl_ctx = srv_ssl_ctx, .enable_h2 = false };
    var srv = try Tls13BioFilter.ConnState.init(&ctx);
    defer srv.deinit();

    const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(cli_ctx);
    try harness.configureClientSslCtx(cli_ctx, true);
    const cli_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(cli_ssl);
    var cli_int: ?*c.BIO = null;
    var cli_net: ?*c.BIO = null;
    try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&cli_int, 16384, &cli_net, 16384));
    defer _ = c.BIO_free(cli_net);
    c.SSL_set_bio(cli_ssl, cli_int, cli_int);
    c.SSL_set_connect_state(cli_ssl);

    try std.testing.expect(runMemoryBioHandshake(&srv, cli_ssl, cli_net.?));

    var cn_buf: [128]u8 = undefined;
    var san_buf: [256]u8 = undefined;
    const pc = srv.extractPeerCert(&cn_buf, &san_buf) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("agent-7", pc.subject_cn);
    try std.testing.expectEqualStrings("spiffe://cluster.local/agent-7", pc.san_uri);
    try std.testing.expectEqual(@as(u64, 200), pc.serial);
    const expected_issuer = try pki.x509.computeSubjectSha256(harness.inter_ca.cert);
    try std.testing.expectEqual(@as(?[32]u8, expected_issuer), pc.issuer_sha256);
    var rev = tls.RevocationList{};
    const other_ca: [32]u8 = @splat(0xEE);
    try rev.revokeForIssuer(other_ca, 200);
    try std.testing.expect(!rev.isPeerRevoked(&pc));
    try rev.revokeForIssuer(expected_issuer, 200);
    try std.testing.expect(rev.isPeerRevoked(&pc));
    try std.testing.expect(pc.not_after_epoch > 1_700_000_000);
    try std.testing.expect(!pc.isExpired(pc.not_after_epoch - 1));
    try std.testing.expect(pc.isExpired(pc.not_after_epoch));

    // Oversized SAN/CN relative to caller buffer must fail closed (return null) rather than truncating.
    try std.testing.expect(srv.extractPeerCert(&cn_buf, san_buf[0..10]) == null);
    try std.testing.expect(srv.extractPeerCert(cn_buf[0..4], &san_buf) == null);

    // The verified identity survives names that do not fit, without exposing them.
    const full = srv.extractVerifiedPeer(&cn_buf, &san_buf) orelse return error.TestUnexpectedResult;
    try std.testing.expect(full.names_complete);
    try std.testing.expect(full.forApplication() != null);
    try std.testing.expectEqualStrings("spiffe://cluster.local/agent-7", full.cert.san_uri);
    for ([_]struct { cn: []u8, san: []u8 }{
        .{ .cn = &cn_buf, .san = san_buf[0..10] },
        .{ .cn = cn_buf[0..4], .san = &san_buf },
        .{ .cn = cn_buf[0..0], .san = san_buf[0..0] },
    }) |bufs| {
        const named_long = srv.extractVerifiedPeer(bufs.cn, bufs.san) orelse return error.TestUnexpectedResult;
        try std.testing.expect(!named_long.names_complete);
        try std.testing.expect(named_long.forApplication() == null);
        try std.testing.expectEqualStrings("", named_long.cert.subject_cn);
        try std.testing.expectEqualStrings("", named_long.cert.san_uri);
        try std.testing.expectEqual(pc.serial, named_long.cert.serial);
        try std.testing.expectEqualSlices(u8, pc.serial_bytes[0..pc.serial_len], named_long.cert.serial_bytes[0..named_long.cert.serial_len]);
        try std.testing.expectEqual(pc.issuer_sha256, named_long.cert.issuer_sha256);
        try std.testing.expectEqual(pc.sha256, named_long.cert.sha256);
        try std.testing.expectEqual(pc.not_after_epoch, named_long.cert.not_after_epoch);
        try std.testing.expect(rev.isPeerRevoked(&named_long.cert));
    }
}
