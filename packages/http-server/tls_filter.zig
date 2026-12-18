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

pub const bio_buf_bytes: usize = tls.bio_pipe.bio_buf_bytes;
/// Per-name certificate slots held inline in `Tls13BioFilter.Context`.
pub const sni_hosts_max: usize = 512;
pub const sni_name_bytes_max: usize = 253;
pub const sni_label_bytes_max: usize = 63;

comptime {
    std.debug.assert(sni_hosts_max >= 257);
    std.debug.assert(sni_name_bytes_max <= std.math.maxInt(u16));
}

/// What a handshake gets when its SNI selects no per-name entry.
pub const UnknownSniPolicy = enum {
    /// Serve the default certificate.
    default_certificate,
    /// Serve the default certificate only to a handshake without SNI or one
    /// whose name the default certificate covers; reject any other name.
    reject_uncovered,
    /// Reject every handshake without SNI or with a name no entry selects.
    reject,
};

pub const TlsMinVersion = tls.ctx.MinVersion;

/// Curated TLS 1.2 ECDHE AEAD cipher suite list (6 suites).
pub const default_tls12_cipher_list: [:0]const u8 = tls.ctx.default_tls12_cipher_list;

pub const TlsPumpConfig = struct {
    cacert_pem_path: ?[]const u8 = null,
    cert_pem_path: ?[]const u8 = null,
    key_pem_path: ?[]const u8 = null,
    ephemeral_cn: [:0]const u8 = "localhost",
    ephemeral_san: [:0]const u8 = "DNS:localhost,IP:127.0.0.1",
    idle_timeout_ns: i64 = 5_000_000_000,
    /// Per-phase read deadline in nanoseconds (`0` disables): bounds the TLS handshake phase and each request head/body read phase separately.
    request_timeout_ns: i64 = 30_000_000_000,
    max_body_bytes: u32 = 12 * 1024,
    enable_h2: bool = true,
    /// Optional single custom ALPN protocol (e.g. `"proto/2"`). When set, overrides the
    /// default `h2`/`http/1.1` ALPN selection and fails closed on mismatched or missing ALPN.
    alpn_protocol: ?[]const u8 = null,
    min_version: TlsMinVersion = .tls1_3,
    tls12_cipher_list: [:0]const u8 = default_tls12_cipher_list,
    /// Borrowed through context deinit, including SNI updates and leaf reloads.
    groups: [:0]const u8 = tls.ctx.default_pq_groups,
    /// Legacy boolean alias for `.unknown_sni = .reject` (honored when `unknown_sni` is `.default_certificate`).
    reject_unknown_sni: bool = false,
    /// Applies when SNI selects no per-name entry; a rejected handshake ends with a fatal alert.
    unknown_sni: UnknownSniPolicy = .default_certificate,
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

/// Extracts the verified mTLS client certificate from a live `*c.SSL`,
/// reading its CN and first URI SAN into caller-owned `cn_buf` and `san_buf`.
/// Returns null if no verified certificate was presented or if its serial,
/// issuer, fingerprint, expiry or names cannot be read. A certificate without
/// a CN or URI SAN reads that name as empty; a name that is present but cannot
/// be decoded, or a duplicated or undecodable subjectAltName extension, makes
/// the result null rather than an empty name. A readable name longer than its
/// buffer does not hide the certificate: the result then has `names_complete`
/// false and both names empty.
pub fn extractVerifiedPeerFromSsl(
    ssl: if (build_options.enable_tls) *c.SSL else *anyopaque,
    cn_buf: []u8,
    san_buf: []u8,
) ?VerifiedPeer {
    if (comptime !build_options.enable_tls) return null;
    if (c.SSL_get_verify_result(ssl) != c.X509_V_OK) return null;
    const peer = c.SSL_get_peer_certificate(ssl) orelse return null;
    defer c.X509_free(peer);
    return verifiedPeerFromCert(peer, cn_buf, san_buf);
}

/// Reads the identity of a certificate the caller has already verified.
fn verifiedPeerFromCert(peer: *c.X509, cn_buf: []u8, san_buf: []u8) ?VerifiedPeer {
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
    /// Bytes written; 0 when the certificate has no such name or it is empty.
    text: usize,
    /// The name was read in full but does not fit the buffer.
    too_long,
    /// The name is present but could not be read.
    unreadable,
};

/// Reads the first subject CN as UTF-8. AWS-LC's `X509_NAME_get_text_by_NID`
/// returns -1 both when there is no CN and when the first CN does not
/// convert to UTF-8 or contains a NUL byte, so the CN's presence is decided by
/// `X509_NAME_get_index_by_NID`, which returns -1 only for a missing entry.
fn readCommonName(peer: *c.X509, buf: []u8) NameRead {
    const subject = c.X509_get_subject_name(peer) orelse return .unreadable;
    const index = c.X509_NAME_get_index_by_NID(subject, c.NID_commonName, -1);
    if (index == -1) return .{ .text = 0 };
    if (index < 0) return .unreadable;
    // Same first entry as `index`; the NUL-free UTF-8 length, or -1.
    const len = c.X509_NAME_get_text_by_NID(subject, c.NID_commonName, null, 0);
    if (len < 0) return .unreadable;
    if (len == 0) return .{ .text = 0 };
    // The copy is NUL-terminated, so the buffer needs one spare byte.
    if (@as(usize, @intCast(len)) >= buf.len) return .too_long;
    const buf_len: c_int = @intCast(@min(buf.len, std.math.maxInt(c_int)));
    const copied = c.X509_NAME_get_text_by_NID(subject, c.NID_commonName, buf.ptr, buf_len);
    if (copied != len) return .unreadable;
    return .{ .text = @intCast(copied) };
}

/// Reads the first non-empty URI SAN. `X509_get_ext_d2i` returns null for a
/// missing, duplicated or undecodable extension and tells them apart through
/// its criticality out-parameter: -1 missing, -2 duplicated, otherwise the
/// extension was found but did not decode.
fn readUriSan(peer: *c.X509, buf: []u8) NameRead {
    var critical: c_int = 0;
    const raw_sans = c.X509_get_ext_d2i(peer, c.NID_subject_alt_name, &critical, null) orelse
        return if (critical == -1) .{ .text = 0 } else .unreadable;
    const sans: *c.GENERAL_NAMES = @ptrCast(@alignCast(raw_sans));
    defer c.GENERAL_NAMES_free(sans);
    const count = c.sk_GENERAL_NAME_num(sans);
    var i: usize = 0;
    while (i < count) : (i += 1) {
        const gn = c.sk_GENERAL_NAME_value(sans, i) orelse return .unreadable;
        if (gn.*.type != c.GEN_URI) continue;
        const ia5 = gn.*.d.uniformResourceIdentifier orelse return .unreadable;
        const data_len_i = c.ASN1_STRING_length(ia5);
        if (data_len_i < 0) return .unreadable;
        // An empty URI names nothing; the next URI SAN, if any, is used.
        if (data_len_i == 0) continue;
        const data_ptr = c.ASN1_STRING_get0_data(ia5) orelse return .unreadable;
        const data_len: usize = @intCast(data_len_i);
        const uri = data_ptr[0..data_len];
        // AWS-LC copies IA5String bytes without checking their encoding. Check
        // the entire selected URI before deciding whether its display fits.
        for (uri) |ch| if (ch < 0x21 or ch > 0x7e) return .unreadable;
        if (uri.len > buf.len) return .too_long;
        @memcpy(buf[0..uri.len], uri);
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

/// Returns `hostname` without one trailing dot when it is a DNS name of
/// letter, digit and hyphen labels, optionally led by a single `*` label.
pub fn validateSniHost(hostname: []const u8) error{InvalidHost}![]const u8 {
    const host = stripTrailingDot(hostname);
    if (host.len == 0 or host.len > sni_name_bytes_max) return error.InvalidHost;
    const names = if (std.mem.startsWith(u8, host, "*.")) host[2..] else host;
    if (names.len == 0) return error.InvalidHost;
    var labels = std.mem.splitScalar(u8, names, '.');
    while (labels.next()) |label| {
        if (label.len == 0 or label.len > sni_label_bytes_max) return error.InvalidHost;
        if (label[0] == '-' or label[label.len - 1] == '-') return error.InvalidHost;
        for (label) |ch| {
            if (!std.ascii.isAlphanumeric(ch) and ch != '-') return error.InvalidHost;
        }
    }
    return host;
}

fn computeSessionIdCtx(hostname: []const u8, generation: u64, out: *[32]u8) void {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update(hostname);
    var gen_bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &gen_bytes, generation, .big);
    h.update(&gen_bytes);
    h.final(out);
}

/// Domain separator for `Tls13BioFilter.Context.measurePublicIdentity`.
pub const public_identity_domain: []const u8 = "sluice.tls.public_identity.v1\x00";

fn canonicalSniHostOrder(a_raw: []const u8, b_raw: []const u8) std.math.Order {
    const a = stripTrailingDot(a_raw);
    const b = stripTrailingDot(b_raw);
    const min_len = @min(a.len, b.len);
    for (0..min_len) |i| {
        const ca = std.ascii.toLower(a[i]);
        const cb = std.ascii.toLower(b[i]);
        if (ca != cb) return std.math.order(ca, cb);
    }
    return std.math.order(a.len, b.len);
}

fn updateHashU32(hasher: *std.crypto.hash.sha2.Sha256, value: u32) void {
    var buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &buf, value, .big);
    hasher.update(&buf);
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
        return if (ctx.unknown_sni == .reject) c.SSL_TLSEXT_ERR_ALERT_FATAL else c.SSL_TLSEXT_ERR_NOACK;
    }
    const sni_name = validateSniHost(std.mem.span(name_c)) catch return c.SSL_TLSEXT_ERR_ALERT_FATAL;
    if (std.mem.startsWith(u8, sni_name, "*.")) return c.SSL_TLSEXT_ERR_ALERT_FATAL;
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
    return switch (ctx.unknown_sni) {
        .default_certificate => c.SSL_TLSEXT_ERR_NOACK,
        .reject => c.SSL_TLSEXT_ERR_ALERT_FATAL,
        .reject_uncovered => if (defaultCovers(s, sni_name)) c.SSL_TLSEXT_ERR_NOACK else c.SSL_TLSEXT_ERR_ALERT_FATAL,
    };
}

fn defaultCovers(s: *c.SSL, sni_name: []const u8) bool {
    const attached_ctx = c.SSL_get_SSL_CTX(s) orelse return false;
    const host = validateSniHost(sni_name) catch return false;
    if (std.mem.startsWith(u8, host, "*.")) return false;
    return pki.x509.serverIdentityCoversHost(attached_ctx, host) catch false;
}

pub const Tls13BioFilter = struct {
    pub const Config = TlsPumpConfig;

    /// Single-thread-owned TLS context table (bound to the pump thread).
    pub const Context = struct {
        ssl_ctx: if (build_options.enable_tls) ?*c.SSL_CTX else void = if (build_options.enable_tls) null else {},
        ephemeral_leaf: ?pki.x509.KeyCertPair = null,
        cert_generation: u64 = 1,
        enable_h2: bool = true,
        custom_alpn: ?tls.ctx.AlpnWire = null,
        min_version: TlsMinVersion = .tls1_3,
        tls12_cipher_list: [:0]const u8 = default_tls12_cipher_list,
        groups: [:0]const u8 = tls.ctx.default_pq_groups,
        unknown_sni: UnknownSniPolicy = .default_certificate,
        sni_entries: [sni_hosts_max]SniEntry = @splat(.{}),

        fn buildBaseSslCtx(self: *const Context) !*c.SSL_CTX {
            if (std.mem.indexOfScalar(u8, self.groups, 0) != null) return error.SslCtxInitFailed;
            const raw_ctx = tls.ctx.createServerCtx(.{
                .min_version = self.min_version,
                .tls12_cipher_list = self.tls12_cipher_list,
                .groups = self.groups,
            }) catch return error.SslCtxInitFailed;
            const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(raw_ctx));
            errdefer c.SSL_CTX_free(ssl_ctx);
            if (self.custom_alpn == null and build_options.enable_h2 and self.enable_h2) {
                c.SSL_CTX_set_alpn_select_cb(ssl_ctx, alpnSelectH2OrHttp1, null);
            }
            return ssl_ctx;
        }

        pub fn init(io: std.Io, cfg: Config) !Context {
            if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
            const custom_alpn: ?tls.ctx.AlpnWire = if (cfg.alpn_protocol) |proto| blk: {
                if (std.mem.eql(u8, proto, "h2") and !(build_options.enable_h2 and cfg.enable_h2)) {
                    return error.UnsupportedAlpnProtocol;
                }
                break :blk try tls.ctx.encodeAlpnProtocol(proto);
            } else null;
            var context = Context{
                .enable_h2 = cfg.enable_h2,
                .custom_alpn = custom_alpn,
                .min_version = cfg.min_version,
                .tls12_cipher_list = cfg.tls12_cipher_list,
                .groups = cfg.groups,
                .unknown_sni = if (cfg.unknown_sni == .default_certificate and cfg.reject_unknown_sni) .reject else cfg.unknown_sni,
            };
            const ssl_ctx = try context.buildBaseSslCtx();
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

            context.ssl_ctx = ssl_ctx;
            context.ephemeral_leaf = leaf;
            return context;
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
            if (self.custom_alpn) |*alpn| {
                tls.ctx.setServerAlpnExact(ctx, alpn);
                for (&self.sni_entries) |*entry| {
                    if (entry.occupied) {
                        if (entry.ssl_ctx) |sni_ctx| tls.ctx.setServerAlpnExact(sni_ctx, alpn);
                    }
                }
            }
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
            const clean_host = try validateSniHost(hostname);

            const new_ctx = try self.buildBaseSslCtx();
            errdefer c.SSL_CTX_free(new_ctx);
            try pki.x509.loadPemFilesIntoSslCtx(io, new_ctx, cacert_pem_path, cert_pem_path, key_pem_path);
            if (cacert_pem_path != null) {
                c.SSL_CTX_set_verify(new_ctx, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
            }

            return self.installSniSlot(clean_host, new_ctx, null);
        }

        /// Registers or replaces a per-hostname SNI certificate from in-memory PEM:
        /// a server leaf followed by any issuers, and its unencrypted private key.
        /// The leaf must be current, chain to each issuer given, match the key and
        /// cover `hostname`. On any error the table and generation are unchanged.
        pub fn setSniPem(
            self: *Context,
            hostname: []const u8,
            chain_pem: []const u8,
            key_pem: []const u8,
            now_epoch: i64,
        ) !u64 {
            if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
            const clean_host = try validateSniHost(hostname);
            var identity = try pki.x509.initServerIdentity(chain_pem, key_pem, now_epoch);
            defer identity.deinit();
            if (!try pki.x509.serverIdentityCoversHost(identity.ctx, clean_host)) return error.CertHostMismatch;
            if (self.findSniEntry(clean_host) == null and self.sniHostCount() == sni_hosts_max) return error.SniTableFull;

            const new_ctx = try self.buildBaseSslCtx();
            errdefer c.SSL_CTX_free(new_ctx);
            try pki.x509.copyServerCredentials(identity.ctx, new_ctx);
            // Inherit client-certificate authentication from the current default context first
            // so rotated client CAs take effect immediately; fall back to an existing per-host
            // slot only when the default context does not enforce client auth.
            var inherited = false;
            if (self.ssl_ctx) |default_ctx| {
                inherited = try pki.x509.inheritClientAuth(default_ctx, new_ctx);
            }
            if (!inherited) {
                if (self.findSniEntry(clean_host)) |entry| {
                    if (entry.ssl_ctx) |existing_ctx| {
                        _ = try pki.x509.inheritClientAuth(existing_ctx, new_ctx);
                    }
                }
            }
            return self.installSniSlot(clean_host, new_ctx, null);
        }

        /// True when `hostname` has its own entry; wildcard entries are matched by their literal name.
        pub fn hasSniHost(self: *const Context, hostname: []const u8) bool {
            const clean_host = validateSniHost(hostname) catch return false;
            return self.findSniEntry(clean_host) != null;
        }

        pub fn sniHostCount(self: *const Context) usize {
            var count: usize = 0;
            for (&self.sni_entries) |*entry| count += @intFromBool(entry.occupied);
            return count;
        }

        /// Measures the actual installed public TLS identity of this context on
        /// the cold admin path, returning a deterministic domain-separated SHA-256
        /// digest covering:
        /// - `unknown_sni` policy tag
        /// - Default `SSL_CTX` public identity (`tls.identity.serverCtxDigest`)
        /// - Canonical sorted (ASCII-lowercase, trailing-dot-stripped) SNI host
        ///   mappings and each entry's `SSL_CTX` public identity
        ///
        /// Never reads private keys or session secrets, adds zero hot-path cost,
        /// and fails closed with `error.IdentityUnavailable` whenever any relevant
        /// context, host mapping, or client-auth/trust policy cannot be measured.
        pub fn measurePublicIdentity(self: *const Context) tls.identity.Error![32]u8 {
            if (comptime !build_options.enable_tls) return error.IdentityUnavailable;
            const default_ctx = self.ssl_ctx orelse return error.IdentityUnavailable;
            const default_digest = try tls.identity.serverCtxDigest(default_ctx);

            var indices: [sni_hosts_max]u16 = undefined;
            var count: usize = 0;
            for (&self.sni_entries, 0..) |*entry, idx| {
                if (!entry.occupied) continue;
                if (entry.host_len == 0 or entry.host_len > sni_name_bytes_max) return error.IdentityUnavailable;
                _ = validateSniHost(entry.hostSlice()) catch return error.IdentityUnavailable;
                if (entry.ssl_ctx == null) return error.IdentityUnavailable;
                indices[count] = @intCast(idx);
                count += 1;
            }

            const SortCtx = struct {
                entries: *const [sni_hosts_max]SniEntry,

                fn lessThan(ctx: @This(), a: u16, b: u16) bool {
                    return canonicalSniHostOrder(ctx.entries[a].hostSlice(), ctx.entries[b].hostSlice()) == .lt;
                }
            };
            std.mem.sort(u16, indices[0..count], SortCtx{ .entries = &self.sni_entries }, SortCtx.lessThan);
            if (count > 1) {
                for (1..count) |i| {
                    const prev = self.sni_entries[indices[i - 1]].hostSlice();
                    const curr = self.sni_entries[indices[i]].hostSlice();
                    if (canonicalSniHostOrder(prev, curr) != .lt) return error.IdentityUnavailable;
                }
            }

            var hasher = std.crypto.hash.sha2.Sha256.init(.{});
            hasher.update(public_identity_domain);

            const unknown_sni_tag: u8 = switch (self.unknown_sni) {
                .default_certificate => 0,
                .reject_uncovered => 1,
                .reject => 2,
            };
            hasher.update("unknown_sni\x00");
            hasher.update(&.{unknown_sni_tag});

            hasher.update("default_ctx\x00");
            hasher.update(&default_digest);

            hasher.update("sni_hosts\x00");
            updateHashU32(&hasher, @intCast(count));
            var host_lower: [sni_name_bytes_max]u8 = undefined;
            for (indices[0..count]) |idx| {
                const entry = &self.sni_entries[idx];
                const clean_host = validateSniHost(entry.hostSlice()) catch return error.IdentityUnavailable;
                for (clean_host, 0..) |ch, j| host_lower[j] = std.ascii.toLower(ch);
                const entry_ctx = entry.ssl_ctx orelse return error.IdentityUnavailable;
                const entry_digest = try tls.identity.serverCtxDigest(entry_ctx);
                updateHashU32(&hasher, @intCast(clean_host.len));
                hasher.update(host_lower[0..clean_host.len]);
                hasher.update(&entry_digest);
            }

            return hasher.finalResult();
        }

        fn findSniEntry(self: *const Context, clean_host: []const u8) ?*const SniEntry {
            for (&self.sni_entries) |*entry| {
                if (entry.occupied and std.ascii.eqlIgnoreCase(entry.hostSlice(), clean_host)) return entry;
            }
            return null;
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
            const clean_host = try validateSniHost(hostname);

            const new_ctx = try self.buildBaseSslCtx();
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
            if (self.custom_alpn) |*alpn| {
                tls.ctx.setServerAlpnExact(new_ctx, alpn);
            }
            slot.ssl_ctx = new_ctx;
            slot.ephemeral_leaf = new_leaf;
            slot.occupied = true;
            return self.cert_generation;
        }

        /// Removes a per-hostname SNI entry.
        pub fn removeSniHost(self: *Context, hostname: []const u8) bool {
            if (comptime !build_options.enable_tls) return false;
            const clean_host = validateSniHost(hostname) catch return false;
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
            const new_ctx = try self.buildBaseSslCtx();
            errdefer c.SSL_CTX_free(new_ctx);
            try pki.x509.loadPemFilesIntoSslCtx(io, new_ctx, cacert_pem_path, cert_pem_path, key_pem_path);
            if (cacert_pem_path != null) {
                c.SSL_CTX_set_verify(new_ctx, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
            }

            return try self.installDefaultContext(new_ctx);
        }

        pub fn reloadServerCredentials(self: *Context, source: *anyopaque) !u64 {
            if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
            const new_ctx = try self.buildBaseSslCtx();
            errdefer c.SSL_CTX_free(new_ctx);
            try pki.x509.copyServerCredentials(source, new_ctx);
            return try self.installDefaultContext(new_ctx);
        }

        /// Default server-only identity. No SNI trust changes are needed, so
        /// after preparation publication can no longer fail.
        pub const PreparedServer = struct {
            ctx: *c.SSL_CTX,

            pub fn discard(self: PreparedServer) void {
                c.SSL_CTX_free(self.ctx);
            }

            pub fn install(self: PreparedServer, owner: *Context) u64 {
                return owner.replaceDefault(self.ctx);
            }
        };

        pub fn prepareServerIdentity(self: *Context, source: *const pki.x509.ServerIdentity) !PreparedServer {
            if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
            const active = self.ssl_ctx orelse return error.SslCtxNotInitialized;
            const next = try self.buildBaseSslCtx();
            errdefer c.SSL_CTX_free(next);
            const mode = c.SSL_CTX_get_verify_mode(next);
            if (c.SSL_CTX_get_verify_mode(active) != mode or
                c.SSL_CTX_get_verify_mode(@ptrCast(@alignCast(source.ctx))) != mode)
                return error.ClientAuthEnabled;
            try pki.x509.copyServerCredentials(source.ctx, next);
            return .{ .ctx = next };
        }

        fn installDefaultContext(self: *Context, new_ctx: *c.SSL_CTX) !u64 {
            // Propagate rotated default client-auth trust and verify mode to all occupied SNI entries
            // before swapping the default context so retired client CAs are never left active.
            for (&self.sni_entries) |*entry| {
                if (entry.occupied) {
                    if (entry.ssl_ctx) |entry_ctx| {
                        _ = try pki.x509.inheritClientAuth(new_ctx, entry_ctx);
                    }
                }
            }
            return self.replaceDefault(new_ctx);
        }

        fn replaceDefault(self: *Context, new_ctx: *c.SSL_CTX) u64 {
            if (self.ssl_ctx) |old_ctx| c.SSL_CTX_free(old_ctx);
            if (self.ephemeral_leaf) |*old_leaf| {
                old_leaf.deinit();
                self.ephemeral_leaf = null;
            }
            self.cert_generation += 1;
            var default_sid: [32]u8 = undefined;
            computeSessionIdCtx("__default__", self.cert_generation, &default_sid);
            _ = c.SSL_CTX_set_session_id_context(new_ctx, &default_sid, default_sid.len);
            if (self.custom_alpn) |*alpn| {
                tls.ctx.setServerAlpnExact(new_ctx, alpn);
            }
            self.ssl_ctx = new_ctx;
            return self.cert_generation;
        }

        /// Zero-downtime ephemeral leaf rotation.
        pub fn rotateEphemeralLeaf(self: *Context, cn: [:0]const u8, san: [:0]const u8, serial: c_long) !u64 {
            if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
            const new_ctx = try self.buildBaseSslCtx();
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
            if (self.custom_alpn) |*alpn| {
                tls.ctx.setServerAlpnExact(new_ctx, alpn);
            }
            self.ssl_ctx = new_ctx;
            self.ephemeral_leaf = new_leaf;
            return self.cert_generation;
        }
    };

    pub const ConnState = struct {
        pipe: tls.bio_pipe.BioPipe = .{ .role = .server, .state = .failed },
        required_alpn: ?*const tls.ctx.AlpnWire = null,

        fn verifyServerAlpn(required_alpn: ?*const tls.ctx.AlpnWire, ssl_raw: *anyopaque) !void {
            const alpn = required_alpn orelse return;
            if (!std.mem.eql(u8, tls.ctx.selectedAlpn(ssl_raw), alpn.protocol())) {
                return error.AlpnMismatch;
            }
        }

        pub fn init(ctx: *Context) !ConnState {
            if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
            ctx.bindSniCallback();
            const ssl_ctx = ctx.ssl_ctx orelse return error.SslCtxNotInitialized;
            const pipe = try tls.bio_pipe.BioPipe.init(.server, @ptrCast(ssl_ctx));
            return .{
                .pipe = pipe,
                .required_alpn = if (ctx.custom_alpn) |*alpn| alpn else null,
            };
        }

        pub fn deinit(self: *ConnState) void {
            self.pipe.deinit();
        }

        pub fn availableFeedBytes(self: *const ConnState) usize {
            if (comptime !build_options.enable_tls) return 0;
            return self.pipe.netWriteGuarantee();
        }

        pub fn feedRaw(self: *ConnState, raw: []const u8) usize {
            if (comptime !build_options.enable_tls) return 0;
            return self.pipe.feedCiphertext(raw) catch 0;
        }

        pub fn stepHandshake(self: *ConnState) stream_pump.HandshakeResult {
            if (comptime !build_options.enable_tls) return .err;
            const step = self.pipe.stepHandshake(self.required_alpn, verifyServerAlpn) catch return .err;
            return switch (step) {
                .established => .ready,
                .want_read, .want_write => .want_io,
            };
        }

        pub fn selectedAlpn(self: *const ConnState) []const u8 {
            if (comptime !build_options.enable_tls) return "";
            const ssl_raw = self.pipe.sslPtr() orelse return "";
            return tls.ctx.selectedAlpn(ssl_raw);
        }

        pub fn negotiatedGroupId(self: *const ConnState) ?u16 {
            if (comptime !build_options.enable_tls) return null;
            if (self.pipe.state != .established) return null;
            const id = tls.ctx.negotiatedGroupId(self.pipe.sslPtr() orelse return null);
            return if (id == 0) null else id;
        }

        /// True when the negotiated protocol predates TLS 1.3 half-close, so a
        /// received close_notify must be answered at once (RFC 5246 §7.2.1).
        pub fn mustAnswerCloseNotify(self: *const ConnState) bool {
            if (comptime !build_options.enable_tls) return false;
            if (self.pipe.state != .established) return false;
            const ssl: *const c.SSL = @ptrCast(@alignCast(self.pipe.sslPtr() orelse return false));
            return c.SSL_version(ssl) < c.TLS1_3_VERSION;
        }

        /// Extracts verified mTLS client certificate identity (`PeerCert`) into caller-owned
        /// `cn_buf` and `san_buf` after a successful handshake. Fails closed (`null`) if no
        /// verified peer certificate was presented or if CN/SAN exceeds the caller's buffers.
        pub fn extractPeerCert(self: *const ConnState, cn_buf: []u8, san_buf: []u8) ?tls.PeerCert {
            if (comptime !build_options.enable_tls) return null;
            const ssl_raw = self.pipe.sslPtr() orelse return null;
            const ssl: *c.SSL = @ptrCast(@alignCast(ssl_raw));
            return extractPeerCertFromSsl(ssl, cn_buf, san_buf);
        }

        /// Extracts the verified client certificate after a successful
        /// handshake; see `extractVerifiedPeerFromSsl`.
        pub fn extractVerifiedPeer(self: *const ConnState, cn_buf: []u8, san_buf: []u8) ?VerifiedPeer {
            if (comptime !build_options.enable_tls) return null;
            const ssl_raw = self.pipe.sslPtr() orelse return null;
            const ssl: *c.SSL = @ptrCast(@alignCast(ssl_raw));
            return extractVerifiedPeerFromSsl(ssl, cn_buf, san_buf);
        }

        pub fn readPlain(self: *ConnState, out: []u8) stream_pump.ReadResult {
            if (comptime !build_options.enable_tls) return .err;
            if (self.pipe.sslPtr() == null) return .err;
            return switch (self.pipe.readPlain(out)) {
                .bytes => |n| .{ .bytes = n },
                .want_read, .want_write => .want_io,
                .eof, .failed => .eof,
            };
        }

        pub fn writePlain(self: *ConnState, plain: []const u8) void {
            if (comptime !build_options.enable_tls) return;
            var off: usize = 0;
            var iters: u32 = 0;
            while (off < plain.len and iters < 64) : (iters += 1) {
                switch (self.pipe.writePlain(plain[off..])) {
                    .wrote => |n| {
                        if (n == 0) break;
                        off += n;
                    },
                    .want_read, .want_write, .failed => break,
                }
            }
        }

        /// Reserve one complete TLS record before calling SSL_write. Once called,
        /// WANT_* would require replaying the identical buffer. The pump cannot
        /// retain the caller's scratch, so any ambiguous result is terminal.
        pub fn tryWriteRecord(self: *ConnState, plain: []const u8) error{TlsWriteFailed}!bool {
            if (comptime !build_options.enable_tls) return error.TlsWriteFailed;
            if (plain.len > 16 * 1024 or self.pipe.sslPtr() == null) return error.TlsWriteFailed;
            if (self.pipe.pendingCiphertext() + plain.len + 256 > bio_buf_bytes) return false;
            switch (self.pipe.writePlain(plain)) {
                .wrote => |n| if (n == plain.len) return true,
                .want_read, .want_write, .failed => {},
            }
            return error.TlsWriteFailed;
        }

        pub fn writePlainPartial(self: *ConnState, plain: []const u8) error{TlsWriteFailed}!usize {
            if (comptime !build_options.enable_tls) return 0;
            if (plain.len == 0) return 0;
            if (self.pipe.sslPtr() == null) return error.TlsWriteFailed;
            const pending = self.pipe.pendingCiphertext();
            const max_chunk = @min(plain.len, 4096);
            if (pending + max_chunk + 256 > bio_buf_bytes) return 0;
            return switch (self.pipe.writePlain(plain[0..max_chunk])) {
                .wrote => |n| n,
                .want_read, .want_write => 0,
                .failed => error.TlsWriteFailed,
            };
        }

        pub fn shutdown(self: *ConnState) void {
            if (comptime !build_options.enable_tls) return;
            self.pipe.shutdownBestEffort();
        }

        /// Answers a verified peer close_notify; see `BioPipe.shutdownChecked`.
        /// On `.want_write`, drain raw bytes and call again.
        pub fn shutdownChecked(self: *ConnState) tls.bio_pipe.ShutdownResult {
            if (comptime !build_options.enable_tls) return .failed;
            return self.pipe.shutdownChecked();
        }

        pub fn drainRaw(self: *ConnState, out: []u8) usize {
            if (comptime !build_options.enable_tls) return 0;
            return self.pipe.drainCiphertext(out);
        }

        pub fn pendingRawBytes(self: *const ConnState) usize {
            if (comptime !build_options.enable_tls) return 0;
            return self.pipe.pendingCiphertext();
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

test "preparing a server identity requires an initialized default context" {
    if (!build_options.enable_tls) return error.SkipZigTest;
    var owner = Tls13BioFilter.Context{};
    const unused: pki.x509.ServerIdentity = undefined;
    try std.testing.expectError(error.SslCtxNotInitialized, owner.prepareServerIdentity(&unused));
}

test "Tls13BioFilter selects per-name SNI cert, propagates per-SNI mTLS verify mode, rejects unknown SNI, and supports configurable TLS 1.2" {
    if (comptime !build_options.enable_tls) return;
    const io = std.testing.io;

    var ctx = try Tls13BioFilter.Context.init(io, .{
        .min_version = .tls1_2,
        .unknown_sni = .reject,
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
    const mtls_sni_ctx = try (Tls13BioFilter.Context{ .enable_h2 = false }).buildBaseSslCtx();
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

const NameFixture = if (build_options.enable_tls) struct {
    leaf: pki.x509.KeyCertPair,

    /// A self-signed leaf with CN "agent-7" and one URI SAN; the reads below
    /// never check its signature, so the names can be changed after signing.
    fn init() !@This() {
        return .{ .leaf = try pki.x509.issueLeaf(null, "agent-7", "URI:spiffe://cluster.local/agent-7", .client_auth, 200, 3600) };
    }

    fn deinit(self: *@This()) void {
        self.leaf.deinit();
    }

    fn cert(self: *const @This()) *c.X509 {
        return @ptrCast(self.leaf.cert);
    }

    fn removeCommonName(self: *@This()) !void {
        const subject = c.X509_get_subject_name(self.cert()) orelse return error.TestUnexpectedResult;
        const index = c.X509_NAME_get_index_by_NID(subject, c.NID_commonName, -1);
        if (index < 0) return error.TestUnexpectedResult;
        c.X509_NAME_ENTRY_free(c.X509_NAME_delete_entry(subject, index));
    }

    /// Replaces the CN with `bytes` stored verbatim as ASN.1 string `asn1_type`.
    fn setCommonName(self: *@This(), asn1_type: c_int, bytes: []const u8) !void {
        try self.removeCommonName();
        const subject = c.X509_get_subject_name(self.cert()) orelse return error.TestUnexpectedResult;
        if (c.X509_NAME_add_entry_by_NID(subject, c.NID_commonName, asn1_type, bytes.ptr, @intCast(bytes.len), -1, 0) != 1) return error.TestUnexpectedResult;
    }

    fn removeSan(self: *@This()) !void {
        const index = c.X509_get_ext_by_NID(self.cert(), c.NID_subject_alt_name, -1);
        if (index < 0) return error.TestUnexpectedResult;
        c.X509_EXTENSION_free(c.X509_delete_ext(self.cert(), index));
    }

    /// Appends a subjectAltName extension whose value is `der`, decoded or not.
    fn addRawSan(self: *@This(), der: []const u8) !void {
        const value = c.ASN1_OCTET_STRING_new() orelse return error.OutOfMemory;
        defer c.ASN1_OCTET_STRING_free(value);
        if (c.ASN1_OCTET_STRING_set(value, der.ptr, @intCast(der.len)) != 1) return error.OutOfMemory;
        const ext = c.X509_EXTENSION_create_by_NID(null, c.NID_subject_alt_name, 0, value) orelse return error.OutOfMemory;
        defer c.X509_EXTENSION_free(ext);
        if (c.X509_add_ext(self.cert(), ext, -1) != 1) return error.OutOfMemory;
    }

    fn read(self: *const @This(), cn_buf: []u8, san_buf: []u8) ?VerifiedPeer {
        return verifiedPeerFromCert(self.cert(), cn_buf, san_buf);
    }
} else void;

fn expectNames(peer: ?VerifiedPeer, cn: []const u8, san: []const u8) !void {
    const got = peer orelse return error.TestUnexpectedResult;
    try std.testing.expect(got.names_complete);
    const app = got.forApplication() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings(cn, app.subject_cn);
    try std.testing.expectEqualStrings(san, app.san_uri);
    try std.testing.expectEqual(@as(u64, 200), app.serial);
}

test "verified peer names: absent and empty names read as empty, unreadable names refuse the peer, long names keep the identity" {
    if (comptime !build_options.enable_tls) return;
    var cn_buf: [64]u8 = undefined;
    var san_buf: [64]u8 = undefined;
    const uri = "spiffe://cluster.local/agent-7";

    {
        var f = try NameFixture.init();
        defer f.deinit();
        try expectNames(f.read(&cn_buf, &san_buf), "agent-7", uri);
        // Bounds: the CN copy needs one byte for its NUL, the URI none.
        try expectNames(f.read(cn_buf[0 .. "agent-7".len + 1], san_buf[0..uri.len]), "agent-7", uri);
        for ([_]struct { cn: usize, san: usize }{
            .{ .cn = "agent-7".len, .san = uri.len },
            .{ .cn = "agent-7".len + 1, .san = uri.len - 1 },
            .{ .cn = 0, .san = 0 },
        }) |lens| {
            const long = f.read(cn_buf[0..lens.cn], san_buf[0..lens.san]) orelse return error.TestUnexpectedResult;
            try std.testing.expect(!long.names_complete);
            try std.testing.expect(long.forApplication() == null);
            try std.testing.expectEqualStrings("", long.cert.subject_cn);
            try std.testing.expectEqualStrings("", long.cert.san_uri);
            try std.testing.expectEqual(@as(u64, 200), long.cert.serial);
            try std.testing.expectEqualSlices(u8, &.{200}, long.cert.serial_bytes[0..long.cert.serial_len]);
        }
    }
    {
        // No CN and no SAN extension: a complete, nameless identity, even
        // with no buffer space at all.
        var f = try NameFixture.init();
        defer f.deinit();
        try f.removeCommonName();
        try f.removeSan();
        try std.testing.expectEqual(NameRead{ .text = 0 }, readCommonName(f.cert(), cn_buf[0..0]));
        try std.testing.expectEqual(NameRead{ .text = 0 }, readUriSan(f.cert(), san_buf[0..0]));
        try expectNames(f.read(cn_buf[0..0], san_buf[0..0]), "", "");
    }
    {
        // A present but empty CN; a SAN with only a DNS name.
        var f = try NameFixture.init();
        defer f.deinit();
        try f.setCommonName(c.V_ASN1_UTF8STRING, "");
        try f.removeSan();
        try f.addRawSan("\x30\x0b\x82\x09localhost");
        try expectNames(f.read(cn_buf[0..0], san_buf[0..0]), "", "");
    }
    {
        // An empty URI SAN is skipped for the next one.
        var f = try NameFixture.init();
        defer f.deinit();
        try f.removeSan();
        try f.addRawSan("\x30\x0e\x86\x00\x86\x0aspiffe://a");
        try expectNames(f.read(&cn_buf, &san_buf), "agent-7", "spiffe://a");
    }
    // CNs that are present and survive DER decoding but have no NUL-free
    // UTF-8 form: an embedded NUL, bytes that are not UTF-8, and a BMPString
    // holding a surrogate.
    for ([_]struct { asn1_type: c_int, bytes: []const u8 }{
        .{ .asn1_type = c.V_ASN1_UTF8STRING, .bytes = "agent\x007" },
        .{ .asn1_type = c.V_ASN1_UTF8STRING, .bytes = "agent\xff" },
        .{ .asn1_type = c.V_ASN1_BMPSTRING, .bytes = "\x00a\xd8\x00" },
    }) |bad| {
        var f = try NameFixture.init();
        defer f.deinit();
        try f.setCommonName(bad.asn1_type, bad.bytes);
        try std.testing.expectEqual(NameRead.unreadable, readCommonName(f.cert(), &cn_buf));
        try std.testing.expectEqual(NameRead.unreadable, readCommonName(f.cert(), cn_buf[0..0]));
        try std.testing.expect(f.read(&cn_buf, &san_buf) == null);
        try std.testing.expect(f.read(cn_buf[0..0], san_buf[0..0]) == null);
    }
    // Reject invalid DER, control or non-ASCII bytes in the selected URI,
    // and repeated extensions even when the caller has no space for the name.
    for ([_]?[]const u8{
        "\x30\x05\x86\x0aspi",
        "\x30\x05\x86\x03a\x00b",
        "\x30\x05\x86\x03a\x7fb",
        "\x30\x05\x86\x03a\x80b",
        null,
    }) |der| {
        var f = try NameFixture.init();
        defer f.deinit();
        if (der) |bytes| {
            try f.removeSan();
            try f.addRawSan(bytes);
        } else {
            const index = c.X509_get_ext_by_NID(f.cert(), c.NID_subject_alt_name, -1);
            if (c.X509_add_ext(f.cert(), c.X509_get_ext(f.cert(), index), -1) != 1) return error.OutOfMemory;
        }
        try std.testing.expectEqual(NameRead.unreadable, readUriSan(f.cert(), &san_buf));
        try std.testing.expectEqual(NameRead.unreadable, readUriSan(f.cert(), san_buf[0..0]));
        try std.testing.expect(f.read(&cn_buf, &san_buf) == null);
        try std.testing.expect(f.read(cn_buf[0..0], san_buf[0..0]) == null);
    }
}

test "Tls13BioFilter enforces server PQ preference, classical fallback, and rejects unpinned groups" {
    if (comptime !build_options.enable_tls) return;
    const io = std.testing.io;

    var ctx = try Tls13BioFilter.Context.init(io, .{ .enable_h2 = false });
    defer ctx.deinit();

    for ([_]struct { groups: [:0]const u8, expect_ok: bool, expect_hybrid: bool }{
        .{ .groups = tls.ctx.default_pq_groups, .expect_ok = true, .expect_hybrid = true },
        // Client lists classical X25519 first: server preference must still select X25519MLKEM768.
        .{ .groups = "X25519:X25519MLKEM768", .expect_ok = true, .expect_hybrid = true },
        .{ .groups = "X25519:P-256", .expect_ok = true, .expect_hybrid = false },
        // Client offers only an unpinned group (P-384): handshake must fail.
        .{ .groups = "P-384", .expect_ok = false, .expect_hybrid = false },
    }) |tc| {
        var srv = try Tls13BioFilter.ConnState.init(&ctx);
        defer srv.deinit();

        const cli_ctx_raw = try tls.ctx.createClientCtx(.{
            .verify_peer = false,
            .insecure_skip_verify = true,
            .groups = tc.groups,
        });
        defer tls.ctx.freeCtx(cli_ctx_raw);
        const cli_ctx: *c.SSL_CTX = @ptrCast(@alignCast(cli_ctx_raw));
        const cli_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(cli_ssl);

        var cli_int: ?*c.BIO = null;
        var cli_net: ?*c.BIO = null;
        try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&cli_int, 16384, &cli_net, 16384));
        defer _ = c.BIO_free(cli_net);
        c.SSL_set_bio(cli_ssl, cli_int, cli_int);
        c.SSL_set_connect_state(cli_ssl);

        var buf: [16384]u8 = undefined;
        var cli_done = false;
        var srv_done = false;
        for (0..64) |_| {
            if (!cli_done) {
                if (c.SSL_do_handshake(cli_ssl) == 1) cli_done = true;
            }
            const c2s = c.BIO_read(cli_net, &buf, buf.len);
            if (c2s > 0) _ = srv.feedRaw(buf[0..@intCast(c2s)]);
            if (!srv_done and srv.stepHandshake() == .ready) srv_done = true;
            const s2c = srv.drainRaw(&buf);
            if (s2c > 0) _ = c.BIO_write(cli_net, &buf, @intCast(s2c));
            if (cli_done and srv_done) break;
        }
        if (tc.expect_ok) {
            try std.testing.expect(cli_done and srv_done);
            const gid = tls.ctx.negotiatedGroupId(cli_ssl);
            try std.testing.expect(gid != 0);
            try std.testing.expectEqual(gid, srv.negotiatedGroupId().?);
            try std.testing.expectEqual(tc.expect_hybrid, tls.ctx.isHybridPqGroup(gid));
        } else {
            try std.testing.expect(!(cli_done and srv_done));
        }
    }
}

test "Tls13BioFilter validates h2 custom ALPN against enable_h2 and enforces ALPN on runtime SNI contexts" {
    if (comptime !build_options.enable_tls) return;
    const io = std.testing.io;

    // HTTP/1.1-only filter must reject "h2" custom ALPN.
    try std.testing.expectError(
        error.UnsupportedAlpnProtocol,
        Tls13BioFilter.Context.init(io, .{ .enable_h2 = false, .alpn_protocol = "h2" }),
    );

    if (comptime build_options.enable_h2) {
        var h2_ctx = try Tls13BioFilter.Context.init(io, .{ .enable_h2 = true, .alpn_protocol = "h2" });
        defer h2_ctx.deinit();
    } else {
        try std.testing.expectError(
            error.UnsupportedAlpnProtocol,
            Tls13BioFilter.Context.init(io, .{ .enable_h2 = true, .alpn_protocol = "h2" }),
        );
    }

    // Bind default context first, then add an SNI host at runtime; exact custom ALPN must still apply.
    var ctx = try Tls13BioFilter.Context.init(io, .{ .enable_h2 = false, .alpn_protocol = "proto/2" });
    defer ctx.deinit();
    ctx.bindSniCallback();
    _ = try ctx.setSniEphemeralLeaf("sni.example.test", "sni.example.test", "DNS:sni.example.test", 42);

    for ([_]struct { alpn: ?[]const u8, expect_ok: bool }{
        .{ .alpn = "proto/2", .expect_ok = true },
        .{ .alpn = "other/1", .expect_ok = false },
        .{ .alpn = null, .expect_ok = false },
    }) |tc| {
        var srv = try Tls13BioFilter.ConnState.init(&ctx);
        defer srv.deinit();

        const cli_ctx_raw = try tls.ctx.createClientCtx(.{ .verify_peer = false, .insecure_skip_verify = true });
        defer tls.ctx.freeCtx(cli_ctx_raw);
        const cli_ctx: *c.SSL_CTX = @ptrCast(@alignCast(cli_ctx_raw));
        const cli_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(cli_ssl);

        try tls.ctx.bindPeerIdentity(cli_ssl, "sni.example.test", false);
        if (tc.alpn) |proto| try tls.ctx.setClientAlpn(cli_ssl, proto);

        var cli_int: ?*c.BIO = null;
        var cli_net: ?*c.BIO = null;
        try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&cli_int, 16384, &cli_net, 16384));
        defer _ = c.BIO_free(cli_net);
        c.SSL_set_bio(cli_ssl, cli_int, cli_int);
        c.SSL_set_connect_state(cli_ssl);

        var buf: [16384]u8 = undefined;
        var cli_done = false;
        var srv_done = false;
        var srv_err = false;
        var alert_bytes: usize = 0;
        for (0..64) |_| {
            if (!cli_done) {
                if (c.SSL_do_handshake(cli_ssl) == 1) cli_done = true;
            }
            const c2s = c.BIO_read(cli_net, &buf, buf.len);
            if (c2s > 0) _ = srv.feedRaw(buf[0..@intCast(c2s)]);
            if (!srv_done and !srv_err) {
                switch (srv.stepHandshake()) {
                    .ready => srv_done = true,
                    .want_io => {},
                    .err => srv_err = true,
                }
            }
            const s2c = srv.drainRaw(&buf);
            if (s2c > 0) {
                if (srv_err) alert_bytes += s2c;
                _ = c.BIO_write(cli_net, &buf, @intCast(s2c));
            }
            if ((cli_done and srv_done) or (srv_err and s2c == 0)) break;
        }
        if (tc.expect_ok) {
            try std.testing.expect(cli_done and srv_done and !srv_err);
            try std.testing.expectEqualStrings("proto/2", srv.selectedAlpn());
        } else {
            try std.testing.expect(srv_err and !srv_done and !cli_done);
            try std.testing.expect(alert_bytes > 0);
        }
    }
}

/// Completes a client handshake naming `sni` and returns the served leaf's
/// serial, or null when the server refused the handshake.
fn handshakeServedSerial(ctx: *Tls13BioFilter.Context, sni: ?[:0]const u8) !?u64 {
    var srv = try Tls13BioFilter.ConnState.init(ctx);
    defer srv.deinit();
    const cli_ctx_raw = try tls.ctx.createClientCtx(.{ .verify_peer = false, .insecure_skip_verify = true });
    defer tls.ctx.freeCtx(cli_ctx_raw);
    const cli_ssl = c.SSL_new(@ptrCast(@alignCast(cli_ctx_raw))) orelse return error.SslInitFailed;
    defer c.SSL_free(cli_ssl);
    if (sni) |name| _ = c.SSL_set_tlsext_host_name(cli_ssl, name.ptr);
    var cli_int: ?*c.BIO = null;
    var cli_net: ?*c.BIO = null;
    if (c.BIO_new_bio_pair(&cli_int, 16384, &cli_net, 16384) != 1) return error.BioInitFailed;
    defer _ = c.BIO_free(cli_net);
    c.SSL_set_bio(cli_ssl, cli_int, cli_int);
    c.SSL_set_connect_state(cli_ssl);
    if (!runMemoryBioHandshake(&srv, cli_ssl, cli_net.?)) return null;
    const peer = c.SSL_get_peer_certificate(cli_ssl) orelse return error.MissingPeerCert;
    defer c.X509_free(peer);
    return try pki.x509.extractCertSerial(peer);
}

const PemFixture = if (build_options.enable_tls) struct {
    cert_buf: [4096]u8 = undefined,
    key_buf: [4096]u8 = undefined,
    cert: []const u8 = "",
    key: []const u8 = "",

    fn issue(self: *@This(), cn: [*:0]const u8, san: [*:0]const u8, serial: c_long) !void {
        var leaf = try pki.x509.issueLeaf(null, cn, san, .server_auth, serial, 3600);
        defer leaf.deinit();
        self.cert = try pki.x509.exportCertPem(leaf.cert, &self.cert_buf);
        self.key = try pki.x509.exportKeyPem(leaf.pkey, &self.key_buf);
    }

    fn wipe(self: *@This()) void {
        std.crypto.secureZero(u8, &self.key_buf);
    }
} else struct {};

test "validateSniHost accepts DNS names and one leading wildcard label only" {
    for ([_][]const u8{ "a", "example.com", "Example.COM.", "*.example.com", "x-1.y2.z", "*.a" }) |good| {
        _ = try validateSniHost(good);
    }
    try std.testing.expectEqualStrings("example.com", try validateSniHost("example.com."));
    const label_max: [sni_label_bytes_max]u8 = @splat('a');
    _ = try validateSniHost(&label_max);
    var name_max: [sni_name_bytes_max]u8 = @splat('a');
    for (1..4) |i| name_max[i * 64 - 1] = '.';
    _ = try validateSniHost(&name_max);
    const label_over: [sni_label_bytes_max + 1]u8 = @splat('a');
    const name_over: [sni_name_bytes_max + 1]u8 = @splat('a');
    for ([_][]const u8{ "", ".", "*", "*.", "a..b", ".a", "a.*.b", "*a.b", "**.b", "-a.b", "a-.b", "a_b", "a b", "a/b", "a%2Eb", "a\x00b", &label_over, &name_over }) |bad| {
        try std.testing.expectError(error.InvalidHost, validateSniHost(bad));
    }
}

test "setSniPem adds, replaces and removes per-name certificates and leaves state unchanged on invalid input" {
    if (comptime !build_options.enable_tls) return;
    const io = std.testing.io;
    const now = std.Io.Clock.real.now(io).toSeconds();
    var ctx = try Tls13BioFilter.Context.init(io, .{ .enable_h2 = false, .unknown_sni = .reject_uncovered });
    defer ctx.deinit();

    var first: PemFixture = .{};
    defer first.wipe();
    try first.issue("one.test", "DNS:one.test", 301);
    var second: PemFixture = .{};
    defer second.wipe();
    try second.issue("one.test", "DNS:one.test", 302);
    var wild: PemFixture = .{};
    defer wild.wipe();
    try wild.issue("wild.test", "DNS:*.wild.test", 303);
    var other: PemFixture = .{};
    defer other.wipe();
    try other.issue("other.test", "DNS:other.test", 304);

    // The ephemeral default certificate covers localhost only.
    try std.testing.expectEqual(@as(?u64, 1), try handshakeServedSerial(&ctx, null));
    try std.testing.expectEqual(@as(?u64, 1), try handshakeServedSerial(&ctx, "localhost"));
    try std.testing.expectEqual(@as(?u64, null), try handshakeServedSerial(&ctx, "one.test"));

    const added = try ctx.setSniPem("one.test", first.cert, first.key, now);
    try std.testing.expect(ctx.hasSniHost("ONE.test."));
    try std.testing.expectEqual(@as(?u64, 301), try handshakeServedSerial(&ctx, "one.test"));
    _ = try ctx.setSniPem("*.wild.test", wild.cert, wild.key, now);
    try std.testing.expectEqual(@as(?u64, 303), try handshakeServedSerial(&ctx, "app.wild.test"));
    try std.testing.expectEqual(@as(?u64, null), try handshakeServedSerial(&ctx, "wild.test"));
    try std.testing.expectEqual(@as(usize, 2), ctx.sniHostCount());

    // Every rejected input keeps the table, generation and served certificate.
    var bundle_buf: [8192]u8 = undefined;
    const truncated = first.cert[0 .. first.cert.len / 2];
    const failures = [_]struct { host: []const u8, chain: []const u8, key: []const u8, err: anyerror }{
        .{ .host = "one.test", .chain = "", .key = second.key, .err = error.CertLoadFailed },
        .{ .host = "one.test", .chain = truncated, .key = second.key, .err = error.CertLoadFailed },
        .{ .host = "one.test", .chain = second.key, .key = second.key, .err = error.CertLoadFailed },
        .{ .host = "one.test", .chain = second.cert, .key = "", .err = error.KeyLoadFailed },
        .{ .host = "one.test", .chain = second.cert, .key = second.cert, .err = error.KeyLoadFailed },
        .{ .host = "one.test", .chain = second.cert, .key = try std.fmt.bufPrint(&bundle_buf, "{s}{s}", .{ second.key, second.key }), .err = error.KeyLoadFailed },
        .{ .host = "one.test", .chain = second.cert, .key = first.key, .err = error.KeyCertMismatch },
        .{ .host = "one.test", .chain = other.cert, .key = other.key, .err = error.CertHostMismatch },
        .{ .host = "*.one.test", .chain = second.cert, .key = second.key, .err = error.CertHostMismatch },
        .{ .host = "one_test", .chain = second.cert, .key = second.key, .err = error.InvalidHost },
    };
    for (failures) |f| {
        try std.testing.expectError(f.err, ctx.setSniPem(f.host, f.chain, f.key, now));
        try std.testing.expectEqual(added + 1, ctx.cert_generation);
        try std.testing.expectEqual(@as(usize, 2), ctx.sniHostCount());
    }
    try std.testing.expectError(error.CertNotCurrentlyValid, ctx.setSniPem("one.test", second.cert, second.key, now + 7200));
    try std.testing.expectEqual(@as(?u64, 301), try handshakeServedSerial(&ctx, "one.test"));

    const replaced = try ctx.setSniPem("One.Test", second.cert, second.key, now);
    try std.testing.expect(replaced > added);
    try std.testing.expectEqual(@as(usize, 2), ctx.sniHostCount());
    try std.testing.expectEqual(@as(?u64, 302), try handshakeServedSerial(&ctx, "one.test"));

    try std.testing.expect(ctx.removeSniHost("one.test."));
    try std.testing.expect(!ctx.removeSniHost("one.test"));
    try std.testing.expect(!ctx.removeSniHost("not a host"));
    try std.testing.expect(!ctx.hasSniHost("one.test"));
    try std.testing.expectEqual(@as(?u64, null), try handshakeServedSerial(&ctx, "one.test"));
    try std.testing.expectEqual(@as(?u64, 303), try handshakeServedSerial(&ctx, "app.wild.test"));
}

test "unknown SNI policy decides between the default certificate and a fatal alert" {
    if (comptime !build_options.enable_tls) return;
    const io = std.testing.io;
    const cases = [_]struct { policy: UnknownSniPolicy, none: ?u64, covered: ?u64, unknown: ?u64 }{
        .{ .policy = .default_certificate, .none = 1, .covered = 1, .unknown = 1 },
        .{ .policy = .reject_uncovered, .none = 1, .covered = 1, .unknown = null },
        .{ .policy = .reject, .none = null, .covered = null, .unknown = null },
    };
    for (cases) |case| {
        var ctx = try Tls13BioFilter.Context.init(io, .{ .enable_h2 = false, .unknown_sni = case.policy });
        defer ctx.deinit();
        _ = try ctx.setSniEphemeralLeaf("known.test", "known.test", "DNS:known.test", 77);
        try std.testing.expectEqual(@as(?u64, 77), try handshakeServedSerial(&ctx, "known.test"));
        try std.testing.expectEqual(case.none, try handshakeServedSerial(&ctx, null));
        try std.testing.expectEqual(case.covered, try handshakeServedSerial(&ctx, "localhost"));
        try std.testing.expectEqual(case.unknown, try handshakeServedSerial(&ctx, "unknown.test"));
    }
}

test "the SNI table holds sni_hosts_max names, selects the last one, and refuses one more without change" {
    if (comptime !build_options.enable_tls) return;
    const io = std.testing.io;
    const now = std.Io.Clock.real.now(io).toSeconds();
    var ctx = try Tls13BioFilter.Context.init(io, .{ .enable_h2 = false, .unknown_sni = .reject });
    defer ctx.deinit();

    var name_buf: [32]u8 = undefined;
    for (0..sni_hosts_max - 1) |i| {
        const name = try std.fmt.bufPrint(&name_buf, "h{d}.fill.test", .{i});
        const empty_ctx = try (Tls13BioFilter.Context{ .enable_h2 = false }).buildBaseSslCtx();
        _ = try ctx.installSniSlot(name, empty_ctx, null);
    }
    var last: PemFixture = .{};
    defer last.wipe();
    try last.issue("last.test", "DNS:last.test", 512);
    _ = try ctx.setSniPem("last.test", last.cert, last.key, now);
    try std.testing.expectEqual(sni_hosts_max, ctx.sniHostCount());
    try std.testing.expect(ctx.hasSniHost("h256.fill.test"));
    try std.testing.expectEqual(@as(?u64, 512), try handshakeServedSerial(&ctx, "last.test"));

    var extra: PemFixture = .{};
    defer extra.wipe();
    try extra.issue("extra.test", "DNS:extra.test", 513);
    const generation = ctx.cert_generation;
    try std.testing.expectError(error.SniTableFull, ctx.setSniPem("extra.test", extra.cert, extra.key, now));
    try std.testing.expectError(error.SniTableFull, ctx.setSniEphemeralLeaf("extra.test", "extra.test", "DNS:extra.test", 514));
    try std.testing.expectEqual(generation, ctx.cert_generation);
    try std.testing.expect(!ctx.hasSniHost("extra.test"));
    try std.testing.expectEqual(@as(?u64, null), try handshakeServedSerial(&ctx, "extra.test"));

    // A full table still replaces an existing name, and a removal frees a slot.
    _ = try ctx.setSniPem("last.test", last.cert, last.key, now);
    try std.testing.expect(ctx.removeSniHost("h0.fill.test"));
    _ = try ctx.setSniPem("extra.test", extra.cert, extra.key, now);
    try std.testing.expectEqual(@as(?u64, 513), try handshakeServedSerial(&ctx, "extra.test"));
}

test "setSniPem preserves mTLS verification and sniSelectCallback rejects malformed wildcard SNI" {
    if (comptime !build_options.enable_tls) return;
    const io = std.testing.io;
    const now = std.Io.Clock.real.now(io).toSeconds();

    // 1. Legacy reject_unknown_sni = true maps to .reject, and malformed SNI names are rejected even when *.wild.test exists.
    {
        var ctx = try Tls13BioFilter.Context.init(io, .{ .enable_h2 = false, .reject_unknown_sni = true });
        defer ctx.deinit();
        var wild: PemFixture = .{};
        defer wild.wipe();
        try wild.issue("wild.test", "DNS:*.wild.test", 601);
        _ = try ctx.setSniPem("*.wild.test", wild.cert, wild.key, now);
        try std.testing.expectEqual(@as(?u64, 601), try handshakeServedSerial(&ctx, "ok.wild.test"));
        try std.testing.expectEqual(@as(?u64, null), try handshakeServedSerial(&ctx, "*.wild.test"));
        try std.testing.expectEqual(@as(?u64, null), try handshakeServedSerial(&ctx, "_.wild.test"));
        try std.testing.expectEqual(@as(?u64, null), try handshakeServedSerial(&ctx, "-bad.wild.test"));
        try std.testing.expectEqual(@as(?u64, null), try handshakeServedSerial(&ctx, "localhost"));
    }

    // 2. Installing a per-host certificate with setSniPem on an mTLS server preserves client-cert verification.
    {
        var harness = try pki.x509.LoopbackMtlsHarness.init(
            "localhost",
            "DNS:localhost",
            "sni-mtls-client",
            "URI:spiffe://cluster.local/sni-mtls-client",
        );
        defer harness.deinit();
        var ctx = try Tls13BioFilter.Context.init(io, .{ .enable_h2 = false, .unknown_sni = .reject_uncovered });
        defer ctx.deinit();
        try harness.configureServerSslCtx(ctx.ssl_ctx.?, true);

        var host_leaf = try pki.x509.issueLeaf(&harness.inter_ca, "tenant.test", "DNS:tenant.test", .server_auth, 602, 3600);
        defer host_leaf.deinit();
        var cert_buf: [4096]u8 = undefined;
        var inter_buf: [4096]u8 = undefined;
        var chain_buf: [8192]u8 = undefined;
        var key_buf: [4096]u8 = undefined;
        defer std.crypto.secureZero(u8, &key_buf);
        const chain_pem = try std.fmt.bufPrint(&chain_buf, "{s}{s}", .{
            try pki.x509.exportCertPem(host_leaf.cert, &cert_buf),
            try pki.x509.exportCertPem(harness.inter_ca.cert, &inter_buf),
        });
        const key_pem = try pki.x509.exportKeyPem(host_leaf.pkey, &key_buf);
        _ = try ctx.setSniPem("tenant.test", chain_pem, key_pem, now);

        // Client without a client certificate must be rejected.
        {
            var srv = try Tls13BioFilter.ConnState.init(&ctx);
            defer srv.deinit();
            const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxInitFailed;
            defer c.SSL_CTX_free(cli_ctx);
            try harness.configureClientSslCtx(cli_ctx, false);
            const cli_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
            defer c.SSL_free(cli_ssl);
            _ = c.SSL_set_tlsext_host_name(cli_ssl, "tenant.test");
            var cli_int: ?*c.BIO = null;
            var cli_net: ?*c.BIO = null;
            try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&cli_int, 16384, &cli_net, 16384));
            defer _ = c.BIO_free(cli_net);
            c.SSL_set_bio(cli_ssl, cli_int, cli_int);
            c.SSL_set_connect_state(cli_ssl);
            try std.testing.expect(!runMemoryBioHandshake(&srv, cli_ssl, cli_net.?));
        }

        // Client with a valid client certificate succeeds and receives serial 602.
        {
            var srv = try Tls13BioFilter.ConnState.init(&ctx);
            defer srv.deinit();
            const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxInitFailed;
            defer c.SSL_CTX_free(cli_ctx);
            try harness.configureClientSslCtx(cli_ctx, true);
            const cli_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
            defer c.SSL_free(cli_ssl);
            _ = c.SSL_set_tlsext_host_name(cli_ssl, "tenant.test");
            var cli_int: ?*c.BIO = null;
            var cli_net: ?*c.BIO = null;
            try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&cli_int, 16384, &cli_net, 16384));
            defer _ = c.BIO_free(cli_net);
            c.SSL_set_bio(cli_ssl, cli_int, cli_int);
            c.SSL_set_connect_state(cli_ssl);
            try std.testing.expect(runMemoryBioHandshake(&srv, cli_ssl, cli_net.?));
            const peer = c.SSL_get_peer_certificate(cli_ssl) orelse return error.MissingPeerCert;
            defer c.X509_free(peer);
            try std.testing.expectEqual(@as(u64, 602), try pki.x509.extractCertSerial(peer));
        }

        // Rotating the default context to a new client CA refreshes existing SNI entries
        // and subsequent setSniPem replacements inherit the new CA rather than the retired one.
        var harness_b = try pki.x509.LoopbackMtlsHarness.init(
            "localhost",
            "DNS:localhost",
            "sni-mtls-client-b",
            "URI:spiffe://cluster.local/sni-mtls-client-b",
        );
        defer harness_b.deinit();
        const rot_src = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.SslCtxInitFailed;
        defer c.SSL_CTX_free(rot_src);
        try harness_b.configureServerSslCtx(rot_src, true);
        _ = try ctx.reloadServerCredentials(rot_src);

        // Retired CA A client is now rejected on tenant.test.
        {
            var srv = try Tls13BioFilter.ConnState.init(&ctx);
            defer srv.deinit();
            const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxInitFailed;
            defer c.SSL_CTX_free(cli_ctx);
            try harness.configureClientSslCtx(cli_ctx, true);
            const cli_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
            defer c.SSL_free(cli_ssl);
            _ = c.SSL_set_tlsext_host_name(cli_ssl, "tenant.test");
            var cli_int: ?*c.BIO = null;
            var cli_net: ?*c.BIO = null;
            try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&cli_int, 16384, &cli_net, 16384));
            defer _ = c.BIO_free(cli_net);
            c.SSL_set_bio(cli_ssl, cli_int, cli_int);
            c.SSL_set_connect_state(cli_ssl);
            try std.testing.expect(!runMemoryBioHandshake(&srv, cli_ssl, cli_net.?));
        }

        // New CA B client succeeds on tenant.test (trusting harness's root for the tenant.test leaf).
        {
            var srv = try Tls13BioFilter.ConnState.init(&ctx);
            defer srv.deinit();
            const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxInitFailed;
            defer c.SSL_CTX_free(cli_ctx);
            // Present client cert signed by rotated CA B, and trust harness's root for the tenant.test server leaf.
            try harness.configureClientSslCtx(cli_ctx, false);
            if (c.SSL_CTX_use_certificate(cli_ctx, @ptrCast(harness_b.client_leaf.cert)) != 1) return error.CertLoadFailed;
            if (c.SSL_CTX_add_extra_chain_cert(cli_ctx, @ptrCast(c.X509_dup(@ptrCast(harness_b.inter_ca.cert)))) != 1) return error.CertLoadFailed;
            if (c.SSL_CTX_use_PrivateKey(cli_ctx, @ptrCast(harness_b.client_leaf.pkey)) != 1) return error.KeyLoadFailed;
            const cli_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
            defer c.SSL_free(cli_ssl);
            _ = c.SSL_set_tlsext_host_name(cli_ssl, "tenant.test");
            var cli_int: ?*c.BIO = null;
            var cli_net: ?*c.BIO = null;
            try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&cli_int, 16384, &cli_net, 16384));
            defer _ = c.BIO_free(cli_net);
            c.SSL_set_bio(cli_ssl, cli_int, cli_int);
            c.SSL_set_connect_state(cli_ssl);
            try std.testing.expect(runMemoryBioHandshake(&srv, cli_ssl, cli_net.?));
        }

        // Re-installing tenant.test via setSniPem keeps CA B and still rejects retired CA A.
        _ = try ctx.setSniPem("tenant.test", chain_pem, key_pem, now);
        {
            var srv = try Tls13BioFilter.ConnState.init(&ctx);
            defer srv.deinit();
            const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxInitFailed;
            defer c.SSL_CTX_free(cli_ctx);
            try harness.configureClientSslCtx(cli_ctx, true);
            const cli_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
            defer c.SSL_free(cli_ssl);
            _ = c.SSL_set_tlsext_host_name(cli_ssl, "tenant.test");
            var cli_int: ?*c.BIO = null;
            var cli_net: ?*c.BIO = null;
            try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&cli_int, 16384, &cli_net, 16384));
            defer _ = c.BIO_free(cli_net);
            c.SSL_set_bio(cli_ssl, cli_int, cli_int);
            c.SSL_set_connect_state(cli_ssl);
            try std.testing.expect(!runMemoryBioHandshake(&srv, cli_ssl, cli_net.?));
        }
    }
}

test "Tls13BioFilter.ConnState.availableFeedBytes tracks BioPipe write guarantee under backpressure" {
    if (comptime !build_options.enable_tls) return;
    var pair = try pki.x509.issueLeaf(null, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 1, 3600);
    defer pair.deinit();
    const srv_ssl_ctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(srv_ssl_ctx);
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(srv_ssl_ctx, @ptrCast(pair.cert)));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_PrivateKey(srv_ssl_ctx, @ptrCast(pair.pkey)));

    var ctx = Tls13BioFilter.Context{ .ssl_ctx = srv_ssl_ctx, .enable_h2 = false };
    var srv = try Tls13BioFilter.ConnState.init(&ctx);
    defer srv.deinit();

    const initial_room = srv.availableFeedBytes();
    try std.testing.expectEqual(bio_buf_bytes, initial_room);

    var chunk: [4096]u8 = @splat(0xAA);
    var fed_total: usize = 0;
    while (srv.availableFeedBytes() > 0) {
        const to_feed = @min(chunk.len, srv.availableFeedBytes());
        const consumed = srv.feedRaw(chunk[0..to_feed]);
        try std.testing.expectEqual(to_feed, consumed);
        fed_total += consumed;
    }
    try std.testing.expectEqual(bio_buf_bytes, fed_total);
    try std.testing.expectEqual(@as(usize, 0), srv.availableFeedBytes());
}

test "TLS whole realtime records reserve overhead and reject pressure before SSL_write" {
    if (comptime !build_options.enable_tls) return;
    var pair = try pki.x509.issueLeaf(null, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 1, 3600);
    defer pair.deinit();
    const srv_ssl_ctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(srv_ssl_ctx);
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(srv_ssl_ctx, @ptrCast(pair.cert)));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_PrivateKey(srv_ssl_ctx, @ptrCast(pair.pkey)));

    var ctx = Tls13BioFilter.Context{ .ssl_ctx = srv_ssl_ctx, .enable_h2 = false };
    var srv = try Tls13BioFilter.ConnState.init(&ctx);
    defer srv.deinit();

    const cli_ctx_raw = try tls.ctx.createClientCtx(.{ .verify_peer = false, .insecure_skip_verify = true });
    defer tls.ctx.freeCtx(cli_ctx_raw);
    const cli_ssl = c.SSL_new(@ptrCast(@alignCast(cli_ctx_raw))) orelse return error.SslInitFailed;
    defer c.SSL_free(cli_ssl);
    var cli_int: ?*c.BIO = null;
    var cli_net: ?*c.BIO = null;
    if (c.BIO_new_bio_pair(&cli_int, 16384, &cli_net, 16384) != 1) return error.BioInitFailed;
    defer _ = c.BIO_free(cli_net);
    c.SSL_set_bio(cli_ssl, cli_int, cli_int);
    c.SSL_set_connect_state(cli_ssl);
    try std.testing.expect(runMemoryBioHandshake(&srv, cli_ssl, cli_net.?));
    const frame: [4100]u8 = @splat('x');
    for (0..7) |_| try std.testing.expect(try srv.tryWriteRecord(&frame));
    const before = srv.pendingRawBytes();
    // Plaintext would fit exactly, but the TLS record also needs space.
    const remaining = bio_buf_bytes - before;
    try std.testing.expect(!try srv.tryWriteRecord(frame[0..remaining]));
    try std.testing.expect(!try srv.tryWriteRecord(&frame));
    try std.testing.expectEqual(before, srv.pendingRawBytes());
    var out: [bio_buf_bytes]u8 = undefined;
    try std.testing.expectEqual(before, srv.drainRaw(&out));
    try std.testing.expect(try srv.tryWriteRecord(&frame));
}

/// A TLS 1.2 server `ConnState` and a raw client `SSL` over memory BIOs.
const CloseNotifyFixture = if (build_options.enable_tls) struct {
    srv: Tls13BioFilter.ConnState,
    cli_ssl: *c.SSL,
    cli_net: *c.BIO,

    fn init(ctx: *Tls13BioFilter.Context, cli_ctx: *c.SSL_CTX) !CloseNotifyFixture {
        var srv = try Tls13BioFilter.ConnState.init(ctx);
        errdefer srv.deinit();
        const cli_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
        errdefer c.SSL_free(cli_ssl);
        var cli_int: ?*c.BIO = null;
        var cli_net: ?*c.BIO = null;
        // Room for a full server BIO of records plus the alert.
        if (c.BIO_new_bio_pair(&cli_int, 2 * bio_buf_bytes, &cli_net, 2 * bio_buf_bytes) != 1) return error.BioInitFailed;
        c.SSL_set_bio(cli_ssl, cli_int, cli_int);
        c.SSL_set_connect_state(cli_ssl);
        return .{ .srv = srv, .cli_ssl = cli_ssl, .cli_net = cli_net.? };
    }

    fn deinit(fx: *CloseNotifyFixture) void {
        _ = c.BIO_free(fx.cli_net);
        c.SSL_free(fx.cli_ssl);
        fx.srv.deinit();
    }

    fn handshake(fx: *CloseNotifyFixture) !void {
        try std.testing.expect(runMemoryBioHandshake(&fx.srv, fx.cli_ssl, fx.cli_net));
        try std.testing.expectEqual(@as(c_int, c.TLS1_2_VERSION), c.SSL_version(fx.cli_ssl));
        try std.testing.expect(fx.srv.mustAnswerCloseNotify());
        try std.testing.expectEqual(@as(usize, 0), fx.srv.pendingRawBytes());
    }

    fn toServer(fx: *CloseNotifyFixture) !void {
        var buf: [4096]u8 = undefined;
        while (true) {
            const n = c.BIO_read(fx.cli_net, &buf, buf.len);
            if (n <= 0) break;
            try std.testing.expectEqual(@as(usize, @intCast(n)), fx.srv.feedRaw(buf[0..@intCast(n)]));
        }
    }

    fn toClient(fx: *CloseNotifyFixture) !usize {
        var buf: [4096]u8 = undefined;
        var moved: usize = 0;
        while (true) {
            const n = fx.srv.drainRaw(&buf);
            if (n == 0) break;
            try std.testing.expectEqual(@as(c_int, @intCast(n)), c.BIO_write(fx.cli_net, &buf, @intCast(n)));
            moved += n;
        }
        return moved;
    }

    /// The client sends close_notify and the server reads a clean EOF.
    fn peerClose(fx: *CloseNotifyFixture) !void {
        try std.testing.expectEqual(@as(c_int, 0), c.SSL_shutdown(fx.cli_ssl));
        try fx.toServer();
        var out: [64]u8 = undefined;
        try std.testing.expect(fx.srv.readPlain(&out) == .eof);
        try std.testing.expect(!fx.srv.pipe.read_failed);
    }

    /// Leaves exactly `room` bytes free in the server's outbound BIO using
    /// whole records and returns the plaintext bytes written.
    fn fillOutbound(fx: *CloseNotifyFixture, room: usize) !usize {
        try std.testing.expectEqual(tls.bio_pipe.WriteResult{ .wrote = 1 }, fx.srv.pipe.writePlain("x"));
        const overhead = fx.srv.pendingRawBytes() - 1;
        const chunk: [16 * 1024]u8 = @splat('y');
        var plain: usize = 1;
        for (0..16) |_| {
            const fit = bio_buf_bytes - fx.srv.pendingRawBytes() - room - overhead;
            const n = if (fit <= chunk.len) fit else chunk.len / 2;
            try std.testing.expectEqual(tls.bio_pipe.WriteResult{ .wrote = n }, fx.srv.pipe.writePlain(chunk[0..n]));
            plain += n;
            if (n == fit) break;
        } else return error.TestUnexpectedResult;
        try std.testing.expectEqual(bio_buf_bytes - room, fx.srv.pendingRawBytes());
        try std.testing.expect(room < overhead + 2);
        return plain;
    }

    /// The client reads `plain_len` bytes, then the server's close_notify.
    fn expectClientSeesClose(fx: *CloseNotifyFixture, plain_len: usize) !void {
        var buf: [4096]u8 = undefined;
        var got: usize = 0;
        for (0..64) |_| {
            const n = c.SSL_read(fx.cli_ssl, &buf, buf.len);
            if (n <= 0) {
                try std.testing.expectEqual(@as(c_int, c.SSL_ERROR_ZERO_RETURN), c.SSL_get_error(fx.cli_ssl, n));
                break;
            }
            got += @intCast(n);
        } else return error.TestUnexpectedResult;
        try std.testing.expectEqual(plain_len, got);
        try std.testing.expectEqual(@as(c_int, 1), c.SSL_shutdown(fx.cli_ssl));
    }
} else void;

test "ConnState.shutdownChecked fails without a TLS session" {
    var conn: Tls13BioFilter.ConnState = .{};
    try std.testing.expectEqual(tls.bio_pipe.ShutdownResult.failed, conn.shutdownChecked());
}

test "ConnState.shutdownChecked answers only a verified TLS 1.2 close_notify and resumes after a drain" {
    if (comptime !build_options.enable_tls) return;
    const Result = tls.bio_pipe.ShutdownResult;
    var ctx = try Tls13BioFilter.Context.init(std.testing.io, .{ .enable_h2 = false, .min_version = .tls1_2 });
    defer ctx.deinit();
    const cli_ctx_raw = try tls.ctx.createClientCtx(.{ .min_version = .tls1_2, .verify_peer = false, .insecure_skip_verify = true });
    defer tls.ctx.freeCtx(cli_ctx_raw);
    const cli_ctx: *c.SSL_CTX = @ptrCast(@alignCast(cli_ctx_raw));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_set_max_proto_version(cli_ctx, c.TLS1_2_VERSION));

    // Mid-handshake SSL_shutdown returns 1 without sending anything.
    {
        var fx = try CloseNotifyFixture.init(&ctx, cli_ctx);
        defer fx.deinit();
        try std.testing.expectEqual(Result.failed, fx.srv.shutdownChecked());
        try std.testing.expectEqual(@as(usize, 0), fx.srv.pendingRawBytes());
    }

    // Before the peer closes nothing is written or latched; after, one alert.
    {
        var fx = try CloseNotifyFixture.init(&ctx, cli_ctx);
        defer fx.deinit();
        try fx.handshake();
        try std.testing.expectEqual(Result.failed, fx.srv.shutdownChecked());
        try std.testing.expectEqual(@as(usize, 0), fx.srv.pendingRawBytes());
        try fx.peerClose();
        try std.testing.expectEqual(Result.sent, fx.srv.shutdownChecked());
        const alert = fx.srv.pendingRawBytes();
        try std.testing.expect(alert > 0);
        try std.testing.expectEqual(Result.sent, fx.srv.shutdownChecked());
        try std.testing.expectEqual(alert, fx.srv.pendingRawBytes());
        try std.testing.expectEqual(alert, try fx.toClient());
        try fx.expectClientSeesClose(0);
    }

    // A full outbound BIO takes part of the alert; the rest follows a drain.
    {
        var fx = try CloseNotifyFixture.init(&ctx, cli_ctx);
        defer fx.deinit();
        try fx.handshake();
        const plain = try fx.fillOutbound(10);
        try fx.peerClose();
        try std.testing.expectEqual(Result.want_write, fx.srv.shutdownChecked());
        try std.testing.expectEqual(bio_buf_bytes, fx.srv.pendingRawBytes());
        try std.testing.expectEqual(Result.want_write, fx.srv.shutdownChecked());
        try std.testing.expectEqual(bio_buf_bytes, try fx.toClient());
        try std.testing.expectEqual(Result.sent, fx.srv.shutdownChecked());
        try std.testing.expect(try fx.toClient() > 0);
        try std.testing.expectEqual(Result.sent, fx.srv.shutdownChecked());
        try std.testing.expectEqual(@as(usize, 0), fx.srv.pendingRawBytes());
        try fx.expectClientSeesClose(plain);
    }

    // A fatal alert also sets SSL_RECEIVED_SHUTDOWN but is not a close.
    {
        var fx = try CloseNotifyFixture.init(&ctx, cli_ctx);
        defer fx.deinit();
        try fx.handshake();
        try std.testing.expectEqual(@as(c_int, 1), c.SSL_send_fatal_alert(fx.cli_ssl, c.SSL_AD_INTERNAL_ERROR));
        try fx.toServer();
        var out: [64]u8 = undefined;
        try std.testing.expect(fx.srv.readPlain(&out) == .eof);
        try std.testing.expect(fx.srv.pipe.read_failed);
        const srv_ssl: *c.SSL = @ptrCast(@alignCast(fx.srv.pipe.sslPtr().?));
        try std.testing.expect((c.SSL_get_shutdown(srv_ssl) & c.SSL_RECEIVED_SHUTDOWN) != 0);
        try std.testing.expectEqual(Result.failed, fx.srv.shutdownChecked());
        try std.testing.expectEqual(@as(usize, 0), fx.srv.pendingRawBytes());
    }

    // A close_notify queued earlier by `shutdown` counts and adds no bytes.
    {
        var fx = try CloseNotifyFixture.init(&ctx, cli_ctx);
        defer fx.deinit();
        try fx.handshake();
        fx.srv.shutdown();
        const alert = fx.srv.pendingRawBytes();
        try std.testing.expect(alert > 0);
        try fx.peerClose();
        try std.testing.expectEqual(Result.sent, fx.srv.shutdownChecked());
        try std.testing.expectEqual(alert, fx.srv.pendingRawBytes());
        try std.testing.expectEqual(alert, try fx.toClient());
        try fx.expectClientSeesClose(0);
    }

    // An application record left half-written blocks the alert for good.
    {
        var fx = try CloseNotifyFixture.init(&ctx, cli_ctx);
        defer fx.deinit();
        try fx.handshake();
        _ = try fx.fillOutbound(10);
        const stuck: [64]u8 = @splat('z');
        try std.testing.expectEqual(tls.bio_pipe.WriteResult.want_write, fx.srv.pipe.writePlain(&stuck));
        try fx.peerClose();
        try std.testing.expectEqual(Result.failed, fx.srv.shutdownChecked());
        _ = try fx.toClient();
        try std.testing.expectEqual(Result.failed, fx.srv.shutdownChecked());
        try std.testing.expectEqual(@as(usize, 0), fx.srv.pendingRawBytes());
    }
}

test "measurePublicIdentity is canonical across SNI insertion order, detects cert/policy/trust changes, and fails closed" {
    if (comptime !build_options.enable_tls) {
        const ctx = Tls13BioFilter.Context{};
        try std.testing.expectError(error.IdentityUnavailable, ctx.measurePublicIdentity());
        return;
    }
    const io = std.testing.io;
    const now = std.Io.Clock.real.now(io).toSeconds();

    // Uninitialized default context fails closed.
    const empty_ctx = Tls13BioFilter.Context{};
    try std.testing.expectError(error.IdentityUnavailable, empty_ctx.measurePublicIdentity());

    var default_a: PemFixture = .{};
    defer default_a.wipe();
    try default_a.issue("localhost", "DNS:localhost", 10);
    var default_b: PemFixture = .{};
    defer default_b.wipe();
    try default_b.issue("localhost", "DNS:localhost", 11);

    var alpha_v1: PemFixture = .{};
    defer alpha_v1.wipe();
    try alpha_v1.issue("alpha.test", "DNS:alpha.test", 20);
    var alpha_v2: PemFixture = .{};
    defer alpha_v2.wipe();
    try alpha_v2.issue("alpha.test", "DNS:alpha.test", 21);
    var beta: PemFixture = .{};
    defer beta.wipe();
    try beta.issue("beta.test", "DNS:beta.test", 30);
    var wild: PemFixture = .{};
    defer wild.wipe();
    try wild.issue("wild.test", "DNS:*.wild.test", 40);

    var def_id_a = try pki.x509.initServerIdentity(default_a.cert, default_a.key, now);
    defer def_id_a.deinit();
    var def_id_b = try pki.x509.initServerIdentity(default_b.cert, default_b.key, now);
    defer def_id_b.deinit();

    var ctx1 = try Tls13BioFilter.Context.init(io, .{ .enable_h2 = false, .unknown_sni = .reject_uncovered });
    defer ctx1.deinit();
    _ = try ctx1.reloadServerCredentials(def_id_a.ctx);

    var ctx2 = try Tls13BioFilter.Context.init(io, .{ .enable_h2 = false, .unknown_sni = .reject_uncovered });
    defer ctx2.deinit();
    _ = try ctx2.reloadServerCredentials(def_id_a.ctx);

    // Same default leaf and empty SNI table produce identical digests.
    const base_digest = try ctx1.measurePublicIdentity();
    try std.testing.expectEqual(base_digest, try ctx2.measurePublicIdentity());

    // Insertion order, casing, trailing dot, and slot placement do not alter the digest.
    _ = try ctx1.setSniPem("Alpha.Test.", alpha_v1.cert, alpha_v1.key, now);
    _ = try ctx1.setSniPem("*.wild.test", wild.cert, wild.key, now);
    _ = try ctx1.setSniPem("beta.test", beta.cert, beta.key, now);

    _ = try ctx2.setSniPem("BETA.TEST", beta.cert, beta.key, now);
    _ = try ctx2.setSniPem("alpha.test", alpha_v1.cert, alpha_v1.key, now);
    _ = try ctx2.setSniPem("*.WILD.TEST.", wild.cert, wild.key, now);

    const d1 = try ctx1.measurePublicIdentity();
    const d2 = try ctx2.measurePublicIdentity();
    try std.testing.expect(!std.mem.eql(u8, &base_digest, &d1));
    try std.testing.expectEqual(d1, d2);

    // Removing and re-adding the same cert in another slot keeps the exact same digest.
    try std.testing.expect(ctx2.removeSniHost("alpha.test"));
    const d_without_alpha = try ctx2.measurePublicIdentity();
    try std.testing.expect(!std.mem.eql(u8, &d1, &d_without_alpha));
    _ = try ctx2.setSniPem("alpha.test", alpha_v1.cert, alpha_v1.key, now);
    try std.testing.expectEqual(d1, try ctx2.measurePublicIdentity());

    // Changing certificate with the same host changes the digest.
    _ = try ctx1.setSniPem("alpha.test", alpha_v2.cert, alpha_v2.key, now);
    const d_alpha_v2 = try ctx1.measurePublicIdentity();
    try std.testing.expect(!std.mem.eql(u8, &d1, &d_alpha_v2));
    _ = try ctx1.setSniPem("alpha.test", alpha_v1.cert, alpha_v1.key, now);
    try std.testing.expectEqual(d1, try ctx1.measurePublicIdentity());

    // Changing default leaf changes the digest.
    _ = try ctx1.reloadServerCredentials(def_id_b.ctx);
    const d_def_b = try ctx1.measurePublicIdentity();
    try std.testing.expect(!std.mem.eql(u8, &d1, &d_def_b));
    _ = try ctx1.reloadServerCredentials(def_id_a.ctx);
    try std.testing.expectEqual(d1, try ctx1.measurePublicIdentity());

    // Changing unknown_sni mode changes the digest across all three modes.
    ctx1.unknown_sni = .default_certificate;
    const d_mode_default = try ctx1.measurePublicIdentity();
    ctx1.unknown_sni = .reject;
    const d_mode_reject = try ctx1.measurePublicIdentity();
    try std.testing.expect(!std.mem.eql(u8, &d1, &d_mode_default));
    try std.testing.expect(!std.mem.eql(u8, &d1, &d_mode_reject));
    try std.testing.expect(!std.mem.eql(u8, &d_mode_default, &d_mode_reject));
    ctx1.unknown_sni = .reject_uncovered;
    try std.testing.expectEqual(d1, try ctx1.measurePublicIdentity());

    // Changing client auth / trust anchors changes the digest, and CA rotation changes it again.
    var harness_a = try pki.x509.LoopbackMtlsHarness.init("localhost", "DNS:localhost", "c1", "URI:spiffe://t/c1");
    defer harness_a.deinit();
    var harness_b = try pki.x509.LoopbackMtlsHarness.init("localhost", "DNS:localhost", "c2", "URI:spiffe://t/c2");
    defer harness_b.deinit();

    const mtls_a = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(mtls_a);
    try harness_a.configureServerSslCtx(mtls_a, true);
    _ = try ctx1.reloadServerCredentials(mtls_a);
    const d_mtls_a = try ctx1.measurePublicIdentity();
    try std.testing.expect(!std.mem.eql(u8, &d1, &d_mtls_a));

    // Keeping the exact same leaf on default, but swapping client trust anchor from CA A to CA B changes digest.
    const mtls_b = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(mtls_b);
    try pki.x509.copyServerCredentials(mtls_a, mtls_b);
    const store_b = c.X509_STORE_new() orelse return error.StoreInitFailed;
    if (c.X509_STORE_add_cert(store_b, @ptrCast(harness_b.root_ca.cert)) != 1) {
        c.X509_STORE_free(store_b);
        return error.CaLoadFailed;
    }
    c.SSL_CTX_set_cert_store(mtls_b, store_b);
    _ = try ctx1.reloadServerCredentials(mtls_b);
    const d_mtls_b = try ctx1.measurePublicIdentity();
    try std.testing.expect(!std.mem.eql(u8, &d_mtls_a, &d_mtls_b));

    // Incomplete or corrupted SNI entries fail closed rather than returning a partial proof.
    ctx2.sni_entries[10].occupied = true;
    try std.testing.expectError(error.IdentityUnavailable, ctx2.measurePublicIdentity());
    ctx2.sni_entries[10].occupied = false;
    try std.testing.expectEqual(d1, try ctx2.measurePublicIdentity());

    // Duplicate canonical SNI hosts fail closed.
    const dup_ctx = try ctx2.buildBaseSslCtx();
    try pki.x509.copyServerCredentials(def_id_a.ctx, dup_ctx);
    ctx2.sni_entries[11].occupied = true;
    @memcpy(ctx2.sni_entries[11].host_buf[0.."ALPHA.TEST".len], "ALPHA.TEST");
    ctx2.sni_entries[11].host_len = "ALPHA.TEST".len;
    ctx2.sni_entries[11].ssl_ctx = dup_ctx;
    try std.testing.expectError(error.IdentityUnavailable, ctx2.measurePublicIdentity());
    ctx2.sni_entries[11].deinit();
    try std.testing.expectEqual(d1, try ctx2.measurePublicIdentity());
}

test "TLS 1.2 floor survives SNI, reload, rotation and client-auth rebuilds and is part of the public identity" {
    if (comptime !build_options.enable_tls) return;
    const io = std.testing.io;
    const now = std.Io.Clock.real.now(io).toSeconds();

    var default_leaf: PemFixture = .{};
    defer default_leaf.wipe();
    try default_leaf.issue("localhost", "DNS:localhost", 50);
    var alpha: PemFixture = .{};
    defer alpha.wipe();
    try alpha.issue("alpha.test", "DNS:alpha.test", 51);
    var default_id = try pki.x509.initServerIdentity(default_leaf.cert, default_leaf.key, now);
    defer default_id.deinit();

    var ctx12 = try Tls13BioFilter.Context.init(io, .{ .enable_h2 = false, .min_version = .tls1_2 });
    defer ctx12.deinit();
    var ctx13 = try Tls13BioFilter.Context.init(io, .{ .enable_h2 = false });
    defer ctx13.deinit();

    const Floor = struct {
        fn expect(owner: *const Tls13BioFilter.Context, version: u16) !void {
            try std.testing.expectEqual(version, c.SSL_CTX_get_min_proto_version(owner.ssl_ctx.?));
            for (&owner.sni_entries) |*entry| {
                if (entry.occupied) try std.testing.expectEqual(version, c.SSL_CTX_get_min_proto_version(entry.ssl_ctx.?));
            }
        }
    };

    _ = try ctx12.reloadServerCredentials(default_id.ctx);
    _ = try ctx13.reloadServerCredentials(default_id.ctx);
    _ = try ctx12.setSniPem("alpha.test", alpha.cert, alpha.key, now);
    _ = try ctx13.setSniPem("alpha.test", alpha.cert, alpha.key, now);
    _ = try ctx12.setSniEphemeralLeaf("beta.test", "beta.test", "DNS:beta.test", 52);
    try Floor.expect(&ctx12, c.TLS1_2_VERSION);
    try Floor.expect(&ctx13, c.TLS1_3_VERSION);
    try std.testing.expect(ctx13.removeSniHost("alpha.test") and !ctx13.removeSniHost("beta.test"));
    try std.testing.expect(ctx12.removeSniHost("beta.test"));
    _ = try ctx13.setSniPem("alpha.test", alpha.cert, alpha.key, now);

    // Identical credentials and SNI table under different floors never share a digest.
    const id12 = try ctx12.measurePublicIdentity();
    const id13 = try ctx13.measurePublicIdentity();
    try std.testing.expect(!std.mem.eql(u8, &id12, &id13));

    // A second context with the same floor and credentials measures identically.
    var peer12 = try Tls13BioFilter.Context.init(io, .{ .enable_h2 = false, .min_version = .tls1_2 });
    defer peer12.deinit();
    _ = try peer12.reloadServerCredentials(default_id.ctx);
    _ = try peer12.setSniPem("alpha.test", alpha.cert, alpha.key, now);
    try std.testing.expectEqual(id12, try peer12.measurePublicIdentity());

    // Client-auth reload propagates to SNI entries without lowering or raising their floor.
    var harness = try pki.x509.LoopbackMtlsHarness.init("localhost", "DNS:localhost", "c1", "URI:spiffe://t/c1");
    defer harness.deinit();
    const mtls_src = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(mtls_src);
    try harness.configureServerSslCtx(mtls_src, true);
    _ = try ctx12.reloadServerCredentials(mtls_src);
    _ = try ctx12.setSniPem("alpha.test", alpha.cert, alpha.key, now);
    try Floor.expect(&ctx12, c.TLS1_2_VERSION);
    try std.testing.expect(c.SSL_CTX_get_verify_mode(ctx12.findSniEntry("alpha.test").?.ssl_ctx.?) != 0);

    // Ephemeral default rotation keeps the floor.
    _ = try ctx12.rotateEphemeralLeaf("localhost", "DNS:localhost", 53);
    _ = try ctx13.rotateEphemeralLeaf("localhost", "DNS:localhost", 53);
    try Floor.expect(&ctx12, c.TLS1_2_VERSION);
    try Floor.expect(&ctx13, c.TLS1_3_VERSION);
}
