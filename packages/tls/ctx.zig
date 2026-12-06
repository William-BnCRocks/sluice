//! ctx: Single-door AWS-LC TLS context and peer-identity factory.
//! Centralizes minimum TLS version, curated TLS 1.2 ECDHE AEAD ciphers,
//! post-quantum hybrid key-exchange group pinning (`X25519MLKEM768:X25519:P-256`),
//! server group preference, fail-closed peer verification, and DNS/IP SAN identity
//! binding across all Sluice TLS surfaces (HTTP/1.1, HTTP/2, QUIC/HTTP/3, and clients).

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");

const c = if (build_options.enable_tls) @import("tls_c") else struct {};

/// Compile-time flag indicating whether the AWS-LC TLS backend is enabled.
pub const tls_enabled: bool = build_options.enable_tls;

/// IANA TLS NamedGroup ID for hybrid X25519MLKEM768 (`0x11EC`).
pub const hybrid_x25519_mlkem768_id: u16 = 0x11EC;

/// Default TLS key-exchange group list: post-quantum hybrid first, classical fallback next.
pub const default_pq_groups: [:0]const u8 = "X25519MLKEM768:X25519:P-256";

/// Curated TLS 1.2 ECDHE AEAD cipher suite list (6 suites).
pub const default_tls12_cipher_list: [:0]const u8 =
    "ECDHE-ECDSA-AES128-GCM-SHA256:" ++
    "ECDHE-RSA-AES128-GCM-SHA256:" ++
    "ECDHE-ECDSA-AES256-GCM-SHA384:" ++
    "ECDHE-RSA-AES256-GCM-SHA384:" ++
    "ECDHE-ECDSA-CHACHA20-POLY1305:" ++
    "ECDHE-RSA-CHACHA20-POLY1305";

pub const MinVersion = enum(u8) {
    tls1_2 = 0,
    tls1_3 = 1,
};

pub const max_spki_pins: usize = 16;

pub const TrustMode = enum(u8) {
    /// Standard X.509 CA chain, validity period, and DNS/IP SAN verification.
    ca_and_hostname = 0,
    /// Pin-as-trust-anchor: skips CA chain, hostname/SAN, and certificate date checks,
    /// enforces constant-time SPKI SHA-256 pin verification inside the TLS handshake
    /// certificate callback (before client mTLS cert emission or any app data), and
    /// keeps TLS 1.3 CertificateVerify proof-of-possession active.
    spki_pin_only = 1,
};

pub const ServerCtxConfig = struct {
    min_version: MinVersion = .tls1_3,
    tls12_cipher_list: [:0]const u8 = default_tls12_cipher_list,
    groups: [:0]const u8 = default_pq_groups,
};

pub const ClientCtxConfig = struct {
    min_version: MinVersion = .tls1_3,
    tls12_cipher_list: [:0]const u8 = default_tls12_cipher_list,
    groups: [:0]const u8 = default_pq_groups,
    /// Trust verification mode (`.ca_and_hostname` default vs. `.spki_pin_only`).
    trust_mode: TrustMode = .ca_and_hostname,
    /// Non-empty set of accepted peer leaf SPKI SHA-256 digests (`1..max_spki_pins`).
    /// Required when `trust_mode == .spki_pin_only`; copied into the `SSL_CTX` and
    /// enforced inside the handshake verification callback before handshake completion.
    spki_sha256_pins: []const [32]u8 = &.{},
    /// Fail-closed by default. To disable peer verification, callers must set both
    /// `verify_peer = false` and `insecure_skip_verify = true`.
    verify_peer: bool = true,
    /// Load platform default trust anchors via `SSL_CTX_set_default_verify_paths`
    /// when `verify_peer` is true and no custom CA replaces them. Set to `false`
    /// whenever pinning an explicit CA bundle so default-path lookups are never reached.
    /// With `-Daws-lc-no-getenv=true` (default on static musl release builds),
    /// `SSL_CERT_FILE` and `SSL_CERT_DIR` are compiled out even when this is `true`.
    use_default_verify_paths: bool = true,
    /// Explicit opt-in required to construct a non-verifying client context.
    insecure_skip_verify: bool = false,
    /// Sets `SSL_OP_NO_TICKET`, `SSL_SESS_CACHE_OFF`, and disables 0-RTT early data
    /// on the client `SSL_CTX` so the context does not cache or reuse sessions
    /// automatically. Callers requiring strict full handshakes should also check
    /// `SSL_session_reused(ssl) == 0` after handshake (TLS 1.3 still offers a PSK
    /// if a session is explicitly attached with `SSL_set_session`).
    disable_session_resumption: bool = false,
};

/// Returns true when `name` is an IPv4 or IPv6 literal (optionally bracketed `[::1]`).
pub fn isIpLiteral(name: []const u8) bool {
    if (name.len == 0) return false;
    const stripped = if (name.len >= 2 and name[0] == '[' and name[name.len - 1] == ']')
        name[1 .. name.len - 1]
    else
        name;
    if (stripped.len == 0) return false;
    // IPv6 literal contains ':'
    if (std.mem.indexOfScalar(u8, stripped, ':') != null) return true;
    // Strict IPv4 dotted-quad check
    var it = std.mem.splitScalar(u8, stripped, '.');
    var count: usize = 0;
    while (it.next()) |seg| : (count += 1) {
        if (count >= 4 or seg.len == 0 or seg.len > 3) return false;
        _ = std.fmt.parseInt(u8, seg, 10) catch return false;
    }
    return count == 4;
}

/// Pins the TLS key-exchange group list on an existing `SSL_CTX` (e.g., QUIC client contexts).
pub fn pinGroups(ctx_raw: *anyopaque, groups: [:0]const u8) !void {
    if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
    const ctx: *c.SSL_CTX = @ptrCast(@alignCast(ctx_raw));
    if (c.SSL_CTX_set1_groups_list(ctx, groups.ptr) != 1) return error.SslGroupsFailed;
}

/// Pins the TLS key-exchange group list on an existing server `SSL_CTX` and enforces
/// server group preference (`SSL_OP_CIPHER_SERVER_PREFERENCE`) so hybrid PQ groups
/// are selected even when a client lists classical groups first.
pub fn pinServerGroups(ctx_raw: *anyopaque, groups: [:0]const u8) !void {
    if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
    const ctx: *c.SSL_CTX = @ptrCast(@alignCast(ctx_raw));
    _ = c.SSL_CTX_set_options(ctx, c.SSL_OP_CIPHER_SERVER_PREFERENCE);
    if (c.SSL_CTX_set1_groups_list(ctx, groups.ptr) != 1) return error.SslGroupsFailed;
}

fn trustStoreHasObjects(ctx: *c.SSL_CTX) bool {
    if (comptime !build_options.enable_tls) return false;
    const store = c.SSL_CTX_get_cert_store(ctx) orelse return false;
    const objs = c.X509_STORE_get0_objects(store) orelse return false;
    return c.sk_X509_OBJECT_num(objs) > 0;
}

fn loadWindowsSystemTrustStore(ctx: *c.SSL_CTX) !void {
    if (comptime !build_options.enable_tls or builtin.os.tag != .windows) return error.TrustStoreLoadFailed;
    const w = std.os.windows;
    const crypt32 = w.crypt32;
    const store = c.SSL_CTX_get_cert_store(ctx) orelse return error.TrustStoreLoadFailed;
    const root_name = [4:0]u16{ 'R', 'O', 'O', 'T' };
    const sys_store = crypt32.CertOpenSystemStoreW(.NULL, &root_name) orelse return error.TrustStoreLoadFailed;
    defer std.debug.assert(crypt32.CertCloseStore(sys_store, .{ .CHECK = std.debug.runtime_safety }).toBool());

    var next = crypt32.CertEnumCertificatesInStore(sys_store, null);
    while (next) |cert_ctx| : (next = crypt32.CertEnumCertificatesInStore(sys_store, cert_ctx)) {
        errdefer std.debug.assert(crypt32.CertFreeCertificateContext(cert_ctx).toBool());
        if (cert_ctx.cbCertEncoded == 0 or cert_ctx.cbCertEncoded > std.math.maxInt(c_long)) continue;
        var der_ptr: [*c]const u8 = cert_ctx.pbCertEncoded;
        const x509 = c.d2i_X509(null, &der_ptr, @intCast(cert_ctx.cbCertEncoded)) orelse {
            c.ERR_clear_error();
            continue;
        };
        defer c.X509_free(x509);
        _ = c.X509_STORE_add_cert(store, x509);
        c.ERR_clear_error();
    }
    switch (w.GetLastError()) {
        .CRYPT_E_NOT_FOUND, .NO_MORE_FILES => {},
        else => return error.TrustStoreLoadFailed,
    }
    if (trustStoreHasObjects(ctx)) return;
    return error.TrustStoreLoadFailed;
}

fn loadSystemTrustStore(ctx: *c.SSL_CTX) !void {
    if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
    if (c.SSL_CTX_set_default_verify_paths(ctx) != 1) {
        return error.TrustStoreLoadFailed;
    }
    if (trustStoreHasObjects(ctx)) return;
    if (comptime builtin.os.tag == .windows) {
        return loadWindowsSystemTrustStore(ctx);
    }
    // AWS-LC's X509_STORE_set_default_paths ignores missing default CA files/dirs
    // and still returns 1. Probe standard OS root bundles on POSIX hosts and fail
    // closed with TrustStoreLoadFailed when no root objects were loaded.
    const fallback_bundles = [_][:0]const u8{
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/cert.pem",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    };
    for (fallback_bundles) |bundle| {
        if (c.SSL_CTX_load_verify_locations(ctx, bundle.ptr, null) == 1 and trustStoreHasObjects(ctx)) {
            return;
        }
        c.ERR_clear_error();
    }
    return error.TrustStoreLoadFailed;
}

/// Creates a hardened server `SSL_CTX` with pinned PQ hybrid groups, server preference,
/// and compression disabled.
pub fn createServerCtx(cfg: ServerCtxConfig) !*anyopaque {
    if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
    const ctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.SslCtxInitFailed;
    errdefer c.SSL_CTX_free(ctx);

    const min_proto: u16 = switch (cfg.min_version) {
        .tls1_2 => c.TLS1_2_VERSION,
        .tls1_3 => c.TLS1_3_VERSION,
    };
    if (c.SSL_CTX_set_min_proto_version(ctx, min_proto) != 1) return error.SslCtxInitFailed;
    if (cfg.min_version == .tls1_2) {
        if (c.SSL_CTX_set_cipher_list(ctx, cfg.tls12_cipher_list.ptr) != 1) return error.SslCtxInitFailed;
    }
    _ = c.SSL_CTX_set_options(ctx, c.SSL_OP_NO_COMPRESSION | c.SSL_OP_CIPHER_SERVER_PREFERENCE);
    if (c.SSL_CTX_set1_groups_list(ctx, cfg.groups.ptr) != 1) return error.SslGroupsFailed;
    return @ptrCast(ctx);
}

const SpkiPinStore = struct {
    count: u8,
    pins: [max_spki_pins][32]u8,
};

var spki_pin_ex_index: std.atomic.Value(i32) = std.atomic.Value(i32).init(-1);

fn freeSpkiPinStoreCb(
    _: ?*anyopaque,
    ptr: ?*anyopaque,
    _: ?*c.CRYPTO_EX_DATA,
    _: c_int,
    _: c_long,
    _: ?*anyopaque,
) callconv(.c) void {
    if (comptime !build_options.enable_tls) return;
    if (ptr) |p| {
        const bytes: [*]u8 = @ptrCast(p);
        std.crypto.secureZero(u8, bytes[0..@sizeOf(SpkiPinStore)]);
        c.OPENSSL_free(p);
    }
}

fn getSpkiPinExIndex() !c_int {
    if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
    while (true) {
        const cur = spki_pin_ex_index.load(.acquire);
        if (cur >= 0) return @intCast(cur);
        if (cur == -1) {
            if (spki_pin_ex_index.cmpxchgStrong(-1, -2, .acq_rel, .acquire) == null) {
                const idx = c.SSL_CTX_get_ex_new_index(0, null, null, null, freeSpkiPinStoreCb);
                if (idx < 0) {
                    spki_pin_ex_index.store(-1, .release);
                    return error.SslCtxInitFailed;
                }
                spki_pin_ex_index.store(@intCast(idx), .release);
                return idx;
            }
        }
        std.atomic.spinLoopHint();
    }
}

fn certVerifySpkiPinOnlyCb(store_ctx: ?*c.X509_STORE_CTX, arg: ?*anyopaque) callconv(.c) c_int {
    if (comptime !build_options.enable_tls) return 0;
    const sc = store_ctx orelse return 0;
    const cert = c.X509_STORE_CTX_get0_cert(sc) orelse {
        c.X509_STORE_CTX_set_error(sc, c.X509_V_ERR_APPLICATION_VERIFICATION);
        return 0;
    };
    const pin_store: *const SpkiPinStore = @ptrCast(@alignCast(arg orelse {
        c.X509_STORE_CTX_set_error(sc, c.X509_V_ERR_APPLICATION_VERIFICATION);
        return 0;
    }));
    if (pin_store.count == 0 or pin_store.count > max_spki_pins) {
        c.X509_STORE_CTX_set_error(sc, c.X509_V_ERR_APPLICATION_VERIFICATION);
        return 0;
    }
    const pkey = c.X509_get_pubkey(cert) orelse {
        c.X509_STORE_CTX_set_error(sc, c.X509_V_ERR_APPLICATION_VERIFICATION);
        return 0;
    };
    defer c.EVP_PKEY_free(pkey);
    var der_buf: [2048]u8 = undefined;
    const len_i = c.i2d_PUBKEY(pkey, null);
    if (len_i <= 0 or @as(usize, @intCast(len_i)) > der_buf.len) {
        c.X509_STORE_CTX_set_error(sc, c.X509_V_ERR_APPLICATION_VERIFICATION);
        return 0;
    }
    var ptr: [*c]u8 = &der_buf;
    const written = c.i2d_PUBKEY(pkey, &ptr);
    if (written != len_i) {
        c.X509_STORE_CTX_set_error(sc, c.X509_V_ERR_APPLICATION_VERIFICATION);
        return 0;
    }
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(der_buf[0..@intCast(len_i)], &digest, .{});

    var matched: u8 = 0;
    for (pin_store.pins[0..pin_store.count]) |pin| {
        matched |= @intFromBool(std.crypto.timing_safe.eql([32]u8, digest, pin));
    }
    if (matched == 0) {
        c.X509_STORE_CTX_set_error(sc, c.X509_V_ERR_APPLICATION_VERIFICATION);
        return 0;
    }
    return 1;
}

/// Creates a hardened client `SSL_CTX` with fail-closed peer verification and pinned PQ hybrid groups.
pub fn createClientCtx(cfg: ClientCtxConfig) !*anyopaque {
    if (cfg.trust_mode == .spki_pin_only) {
        if (!cfg.verify_peer or cfg.insecure_skip_verify) return error.InvalidVerifyConfig;
        if (cfg.spki_sha256_pins.len == 0) return error.EmptySpkiPinSet;
        if (cfg.spki_sha256_pins.len > max_spki_pins) return error.TooManySpkiPins;
    } else {
        if (!cfg.verify_peer and !cfg.insecure_skip_verify) return error.InsecureOptInRequired;
        if (cfg.verify_peer and cfg.insecure_skip_verify) return error.InvalidVerifyConfig;
        if (cfg.spki_sha256_pins.len != 0) return error.InvalidVerifyConfig;
    }
    if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;

    const ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxInitFailed;
    errdefer c.SSL_CTX_free(ctx);

    const min_proto: u16 = switch (cfg.min_version) {
        .tls1_2 => c.TLS1_2_VERSION,
        .tls1_3 => c.TLS1_3_VERSION,
    };
    if (c.SSL_CTX_set_min_proto_version(ctx, min_proto) != 1) return error.SslCtxInitFailed;
    if (cfg.min_version == .tls1_2) {
        if (c.SSL_CTX_set_cipher_list(ctx, cfg.tls12_cipher_list.ptr) != 1) return error.SslCtxInitFailed;
    }
    var ssl_opts: u32 = c.SSL_OP_NO_COMPRESSION;
    if (cfg.disable_session_resumption) {
        ssl_opts |= c.SSL_OP_NO_TICKET;
    }
    _ = c.SSL_CTX_set_options(ctx, ssl_opts);
    if (cfg.disable_session_resumption) {
        _ = c.SSL_CTX_set_session_cache_mode(ctx, c.SSL_SESS_CACHE_OFF);
        if (@hasDecl(c, "SSL_CTX_set_early_data_enabled")) {
            c.SSL_CTX_set_early_data_enabled(ctx, 0);
        }
    }
    _ = c.SSL_CTX_set_mode(ctx, c.SSL_MODE_ENABLE_PARTIAL_WRITE);
    if (c.SSL_CTX_set1_groups_list(ctx, cfg.groups.ptr) != 1) return error.SslGroupsFailed;

    if (cfg.trust_mode == .spki_pin_only) {
        const ex_idx = try getSpkiPinExIndex();
        const raw_store = c.OPENSSL_malloc(@sizeOf(SpkiPinStore)) orelse return error.OutOfMemory;
        const store: *SpkiPinStore = @ptrCast(@alignCast(raw_store));
        store.* = .{ .count = @intCast(cfg.spki_sha256_pins.len), .pins = @splat(@splat(0)) };
        for (cfg.spki_sha256_pins, 0..) |pin, i| {
            store.pins[i] = pin;
        }
        if (c.SSL_CTX_set_ex_data(ctx, ex_idx, raw_store) != 1) {
            c.OPENSSL_free(raw_store);
            return error.SslCtxInitFailed;
        }
        c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_PEER, null);
        c.SSL_CTX_set_cert_verify_callback(ctx, certVerifySpkiPinOnlyCb, raw_store);
    } else if (cfg.verify_peer) {
        if (cfg.use_default_verify_paths) {
            try loadSystemTrustStore(ctx);
        }
        c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_PEER, null);
    } else {
        c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_NONE, null);
    }
    return @ptrCast(ctx);
}

pub fn freeCtx(ctx_raw: *anyopaque) void {
    if (comptime !build_options.enable_tls) return;
    const ctx: *c.SSL_CTX = @ptrCast(@alignCast(ctx_raw));
    c.SSL_CTX_free(ctx);
}

/// Binds the requested DNS hostname or IP literal to an `SSL` handle:
/// - Rejects empty, overly long, or NUL-containing names fail-closed.
/// - For DNS names: sets SNI and, when `verify_identity` is true, `SSL_set1_host`
///   with `X509_CHECK_FLAG_NEVER_CHECK_SUBJECT` (requiring a `dNSName` SAN, never Subject CN).
/// - For IP literals: omits SNI (RFC 6066 §3) and, when `verify_identity` is true,
///   verifies the `iPAddress` SAN via `X509_VERIFY_PARAM_set1_ip_asc`.
pub fn bindPeerIdentity(ssl_raw: *anyopaque, server_name: []const u8, verify_identity: bool) !void {
    if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
    if (server_name.len == 0 or server_name.len >= 256) return error.SslSetHostFailed;
    if (std.mem.indexOfScalar(u8, server_name, 0) != null) return error.SslSetHostFailed;
    const ssl: *c.SSL = @ptrCast(@alignCast(ssl_raw));

    if (isIpLiteral(server_name)) {
        if (!verify_identity) return;
        const raw_ip = if (server_name.len >= 2 and server_name[0] == '[' and server_name[server_name.len - 1] == ']')
            server_name[1 .. server_name.len - 1]
        else
            server_name;
        if (raw_ip.len == 0 or raw_ip.len >= 64) return error.SslSetHostFailed;
        var ip_z: [64:0]u8 = @splat(0);
        @memcpy(ip_z[0..raw_ip.len], raw_ip);
        ip_z[raw_ip.len] = 0;
        const param = c.SSL_get0_param(ssl) orelse return error.SslSetHostFailed;
        if (c.X509_VERIFY_PARAM_set1_ip_asc(param, &ip_z) != 1) return error.SslSetHostFailed;
    } else {
        var host_z: [256:0]u8 = @splat(0);
        @memcpy(host_z[0..server_name.len], server_name);
        host_z[server_name.len] = 0;
        if (c.SSL_set_tlsext_host_name(ssl, &host_z) != 1) return error.SslSetHostFailed;
        if (verify_identity) {
            const param = c.SSL_get0_param(ssl) orelse return error.SslSetHostFailed;
            c.X509_VERIFY_PARAM_set_hostflags(param, c.X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
            if (c.SSL_set1_host(ssl, &host_z) != 1) return error.SslSetHostFailed;
        }
    }
}

/// Returns the negotiated TLS key-exchange group ID (e.g. `0x11EC` for `X25519MLKEM768`), or 0 if unavailable.
pub fn negotiatedGroupId(ssl_raw: *const anyopaque) u16 {
    if (comptime !build_options.enable_tls) return 0;
    const ssl: *const c.SSL = @ptrCast(@alignCast(ssl_raw));
    return c.SSL_get_group_id(ssl);
}

/// Returns the human-readable name for a TLS key-exchange group ID, or `null` if unknown.
pub fn negotiatedGroupName(group_id: u16) ?[]const u8 {
    if (comptime !build_options.enable_tls) return null;
    if (group_id == 0) return null;
    const name_c = c.SSL_get_group_name(group_id) orelse return null;
    return std.mem.span(name_c);
}

pub fn isHybridPqGroup(group_id: u16) bool {
    return group_id == hybrid_x25519_mlkem768_id;
}

pub const alpn_protocol_bytes_max: usize = 255;

/// Wire-encoded single ALPN protocol (`[len][protocol_bytes]`, RFC 7301 §3.1).
pub const AlpnWire = struct {
    buf: [alpn_protocol_bytes_max + 1]u8 = @splat(0),
    len: u16 = 0,

    pub fn isValid(self: *const AlpnWire) bool {
        return self.len >= 2 and self.len <= self.buf.len and self.buf[0] == self.len - 1;
    }

    pub fn wireBytes(self: *const AlpnWire) []const u8 {
        if (!self.isValid()) return "";
        return self.buf[0..self.len];
    }

    pub fn protocol(self: *const AlpnWire) []const u8 {
        if (!self.isValid()) return "";
        return self.buf[1..self.len];
    }
};

/// Validates and wire-encodes a single non-empty ALPN protocol identifier (`1..255` bytes).
pub fn encodeAlpnProtocol(proto: []const u8) error{InvalidAlpnProtocol}!AlpnWire {
    if (proto.len == 0 or proto.len > alpn_protocol_bytes_max) return error.InvalidAlpnProtocol;
    var wire = AlpnWire{ .len = @intCast(proto.len + 1) };
    wire.buf[0] = @intCast(proto.len);
    @memcpy(wire.buf[1 .. 1 + proto.len], proto);
    return wire;
}

fn alpnSelectExactCb(
    _: ?*c.SSL,
    out: [*c][*c]const u8,
    outlen: [*c]u8,
    in: [*c]const u8,
    inlen: c_uint,
    arg: ?*anyopaque,
) callconv(.c) c_int {
    if (comptime !build_options.enable_tls) return c.SSL_TLSEXT_ERR_ALERT_FATAL;
    const wire: *const AlpnWire = @ptrCast(@alignCast(arg orelse return c.SSL_TLSEXT_ERR_ALERT_FATAL));
    if (!wire.isValid()) return c.SSL_TLSEXT_ERR_ALERT_FATAL;
    const rc = c.SSL_select_next_proto(
        @ptrCast(out),
        outlen,
        &wire.buf,
        wire.len,
        in,
        inlen,
    );
    if (rc == c.OPENSSL_NPN_NEGOTIATED) return c.SSL_TLSEXT_ERR_OK;
    return c.SSL_TLSEXT_ERR_ALERT_FATAL;
}

fn clientHelloRequireAlpnCb(
    ssl: ?*c.SSL,
    al: ?*c_int,
    _: ?*anyopaque,
) callconv(.c) c_int {
    if (comptime !build_options.enable_tls) {
        if (al) |a| a.* = c.SSL_AD_NO_APPLICATION_PROTOCOL;
        return c.SSL_CLIENT_HELLO_ERROR;
    }
    const s = ssl orelse {
        if (al) |a| a.* = c.SSL_AD_NO_APPLICATION_PROTOCOL;
        return c.SSL_CLIENT_HELLO_ERROR;
    };
    var ext_ptr: [*c]const u8 = null;
    var ext_len: usize = 0;
    if (c.SSL_client_hello_get0_ext(s, c.TLSEXT_TYPE_application_layer_protocol_negotiation, &ext_ptr, &ext_len) != 1 or ext_len == 0) {
        if (al) |a| a.* = c.SSL_AD_NO_APPLICATION_PROTOCOL;
        return c.SSL_CLIENT_HELLO_ERROR;
    }
    return c.SSL_CLIENT_HELLO_SUCCESS;
}

/// Configures a server `SSL_CTX` to require the ALPN extension in ClientHello, select only
/// `wire.protocol()`, and fail closed with a fatal `no_application_protocol` alert on omission
/// or mismatch. Callers must keep `wire` at a stable address for the lifetime of `ctx_raw`, and
/// should also verify `selectedAlpn(ssl)` after handshake completion as defense-in-depth.
pub fn setServerAlpnExact(ctx_raw: *anyopaque, wire: *const AlpnWire) void {
    if (comptime !build_options.enable_tls) return;
    const ctx: *c.SSL_CTX = @ptrCast(@alignCast(ctx_raw));
    c.SSL_CTX_set_client_hello_cb(ctx, clientHelloRequireAlpnCb, null);
    c.SSL_CTX_set_alpn_select_cb(ctx, alpnSelectExactCb, @ptrCast(@constCast(wire)));
}

/// Configures a client `SSL` handle to offer a single exact ALPN protocol.
pub fn setClientAlpn(ssl_raw: *anyopaque, proto: []const u8) !void {
    const wire = try encodeAlpnProtocol(proto);
    if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
    const ssl: *c.SSL = @ptrCast(@alignCast(ssl_raw));
    if (c.SSL_set_alpn_protos(ssl, &wire.buf, wire.len) != 0) return error.SslAlpnFailed;
}

/// Returns the negotiated ALPN protocol on `ssl_raw`, or an empty slice if none was negotiated.
pub fn selectedAlpn(ssl_raw: *const anyopaque) []const u8 {
    if (comptime !build_options.enable_tls) return "";
    const ssl: *const c.SSL = @ptrCast(@alignCast(ssl_raw));
    var proto_ptr: [*c]const u8 = null;
    var proto_len: c_uint = 0;
    c.SSL_get0_alpn_selected(ssl, &proto_ptr, &proto_len);
    if (proto_len == 0 or proto_ptr == null) return "";
    return proto_ptr[0..proto_len];
}

test "tls.ctx isIpLiteral classifies IPv4, IPv6, and DNS hostnames" {
    try std.testing.expect(isIpLiteral("127.0.0.1"));
    try std.testing.expect(isIpLiteral("192.168.1.10"));
    try std.testing.expect(isIpLiteral("::1"));
    try std.testing.expect(isIpLiteral("[::1]"));
    try std.testing.expect(!isIpLiteral("localhost"));
    try std.testing.expect(!isIpLiteral("api.example.com"));
    try std.testing.expect(!isIpLiteral("127.0.0.999"));
    try std.testing.expect(!isIpLiteral(""));
}

test "tls.ctx createClientCtx validates all four verify_peer/insecure_skip_verify combinations" {
    // (false, false) -> InsecureOptInRequired
    try std.testing.expectError(
        error.InsecureOptInRequired,
        createClientCtx(.{ .verify_peer = false, .insecure_skip_verify = false }),
    );
    // (true, true) -> InvalidVerifyConfig (contradictory flags must fail closed)
    try std.testing.expectError(
        error.InvalidVerifyConfig,
        createClientCtx(.{ .verify_peer = true, .insecure_skip_verify = true }),
    );
    if (comptime !build_options.enable_tls) return;

    // (false, true) -> explicit insecure opt-in sets SSL_VERIFY_NONE
    const insecure_raw = try createClientCtx(.{ .verify_peer = false, .insecure_skip_verify = true });
    defer freeCtx(insecure_raw);
    const insecure_ctx: *c.SSL_CTX = @ptrCast(@alignCast(insecure_raw));
    try std.testing.expectEqual(@as(c_int, c.SSL_VERIFY_NONE), c.SSL_CTX_get_verify_mode(insecure_ctx));

    // (true, false) -> fail-closed peer verification sets SSL_VERIFY_PEER
    const secure_raw = try createClientCtx(.{
        .verify_peer = true,
        .insecure_skip_verify = false,
        .use_default_verify_paths = false,
    });
    defer freeCtx(secure_raw);
    const secure_ctx: *c.SSL_CTX = @ptrCast(@alignCast(secure_raw));
    try std.testing.expectEqual(@as(c_int, c.SSL_VERIFY_PEER), c.SSL_CTX_get_verify_mode(secure_ctx));
    try std.testing.expect(!trustStoreHasObjects(secure_ctx));

    // Default (true, false, use_default_verify_paths = true) loads OS trust store roots.
    const default_raw = try createClientCtx(.{});
    defer freeCtx(default_raw);
    const default_ctx: *c.SSL_CTX = @ptrCast(@alignCast(default_raw));
    try std.testing.expectEqual(@as(c_int, c.SSL_VERIFY_PEER), c.SSL_CTX_get_verify_mode(default_ctx));
    try std.testing.expect(trustStoreHasObjects(default_ctx));

    // spki_pin_only rejects verify_peer=false or insecure_skip_verify=true, and sets SSL_VERIFY_PEER without OS roots.
    try std.testing.expectError(
        error.InvalidVerifyConfig,
        createClientCtx(.{ .trust_mode = .spki_pin_only, .verify_peer = false, .insecure_skip_verify = false }),
    );
    const sample_pins = [_][32]u8{@splat(0x42)};
    const too_many_pins: [max_spki_pins + 1][32]u8 = @splat(@splat(0x42));
    try std.testing.expectError(
        error.InvalidVerifyConfig,
        createClientCtx(.{ .trust_mode = .spki_pin_only, .verify_peer = false, .insecure_skip_verify = true, .spki_sha256_pins = &sample_pins }),
    );
    try std.testing.expectError(
        error.InvalidVerifyConfig,
        createClientCtx(.{ .trust_mode = .spki_pin_only, .verify_peer = true, .insecure_skip_verify = true, .spki_sha256_pins = &sample_pins }),
    );
    try std.testing.expectError(
        error.EmptySpkiPinSet,
        createClientCtx(.{ .trust_mode = .spki_pin_only }),
    );
    try std.testing.expectError(
        error.TooManySpkiPins,
        createClientCtx(.{ .trust_mode = .spki_pin_only, .spki_sha256_pins = &too_many_pins }),
    );
    try std.testing.expectError(
        error.InvalidVerifyConfig,
        createClientCtx(.{ .trust_mode = .ca_and_hostname, .spki_sha256_pins = &sample_pins }),
    );
    const pin_only_raw = try createClientCtx(.{ .trust_mode = .spki_pin_only, .spki_sha256_pins = &sample_pins });
    defer freeCtx(pin_only_raw);
    const pin_only_ctx: *c.SSL_CTX = @ptrCast(@alignCast(pin_only_raw));
    try std.testing.expectEqual(@as(c_int, c.SSL_VERIFY_PEER), c.SSL_CTX_get_verify_mode(pin_only_ctx));
    try std.testing.expect(!trustStoreHasObjects(pin_only_ctx));
}

test "tls.ctx bindPeerIdentity rejects embedded NUL bytes for DNS and IP inputs" {
    if (comptime !build_options.enable_tls) return;
    const cli_raw = try createClientCtx(.{ .verify_peer = false, .insecure_skip_verify = true });
    defer freeCtx(cli_raw);
    const cli_ctx: *c.SSL_CTX = @ptrCast(@alignCast(cli_raw));
    const ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(ssl);

    try std.testing.expectError(error.SslSetHostFailed, bindPeerIdentity(ssl, "localhost\x00evil.example", true));
    try std.testing.expectError(error.SslSetHostFailed, bindPeerIdentity(ssl, "localhost\x00evil.example", false));
    try std.testing.expectError(error.SslSetHostFailed, bindPeerIdentity(ssl, "127.0.0.1\x00:evil", true));
    try std.testing.expectError(error.SslSetHostFailed, bindPeerIdentity(ssl, "[::1]\x00evil", true));
}

test "tls.ctx createServerCtx enables server preference and pins PQ hybrid group list" {
    if (comptime !build_options.enable_tls) return;
    const srv = try createServerCtx(.{});
    defer freeCtx(srv);
    const srv_ctx: *c.SSL_CTX = @ptrCast(@alignCast(srv));
    try std.testing.expect((c.SSL_CTX_get_options(srv_ctx) & c.SSL_OP_CIPHER_SERVER_PREFERENCE) != 0);
    const cli = try createClientCtx(.{ .verify_peer = false, .insecure_skip_verify = true });
    defer freeCtx(cli);
    try std.testing.expect(isHybridPqGroup(hybrid_x25519_mlkem768_id));
    if (negotiatedGroupName(hybrid_x25519_mlkem768_id)) |name| {
        try std.testing.expect(std.mem.indexOf(u8, name, "MLKEM768") != null);
    }
}

test "createClientCtx with use_default_verify_paths=false starts with an empty trust store" {
    if (comptime !build_options.enable_tls) return;
    const ctx_raw = try createClientCtx(.{
        .verify_peer = true,
        .use_default_verify_paths = false,
    });
    defer freeCtx(ctx_raw);
    const ctx: *c.SSL_CTX = @ptrCast(@alignCast(ctx_raw));
    try std.testing.expect(!trustStoreHasObjects(ctx));
}

test "createClientCtx with disable_session_resumption disables tickets and session cache" {
    if (comptime !build_options.enable_tls) return;
    const ctx_raw = try createClientCtx(.{
        .verify_peer = true,
        .use_default_verify_paths = false,
        .disable_session_resumption = true,
    });
    defer freeCtx(ctx_raw);
    const ctx: *c.SSL_CTX = @ptrCast(@alignCast(ctx_raw));
    try std.testing.expect((c.SSL_CTX_get_options(ctx) & c.SSL_OP_NO_TICKET) != 0);
    try std.testing.expectEqual(@as(c_long, c.SSL_SESS_CACHE_OFF), c.SSL_CTX_get_session_cache_mode(ctx));
}

test "tls.ctx encodeAlpnProtocol validates length bounds and wire format" {
    try std.testing.expectError(error.InvalidAlpnProtocol, encodeAlpnProtocol(""));
    const too_long: [256]u8 = @splat('a');
    try std.testing.expectError(error.InvalidAlpnProtocol, encodeAlpnProtocol(&too_long));

    const w = try encodeAlpnProtocol("proto/2");
    try std.testing.expectEqual(@as(u16, 8), w.len);
    try std.testing.expectEqualStrings("\x07proto/2", w.wireBytes());
    try std.testing.expectEqualStrings("proto/2", w.protocol());

    const max_ok: [255]u8 = @splat('b');
    const w_max = try encodeAlpnProtocol(&max_ok);
    try std.testing.expectEqual(@as(u16, 256), w_max.len);
    try std.testing.expectEqual(@as(u8, 255), w_max.buf[0]);
    try std.testing.expectEqualStrings(&max_ok, w_max.protocol());

    // Malformed / directly constructed AlpnWire instances fail closed.
    const empty_wire = AlpnWire{};
    try std.testing.expect(!empty_wire.isValid());
    try std.testing.expectEqualStrings("", empty_wire.wireBytes());
    try std.testing.expectEqualStrings("", empty_wire.protocol());

    const short_wire = AlpnWire{ .len = 1 };
    try std.testing.expect(!short_wire.isValid());
    try std.testing.expectEqualStrings("", short_wire.wireBytes());
    try std.testing.expectEqualStrings("", short_wire.protocol());

    const overlong_wire = AlpnWire{ .len = 300 };
    try std.testing.expect(!overlong_wire.isValid());
    try std.testing.expectEqualStrings("", overlong_wire.wireBytes());
    try std.testing.expectEqualStrings("", overlong_wire.protocol());

    var multi_wire = AlpnWire{ .len = 12 };
    @memcpy(multi_wire.buf[0..12], "\x02h2\x08http/1.1");
    try std.testing.expect(!multi_wire.isValid());
    try std.testing.expectEqualStrings("", multi_wire.wireBytes());
    try std.testing.expectEqualStrings("", multi_wire.protocol());

    if (comptime build_options.enable_tls) {
        var out_ptr: [*c]const u8 = null;
        var out_len: u8 = 0;
        const client_offer = "\x02h2\x08http/1.1";
        try std.testing.expectEqual(
            @as(c_int, c.SSL_TLSEXT_ERR_ALERT_FATAL),
            alpnSelectExactCb(null, &out_ptr, &out_len, client_offer.ptr, client_offer.len, @ptrCast(@constCast(&overlong_wire))),
        );
        try std.testing.expectEqual(
            @as(c_int, c.SSL_TLSEXT_ERR_ALERT_FATAL),
            alpnSelectExactCb(null, &out_ptr, &out_len, client_offer.ptr, client_offer.len, @ptrCast(@constCast(&multi_wire))),
        );
    }
}
