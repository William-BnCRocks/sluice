//! ctx: Single-door AWS-LC TLS context and peer-identity factory.
//! Centralizes minimum TLS version, curated TLS 1.2 ECDHE AEAD ciphers,
//! post-quantum hybrid key-exchange group pinning (`X25519MLKEM768:X25519:P-256`),
//! fail-closed peer verification, and DNS/IP SAN identity binding across all
//! Sluice TLS surfaces (HTTP/1.1, HTTP/2, QUIC/HTTP/3, and clients).

const std = @import("std");
const build_options = @import("build_options");

const c = if (build_options.enable_tls) @import("tls_c") else struct {};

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

pub const ServerCtxConfig = struct {
    min_version: MinVersion = .tls1_3,
    tls12_cipher_list: [:0]const u8 = default_tls12_cipher_list,
    groups: [:0]const u8 = default_pq_groups,
};

pub const ClientCtxConfig = struct {
    min_version: MinVersion = .tls1_3,
    tls12_cipher_list: [:0]const u8 = default_tls12_cipher_list,
    groups: [:0]const u8 = default_pq_groups,
    /// Fail-closed by default. To disable peer verification, callers must set both
    /// `verify_peer = false` and `insecure_skip_verify = true`.
    verify_peer: bool = true,
    /// Load platform default trust anchors when `verify_peer` is true and no custom CA replaces them.
    use_default_verify_paths: bool = true,
    /// Explicit opt-in required to construct a non-verifying client context.
    insecure_skip_verify: bool = false,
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

/// Pins the TLS key-exchange group list on an existing `SSL_CTX` (e.g., QUIC contexts).
pub fn pinGroups(ctx_raw: *anyopaque, groups: [:0]const u8) !void {
    if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
    const ctx: *c.SSL_CTX = @ptrCast(@alignCast(ctx_raw));
    if (c.SSL_CTX_set1_groups_list(ctx, groups.ptr) != 1) return error.SslGroupsFailed;
}

/// Creates a hardened server `SSL_CTX` with pinned PQ hybrid groups and compression disabled.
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
    _ = c.SSL_CTX_set_options(ctx, c.SSL_OP_NO_COMPRESSION);
    if (c.SSL_CTX_set1_groups_list(ctx, cfg.groups.ptr) != 1) return error.SslGroupsFailed;
    return @ptrCast(ctx);
}

/// Creates a hardened client `SSL_CTX` with fail-closed peer verification and pinned PQ hybrid groups.
pub fn createClientCtx(cfg: ClientCtxConfig) !*anyopaque {
    if (!cfg.verify_peer and !cfg.insecure_skip_verify) return error.InsecureOptInRequired;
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
    _ = c.SSL_CTX_set_options(ctx, c.SSL_OP_NO_COMPRESSION);
    _ = c.SSL_CTX_set_mode(ctx, c.SSL_MODE_ENABLE_PARTIAL_WRITE);
    if (c.SSL_CTX_set1_groups_list(ctx, cfg.groups.ptr) != 1) return error.SslGroupsFailed;

    if (cfg.verify_peer and !cfg.insecure_skip_verify) {
        if (cfg.use_default_verify_paths and c.SSL_CTX_set_default_verify_paths(ctx) != 1) {
            return error.TrustStoreLoadFailed;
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
/// - For DNS names: sets SNI and, when `verify_identity` is true, `SSL_set1_host`.
/// - For IP literals: omits SNI (RFC 6066 §3) and, when `verify_identity` is true,
///   verifies the `iPAddress` SAN via `X509_VERIFY_PARAM_set1_ip_asc`.
pub fn bindPeerIdentity(ssl_raw: *anyopaque, server_name: []const u8, verify_identity: bool) !void {
    if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
    if (server_name.len == 0 or server_name.len >= 256) return error.SslSetHostFailed;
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
        if (verify_identity and c.SSL_set1_host(ssl, &host_z) != 1) return error.SslSetHostFailed;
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

test "tls.ctx createClientCtx fails closed without explicit insecure opt-in" {
    try std.testing.expectError(
        error.InsecureOptInRequired,
        createClientCtx(.{ .verify_peer = false, .insecure_skip_verify = false }),
    );
}

test "tls.ctx createServerCtx and createClientCtx pin PQ hybrid group list" {
    if (comptime !build_options.enable_tls) return;
    const srv = try createServerCtx(.{});
    defer freeCtx(srv);
    const cli = try createClientCtx(.{ .verify_peer = false, .insecure_skip_verify = true });
    defer freeCtx(cli);
    try std.testing.expect(isHybridPqGroup(hybrid_x25519_mlkem768_id));
    if (negotiatedGroupName(hybrid_x25519_mlkem768_id)) |name| {
        try std.testing.expect(std.mem.indexOf(u8, name, "MLKEM768") != null);
    }
}
