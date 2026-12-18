//! identity: Deterministic, domain-separated public identity digests for AWS-LC
//! server TLS contexts. Measures only installed public material (leaf and extra
//! chain DER digests, a protocol version floor below TLS 1.3 with its cipher
//! suites, effective client-auth verify policy, verification params,
//! effective trust store object sequence, and client CA hint wire order); never
//! touches private keys or session secrets, and fails closed when relevant
//! policy cannot be measured.

const std = @import("std");
const build_options = @import("build_options");

const c = if (build_options.enable_tls) @import("tls_c") else struct {};

pub const Error = error{IdentityUnavailable};

/// Domain separator for a single server `SSL_CTX` public identity digest.
pub const server_ctx_domain: []const u8 = "sluice.tls.server_ctx_identity.v1\x00";

/// Maximum intermediate certificates hashed per server `SSL_CTX`.
pub const max_chain_certs: usize = 64;

/// Maximum objects hashed from a client-auth `X509_STORE`.
pub const max_trust_store_objects: usize = 512;

/// Maximum distinguished names hashed from `SSL_CTX_get_client_CA_list`.
pub const max_client_ca_names: usize = 512;

/// Maximum cipher suites hashed for a context that accepts versions below TLS 1.3.
pub const max_cipher_suites: usize = 64;

fn updateU32(hasher: *std.crypto.hash.sha2.Sha256, value: u32) void {
    var buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &buf, value, .big);
    hasher.update(&buf);
}

fn updateI32(hasher: *std.crypto.hash.sha2.Sha256, value: i32) void {
    updateU32(hasher, @bitCast(value));
}

fn updateU64(hasher: *std.crypto.hash.sha2.Sha256, value: u64) void {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, value, .big);
    hasher.update(&buf);
}

fn hashX509(cert: *const c.X509) Error![32]u8 {
    var digest: [32]u8 = undefined;
    var digest_len: c_uint = 0;
    if (c.X509_digest(cert, c.EVP_sha256(), &digest, &digest_len) != 1 or digest_len != digest.len) {
        return error.IdentityUnavailable;
    }
    return digest;
}

fn hashX509Crl(crl: *const c.X509_CRL) Error![32]u8 {
    var digest: [32]u8 = undefined;
    var digest_len: c_uint = 0;
    if (c.X509_CRL_digest(crl, c.EVP_sha256(), &digest, &digest_len) != 1 or digest_len != digest.len) {
        return error.IdentityUnavailable;
    }
    return digest;
}

fn hashX509Name(name: *const c.X509_NAME) Error![32]u8 {
    var digest: [32]u8 = undefined;
    var digest_len: c_uint = 0;
    if (c.X509_NAME_digest(name, c.EVP_sha256(), &digest, &digest_len) != 1 or digest_len != digest.len) {
        return error.IdentityUnavailable;
    }
    return digest;
}

/// Computes a deterministic, domain-separated SHA-256 digest of the installed
/// public identity and effective client-auth/trust policy of a server `SSL_CTX`:
/// - Leaf certificate DER SHA-256
/// - Extra chain certificate DER SHA-256s in wire presentation order
/// - Protocol version range and configured cipher suite IDs in preference
///   order, only when the context is not pinned to TLS 1.3 alone, so a
///   TLS 1.3-only context keeps the same digest it had before the range was
///   measured while contexts with different floors never share a digest
/// - Effective client verification mode, verify depth, `SSL_CTX` & `X509_STORE`
///   verification parameters, trust store objects (X.509 certificates and CRLs)
///   in AWS-LC's effective sorted lookup order (preserving priority and
///   duplicates among same-subject entries and remaining stable before and
///   after lookups), and client CA list distinguished-name DER SHA-256s in
///   configured wire presentation order including duplicates (when peer
///   verification is enabled)
///
/// Fails closed with `error.IdentityUnavailable` when TLS is disabled, no leaf
/// is installed, the cipher suite list cannot be read or exceeds its bound,
/// unrecognized verify flags, explicit check-time verification
/// (`X509_V_FLAG_USE_CHECK_TIME`), or unmeasurable callbacks are set, an
/// unknown or null store object is present, or bounded limits are exceeded.
/// Readback does not mutate the live `X509_STORE` stack.
pub fn serverCtxDigest(ctx_raw: *const anyopaque) Error![32]u8 {
    if (comptime !build_options.enable_tls) return error.IdentityUnavailable;
    const ctx: *const c.SSL_CTX = @ptrCast(@alignCast(ctx_raw));

    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update(server_ctx_domain);

    // 1. Installed leaf certificate DER SHA-256.
    const leaf = c.SSL_CTX_get0_certificate(ctx) orelse return error.IdentityUnavailable;
    const leaf_digest = try hashX509(leaf);
    hasher.update("leaf_sha256\x00");
    hasher.update(&leaf_digest);

    // 2. Installed extra chain certificates in presentation order.
    var chain: ?*c.struct_stack_st_X509 = null;
    if (c.SSL_CTX_get0_chain_certs(ctx, &chain) != 1) return error.IdentityUnavailable;
    const chain_count: usize = if (chain) |sk| c.sk_X509_num(sk) else 0;
    if (chain_count > max_chain_certs) return error.IdentityUnavailable;
    hasher.update("chain_sha256\x00");
    updateU32(&hasher, @intCast(chain_count));
    if (chain) |sk| {
        for (0..chain_count) |i| {
            const cert = c.sk_X509_value(sk, i) orelse return error.IdentityUnavailable;
            const cert_digest = try hashX509(cert);
            hasher.update(&cert_digest);
        }
    }

    // 3. Protocol version range, measured only when it differs from TLS 1.3 alone.
    try updateProtocolPolicy(&hasher, ctx);

    // 4. Effective client authentication mode and trust policy.
    const verify_mode = c.SSL_CTX_get_verify_mode(ctx);
    const known_flags: c_int = c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT | c.SSL_VERIFY_CLIENT_ONCE;
    if ((verify_mode & ~known_flags) != 0) return error.IdentityUnavailable;
    if (c.SSL_CTX_get_verify_callback(ctx) != null) return error.IdentityUnavailable;

    const peer_enabled = (verify_mode & c.SSL_VERIFY_PEER) != 0;
    hasher.update("client_auth\x00");
    if (!peer_enabled) {
        if (verify_mode != 0) return error.IdentityUnavailable;
        hasher.update(&.{0});
        return hasher.finalResult();
    }

    hasher.update(&.{1});
    var canonical_flags: u32 = 1; // bit 0: SSL_VERIFY_PEER
    if ((verify_mode & c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT) != 0) canonical_flags |= 2;
    if (c.SSL_VERIFY_CLIENT_ONCE != 0 and (verify_mode & c.SSL_VERIFY_CLIENT_ONCE) != 0) canonical_flags |= 4;
    updateU32(&hasher, canonical_flags);

    const verify_depth: i32 = std.math.cast(i32, c.SSL_CTX_get_verify_depth(ctx)) orelse return error.IdentityUnavailable;
    updateI32(&hasher, verify_depth);

    const ctx_param = c.SSL_CTX_get0_param(@constCast(ctx)) orelse return error.IdentityUnavailable;
    const ctx_param_flags = c.X509_VERIFY_PARAM_get_flags(ctx_param);
    if ((ctx_param_flags & c.X509_V_FLAG_USE_CHECK_TIME) != 0) return error.IdentityUnavailable;
    updateU64(&hasher, @intCast(ctx_param_flags));
    const ctx_param_depth: i32 = std.math.cast(i32, c.X509_VERIFY_PARAM_get_depth(ctx_param)) orelse return error.IdentityUnavailable;
    updateI32(&hasher, ctx_param_depth);
    updateU32(&hasher, @intCast(c.X509_VERIFY_PARAM_get_hostflags(ctx_param)));

    const store = c.SSL_CTX_get_cert_store(ctx) orelse return error.IdentityUnavailable;
    if (c.X509_STORE_get_verify_cb(store) != null) return error.IdentityUnavailable;
    if (c.X509_STORE_get_lookup_crls(store) != null) return error.IdentityUnavailable;

    const store_param = c.X509_STORE_get0_param(store) orelse return error.IdentityUnavailable;
    const store_param_flags = c.X509_VERIFY_PARAM_get_flags(store_param);
    if ((store_param_flags & c.X509_V_FLAG_USE_CHECK_TIME) != 0) return error.IdentityUnavailable;
    updateU64(&hasher, @intCast(store_param_flags));
    const store_param_depth: i32 = std.math.cast(i32, c.X509_VERIFY_PARAM_get_depth(store_param)) orelse return error.IdentityUnavailable;
    updateI32(&hasher, store_param_depth);
    updateU32(&hasher, @intCast(c.X509_VERIFY_PARAM_get_hostflags(store_param)));

    {
        if (c.X509_STORE_lock(store) != 1) return error.IdentityUnavailable;
        defer _ = c.X509_STORE_unlock(store);

        const objs = c.X509_STORE_get0_objects(store) orelse return error.IdentityUnavailable;
        const raw_count = c.sk_X509_OBJECT_num(objs);
        if (raw_count > max_trust_store_objects) return error.IdentityUnavailable;

        // Validate every entry before sorting so unrecognized or null objects
        // fail closed cleanly.
        for (0..raw_count) |i| {
            const obj = c.sk_X509_OBJECT_value(objs, i) orelse return error.IdentityUnavailable;
            switch (c.X509_OBJECT_get_type(obj)) {
                c.X509_LU_X509 => if (c.X509_OBJECT_get0_X509(obj) == null) return error.IdentityUnavailable,
                c.X509_LU_CRL => if (c.X509_OBJECT_get0_X509_CRL(obj) == null) return error.IdentityUnavailable,
                else => return error.IdentityUnavailable,
            }
        }

        // AWS-LC lazily sorts X509_STORE.objs by (type, subject/issuer name) on
        // first lookup. When unsorted, sort a shallow duplicate under the store
        // lock using AWS-LC's comparator so readback never mutates the live store
        // while still matching the exact effective post-lookup sequence.
        var dup_objs: ?*c.struct_stack_st_X509_OBJECT = null;
        defer if (dup_objs) |dup| c.sk_X509_OBJECT_free(dup);

        const effective_objs = if (c.sk_X509_OBJECT_is_sorted(objs) == 1) objs else blk: {
            const dup = c.sk_X509_OBJECT_dup(objs) orelse return error.IdentityUnavailable;
            dup_objs = dup;
            c.sk_X509_OBJECT_sort(dup);
            if (c.sk_X509_OBJECT_is_sorted(dup) != 1) return error.IdentityUnavailable;
            break :blk dup;
        };

        hasher.update("trust_objects\x00");
        updateU32(&hasher, @intCast(raw_count));
        for (0..raw_count) |i| {
            const obj = c.sk_X509_OBJECT_value(effective_objs, i) orelse return error.IdentityUnavailable;
            switch (c.X509_OBJECT_get_type(obj)) {
                c.X509_LU_X509 => {
                    const cert = c.X509_OBJECT_get0_X509(obj) orelse return error.IdentityUnavailable;
                    const digest = try hashX509(cert);
                    hasher.update(&.{1});
                    hasher.update(&digest);
                },
                c.X509_LU_CRL => {
                    const crl = c.X509_OBJECT_get0_X509_CRL(obj) orelse return error.IdentityUnavailable;
                    const digest = try hashX509Crl(crl);
                    hasher.update(&.{2});
                    hasher.update(&digest);
                },
                else => return error.IdentityUnavailable,
            }
        }
    }

    hasher.update("client_ca_names\x00");
    if (c.SSL_CTX_get_client_CA_list(ctx)) |ca_list| {
        const raw_names = c.sk_X509_NAME_num(ca_list);
        if (raw_names > max_client_ca_names) return error.IdentityUnavailable;
        updateU32(&hasher, @intCast(raw_names));
        for (0..raw_names) |i| {
            const name = c.sk_X509_NAME_value(ca_list, i) orelse return error.IdentityUnavailable;
            const name_digest = try hashX509Name(name);
            hasher.update(&name_digest);
        }
    } else {
        updateU32(&hasher, 0);
    }

    return hasher.finalResult();
}

fn updateProtocolPolicy(hasher: *std.crypto.hash.sha2.Sha256, ctx: *const c.SSL_CTX) Error!void {
    // Zero reports the library default bound; measure the bound it stands for.
    const raw_min = c.SSL_CTX_get_min_proto_version(ctx);
    const raw_max = c.SSL_CTX_get_max_proto_version(ctx);
    const min_version: u16 = if (raw_min == 0) c.TLS1_VERSION else raw_min;
    const max_version: u16 = if (raw_max == 0) c.TLS1_3_VERSION else raw_max;
    if (min_version == c.TLS1_3_VERSION and max_version == c.TLS1_3_VERSION) return;

    hasher.update("protocol_versions\x00");
    updateU32(hasher, min_version);
    updateU32(hasher, max_version);
    if (min_version >= c.TLS1_3_VERSION) return;

    // Cipher suites only apply to versions below TLS 1.3.
    const ciphers = c.SSL_CTX_get_ciphers(ctx) orelse return error.IdentityUnavailable;
    const count = c.sk_SSL_CIPHER_num(ciphers);
    if (count == 0 or count > max_cipher_suites) return error.IdentityUnavailable;
    hasher.update("cipher_suites\x00");
    updateU32(hasher, @intCast(count));
    for (0..count) |i| {
        const cipher = c.sk_SSL_CIPHER_value(ciphers, i) orelse return error.IdentityUnavailable;
        updateU32(hasher, c.SSL_CIPHER_get_protocol_id(cipher));
    }
}

const TestHelpers = if (build_options.enable_tls) struct {
    const CertAndKey = struct {
        cert: *c.X509,
        pkey: *c.EVP_PKEY,

        fn deinit(self: CertAndKey) void {
            c.X509_free(self.cert);
            c.EVP_PKEY_free(self.pkey);
        }
    };

    fn generateEcKey() !*c.EVP_PKEY {
        const ec = c.EC_KEY_new_by_curve_name(c.NID_X9_62_prime256v1) orelse return error.TestUnexpectedResult;
        if (c.EC_KEY_generate_key(ec) != 1) {
            c.EC_KEY_free(ec);
            return error.TestUnexpectedResult;
        }
        const pkey = c.EVP_PKEY_new() orelse {
            c.EC_KEY_free(ec);
            return error.TestUnexpectedResult;
        };
        if (c.EVP_PKEY_assign_EC_KEY(pkey, ec) != 1) {
            c.EC_KEY_free(ec);
            c.EVP_PKEY_free(pkey);
            return error.TestUnexpectedResult;
        }
        return pkey;
    }

    fn createCa(serial: c_long, cn: [:0]const u8) !CertAndKey {
        const pkey = try generateEcKey();
        errdefer c.EVP_PKEY_free(pkey);

        const cert = c.X509_new() orelse return error.TestUnexpectedResult;
        errdefer c.X509_free(cert);
        if (c.X509_set_version(cert, 2) != 1) return error.TestUnexpectedResult;
        if (c.ASN1_INTEGER_set(c.X509_get_serialNumber(cert), serial) != 1) return error.TestUnexpectedResult;
        if (c.X509_gmtime_adj(c.X509_get_notBefore(cert), -60) == null) return error.TestUnexpectedResult;
        if (c.X509_gmtime_adj(c.X509_get_notAfter(cert), 3600) == null) return error.TestUnexpectedResult;
        if (c.X509_set_pubkey(cert, pkey) != 1) return error.TestUnexpectedResult;
        const subject = c.X509_get_subject_name(cert) orelse return error.TestUnexpectedResult;
        if (c.X509_NAME_add_entry_by_txt(subject, "CN", c.MBSTRING_ASC, cn.ptr, -1, -1, 0) != 1) return error.TestUnexpectedResult;
        if (c.X509_set_issuer_name(cert, subject) != 1) return error.TestUnexpectedResult;

        // Mark as CA without SKI so same-subject CA issuer lookup depends on store order.
        const bc = c.X509V3_EXT_nconf_nid(null, null, c.NID_basic_constraints, "critical,CA:TRUE") orelse return error.TestUnexpectedResult;
        defer c.X509_EXTENSION_free(bc);
        if (c.X509_add_ext(cert, bc, -1) != 1) return error.TestUnexpectedResult;

        if (c.X509_sign(cert, pkey, c.EVP_sha256()) == 0) return error.TestUnexpectedResult;
        return .{ .cert = cert, .pkey = pkey };
    }

    fn createSelfSigned(serial: c_long, cn: [:0]const u8) !*c.X509 {
        const pair = try createCa(serial, cn);
        c.EVP_PKEY_free(pair.pkey);
        return pair.cert;
    }

    fn createSignedLeaf(serial: c_long, cn: [:0]const u8, issuer: CertAndKey) !*c.X509 {
        const pkey = try generateEcKey();
        defer c.EVP_PKEY_free(pkey);

        const cert = c.X509_new() orelse return error.TestUnexpectedResult;
        errdefer c.X509_free(cert);
        if (c.X509_set_version(cert, 2) != 1) return error.TestUnexpectedResult;
        if (c.ASN1_INTEGER_set(c.X509_get_serialNumber(cert), serial) != 1) return error.TestUnexpectedResult;
        if (c.X509_gmtime_adj(c.X509_get_notBefore(cert), -60) == null) return error.TestUnexpectedResult;
        if (c.X509_gmtime_adj(c.X509_get_notAfter(cert), 3600) == null) return error.TestUnexpectedResult;
        if (c.X509_set_pubkey(cert, pkey) != 1) return error.TestUnexpectedResult;
        const subject = c.X509_get_subject_name(cert) orelse return error.TestUnexpectedResult;
        if (c.X509_NAME_add_entry_by_txt(subject, "CN", c.MBSTRING_ASC, cn.ptr, -1, -1, 0) != 1) return error.TestUnexpectedResult;
        const issuer_name = c.X509_get_subject_name(issuer.cert) orelse return error.TestUnexpectedResult;
        if (c.X509_set_issuer_name(cert, issuer_name) != 1) return error.TestUnexpectedResult;
        if (c.X509_sign(cert, issuer.pkey, c.EVP_sha256()) == 0) return error.TestUnexpectedResult;
        return cert;
    }

    fn verifyAgainstStore(store: *c.X509_STORE, leaf: *c.X509) !struct { ok: bool, err: c_int } {
        const sctx = c.X509_STORE_CTX_new() orelse return error.TestUnexpectedResult;
        defer c.X509_STORE_CTX_free(sctx);
        if (c.X509_STORE_CTX_init(sctx, store, leaf, null) != 1) return error.TestUnexpectedResult;
        const rc = c.X509_verify_cert(sctx);
        return .{
            .ok = rc == 1,
            .err = c.X509_STORE_CTX_get_error(sctx),
        };
    }

    fn dummyVerifyCb(_: c_int, _: ?*c.X509_STORE_CTX) callconv(.c) c_int {
        return 1;
    }
} else struct {};

test "serverCtxDigest fails closed without a leaf and detects leaf, chain, client auth, trust anchor, and callback changes" {
    const ctx_mod = @import("ctx.zig");
    if (comptime !build_options.enable_tls) {
        var dummy: u8 = 0;
        try std.testing.expectError(error.IdentityUnavailable, serverCtxDigest(&dummy));
        return;
    }

    const raw_a = try ctx_mod.createServerCtx(.{});
    defer ctx_mod.freeCtx(raw_a);
    const ctx_a: *c.SSL_CTX = @ptrCast(@alignCast(raw_a));

    // Missing leaf fails closed.
    try std.testing.expectError(error.IdentityUnavailable, serverCtxDigest(ctx_a));

    const leaf1 = try TestHelpers.createSelfSigned(1, "leaf-1.example");
    defer c.X509_free(leaf1);
    const leaf2 = try TestHelpers.createSelfSigned(2, "leaf-2.example");
    defer c.X509_free(leaf2);
    const ca1 = try TestHelpers.createSelfSigned(10, "ca-1.example");
    defer c.X509_free(ca1);
    const ca2 = try TestHelpers.createSelfSigned(11, "ca-2.example");
    defer c.X509_free(ca2);

    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(ctx_a, leaf1));
    const d_leaf1 = try serverCtxDigest(ctx_a);
    try std.testing.expectEqual(d_leaf1, try serverCtxDigest(ctx_a));

    // Different leaf changes digest.
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(ctx_a, leaf2));
    const d_leaf2 = try serverCtxDigest(ctx_a);
    try std.testing.expect(!std.mem.eql(u8, &d_leaf1, &d_leaf2));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(ctx_a, leaf1));
    try std.testing.expectEqual(d_leaf1, try serverCtxDigest(ctx_a));

    // Enabling client auth changes digest, and identical mTLS configuration repeats identically.
    const raw_b = try ctx_mod.createServerCtx(.{});
    defer ctx_mod.freeCtx(raw_b);
    const ctx_b: *c.SSL_CTX = @ptrCast(@alignCast(raw_b));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(ctx_b, leaf1));

    c.SSL_CTX_set_verify(ctx_a, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
    c.SSL_CTX_set_verify(ctx_b, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
    try std.testing.expectEqual(@as(c_int, 1), c.X509_STORE_add_cert(c.SSL_CTX_get_cert_store(ctx_a), ca1));
    try std.testing.expectEqual(@as(c_int, 1), c.X509_STORE_add_cert(c.SSL_CTX_get_cert_store(ctx_a), ca2));
    try std.testing.expectEqual(@as(c_int, 1), c.X509_STORE_add_cert(c.SSL_CTX_get_cert_store(ctx_b), ca1));
    try std.testing.expectEqual(@as(c_int, 1), c.X509_STORE_add_cert(c.SSL_CTX_get_cert_store(ctx_b), ca2));

    const d_mtls_a = try serverCtxDigest(ctx_a);
    const d_mtls_b = try serverCtxDigest(ctx_b);
    try std.testing.expect(!std.mem.eql(u8, &d_leaf1, &d_mtls_a));
    try std.testing.expectEqual(d_mtls_a, d_mtls_b);

    // Optional vs required client cert changes digest.
    c.SSL_CTX_set_verify(ctx_b, c.SSL_VERIFY_PEER, null);
    try std.testing.expect(!std.mem.eql(u8, &d_mtls_a, &try serverCtxDigest(ctx_b)));

    // Misconfigured or unrecognized verify flags fail closed.
    c.SSL_CTX_set_verify(ctx_b, c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
    try std.testing.expectError(error.IdentityUnavailable, serverCtxDigest(ctx_b));
    c.SSL_CTX_set_verify(ctx_b, c.SSL_VERIFY_PEER | c.SSL_VERIFY_PEER_IF_NO_OBC, null);
    try std.testing.expectError(error.IdentityUnavailable, serverCtxDigest(ctx_b));

    // Store verify flag (e.g. PARTIAL_CHAIN) changes digest.
    c.SSL_CTX_set_verify(ctx_b, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
    try std.testing.expectEqual(@as(c_int, 1), c.X509_STORE_set_flags(c.SSL_CTX_get_cert_store(ctx_b), c.X509_V_FLAG_PARTIAL_CHAIN));
    try std.testing.expect(!std.mem.eql(u8, &d_mtls_a, &try serverCtxDigest(ctx_b)));

    // Custom SSL_CTX verify callback fails closed.
    c.SSL_CTX_set_verify(ctx_a, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, TestHelpers.dummyVerifyCb);
    try std.testing.expectError(error.IdentityUnavailable, serverCtxDigest(ctx_a));
    c.SSL_CTX_set_verify(ctx_a, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
    try std.testing.expectEqual(d_mtls_a, try serverCtxDigest(ctx_a));

    // Custom X509_STORE verify callback fails closed.
    c.X509_STORE_set_verify_cb(c.SSL_CTX_get_cert_store(ctx_a), TestHelpers.dummyVerifyCb);
    try std.testing.expectError(error.IdentityUnavailable, serverCtxDigest(ctx_a));
    c.X509_STORE_set_verify_cb(c.SSL_CTX_get_cert_store(ctx_a), null);
    try std.testing.expectEqual(d_mtls_a, try serverCtxDigest(ctx_a));

    // Explicit check_time on SSL_CTX or X509_STORE params fails closed, and clearing restores the digest.
    const ctx_a_param = c.SSL_CTX_get0_param(ctx_a) orelse return error.TestUnexpectedResult;
    c.X509_VERIFY_PARAM_set_time_posix(ctx_a_param, 1_700_000_000);
    try std.testing.expectError(error.IdentityUnavailable, serverCtxDigest(ctx_a));
    try std.testing.expectEqual(@as(c_int, 1), c.X509_VERIFY_PARAM_clear_flags(ctx_a_param, c.X509_V_FLAG_USE_CHECK_TIME));
    try std.testing.expectEqual(d_mtls_a, try serverCtxDigest(ctx_a));

    const store_a_param = c.X509_STORE_get0_param(c.SSL_CTX_get_cert_store(ctx_a).?) orelse return error.TestUnexpectedResult;
    c.X509_VERIFY_PARAM_set_time_posix(store_a_param, 1_700_000_000);
    try std.testing.expectError(error.IdentityUnavailable, serverCtxDigest(ctx_a));
    try std.testing.expectEqual(@as(c_int, 1), c.X509_VERIFY_PARAM_clear_flags(store_a_param, c.X509_V_FLAG_USE_CHECK_TIME));
    try std.testing.expectEqual(d_mtls_a, try serverCtxDigest(ctx_a));

    // Extra chain cert changes digest.
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_add_extra_chain_cert(ctx_a, c.X509_dup(ca1)));
    try std.testing.expect(!std.mem.eql(u8, &d_mtls_a, &try serverCtxDigest(ctx_a)));
}

test "serverCtxDigest distinguishes reordered same-subject anchors, preserves duplicates and client CA hint order, and stays stable across verification" {
    const ctx_mod = @import("ctx.zig");
    if (comptime !build_options.enable_tls) return;

    const server_leaf = try TestHelpers.createSelfSigned(100, "srv.example");
    defer c.X509_free(server_leaf);

    // Two CA certs with identical subject CN but distinct public keys.
    const shared_ca_a = try TestHelpers.createCa(201, "shared-client-ca.example");
    defer shared_ca_a.deinit();
    const shared_ca_b = try TestHelpers.createCa(202, "shared-client-ca.example");
    defer shared_ca_b.deinit();
    // Lexicographically earlier distinct subject so adding it last leaves the
    // X509_STORE stack unsorted prior to first lookup.
    const other_ca = try TestHelpers.createCa(203, "aaa-other-ca.example");
    defer other_ca.deinit();

    const client_a = try TestHelpers.createSignedLeaf(301, "client-a.example", shared_ca_a);
    defer c.X509_free(client_a);
    const client_b = try TestHelpers.createSignedLeaf(302, "client-b.example", shared_ca_b);
    defer c.X509_free(client_b);

    const makeMtlsCtx = struct {
        fn build(leaf: *c.X509, anchors: []const *c.X509) !*c.SSL_CTX {
            const raw = try ctx_mod.createServerCtx(.{});
            errdefer ctx_mod.freeCtx(raw);
            const ctx: *c.SSL_CTX = @ptrCast(@alignCast(raw));
            if (c.SSL_CTX_use_certificate(ctx, leaf) != 1) return error.TestUnexpectedResult;
            c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
            const store = c.SSL_CTX_get_cert_store(ctx) orelse return error.TestUnexpectedResult;
            for (anchors) |anchor| {
                if (c.X509_STORE_add_cert(store, anchor) != 1) return error.TestUnexpectedResult;
            }
            return ctx;
        }
    }.build;

    // 1. Reordered same-subject anchors produce distinct digests and diverge in verification.
    const ctx_ab = try makeMtlsCtx(server_leaf, &.{ shared_ca_a.cert, shared_ca_b.cert, other_ca.cert });
    defer c.SSL_CTX_free(ctx_ab);
    const ctx_ba = try makeMtlsCtx(server_leaf, &.{ shared_ca_b.cert, shared_ca_a.cert, other_ca.cert });
    defer c.SSL_CTX_free(ctx_ba);
    const ctx_ab_used_first = try makeMtlsCtx(server_leaf, &.{ shared_ca_a.cert, shared_ca_b.cert, other_ca.cert });
    defer c.SSL_CTX_free(ctx_ab_used_first);
    const ctx_ba_used_first = try makeMtlsCtx(server_leaf, &.{ shared_ca_b.cert, shared_ca_a.cert, other_ca.cert });
    defer c.SSL_CTX_free(ctx_ba_used_first);

    // Readback must not mutate the live X509_STORE stack when unsorted.
    const ab_store = c.SSL_CTX_get_cert_store(ctx_ab).?;
    const ab_objs = c.X509_STORE_get0_objects(ab_store).?;
    try std.testing.expectEqual(@as(c_int, 0), c.sk_X509_OBJECT_is_sorted(ab_objs));
    const pre_order = [_]?*c.X509_OBJECT{
        c.sk_X509_OBJECT_value(ab_objs, 0),
        c.sk_X509_OBJECT_value(ab_objs, 1),
        c.sk_X509_OBJECT_value(ab_objs, 2),
    };

    const d_ab_before = try serverCtxDigest(ctx_ab);
    const d_ba_before = try serverCtxDigest(ctx_ba);
    try std.testing.expect(!std.mem.eql(u8, &d_ab_before, &d_ba_before));

    try std.testing.expectEqual(@as(c_int, 0), c.sk_X509_OBJECT_is_sorted(ab_objs));
    try std.testing.expectEqual(pre_order[0], c.sk_X509_OBJECT_value(ab_objs, 0));
    try std.testing.expectEqual(pre_order[1], c.sk_X509_OBJECT_value(ab_objs, 1));
    try std.testing.expectEqual(pre_order[2], c.sk_X509_OBJECT_value(ab_objs, 2));

    // Actual X.509 verification observes anchor priority among same-subject CAs
    // and triggers AWS-LC's lazy in-place sort on the live store.
    const ab_check_a = try TestHelpers.verifyAgainstStore(ab_store, client_a);
    const ab_check_b = try TestHelpers.verifyAgainstStore(ab_store, client_b);
    const ba_check_a = try TestHelpers.verifyAgainstStore(c.SSL_CTX_get_cert_store(ctx_ba).?, client_a);
    const ba_check_b = try TestHelpers.verifyAgainstStore(c.SSL_CTX_get_cert_store(ctx_ba).?, client_b);
    try std.testing.expectEqual(@as(c_int, 1), c.sk_X509_OBJECT_is_sorted(ab_objs));
    try std.testing.expect(ab_check_a.ok);
    try std.testing.expect(!ab_check_b.ok);
    try std.testing.expectEqual(@as(c_int, c.X509_V_ERR_CERT_SIGNATURE_FAILURE), ab_check_b.err);
    try std.testing.expect(!ba_check_a.ok);
    try std.testing.expectEqual(@as(c_int, c.X509_V_ERR_CERT_SIGNATURE_FAILURE), ba_check_a.err);
    try std.testing.expect(ba_check_b.ok);

    // Digest stays identical after verification and matches contexts used before first measurement.
    const used_first_ab = try TestHelpers.verifyAgainstStore(c.SSL_CTX_get_cert_store(ctx_ab_used_first).?, client_a);
    const used_first_ba = try TestHelpers.verifyAgainstStore(c.SSL_CTX_get_cert_store(ctx_ba_used_first).?, client_b);
    try std.testing.expect(used_first_ab.ok);
    try std.testing.expect(used_first_ba.ok);

    try std.testing.expectEqual(d_ab_before, try serverCtxDigest(ctx_ab));
    try std.testing.expectEqual(d_ab_before, try serverCtxDigest(ctx_ab_used_first));
    try std.testing.expectEqual(d_ba_before, try serverCtxDigest(ctx_ba));
    try std.testing.expectEqual(d_ba_before, try serverCtxDigest(ctx_ba_used_first));

    // Pure two-anchor same-subject stores repeat identically for same order and differ for opposite order.
    const ctx_ab_only_1 = try makeMtlsCtx(server_leaf, &.{ shared_ca_a.cert, shared_ca_b.cert });
    defer c.SSL_CTX_free(ctx_ab_only_1);
    const ctx_ab_only_2 = try makeMtlsCtx(server_leaf, &.{ shared_ca_a.cert, shared_ca_b.cert });
    defer c.SSL_CTX_free(ctx_ab_only_2);
    const ctx_ba_only = try makeMtlsCtx(server_leaf, &.{ shared_ca_b.cert, shared_ca_a.cert });
    defer c.SSL_CTX_free(ctx_ba_only);

    const d_ab_only = try serverCtxDigest(ctx_ab_only_1);
    try std.testing.expectEqual(d_ab_only, try serverCtxDigest(ctx_ab_only_2));
    try std.testing.expect(!std.mem.eql(u8, &d_ab_only, &try serverCtxDigest(ctx_ba_only)));

    // 2. Trust store duplicates (when present in the store stack) are preserved, not collapsed.
    {
        const store_dup = c.SSL_CTX_get_cert_store(ctx_ab_only_2).?;
        const dup_obj = c.X509_OBJECT_new() orelse return error.TestUnexpectedResult;
        var dup_owned = true;
        errdefer if (dup_owned) c.X509_OBJECT_free(dup_obj);
        try std.testing.expectEqual(@as(c_int, 1), c.X509_OBJECT_set1_X509(dup_obj, shared_ca_a.cert));
        try std.testing.expectEqual(@as(c_int, 1), c.X509_STORE_lock(store_dup));
        const pushed = c.sk_X509_OBJECT_push(c.X509_STORE_get0_objects(store_dup).?, dup_obj);
        _ = c.X509_STORE_unlock(store_dup);
        if (pushed == 0) return error.TestUnexpectedResult;
        dup_owned = false;
        try std.testing.expect(!std.mem.eql(u8, &d_ab_only, &try serverCtxDigest(ctx_ab_only_2)));
    }

    // 3. Client CA hint order and duplicates are observable on the wire and change the digest.
    const ctx_hint_1 = try makeMtlsCtx(server_leaf, &.{ shared_ca_a.cert, other_ca.cert });
    defer c.SSL_CTX_free(ctx_hint_1);
    const ctx_hint_1_rep = try makeMtlsCtx(server_leaf, &.{ shared_ca_a.cert, other_ca.cert });
    defer c.SSL_CTX_free(ctx_hint_1_rep);
    const ctx_hint_2 = try makeMtlsCtx(server_leaf, &.{ shared_ca_a.cert, other_ca.cert });
    defer c.SSL_CTX_free(ctx_hint_2);
    const ctx_hint_dup = try makeMtlsCtx(server_leaf, &.{ shared_ca_a.cert, other_ca.cert });
    defer c.SSL_CTX_free(ctx_hint_dup);

    const d_no_hints = try serverCtxDigest(ctx_hint_1);

    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_add_client_CA(ctx_hint_1, other_ca.cert));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_add_client_CA(ctx_hint_1, shared_ca_a.cert));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_add_client_CA(ctx_hint_1_rep, other_ca.cert));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_add_client_CA(ctx_hint_1_rep, shared_ca_a.cert));

    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_add_client_CA(ctx_hint_2, shared_ca_a.cert));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_add_client_CA(ctx_hint_2, other_ca.cert));

    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_add_client_CA(ctx_hint_dup, other_ca.cert));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_add_client_CA(ctx_hint_dup, shared_ca_a.cert));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_add_client_CA(ctx_hint_dup, other_ca.cert));

    const d_hint_1 = try serverCtxDigest(ctx_hint_1);
    const d_hint_2 = try serverCtxDigest(ctx_hint_2);
    const d_hint_dup = try serverCtxDigest(ctx_hint_dup);
    try std.testing.expect(!std.mem.eql(u8, &d_no_hints, &d_hint_1));
    try std.testing.expectEqual(d_hint_1, try serverCtxDigest(ctx_hint_1_rep));
    try std.testing.expect(!std.mem.eql(u8, &d_hint_1, &d_hint_2));
    try std.testing.expect(!std.mem.eql(u8, &d_hint_1, &d_hint_dup));

    // 4. Unmeasurable store object type and client CA hint bound overflow fail closed.
    const ctx_bad_obj = try makeMtlsCtx(server_leaf, &.{shared_ca_a.cert});
    defer c.SSL_CTX_free(ctx_bad_obj);
    {
        const bad_store = c.SSL_CTX_get_cert_store(ctx_bad_obj).?;
        const bad_obj = c.X509_OBJECT_new() orelse return error.TestUnexpectedResult; // X509_LU_NONE
        var bad_owned = true;
        errdefer if (bad_owned) c.X509_OBJECT_free(bad_obj);
        try std.testing.expectEqual(@as(c_int, 1), c.X509_STORE_lock(bad_store));
        const pushed = c.sk_X509_OBJECT_push(c.X509_STORE_get0_objects(bad_store).?, bad_obj);
        _ = c.X509_STORE_unlock(bad_store);
        if (pushed == 0) return error.TestUnexpectedResult;
        bad_owned = false;
        try std.testing.expectError(error.IdentityUnavailable, serverCtxDigest(ctx_bad_obj));
    }

    const ctx_many_hints = try makeMtlsCtx(server_leaf, &.{shared_ca_a.cert});
    defer c.SSL_CTX_free(ctx_many_hints);
    for (0..max_client_ca_names) |_| {
        try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_add_client_CA(ctx_many_hints, shared_ca_a.cert));
    }
    _ = try serverCtxDigest(ctx_many_hints);
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_add_client_CA(ctx_many_hints, shared_ca_a.cert));
    try std.testing.expectError(error.IdentityUnavailable, serverCtxDigest(ctx_many_hints));
}

test "serverCtxDigest keeps the TLS 1.3-only layout and separates protocol floors and TLS 1.2 cipher suites" {
    const ctx_mod = @import("ctx.zig");
    if (comptime !build_options.enable_tls) return;

    const leaf = try TestHelpers.createSelfSigned(30, "floor.example");
    defer c.X509_free(leaf);
    var leaf_digest: [32]u8 = undefined;
    var leaf_digest_len: c_uint = 0;
    try std.testing.expectEqual(@as(c_int, 1), c.X509_digest(leaf, c.EVP_sha256(), &leaf_digest, &leaf_digest_len));

    const raw_13 = try ctx_mod.createServerCtx(.{});
    defer ctx_mod.freeCtx(raw_13);
    const ctx_13: *c.SSL_CTX = @ptrCast(@alignCast(raw_13));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(ctx_13, leaf));

    // A TLS 1.3-only context hashes exactly the fields measured before protocol ranges were.
    var legacy = std.crypto.hash.sha2.Sha256.init(.{});
    legacy.update(server_ctx_domain);
    legacy.update("leaf_sha256\x00");
    legacy.update(&leaf_digest);
    legacy.update("chain_sha256\x00");
    updateU32(&legacy, 0);
    legacy.update("client_auth\x00");
    legacy.update(&.{0});
    const d_13 = try serverCtxDigest(ctx_13);
    try std.testing.expectEqual(legacy.finalResult(), d_13);

    const raw_12 = try ctx_mod.createServerCtx(.{ .min_version = .tls1_2 });
    defer ctx_mod.freeCtx(raw_12);
    const ctx_12: *c.SSL_CTX = @ptrCast(@alignCast(raw_12));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(ctx_12, leaf));
    const d_12 = try serverCtxDigest(ctx_12);
    try std.testing.expect(!std.mem.eql(u8, &d_13, &d_12));
    try std.testing.expectEqual(d_12, try serverCtxDigest(ctx_12));

    // Same floor with a different TLS 1.2 cipher order or set changes the digest.
    const raw_alt = try ctx_mod.createServerCtx(.{
        .min_version = .tls1_2,
        .tls12_cipher_list = "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256",
    });
    defer ctx_mod.freeCtx(raw_alt);
    const ctx_alt: *c.SSL_CTX = @ptrCast(@alignCast(raw_alt));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(ctx_alt, leaf));
    const d_alt = try serverCtxDigest(ctx_alt);
    try std.testing.expect(!std.mem.eql(u8, &d_12, &d_alt));
    try std.testing.expect(!std.mem.eql(u8, &d_13, &d_alt));

    // Raising the floor back to TLS 1.3 restores the TLS 1.3-only digest.
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_set_min_proto_version(ctx_12, c.TLS1_3_VERSION));
    try std.testing.expectEqual(d_13, try serverCtxDigest(ctx_12));

    // A default maximum measures as TLS 1.3, and a lowered maximum is measured.
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_set_min_proto_version(ctx_12, c.TLS1_2_VERSION));
    try std.testing.expectEqual(d_12, try serverCtxDigest(ctx_12));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_set_max_proto_version(ctx_12, c.TLS1_3_VERSION));
    try std.testing.expectEqual(d_12, try serverCtxDigest(ctx_12));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_set_max_proto_version(ctx_12, c.TLS1_2_VERSION));
    try std.testing.expect(!std.mem.eql(u8, &d_12, &try serverCtxDigest(ctx_12)));

    // An explicit TLS 1.3 maximum on a TLS 1.3 floor keeps the TLS 1.3-only digest.
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_set_max_proto_version(ctx_13, c.TLS1_3_VERSION));
    try std.testing.expectEqual(d_13, try serverCtxDigest(ctx_13));
}
