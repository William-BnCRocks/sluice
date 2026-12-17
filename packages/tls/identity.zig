//! identity: Deterministic, domain-separated public identity digests for AWS-LC
//! server TLS contexts. Measures only installed public material (leaf and extra
//! chain DER digests, effective client-auth verify policy, verification params,
//! trust store anchors/CRLs, and client CA hints); never touches private keys
//! or session secrets, and fails closed when relevant policy cannot be measured.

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

const TrustObject = struct {
    kind: u8,
    sha256: [32]u8,

    fn lessThan(_: void, a: TrustObject, b: TrustObject) bool {
        if (a.kind != b.kind) return a.kind < b.kind;
        return std.mem.order(u8, &a.sha256, &b.sha256) == .lt;
    }

    fn eql(a: TrustObject, b: TrustObject) bool {
        return a.kind == b.kind and std.mem.eql(u8, &a.sha256, &b.sha256);
    }
};

fn digestLessThan(_: void, a: [32]u8, b: [32]u8) bool {
    return std.mem.order(u8, &a, &b) == .lt;
}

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
/// - Effective client verification mode, verify depth, `SSL_CTX` & `X509_STORE`
///   verification parameters, canonical sorted deduplicated trust store objects
///   (X.509 certificates and CRLs), and canonical sorted deduplicated client CA
///   list distinguished-name DER SHA-256s (when peer verification is enabled)
///
/// Fails closed with `error.IdentityUnavailable` when TLS is disabled, no leaf
/// is installed, unrecognized verify flags or unmeasurable callbacks are set,
/// an unknown store object type is present, or bounded limits are exceeded.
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

    // 3. Effective client authentication mode and trust policy.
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
    updateU64(&hasher, @intCast(c.X509_VERIFY_PARAM_get_flags(ctx_param)));
    const ctx_param_depth: i32 = std.math.cast(i32, c.X509_VERIFY_PARAM_get_depth(ctx_param)) orelse return error.IdentityUnavailable;
    updateI32(&hasher, ctx_param_depth);
    updateU32(&hasher, @intCast(c.X509_VERIFY_PARAM_get_hostflags(ctx_param)));

    const store = c.SSL_CTX_get_cert_store(ctx) orelse return error.IdentityUnavailable;
    if (c.X509_STORE_get_verify_cb(store) != null) return error.IdentityUnavailable;
    if (c.X509_STORE_get_lookup_crls(store) != null) return error.IdentityUnavailable;

    const store_param = c.X509_STORE_get0_param(store) orelse return error.IdentityUnavailable;
    updateU64(&hasher, @intCast(c.X509_VERIFY_PARAM_get_flags(store_param)));
    const store_param_depth: i32 = std.math.cast(i32, c.X509_VERIFY_PARAM_get_depth(store_param)) orelse return error.IdentityUnavailable;
    updateI32(&hasher, store_param_depth);
    updateU32(&hasher, @intCast(c.X509_VERIFY_PARAM_get_hostflags(store_param)));

    var trust_objects: [max_trust_store_objects]TrustObject = undefined;
    var trust_count: usize = 0;
    {
        if (c.X509_STORE_lock(store) != 1) return error.IdentityUnavailable;
        defer _ = c.X509_STORE_unlock(store);

        const objs = c.X509_STORE_get0_objects(store) orelse return error.IdentityUnavailable;
        const raw_count = c.sk_X509_OBJECT_num(objs);
        if (raw_count > max_trust_store_objects) return error.IdentityUnavailable;

        for (0..raw_count) |i| {
            const obj = c.sk_X509_OBJECT_value(objs, i) orelse return error.IdentityUnavailable;
            switch (c.X509_OBJECT_get_type(obj)) {
                c.X509_LU_X509 => {
                    const cert = c.X509_OBJECT_get0_X509(obj) orelse return error.IdentityUnavailable;
                    trust_objects[trust_count] = .{ .kind = 1, .sha256 = try hashX509(cert) };
                    trust_count += 1;
                },
                c.X509_LU_CRL => {
                    const crl = c.X509_OBJECT_get0_X509_CRL(obj) orelse return error.IdentityUnavailable;
                    trust_objects[trust_count] = .{ .kind = 2, .sha256 = try hashX509Crl(crl) };
                    trust_count += 1;
                },
                else => return error.IdentityUnavailable,
            }
        }
    }

    std.mem.sort(TrustObject, trust_objects[0..trust_count], {}, TrustObject.lessThan);
    var unique_trust: usize = 0;
    for (trust_objects[0..trust_count]) |item| {
        if (unique_trust == 0 or !TrustObject.eql(trust_objects[unique_trust - 1], item)) {
            trust_objects[unique_trust] = item;
            unique_trust += 1;
        }
    }
    hasher.update("trust_objects\x00");
    updateU32(&hasher, @intCast(unique_trust));
    for (trust_objects[0..unique_trust]) |item| {
        hasher.update(&.{item.kind});
        hasher.update(&item.sha256);
    }

    var client_ca_digests: [max_client_ca_names][32]u8 = undefined;
    var client_ca_count: usize = 0;
    if (c.SSL_CTX_get_client_CA_list(ctx)) |ca_list| {
        const raw_names = c.sk_X509_NAME_num(ca_list);
        if (raw_names > max_client_ca_names) return error.IdentityUnavailable;
        for (0..raw_names) |i| {
            const name = c.sk_X509_NAME_value(ca_list, i) orelse return error.IdentityUnavailable;
            client_ca_digests[client_ca_count] = try hashX509Name(name);
            client_ca_count += 1;
        }
    }
    std.mem.sort([32]u8, client_ca_digests[0..client_ca_count], {}, digestLessThan);
    var unique_ca_names: usize = 0;
    for (client_ca_digests[0..client_ca_count]) |item| {
        if (unique_ca_names == 0 or !std.mem.eql(u8, &client_ca_digests[unique_ca_names - 1], &item)) {
            client_ca_digests[unique_ca_names] = item;
            unique_ca_names += 1;
        }
    }
    hasher.update("client_ca_names\x00");
    updateU32(&hasher, @intCast(unique_ca_names));
    for (client_ca_digests[0..unique_ca_names]) |item| {
        hasher.update(&item);
    }

    return hasher.finalResult();
}

test "serverCtxDigest fails closed without a leaf and detects leaf, chain, client auth, trust anchor, and callback changes" {
    const ctx_mod = @import("ctx.zig");
    if (comptime !build_options.enable_tls) {
        var dummy: u8 = 0;
        try std.testing.expectError(error.IdentityUnavailable, serverCtxDigest(&dummy));
        return;
    }

    const Helpers = struct {
        fn createSelfSigned(serial: c_long, cn: [:0]const u8) !*c.X509 {
            const ec = c.EC_KEY_new_by_curve_name(c.NID_X9_62_prime256v1) orelse return error.TestUnexpectedResult;
            if (c.EC_KEY_generate_key(ec) != 1) {
                c.EC_KEY_free(ec);
                return error.TestUnexpectedResult;
            }
            const pkey = c.EVP_PKEY_new() orelse {
                c.EC_KEY_free(ec);
                return error.TestUnexpectedResult;
            };
            defer c.EVP_PKEY_free(pkey);
            if (c.EVP_PKEY_assign_EC_KEY(pkey, ec) != 1) {
                c.EC_KEY_free(ec);
                return error.TestUnexpectedResult;
            }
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
            if (c.X509_sign(cert, pkey, c.EVP_sha256()) == 0) return error.TestUnexpectedResult;
            return cert;
        }

        fn dummyVerifyCb(_: c_int, _: ?*c.X509_STORE_CTX) callconv(.c) c_int {
            return 1;
        }
    };

    const raw_a = try ctx_mod.createServerCtx(.{});
    defer ctx_mod.freeCtx(raw_a);
    const ctx_a: *c.SSL_CTX = @ptrCast(@alignCast(raw_a));

    // Missing leaf fails closed.
    try std.testing.expectError(error.IdentityUnavailable, serverCtxDigest(ctx_a));

    const leaf1 = try Helpers.createSelfSigned(1, "leaf-1.example");
    defer c.X509_free(leaf1);
    const leaf2 = try Helpers.createSelfSigned(2, "leaf-2.example");
    defer c.X509_free(leaf2);
    const ca1 = try Helpers.createSelfSigned(10, "ca-1.example");
    defer c.X509_free(ca1);
    const ca2 = try Helpers.createSelfSigned(11, "ca-2.example");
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

    // Enabling client auth changes digest, and anchor insertion order does not matter.
    const raw_b = try ctx_mod.createServerCtx(.{});
    defer ctx_mod.freeCtx(raw_b);
    const ctx_b: *c.SSL_CTX = @ptrCast(@alignCast(raw_b));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(ctx_b, leaf1));

    c.SSL_CTX_set_verify(ctx_a, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
    c.SSL_CTX_set_verify(ctx_b, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
    try std.testing.expectEqual(@as(c_int, 1), c.X509_STORE_add_cert(c.SSL_CTX_get_cert_store(ctx_a), ca1));
    try std.testing.expectEqual(@as(c_int, 1), c.X509_STORE_add_cert(c.SSL_CTX_get_cert_store(ctx_a), ca2));
    try std.testing.expectEqual(@as(c_int, 1), c.X509_STORE_add_cert(c.SSL_CTX_get_cert_store(ctx_b), ca2));
    try std.testing.expectEqual(@as(c_int, 1), c.X509_STORE_add_cert(c.SSL_CTX_get_cert_store(ctx_b), ca1));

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
    c.SSL_CTX_set_verify(ctx_a, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, Helpers.dummyVerifyCb);
    try std.testing.expectError(error.IdentityUnavailable, serverCtxDigest(ctx_a));
    c.SSL_CTX_set_verify(ctx_a, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
    try std.testing.expectEqual(d_mtls_a, try serverCtxDigest(ctx_a));

    // Custom X509_STORE verify callback fails closed.
    c.X509_STORE_set_verify_cb(c.SSL_CTX_get_cert_store(ctx_a), Helpers.dummyVerifyCb);
    try std.testing.expectError(error.IdentityUnavailable, serverCtxDigest(ctx_a));
    c.X509_STORE_set_verify_cb(c.SSL_CTX_get_cert_store(ctx_a), null);
    try std.testing.expectEqual(d_mtls_a, try serverCtxDigest(ctx_a));

    // Extra chain cert changes digest.
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_add_extra_chain_cert(ctx_a, c.X509_dup(ca1)));
    try std.testing.expect(!std.mem.eql(u8, &d_mtls_a, &try serverCtxDigest(ctx_a)));
}
