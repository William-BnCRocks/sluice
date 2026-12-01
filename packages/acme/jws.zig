//! acme/jws: Pure-Zig RFC 8555 Flattened JWS (ES256 / P-256) signer,
//! RFC 7638 canonical JWK & SHA-256 thumbprint generator, zero heap allocation.

const std = @import("std");
const assert = std.debug.assert;
const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const Sha256 = std.crypto.hash.sha2.Sha256;
const b64url = std.base64.url_safe_no_pad;

pub const AccountKey = struct {
    kp: Ecdsa.KeyPair,

    pub fn generate(io: std.Io) AccountKey {
        return .{ .kp = Ecdsa.KeyPair.generate(io) };
    }

    pub fn fromSeed(seed: [32]u8) !AccountKey {
        const sk = try Ecdsa.SecretKey.fromBytes(seed);
        return .{ .kp = try Ecdsa.KeyPair.fromSecretKey(sk) };
    }

    /// Formats canonical RFC 7638 JWK JSON (exact lexicographical key order: crv, kty, x, y).
    pub fn formatCanonicalJwk(self: *const AccountKey, out: []u8) ![]const u8 {
        const sec1 = self.kp.public_key.toUncompressedSec1();
        assert(sec1.len == 65 and sec1[0] == 0x04);
        var x_b64: [64]u8 = undefined;
        var y_b64: [64]u8 = undefined;
        const x_s = b64url.Encoder.encode(&x_b64, sec1[1..33]);
        const y_s = b64url.Encoder.encode(&y_b64, sec1[33..65]);
        return std.fmt.bufPrint(
            out,
            "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{s}\",\"y\":\"{s}\"}}",
            .{ x_s, y_s },
        );
    }

    /// Computes base64url(SHA-256(canonical_jwk)) per RFC 7638 (43 ASCII bytes).
    pub fn jwkThumbprint(self: *const AccountKey, out: *[43]u8) ![]const u8 {
        var jwk_buf: [256]u8 = undefined;
        const jwk = try self.formatCanonicalJwk(&jwk_buf);
        var digest: [32]u8 = undefined;
        Sha256.hash(jwk, &digest, .{});
        return b64url.Encoder.encode(out, &digest);
    }

    /// Builds an RFC 8555 Flattened JWS JSON payload signed with ES256 (r || s).
    /// When `kid == null`, embeds `"jwk"` (used for newAccount); otherwise embeds `"kid"`.
    fn isCleanJwsHeaderField(s: []const u8) bool {
        if (s.len == 0) return false;
        for (s) |ch| {
            if (ch <= 0x20 or ch >= 0x7F or ch == '"' or ch == '\\') return false;
        }
        return true;
    }

    pub fn signFlattenedJws(
        self: *const AccountKey,
        nonce: []const u8,
        url: []const u8,
        kid: ?[]const u8,
        payload_json: []const u8,
        out: []u8,
    ) ![]const u8 {
        if (!isCleanJwsHeaderField(nonce) or !isCleanJwsHeaderField(url)) return error.InvalidJwsHeader;
        if (kid) |k| {
            if (!isCleanJwsHeaderField(k)) return error.InvalidJwsHeader;
        }
        var prot_json_buf: [2048]u8 = undefined;
        const prot_json = if (kid) |k|
            try std.fmt.bufPrint(
                &prot_json_buf,
                "{{\"alg\":\"ES256\",\"kid\":\"{s}\",\"nonce\":\"{s}\",\"url\":\"{s}\"}}",
                .{ k, nonce, url },
            )
        else blk: {
            var jwk_buf: [256]u8 = undefined;
            const jwk = try self.formatCanonicalJwk(&jwk_buf);
            break :blk try std.fmt.bufPrint(
                &prot_json_buf,
                "{{\"alg\":\"ES256\",\"jwk\":{s},\"nonce\":\"{s}\",\"url\":\"{s}\"}}",
                .{ jwk, nonce, url },
            );
        };

        var prot_b64_buf: [3072]u8 = undefined;
        const prot_b64 = b64url.Encoder.encode(&prot_b64_buf, prot_json);

        var pay_b64_buf: [8192]u8 = undefined;
        if (b64url.Encoder.calcSize(payload_json.len) > pay_b64_buf.len) return error.PayloadTooLarge;
        const pay_b64 = b64url.Encoder.encode(&pay_b64_buf, payload_json);

        var signing_input_buf: [12288]u8 = undefined;
        const signing_input = try std.fmt.bufPrint(&signing_input_buf, "{s}.{s}", .{ prot_b64, pay_b64 });

        const sig = try self.kp.sign(signing_input, null);
        const sig_bytes = sig.toBytes();
        var sig_b64_buf: [128]u8 = undefined;
        const sig_b64 = b64url.Encoder.encode(&sig_b64_buf, &sig_bytes);

        return std.fmt.bufPrint(
            out,
            "{{\"protected\":\"{s}\",\"payload\":\"{s}\",\"signature\":\"{s}\"}}",
            .{ prot_b64, pay_b64, sig_b64 },
        );
    }

    pub fn verifyFlattenedJws(
        self: *const AccountKey,
        protected_b64: []const u8,
        payload_b64: []const u8,
        signature_b64: []const u8,
    ) !void {
        var sig_bytes: [Ecdsa.Signature.encoded_length]u8 = undefined;
        const dec_len = try b64url.Decoder.calcSizeForSlice(signature_b64);
        if (dec_len != sig_bytes.len) return error.InvalidSignatureLength;
        try b64url.Decoder.decode(&sig_bytes, signature_b64);
        const sig = Ecdsa.Signature.fromBytes(sig_bytes);

        var signing_input_buf: [12288]u8 = undefined;
        const signing_input = try std.fmt.bufPrint(&signing_input_buf, "{s}.{s}", .{ protected_b64, payload_b64 });
        try sig.verify(signing_input, self.kp.public_key);
    }
};

test "ES256 JWS signing, RFC 7638 JWK thumbprint, and verification round-trip" {
    const seed: [32]u8 = @splat(0x42);
    const acct = try AccountKey.fromSeed(seed);

    var tp_buf: [43]u8 = undefined;
    const tp = try acct.jwkThumbprint(&tp_buf);
    try std.testing.expectEqual(@as(usize, 43), tp.len);

    var jws_buf: [8192]u8 = undefined;
    const jws = try acct.signFlattenedJws(
        "nonce-abc-123",
        "https://acme.test/acme/new-account",
        null,
        "{\"termsOfServiceAgreed\":true}",
        &jws_buf,
    );

    const ParsedJws = struct {
        protected: []const u8,
        payload: []const u8,
        signature: []const u8,
    };
    var stack_mem: [8192]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&stack_mem);
    const parsed = try std.json.parseFromSlice(ParsedJws, fba.allocator(), jws, .{});
    defer parsed.deinit();

    try acct.verifyFlattenedJws(parsed.value.protected, parsed.value.payload, parsed.value.signature);

    // Verify maximum-bound kid (512B), url (512B), and nonce (128B) fit comfortably.
    const max_kid: [512]u8 = @splat('k');
    const max_url: [512]u8 = @splat('u');
    const max_nonce: [128]u8 = @splat('n');
    const max_jws = try acct.signFlattenedJws(&max_nonce, &max_url, &max_kid, "{}", &jws_buf);
    try std.testing.expect(max_jws.len > 1024);
}

test "AccountKey.signFlattenedJws rejects quotes, backslashes, and control characters in protected header fields" {
    const seed: [32]u8 = @splat(0x42);
    const key = try AccountKey.fromSeed(seed);
    var out: [4096]u8 = undefined;
    try std.testing.expectError(error.InvalidJwsHeader, key.signFlattenedJws("bad\"nonce", "https://ca.test/acct", null, "{}", &out));
    try std.testing.expectError(error.InvalidJwsHeader, key.signFlattenedJws("nonce-1", "https://ca.test/acct\\x", null, "{}", &out));
    try std.testing.expectError(error.InvalidJwsHeader, key.signFlattenedJws("nonce-1", "https://ca.test/order", "https://ca.test/acct\n1", "{}", &out));
}
