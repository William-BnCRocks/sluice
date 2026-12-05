//! acme/challenge: Per-identifier challenge provisioning interface for the ACME driver,
//! derived HTTP-01 / DNS-01 / TLS-ALPN-01 values, and an `Http01Responder` adapter.

const std = @import("std");
const assert = std.debug.assert;
const rfc8555 = @import("rfc8555.zig");

const Sha256 = std.crypto.hash.sha2.Sha256;
const b64url = std.base64.url_safe_no_pad;

pub const dns01_txt_bytes: usize = 43;

/// One challenge that must be live before the driver tells the CA to validate it.
/// Slices borrow driver state and are only valid for the duration of the callback.
pub const ChallengeInfo = struct {
    /// Authorization identifier as reported by the CA (the base name for wildcards).
    identifier: []const u8,
    challenge_type: rfc8555.ChallengeType,
    token: []const u8,
    /// `token "." base64url(JWK thumbprint)`; the HTTP-01 response body.
    key_authorization: []const u8,

    /// SHA-256 of the key authorization: the TLS-ALPN-01 `acmeIdentifier` value.
    pub fn keyAuthorizationDigest(self: ChallengeInfo) [Sha256.digest_length]u8 {
        var digest: [Sha256.digest_length]u8 = undefined;
        Sha256.hash(self.key_authorization, &digest, .{});
        return digest;
    }

    /// base64url(SHA-256(key authorization)): the DNS-01 `_acme-challenge` TXT value.
    pub fn dns01TxtValue(self: ChallengeInfo, out: *[dns01_txt_bytes]u8) []const u8 {
        const digest = self.keyAuthorizationDigest();
        const encoded = b64url.Encoder.encode(out, &digest);
        assert(encoded.len == dns01_txt_bytes);
        return encoded;
    }
};

pub const ChallengeSink = struct {
    ctx: *anyopaque,
    /// Makes the challenge answerable. An error aborts the order before the CA is told to validate;
    /// implementations returning an error must leave no published state behind for `info`.
    presentFn: *const fn (ctx: *anyopaque, info: ChallengeInfo) anyerror!void,
    /// Withdraws a challenge previously presented, once the order completes or fails.
    cleanupFn: *const fn (ctx: *anyopaque, info: ChallengeInfo) void,

    pub fn present(self: ChallengeSink, info: ChallengeInfo) anyerror!void {
        return self.presentFn(self.ctx, info);
    }

    pub fn cleanup(self: ChallengeSink, info: ChallengeInfo) void {
        self.cleanupFn(self.ctx, info);
    }
};

/// Installs HTTP-01 key authorizations into a bounded `Http01Responder` under one order id.
pub const Http01ResponderSink = struct {
    responder: *rfc8555.Http01Responder,
    order_id: u64,
    deadline_ns: i64,

    pub fn sink(self: *Http01ResponderSink) ChallengeSink {
        return .{ .ctx = self, .presentFn = present, .cleanupFn = cleanup };
    }

    fn present(ctx: *anyopaque, info: ChallengeInfo) anyerror!void {
        const self: *Http01ResponderSink = @ptrCast(@alignCast(ctx));
        if (info.challenge_type != .http_01) return error.UnsupportedChallengeType;
        try self.responder.install(info.identifier, info.token, info.key_authorization, self.order_id, self.deadline_ns);
    }

    fn cleanup(ctx: *anyopaque, info: ChallengeInfo) void {
        const self: *Http01ResponderSink = @ptrCast(@alignCast(ctx));
        _ = self.responder.clearByTokenAndOrder(info.token, self.order_id);
    }
};

test "ChallengeInfo derives DNS-01 TXT and TLS-ALPN-01 digest values from the key authorization" {
    const info = ChallengeInfo{
        .identifier = "example.com",
        .challenge_type = .dns_01,
        .token = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA",
        .key_authorization = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA.9jg46WB3rR_AHD-EBXdN7cBkH1WOu0tA3M9fm21mqTI",
    };
    var txt: [dns01_txt_bytes]u8 = undefined;
    const value = info.dns01TxtValue(&txt);
    try std.testing.expectEqual(dns01_txt_bytes, value.len);

    var expected_digest: [32]u8 = undefined;
    Sha256.hash(info.key_authorization, &expected_digest, .{});
    try std.testing.expectEqualSlices(u8, &expected_digest, &info.keyAuthorizationDigest());
    var expected_txt: [dns01_txt_bytes]u8 = undefined;
    try std.testing.expectEqualStrings(b64url.Encoder.encode(&expected_txt, &expected_digest), value);
}

test "Http01ResponderSink installs and withdraws tokens and refuses non-HTTP-01 challenges" {
    var responder = rfc8555.Http01Responder{};
    var adapter = Http01ResponderSink{ .responder = &responder, .order_id = 7, .deadline_ns = 1_000 };
    const s = adapter.sink();
    const info = ChallengeInfo{
        .identifier = "www.example.com",
        .challenge_type = .http_01,
        .token = "tok-www",
        .key_authorization = "tok-www.thumb",
    };
    try s.present(info);
    const reply = responder.serve(.GET, "/.well-known/acme-challenge/tok-www", "www.example.com", 10);
    try std.testing.expectEqual(@as(u16, 200), reply.status);
    try std.testing.expectEqualStrings("tok-www.thumb", reply.body);

    s.cleanup(info);
    try std.testing.expectEqual(@as(u16, 404), responder.serve(.GET, "/.well-known/acme-challenge/tok-www", "www.example.com", 10).status);

    var dns_info = info;
    dns_info.challenge_type = .dns_01;
    try std.testing.expectError(error.UnsupportedChallengeType, s.present(dns_info));
}
