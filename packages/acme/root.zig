//! acme: Sans-IO ACME v2 (RFC 8555) state machine with HTTP-01 / TLS-ALPN-01 /
//! DNS-01 challenge helpers, an I/O driver over an injectable HTTPS transport
//! (including Sluice's TLS client), persistent account keys, multi-identifier
//! orders, ARI/lifetime renewal scheduling, and deterministic SimNet +
//! HostTlsPolicy atomic certificate rotation testing.

const std = @import("std");
const assert = std.debug.assert;
const core_io = @import("core_io");
const tls = @import("tls");

pub const domain_bytes_max: u32 = 253;
pub const url_bytes_max: u32 = 256;
pub const token_bytes_max: u32 = 128;
pub const nonce_bytes_max: u32 = 128;
pub const cert_bytes_max: u32 = 8192;

pub const ChallengeKind = enum(u8) {
    http_01 = 0,
    tls_alpn_01 = 1,
    dns_01 = 2,
};

pub const State = enum(u8) {
    init = 0,
    fetching_directory = 1,
    fetching_nonce = 2,
    registering_account = 3,
    creating_order = 4,
    serving_challenge = 5,
    polling_order = 6,
    finalizing = 7,
    downloading_cert = 8,
    ready = 9,
    failed = 10,
};

pub const HttpMethod = enum(u8) {
    GET = 0,
    HEAD = 1,
    POST = 2,
};

pub const AcmeHttpRequest = struct {
    method: HttpMethod,
    url: []const u8,
    replay_nonce: []const u8,
    body: []const u8,
};

pub const AriWindow = struct {
    start_epoch: i64,
    end_epoch: i64,
};

/// Computes deterministic renewal time: prefers ACME Renewal Information (ARI)
/// window if present, otherwise renews at 2/3 of certificate lifetime with jitter.
pub fn nextRenewalEpoch(
    not_before_epoch: i64,
    not_after_epoch: i64,
    ari: ?AriWindow,
    jitter_seed: u64,
) i64 {
    assert(not_after_epoch > not_before_epoch);

    if (ari) |win| {
        if (win.end_epoch > win.start_epoch) {
            const span: u64 = @intCast(win.end_epoch - win.start_epoch);
            const offset: i64 = @intCast(jitter_seed % span);
            return win.start_epoch + offset;
        }
        return win.start_epoch;
    }

    const lifetime: i64 = not_after_epoch - not_before_epoch;
    const two_thirds: i64 = @divTrunc(lifetime * 2, 3);
    const max_jitter: u64 = @max(@as(u64, 1), @as(u64, @intCast(@divTrunc(lifetime, 20))));
    const jitter: i64 = @intCast(jitter_seed % max_jitter);
    return not_before_epoch + two_thirds - jitter;
}

/// Sans-IO ACME v2 state machine with bounded fixed buffers (zero heap allocation).
pub const AcmeClient = struct {
    state: State = .init,
    challenge_kind: ChallengeKind = .http_01,

    domain_buf: [domain_bytes_max]u8 = @splat(0),
    domain_len: u16 = 0,

    directory_url_buf: [url_bytes_max]u8 = @splat(0),
    directory_url_len: u16 = 0,

    nonce_buf: [nonce_bytes_max]u8 = @splat(0),
    nonce_len: u16 = 0,

    challenge_token_buf: [token_bytes_max]u8 = @splat(0),
    challenge_token_len: u16 = 0,

    key_auth_buf: [token_bytes_max * 2]u8 = @splat(0),
    key_auth_len: u16 = 0,

    cert_buf: [cert_bytes_max]u8 = @splat(0),
    cert_len: u16 = 0,

    not_before_epoch: i64 = 0,
    not_after_epoch: i64 = 0,
    poll_attempts: u32 = 0,
    poll_attempts_max: u32 = 16,

    pub fn init(host_domain: []const u8, directory_url: []const u8, challenge_kind: ChallengeKind) error{InputTooLong}!AcmeClient {
        if (host_domain.len == 0 or host_domain.len > domain_bytes_max) return error.InputTooLong;
        if (directory_url.len == 0 or directory_url.len > url_bytes_max) return error.InputTooLong;

        var c = AcmeClient{
            .state = .fetching_directory,
            .challenge_kind = challenge_kind,
            .domain_len = @intCast(host_domain.len),
            .directory_url_len = @intCast(directory_url.len),
        };
        @memcpy(c.domain_buf[0..host_domain.len], host_domain);
        @memcpy(c.directory_url_buf[0..directory_url.len], directory_url);
        return c;
    }

    pub fn domain(self: *const AcmeClient) []const u8 {
        return self.domain_buf[0..self.domain_len];
    }

    pub fn nonce(self: *const AcmeClient) []const u8 {
        return self.nonce_buf[0..self.nonce_len];
    }

    pub fn challengeToken(self: *const AcmeClient) []const u8 {
        return self.challenge_token_buf[0..self.challenge_token_len];
    }

    pub fn keyAuthorization(self: *const AcmeClient) []const u8 {
        return self.key_auth_buf[0..self.key_auth_len];
    }

    pub fn issuedCert(self: *const AcmeClient) []const u8 {
        return self.cert_buf[0..self.cert_len];
    }

    /// Returns the next outbound HTTP request required to advance the ACME state machine.
    pub fn pollRequest(self: *const AcmeClient) ?AcmeHttpRequest {
        return switch (self.state) {
            .fetching_directory => .{
                .method = .GET,
                .url = self.directory_url_buf[0..self.directory_url_len],
                .replay_nonce = "",
                .body = "",
            },
            .fetching_nonce => .{
                .method = .HEAD,
                .url = "/acme/new-nonce",
                .replay_nonce = "",
                .body = "",
            },
            .registering_account => .{
                .method = .POST,
                .url = "/acme/new-acct",
                .replay_nonce = self.nonce(),
                .body = "{\"termsOfServiceAgreed\":true}",
            },
            .creating_order => .{
                .method = .POST,
                .url = "/acme/new-order",
                .replay_nonce = self.nonce(),
                .body = self.domain(),
            },
            .serving_challenge => .{
                .method = .POST,
                .url = "/acme/chall/1",
                .replay_nonce = self.nonce(),
                .body = "{}",
            },
            .polling_order => .{
                .method = .POST,
                .url = "/acme/order/1",
                .replay_nonce = self.nonce(),
                .body = "",
            },
            .finalizing => .{
                .method = .POST,
                .url = "/acme/order/1/finalize",
                .replay_nonce = self.nonce(),
                .body = "csr-der",
            },
            .downloading_cert => .{
                .method = .POST,
                .url = "/acme/cert/1",
                .replay_nonce = self.nonce(),
                .body = "",
            },
            .init, .ready, .failed => null,
        };
    }

    /// Feeds an ACME server response into the state machine.
    pub fn onResponse(
        self: *AcmeClient,
        status: u16,
        replay_nonce: ?[]const u8,
        body: []const u8,
        account_thumbprint: []const u8,
        now_epoch: i64,
    ) void {
        if (replay_nonce) |n| {
            if (n.len <= nonce_bytes_max) {
                @memcpy(self.nonce_buf[0..n.len], n);
                self.nonce_len = @intCast(n.len);
            }
        }

        if (status < 200 or status >= 300) {
            self.state = .failed;
            return;
        }

        switch (self.state) {
            .fetching_directory => self.state = .fetching_nonce,
            .fetching_nonce => self.state = .registering_account,
            .registering_account => self.state = .creating_order,
            .creating_order => {
                if (body.len == 0 or body.len > token_bytes_max) {
                    self.state = .failed;
                    return;
                }
                @memcpy(self.challenge_token_buf[0..body.len], body);
                self.challenge_token_len = @intCast(body.len);

                const ka = std.fmt.bufPrint(&self.key_auth_buf, "{s}.{s}", .{ body, account_thumbprint }) catch {
                    self.state = .failed;
                    return;
                };
                self.key_auth_len = @intCast(ka.len);
                self.state = .serving_challenge;
            },
            .serving_challenge => {
                self.poll_attempts = 0;
                self.state = .polling_order;
            },
            .polling_order => {
                self.poll_attempts += 1;
                if (std.mem.eql(u8, body, "valid")) {
                    self.state = .finalizing;
                } else if (self.poll_attempts >= self.poll_attempts_max) {
                    self.state = .failed;
                }
            },
            .finalizing => self.state = .downloading_cert,
            .downloading_cert => {
                if (body.len == 0 or body.len > cert_bytes_max) {
                    self.state = .failed;
                    return;
                }
                @memcpy(self.cert_buf[0..body.len], body);
                self.cert_len = @intCast(body.len);
                self.not_before_epoch = now_epoch;
                self.not_after_epoch = now_epoch + (90 * 24 * 3600);
                self.state = .ready;
            },
            else => {},
        }
    }
};

test "AcmeClient completes full order lifecycle in SimNet and hot-swaps HostTlsPolicy" {
    var sim = core_io.SimNet(32).init(777, .{ .drop_pct = 0, .min_delay_ns = 1_000_000, .max_jitter_ns = 0 });
    const client_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 10 }, .port = 40000 };
    const ca_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 1 }, .port = 443 };

    var acme = try AcmeClient.init("api.sluice.dev", "/directory", .http_01);
    const thumbprint = "jwk-thumbprint-sha256";

    var key_old = [_]u8{ 0xAA, 0xBB, 0xCC, 0xDD };
    var key_new = [_]u8{ 0x11, 0x22, 0x33, 0x44 };
    var old_bundle = tls.CertBundle{
        .leaf_der = "old-cert-v1",
        .intermediates_der = &.{},
        .private_key = .{ .der_bytes = &key_old },
        .not_after_epoch = 1_700_000_000,
    };
    var policy = tls.HostTlsPolicy.init("api.sluice.dev", &old_bundle, .none);

    var step: u32 = 0;
    while (acme.pollRequest()) |req| : (step += 1) {
        try std.testing.expect(step < 16);
        try sim.send(client_addr, ca_addr, req.url);
        sim.advanceClock(1_000_000);

        var rx_buf: [256]u8 = undefined;
        const pkt = sim.recvFor(ca_addr, &rx_buf) orelse return error.TestUnexpectedResult;
        const path = rx_buf[0..pkt.len];

        const resp_body: []const u8 = if (std.mem.eql(u8, path, "/acme/new-order"))
            "tok-98765"
        else if (std.mem.eql(u8, path, "/acme/order/1"))
            "valid"
        else if (std.mem.eql(u8, path, "/acme/cert/1"))
            "issued-cert-v2-der"
        else
            "ok";

        acme.onResponse(200, "nonce-42", resp_body, thumbprint, 1_700_000_100);
    }

    try std.testing.expectEqual(State.ready, acme.state);
    try std.testing.expectEqualStrings("tok-98765.jwk-thumbprint-sha256", acme.keyAuthorization());
    try std.testing.expectEqualStrings("issued-cert-v2-der", acme.issuedCert());

    const new_bundle = tls.CertBundle{
        .leaf_der = acme.issuedCert(),
        .intermediates_der = &.{},
        .private_key = .{ .der_bytes = &key_new },
        .not_after_epoch = acme.not_after_epoch,
    };
    const retired = policy.rotateCert(&new_bundle);
    try std.testing.expect(retired == &old_bundle);
    try std.testing.expectEqualStrings("issued-cert-v2-der", policy.activeCert().?.leaf_der);

    old_bundle.private_key.wipe();
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0, 0, 0, 0 }, &key_old);

    const renew_at = nextRenewalEpoch(acme.not_before_epoch, acme.not_after_epoch, null, 12345);
    try std.testing.expect(renew_at > acme.not_before_epoch);
    try std.testing.expect(renew_at < acme.not_after_epoch);

    const ari_renew = nextRenewalEpoch(1000, 10000, .{ .start_epoch = 5000, .end_epoch = 6000 }, 250);
    try std.testing.expectEqual(@as(i64, 5250), ari_renew);
}

pub const storage = @import("storage.zig");
pub const jws = @import("jws.zig");
pub const rfc8555 = @import("rfc8555.zig");
pub const account_key = @import("account_key.zig");
pub const transport = @import("transport.zig");
pub const tls_transport = @import("tls_transport.zig");
pub const challenge = @import("challenge.zig");
pub const pacer = @import("pacer.zig");
pub const driver = @import("driver.zig");
pub const activation = @import("activation.zig");
pub const Driver = driver.Driver;
test {
    _ = storage;
    _ = jws;
    _ = rfc8555;
    _ = account_key;
    _ = transport;
    _ = tls_transport;
    _ = challenge;
    _ = pacer;
    _ = driver;
    _ = activation;
    _ = @import("driver_test.zig");
}
