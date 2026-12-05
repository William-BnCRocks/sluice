//! acme/driver_test: Integration tests driving `Driver` against the in-memory `FakeCa`:
//! multi-identifier orders, persistent account key reuse, nonce replay and refresh,
//! back-off pacing, and fail-closed error handling.

const std = @import("std");
const jws = @import("jws.zig");
const rfc8555 = @import("rfc8555.zig");
const account_key = @import("account_key.zig");
const challenge = @import("challenge.zig");
const pacer_mod = @import("pacer.zig");
const driver_mod = @import("driver.zig");
const fake_ca = @import("fake_ca.zig");

const Driver = driver_mod.Driver;
const FakeCa = fake_ca.FakeCa;
const ManualPacer = pacer_mod.ManualPacer;

const csr_der = "FAKE-CSR-DER-WITH-ALL-SANS";
const seed_a: [32]u8 = @splat(0x5a);
const seed_b: [32]u8 = @splat(0x6b);

/// Records every presented and withdrawn challenge, optionally failing `present`.
const RecordingSink = struct {
    const entries_max = 16;

    presented: [entries_max][rfc8555.domain_bytes_max]u8 = undefined,
    presented_lens: [entries_max]usize = @splat(0),
    presented_count: usize = 0,
    dns_txt: [entries_max][challenge.dns01_txt_bytes]u8 = undefined,
    cleaned_count: usize = 0,
    fail_present: bool = false,

    fn sink(self: *RecordingSink) challenge.ChallengeSink {
        return .{ .ctx = self, .presentFn = present, .cleanupFn = cleanup };
    }

    fn identifier(self: *const RecordingSink, i: usize) []const u8 {
        return self.presented[i][0..self.presented_lens[i]];
    }

    fn present(ctx: *anyopaque, info: challenge.ChallengeInfo) anyerror!void {
        const self: *RecordingSink = @ptrCast(@alignCast(ctx));
        if (self.fail_present) return error.ProvisioningUnavailable;
        const i = self.presented_count;
        @memcpy(self.presented[i][0..info.identifier.len], info.identifier);
        self.presented_lens[i] = info.identifier.len;
        _ = info.dns01TxtValue(&self.dns_txt[i]);
        self.presented_count += 1;
    }

    fn cleanup(ctx: *anyopaque, info: challenge.ChallengeInfo) void {
        const self: *RecordingSink = @ptrCast(@alignCast(ctx));
        std.debug.assert(info.token.len > 0);
        self.cleaned_count += 1;
    }
};

const Harness = struct {
    ca: FakeCa = .{},
    responder: rfc8555.Http01Responder = .{},
    http_sink: challenge.Http01ResponderSink = undefined,
    pacer: ManualPacer = .{},
    driver: Driver = undefined,

    fn setUp(self: *Harness) void {
        self.http_sink = .{ .responder = &self.responder, .order_id = 1, .deadline_ns = std.math.maxInt(i64) };
        self.ca.responder = &self.responder;
    }

    fn start(self: *Harness, cfg: driver_mod.Config) !void {
        try self.driver.init(cfg, self.ca.transport(), self.http_sink.sink(), self.pacer.pacer());
    }

    fn startWithSink(self: *Harness, cfg: driver_mod.Config, s: challenge.ChallengeSink) !void {
        try self.driver.init(cfg, self.ca.transport(), s, self.pacer.pacer());
    }

    fn activeResponderEntries(self: *const Harness) usize {
        var n: usize = 0;
        for (self.responder.entries) |e| {
            if (e.active) n += 1;
        }
        return n;
    }
};

fn baseConfig(key: *const jws.AccountKey, identifiers: []const []const u8) driver_mod.Config {
    return .{
        .directory_url = fake_ca.directory_url,
        .identifiers = identifiers,
        .csr_der = csr_der,
        .account_key = key,
    };
}

test "Driver completes a three-identifier HTTP-01 order validated through the live responder" {
    const key = try jws.AccountKey.fromSeed(seed_a);
    var h = Harness{};
    h.setUp();
    const names = [_][]const u8{ "example.com", "www.example.com", "api.example.com" };
    try h.start(baseConfig(&key, &names));

    const outcome = try h.driver.run();
    try std.testing.expectEqualStrings(fake_ca.leaf_pem, outcome.certificate_chain_pem);
    try std.testing.expectEqualStrings("https://ca.test/acct/0", outcome.account_kid);

    try std.testing.expectEqual(@as(usize, 3), h.ca.lastOrderIdentifierCount());
    try std.testing.expectEqual(@as(u32, 3), h.ca.stats.challenge_acks);
    try std.testing.expectEqual(@as(u32, 0), h.ca.stats.challenge_validation_failures);
    try std.testing.expectEqual(@as(usize, 3), h.ca.countRequests(.POST, "/authz/0/"));
    try std.testing.expectEqual(@as(usize, 1), h.ca.countRequests(.POST, "/chall/0/0/http"));
    try std.testing.expectEqual(@as(usize, 1), h.ca.countRequests(.POST, "/chall/0/1/http"));
    try std.testing.expectEqual(@as(usize, 1), h.ca.countRequests(.POST, "/chall/0/2/http"));
    try std.testing.expectEqual(@as(usize, 0), h.ca.countRequests(.POST, "/chall/0/0/dns"));
    try std.testing.expectEqual(@as(u32, 1), h.ca.stats.finalize_calls);
    try std.testing.expectEqual(csr_der.len, h.ca.lastOrderCsrLen());
    try std.testing.expectEqual(@as(u32, 1), h.ca.stats.cert_downloads);

    try std.testing.expectEqual(@as(u32, 0), h.ca.stats.nonce_replays);
    try std.testing.expectEqual(@as(u32, 0), h.ca.stats.unknown_nonces);
    try std.testing.expectEqual(@as(u32, 0), h.ca.stats.signature_failures);
    try std.testing.expectEqual(h.ca.stats.posts - 1, h.ca.stats.kid_posts);
    // Every challenge is withdrawn once the order is complete.
    try std.testing.expectEqual(@as(usize, 0), h.activeResponderEntries());
}

test "Driver maps wildcard and base DNS-01 authorizations back to their requested identifiers" {
    const key = try jws.AccountKey.fromSeed(seed_a);
    var h = Harness{};
    h.setUp();
    var rec = RecordingSink{};
    const names = [_][]const u8{ "*.example.com", "example.com" };
    var cfg = baseConfig(&key, &names);
    cfg.challenge_type = .dns_01;
    try h.startWithSink(cfg, rec.sink());

    _ = try h.driver.run();
    try std.testing.expectEqual(@as(usize, 2), rec.presented_count);
    try std.testing.expectEqualStrings("example.com", rec.identifier(0));
    try std.testing.expectEqualStrings("example.com", rec.identifier(1));
    try std.testing.expect(!std.mem.eql(u8, &rec.dns_txt[0], &rec.dns_txt[1]));
    try std.testing.expectEqual(@as(usize, 2), rec.cleaned_count);
    try std.testing.expectEqual(@as(usize, 1), h.ca.countRequests(.POST, "/chall/0/0/dns"));
    try std.testing.expectEqual(@as(usize, 1), h.ca.countRequests(.POST, "/chall/0/1/dns"));
}

test "Driver reuses one ACME account across orders for a persistent caller-supplied key" {
    var h = Harness{};
    h.setUp();

    // The caller persists its key as PEM and reloads it for every order.
    const original = try jws.AccountKey.fromSeed(seed_a);
    var pem_buf: [account_key.sec1_pem_bytes_max]u8 = undefined;
    const pem = try account_key.encodeSec1Pem(&original, &pem_buf);
    const names = [_][]const u8{ "example.com", "www.example.com" };

    const key_first = try account_key.parsePem(pem);
    try h.start(baseConfig(&key_first, &names));
    const first = try h.driver.run();
    var kid_buf: [rfc8555.url_bytes_max]u8 = undefined;
    const kid = kid_buf[0..first.account_kid.len];
    @memcpy(kid, first.account_kid);
    try std.testing.expectEqual(@as(u32, 1), h.ca.stats.accounts_created);
    try std.testing.expectEqual(@as(u32, 1), h.ca.stats.new_account_calls);

    var tp: [43]u8 = undefined;
    try std.testing.expectEqualStrings(try original.jwkThumbprint(&tp), &h.ca.accounts[0].thumbprint);

    // Same key without a cached kid: newAccount resolves to the existing account (200).
    const key_second = try account_key.parsePem(pem);
    try h.start(baseConfig(&key_second, &names));
    const second = try h.driver.run();
    try std.testing.expectEqualStrings(kid, second.account_kid);
    try std.testing.expectEqual(@as(u32, 1), h.ca.stats.accounts_created);
    try std.testing.expectEqual(@as(u32, 2), h.ca.stats.new_account_calls);

    // Same key with the cached kid: newAccount is skipped entirely.
    const key_third = try account_key.parsePem(pem);
    var cfg = baseConfig(&key_third, &names);
    cfg.account_kid = kid;
    try h.start(cfg);
    const third = try h.driver.run();
    try std.testing.expectEqualStrings(kid, third.account_kid);
    try std.testing.expectEqual(@as(u32, 2), h.ca.stats.new_account_calls);
    try std.testing.expectEqual(@as(u32, 1), h.ca.stats.accounts_created);
    try std.testing.expectEqual(@as(usize, 3), h.ca.order_count);

    // A different key is a different account.
    const other = try jws.AccountKey.fromSeed(seed_b);
    try h.start(baseConfig(&other, &names));
    const fourth = try h.driver.run();
    try std.testing.expectEqualStrings("https://ca.test/acct/1", fourth.account_kid);
    try std.testing.expectEqual(@as(u32, 2), h.ca.stats.accounts_created);
    try std.testing.expectEqual(@as(u32, 0), h.ca.stats.nonce_replays);
}

test "Driver refuses a cached kid signed by a key the CA does not know, without generating a new key" {
    var h = Harness{};
    h.setUp();
    const key = try jws.AccountKey.fromSeed(seed_b);
    const names = [_][]const u8{"example.com"};
    var cfg = baseConfig(&key, &names);
    cfg.account_kid = "https://ca.test/acct/3";
    try h.start(cfg);
    try std.testing.expectError(error.AcmeFailed, h.driver.run());
    try std.testing.expectEqual(rfc8555.FailureReason.http_error, h.driver.failureReason());
    try std.testing.expectEqual(@as(u32, 0), h.ca.stats.new_account_calls);
    try std.testing.expectEqual(@as(u32, 0), h.ca.stats.accounts_created);
}

test "Driver retries badNonce with the fresh nonce and never replays a consumed nonce" {
    const key = try jws.AccountKey.fromSeed(seed_a);
    var h = Harness{};
    h.setUp();
    h.ca.faults.bad_nonce_on_post = 3;
    h.ca.faults.bad_nonce_repeat = 2;
    const names = [_][]const u8{ "example.com", "www.example.com" };
    try h.start(baseConfig(&key, &names));

    _ = try h.driver.run();
    try std.testing.expectEqual(@as(u32, 2), h.ca.stats.bad_nonce_injected);
    try std.testing.expectEqual(@as(u32, 0), h.ca.stats.nonce_replays);
    try std.testing.expectEqual(@as(u32, 0), h.ca.stats.unknown_nonces);
    // badNonce retries are immediate; the only wait precedes the first order poll.
    try std.testing.expectEqualSlices(u32, &.{driver_mod.poll_interval_sec_default}, h.pacer.recordedWaits());
}

test "Driver refreshes the nonce via HEAD newNonce when a response omits Replay-Nonce" {
    const key = try jws.AccountKey.fromSeed(seed_a);
    var h = Harness{};
    h.setUp();
    h.ca.faults.omit_nonce_on_post = 2;
    const names = [_][]const u8{"example.com"};
    try h.start(baseConfig(&key, &names));

    _ = try h.driver.run();
    try std.testing.expectEqual(@as(usize, 2), h.ca.countRequests(.HEAD, "/nonce"));
    try std.testing.expectEqual(@as(u32, 0), h.ca.stats.nonce_replays);
    try std.testing.expectEqual(@as(u32, 0), h.ca.stats.unknown_nonces);
}

test "Driver fails closed once badNonce retries are exhausted and withdraws challenges" {
    const key = try jws.AccountKey.fromSeed(seed_a);
    var h = Harness{};
    h.setUp();
    h.ca.faults.bad_nonce_on_post = 4;
    h.ca.faults.bad_nonce_repeat = 100;
    const names = [_][]const u8{ "example.com", "www.example.com" };
    try h.start(baseConfig(&key, &names));

    try std.testing.expectError(error.AcmeFailed, h.driver.run());
    try std.testing.expectEqual(rfc8555.FailureReason.bad_nonce_exhausted, h.driver.failureReason());
    try std.testing.expectEqual(@as(u32, rfc8555.max_bad_nonce_retries + 1), h.ca.stats.bad_nonce_injected);
    try std.testing.expectEqual(@as(usize, 0), h.activeResponderEntries());
}

test "Driver paces rate limits, pending polls, and processing with Retry-After and the poll interval" {
    const key = try jws.AccountKey.fromSeed(seed_a);
    var h = Harness{};
    h.setUp();
    h.ca.faults.rate_limit_new_order = "7";
    h.ca.faults.pending_polls_before_ready = 2;
    h.ca.faults.processing_polls = 1;
    h.ca.faults.order_retry_after = "4";
    const names = [_][]const u8{"example.com"};
    var cfg = baseConfig(&key, &names);
    cfg.poll_interval_sec = 3;
    try h.start(cfg);

    _ = try h.driver.run();
    // 429 on newOrder, first poll after the challenge, two pending polls, finalize->processing, and one processing poll.
    try std.testing.expectEqualSlices(u32, &.{ 7, 3, 4, 4, 4, 4 }, h.pacer.recordedWaits());
    try std.testing.expectEqual(@as(u32, 26), h.driver.waited_sec);
    try std.testing.expectEqual(@as(u32, 2), h.ca.stats.new_order_calls);
}

test "Driver uses the poll interval when the CA omits Retry-After on pending polls" {
    const key = try jws.AccountKey.fromSeed(seed_a);
    var h = Harness{};
    h.setUp();
    h.ca.faults.pending_polls_before_ready = 1;
    const names = [_][]const u8{"example.com"};
    var cfg = baseConfig(&key, &names);
    cfg.poll_interval_sec = 5;
    try h.start(cfg);
    _ = try h.driver.run();
    try std.testing.expectEqualSlices(u32, &.{ 5, 5 }, h.pacer.recordedWaits());
}

test "Driver stops when back-off would exceed the wait budget" {
    const key = try jws.AccountKey.fromSeed(seed_a);
    var h = Harness{};
    h.setUp();
    h.ca.faults.rate_limit_new_order = "120";
    const names = [_][]const u8{"example.com"};
    var cfg = baseConfig(&key, &names);
    cfg.wait_budget_sec = 60;
    try h.start(cfg);
    try std.testing.expectError(error.WaitBudgetExceeded, h.driver.run());
    try std.testing.expectEqual(@as(usize, 0), h.pacer.wait_count);
}

const FaultCase = struct {
    name: []const u8,
    faults: fake_ca.Faults,
    reason: rfc8555.FailureReason,
    challenge_acks: u32,
};

test "Driver fails closed on unrequested, mislabeled, rejected, erroring, and malformed CA responses" {
    const key = try jws.AccountKey.fromSeed(seed_a);
    const names = [_][]const u8{ "example.com", "www.example.com" };
    const cases = [_]FaultCase{
        .{ .name = "extra authorization", .faults = .{ .extra_unrequested_authz = true }, .reason = .identifier_mismatch, .challenge_acks = 2 },
        .{ .name = "wrong identifier", .faults = .{ .authz_identifier_override = "other.example.org" }, .reason = .identifier_mismatch, .challenge_acks = 0 },
        .{ .name = "rejected challenge", .faults = .{ .reject_challenges = true }, .reason = .order_invalid, .challenge_acks = 2 },
        .{ .name = "finalize 500", .faults = .{ .fail_path_prefix = "/order/0/finalize" }, .reason = .http_error, .challenge_acks = 2 },
        .{ .name = "directory 503 without Retry-After", .faults = .{ .fail_path_prefix = "/dir", .fail_status = 503 }, .reason = .http_error, .challenge_acks = 0 },
        .{ .name = "key instead of certificate", .faults = .{ .cert_body_override = "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n" }, .reason = .empty_certificate, .challenge_acks = 2 },
        .{ .name = "plain-http account URL", .faults = .{ .new_account_location_override = "http://ca.test/acct/0" }, .reason = .malformed_json, .challenge_acks = 0 },
        .{ .name = "poll limit", .faults = .{ .pending_polls_before_ready = 1000 }, .reason = .poll_limit_exceeded, .challenge_acks = 2 },
    };
    for (cases) |case| {
        var h = Harness{};
        h.setUp();
        h.ca.faults = case.faults;
        var cfg = baseConfig(&key, &names);
        cfg.poll_attempts_max = 4;
        try h.start(cfg);
        _ = h.driver.run() catch |err| {
            std.testing.expectEqual(error.AcmeFailed, err) catch |e| {
                std.debug.print("case '{s}' returned {s}\n", .{ case.name, @errorName(err) });
                return e;
            };
            std.testing.expectEqual(case.reason, h.driver.failureReason()) catch |e| {
                std.debug.print("case '{s}' failed with {s}\n", .{ case.name, @tagName(h.driver.failureReason()) });
                return e;
            };
            try std.testing.expectEqual(case.challenge_acks, h.ca.stats.challenge_acks);
            const downloads: u32 = if (case.reason == .empty_certificate) 1 else 0;
            try std.testing.expectEqual(downloads, h.ca.stats.cert_downloads);
            try std.testing.expectEqual(@as(usize, 0), h.activeResponderEntries());
            continue;
        };
        std.debug.print("case '{s}' unexpectedly succeeded\n", .{case.name});
        return error.TestUnexpectedResult;
    }
}

test "Driver surfaces transport failures without retrying the signed request" {
    const key = try jws.AccountKey.fromSeed(seed_a);
    var h = Harness{};
    h.setUp();
    h.ca.faults.transport_error_on_exchange = 6;
    const names = [_][]const u8{"example.com"};
    try h.start(baseConfig(&key, &names));
    try std.testing.expectError(error.TransportFailed, h.driver.run());
    try std.testing.expectEqual(@as(?anyerror, error.ConnectionResetByPeer), h.driver.last_transport_error);
    try std.testing.expectEqual(@as(u32, 6), h.ca.stats.exchanges);
    try std.testing.expectEqual(@as(usize, 0), h.activeResponderEntries());
}

test "Driver aborts before acknowledging when a challenge cannot be presented or is not served" {
    const key = try jws.AccountKey.fromSeed(seed_a);
    const names = [_][]const u8{ "example.com", "www.example.com" };
    {
        var h = Harness{};
        h.setUp();
        var rec = RecordingSink{ .fail_present = true };
        try h.startWithSink(baseConfig(&key, &names), rec.sink());
        try std.testing.expectError(error.ChallengeFailed, h.driver.run());
        try std.testing.expectEqual(@as(?anyerror, error.ProvisioningUnavailable), h.driver.last_challenge_error);
        try std.testing.expectEqual(@as(u32, 0), h.ca.stats.challenge_acks);
    }
    {
        // The sink claims success but serves nothing; the CA's validation fetch fails.
        var h = Harness{};
        h.setUp();
        var rec = RecordingSink{};
        try h.startWithSink(baseConfig(&key, &names), rec.sink());
        try std.testing.expectError(error.AcmeFailed, h.driver.run());
        try std.testing.expectEqual(rfc8555.FailureReason.order_invalid, h.driver.failureReason());
        try std.testing.expectEqual(@as(u32, 2), h.ca.stats.challenge_validation_failures);
        try std.testing.expectEqual(rec.presented_count, rec.cleaned_count);
    }
}

test "Driver enforces its exchange limit" {
    const key = try jws.AccountKey.fromSeed(seed_a);
    var h = Harness{};
    h.setUp();
    const names = [_][]const u8{"example.com"};
    var cfg = baseConfig(&key, &names);
    cfg.exchanges_max = 5;
    try h.start(cfg);
    try std.testing.expectError(error.ExchangeLimitExceeded, h.driver.run());
    try std.testing.expectEqual(@as(u32, 5), h.ca.stats.exchanges);
}

test "Driver rejects invalid configurations before any exchange" {
    const key = try jws.AccountKey.fromSeed(seed_a);
    var h = Harness{};
    h.setUp();
    const nine = [_][]const u8{ "a.test", "b.test", "c.test", "d.test", "e.test", "f.test", "g.test", "h.test", "i.test" };
    const cases = [_]driver_mod.Config{
        baseConfig(&key, &.{}),
        baseConfig(&key, &.{ "example.com", "EXAMPLE.com" }),
        baseConfig(&key, &.{"bad\"name"}),
        baseConfig(&key, &nine),
        .{ .directory_url = "http://ca.test/dir", .identifiers = &.{"example.com"}, .csr_der = csr_der, .account_key = &key },
        .{ .directory_url = fake_ca.directory_url, .identifiers = &.{"example.com"}, .csr_der = "", .account_key = &key },
        .{ .directory_url = fake_ca.directory_url, .identifiers = &.{"example.com"}, .csr_der = csr_der, .account_key = &key, .account_kid = "http://ca.test/acct/0" },
        .{ .directory_url = fake_ca.directory_url, .identifiers = &.{"example.com"}, .csr_der = csr_der, .account_key = &key, .exchanges_max = 0 },
        .{ .directory_url = fake_ca.directory_url, .identifiers = &.{"example.com"}, .csr_der = csr_der, .account_key = &key, .poll_attempts_max = 0 },
    };
    for (cases) |cfg| {
        try std.testing.expectError(error.InvalidConfig, h.start(cfg));
    }
    try std.testing.expectEqual(@as(u32, 0), h.ca.stats.exchanges);
}

test "Driver paces rate-limited HEAD newNonce responses and enforces wait budget" {
    const key = try jws.AccountKey.fromSeed(seed_a);
    const names = [_][]const u8{"example.com"};

    {
        var h = Harness{};
        h.setUp();
        h.ca.faults.rate_limit_head_nonce = "5";
        try h.start(baseConfig(&key, &names));
        _ = try h.driver.run();
        try std.testing.expectEqualSlices(u32, &.{ 5, 2 }, h.pacer.recordedWaits());
        try std.testing.expectEqual(@as(u32, 2), h.ca.stats.heads);
    }

    {
        var h = Harness{};
        h.setUp();
        h.ca.faults.rate_limit_head_nonce = "15";
        var cfg = baseConfig(&key, &names);
        cfg.wait_budget_sec = 10;
        try h.start(cfg);
        try std.testing.expectError(error.WaitBudgetExceeded, h.driver.run());
        try std.testing.expectEqual(@as(u32, 1), h.ca.stats.heads);
    }
}

test "Driver.init preserves Outcome.account_kid when reusing the same Driver instance" {
    const key = try jws.AccountKey.fromSeed(seed_a);
    const names = [_][]const u8{"example.com"};
    var h = Harness{};
    h.setUp();
    try h.start(baseConfig(&key, &names));
    const first = try h.driver.run();

    var second_cfg = baseConfig(&key, &names);
    second_cfg.account_kid = first.account_kid;
    try h.start(second_cfg);
    const second = try h.driver.run();
    try std.testing.expectEqualStrings(second.account_kid, h.driver.session.accountKid());
    try std.testing.expectEqual(@as(u32, 1), h.ca.stats.new_account_calls);
}
