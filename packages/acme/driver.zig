//! acme/driver: Drives one `Rfc8555Session` order to completion over an injected HTTPS
//! `Transport`, provisioning per-identifier challenges and pacing back-off, fail-closed.

const std = @import("std");
const assert = std.debug.assert;
const jws = @import("jws.zig");
const rfc8555 = @import("rfc8555.zig");
const transport_mod = @import("transport.zig");
const challenge_mod = @import("challenge.zig");
const pacer_mod = @import("pacer.zig");

const Rfc8555Session = rfc8555.Rfc8555Session;
const Transport = transport_mod.Transport;
const ChallengeSink = challenge_mod.ChallengeSink;
const ChallengeInfo = challenge_mod.ChallengeInfo;
const Pacer = pacer_mod.Pacer;

/// Signed JWS bodies: the finalize request carries a base64url CSR inside a base64url payload.
pub const request_body_bytes_max: usize = 16 * 1024;
/// Response head plus body; large enough for a full PEM chain at `cert_chain_bytes_max`.
pub const response_bytes_max: usize = rfc8555.cert_chain_bytes_max + 8 * 1024;
pub const exchanges_max_default: u16 = 256;
pub const exchanges_max_limit: u16 = 4096;
pub const poll_interval_sec_default: u32 = 2;
pub const wait_budget_sec_default: u32 = 15 * 60;

pub const Config = struct {
    directory_url: []const u8,
    /// DNS identifiers for one order; every one must appear as a SAN in `csr_der`.
    identifiers: []const []const u8,
    csr_der: []const u8,
    /// The caller's persistent account key. The driver never generates a key of its own,
    /// so every order run with the same key reuses the same ACME account.
    account_key: *const jws.AccountKey,
    /// Account URL previously returned for `account_key`; when set, `newAccount` is skipped.
    account_kid: ?[]const u8 = null,
    challenge_type: rfc8555.ChallengeType = .http_01,
    exchanges_max: u16 = exchanges_max_default,
    poll_attempts_max: u16 = rfc8555.max_poll_attempts_default,
    /// Minimum wait before re-polling a `pending`/`processing` order without `Retry-After`.
    poll_interval_sec: u32 = poll_interval_sec_default,
    /// Upper bound on the sum of all back-off waits for this order.
    wait_budget_sec: u32 = wait_budget_sec_default,
};

pub const Error = error{
    InvalidConfig,
    /// The ACME session failed; see `Driver.failureReason`.
    AcmeFailed,
    /// The transport failed; see `Driver.last_transport_error`. Never retried.
    TransportFailed,
    /// A challenge could not be presented; see `Driver.last_challenge_error`.
    ChallengeFailed,
    ExchangeLimitExceeded,
    WaitBudgetExceeded,
    /// The pacer refused to wait (for example on cancellation).
    WaitFailed,
};

pub const Outcome = struct {
    certificate_chain_pem: []const u8,
    /// Persist this with the account key to skip `newAccount` on the next order.
    account_kid: []const u8,
};

const Presented = struct {
    identifier_buf: [rfc8555.domain_bytes_max]u8 = undefined,
    identifier_len: u16 = 0,
    token_buf: [rfc8555.token_bytes_max]u8 = undefined,
    token_len: u16 = 0,
    key_auth_buf: [rfc8555.key_auth_bytes_max]u8 = undefined,
    key_auth_len: u16 = 0,
};

/// Holds ~100 KiB of fixed buffers; place it in static or heap memory, not a small stack.
pub const Driver = struct {
    session: Rfc8555Session,
    transport: Transport,
    challenges: ChallengeSink,
    pacer: Pacer,

    exchanges_max: u16,
    poll_interval_sec: u32,
    wait_budget_sec: u32,

    exchanges: u16 = 0,
    waited_sec: u32 = 0,
    presented: [rfc8555.identifiers_max]Presented = @splat(.{}),
    presented_count: u8 = 0,
    finished: bool = false,

    last_transport_error: ?anyerror = null,
    last_challenge_error: ?anyerror = null,

    body_scratch: [request_body_bytes_max]u8 = undefined,
    resp_buf: [response_bytes_max]u8 = undefined,

    pub fn init(
        self: *Driver,
        cfg: Config,
        transport: Transport,
        challenges: ChallengeSink,
        pacer: Pacer,
    ) Error!void {
        if (cfg.exchanges_max == 0 or cfg.exchanges_max > exchanges_max_limit) return error.InvalidConfig;
        if (cfg.poll_attempts_max == 0) return error.InvalidConfig;
        var kid_copy_buf: [rfc8555.url_bytes_max]u8 = undefined;
        const kid_copy: ?[]const u8 = if (cfg.account_kid) |kid| blk: {
            if (kid.len > kid_copy_buf.len) return error.InvalidConfig;
            @memcpy(kid_copy_buf[0..kid.len], kid);
            break :blk kid_copy_buf[0..kid.len];
        } else null;
        self.* = .{
            .session = Rfc8555Session.initMulti(
                cfg.identifiers,
                cfg.directory_url,
                cfg.account_key.*,
                cfg.csr_der,
                cfg.challenge_type,
            ) catch return error.InvalidConfig,
            .transport = transport,
            .challenges = challenges,
            .pacer = pacer,
            .exchanges_max = cfg.exchanges_max,
            .poll_interval_sec = cfg.poll_interval_sec,
            .wait_budget_sec = cfg.wait_budget_sec,
        };
        self.session.poll_attempts_max = cfg.poll_attempts_max;
        if (kid_copy) |kid| {
            self.session.setExistingAccountKid(kid) catch return error.InvalidConfig;
        }
    }

    pub fn failureReason(self: *const Driver) rfc8555.FailureReason {
        return self.session.failure;
    }

    /// Runs the order to completion. On any error every presented challenge is withdrawn
    /// and the driver stays terminal; a new order needs a new `init`.
    pub fn run(self: *Driver) Error!Outcome {
        assert(!self.finished);
        defer {
            self.finished = true;
            self.cleanupChallenges();
            std.crypto.secureZero(u8, std.mem.asBytes(&self.session.account_key));
        }
        while (self.session.state != .complete) {
            try self.step();
        }
        return .{
            .certificate_chain_pem = self.session.certificateChainPem(),
            .account_kid = self.session.accountKid(),
        };
    }

    fn step(self: *Driver) Error!void {
        switch (self.session.state) {
            .failed => return error.AcmeFailed,
            .complete => return,
            .waiting_challenge_ready => return self.presentChallenge(),
            else => {},
        }
        if (self.exchanges >= self.exchanges_max) return error.ExchangeLimitExceeded;

        const state_before = self.session.state;
        const req = self.session.nextRequest(&self.body_scratch) orelse {
            assert(self.session.state == .failed);
            return error.AcmeFailed;
        };
        self.exchanges += 1;
        const resp = self.transport.exchange(req, &self.resp_buf) catch |err| {
            self.last_transport_error = err;
            return error.TransportFailed;
        };
        self.session.onResponse(.{
            .status = resp.status,
            .replay_nonce = resp.replay_nonce,
            .location = resp.location,
            .retry_after = resp.retry_after,
            .now_epoch = self.pacer.nowEpoch(),
            .body = resp.body,
        });
        if (self.session.state == .failed) return error.AcmeFailed;
        if (req.method == .HEAD and resp.status >= 200 and resp.status < 300) return;

        try self.backOff(state_before, resp.status);
    }

    /// Waits only when the CA asked the client to come back later: a rate limit or outage
    /// that kept the state, or an order that is still `pending`/`processing`. A badNonce
    /// retry is immediate because the CA has just supplied the fresh nonce.
    fn backOff(self: *Driver, state_before: rfc8555.SessionState, status: u16) Error!void {
        const state_after = self.session.state;
        const repeating = state_after == state_before;
        const retry_after = self.session.retry_after_sec;
        const delay: u32 = if (repeating and (status == 429 or status == 503))
            @max(retry_after, 1)
        else if (repeating and status == 400)
            0
        else if (state_after == .poll_order)
            @max(retry_after, self.poll_interval_sec)
        else
            0;
        if (delay == 0) return;
        if (delay > self.wait_budget_sec - self.waited_sec) return error.WaitBudgetExceeded;
        self.waited_sec += delay;
        self.pacer.wait(delay) catch return error.WaitFailed;
    }

    fn presentChallenge(self: *Driver) Error!void {
        assert(self.session.state == .waiting_challenge_ready);
        if (self.presented_count >= self.presented.len) return error.ChallengeFailed;
        const info = ChallengeInfo{
            .identifier = self.session.authzDomain(),
            .challenge_type = self.session.challenge_type,
            .token = self.session.challengeToken(),
            .key_authorization = self.session.keyAuthorization(),
        };
        self.challenges.present(info) catch |err| {
            self.last_challenge_error = err;
            return error.ChallengeFailed;
        };
        const slot = &self.presented[self.presented_count];
        self.presented_count += 1;
        copyInto(&slot.identifier_buf, &slot.identifier_len, info.identifier);
        copyInto(&slot.token_buf, &slot.token_len, info.token);
        copyInto(&slot.key_auth_buf, &slot.key_auth_len, info.key_authorization);
        self.session.markChallengeLive();
        assert(self.session.state == .ack_challenge);
    }

    fn cleanupChallenges(self: *Driver) void {
        for (self.presented[0..self.presented_count]) |*slot| {
            self.challenges.cleanup(.{
                .identifier = slot.identifier_buf[0..slot.identifier_len],
                .challenge_type = self.session.challenge_type,
                .token = slot.token_buf[0..slot.token_len],
                .key_authorization = slot.key_auth_buf[0..slot.key_auth_len],
            });
        }
        self.presented_count = 0;
    }
};

fn copyInto(dst: []u8, dst_len: *u16, src: []const u8) void {
    assert(src.len <= dst.len);
    @memcpy(dst[0..src.len], src);
    dst_len.* = @intCast(src.len);
}
