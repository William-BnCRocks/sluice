//! bio_pipe: Role-agnostic sans-IO memory-BIO TLS pipe with an atomic
//! post-handshake verification gate.
//!
//! `BioPipe` owns an AWS-LC `SSL` object and its paired network-side memory
//! `BIO` (`BIO_new_bio_pair`). Plaintext reads and writes are strictly gated on
//! `state == .established`, which is only entered after `stepHandshake`
//! completes the TLS handshake AND the caller-supplied `verifyFn` succeeds.

const std = @import("std");
const assert = std.debug.assert;
const build_options = @import("build_options");
const tls_ctx = @import("ctx.zig");

const c = if (build_options.enable_tls) @import("tls_c") else struct {};

pub const bio_buf_bytes: usize = 32 * 1024;

pub const Role = enum(u8) {
    client = 0,
    server = 1,
};

pub const State = enum(u8) {
    handshaking = 0,
    established = 1,
    failed = 2,
};

pub const HandshakeStep = enum(u8) {
    want_read = 0,
    want_write = 1,
    established = 2,
};

pub const WriteResult = union(enum) {
    wrote: usize,
    want_read,
    want_write,
    failed,
};

pub const ReadResult = union(enum) {
    bytes: usize,
    eof,
    want_read,
    want_write,
    failed,
};

/// Outcome of `BioPipe.shutdownChecked`.
pub const ShutdownResult = enum(u8) {
    /// close_notify is written to the outbound memory BIO (now or earlier).
    sent = 0,
    /// The outbound memory BIO is full; drain ciphertext, then call again.
    want_write = 1,
    /// No close_notify can follow; the write direction is unusable.
    failed = 2,
};

pub const BioPipe = if (build_options.enable_tls) struct {
    role: Role,
    state: State = .handshaking,
    read_failed: bool = false,
    write_failed: bool = false,
    ssl: ?*c.SSL = null,
    net_bio: ?*c.BIO = null,

    /// Allocates a new `SSL` handle from the borrowed `ssl_ctx` (`*SSL_CTX`) and
    /// attaches a 32 KiB memory BIO pair. The caller must keep `ssl_ctx` alive
    /// for the lifetime of the `BioPipe` (or rely on AWS-LC refcounting).
    pub fn init(role: Role, ssl_ctx_raw: *anyopaque) error{ SslInitFailed, BioPairFailed }!BioPipe {
        const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(ssl_ctx_raw));
        const ssl = c.SSL_new(ssl_ctx) orelse return error.SslInitFailed;
        errdefer c.SSL_free(ssl);

        var int_bio_opt: ?*c.BIO = null;
        var net_bio_opt: ?*c.BIO = null;
        if (c.BIO_new_bio_pair(&int_bio_opt, bio_buf_bytes, &net_bio_opt, bio_buf_bytes) != 1) {
            return error.BioPairFailed;
        }
        const net_bio = net_bio_opt orelse return error.BioPairFailed;
        c.SSL_set_bio(ssl, int_bio_opt, int_bio_opt);

        return .{
            .role = role,
            .state = .handshaking,
            .ssl = ssl,
            .net_bio = net_bio,
        };
    }

    /// Frees the underlying `SSL` and network-side `BIO` idempotently.
    pub fn deinit(self: *BioPipe) void {
        if (self.net_bio) |bio| {
            _ = c.BIO_free(bio);
            self.net_bio = null;
        }
        if (self.ssl) |ssl| {
            c.SSL_free(ssl);
            self.ssl = null;
        }
        self.state = .failed;
        self.read_failed = true;
        self.write_failed = true;
    }

    /// Returns the raw `*SSL` handle for pre-handshake configuration (SNI, ALPN)
    /// or post-handshake inspection inside `verifyFn`.
    pub fn sslPtr(self: *const BioPipe) ?*anyopaque {
        const ssl = self.ssl orelse return null;
        return @ptrCast(ssl);
    }

    /// Advances the TLS handshake one step. When AWS-LC reports handshake
    /// completion (`rc == 1`), `verifyFn(verify_ctx, ssl_ptr)` is invoked
    /// atomically BEFORE `self.state` transitions to `.established`. Any
    /// verification or handshake failure permanently transitions `self.state`
    /// to `.failed`.
    pub fn stepHandshake(
        self: *BioPipe,
        verify_ctx: anytype,
        comptime verifyFn: fn (@TypeOf(verify_ctx), *anyopaque) anyerror!void,
    ) anyerror!HandshakeStep {
        if (self.state == .established) return .established;
        if (self.state == .failed or self.ssl == null) return error.TlsHandshakeFailed;

        const ssl = self.ssl.?;
        const rc = switch (self.role) {
            .client => c.SSL_connect(ssl),
            .server => c.SSL_accept(ssl),
        };
        if (rc == 1) {
            verifyFn(verify_ctx, @ptrCast(ssl)) catch |err| {
                self.state = .failed;
                return err;
            };
            self.state = .established;
            return .established;
        }

        const ssl_err = c.SSL_get_error(ssl, rc);
        if (ssl_err == c.SSL_ERROR_WANT_WRITE) return .want_write;
        if (ssl_err == c.SSL_ERROR_WANT_READ) return .want_read;
        self.state = .failed;
        return error.TlsHandshakeFailed;
    }

    /// Writes plaintext into the established TLS session. Fails closed unless
    /// `self.state == .established` and the write direction has not failed.
    pub fn writePlain(self: *BioPipe, data: []const u8) WriteResult {
        if (self.state != .established or self.write_failed or self.ssl == null) return .failed;
        if (data.len == 0) return .{ .wrote = 0 };
        const ssl = self.ssl.?;
        const to_write: c_int = @intCast(@min(data.len, std.math.maxInt(c_int)));
        const n = c.SSL_write(ssl, data.ptr, to_write);
        if (n > 0) return .{ .wrote = @intCast(n) };
        const ssl_err = c.SSL_get_error(ssl, n);
        if (ssl_err == c.SSL_ERROR_WANT_WRITE) return .want_write;
        if (ssl_err == c.SSL_ERROR_WANT_READ) return .want_read;
        self.write_failed = true;
        return .failed;
    }

    /// Reads decrypted plaintext from the established TLS session. Fails closed
    /// unless `self.state == .established` and the read direction has not failed.
    /// Post-handshake read failures (e.g. peer TCP half-close without `close_notify`)
    /// latch `read_failed` without blocking outbound error responses on `writePlain`.
    pub fn readPlain(self: *BioPipe, out: []u8) ReadResult {
        if (self.state != .established or self.read_failed or self.ssl == null) return .failed;
        if (out.len == 0) return .{ .bytes = 0 };
        const ssl = self.ssl.?;
        const cap: c_int = @intCast(@min(out.len, std.math.maxInt(c_int)));
        const n = c.SSL_read(ssl, out.ptr, cap);
        if (n > 0) return .{ .bytes = @intCast(n) };
        const ssl_err = c.SSL_get_error(ssl, n);
        if (ssl_err == c.SSL_ERROR_ZERO_RETURN) return .eof;
        if (ssl_err == c.SSL_ERROR_WANT_READ) return .want_read;
        if (ssl_err == c.SSL_ERROR_WANT_WRITE) return .want_write;
        self.read_failed = true;
        return .failed;
    }

    /// Returns true if AWS-LC has already decrypted plaintext buffered inside `SSL`.
    pub fn hasPendingPlain(self: *const BioPipe) bool {
        const ssl = self.ssl orelse return false;
        return c.SSL_has_pending(ssl) != 0;
    }

    /// Returns true if unread ciphertext is buffered in the internal read BIO.
    pub fn hasPendingRbio(self: *const BioPipe) bool {
        const ssl = self.ssl orelse return false;
        const rbio = c.SSL_get_rbio(ssl);
        if (rbio == null) return false;
        return c.BIO_ctrl_pending(rbio) > 0;
    }

    /// Returns the number of ciphertext bytes `feedCiphertext` can accept immediately.
    pub fn netWriteGuarantee(self: *const BioPipe) usize {
        const bio = self.net_bio orelse return 0;
        return c.BIO_ctrl_get_write_guarantee(bio);
    }

    /// Feeds inbound ciphertext from the network into the memory BIO pair.
    pub fn feedCiphertext(self: *BioPipe, data: []const u8) error{TlsIoFailed}!usize {
        const bio = self.net_bio orelse return error.TlsIoFailed;
        if (data.len == 0) return 0;
        const cap = @min(data.len, std.math.maxInt(c_int));
        const w = c.BIO_write(bio, data.ptr, @intCast(cap));
        if (w <= 0) return error.TlsIoFailed;
        return @intCast(w);
    }

    /// Signals transport EOF on the inbound side of the memory BIO pair.
    pub fn eofCiphertext(self: *BioPipe) void {
        if (self.net_bio) |bio| {
            _ = c.BIO_shutdown_wr(bio);
        }
    }

    /// Returns the number of outbound ciphertext bytes waiting to be flushed.
    pub fn pendingCiphertext(self: *const BioPipe) usize {
        const bio = self.net_bio orelse return 0;
        return c.BIO_ctrl_pending(bio);
    }

    /// Drains up to `out.len` bytes of outbound ciphertext from the memory BIO pair.
    pub fn drainCiphertext(self: *BioPipe, out: []u8) usize {
        const bio = self.net_bio orelse return 0;
        if (out.len == 0 or c.BIO_ctrl_pending(bio) == 0) return 0;
        const cap: c_int = @intCast(@min(out.len, std.math.maxInt(c_int)));
        const n = c.BIO_read(bio, out.ptr, cap);
        if (n <= 0) return 0;
        return @intCast(n);
    }

    /// Queues a TLS close_notify alert best-effort (caller should drain outbound ciphertext).
    pub fn shutdownBestEffort(self: *BioPipe) void {
        if (self.ssl) |ssl| {
            _ = c.SSL_shutdown(ssl);
        }
    }

    /// Answers a close_notify the peer already sent by writing ours into the
    /// outbound memory BIO. One `SSL_shutdown` call per invocation; it never
    /// reads records, so it needs a close_notify that `readPlain` reported as
    /// `.eof`. AWS-LC returns 1 without sending mid-handshake, under quiet
    /// shutdown, and records a fatal alert as a received shutdown too, so each
    /// of those fails here instead. `.sent` repeats once sent, also after
    /// `shutdownBestEffort` queued the alert.
    pub fn shutdownChecked(self: *BioPipe) ShutdownResult {
        if (self.state != .established or self.read_failed or self.write_failed) return .failed;
        const ssl = self.ssl orelse return .failed;
        if (c.SSL_get_quiet_shutdown(ssl) != 0) return .failed;
        if ((c.SSL_get_shutdown(ssl) & c.SSL_RECEIVED_SHUTDOWN) == 0) return .failed;

        const rc = c.SSL_shutdown(ssl);
        if (rc == 1) {
            assert((c.SSL_get_shutdown(ssl) & c.SSL_SENT_SHUTDOWN) != 0);
            return .sent;
        }
        // 0 is a one-way shutdown, impossible once the peer's close is in.
        if (rc < 0 and c.SSL_get_error(ssl, rc) == c.SSL_ERROR_WANT_WRITE) return .want_write;
        self.write_failed = true;
        return .failed;
    }

    /// Returns the peer X.509 verification result code from `SSL_get_verify_result`.
    pub fn verifyResult(self: *const BioPipe) c_long {
        const ssl = self.ssl orelse return 1;
        return c.SSL_get_verify_result(ssl);
    }

    /// Returns true if the negotiated session was resumed from cache/ticket.
    pub fn sessionReused(self: *const BioPipe) bool {
        const ssl = self.ssl orelse return false;
        return c.SSL_session_reused(ssl) != 0;
    }

    /// Returns the `X509_V_ERR_APPLICATION_VERIFICATION` constant for callers mapping
    /// `.spki_pin_only` handshake callback failures.
    pub fn isApplicationVerifyFailure(self: *const BioPipe) bool {
        return self.verifyResult() == c.X509_V_ERR_APPLICATION_VERIFICATION;
    }
} else struct {
    role: Role = .client,
    state: State = .failed,

    pub fn init(_: Role, _: *anyopaque) error{TlsCoresDisabled}!BioPipe {
        return error.TlsCoresDisabled;
    }

    pub fn deinit(self: *BioPipe) void {
        self.state = .failed;
    }
};

test "BioPipe sans-IO state machine enforces atomic verify gate before plaintext I/O" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;

    const srv_ctx_raw = try tls_ctx.createServerCtx(.{ .min_version = .tls1_3 });
    defer tls_ctx.freeCtx(srv_ctx_raw);
    const srv_ctx: *c.SSL_CTX = @ptrCast(@alignCast(srv_ctx_raw));

    // Generate an ephemeral self-signed ECDSA P-256 certificate in memory for sans-IO loopback.
    const ec_key = c.EC_KEY_new_by_curve_name(c.NID_X9_62_prime256v1) orelse return error.TestUnexpectedResult;
    defer c.EC_KEY_free(ec_key);
    try std.testing.expectEqual(@as(c_int, 1), c.EC_KEY_generate_key(ec_key));
    const pkey = c.EVP_PKEY_new() orelse return error.TestUnexpectedResult;
    defer c.EVP_PKEY_free(pkey);
    try std.testing.expectEqual(@as(c_int, 1), c.EVP_PKEY_set1_EC_KEY(pkey, ec_key));

    const x509 = c.X509_new() orelse return error.TestUnexpectedResult;
    defer c.X509_free(x509);
    try std.testing.expectEqual(@as(c_int, 1), c.X509_set_version(x509, 2));
    try std.testing.expectEqual(@as(c_int, 1), c.ASN1_INTEGER_set_uint64(c.X509_get_serialNumber(x509), 1));
    _ = c.X509_gmtime_adj(c.X509_getm_notBefore(x509), -60);
    _ = c.X509_gmtime_adj(c.X509_getm_notAfter(x509), 3600);
    try std.testing.expectEqual(@as(c_int, 1), c.X509_set_pubkey(x509, pkey));
    try std.testing.expect(c.X509_sign(x509, pkey, c.EVP_sha256()) > 0);

    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(srv_ctx, x509));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_PrivateKey(srv_ctx, pkey));

    const cli_ctx_raw = try tls_ctx.createClientCtx(.{
        .verify_peer = false,
        .use_default_verify_paths = false,
        .insecure_skip_verify = true,
    });
    defer tls_ctx.freeCtx(cli_ctx_raw);

    const Pump = struct {
        fn transfer(from: *BioPipe, to: *BioPipe) !bool {
            var buf: [4096]u8 = undefined;
            var moved = false;
            while (from.pendingCiphertext() > 0) {
                const space = to.netWriteGuarantee();
                if (space == 0) break;
                const n = from.drainCiphertext(buf[0..@min(buf.len, space)]);
                if (n == 0) break;
                const w = try to.feedCiphertext(buf[0..n]);
                try std.testing.expectEqual(n, w);
                moved = true;
            }
            return moved;
        }
    };

    // Case 1: Successful handshake + verifyFn unlocks readPlain/writePlain.
    {
        var cli = try BioPipe.init(.client, cli_ctx_raw);
        defer cli.deinit();
        var srv = try BioPipe.init(.server, srv_ctx_raw);
        defer srv.deinit();

        // Plaintext I/O must fail closed while handshaking.
        try std.testing.expectEqual(WriteResult.failed, cli.writePlain("early"));
        var scratch: [32]u8 = undefined;
        try std.testing.expectEqual(ReadResult.failed, cli.readPlain(&scratch));

        var cli_verified = false;
        const AcceptFn = struct {
            fn ok(flag: *bool, _: *anyopaque) anyerror!void {
                flag.* = true;
            }
            fn noop(_: void, _: *anyopaque) anyerror!void {}
        };

        var rounds: usize = 0;
        while ((cli.state != .established or srv.state != .established) and rounds < 32) : (rounds += 1) {
            if (cli.state == .handshaking) _ = try cli.stepHandshake(&cli_verified, AcceptFn.ok);
            _ = try Pump.transfer(&cli, &srv);
            if (srv.state == .handshaking) _ = try srv.stepHandshake({}, AcceptFn.noop);
            _ = try Pump.transfer(&srv, &cli);
        }
        try std.testing.expectEqual(State.established, cli.state);
        try std.testing.expectEqual(State.established, srv.state);
        try std.testing.expect(cli_verified);

        const wr = cli.writePlain("ping");
        try std.testing.expectEqual(WriteResult{ .wrote = 4 }, wr);
        _ = try Pump.transfer(&cli, &srv);

        var out: [16]u8 = undefined;
        const rr = srv.readPlain(&out);
        switch (rr) {
            .bytes => |n| try std.testing.expectEqualStrings("ping", out[0..n]),
            else => return error.TestUnexpectedResult,
        }
    }

    // Case 2: Failing verifyFn transitions BioPipe to .failed and keeps plaintext I/O locked.
    {
        var cli = try BioPipe.init(.client, cli_ctx_raw);
        defer cli.deinit();
        var srv = try BioPipe.init(.server, srv_ctx_raw);
        defer srv.deinit();

        const RejectFn = struct {
            fn reject(_: void, _: *anyopaque) anyerror!void {
                return error.PolicyRejected;
            }
            fn noop(_: void, _: *anyopaque) anyerror!void {}
        };

        var saw_reject = false;
        var rounds: usize = 0;
        while (!saw_reject and rounds < 32) : (rounds += 1) {
            if (cli.state == .handshaking) {
                _ = cli.stepHandshake({}, RejectFn.reject) catch |err| {
                    try std.testing.expectEqual(error.PolicyRejected, err);
                    saw_reject = true;
                };
            }
            _ = try Pump.transfer(&cli, &srv);
            if (srv.state == .handshaking) _ = srv.stepHandshake({}, RejectFn.noop) catch {};
            _ = try Pump.transfer(&srv, &cli);
        }
        try std.testing.expect(saw_reject);
        try std.testing.expectEqual(State.failed, cli.state);
        try std.testing.expectEqual(WriteResult.failed, cli.writePlain("blocked"));
        var scratch: [16]u8 = undefined;
        try std.testing.expectEqual(ReadResult.failed, cli.readPlain(&scratch));
    }
}
