//! tls_conn: Reusable TLS 1.3 client context (`TlsClientContext`) and persistent
//! HTTP/1.1 keep-alive connection (`TlsClientConnection`) over `tls.bio_pipe.BioPipe`.
//!
//! Design invariants:
//! - `TlsClientContext` configures and owns a single AWS-LC `SSL_CTX` plus copied
//!   SPKI pins and ALPN policy, safe to share read-only (`*const TlsClientContext`)
//!   across connections and threads.
//! - `TlsClientConnection` drives `tls.bio_pipe.BioPipe(.client)` over a non-blocking
//!   OS TCP socket with a poison-by-default latch during every `exchange`,
//!   `assertIdleClean()` unsolicited-plaintext rejection, max-age checks, per-exchange
//!   deadlines / `CancelToken` polling, and typed `ExchangeOutcome` distinguishing
//!   pre-write (retryable) from post-write (ambiguous fate) failures.

const std = @import("std");
const build_options = @import("build_options");
const core_io = @import("core_io");
const tls = @import("tls");
const pki = @import("pki");
const http_wire = @import("http_wire");
const policy = @import("policy.zig");
const budget_mod = @import("budget.zig");
const root = @import("root.zig");

const c = if (build_options.enable_tls) http_wire.c_cores.c else struct {};
const BioPipe = tls.bio_pipe.BioPipe;
const CancelToken = core_io.CancelToken;
const RequestOptions = root.RequestOptions;
const ClientResponse = root.ClientResponse;
const AbortReach = root.AbortReach;
const ResponseProbe = root.ResponseProbe;
const SsrfPolicy = policy.SsrfPolicy;
const isSsrfBlockedWithPolicy = policy.isSsrfBlockedWithPolicy;
const TransferBudget = budget_mod.TransferBudget;
const computeDeadlineFromTimeoutMs = budget_mod.computeDeadlineFromTimeoutMs;
const combineDeadlines = budget_mod.combineDeadlines;
const checkDeadline = budget_mod.checkDeadline;

pub const TlsClientContextConfig = struct {
    trust_mode: tls.ctx.TrustMode = .ca_and_hostname,
    verify_peer: bool = true,
    cacert_pem_path: ?[]const u8 = null,
    cert_pem_path: ?[]const u8 = null,
    key_pem_path: ?[]const u8 = null,
    harness: ?*const pki.x509.LoopbackMtlsHarness = null,
    present_harness_client_cert: bool = false,
    expected_spki_sha256: ?[32]u8 = null,
    /// Optional 1..N SHA-256 SPKI pin set for zero-downtime key rotation.
    /// A non-null empty slice fails closed with `error.EmptySpkiPinSet`.
    expected_spki_sha256_pins: ?[]const [32]u8 = null,
    disable_session_resumption: bool = false,
    revocations: ?*const tls.RevocationList = null,
    alpn_protocol: ?[]const u8 = null,
    groups: [:0]const u8 = tls.ctx.default_pq_groups,
};

/// Pre-configured, read-only shareable TLS 1.3 client context wrapping one
/// AWS-LC `SSL_CTX` along with copied pin/ALPN verification policy.
pub const TlsClientContext = struct {
    ssl_ctx: ?*anyopaque = null,
    trust_mode: tls.ctx.TrustMode = .ca_and_hostname,
    verify_peer: bool = true,
    disable_session_resumption: bool = false,
    revocations: ?*const tls.RevocationList = null,
    spki_pins: [tls.ctx.max_spki_pins][32]u8 = undefined,
    spki_pin_count: usize = 0,
    alpn_buf: [255]u8 = undefined,
    alpn_len: u8 = 0,

    pub fn init(io: std.Io, cfg: TlsClientContextConfig) !TlsClientContext {
        if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
        if (std.mem.indexOfScalar(u8, cfg.groups, 0) != null) return error.SslGroupsFailed;

        if (cfg.expected_spki_sha256_pins) |pins| {
            if (pins.len == 0) return error.EmptySpkiPinSet;
        }

        var self = TlsClientContext{
            .trust_mode = cfg.trust_mode,
            .verify_peer = cfg.verify_peer,
            .disable_session_resumption = cfg.disable_session_resumption,
            .revocations = cfg.revocations,
        };

        if (cfg.expected_spki_sha256) |pin| {
            self.spki_pins[self.spki_pin_count] = pin;
            self.spki_pin_count += 1;
        }
        if (cfg.expected_spki_sha256_pins) |pins| {
            if (self.spki_pin_count + pins.len > tls.ctx.max_spki_pins) {
                return error.TooManySpkiPins;
            }
            for (pins) |pin| {
                self.spki_pins[self.spki_pin_count] = pin;
                self.spki_pin_count += 1;
            }
        }

        if (cfg.trust_mode == .spki_pin_only) {
            if (!cfg.verify_peer) return error.InvalidVerifyConfig;
            if (self.spki_pin_count == 0) return error.EmptySpkiPinSet;
        }

        if (cfg.alpn_protocol) |proto| {
            if (std.mem.eql(u8, proto, "h2")) return error.UnsupportedAlpnProtocol;
            _ = try tls.ctx.encodeAlpnProtocol(proto);
            @memcpy(self.alpn_buf[0..proto.len], proto);
            self.alpn_len = @intCast(proto.len);
        }

        const use_default_paths = cfg.trust_mode == .ca_and_hostname and
            cfg.verify_peer and
            cfg.harness == null and
            cfg.cacert_pem_path == null;

        const ssl_ctx_raw = try tls.ctx.createClientCtx(.{
            .groups = cfg.groups,
            .trust_mode = cfg.trust_mode,
            .spki_sha256_pins = if (cfg.trust_mode == .spki_pin_only) self.spki_pins[0..self.spki_pin_count] else &.{},
            .verify_peer = cfg.verify_peer,
            .use_default_verify_paths = use_default_paths,
            .insecure_skip_verify = !cfg.verify_peer,
            .disable_session_resumption = cfg.disable_session_resumption,
        });
        errdefer tls.ctx.freeCtx(ssl_ctx_raw);
        const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(ssl_ctx_raw));

        if (cfg.harness) |h| {
            try h.configureClientSslCtx(ssl_ctx, cfg.present_harness_client_cert);
        } else if (cfg.cacert_pem_path != null or cfg.cert_pem_path != null or cfg.key_pem_path != null) {
            try pki.x509.loadPemFilesIntoSslCtx(
                io,
                ssl_ctx,
                cfg.cacert_pem_path,
                cfg.cert_pem_path,
                cfg.key_pem_path,
            );
        }

        self.ssl_ctx = ssl_ctx_raw;
        return self;
    }

    pub fn deinit(self: *TlsClientContext) void {
        std.crypto.secureZero(u8, std.mem.asBytes(&self.spki_pins));
        self.spki_pin_count = 0;
        if (self.ssl_ctx) |raw| {
            tls.ctx.freeCtx(raw);
            self.ssl_ctx = null;
        }
    }

    pub fn alpnProtocol(self: *const TlsClientContext) ?[]const u8 {
        if (self.alpn_len == 0) return null;
        return self.alpn_buf[0..self.alpn_len];
    }

    pub fn spkiPins(self: *const TlsClientContext) []const [32]u8 {
        return self.spki_pins[0..self.spki_pin_count];
    }
};

pub const TlsConnectOptions = struct {
    server_name: [:0]const u8 = "localhost",
    ssrf_policy: SsrfPolicy = .{},
    enforce_ssrf: bool = true,
    read_timeout_ms: u32 = 5_000,
    write_timeout_ms: u32 = 5_000,
    total_timeout_ms: u32 = 30_000,
    idle_timeout_ms: u32 = 0,
    cancel_token: ?*const CancelToken = null,
    /// Optional maximum connection lifetime in milliseconds (`0` disables age expiry).
    max_age_ms: u64 = 0,
};

/// Typed outcome for `TlsClientConnection.exchange` preserving send-fate clarity.
pub const ExchangeOutcome = union(enum) {
    /// Exchange completed cleanly; inspect `conn.isReusable()` before reusing.
    ok: ClientResponse,
    /// Failed or canceled before the first request byte was handed to the transport
    /// (safe to reconnect and retry).
    retryable_before_write: anyerror,
    /// Failed or canceled after at least one request byte was written to the transport
    /// (request fate is ambiguous).
    failed_after_write: anyerror,
};

/// Persistent TLS 1.3 HTTP/1.1 keep-alive connection backed by `tls.bio_pipe.BioPipe`.
pub const TlsClientConnection = if (build_options.enable_tls) struct {
    io: std.Io,
    ctx: *const TlsClientContext,
    stream: core_io.os_driver.TcpStream,
    pipe: BioPipe,
    connected_at_ns: i96,
    max_age_ms: u64 = 0,
    exchanges_completed: u64 = 0,
    poisoned: bool = false,
    closed: bool = false,
    peer_eof: bool = false,
    rx_err: bool = false,
    tx_stash: [4096]u8 = undefined,
    tx_stash_off: usize = 0,
    tx_stash_len: usize = 0,

    pub fn connect(
        io: std.Io,
        ctx: *const TlsClientContext,
        addr: core_io.Address,
        opts: TlsConnectOptions,
    ) !TlsClientConnection {
        var budget = TransferBudget.init(io, .{
            .read_timeout_ms = opts.read_timeout_ms,
            .write_timeout_ms = opts.write_timeout_ms,
            .total_timeout_ms = opts.total_timeout_ms,
            .idle_timeout_ms = opts.idle_timeout_ms,
            .cancel_token = opts.cancel_token,
        });
        return connectWithBudget(io, ctx, addr, opts, &budget);
    }

    pub fn connectWithBudget(
        io: std.Io,
        ctx: *const TlsClientContext,
        addr: core_io.Address,
        opts: TlsConnectOptions,
        budget: *TransferBudget,
    ) !TlsClientConnection {
        const ssl_ctx_raw = ctx.ssl_ctx orelse return error.SslInitFailed;
        if (opts.server_name.len == 0 or std.mem.indexOfScalar(u8, opts.server_name, 0) != null) {
            return error.SslSetHostFailed;
        }
        if (opts.enforce_ssrf and
            isSsrfBlockedWithPolicy(.{ .v4 = addr.ip_v4 }, opts.ssrf_policy))
        {
            return error.SsrfBlocked;
        }

        try budget.checkActive();
        var conn = blk: {
            var stream = core_io.os_driver.TcpStream.connectBounded(
                io,
                addr,
                budget.combinedBaseDeadline(),
                budget.cancel,
            ) catch |err| {
                return budget.classifyConnectError(err);
            };
            errdefer stream.close(io);
            budget.noteProgress();
            stream.setTimeouts(opts.read_timeout_ms, opts.write_timeout_ms);
            if (!stream.setNonBlocking()) return error.TlsHandshakeFailed;

            var pipe = try BioPipe.init(.client, ssl_ctx_raw);
            errdefer pipe.deinit();

            const ssl_raw = pipe.sslPtr() orelse return error.SslInitFailed;
            const verify_identity = ctx.verify_peer and ctx.trust_mode == .ca_and_hostname;
            try tls.ctx.bindPeerIdentity(ssl_raw, opts.server_name, verify_identity);
            if (ctx.alpnProtocol()) |proto| {
                try tls.ctx.setClientAlpn(ssl_raw, proto);
            }

            break :blk TlsClientConnection{
                .io = io,
                .ctx = ctx,
                .stream = stream,
                .pipe = pipe,
                .connected_at_ns = std.Io.Clock.awake.now(io).nanoseconds,
                .max_age_ms = opts.max_age_ms,
            };
        };
        errdefer conn.deinit();

        try conn.runHandshake(budget);
        conn.connected_at_ns = std.Io.Clock.awake.now(io).nanoseconds;
        return conn;
    }

    pub fn deinit(self: *TlsClientConnection) void {
        if (self.closed) return;
        self.pipe.shutdownBestEffort();
        self.tryFlushNonBlocking(null);
        self.pipe.deinit();
        self.stream.close(self.io);
        self.closed = true;
        self.poisoned = true;
    }

    pub fn isExpired(self: *const TlsClientConnection) bool {
        if (self.max_age_ms == 0) return false;
        const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        const age_ns = now_ns - self.connected_at_ns;
        const max_ns: i96 = @as(i96, self.max_age_ms) * @as(i96, std.time.ns_per_ms);
        return age_ns >= max_ns;
    }

    pub fn isReusable(self: *const TlsClientConnection) bool {
        return !self.closed and
            !self.poisoned and
            !self.peer_eof and
            !self.rx_err and
            self.pipe.state == .established and
            self.tx_stash_off == self.tx_stash_len and
            self.pipe.pendingCiphertext() == 0 and
            !self.isExpired();
    }

    /// TLS NamedGroup for the established connection, if negotiated.
    pub fn negotiatedGroupId(self: *const TlsClientConnection) ?u16 {
        if (self.closed or self.pipe.state != .established) return null;
        const id = tls.ctx.negotiatedGroupId(self.pipe.sslPtr() orelse return null);
        return if (id == 0) null else id;
    }

    /// Computes the SHA-256 SPKI digest of the established peer's leaf certificate.
    pub fn peerSpkiSha256(self: *const TlsClientConnection) ![32]u8 {
        if (self.closed or self.pipe.state != .established) return error.ConnectionNotReusable;
        const ssl_raw = self.pipe.sslPtr() orelse return error.MissingPeerCertificate;
        const ssl: *c.SSL = @ptrCast(@alignCast(ssl_raw));
        const peer_cert = c.SSL_get_peer_certificate(ssl) orelse return error.MissingPeerCertificate;
        defer c.X509_free(peer_cert);
        return pki.x509.computeSpkiSha256(peer_cert);
    }

    /// Verifies that an idle keep-alive connection is open, unpoisoned, unexpired,
    /// and has zero unsolicited application plaintext waiting from the peer.
    /// Silently absorbs bounded TLS 1.3 post-handshake control records (e.g.
    /// `NewSessionTicket`) while poisoning the connection on unsolicited plaintext,
    /// peer close, or transport errors.
    pub fn assertIdleClean(
        self: *TlsClientConnection,
    ) error{ ConnectionClosed, ConnectionPoisoned, ConnectionExpired, UnexpectedPlaintext, PeerClosed, TlsReadFailed }!void {
        if (self.closed) return error.ConnectionClosed;
        if (self.peer_eof or self.rx_err) {
            self.poisoned = true;
            return error.PeerClosed;
        }
        if (self.poisoned or self.pipe.state != .established) return error.ConnectionPoisoned;
        if (self.isExpired()) {
            self.poisoned = true;
            return error.ConnectionExpired;
        }
        if (self.tx_stash_off != self.tx_stash_len or self.pipe.pendingCiphertext() != 0) {
            self.poisoned = true;
            return error.ConnectionPoisoned;
        }

        _ = self.pullAvailableCiphertext(null) catch {
            self.poisoned = true;
            return error.TlsReadFailed;
        };

        var control_rounds: usize = 0;
        while (self.pipe.hasPendingPlain() or self.pipe.hasPendingRbio()) : (control_rounds += 1) {
            if (control_rounds >= 16) {
                self.poisoned = true;
                return error.TlsReadFailed;
            }
            var probe: [1]u8 = undefined;
            const res = self.pipe.readPlain(&probe);
            self.tryFlushNonBlocking(null);
            switch (res) {
                .bytes => |n| {
                    if (n > 0) {
                        self.poisoned = true;
                        return error.UnexpectedPlaintext;
                    }
                },
                .eof => {
                    self.peer_eof = true;
                    self.poisoned = true;
                    return error.PeerClosed;
                },
                .want_read => {
                    const pulled = self.pullAvailableCiphertext(null) catch {
                        self.poisoned = true;
                        return error.TlsReadFailed;
                    };
                    if (!pulled) break;
                },
                .want_write => {
                    self.tryFlushNonBlocking(null);
                    if (self.tx_stash_off < self.tx_stash_len or self.pipe.pendingCiphertext() > 0) {
                        self.poisoned = true;
                        return error.TlsReadFailed;
                    }
                },
                .failed => {
                    self.poisoned = true;
                    return error.TlsReadFailed;
                },
            }
        }

        if (self.peer_eof or self.rx_err) {
            self.poisoned = true;
            return error.PeerClosed;
        }
    }

    /// Executes a single HTTP/1.1 exchange over this persistent TLS 1.3 connection.
    /// Uses a poison-by-default latch: the connection is marked poisoned before any
    /// I/O and is only cleared for reuse if the exchange completes cleanly with
    /// keep-alive enabled and explicit response framing.
    pub fn exchange(
        self: *TlsClientConnection,
        req_opts: RequestOptions,
        wire_scratch: []u8,
        resp_buf: []u8,
    ) ExchangeOutcome {
        const budget = TransferBudget.init(self.io, req_opts);
        return self.exchangeWithBudget(req_opts, budget, wire_scratch, resp_buf);
    }

    pub fn exchangeWithBudget(
        self: *TlsClientConnection,
        req_opts: RequestOptions,
        initial_budget: TransferBudget,
        wire_scratch: []u8,
        resp_buf: []u8,
    ) ExchangeOutcome {
        if (req_opts.abort_reach) |reach| reach.* = .before_request_write;
        var local_reach: AbortReach = .before_request_write;

        self.assertIdleClean() catch |err| return .{ .retryable_before_write = err };

        var driver = ExchangeDriver{
            .conn = self,
            .budget = initial_budget,
        };
        driver.budget.checkActive() catch |err| return .{ .retryable_before_write = err };

        // Poison-by-default latch: only cleared at the end on a clean keep-alive response.
        self.poisoned = true;

        var local_opts = req_opts;
        local_opts.abort_reach = &local_reach;

        const response = root.executeOnTransport(.{
            .ctx = &driver,
            .writeAllFn = ExchangeDriver.writeAll,
            .writeUploadFn = ExchangeDriver.writeUpload,
            .readFn = ExchangeDriver.read,
            .readAvailableFn = ExchangeDriver.readAvailable,
            .checkActiveFn = ExchangeDriver.checkActive,
        }, local_opts, wire_scratch, resp_buf) catch |err| {
            const actual_reach: AbortReach = if (driver.wrote_any_byte) .after_request_write else .before_request_write;
            if (req_opts.abort_reach) |reach| reach.* = actual_reach;
            return switch (actual_reach) {
                .before_request_write => .{ .retryable_before_write = err },
                .after_request_write => .{ .failed_after_write = err },
            };
        };

        const actual_reach: AbortReach = if (driver.wrote_any_byte) .after_request_write else .before_request_write;
        if (req_opts.abort_reach) |reach| reach.* = actual_reach;

        driver.budget.checkActive() catch |err| {
            return switch (actual_reach) {
                .before_request_write => .{ .retryable_before_write = err },
                .after_request_write => .{ .failed_after_write = err },
            };
        };

        self.exchanges_completed += 1;

        if (responseAllowsKeepAlive(req_opts, response) and
            !self.peer_eof and
            !self.rx_err and
            self.pipe.state == .established and
            self.tx_stash_off == self.tx_stash_len and
            self.pipe.pendingCiphertext() == 0 and
            !self.isExpired())
        {
            self.poisoned = false;
        }

        return .{ .ok = response };
    }

    fn verifyHandshakePeer(ctx: *const TlsClientContext, ssl_raw: *anyopaque) anyerror!void {
        const ssl: *c.SSL = @ptrCast(@alignCast(ssl_raw));
        if (ctx.alpnProtocol()) |proto| {
            if (!std.mem.eql(u8, tls.ctx.selectedAlpn(ssl_raw), proto)) {
                return error.AlpnMismatch;
            }
        }
        if (ctx.disable_session_resumption and c.SSL_session_reused(ssl) != 0) {
            return error.SessionResumptionDisallowed;
        }

        const pins = ctx.spkiPins();
        if (pins.len > 0 or ctx.revocations != null) {
            const peer_cert = c.SSL_get_peer_certificate(ssl) orelse return error.MissingPeerCertificate;
            defer c.X509_free(peer_cert);

            if (pins.len > 0) {
                const actual_spki = try pki.x509.computeSpkiSha256(peer_cert);
                var matched: u8 = 0;
                for (pins) |pin| {
                    matched |= @intFromBool(std.crypto.timing_safe.eql([32]u8, actual_spki, pin));
                }
                if (matched == 0) return error.SpkiPinMismatch;
            }
            if (ctx.revocations) |rev| {
                const raw_serial = try pki.x509.extractCertSerialBytes(peer_cert);
                const issuer_sha256 = try pki.x509.computeIssuerSha256(peer_cert);
                if (rev.isRevokedBytesForIssuer(issuer_sha256, raw_serial.slice())) {
                    return error.PeerCertificateRevoked;
                }
            }
        }
    }

    fn runHandshake(self: *TlsClientConnection, budget: *TransferBudget) !void {
        while (true) {
            try budget.checkActive();
            const step = self.pipe.stepHandshake(self.ctx, verifyHandshakePeer) catch |err| {
                // Flush any alert record best-effort before returning.
                self.tryFlushNonBlocking(budget);
                if (err == error.TlsHandshakeFailed and
                    self.ctx.trust_mode == .spki_pin_only and
                    self.pipe.isApplicationVerifyFailure())
                {
                    return error.SpkiPinMismatch;
                }
                return err;
            };

            const fixed_write_dl = combineDeadlines(
                budget.total_deadline_ns,
                computeDeadlineFromTimeoutMs(self.io, budget.per_write_ms),
            );
            self.flushOutbound(budget, fixed_write_dl, true, null) catch |err| switch (err) {
                error.TlsIoFailed => return error.TlsHandshakeFailed,
                else => |e| return e,
            };

            switch (step) {
                .established => {
                    budget.noteProgress();
                    return;
                },
                .want_write => continue,
                .want_read => {
                    const pulled = self.pullAvailableCiphertext(budget) catch return error.TlsHandshakeFailed;
                    if (pulled) continue;
                    if (self.peer_eof or self.rx_err) return error.TlsHandshakeFailed;

                    const step_dl = budget.effectiveReadDeadline();
                    self.stream.waitReady(self.io, true, false, step_dl, budget.cancel) catch |err| switch (err) {
                        error.ReadTimeout => return budget.classifyTimeoutError(false, error.ReadTimeout),
                        error.Canceled => return err,
                        error.SocketPollFailed => return error.TlsHandshakeFailed,
                    };
                    _ = self.pullAvailableCiphertext(budget) catch return error.TlsHandshakeFailed;
                },
            }
        }
    }

    fn pullAvailableCiphertext(self: *TlsClientConnection, budget: ?*TransferBudget) !bool {
        var moved = false;
        var raw_buf: [16 * 1024]u8 = undefined;
        while (!self.peer_eof and !self.rx_err) {
            const space = self.pipe.netWriteGuarantee();
            if (space == 0) break;
            const cap = @min(raw_buf.len, space);
            switch (self.stream.recvNonBlocking(raw_buf[0..cap])) {
                .bytes => |n| {
                    if (n == 0) break;
                    const w = try self.pipe.feedCiphertext(raw_buf[0..n]);
                    if (w != n) return error.TlsIoFailed;
                    if (budget) |b| b.noteProgress();
                    moved = true;
                },
                .would_block => break,
                .eof => {
                    self.peer_eof = true;
                    self.pipe.eofCiphertext();
                    break;
                },
                .err => {
                    self.rx_err = true;
                    self.pipe.eofCiphertext();
                    break;
                },
            }
        }
        return moved;
    }

    fn tryFlushNonBlocking(self: *TlsClientConnection, budget: ?*TransferBudget) void {
        while (true) {
            if (self.tx_stash_off >= self.tx_stash_len) {
                self.tx_stash_off = 0;
                self.tx_stash_len = 0;
                const n = self.pipe.drainCiphertext(&self.tx_stash);
                if (n == 0) break;
                self.tx_stash_len = n;
            }
            switch (self.stream.sendNonBlocking(self.tx_stash[self.tx_stash_off..self.tx_stash_len])) {
                .bytes => |sent| {
                    self.tx_stash_off += sent;
                    if (budget) |b| b.noteProgress();
                },
                .would_block, .err => break,
            }
        }
    }

    fn flushOutbound(
        self: *TlsClientConnection,
        budget: *TransferBudget,
        fixed_dl: ?i96,
        is_write_op: bool,
        probe: ?ResponseProbe,
    ) !void {
        while (true) {
            if (self.tx_stash_off >= self.tx_stash_len) {
                self.tx_stash_off = 0;
                self.tx_stash_len = 0;
                const n = self.pipe.drainCiphertext(&self.tx_stash);
                if (n == 0) break;
                self.tx_stash_len = n;
            }
            while (self.tx_stash_off < self.tx_stash_len) {
                try core_io.poller.checkCanceled(self.io, budget.cancel);
                const step_dl = combineDeadlines(fixed_dl, budget.idle_deadline_ns);
                checkDeadline(self.io, step_dl) catch |err| return budget.classifyTimeoutError(is_write_op, err);
                switch (self.stream.sendNonBlocking(self.tx_stash[self.tx_stash_off..self.tx_stash_len])) {
                    .bytes => |sent| {
                        self.tx_stash_off += sent;
                        budget.noteProgress();
                    },
                    .would_block => {
                        self.stream.waitReady(self.io, probe != null, true, step_dl, budget.cancel) catch |err| switch (err) {
                            error.ReadTimeout => return budget.classifyTimeoutError(is_write_op, error.ReadTimeout),
                            error.Canceled => return err,
                            error.SocketPollFailed => return error.TlsIoFailed,
                        };
                        if (probe) |p| try p.check();
                    },
                    .err => return error.TlsIoFailed,
                }
            }
        }
    }

    const ExchangeDriver = struct {
        conn: *TlsClientConnection,
        budget: TransferBudget,
        wrote_any_byte: bool = false,

        fn checkActive(ctx_raw: *anyopaque) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx_raw));
            try self.budget.checkActive();
        }

        fn writeAll(ctx_raw: *anyopaque, data: []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx_raw));
            return self.writeBytes(data, null);
        }

        fn writeUpload(ctx_raw: *anyopaque, data: []const u8, probe: ResponseProbe) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx_raw));
            return self.writeBytes(data, probe);
        }

        fn writeBytes(self: *@This(), data: []const u8, probe: ?ResponseProbe) !void {
            const conn = self.conn;
            var written: usize = 0;
            while (written < data.len) {
                if (written != 0) if (probe) |p| try p.check();
                const rem = @min(data.len - written, @as(usize, 16 * 1024));
                const per_write_dl = computeDeadlineFromTimeoutMs(conn.io, self.budget.per_write_ms);
                const fixed_write_dl = combineDeadlines(self.budget.total_deadline_ns, per_write_dl);
                while (true) {
                    try core_io.poller.checkCanceled(conn.io, self.budget.cancel);
                    const step_dl = combineDeadlines(fixed_write_dl, self.budget.idle_deadline_ns);
                    checkDeadline(conn.io, step_dl) catch |err| return self.budget.classifyTimeoutError(true, err);

                    const res = conn.pipe.writePlain(data[written .. written + rem]);
                    switch (res) {
                        .wrote => |n| {
                            if (n > 0) self.wrote_any_byte = true;
                        },
                        else => {},
                    }
                    conn.flushOutbound(&self.budget, fixed_write_dl, true, probe) catch |err| switch (err) {
                        error.TlsIoFailed => return error.TlsWriteFailed,
                        else => |e| return e,
                    };

                    switch (res) {
                        .wrote => |n| {
                            written += n;
                            self.budget.noteProgress();
                            break;
                        },
                        .want_write => {
                            if (probe) |p| try p.check();
                            continue;
                        },
                        .want_read => {
                            const pulled = conn.pullAvailableCiphertext(&self.budget) catch return error.TlsWriteFailed;
                            if (pulled) {
                                if (probe) |p| try p.check();
                                continue;
                            }
                            if (conn.peer_eof or conn.rx_err) return error.TlsWriteFailed;
                            const cur_step_dl = combineDeadlines(fixed_write_dl, self.budget.idle_deadline_ns);
                            conn.stream.waitReady(conn.io, true, false, cur_step_dl, self.budget.cancel) catch |err| {
                                return self.budget.classifyTimeoutError(true, err);
                            };
                            _ = conn.pullAvailableCiphertext(&self.budget) catch return error.TlsWriteFailed;
                            if (probe) |p| try p.check();
                            continue;
                        },
                        .failed => return error.TlsWriteFailed,
                    }
                }
            }
            try self.budget.checkActive();
        }

        fn readAvailable(ctx_raw: *anyopaque, buf: []u8) anyerror!?usize {
            const self: *@This() = @ptrCast(@alignCast(ctx_raw));
            const conn = self.conn;
            try self.budget.checkActive();
            _ = conn.pullAvailableCiphertext(&self.budget) catch return error.TlsReadFailed;
            if (!conn.pipe.hasPendingPlain() and !conn.pipe.hasPendingRbio() and !conn.peer_eof and !conn.rx_err) {
                return null;
            }
            const res = conn.pipe.readPlain(buf);
            conn.tryFlushNonBlocking(&self.budget);
            return switch (res) {
                .bytes => |n| blk: {
                    self.budget.noteProgress();
                    break :blk n;
                },
                .eof => 0,
                .want_read => if (conn.peer_eof or conn.rx_err) error.TlsReadFailed else null,
                .want_write => null,
                .failed => error.TlsReadFailed,
            };
        }

        fn read(ctx_raw: *anyopaque, buf: []u8) anyerror!usize {
            const self: *@This() = @ptrCast(@alignCast(ctx_raw));
            const conn = self.conn;
            const per_read_dl = computeDeadlineFromTimeoutMs(conn.io, self.budget.per_read_ms);
            const fixed_read_dl = combineDeadlines(self.budget.total_deadline_ns, per_read_dl);

            while (true) {
                const eff_dl = combineDeadlines(fixed_read_dl, self.budget.idle_deadline_ns);
                try core_io.poller.checkCanceled(conn.io, self.budget.cancel);
                if (eff_dl) |dl| {
                    if (std.Io.Clock.awake.now(conn.io).nanoseconds >= dl) {
                        return self.budget.classifyTimeoutError(false, error.ReadTimeout);
                    }
                }
                _ = conn.pullAvailableCiphertext(&self.budget) catch return error.TlsReadFailed;
                const res = conn.pipe.readPlain(buf);
                conn.tryFlushNonBlocking(&self.budget);

                switch (res) {
                    .bytes => |n| {
                        self.budget.noteProgress();
                        if (self.budget.total_deadline_ns) |dl| {
                            if (std.Io.Clock.awake.now(conn.io).nanoseconds > dl) return error.ReadTimeout;
                        }
                        return n;
                    },
                    .eof => return 0,
                    .want_write => {
                        conn.flushOutbound(&self.budget, fixed_read_dl, false, null) catch |err| switch (err) {
                            error.TlsIoFailed => return error.TlsReadFailed,
                            else => |e| return e,
                        };
                    },
                    .want_read => {
                        const pulled = conn.pullAvailableCiphertext(&self.budget) catch return error.TlsReadFailed;
                        if (pulled) continue;
                        if (conn.peer_eof or conn.rx_err) return error.TlsReadFailed;
                        const cur_eff_dl = combineDeadlines(fixed_read_dl, self.budget.idle_deadline_ns);
                        conn.stream.waitReady(conn.io, true, false, cur_eff_dl, self.budget.cancel) catch |err| switch (err) {
                            error.ReadTimeout => return self.budget.classifyTimeoutError(false, error.ReadTimeout),
                            error.Canceled => return err,
                            error.SocketPollFailed => return error.TlsReadFailed,
                        };
                        _ = conn.pullAvailableCiphertext(&self.budget) catch return error.TlsReadFailed;
                    },
                    .failed => {
                        const cur_eff_dl = combineDeadlines(fixed_read_dl, self.budget.idle_deadline_ns);
                        if (cur_eff_dl) |dl| {
                            if (std.Io.Clock.awake.now(conn.io).nanoseconds >= dl) {
                                return self.budget.classifyTimeoutError(false, error.ReadTimeout);
                            }
                        }
                        return error.TlsReadFailed;
                    },
                }
            }
        }
    };
} else struct {
    pub fn connect(_: std.Io, _: *const TlsClientContext, _: core_io.Address, _: TlsConnectOptions) error{TlsCoresDisabled}!TlsClientConnection {
        return error.TlsCoresDisabled;
    }

    pub fn connectWithBudget(
        _: std.Io,
        _: *const TlsClientContext,
        _: core_io.Address,
        _: TlsConnectOptions,
        _: *TransferBudget,
    ) error{TlsCoresDisabled}!TlsClientConnection {
        return error.TlsCoresDisabled;
    }

    pub fn deinit(_: *TlsClientConnection) void {}
    pub fn negotiatedGroupId(_: *const TlsClientConnection) ?u16 {
        return null;
    }
    pub fn isExpired(_: *const TlsClientConnection) bool {
        return true;
    }
    pub fn isReusable(_: *const TlsClientConnection) bool {
        return false;
    }

    pub fn peerSpkiSha256(_: *const TlsClientConnection) error{TlsCoresDisabled}![32]u8 {
        return error.TlsCoresDisabled;
    }

    pub fn assertIdleClean(_: *TlsClientConnection) error{TlsCoresDisabled}!void {
        return error.TlsCoresDisabled;
    }

    pub fn exchange(_: *TlsClientConnection, req_opts: RequestOptions, _: []u8, _: []u8) ExchangeOutcome {
        if (req_opts.abort_reach) |reach| reach.* = .before_request_write;
        return .{ .retryable_before_write = error.TlsCoresDisabled };
    }

    pub fn exchangeWithBudget(_: *TlsClientConnection, req_opts: RequestOptions, _: TransferBudget, _: []u8, _: []u8) ExchangeOutcome {
        if (req_opts.abort_reach) |reach| reach.* = .before_request_write;
        return .{ .retryable_before_write = error.TlsCoresDisabled };
    }
};

pub fn responseAllowsKeepAlive(req_opts: RequestOptions, response: ClientResponse) bool {
    if (!req_opts.keep_alive) return false;
    if (response.early_upload_response) return false;
    if (response.status == 101) return false;

    const bodyless = req_opts.method == .HEAD or
        response.status < 200 or
        response.status == 204 or
        response.status == 304;
    const explicitly_framed = bodyless or
        response.parsed.content_length != null or
        response.parsed.chunked;
    if (!explicitly_framed) return false;

    var has_keep_alive = false;
    for (response.parsed.headers[0..response.parsed.header_count]) |hdr| {
        if (!std.ascii.eqlIgnoreCase(hdr.name, "connection")) continue;
        var it = std.mem.splitScalar(u8, hdr.value, ',');
        while (it.next()) |part| {
            const tok = std.mem.trim(u8, part, " \t");
            if (std.ascii.eqlIgnoreCase(tok, "close")) return false;
            if (std.ascii.eqlIgnoreCase(tok, "keep-alive")) has_keep_alive = true;
        }
    }
    if (response.parsed.http_minor == 0 and !has_keep_alive) return false;
    return true;
}
