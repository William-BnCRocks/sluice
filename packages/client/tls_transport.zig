//! TLS 1.3 outbound client transport over non-blocking memory BIO pairs
//! with peer verification, optional mTLS, SPKI pinning, and revocation checks.

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const core_io = @import("core_io");
const tls = @import("tls");
const pki = @import("pki");
const http_wire = @import("http_wire");
const windows_socket = @import("windows_socket.zig");
const policy = @import("policy.zig");
const budget_mod = @import("budget.zig");
const root = @import("root.zig");

const c = if (build_options.enable_tls) http_wire.c_cores.c else struct {};
const CancelToken = core_io.CancelToken;
const RequestOptions = root.RequestOptions;
const ClientResponse = root.ClientResponse;
const Upload = root.Upload;
const ResponseProbe = root.ResponseProbe;
const executeOnTransport = root.executeOnTransport;
const isSsrfBlockedWithPolicy = policy.isSsrfBlockedWithPolicy;
const TransferBudget = budget_mod.TransferBudget;
const computeDeadlineFromTimeoutMs = budget_mod.computeDeadlineFromTimeoutMs;
const combineDeadlines = budget_mod.combineDeadlines;
const checkDeadline = budget_mod.checkDeadline;
const computeWaitBudgetMs = budget_mod.computeWaitBudgetMs;

pub const TlsRequestOptions = struct {
    request: RequestOptions = .{},
    server_name: [:0]const u8 = "localhost",
    /// Trust verification mode: `.ca_and_hostname` (default X.509 CA + SAN verification)
    /// or `.spki_pin_only` (pin-as-trust-anchor: requires 1..N SPKI SHA-256 pins, keeps
    /// TLS 1.3 CertificateVerify active, and skips CA/SAN/expiry checks).
    trust_mode: tls.ctx.TrustMode = .ca_and_hostname,
    verify_peer: bool = true,
    cacert_pem_path: ?[]const u8 = null,
    cert_pem_path: ?[]const u8 = null,
    key_pem_path: ?[]const u8 = null,
    harness: ?*const pki.x509.LoopbackMtlsHarness = null,
    present_harness_client_cert: bool = false,
    expected_spki_sha256: ?[32]u8 = null,
    /// Optional 1..N SHA-256 SPKI pin set for zero-downtime key rotation.
    /// When non-null, a non-empty slice requires the peer's SPKI SHA-256 to match
    /// at least one configured pin (combined with `expected_spki_sha256` if set)
    /// via branchless constant-time comparison before any request byte is written.
    /// A non-null empty slice (`&.{}`) fails closed with `error.EmptySpkiPinSet`
    /// before dialing.
    expected_spki_sha256_pins: ?[]const [32]u8 = null,
    /// Disables client session caching, session tickets, and 0-RTT early data on
    /// the client `SSL_CTX`, and rejects resumed sessions via `SSL_session_reused`.
    disable_session_resumption: bool = false,
    revocations: ?*const tls.RevocationList = null,
    /// Optional single custom ALPN protocol offered by the client and verified fail-closed after handshake.
    alpn_protocol: ?[]const u8 = null,
};

pub const TlsTransportCtx = if (build_options.enable_tls) struct {
    io: std.Io,
    stream: *const core_io.os_driver.TcpStream,
    ssl: *c.SSL,
    net_bio: *c.BIO,
    peer_eof: bool = false,
    rx_err: bool = false,
    tx_stash: [4096]u8 = undefined,
    tx_stash_off: usize = 0,
    tx_stash_len: usize = 0,
    per_read_ms: u32 = 0,
    per_write_ms: u32 = 0,
    deadline_ns: ?i96 = null,
    idle_timeout_ms: u32 = 0,
    idle_deadline_ns: ?i96 = null,
    cancel: ?*const CancelToken = null,

    const bio_buf_bytes: usize = 32 * 1024;

    pub fn fromBudget(stream: *const core_io.os_driver.TcpStream, ssl: *c.SSL, net_bio: *c.BIO, budget: TransferBudget) @This() {
        return .{
            .io = budget.io,
            .stream = stream,
            .ssl = ssl,
            .net_bio = net_bio,
            .per_read_ms = budget.per_read_ms,
            .per_write_ms = budget.per_write_ms,
            .deadline_ns = budget.total_deadline_ns,
            .idle_timeout_ms = budget.idle_timeout_ms,
            .idle_deadline_ns = budget.idle_deadline_ns,
            .cancel = budget.cancel,
        };
    }

    pub fn budgetView(self: *const @This()) TransferBudget {
        return .{
            .io = self.io,
            .cancel = self.cancel,
            .total_deadline_ns = self.deadline_ns,
            .idle_timeout_ms = self.idle_timeout_ms,
            .idle_deadline_ns = self.idle_deadline_ns,
            .per_read_ms = self.per_read_ms,
            .per_write_ms = self.per_write_ms,
        };
    }

    fn noteProgress(self: *@This()) void {
        if (self.idle_timeout_ms > 0) {
            self.idle_deadline_ns = computeDeadlineFromTimeoutMs(self.io, self.idle_timeout_ms);
        }
    }

    pub fn checkActive(ctx_raw: *anyopaque) anyerror!void {
        const self: *@This() = @ptrCast(@alignCast(ctx_raw));
        try self.budgetView().checkActive();
    }

    pub fn writeAll(ctx_raw: *anyopaque, data: []const u8) anyerror!void {
        const self: *@This() = @ptrCast(@alignCast(ctx_raw));
        return self.writeBytes(data, null);
    }

    pub fn writeUpload(ctx_raw: *anyopaque, data: []const u8, probe: ResponseProbe) anyerror!void {
        const self: *@This() = @ptrCast(@alignCast(ctx_raw));
        return self.writeBytes(data, probe);
    }

    /// Pulls any immediately available ciphertext bytes from `self.stream` into `self.net_bio`.
    pub fn pullAvailableCiphertext(self: *@This()) !bool {
        var moved = false;
        var raw_buf: [16 * 1024]u8 = undefined;
        while (!self.peer_eof and !self.rx_err) {
            const space = c.BIO_ctrl_get_write_guarantee(self.net_bio);
            if (space == 0) break;
            const cap = @min(raw_buf.len, space);
            switch (self.stream.recvNonBlocking(raw_buf[0..cap])) {
                .bytes => |n| {
                    if (n == 0) break;
                    const w = c.BIO_write(self.net_bio, &raw_buf, @intCast(n));
                    if (w <= 0 or @as(usize, @intCast(w)) != n) return error.TlsIoFailed;
                    self.noteProgress();
                    moved = true;
                },
                .would_block => break,
                .eof => {
                    self.peer_eof = true;
                    _ = c.BIO_shutdown_wr(self.net_bio);
                    break;
                },
                .err => {
                    // Defer surfacing socket read errors (such as ECONNRESET after an early
                    // error response) until any ciphertext already pulled into net_bio is drained.
                    self.rx_err = true;
                    _ = c.BIO_shutdown_wr(self.net_bio);
                    break;
                },
            }
        }
        return moved;
    }

    /// Non-blocking drain of pending outbound ciphertext using `self.tx_stash` so
    /// partial writes on `.would_block` are preserved in order for subsequent flushes.
    fn tryFlushNetBioNonBlocking(self: *@This()) void {
        while (true) {
            if (self.tx_stash_off >= self.tx_stash_len) {
                self.tx_stash_off = 0;
                self.tx_stash_len = 0;
                if (c.BIO_ctrl_pending(self.net_bio) == 0) break;
                const n = c.BIO_read(self.net_bio, &self.tx_stash, self.tx_stash.len);
                if (n <= 0) break;
                self.tx_stash_len = @intCast(n);
            }
            switch (self.stream.sendNonBlocking(self.tx_stash[self.tx_stash_off..self.tx_stash_len])) {
                .bytes => |sent| {
                    self.tx_stash_off += sent;
                    self.noteProgress();
                },
                .would_block, .err => break,
            }
        }
    }

    /// Flushes all pending outbound ciphertext from `self.tx_stash` and `self.net_bio` onto `self.stream`.
    pub fn flushNetBio(self: *@This(), fixed_dl: ?i96, is_write_op: bool, probe: ?ResponseProbe) !void {
        while (true) {
            if (self.tx_stash_off >= self.tx_stash_len) {
                self.tx_stash_off = 0;
                self.tx_stash_len = 0;
                if (c.BIO_ctrl_pending(self.net_bio) == 0) break;
                const n = c.BIO_read(self.net_bio, &self.tx_stash, self.tx_stash.len);
                if (n <= 0) break;
                self.tx_stash_len = @intCast(n);
            }
            while (self.tx_stash_off < self.tx_stash_len) {
                const b = self.budgetView();
                try core_io.poller.checkCanceled(self.io, self.cancel);
                const step_dl = combineDeadlines(fixed_dl, b.idle_deadline_ns);
                checkDeadline(self.io, step_dl) catch |err| return b.classifyTimeoutError(is_write_op, err);
                switch (self.stream.sendNonBlocking(self.tx_stash[self.tx_stash_off..self.tx_stash_len])) {
                    .bytes => |sent| {
                        self.tx_stash_off += sent;
                        self.noteProgress();
                    },
                    .would_block => {
                        self.stream.waitReady(self.io, probe != null, true, step_dl, self.cancel) catch |err| switch (err) {
                            error.ReadTimeout => return b.classifyTimeoutError(is_write_op, error.ReadTimeout),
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

    pub fn connectHandshake(self: *@This()) !void {
        if (!self.stream.setNonBlocking()) return error.TlsHandshakeFailed;
        while (true) {
            try self.budgetView().checkActive();
            const rc = c.SSL_connect(self.ssl);
            const fixed_write_dl = combineDeadlines(self.deadline_ns, computeDeadlineFromTimeoutMs(self.io, self.per_write_ms));
            self.flushNetBio(fixed_write_dl, true, null) catch |err| switch (err) {
                error.TlsIoFailed => return error.TlsHandshakeFailed,
                else => |e| return e,
            };
            if (rc == 1) {
                self.noteProgress();
                return;
            }
            const ssl_err = c.SSL_get_error(self.ssl, rc);
            if (ssl_err == c.SSL_ERROR_WANT_WRITE) continue;
            if (ssl_err == c.SSL_ERROR_WANT_READ) {
                const pulled = self.pullAvailableCiphertext() catch return error.TlsHandshakeFailed;
                if (pulled) continue;
                if (self.peer_eof or self.rx_err) return error.TlsHandshakeFailed;

                const cur_b = self.budgetView();
                const step_dl = cur_b.effectiveReadDeadline();
                self.stream.waitReady(self.io, true, false, step_dl, self.cancel) catch |err| switch (err) {
                    error.ReadTimeout => return cur_b.classifyTimeoutError(false, error.ReadTimeout),
                    error.Canceled => return err,
                    error.SocketPollFailed => return error.TlsHandshakeFailed,
                };
                _ = self.pullAvailableCiphertext() catch return error.TlsHandshakeFailed;
                continue;
            }
            return error.TlsHandshakeFailed;
        }
    }

    pub fn shutdownBestEffort(self: *@This()) void {
        _ = c.SSL_shutdown(self.ssl);
        self.tryFlushNetBioNonBlocking();
    }

    fn writeBytes(self: *@This(), data: []const u8, probe: ?ResponseProbe) !void {
        if (!self.stream.setNonBlocking()) return error.TlsWriteFailed;
        var written: usize = 0;
        while (written < data.len) {
            if (written != 0) if (probe) |p| try p.check();
            // Cap each SSL_write to one TLS record (~16 KiB) so idle progress is
            // observed promptly on slow links without stalling on a multi-record buffer.
            const rem = @min(data.len - written, @as(usize, 16 * 1024));
            const per_write_dl = computeDeadlineFromTimeoutMs(self.io, self.per_write_ms);
            const fixed_write_dl = combineDeadlines(self.deadline_ns, per_write_dl);
            while (true) {
                const b = self.budgetView();
                try core_io.poller.checkCanceled(self.io, self.cancel);
                const step_dl = combineDeadlines(fixed_write_dl, b.idle_deadline_ns);
                checkDeadline(self.io, step_dl) catch |err| return b.classifyTimeoutError(true, err);
                const n = c.SSL_write(self.ssl, data.ptr + written, @intCast(rem));
                self.flushNetBio(fixed_write_dl, true, probe) catch |err| switch (err) {
                    error.TlsIoFailed => return error.TlsWriteFailed,
                    else => |e| return e,
                };
                if (n > 0) {
                    written += @intCast(n);
                    self.noteProgress();
                    break;
                }
                const cur_b = self.budgetView();
                const cur_step_dl = combineDeadlines(fixed_write_dl, cur_b.idle_deadline_ns);
                const ssl_err = c.SSL_get_error(self.ssl, n);
                if (ssl_err == c.SSL_ERROR_WANT_WRITE) {
                    if (probe) |p| try p.check();
                    continue;
                }
                if (ssl_err == c.SSL_ERROR_WANT_READ) {
                    const pulled = self.pullAvailableCiphertext() catch return error.TlsWriteFailed;
                    if (pulled) {
                        if (probe) |p| try p.check();
                        continue;
                    }
                    if (self.peer_eof or self.rx_err) return error.TlsWriteFailed;
                    self.stream.waitReady(
                        self.io,
                        true,
                        false,
                        cur_step_dl,
                        self.cancel,
                    ) catch |err| return cur_b.classifyTimeoutError(true, err);
                    _ = self.pullAvailableCiphertext() catch return error.TlsWriteFailed;
                    if (probe) |p| try p.check();
                    continue;
                }
                return error.TlsWriteFailed;
            }
        }
        try self.budgetView().checkActive();
    }

    pub fn readAvailable(ctx_raw: *anyopaque, buf: []u8) anyerror!?usize {
        const self: *@This() = @ptrCast(@alignCast(ctx_raw));
        try self.budgetView().checkActive();
        if (!self.stream.setNonBlocking()) return error.TlsReadFailed;
        _ = self.pullAvailableCiphertext() catch return error.TlsReadFailed;
        const rbio = c.SSL_get_rbio(self.ssl);
        const rbio_pending = if (rbio != null) c.BIO_ctrl_pending(rbio) else 0;
        if (c.SSL_has_pending(self.ssl) == 0 and rbio_pending == 0 and !self.peer_eof and !self.rx_err) {
            return null;
        }
        const n = c.SSL_read(self.ssl, buf.ptr, @intCast(@min(buf.len, std.math.maxInt(c_int))));
        // Non-blocking drain of any alert or post-handshake control record queued by SSL_read,
        // retaining any unsent suffix in `self.tx_stash` for subsequent flushes.
        self.tryFlushNetBioNonBlocking();
        if (n > 0) {
            self.noteProgress();
            return @intCast(n);
        }
        const ssl_err = c.SSL_get_error(self.ssl, n);
        return switch (ssl_err) {
            c.SSL_ERROR_ZERO_RETURN => 0,
            c.SSL_ERROR_WANT_READ => if (self.peer_eof or self.rx_err) error.TlsReadFailed else null,
            c.SSL_ERROR_WANT_WRITE => null,
            else => error.TlsReadFailed,
        };
    }

    pub fn read(ctx_raw: *anyopaque, buf: []u8) anyerror!usize {
        const self: *@This() = @ptrCast(@alignCast(ctx_raw));
        if (!self.stream.setNonBlocking()) return error.TlsReadFailed;
        const per_read_dl = computeDeadlineFromTimeoutMs(self.io, self.per_read_ms);
        const fixed_read_dl = combineDeadlines(self.deadline_ns, per_read_dl);

        while (true) {
            const b = self.budgetView();
            const eff_dl = combineDeadlines(fixed_read_dl, b.idle_deadline_ns);
            try core_io.poller.checkCanceled(self.io, self.cancel);
            if (eff_dl) |dl| {
                if (std.Io.Clock.awake.now(self.io).nanoseconds >= dl) {
                    return b.classifyTimeoutError(false, error.ReadTimeout);
                }
            }
            _ = self.pullAvailableCiphertext() catch return error.TlsReadFailed;
            const n = c.SSL_read(self.ssl, buf.ptr, @intCast(@min(buf.len, std.math.maxInt(c_int))));
            // Best-effort non-blocking drain of control records without blocking on leftover
            // upload ciphertext in `tx_stash` / `net_bio` when reading an early error response.
            self.tryFlushNetBioNonBlocking();
            if (n > 0) {
                self.noteProgress();
                if (self.deadline_ns) |dl| {
                    if (std.Io.Clock.awake.now(self.io).nanoseconds > dl) return error.ReadTimeout;
                }
                return @intCast(n);
            }
            const cur_b = self.budgetView();
            const cur_eff_dl = combineDeadlines(fixed_read_dl, cur_b.idle_deadline_ns);
            const ssl_err = c.SSL_get_error(self.ssl, n);
            if (ssl_err == c.SSL_ERROR_ZERO_RETURN) return 0;
            if (ssl_err == c.SSL_ERROR_WANT_WRITE) {
                self.flushNetBio(fixed_read_dl, false, null) catch |err| switch (err) {
                    error.TlsIoFailed => return error.TlsReadFailed,
                    else => |e| return e,
                };
                continue;
            }
            if (ssl_err == c.SSL_ERROR_WANT_READ) {
                const pulled = self.pullAvailableCiphertext() catch return error.TlsReadFailed;
                if (pulled) continue;
                if (self.peer_eof or self.rx_err) return error.TlsReadFailed;
                self.stream.waitReady(
                    self.io,
                    true,
                    false,
                    cur_eff_dl,
                    self.cancel,
                ) catch |err| switch (err) {
                    error.ReadTimeout => return cur_b.classifyTimeoutError(false, error.ReadTimeout),
                    error.Canceled => return err,
                    error.SocketPollFailed => return error.TlsReadFailed,
                };
                _ = self.pullAvailableCiphertext() catch return error.TlsReadFailed;
                continue;
            }
            if (cur_eff_dl) |dl| {
                if (std.Io.Clock.awake.now(self.io).nanoseconds >= dl) {
                    return cur_b.classifyTimeoutError(false, error.ReadTimeout);
                }
            }
            return error.TlsReadFailed;
        }
    }
} else struct {};

/// Connects over TLS 1.3 (enforcing `tls_opts.request.ssrf_policy`, minimum TLS 1.3,
/// SNI, optional CA/client certs or `LoopbackMtlsHarness`, optional SPKI SHA-256 pin,
/// and optional `RevocationList`), wipes outbound credential headers with `secureZero`,
/// and returns the decoded `ClientResponse`.
pub fn requestTls13(
    io: std.Io,
    addr: core_io.Address,
    tls_opts: TlsRequestOptions,
    wire_scratch: []u8,
    resp_buf: []u8,
) !ClientResponse {
    if (tls_opts.request.abort_reach) |reach| reach.* = .before_request_write;
    if (!build_options.enable_tls) return error.TlsCoresDisabled;
    if (tls_opts.server_name.len == 0 or std.mem.indexOfScalar(u8, tls_opts.server_name, 0) != null) {
        return error.SslSetHostFailed;
    }
    if (tls_opts.expected_spki_sha256_pins) |pins| {
        if (pins.len == 0) return error.EmptySpkiPinSet;
    }
    var ctx_pins_buf: [tls.ctx.max_spki_pins][32]u8 = undefined;
    var ctx_pins_len: usize = 0;
    if (tls_opts.trust_mode == .spki_pin_only) {
        if (!tls_opts.verify_peer) return error.InvalidVerifyConfig;
        if (tls_opts.expected_spki_sha256) |pin| {
            ctx_pins_buf[ctx_pins_len] = pin;
            ctx_pins_len += 1;
        }
        if (tls_opts.expected_spki_sha256_pins) |pins| {
            if (ctx_pins_len + pins.len > tls.ctx.max_spki_pins) return error.TooManySpkiPins;
            for (pins) |pin| {
                ctx_pins_buf[ctx_pins_len] = pin;
                ctx_pins_len += 1;
            }
        }
        if (ctx_pins_len == 0) return error.EmptySpkiPinSet;
    }
    if (tls_opts.alpn_protocol) |proto| {
        if (std.mem.eql(u8, proto, "h2")) return error.UnsupportedAlpnProtocol;
        _ = try tls.ctx.encodeAlpnProtocol(proto);
    }
    if (tls_opts.request.enforce_ssrf and
        isSsrfBlockedWithPolicy(.{ .v4 = addr.ip_v4 }, tls_opts.request.ssrf_policy))
    {
        return error.SsrfBlocked;
    }

    const use_default_paths = tls_opts.trust_mode == .ca_and_hostname and tls_opts.verify_peer and tls_opts.harness == null and tls_opts.cacert_pem_path == null;
    const ssl_ctx_raw = try tls.ctx.createClientCtx(.{
        .trust_mode = tls_opts.trust_mode,
        .spki_sha256_pins = if (tls_opts.trust_mode == .spki_pin_only) ctx_pins_buf[0..ctx_pins_len] else &.{},
        .verify_peer = tls_opts.verify_peer,
        .use_default_verify_paths = use_default_paths,
        .insecure_skip_verify = !tls_opts.verify_peer,
        .disable_session_resumption = tls_opts.disable_session_resumption,
    });
    defer tls.ctx.freeCtx(ssl_ctx_raw);
    const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(ssl_ctx_raw));

    if (tls_opts.harness) |h| {
        try h.configureClientSslCtx(ssl_ctx, tls_opts.present_harness_client_cert);
    } else if (tls_opts.cacert_pem_path != null or tls_opts.cert_pem_path != null or tls_opts.key_pem_path != null) {
        try pki.x509.loadPemFilesIntoSslCtx(
            io,
            ssl_ctx,
            tls_opts.cacert_pem_path,
            tls_opts.cert_pem_path,
            tls_opts.key_pem_path,
        );
    }

    var budget = TransferBudget.init(io, tls_opts.request);
    try budget.checkActive();

    var stream = core_io.os_driver.TcpStream.connectBounded(io, addr, budget.combinedBaseDeadline(), budget.cancel) catch |err| {
        return budget.classifyConnectError(err);
    };
    defer stream.close(io);
    budget.noteProgress();
    stream.setTimeouts(tls_opts.request.read_timeout_ms, tls_opts.request.write_timeout_ms);

    const ssl = c.SSL_new(ssl_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(ssl);

    var int_bio_opt: ?*c.BIO = null;
    var net_bio_opt: ?*c.BIO = null;
    if (c.BIO_new_bio_pair(&int_bio_opt, TlsTransportCtx.bio_buf_bytes, &net_bio_opt, TlsTransportCtx.bio_buf_bytes) != 1) {
        return error.BioPairFailed;
    }
    const net_bio = net_bio_opt orelse return error.BioPairFailed;
    defer _ = c.BIO_free(net_bio);
    c.SSL_set_bio(ssl, int_bio_opt, int_bio_opt);

    const verify_identity = tls_opts.verify_peer and tls_opts.trust_mode == .ca_and_hostname;
    try tls.ctx.bindPeerIdentity(ssl, tls_opts.server_name, verify_identity);
    if (tls_opts.alpn_protocol) |proto| {
        try tls.ctx.setClientAlpn(ssl, proto);
    }

    var tctx = TlsTransportCtx.fromBudget(&stream, ssl, net_bio, budget);
    tctx.connectHandshake() catch |err| {
        if (err == error.TlsHandshakeFailed and
            tls_opts.trust_mode == .spki_pin_only and
            c.SSL_get_verify_result(ssl) == c.X509_V_ERR_APPLICATION_VERIFICATION)
        {
            return error.SpkiPinMismatch;
        }
        return err;
    };
    defer tctx.shutdownBestEffort();

    if (tls_opts.alpn_protocol) |proto| {
        if (!std.mem.eql(u8, tls.ctx.selectedAlpn(ssl), proto)) return error.AlpnMismatch;
    }

    if (tls_opts.disable_session_resumption and c.SSL_session_reused(ssl) != 0) {
        return error.SessionResumptionDisallowed;
    }

    const has_spki_pins = tls_opts.expected_spki_sha256 != null or tls_opts.expected_spki_sha256_pins != null;
    if (has_spki_pins or tls_opts.revocations != null) {
        const peer_cert = c.SSL_get_peer_certificate(ssl) orelse return error.MissingPeerCertificate;
        defer c.X509_free(peer_cert);
        if (has_spki_pins) {
            const actual_spki = try pki.x509.computeSpkiSha256(peer_cert);
            var matched: u8 = 0;
            if (tls_opts.expected_spki_sha256) |pin| {
                matched |= @intFromBool(std.crypto.timing_safe.eql([32]u8, actual_spki, pin));
            }
            if (tls_opts.expected_spki_sha256_pins) |pins| {
                for (pins) |pin| {
                    matched |= @intFromBool(std.crypto.timing_safe.eql([32]u8, actual_spki, pin));
                }
            }
            if (matched == 0) return error.SpkiPinMismatch;
        }
        if (tls_opts.revocations) |rev| {
            const raw_serial = try pki.x509.extractCertSerialBytes(peer_cert);
            const issuer_sha256 = try pki.x509.computeIssuerSha256(peer_cert);
            if (rev.isRevokedBytesForIssuer(issuer_sha256, raw_serial.slice())) return error.PeerCertificateRevoked;
        }
    }

    const response = try executeOnTransport(.{
        .ctx = &tctx,
        .writeAllFn = TlsTransportCtx.writeAll,
        .writeUploadFn = TlsTransportCtx.writeUpload,
        .readFn = TlsTransportCtx.read,
        .readAvailableFn = TlsTransportCtx.readAvailable,
        .checkActiveFn = TlsTransportCtx.checkActive,
    }, tls_opts.request, wire_scratch, resp_buf);
    try tctx.budgetView().checkActive();
    return response;
}
