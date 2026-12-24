//! serve: Reusable HTTP/1.1 and direct-TLS 1.3 listener runners with bounded body/header caps and graceful drain.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const build_options = @import("build_options");
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const pki = @import("pki");
const tls = @import("tls");
const http_server = @import("root.zig");

const c = http_wire.c_cores.c;

fn streamsUploads(comptime App: type) bool {
    return @hasDecl(App, "upload_capacity") and App.upload_capacity != 0 and @hasDecl(App, "openUpload");
}

var global_serve_signal_draining: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);
var global_signal_reg_lock: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
var global_signal_active_listeners: u32 = 0;
var global_prev_sigterm: if (builtin.os.tag == .windows) void else std.posix.Sigaction = undefined;
var global_prev_sigint: if (builtin.os.tag == .windows) void else std.posix.Sigaction = undefined;
var test_spurious_poll_wakeups: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);

fn lockSignalReg() void {
    while (global_signal_reg_lock.cmpxchgWeak(0, 1, .acquire, .monotonic) != null) {
        std.atomic.spinLoopHint();
    }
}

fn unlockSignalReg() void {
    global_signal_reg_lock.store(0, .release);
}

fn handleServeShutdownSignal(_: std.posix.SIG) callconv(.c) void {
    global_serve_signal_draining.store(true, .release);
}

fn acquireServeShutdownSignals() void {
    lockSignalReg();
    defer unlockSignalReg();

    if (global_signal_active_listeners == 0) {
        global_serve_signal_draining.store(false, .release);
        if (comptime builtin.os.tag != .windows) {
            const act = std.posix.Sigaction{
                .handler = .{ .handler = handleServeShutdownSignal },
                .mask = std.posix.sigemptyset(),
                .flags = std.posix.SA.RESTART,
            };
            std.posix.sigaction(std.posix.SIG.TERM, &act, &global_prev_sigterm);
            std.posix.sigaction(std.posix.SIG.INT, &act, &global_prev_sigint);
        }
    }
    global_signal_active_listeners += 1;
}

fn releaseServeShutdownSignals() void {
    lockSignalReg();
    defer unlockSignalReg();

    assert(global_signal_active_listeners > 0);
    global_signal_active_listeners -= 1;
    if (global_signal_active_listeners == 0) {
        if (comptime builtin.os.tag != .windows) {
            std.posix.sigaction(std.posix.SIG.TERM, &global_prev_sigterm, null);
            std.posix.sigaction(std.posix.SIG.INT, &global_prev_sigint, null);
        }
    }
}

pub fn activeSignalListenerCount() u32 {
    lockSignalReg();
    defer unlockSignalReg();
    return global_signal_active_listeners;
}

/// Triggers the global `serveHttpPump` / `serveTlsPump` signal-drain flag (for tests or signal hooks).
pub fn triggerSignalDrain() void {
    global_serve_signal_draining.store(true, .release);
}

/// Waits up to `poll_ms` for `listener` to become readable so accept loops
/// can periodically re-check `app.draining` and `global_serve_signal_draining`.
fn waitListenerReadable(listener: *const core_io.os_driver.TcpListener, poll_ms: i32) bool {
    while (true) {
        const cur = test_spurious_poll_wakeups.load(.acquire);
        if (cur == 0) break;
        if (test_spurious_poll_wakeups.cmpxchgWeak(cur, cur - 1, .acq_rel, .acquire) == null) {
            return true;
        }
    }
    return listener.waitReadable(poll_ms);
}

/// Parses an IPv4 dotted-quad (`"0.0.0.0"`, `"127.0.0.1"`, `"localhost"`, `"*"`, `"::"`)
/// and port into a `core_io.Address`.
pub fn parseBindAddress(host: []const u8, port: u16) error{InvalidBindHost}!core_io.Address {
    const trimmed = std.mem.trim(u8, host, " \t[]");
    if (std.mem.eql(u8, trimmed, "0.0.0.0") or
        std.mem.eql(u8, trimmed, "*") or
        std.mem.eql(u8, trimmed, "::") or
        std.mem.eql(u8, trimmed, "0:0:0:0:0:0:0:0"))
    {
        return .{ .ip_v4 = .{ 0, 0, 0, 0 }, .port = port };
    }
    if (std.ascii.eqlIgnoreCase(trimmed, "localhost") or std.mem.eql(u8, trimmed, "::1")) {
        return .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port };
    }
    var octets: [4]u8 = undefined;
    var it = std.mem.splitScalar(u8, trimmed, '.');
    var idx: usize = 0;
    while (it.next()) |part| : (idx += 1) {
        if (idx >= 4 or part.len == 0) return error.InvalidBindHost;
        octets[idx] = std.fmt.parseInt(u8, part, 10) catch return error.InvalidBindHost;
    }
    if (idx != 4) return error.InvalidBindHost;
    return .{ .ip_v4 = octets, .port = port };
}

pub const ServeConfig = struct {
    bind_addr: core_io.Address = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 8080 },
    bind_host: ?[]const u8 = null,
    backlog: u31 = 128,
    max_requests: u32 = 0,
    read_buf_bytes: u32 = 64 * 1024,
    write_buf_bytes: u32 = 64 * 1024,
    scratch_buf_bytes: u32 = 16 * 1024,
    max_body_bytes: u32 = 48 * 1024,
    /// Per-read idle timeout in milliseconds (`0` disables the per-read timeout on
    /// `serveHttp1*` / `serveTls*`; pump listeners `serveHttpPump*` / `serveTlsPump*`
    /// clamp `read_timeout_ms` to at least `1_000` ms as a sliding idle timeout).
    read_timeout_ms: u32 = 5_000,
    /// Per-write idle timeout in milliseconds (`0` disables the per-write timeout on
    /// `serveHttp1*` / `serveTls*`).
    write_timeout_ms: u32 = 15_000,
    /// Overall wall-clock deadline in milliseconds for reading a request head and body.
    /// When `null` (default): disabled on single-connection listeners (`serveHttp1*` / `serveTls*`),
    /// and defaults to `30_000` ms on pump listeners (`serveHttpPump*` / `serveTlsPump*`).
    /// When `0`: explicitly disables the overall read/request deadline on all listeners.
    /// When positive: bounds the TLS handshake + HTTP/1.1 read on single-connection listeners,
    /// and sets `request_timeout_ns` (per-phase handshake and request read budgets) on pump listeners.
    total_read_timeout_ms: ?u32 = null,
    /// Optional overall socket-write deadline in milliseconds for writing an entire HTTP/1.1
    /// response (excluding `.stream` producer `nextFn` wait time). `0` (default) disables the
    /// overall deadline and enforces only per-write `write_timeout_ms`. Applies to
    /// `serveHttp1*` / `serveTls*`; ignored by pump listeners.
    total_write_timeout_ms: u32 = 0,
    handle_signals: bool = false,
    drain_grace_ms: u32 = 5_000,
    /// Lets pump listeners (`serveHttpPump*` / `serveTlsPump*`) serve further HTTP/1 requests on
    /// a connection whose client asks for that: HTTP/1.1 without `Connection: close`, or HTTP/1.0
    /// with `Connection: keep-alive`. A connection closes after `read_timeout_ms` without a
    /// request, after a refused or partly read request, and while draining. When every slot is
    /// taken, a new client replaces the connection that has been idle longest.
    /// `serveHttp1*` / `serveTls*` always close.
    keep_alive: bool = true,
    /// Optional caller-supplied buffers for >64 KiB request bodies or responses
    /// (e.g. multimodal/vision base64 payloads up to 32 MiB).
    external_read_buf: ?[]u8 = null,
    external_write_buf: ?[]u8 = null,
    external_scratch_buf: ?[]u8 = null,

    pub fn resolveBindAddress(self: ServeConfig) error{InvalidBindHost}!core_io.Address {
        if (self.bind_host) |h| {
            return parseBindAddress(h, self.bind_addr.port);
        }
        return self.bind_addr;
    }
};

pub const TlsServeConfig = struct {
    serve: ServeConfig = .{ .bind_addr = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 8443 } },
    cacert_pem_path: ?[]const u8 = null,
    cert_pem_path: ?[]const u8 = null,
    key_pem_path: ?[]const u8 = null,
    ephemeral_cn: [:0]const u8 = "localhost",
    ephemeral_san: [:0]const u8 = "DNS:localhost,IP:127.0.0.1",
    /// Optional single custom ALPN protocol enforced fail-closed during the TLS handshake.
    alpn_protocol: ?[]const u8 = null,
};

const serve_wire = @import("serve_wire.zig");
const serve_tls = @import("serve_tls.zig");

pub const FormatError = serve_wire.FormatError;
pub const formatHttp1ResponseHead = serve_wire.formatHttp1ResponseHead;
pub const formatHttp1Response = serve_wire.formatHttp1Response;

const isHeadRequestBytes = serve_wire.isHeadRequestBytes;
const slicesOverlap = serve_wire.slicesOverlap;
const releaseResponseBodyIfStream = serve_wire.releaseResponseBodyIfStream;
const writePlainAll = serve_wire.writePlainAll;
const computeDeadlineFromTimeoutMs = serve_wire.computeDeadlineFromTimeoutMs;
const writeHttp1Response = serve_wire.writeHttp1Response;
const readHttp1Request = serve_wire.readHttp1Request;
const TlsBioSession = serve_tls.TlsBioSession;
const writeTlsAll = serve_tls.writeTlsAll;
const writeTlsHttp1Response = serve_tls.writeTlsHttp1Response;
const readTlsHttp1Request = serve_tls.readTlsHttp1Request;

/// Runs a bounded HTTP/1.1 TCP listener loop over `sluice.Server(...)`.
pub fn serveHttp1(
    io: std.Io,
    comptime AppType: type,
    app: *AppType,
    app_ctx: ?*anyopaque,
    cfg: ServeConfig,
) !void {
    assert(cfg.read_buf_bytes >= http_wire.header_bytes_max);
    assert(cfg.write_buf_bytes >= 1024);
    assert(cfg.scratch_buf_bytes >= 256);

    const addr = try cfg.resolveBindAddress();
    var listener = try core_io.os_driver.TcpListener.bind(io, addr, cfg.backlog);
    defer listener.close(io);

    try serveHttp1Listener(io, AppType, app, app_ctx, &listener, cfg);
}

/// Runs the HTTP/1.1 accept/dispatch loop on an already-bound `TcpListener`.
/// Uses non-blocking listener `acceptIfReady()` (restoring blocking mode on exit)
/// so shutdown never hangs if a connection disappears between `poll` and `accept`,
/// applies socket timeouts, supports `BodySource.stream` and `external_read_buf`
/// (`>64 KiB`), and `secureZero` wipes scratch + request buffers after each request.
pub fn serveHttp1Listener(
    io: std.Io,
    comptime AppType: type,
    app: *AppType,
    app_ctx: ?*anyopaque,
    listener: *core_io.os_driver.TcpListener,
    cfg: ServeConfig,
) !void {
    if (comptime streamsUploads(AppType)) @compileError("streaming routes require a pump listener");
    assert(cfg.read_buf_bytes <= 64 * 1024 * 1024);
    assert(cfg.write_buf_bytes <= 64 * 1024 * 1024);
    assert(cfg.scratch_buf_bytes <= 16 * 1024 * 1024);

    if (cfg.handle_signals) {
        acquireServeShutdownSignals();
    }
    defer if (cfg.handle_signals) {
        releaseServeShutdownSignals();
    };
    var listener_mode_changed = false;
    defer if (listener_mode_changed and comptime builtin.os.tag != .windows) {
        _ = listener.setListenerBlocking();
    };

    var read_buf: [64 * 1024]u8 = undefined;
    var write_buf: [64 * 1024]u8 = undefined;
    var scratch_buf: [16 * 1024]u8 = undefined;

    const read_slice = if (cfg.external_read_buf) |ext|
        ext
    else
        read_buf[0..@min(read_buf.len, cfg.read_buf_bytes)];
    if (read_slice.len < http_wire.header_bytes_max) return error.InvalidConfig;
    const write_slice = if (cfg.external_write_buf) |ext|
        ext
    else
        write_buf[0..@min(write_buf.len, cfg.write_buf_bytes)];
    if (write_slice.len < 1024) return error.InvalidConfig;
    const scratch_slice = if (cfg.external_scratch_buf) |ext|
        ext
    else
        scratch_buf[0..@min(scratch_buf.len, cfg.scratch_buf_bytes)];
    if (scratch_slice.len < 256) return error.InvalidConfig;

    var handled: u32 = 0;
    while (cfg.max_requests == 0 or handled < cfg.max_requests) {
        if (cfg.handle_signals and global_serve_signal_draining.load(.acquire)) {
            app.beginDrain();
        }
        if (app.draining.load(.acquire)) break;

        if (!waitListenerReadable(listener, 25)) continue;
        if (cfg.handle_signals and global_serve_signal_draining.load(.acquire)) {
            app.beginDrain();
        }
        if (app.draining.load(.acquire)) break;

        listener_mode_changed = true;
        var stream = (listener.acceptIfReady() catch |err| switch (err) {
            error.SystemResources => {
                io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch {};
                continue;
            },
            error.AcceptFailed => return error.AcceptFailed,
        }) orelse continue;
        defer stream.close(io);
        handled += 1;
        stream.setTimeouts(cfg.read_timeout_ms, cfg.write_timeout_ms);

        // Zero request and per-request scratch memory after every connection so
        // OIDC tokens, cookies, and signing material never leak across requests.
        defer {
            std.crypto.secureZero(u8, scratch_slice);
            std.crypto.secureZero(u8, read_slice);
        }

        const outcome = readHttp1Request(io, &stream, read_slice, cfg.max_body_bytes, cfg.read_timeout_ms, cfg.total_read_timeout_ms orelse 0);
        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));

        const is_head_req = switch (outcome) {
            .ok => |req_bytes| isHeadRequestBytes(req_bytes),
            .payload_too_large => isHeadRequestBytes(read_slice),
            else => false,
        };
        const resp: http_server.Response = switch (outcome) {
            .payload_too_large => .{ .status = 413, .body = .{ .slice = "payload too large" } },
            .bad_request => .{ .status = 400, .body = .{ .slice = "bad request" } },
            .ok => |req_bytes| app.dispatchRawWithContext(req_bytes, null, now_ns, app_ctx, scratch_slice),
        };

        writeHttp1Response(io, &stream, &resp, is_head_req, write_slice, cfg.write_timeout_ms, cfg.total_write_timeout_ms);
    }
}

/// Runs a bounded in-process TLS 1.3 HTTP/1.1 listener loop over `sluice.Server(...)`.
/// Pins TLS 1.3 minimum, disables TLS compression, applies socket timeouts,
/// and `secureZero` wipes request and scratch buffers after every connection.
pub fn serveTls(
    io: std.Io,
    comptime AppType: type,
    app: *AppType,
    app_ctx: ?*anyopaque,
    cfg: TlsServeConfig,
) !void {
    assert(cfg.serve.read_buf_bytes >= http_wire.header_bytes_max);
    assert(cfg.serve.write_buf_bytes >= 1024);
    assert(cfg.serve.scratch_buf_bytes >= 256);

    const addr = try cfg.serve.resolveBindAddress();
    var listener = try core_io.os_driver.TcpListener.bind(io, addr, cfg.serve.backlog);
    defer listener.close(io);

    try serveTlsListener(io, AppType, app, app_ctx, &listener, cfg);
}

/// Runs the TLS 1.3 accept/dispatch loop on an already-bound `TcpListener`.
/// Uses `cert_pem_path` + `key_pem_path` when provided, or generates an ephemeral
/// self-signed server certificate in memory.
pub fn serveTlsListener(
    io: std.Io,
    comptime AppType: type,
    app: *AppType,
    app_ctx: ?*anyopaque,
    listener: *core_io.os_driver.TcpListener,
    cfg: TlsServeConfig,
) !void {
    if (comptime streamsUploads(AppType)) @compileError("streaming routes require a pump listener");
    if (!build_options.enable_tls) return error.TlsCoresDisabled;
    assert(cfg.serve.read_buf_bytes <= 64 * 1024 * 1024);
    assert(cfg.serve.write_buf_bytes <= 64 * 1024 * 1024);
    assert(cfg.serve.scratch_buf_bytes <= 16 * 1024 * 1024);

    if (cfg.serve.handle_signals) {
        acquireServeShutdownSignals();
    }
    defer if (cfg.serve.handle_signals) {
        releaseServeShutdownSignals();
    };
    var listener_mode_changed = false;
    defer if (listener_mode_changed and comptime builtin.os.tag != .windows) {
        _ = listener.setListenerBlocking();
    };

    var read_buf: [64 * 1024]u8 = undefined;
    var write_buf: [64 * 1024]u8 = undefined;
    var scratch_buf: [16 * 1024]u8 = undefined;

    const read_slice = if (cfg.serve.external_read_buf) |ext|
        ext
    else
        read_buf[0..@min(read_buf.len, cfg.serve.read_buf_bytes)];
    if (read_slice.len < http_wire.header_bytes_max) return error.InvalidConfig;
    const write_slice = if (cfg.serve.external_write_buf) |ext|
        ext
    else
        write_buf[0..@min(write_buf.len, cfg.serve.write_buf_bytes)];
    if (write_slice.len < 1024) return error.InvalidConfig;
    const scratch_slice = if (cfg.serve.external_scratch_buf) |ext|
        ext
    else
        scratch_buf[0..@min(scratch_buf.len, cfg.serve.scratch_buf_bytes)];
    if (scratch_slice.len < 256) return error.InvalidConfig;

    const custom_alpn: ?tls.ctx.AlpnWire = if (cfg.alpn_protocol) |proto| blk: {
        if (std.mem.eql(u8, proto, "h2")) return error.UnsupportedAlpnProtocol;
        break :blk try tls.ctx.encodeAlpnProtocol(proto);
    } else null;

    const ssl_ctx_raw = tls.ctx.createServerCtx(.{}) catch return error.SslCtxInitFailed;
    defer tls.ctx.freeCtx(ssl_ctx_raw);
    const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(ssl_ctx_raw));
    if (custom_alpn) |*alpn| {
        tls.ctx.setServerAlpnExact(ssl_ctx, alpn);
    }

    var ephemeral_leaf: ?pki.x509.KeyCertPair = null;
    defer if (ephemeral_leaf) |*leaf| leaf.deinit();

    if (cfg.cert_pem_path != null and cfg.key_pem_path != null) {
        try pki.x509.loadPemFilesIntoSslCtx(io, ssl_ctx, cfg.cacert_pem_path, cfg.cert_pem_path, cfg.key_pem_path);
        if (cfg.cacert_pem_path != null) {
            c.SSL_CTX_set_verify(ssl_ctx, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
        }
    } else {
        ephemeral_leaf = try pki.x509.issueLeaf(null, cfg.ephemeral_cn.ptr, cfg.ephemeral_san.ptr, .server_auth, 1, 86400);
        if (c.SSL_CTX_use_certificate(ssl_ctx, @ptrCast(ephemeral_leaf.?.cert)) != 1) return error.CertLoadFailed;
        if (c.SSL_CTX_use_PrivateKey(ssl_ctx, @ptrCast(ephemeral_leaf.?.pkey)) != 1) return error.KeyLoadFailed;
    }

    var handled: u32 = 0;
    while (cfg.serve.max_requests == 0 or handled < cfg.serve.max_requests) {
        if (cfg.serve.handle_signals and global_serve_signal_draining.load(.acquire)) {
            app.beginDrain();
        }
        if (app.draining.load(.acquire)) break;

        if (!waitListenerReadable(listener, 25)) continue;
        if (cfg.serve.handle_signals and global_serve_signal_draining.load(.acquire)) {
            app.beginDrain();
        }
        if (app.draining.load(.acquire)) break;

        listener_mode_changed = true;
        var stream = (listener.acceptIfReady() catch |err| switch (err) {
            error.SystemResources => {
                io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch {};
                continue;
            },
            error.AcceptFailed => return error.AcceptFailed,
        }) orelse continue;
        defer stream.close(io);
        handled += 1;
        stream.setTimeouts(cfg.serve.read_timeout_ms, cfg.serve.write_timeout_ms);

        defer {
            std.crypto.secureZero(u8, scratch_slice);
            std.crypto.secureZero(u8, read_slice);
        }

        var tls_sess = TlsBioSession.init(&stream, .server, @ptrCast(ssl_ctx)) orelse continue;
        defer tls_sess.deinit();

        const total_read_deadline_ns = computeDeadlineFromTimeoutMs(io, cfg.serve.total_read_timeout_ms orelse 0);
        const required_alpn: ?*const tls.ctx.AlpnWire = if (custom_alpn) |*alpn| alpn else null;
        if (!tls_sess.acceptHandshake(io, cfg.serve.read_timeout_ms, cfg.serve.write_timeout_ms, total_read_deadline_ns, required_alpn)) continue;
        defer tls_sess.shutdownBestEffort();

        var peer_cn_buf: [128]u8 = undefined;
        var peer_san_buf: [256]u8 = undefined;
        const ssl: *c.SSL = @ptrCast(@alignCast(tls_sess.sslPtr() orelse continue));
        const maybe_peer_cert = http_server.tls_filter.extractPeerCertFromSsl(ssl, &peer_cn_buf, &peer_san_buf);
        const peer_cert_ptr: ?*const tls.PeerCert = if (maybe_peer_cert) |*pc| pc else null;

        const outcome = readTlsHttp1Request(io, &tls_sess, read_slice, cfg.serve.max_body_bytes, cfg.serve.read_timeout_ms, total_read_deadline_ns);
        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));

        const is_head_req = switch (outcome) {
            .ok => |req_bytes| isHeadRequestBytes(req_bytes),
            .payload_too_large => isHeadRequestBytes(read_slice),
            else => false,
        };
        const resp: http_server.Response = switch (outcome) {
            .payload_too_large => .{ .status = 413, .body = .{ .slice = "payload too large" } },
            .bad_request => .{ .status = 400, .body = .{ .slice = "bad request" } },
            .ok => |req_bytes| app.dispatchRawWithContext(req_bytes, peer_cert_ptr, now_ns, app_ctx, scratch_slice),
        };

        writeTlsHttp1Response(io, &tls_sess, &resp, is_head_req, write_slice, cfg.serve.write_timeout_ms, cfg.serve.total_write_timeout_ms);
    }
}

fn resolvePumpRequestTimeoutNs(total_read_timeout_ms: ?u32) i64 {
    return if (total_read_timeout_ms) |ms| @as(i64, ms) * 1_000_000 else 30_000_000_000;
}

pub const serveHttpPump = PumpServer(32).serveHttp;
pub const serveHttpPumpListener = PumpServer(32).serveHttpListener;
pub const serveTlsPump = PumpServer(32).serveTls;
pub const serveTlsPumpListener = PumpServer(32).serveTlsListener;

/// Single-threaded nonblocking application server with two event slots per connection.
/// Both transports drain in-flight requests for up to `drain_grace_ms` on shutdown.
pub fn PumpServer(comptime capacity: u32) type {
    const limit = @min(http_server.stream_pump.conns_max_cap, http_server.stream_pump.events_max_cap / 2);
    if (capacity == 0 or capacity > limit)
        @compileError(std.fmt.comptimePrint("PumpServer capacity must be between 1 and {d}, got {d}", .{ limit, capacity }));

    return struct {
        const Http = http_server.HttpPump(capacity, capacity * 2);
        const Tls = http_server.TlsPump(capacity, capacity * 2);

        pub fn serveHttp(
            io: std.Io,
            comptime AppType: type,
            app: *AppType,
            app_ctx: ?*anyopaque,
            cfg: ServeConfig,
        ) !void {
            assert(cfg.scratch_buf_bytes >= 256);
            const addr = try cfg.resolveBindAddress();
            var listener = try core_io.os_driver.TcpListener.bind(io, addr, cfg.backlog);
            defer listener.close(io);
            try serveHttpListener(io, AppType, app, app_ctx, &listener, cfg);
        }

        pub fn serveHttpListener(
            io: std.Io,
            comptime AppType: type,
            app: *AppType,
            app_ctx: ?*anyopaque,
            listener: *core_io.os_driver.TcpListener,
            cfg: ServeConfig,
        ) !void {
            try runPump(Http, io, AppType, app, app_ctx, listener, cfg, http_server.PassThroughFilter.Config{});
        }

        pub fn serveTls(
            io: std.Io,
            comptime AppType: type,
            app: *AppType,
            app_ctx: ?*anyopaque,
            cfg: TlsServeConfig,
        ) !void {
            assert(cfg.serve.scratch_buf_bytes >= 256);

            const addr = try cfg.serve.resolveBindAddress();
            var listener = try core_io.os_driver.TcpListener.bind(io, addr, cfg.serve.backlog);
            defer listener.close(io);

            try @This().serveTlsListener(io, AppType, app, app_ctx, &listener, cfg);
        }

        pub fn serveTlsListener(
            io: std.Io,
            comptime AppType: type,
            app: *AppType,
            app_ctx: ?*anyopaque,
            listener: *core_io.os_driver.TcpListener,
            cfg: TlsServeConfig,
        ) !void {
            if (!build_options.enable_tls) return error.TlsCoresDisabled;
            try runPump(Tls, io, AppType, app, app_ctx, listener, cfg.serve, http_server.TlsPumpConfig{
                .cacert_pem_path = cfg.cacert_pem_path,
                .cert_pem_path = cfg.cert_pem_path,
                .key_pem_path = cfg.key_pem_path,
                .ephemeral_cn = cfg.ephemeral_cn,
                .ephemeral_san = cfg.ephemeral_san,
                .alpn_protocol = cfg.alpn_protocol,
            });
        }
    };
}

fn uploadCapacity(comptime Pump: type, requested: usize) usize {
    const connections = Pump.max_conns_count;
    const streams = if (Pump.use_h2) http_server.stream_pump.h2_streams_max else 1;
    // Reserve the listener and both socket interests per connection.
    const wakes = core_io.poller.max_fds_cap - (2 * connections + 1);
    return @min(requested, connections * streams, wakes);
}

fn runPump(
    comptime Pump: type,
    io: std.Io,
    comptime AppType: type,
    app: *AppType,
    app_ctx: ?*anyopaque,
    listener: *core_io.os_driver.TcpListener,
    cfg: ServeConfig,
    filter_config: anytype,
) !void {
    assert(cfg.scratch_buf_bytes <= 256 * 1024);
    const idle_ns: i64 = @as(i64, @max(1000, cfg.read_timeout_ms)) * 1_000_000;
    const max_body: u32 = @min(cfg.max_body_bytes, http_server.stream_pump.req_buf_bytes);

    if (cfg.handle_signals) {
        acquireServeShutdownSignals();
    }
    defer if (cfg.handle_signals) {
        releaseServeShutdownSignals();
    };

    const pump = try std.heap.page_allocator.create(Pump);
    defer std.heap.page_allocator.destroy(pump);
    var config = filter_config;
    config.idle_timeout_ns = idle_ns;
    config.request_timeout_ns = resolvePumpRequestTimeoutNs(cfg.total_read_timeout_ms);
    config.max_body_bytes = max_body;
    try pump.initInPlace(io, config);
    defer pump.deinit();
    pump.setHttp1KeepAlive(cfg.keep_alive);

    try servePump(pump, io, AppType, app, app_ctx, listener, cfg);
}

fn pumpDraining(app: anytype, handle_signals: bool) bool {
    if (handle_signals and global_serve_signal_draining.load(.acquire)) app.beginDrain();
    return app.draining.load(.acquire);
}

fn advanceDrain(pump: anytype, uploads: anytype) void {
    if (@TypeOf(uploads) != void and uploads.active != 0) return pump.beginUploadDrain();
    pump.beginDrain();
}

fn servePump(
    pump: anytype,
    io: std.Io,
    comptime AppType: type,
    app: *AppType,
    app_ctx: ?*anyopaque,
    listener: *core_io.os_driver.TcpListener,
    cfg: ServeConfig,
) !void {
    const Pump = @TypeOf(pump.*);
    const grace_ns: i64 = @as(i64, cfg.drain_grace_ms) * 1_000_000;
    const streaming = comptime streamsUploads(AppType);
    const Uploads = if (streaming) @import("upload_driver.zig").Driver(uploadCapacity(Pump, AppType.upload_capacity)) else void;
    const uploads = if (streaming) try std.heap.page_allocator.create(Uploads) else {};
    defer if (streaming) std.heap.page_allocator.destroy(uploads);
    if (streaming) {
        uploads.initInPlace();
        uploads.stop = .{
            .app = app,
            .handle_signals = cfg.handle_signals,
            .grace_ns = grace_ns,
            .requested = struct {
                fn requested(ptr: *anyopaque, signals: bool) bool {
                    const server: *AppType = @ptrCast(@alignCast(ptr));
                    return pumpDraining(server, signals);
                }
            }.requested,
        };
        pump.setApplicationBodyPolicy(AppType.wantsStream);
    }
    defer if (streaming) uploads.cancelAll(app, io);

    var scratch_buf: [16 * 1024]u8 = undefined;
    const scratch_slice = scratch_buf[0..@min(scratch_buf.len, cfg.scratch_buf_bytes)];

    var handled: u32 = 0;
    var buffered_deadline_ns: ?i64 = null;
    const cutoff = if (streaming) &uploads.drain_deadline_ns else &buffered_deadline_ns;
    var listener_invalid_draining = false;
    var drain_before_poll = false;
    var partial: if (streaming) std.StaticBitSet(Pump.max_conns_count) else void = undefined;
    while (true) {
        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
        const is_draining = pumpDraining(app, cfg.handle_signals);
        const hit_max = (cfg.max_requests > 0 and handled >= cfg.max_requests);

        if (is_draining or hit_max or listener_invalid_draining or (streaming and cutoff.* != null)) {
            if (cutoff.* == null) {
                drain_before_poll = true;
                cutoff.* = now_ns +| grace_ns;
            }
            advanceDrain(pump, uploads);
            if (pump.activeCount() == 0 or now_ns >= cutoff.*.?) {
                if (listener_invalid_draining and !is_draining and !hit_max) {
                    return error.AcceptFailed;
                }
                break;
            }
        }

        if (streaming) {
            // A stop during this poll or its callbacks freezes the pre-read set.
            // A stop before polling already preserves queued work and closes idle slots.
            var listener_poll = @import("stream_pump_io.zig").ListenerPoll(Pump){
                .pump = pump,
                .partial = if (cutoff.* == null) &partial else null,
            };
            uploads.poll(&listener_poll, io, listener, now_ns);
        } else {
            pump.stepPoll(io, listener, 10, now_ns);
        }
        if (streaming and cutoff.* == null and pump.isListenerInvalid()) {
            listener_invalid_draining = true;
            cutoff.* = now_ns +| grace_ns;
            advanceDrain(pump, uploads);
        }
        var drain_applied = cutoff.* != null;
        if (streaming) {
            uploads.observeDrain(io, null);
            uploads.advance(pump, app, io);
        }
        while (true) {
            // Observe stops during polling or callbacks before taking another event,
            // even when the last handler left the queue empty.
            if (streaming and !drain_applied) {
                uploads.observeDrain(io, null);
                if (cutoff.* != null) {
                    advanceDrain(pump, uploads);
                    drain_applied = true;
                }
            }
            switch (pump.pollEvent() orelse break) {
                .http_request => |req_ev| {
                    // The last request answers with `Connection: close`.
                    if (cfg.max_requests != 0 and handled +| 1 >= cfg.max_requests) pump.setHttp1KeepAlive(false);
                    if (streaming) {
                        // Resumed input may have reset an upload. Its abort or
                        // trace callback can change which requests may run.
                        uploads.prepareDispatch(pump, app, io);
                        const at_limit = cfg.max_requests != 0 and handled >= cfg.max_requests;
                        if (!at_limit and cutoff.* == null) {
                            uploads.dispatchPrepared(pump, app, io, app_ctx, req_ev, scratch_slice, pump.cfg.request_timeout_ns, false);
                        } else if (!at_limit and (drain_before_poll or partial.isSet(req_ev.slot_idx)) and
                            uploads.retainedBuffered(pump, AppType, io, req_ev))
                        {
                            pump.dispatchApp(AppType, app, app_ctx, req_ev, scratch_slice) catch {};
                        } else {
                            uploads.dispatchPrepared(pump, app, io, app_ctx, req_ev, scratch_slice, pump.cfg.request_timeout_ns, true);
                            continue;
                        }
                    } else {
                        pump.dispatchApp(AppType, app, app_ctx, req_ev, scratch_slice) catch {};
                    }
                    handled += 1;
                    // pollEvent can resume paused H2 reads before the next poll.
                    if (streaming and handled == cfg.max_requests and uploads.active != 0) {
                        uploads.observeDrain(io, null);
                        pump.beginUploadDrain();
                    }
                },
                else => {},
            }
        }
        if (!streaming and cutoff.* == null and pump.isListenerInvalid()) {
            listener_invalid_draining = true;
            pump.beginDrain();
            cutoff.* = now_ns +| grace_ns;
        }
    }
}

fn ListenContext(comptime mixed: bool) type {
    return struct {
        calls: usize = 0,
        stop: ?*ListenTestApp(mixed) = null,
        signal: bool = false,
        finish: ?*core_io.os_driver.TcpStream = null,
    };
}

fn ListenTestApp(comptime mixed: bool) type {
    const Handler = struct {
        fn handle(ctx: *const http_server.RequestContext) http_server.Response {
            const state: *ListenContext(mixed) = @ptrCast(@alignCast(ctx.app_ctx.?));
            state.calls += 1;
            if (state.calls == 1) {
                if (state.signal) triggerSignalDrain();
                if (state.stop) |app| app.beginDrain();
                if (state.finish) |client| client.writeAll(std.testing.io, "\r\n") catch return .{ .status = 500 };
            }
            if (ctx.parsed.method == .POST and !std.mem.eql(u8, ctx.body, "ab")) return .{ .status = 400 };
            return .{ .status = 200 };
        }
    };
    const routes = [_]http_server.RouteDef{
        .{ .method = .GET, .path = "/", .handler = Handler.handle },
        .{ .method = .POST, .path = "/", .handler = Handler.handle },
        http_server.streamRoute(.{ .method = .PUT, .path = "/", .max_body_bytes = 1, .open = struct {
            fn open(_: *const http_server.RequestContext) http_server.upload.OpenResult {
                unreachable;
            }
        }.open }),
    };
    return http_server.Server(.{ .max_active_uploads = 1, .routes = routes[0..if (mixed) 3 else 2] });
}

test "listener drain completes retained buffered requests without admitting retained uploads" {
    const t = std.testing;
    inline for (.{ true, false }) |mixed| {
        const App = ListenTestApp(mixed);
        try t.expectEqual(mixed, streamsUploads(App));
        const Stop = enum { app, handler, signal, signal_disabled, handler_expired, handler_limit, prior_poll, invalid_handle, failed_accept, expired };
        for ([_]Stop{ .app, .handler, .signal, .signal_disabled, .handler_expired, .handler_limit, .prior_poll, .invalid_handle, .failed_accept, .expired }) |stop| {
            if (stop == .failed_accept and builtin.os.tag == .windows) continue;
            const signal = stop == .signal or stop == .signal_disabled;
            const direct = stop == .handler or stop == .handler_expired or stop == .handler_limit;
            const handler = signal or direct;
            if (!mixed and (stop == .expired or handler)) continue;
            const invalidated = stop != .app and !handler;
            const expired = stop == .expired or stop == .handler_expired;
            const Request = struct { before: []const u8, after: []const u8 = "\r\n", buffered: bool = false, later: bool = false };
            const get = "GET / HTTP/1.1\r\nHost: x\r\n";
            for ([_]Request{
                .{ .before = get, .buffered = true },
                .{ .before = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\na", .after = "b", .buffered = true },
                .{ .before = "PUT / HTTP/1.1\r\nHost: x\r\n" },
                .{ .before = "PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n" },
                .{ .before = "PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n" },
                .{ .before = "PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n", .after = "\r\nx" },
                .{ .before = "", .after = get ++ "\r\n" },
                .{ .before = get ++ "\r\n", .after = "" },
                .{ .before = get, .after = "X: y\r\n", .buffered = true, .later = true },
                .{ .before = "", .after = get, .later = true },
            }) |req| {
                if (req.later and stop != .handler and stop != .signal) continue;
                // With signals disabled the fresh GET must still run, then max_requests stops the pump.
                if (stop == .signal_disabled and req.before.len != 0) continue;
                if (!mixed and !req.buffered) continue;
                if (handler and req.after.len == 0) continue;
                if (!handler and (req.before.len == 0 or req.after.len == 0) and stop != .invalid_handle and stop != .failed_accept) continue;
                var app: App = .{};
                var state = ListenContext(mixed){ .stop = if (direct) &app else null, .signal = signal };
                var listener = try core_io.os_driver.TcpListener.bind(t.io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
                defer listener.close(t.io);
                var pump = try PumpServer(2).Http.init(t.io, .{});
                defer pump.deinit();
                var client = try core_io.os_driver.TcpStream.connect(t.io, listener.bound_addr);
                defer client.close(t.io);
                const ns: i64 = @intCast(std.Io.Clock.awake.now(t.io).nanoseconds);

                pump.stepPoll(t.io, &listener, 1000, ns);
                try t.expect(pump.pollEvent().? == .connected);
                if (req.before.len != 0) {
                    try client.writeAll(t.io, req.before);
                    pump.stepPoll(t.io, &listener, 1000, ns);
                    try t.expectEqual(req.before.len, pump.slots[0].req_len);
                    try t.expectEqual(req.after.len == 0, pump.slots[0].hasPendingH1Request());
                }
                if (req.later) state.finish = &client;
                var first: ?core_io.os_driver.TcpStream = null;
                defer if (first) |*stream| stream.close(t.io);
                if (handler) {
                    first = try core_io.os_driver.TcpStream.connect(t.io, listener.bound_addr);
                    pump.stepPoll(t.io, &listener, 1000, ns);
                    try t.expect(pump.pollEvent().? == .connected);
                    try first.?.writeAll(t.io, get ++ "\r\n");
                    pump.stepPoll(t.io, &listener, 1000, ns);
                    try t.expect(pump.slots[1].hasPendingH1Request());
                }
                var invalid = listener;
                invalid.server.socket.handle = core_io.poller.invalid_socket;
                if (builtin.os.tag != .windows and stop == .failed_accept) invalid.server.socket.handle = std.math.maxInt(i32);
                if (stop == .prior_poll) {
                    pump.stepPoll(t.io, &invalid, 0, ns);
                    try t.expect(pump.isListenerInvalid());
                    pump.beginDrain();
                } else if (stop == .app) app.beginDrain();
                if (req.after.len != 0) try client.writeAll(t.io, req.after);
                // This fixture calls servePump directly, bypassing signal registration.
                const saved_signal = if (signal) global_serve_signal_draining.swap(false, .acq_rel) else false;
                defer if (signal) global_serve_signal_draining.store(saved_signal, .release);
                const result = servePump(&pump, t.io, App, &app, &state, if (invalidated) &invalid else &listener, .{
                    .handle_signals = stop == .signal,
                    .drain_grace_ms = if (expired) 0 else 1000,
                    .max_requests = if (stop == .handler_limit) 1 else if (stop == .signal_disabled) 2 else 0,
                });
                if (invalidated) try t.expectError(error.AcceptFailed, result) else try result;
                if (signal) try t.expectEqual(stop == .signal, app.draining.load(.acquire));
                const initial: usize = @intFromBool(handler);
                if (expired) {
                    try t.expectEqual(initial, state.calls);
                    continue;
                }
                try t.expectEqual(0, pump.activeCount());
                const dispatched = stop == .signal_disabled or (req.buffered and stop != .handler_limit);
                const status = if (dispatched) "HTTP/1.1 200" else "HTTP/1.1 503";
                if (first) |*stream| try expectListenStatus(stream, "HTTP/1.1 200");
                try expectListenStatus(&client, status);
                try t.expectEqual(initial + @intFromBool(dispatched), state.calls);
            }
        }
    }
}

fn expectListenStatus(client: *core_io.os_driver.TcpStream, status: *const [12]u8) !void {
    var reply: [status.len]u8 = undefined;
    var off: usize = 0;
    while (off < reply.len) {
        const n = try client.read(std.testing.io, reply[off..]);
        try std.testing.expect(n > 0);
        off += n;
    }
    try std.testing.expectEqualStrings(status, &reply);
}

test "mixed listener rejects queued work on invalidation and enforces max_requests" {
    const t = std.testing;
    const App = ListenTestApp(true);
    var listener = try core_io.os_driver.TcpListener.bind(t.io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(t.io);
    var invalid = listener;
    invalid.server.socket.handle = core_io.poller.invalid_socket;
    const Case = enum { healthy, invalid, expired, draining, retained };
    for ([_]Case{ .healthy, .invalid, .expired, .draining, .retained }) |case| {
        var state: ListenContext(true) = .{};
        var app: App = .{};
        if (case == .draining or case == .retained) app.beginDrain();
        var pump = try PumpServer(2).Http.init(t.io, .{});
        defer pump.deinit();
        const ns: i64 = @intCast(std.Io.Clock.awake.now(t.io).nanoseconds);
        for (0..2) |_| {
            const cid = try pump.openConn(ns);
            _ = try pump.feedRaw(cid, "GET / HTTP/1.1\r\nHost: x\r\n\r\n", ns);
        }
        const result = servePump(&pump, t.io, App, &app, &state, if (case == .healthy) &listener else &invalid, .{
            .handle_signals = false,
            .max_requests = 1,
            .drain_grace_ms = if (case == .invalid or case == .retained) 100 else 0,
        });
        try t.expectEqual(@as(usize, @intFromBool(case == .healthy or case == .retained)), state.calls);
        switch (case) {
            .healthy, .draining, .retained => try result,
            .invalid, .expired => try t.expectError(error.AcceptFailed, result),
        }
    }
}

test "listener drain observes shutdown inside upload callbacks and respects completed sinks" {
    const t = std.testing;
    const upload = http_server.upload;
    const Stop = enum { signal, reserve, return_grant, finish_wait, finish_done };
    const Sink = struct {
        const App = http_server.Server(.{
            .max_active_uploads = 1,
            .routes = &.{http_server.streamRoute(.{ .method = .PUT, .path = "/", .max_body_bytes = 1, .open = open })},
        });

        app: *App,
        stop: Stop,
        calls: std.Io.Writer,
        buf: [1]u8 = undefined,

        fn open(ctx: *const http_server.RequestContext) upload.OpenResult {
            const self = ctx.appState(@This()).?;
            self.calls.writeAll("open") catch {};
            if (self.stop == .signal) triggerSignalDrain();
            return .{ .accept = .{
                .context = self,
                .reserve = reserve,
                .return_grant = giveBack,
                .finish = finish,
                .poll_finish = pollFinish,
                .abort = abort,
            } };
        }

        fn reserve(ctx: *anyopaque, _: usize) upload.Reservation {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.calls.writeAll(" reserve") catch {};
            if (self.stop == .reserve) self.app.beginDrain();
            return .{ .granted = &self.buf };
        }

        fn giveBack(ctx: *anyopaque, n: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.calls.print(" return({d})", .{n}) catch {};
            if (self.stop == .return_grant) self.app.beginDrain();
        }

        fn finish(ctx: *anyopaque) upload.Completion {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.calls.writeAll(" finish") catch {};
            if (self.stop == .finish_wait or self.stop == .finish_done) self.app.beginDrain();
            if (self.stop == .finish_wait) return .{ .wait = .{ .until_ns = 0 } };
            return .{ .done = .{ .status = 201 } };
        }

        fn pollFinish(ctx: *anyopaque) upload.Completion {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.calls.writeAll(" poll_finish") catch {};
            return .{ .done = .{ .status = 201 } };
        }

        fn abort(ctx: *anyopaque, reason: upload.AbortReason) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.calls.print(" abort({s})", .{@tagName(reason)}) catch {};
        }
    };
    var listener = try core_io.os_driver.TcpListener.bind(t.io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(t.io);
    const Case = struct { stop: Stop, signals: bool = false, grace_ms: u32 = 0, calls: []const u8 };
    for ([_]Case{
        .{ .stop = .signal, .signals = true, .calls = "open abort(draining)" },
        .{ .stop = .signal, .calls = "open finish" },
        .{ .stop = .reserve, .calls = "open reserve return(0) abort(draining)" },
        .{ .stop = .return_grant, .calls = "open reserve return(1) abort(draining)" },
        .{ .stop = .reserve, .grace_ms = 100, .calls = "open reserve return(1) finish" },
        .{ .stop = .finish_wait, .calls = "open finish abort(draining)" },
        .{ .stop = .finish_wait, .grace_ms = 100, .calls = "open finish poll_finish" },
        .{ .stop = .finish_done, .calls = "open finish" },
    }) |case| {
        const saved_signal = global_serve_signal_draining.swap(false, .acq_rel);
        defer global_serve_signal_draining.store(saved_signal, .release);
        var app: Sink.App = .{};
        var log: [128]u8 = undefined;
        var sink = Sink{ .app = &app, .stop = case.stop, .calls = .fixed(&log) };
        var pump = try PumpServer(1).Http.init(t.io, .{});
        defer pump.deinit();
        pump.setApplicationBodyPolicy(Sink.App.wantsStream);
        const ns: i64 = @intCast(std.Io.Clock.awake.now(t.io).nanoseconds);
        const conn = try pump.openConn(ns);
        const head = "PUT / HTTP/1.1\r\nHost: x\r\n";
        const body = case.stop == .reserve or case.stop == .return_grant;
        const request: []const u8 = if (body) head ++ "Content-Length: 1\r\n\r\nx" else head ++ "\r\n";
        try t.expectEqual(request.len, try pump.feedRaw(conn, request, ns));
        try t.expect(pump.slots[0].hasPendingH1Request());

        try servePump(&pump, t.io, Sink.App, &app, &sink, &listener, .{
            .handle_signals = case.signals,
            .drain_grace_ms = case.grace_ms,
            // Bound both signal cases even if the signal is ignored. A limit
            // on a streamed body would start draining before reserve runs.
            .max_requests = if (case.stop == .signal) 1 else 0,
        });
        try t.expectEqualStrings(case.calls, sink.calls.buffered());
        try t.expectEqual(case.stop != .signal or case.signals, app.draining.load(.acquire));
    }
}

test "upload capacity fits the transport and poller" {
    const unlimited = std.math.maxInt(usize);
    try std.testing.expectEqual(3, uploadCapacity(PumpServer(3).Http, unlimited));
    try std.testing.expectEqual(2, uploadCapacity(PumpServer(3).Tls, 2));
    try std.testing.expectEqual(if (build_options.enable_h2) 24 else 3, uploadCapacity(PumpServer(3).Tls, unlimited));
    try std.testing.expectEqual(if (build_options.enable_h2) 2047 else 1024, uploadCapacity(PumpServer(1024).Tls, unlimited));
}

test "oversized upload limit starts and drains a one-connection listener" {
    const App = http_server.Server(.{
        .max_active_uploads = std.math.maxInt(usize),
        .routes = &.{http_server.streamRoute(.{
            .method = .PUT,
            .path = "/",
            .max_body_bytes = 1,
            .open = struct {
                fn open(_: *const http_server.RequestContext) http_server.upload.OpenResult {
                    unreachable;
                }
            }.open,
        })},
    });
    var app: App = .{};
    app.beginDrain();
    var listener: core_io.os_driver.TcpListener = undefined;
    try PumpServer(1).serveHttpListener(std.testing.io, App, &app, null, &listener, .{ .handle_signals = false });
}

test "max_requests cutoff bounds a blocked upload by the drain grace without a total read timeout" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;
    const upload = http_server.upload;
    const Blocked = struct {
        reason: ?upload.AbortReason = null,
        fn open(ctx: *const http_server.RequestContext) upload.OpenResult {
            return .{ .accept = .{ .context = ctx.app_ctx.?, .reserve = reserve, .return_grant = unused, .finish = finish, .abort = abort } };
        }
        fn reserve(_: *anyopaque, _: usize) upload.Reservation {
            return .{ .wait = .{ .until_ns = std.math.maxInt(i64) } };
        }
        fn unused(_: *anyopaque, _: usize) void {
            unreachable;
        }
        fn finish(_: *anyopaque) upload.Completion {
            unreachable;
        }
        fn abort(ctx: *anyopaque, reason: upload.AbortReason) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.reason = reason;
        }
    };
    const App = http_server.Server(.{
        .max_active_uploads = 1,
        .routes = &.{http_server.streamRoute(.{ .method = .PUT, .path = "/", .max_body_bytes = 8, .open = Blocked.open })},
    });
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);
    var app: App = .{};
    var sink: Blocked = .{};
    var stopped = std.atomic.Value(bool).init(false);
    const Args = struct { app: *App, sink: *Blocked, listener: *core_io.os_driver.TcpListener, stopped: *std.atomic.Value(bool) };
    const thread = try std.Thread.spawn(.{}, struct {
        fn run(args: Args) void {
            PumpServer(1).serveHttpListener(std.testing.io, App, args.app, args.sink, args.listener, .{
                .max_requests = 1,
                .total_read_timeout_ms = 0,
                .drain_grace_ms = 100,
                .handle_signals = false,
            }) catch {};
            args.stopped.store(true, .release);
        }
    }.run, .{Args{ .app = &app, .sink = &sink, .listener = &listener, .stopped = &stopped }});
    var client = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    defer client.close(io);
    const start = std.Io.Clock.awake.now(io).nanoseconds;
    try client.writeAll(io, "PUT / HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\n\r\nab");
    // Bound a regression with an explicit drain so the listener always exits.
    var waited: u32 = 0;
    while (!stopped.load(.acquire) and waited < 5_000) : (waited += 10) {
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    const bounded = stopped.load(.acquire);
    if (!bounded) app.beginDrain();
    thread.join();
    try std.testing.expect(bounded);
    try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds - start >= 100 * std.time.ns_per_ms);
    try std.testing.expectEqual(@as(?upload.AbortReason, .draining), sink.reason);
}

test "HTTP/2 drain after max_requests reads WINDOW_UPDATE to deliver a finished upload receipt" {
    try checkDrainingReceipt(false);
}

test "HTTP/2 drain after max_requests preserves a rejected upload receipt across late END_STREAM" {
    try checkDrainingReceipt(true);
}

fn checkDrainingReceipt(reject: bool) !void {
    if (builtin.os.tag == .windows or !build_options.enable_h2) return error.SkipZigTest;
    const io = std.testing.io;
    const upload = http_server.upload;
    const Receipt = struct {
        reject: bool,
        buf: [8]u8 = undefined,
        used: usize = 0,
        opens: usize = 0,
        gets: usize = 0,
        reason: ?upload.AbortReason = null,
        fn get(ctx: *const http_server.RequestContext) http_server.Response {
            const self: *@This() = @ptrCast(@alignCast(ctx.app_ctx.?));
            self.gets += 1;
            return .{ .status = 200 };
        }
        fn open(ctx: *const http_server.RequestContext) upload.OpenResult {
            const self: *@This() = @ptrCast(@alignCast(ctx.app_ctx.?));
            self.opens += 1;
            if (self.reject) return .{ .reject = .{ .status = 409, .body = .{ .slice = "receipt" } } };
            return .{ .accept = .{ .context = ctx.app_ctx.?, .reserve = reserve, .return_grant = keep, .finish = finish, .abort = abort } };
        }
        fn reserve(ctx: *anyopaque, max: usize) upload.Reservation {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return .{ .granted = self.buf[self.used..][0..@min(max, self.buf.len - self.used)] };
        }
        fn keep(ctx: *anyopaque, n: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.used += n;
        }
        fn finish(_: *anyopaque) upload.Completion {
            return .{ .done = .{ .status = 201, .body = .{ .slice = "receipt" } } };
        }
        fn abort(ctx: *anyopaque, reason: upload.AbortReason) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.reason = reason;
        }
    };
    const App = http_server.Server(.{
        .max_active_uploads = 1,
        .routes = &.{
            .{ .method = .GET, .path = "/", .handler = Receipt.get },
            http_server.streamRoute(.{ .method = .POST, .path = "/", .max_body_bytes = 8, .open = Receipt.open }),
        },
    });
    const Pump = http_server.StreamPump(@import("stream_pump_test.zig").H2PlainFilter, 1, 2);
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);
    var app: App = .{};
    var sink: Receipt = .{ .reject = reject };
    var server_result: anyerror!void = undefined;
    const Args = struct {
        app: *App,
        sink: *Receipt,
        listener: *core_io.os_driver.TcpListener,
        result: *anyerror!void,

        fn run(args: @This()) void {
            args.result.* = runPump(Pump, std.testing.io, App, args.app, args.sink, args.listener, .{
                .max_requests = 1,
                .drain_grace_ms = 2_000,
                .handle_signals = false,
            }, http_server.PassThroughFilter.Config{ .enable_h2 = true });
        }
    };
    const thread = try std.Thread.spawn(.{}, Args.run, .{Args{
        .app = &app,
        .sink = &sink,
        .listener = &listener,
        .result = &server_result,
    }});
    const client_result = readDrainingReceipt(io, listener.bound_addr, reject);
    client_result catch app.beginDrain();
    thread.join();
    try server_result;
    try client_result;
    try std.testing.expectEqual(1, sink.opens);
    try std.testing.expectEqualStrings(if (reject) "" else "x", sink.buf[0..sink.used]);
    try std.testing.expect(sink.reason == null and sink.gets == 0);
}

fn readDrainingReceipt(io: std.Io, addr: core_io.Address, reject: bool) !void {
    const deadline = std.Io.Clock.awake.now(io).nanoseconds + 5 * std.time.ns_per_s;
    var client = try core_io.os_driver.TcpStream.connectBounded(io, addr, deadline, null);
    defer client.close(io);
    // Zero initial stream window, then POST / on stream 1 with a one-byte body.
    const post = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" ++
        "\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00" ++
        "\x00\x00\x06\x01\x04\x00\x00\x00\x01\x83\x87\x84\x01\x01x";
    const data = [_]u8{ 0, 0, 1, 0, @intFromBool(!reject), 0, 0, 0, 1, 'x' };
    try client.writeAll(io, &(post.* ++ data));
    var wire: [4096]u8 = undefined;
    var len: usize = 0;
    var off: usize = 0;
    var headers = false;
    var body: [16]u8 = undefined;
    var body_len: usize = 0;
    var ended = false;
    var refused = false;
    while (!ended) {
        while (len - off >= 9 and len - off >= 9 + std.mem.readInt(u24, wire[off..][0..3], .big)) {
            const frame_len = std.mem.readInt(u24, wire[off..][0..3], .big);
            const kind = wire[off + 3];
            const flags = wire[off + 4];
            const payload = wire[off + 9 ..][0..frame_len];
            const stream_id = std.mem.readInt(u32, wire[off + 5 ..][0..4], .big) & 0x7fff_ffff;
            off += 9 + frame_len;
            if (stream_id == 3 and kind == 0x3) {
                // Only release stream 1 credit after stream 3 is refused.
                try std.testing.expect(headers and !refused);
                try std.testing.expectEqualSlices(u8, "\x00\x00\x00\x07", payload);
                refused = true;
                const end = "\x00\x00\x00\x00\x01\x00\x00\x00\x01";
                const credit = "\x00\x00\x04\x08\x00\x00\x00\x00\x01\x00\x00\x00\x40";
                try client.writeAll(io, if (reject) end ++ credit else credit);
            }
            if (stream_id != 1) continue;
            if (kind == 0x1) {
                try std.testing.expect(!headers and flags & 0x1 == 0);
                // First HPACK field: literal :status (name index 8), plain or Huffman encoded.
                try std.testing.expect(payload.len > 0 and (payload[0] == 0x48 or payload[0] == 0x08));
                const plain = if (reject) "\x03" ++ "409" else "\x03" ++ "201";
                const huffman: []const u8 = if (reject) "\x83\x68\x0f\xff" else "\x82\x10\x03";
                try std.testing.expect(std.mem.startsWith(u8, payload[1..], plain) or std.mem.startsWith(u8, payload[1..], huffman));
                headers = true;
                // GET / on stream 3 with END_HEADERS and END_STREAM.
                try client.writeAll(io, "\x00\x00\x06\x01\x05\x00\x00\x00\x03\x82\x87\x84\x01\x01x");
            } else if (kind == 0x0) {
                try std.testing.expect(refused and !ended and payload.len <= body.len - body_len);
                @memcpy(body[body_len..][0..payload.len], payload);
                body_len += payload.len;
                if (flags & 0x1 != 0) ended = true;
            } else if (kind == 0x3) {
                // A rejected upload may only be reset with NO_ERROR after the complete response.
                try std.testing.expect(reject and ended);
                try std.testing.expectEqualSlices(u8, "\x00\x00\x00\x00", payload);
            }
        }
        if (ended) break;
        std.mem.copyForwards(u8, wire[0 .. len - off], wire[off..len]);
        len -= off;
        off = 0;
        try std.testing.expect(len < wire.len);
        try client.waitReady(io, true, false, deadline, null);
        const n = try client.read(io, wire[len..]);
        if (n == 0) break;
        len += n;
    }
    try std.testing.expect(headers);
    try std.testing.expect(refused);
    try std.testing.expectEqualStrings("receipt", body[0..body_len]);
    try std.testing.expect(ended);
}

test "PumpServer selects exact connection and event capacities for both transports" {
    inline for (.{ 1, 3, 32, 1024 }) |capacity| {
        const Sized = PumpServer(capacity);
        try std.testing.expect(Sized.Http == http_server.HttpPump(capacity, 2 * capacity));
        try std.testing.expect(Sized.Tls == http_server.TlsPump(capacity, 2 * capacity));
    }
}

test {
    _ = @import("upload_driver_test.zig");
    _ = serve_wire;
    _ = serve_tls;
    _ = @import("serve_test.zig");
    _ = @import("keep_alive_test.zig");
    _ = @import("serve_tls_test.zig");
}

test "resolvePumpRequestTimeoutNs defaults null to 30s and preserves explicit 0 as disabled" {
    try std.testing.expectEqual(@as(i64, 30_000_000_000), resolvePumpRequestTimeoutNs(null));
    try std.testing.expectEqual(@as(i64, 0), resolvePumpRequestTimeoutNs(0));
    try std.testing.expectEqual(@as(i64, 55_000_000), resolvePumpRequestTimeoutNs(55));
}

test "serveHttp1Listener and serveTlsListener exit cleanly on shutdown when readiness disappears before accept" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;

    const TestApp = http_server.Server(.{
        .routes = &.{
            .{
                .method = .GET,
                .path = "/noop",
                .handler = struct {
                    fn handle(_: *const http_server.RequestContext) http_server.Response {
                        return .{ .status = 200, .body = .{ .slice = "ok" } };
                    }
                }.handle,
            },
        },
    });

    // 1. Test serveHttp1Listener when waitListenerReadable reports readiness but no pending
    // connection remains when acceptIfReady() runs (WouldBlock), followed by signal drain.
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);
        var app: TestApp = .{};
        test_spurious_poll_wakeups.store(2, .release);

        const Args = struct {
            io: std.Io,
            app: *TestApp,
            listener: *core_io.os_driver.TcpListener,
        };
        const srv_thread = try std.Thread.spawn(.{}, struct {
            fn run(args: Args) void {
                serveHttp1Listener(args.io, TestApp, args.app, null, args.listener, .{
                    .max_requests = 0,
                    .handle_signals = true,
                }) catch {};
            }
        }.run, .{Args{ .io = io, .app = &app, .listener = &listener }});

        var spins: u32 = 0;
        while ((activeSignalListenerCount() == 0 or test_spurious_poll_wakeups.load(.acquire) > 0) and spins < 5_000_000) : (spins += 1) {
            std.atomic.spinLoopHint();
        }
        triggerSignalDrain();
        app.beginDrain();
        srv_thread.join();
        try std.testing.expectEqual(@as(u32, 0), test_spurious_poll_wakeups.load(.acquire));
        try std.testing.expect(app.draining.load(.acquire));
    }

    // 2. Test serveTlsListener under the exact same disappeared-readiness + signal-drain sequence.
    if (build_options.enable_tls) {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);
        var app: TestApp = .{};
        test_spurious_poll_wakeups.store(2, .release);

        const Args = struct {
            io: std.Io,
            app: *TestApp,
            listener: *core_io.os_driver.TcpListener,
        };
        const srv_thread = try std.Thread.spawn(.{}, struct {
            fn run(args: Args) void {
                serveTlsListener(args.io, TestApp, args.app, null, args.listener, .{
                    .serve = .{
                        .max_requests = 0,
                        .handle_signals = true,
                    },
                }) catch {};
            }
        }.run, .{Args{ .io = io, .app = &app, .listener = &listener }});

        var spins: u32 = 0;
        while ((activeSignalListenerCount() == 0 or test_spurious_poll_wakeups.load(.acquire) > 0) and spins < 5_000_000) : (spins += 1) {
            std.atomic.spinLoopHint();
        }
        triggerSignalDrain();
        app.beginDrain();
        srv_thread.join();
        try std.testing.expectEqual(@as(u32, 0), test_spurious_poll_wakeups.load(.acquire));
        try std.testing.expect(app.draining.load(.acquire));
    }
}

test "HTTP/2 reset during pollEvent lets upload abort stop the sibling before dispatch" {
    if (comptime !build_options.enable_h2) return error.SkipZigTest;
    const t = std.testing;
    const upload = http_server.upload;
    const Pump = http_server.StreamPump(@import("stream_pump_test.zig").H2PlainFilter, 1, 2);
    const Stop = enum { app, signal, signal_disabled };
    const Call = enum { open, finish, abort, get };
    const State = struct {
        const App = http_server.Server(.{
            .max_active_uploads = 1,
            .routes = &.{
                http_server.streamRoute(.{ .method = .POST, .path = "/", .max_body_bytes = 1, .open = open }),
                .{ .method = .GET, .path = "/", .handler = get },
            },
        });

        app: *App,
        stop: Stop,
        calls: [6]Call = undefined,
        count: usize = 0,
        reason: ?upload.AbortReason = null,

        fn record(ctx: *anyopaque, call: Call) *@This() {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.calls[self.count] = call;
            self.count += 1;
            return self;
        }
        fn get(ctx: *const http_server.RequestContext) http_server.Response {
            _ = record(ctx.app_ctx.?, .get);
            return .{ .status = 200 };
        }
        fn open(ctx: *const http_server.RequestContext) upload.OpenResult {
            const self = record(ctx.app_ctx.?, .open);
            if (self.count != 1) return .{ .reject = .{ .status = 409 } };
            return .{ .accept = .{ .context = self, .reserve = reserve, .return_grant = unused, .finish = finish, .poll_finish = pollFinish, .abort = abort } };
        }
        fn reserve(_: *anyopaque, _: usize) upload.Reservation {
            unreachable;
        }
        fn unused(_: *anyopaque, _: usize) void {
            unreachable;
        }
        fn finish(ctx: *anyopaque) upload.Completion {
            _ = record(ctx, .finish);
            return .{ .wait = .{ .until_ns = std.math.maxInt(i64) } };
        }
        fn pollFinish(_: *anyopaque) upload.Completion {
            unreachable;
        }
        fn abort(ctx: *anyopaque, reason: upload.AbortReason) void {
            const self = record(ctx, .abort);
            self.reason = reason;
            if (self.stop == .app) self.app.beginDrain() else triggerSignalDrain();
        }
    };

    const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    const head = "\x00\x00\x06\x01\x05\x00\x00\x00";
    const post = "\x83\x87\x84\x01\x01x";
    const get_fields = "\x82\x87\x84\x01\x01x";
    const reset = "\x00\x00\x04\x03\x00\x00\x00\x00\x01\x00\x00\x00\x08";
    var listener = try core_io.os_driver.TcpListener.bind(t.io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(t.io);
    for ([_]Stop{ .signal_disabled, .signal, .app }) |stop| {
        for ([_]bool{ true, false }) |stream| {
            const saved = global_serve_signal_draining.swap(false, .acq_rel);
            defer global_serve_signal_draining.store(saved, .release);
            var app: State.App = .{};
            var state = State{ .app = &app, .stop = stop };
            const pump = try t.allocator.create(Pump);
            defer t.allocator.destroy(pump);
            try pump.initInPlace(t.io, .{ .enable_h2 = true });
            defer pump.deinit();
            pump.setApplicationBodyPolicy(State.App.wantsStream);
            const ns: i64 = @intCast(std.Io.Clock.awake.now(t.io).nanoseconds);
            const conn = try pump.openConn(ns);
            try t.expect(pump.pollEvent().? == .connected);
            const first = preface ++ head ++ "\x01" ++ post;
            try t.expectEqual(first.len, try pump.feedRaw(conn, first, ns));

            // Popping stream 1 promotes staged stream 5, keeping the ring full
            // through finish. Only popping stream 3 can resume the reset read.
            const siblings = if (stream)
                head ++ "\x03" ++ post ++ head ++ "\x05" ++ get_fields
            else
                head ++ "\x03" ++ get_fields ++ head ++ "\x05" ++ post;
            try t.expectEqual(siblings.len, try pump.feedRaw(conn, siblings, ns));
            try t.expectEqual(reset.len, try pump.feedRaw(conn, reset, ns));
            try t.expect(!pump.hasEventCapacity(1) and pump.slots[0].hasReadyH2Stream());

            try servePump(pump, t.io, State.App, &app, &state, &listener, .{
                .handle_signals = stop == .signal,
                .drain_grace_ms = if (stop == .app) 25 else 0,
                .max_requests = 2,
            });
            const expected = [_]Call{ .open, .finish, .abort, if (stream) .open else .get };
            try t.expectEqualSlices(Call, expected[0..if (stop == .signal_disabled) 4 else 3], state.calls[0..state.count]);
            try t.expectEqual(@as(?upload.AbortReason, .disconnected), state.reason);
            try t.expectEqual(stop != .signal_disabled, app.draining.load(.acquire));
        }
    }
}
