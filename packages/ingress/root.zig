//! ingress: Embeddable HTTPS, WebSocket/SSE, reverse proxy and independent
//! TLS-terminating TCP listeners.

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const core_io = @import("core_io");
const tls = @import("tls");
const pki = @import("pki");
const acme = @import("acme");
const client = @import("client");
const webrtc = @import("webrtc");
const http_wire = @import("http_wire");
const http_middleware = @import("http_middleware");
const http_server = @import("http_server");
const telemetry = @import("telemetry");

const state = @import("server_state.zig");
pub const admin_handlers = @import("admin_handlers.zig");
pub const admin_listener = @import("admin_listener.zig");
pub const admin_policy = @import("admin_policy.zig");
pub const dispatch = @import("dispatch.zig");
pub const endpoints = @import("endpoints.zig");
pub const http_companion = @import("http_companion.zig");
const issuance = @import("issuance.zig");
pub const lifecycle = @import("lifecycle.zig");
pub const acme_tls = @import("acme_tls.zig");
pub const proxy_relay = @import("proxy_relay.zig");
pub const origin_queue = @import("origin_queue.zig");
pub const request_metrics = @import("request_metrics.zig");
pub const route_control = @import("route_control.zig");
pub const sni_control = @import("sni_control.zig");
pub const tls_stream = @import("tls_stream.zig");

pub const otlp_resolve_subcommand = state.otlp_resolve_subcommand;
pub const workers_max = state.workers_max;
pub const cors_origin_bytes_max = endpoints.cors_origin_bytes_max;
pub const checkConfiguredCorsOrigin = endpoints.checkConfiguredCorsOrigin;
pub const offlineRoutesDiff = route_control.offlineDiff;
pub const parseUnknownSniPolicy = sni_control.parseUnknownSniPolicy;
pub const TlsMinVersion = http_server.tls_filter.TlsMinVersion;
pub const validateUnknownSniStartup = sni_control.validateUnknownSniStartup;

/// Parses the `--tls-min-version` operand: exactly `1.2` or `1.3`.
pub fn parseTlsMinVersion(value: []const u8) error{InvalidTlsMinVersion}!TlsMinVersion {
    if (std.mem.eql(u8, value, "1.2")) return .tls1_2;
    if (std.mem.eql(u8, value, "1.3")) return .tls1_3;
    return error.InvalidTlsMinVersion;
}

pub fn formatTlsMinVersion(version: TlsMinVersion) []const u8 {
    return switch (version) {
        .tls1_2 => "1.2",
        .tls1_3 => "1.3",
    };
}

pub fn validateAdminTokenConflict(admin_token: ?[]const u8, admin_token_path: ?[]const u8) error{ConflictingAdminCredentials}!void {
    if (admin_token != null and admin_token_path != null) return error.ConflictingAdminCredentials;
}

/// Runtime configuration for the embeddable ingress server.
pub const Config = struct {
    port: u16 = 8443,
    /// Numeric address for a directly bound HTTPS listener. Defaults to IPv4 loopback.
    https_bind: ?[]const u8 = null,
    max_requests: u32 = 0,
    /// Keep the inherited public listener out of the poll set until admin activation.
    start_paused: bool = false,
    /// Opt-in synchronous lifecycle hook invoked on the dispatch owner thread
    /// during paused candidate startup without an admin listener. Requires
    /// `start_paused = true`, `routes_path != null`, a single inherited
    /// `"https"` listening socket, and no admin listener or admin credentials.
    /// Returning an error or leaving the server paused aborts startup before serving.
    startup_lifecycle: ?lifecycle.StartupHook = null,
    /// Opt in to graceful handover with a hard deadline measured from drain start.
    drain_timeout_ms: ?u32 = null,
    /// Worker count modeled by /admin/io/offload. The TCP listener runs one pump.
    workers: u32 = 1,
    h3_max: u32 = 0,
    stun_max: u32 = 0,
    stun_port: u16 = webrtc.default_media_port_base,
    rate_limit_burst: u32 = 0,
    proxy_v2: bool = false,
    cert_dir: ?[]const u8 = null,
    mtls_dir: ?[]const u8 = null,
    mtls_provisioned_dir: ?[]const u8 = null,
    static_dir: ?[]const u8 = null,
    /// Operator jail root directory for per-route `static_dir` targets in
    /// `route_control`. When null, `route_control` fails closed and refuses
    /// any route table containing a `static_dir` target.
    static_root: ?[]const u8 = null,
    /// Trusted Linux provider directory. Routes supply only opaque target IDs.
    admission_dir: ?[]const u8 = null,
    cors_origin: ?[]const u8 = null,
    origin_queue_prototype: bool = false,
    /// Retained for source compatibility. Setting this returns OriginQueueRequired.
    disable_origin_queue: bool = false,
    routes_path: ?[]const u8 = null,
    config_path: ?[]const u8 = null,
    cli_upstream: ?[]const u8 = null,
    acme_server: ?[]const u8 = null,
    acme_domain: []const u8 = "localhost",
    acme_ca_file: ?[]const u8 = null,
    /// Zero restores the same default for the TCP pump and proxy scheduler.
    io_timeout_ms: u32 = proxy_relay.default_io_timeout_ms,
    max_body_bytes: u32 = 12_288,
    admin_token: ?[]const u8 = null,
    admin_token_path: ?[]const u8 = null,
    /// Optional loopback-only TCP address (`127.0.0.1:port`, `localhost:port`,
    /// or `[::1]:port`) for an isolated HTTP/1.1 admin listener. When set,
    /// `/admin/*` returns 404 on the public TLS listener.
    admin_listen: ?[]const u8 = null,
    /// Optional POSIX Unix domain socket path (`chmod 0600`) for an isolated
    /// HTTP/1.1 admin listener. Mutually exclusive with `admin_listen`.
    admin_unix: ?[]const u8 = null,
    /// Optional atomic cell populated with the bound TCP port of `admin_listen`
    /// once listening (useful when `admin_listen` specifies port `0`).
    admin_bound_port: ?*std.atomic.Value(u16) = null,
    /// Optional plain-HTTP companion listen address (e.g. `0.0.0.0:80` or
    /// `127.0.0.1:8080`) that serves ACME HTTP-01 challenges
    /// (`/.well-known/acme-challenge/<token>`) and redirects all other paths
    /// to HTTPS (`308 Permanent Redirect`).
    http_listen: ?[]const u8 = null,
    /// Optional HTTPS target port emitted in companion `Location` redirects.
    /// Defaults to the bound HTTPS listener port (omitted when 443).
    http_redirect_port: ?u16 = null,
    /// Optional atomic cell populated with the bound TCP port of `http_listen`
    /// once listening (useful when `http_listen` specifies port `0`).
    http_bound_port: ?*std.atomic.Value(u16) = null,
    /// Optional caller-owned RFC 8555 HTTP-01 responder consulted by the
    /// companion plain-HTTP listener on `/.well-known/acme-challenge/<token>`.
    http01_responder: ?*acme.rfc8555.Http01Responder = null,
    otlp_endpoint: ?[]const u8 = null,
    otlp_timeout_ms: u32 = 2_000,
    unknown_sni: http_server.tls_filter.UnknownSniPolicy = .default_certificate,
    /// Lowest TCP TLS version accepted on the HTTPS listener, kept by every
    /// per-name, reloaded and client-auth context. `.tls1_2` adds only the
    /// curated ECDHE AEAD suites. HTTP/3 always requires TLS 1.3.
    tls_min_version: TlsMinVersion = .tls1_3,
    /// Default run only. Install process-wide SIGTERM/SIGINT handlers that invoke `beginDrain`.
    /// Embedders managing their own signal loop can set this to `false` and
    /// call `beginDrain()` directly.
    install_signal_handlers: bool = true,
    /// Default run only. Adopt systemd `LISTEN_FDS` / `LISTEN_FDNAMES` sockets when present in the environment.
    use_inherited_listen_fd: bool = true,
    /// Optional pre-parsed inherited listener set (`LISTEN_FDS` / `LISTEN_FDNAMES`).
    /// When non-null, `run()` adopts matching roles (`https`, `http`, `admin`, `quic`)
    /// from this set instead of reading process environment variables and closes any
    /// unadopted descriptors before entering the event loop. A rejected overlap
    /// or invalid descriptor set leaves the descriptors with the caller. Pass
    /// distinct, open POSIX descriptors and never race handoff with close.
    /// Once validated, the server owns all previously unadopted descriptors,
    /// including on subsequent startup errors.
    inherited_fds: ?core_io.listen_fds.ActivationSet = null,
    /// Resolver command invoked for named OTLP collector hosts. Leave empty
    /// for numeric IP collectors; named collectors require a valid command.
    otlp_resolver_command: []const []const u8 = &.{},
    /// Environment passed to the OTLP DNS resolver helper subprocess.
    resolver_environ: std.process.Environ = .empty,
    /// Optional atomic cell populated with the bound TCP port once listening
    /// (useful when `port == 0` for ephemeral port allocation).
    bound_port: ?*std.atomic.Value(u16) = null,
    /// Optional per-run stop flag checked alongside `beginDrain()`; setting
    /// this before `run()` finishes startup still drains cleanly.
    stop_requested: ?*const std.atomic.Value(bool) = null,
};

var default_pump: state.ServerPump = undefined;

/// Only startup borrows the entire set. Workers and callbacks get the specific
/// resources they need, and must finish before the lifecycle guard is released.
const RunStorage = struct {
    pump: *state.ServerPump = &default_pump,
    control: *state.Control = &state.default_control,
    traffic: *state.Traffic = &state.default_traffic,
    routing: *state.Routing = &state.default_routing,
    responses: *state.Responses = &state.default_responses,
    admin: ?*admin_listener.Storage = null,
    companion: ?*http_companion.Storage = null,
};
var inherited_listen_fd_consumed: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);

/// Signals the default ingress server to stop accepting new connections and
/// drain in-flight requests. The listening socket remains owned and closed
/// exclusively by the `run()` loop thread.
pub fn beginDrain() void {
    state.default_control.lifecycle.requestDrain();
}

fn handleShutdownSignal(_: std.posix.SIG) callconv(.c) void {
    beginDrain();
}

const SavedShutdownSignals = struct {
    const supported = builtin.os.tag != .windows;
    installed: bool = false,
    prev_term: if (supported) std.posix.Sigaction else void = undefined,
    prev_int: if (supported) std.posix.Sigaction else void = undefined,

    fn install() SavedShutdownSignals {
        if (!supported) return .{};
        const act = std.posix.Sigaction{
            .handler = .{ .handler = handleShutdownSignal },
            .mask = std.posix.sigemptyset(),
            .flags = 0,
        };
        var saved = SavedShutdownSignals{ .installed = true };
        std.posix.sigaction(std.posix.SIG.TERM, &act, &saved.prev_term);
        std.posix.sigaction(std.posix.SIG.INT, &act, &saved.prev_int);
        return saved;
    }

    fn restore(self: *const SavedShutdownSignals) void {
        if (!supported or !self.installed) return;
        std.posix.sigaction(std.posix.SIG.TERM, &self.prev_term, null);
        std.posix.sigaction(std.posix.SIG.INT, &self.prev_int, null);
    }
};

fn detectInheritedListenFds() core_io.listen_fds.ActivationError!?core_io.listen_fds.ActivationSet {
    if (builtin.os.tag == .windows) return null;
    if (inherited_listen_fd_consumed.load(.acquire)) return null;
    const raw_fds = std.c.getenv("LISTEN_FDS") orelse return null;
    const raw_pid = std.c.getenv("LISTEN_PID");
    const raw_names = std.c.getenv("LISTEN_FDNAMES");
    const fds_slice = std.mem.span(raw_fds);
    const pid_slice: ?[]const u8 = if (raw_pid) |p| std.mem.span(p) else null;
    const names_slice: ?[]const u8 = if (raw_names) |n| std.mem.span(n) else null;
    const self_pid: i32 = @intCast(std.c.getpid());
    const set = (try core_io.listen_fds.parseEnvWithNames(@intCast(self_pid), pid_slice, fds_slice, names_slice)) orelse return null;
    if (set.count == 0) return null;
    if (inherited_listen_fd_consumed.swap(true, .acq_rel)) return null;
    return set;
}

/// Returns the value for the option just read, or null when the arguments end.
/// Values are otherwise returned as given, including ones that begin with '-';
/// identity and handover options must never be swallowed as another flag's value.
pub fn nextOperand(args: anytype) error{MissingOptionValue}!?[]const u8 {
    const operand = args.next() orelse return null;
    if (std.mem.eql(u8, operand, "--start-paused") or std.mem.eql(u8, operand, "--drain-timeout-ms") or
        std.mem.eql(u8, operand, "--https-bind")) return error.MissingOptionValue;
    for (state.identity_source_options) |source| {
        if (std.mem.eql(u8, operand, source)) return error.MissingOptionValue;
    }
    return operand;
}

/// Threaded I/O interrupts a canceled worker's blocking syscall with SIGIO,
/// and each worker inherits the signal mask of the thread that spawned it.
/// A SIGIO blocked by the parent process would leave an idle UDP receive
/// uncancelable, so shutdown would wait for a datagram that may never come.
/// Linux and macOS both cancel with SIGIO; other targets are left alone.
pub const CancelationSignalMask = struct {
    /// Only Linux and macOS change the mask; other targets keep theirs.
    pub const supported = switch (builtin.os.tag) {
        .linux, .macos => true,
        else => false,
    };

    /// The mask in place before `unblock`.
    previous: if (supported) std.posix.sigset_t else void,

    pub fn unblock() CancelationSignalMask {
        if (!supported) return .{ .previous = {} };
        var set = std.posix.sigemptyset();
        std.posix.sigaddset(&set, .IO);
        var previous: std.posix.sigset_t = undefined;
        std.posix.sigprocmask(std.posix.SIG.UNBLOCK, &set, &previous);
        return .{ .previous = previous };
    }

    /// Hands the inherited mask back once every worker that needed SIGIO is gone.
    pub fn restore(self: CancelationSignalMask) void {
        if (!supported) return;
        std.posix.sigprocmask(std.posix.SIG.SETMASK, &self.previous, null);
    }
};

/// Allocate at a stable address (normally on the heap) and call init once.
/// Each Server contains a full pump and fixed listener buffers. Never copy
/// a live Server or release its storage before run returns.
pub const Server = struct {
    pump: state.ServerPump,
    control: state.Control,
    traffic: state.Traffic,
    routing: state.Routing,
    responses: state.Responses,
    admin: admin_listener.Storage,
    companion: http_companion.Storage,

    /// Initialize in place. Run initializes the pump, routes and control
    /// state before first use. No allocation or matching deinit is needed.
    pub fn init(self: *Server) void {
        self.control = .{};
        self.traffic = .{};
        self.responses = .{};
        self.admin = .{};
        self.companion = .{};
    }

    /// Joins all workers and releases listeners before returning. Overlapping
    /// calls on this server return error.AlreadyRunning. Only the default run
    /// installs signal handlers or consumes LISTEN_FDS. Supply a distinct
    /// config.inherited_fds set explicitly to adopt sockets here.
    pub fn run(self: *Server, allocator: std.mem.Allocator, io: std.Io, config: Config) !void {
        var local = config;
        local.install_signal_handlers = false;
        local.use_inherited_listen_fd = false;
        return runOwned(allocator, io, local, .{
            .pump = &self.pump,
            .control = &self.control,
            .traffic = &self.traffic,
            .routing = &self.routing,
            .responses = &self.responses,
            .admin = &self.admin,
            .companion = &self.companion,
        });
    }

    /// May be called from another thread. Idle servers ignore drain
    /// requests. Use config.stop_requested to cancel before run starts.
    pub fn beginDrain(self: *Server) void {
        self.control.lifecycle.requestDrain();
    }
};

/// Starts and runs the default ingress server until `beginDrain()` is called, a
/// shutdown signal arrives (when `install_signal_handlers` is true), or
/// `max_requests` is reached.
pub fn run(allocator: std.mem.Allocator, io: std.Io, config: Config) !void {
    return runOwned(allocator, io, config, .{});
}

fn validatePausedStartup(config: Config, activation: ?*const core_io.listen_fds.ActivationSet) !void {
    if (config.routes_path == null or config.admin_listen != null or
        config.http_listen != null or config.h3_max != 0 or config.stun_max != 0)
        return error.InvalidPausedConfiguration;
    if (config.startup_lifecycle != null) {
        if (config.admin_unix != null or config.admin_token != null or config.admin_token_path != null)
            return error.InvalidPausedConfiguration;
    } else {
        if (config.admin_unix == null or config.admin_unix.?.len == 0 or
            (config.admin_token == null and config.admin_token_path == null))
            return error.InvalidPausedConfiguration;
    }
    const set = activation orelse return error.MissingInheritedHttpsListener;
    if (set.count != 1 or set.isAdopted(0) or set.entries[0].role != .https or
        !std.mem.eql(u8, set.entries[0].name, "https")) return error.InvalidInheritedSocket;
    if (comptime builtin.os.tag == .windows or builtin.os.tag == .freestanding) return error.InvalidInheritedSocket;
    const fd = set.entries[0].fd;
    var listening: c_int = 0;
    var len: std.posix.socklen_t = @sizeOf(c_int);
    if (!core_io.listen_fds.classifySocketPosix(fd).isTcp() or
        std.posix.errno(std.posix.system.getsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.ACCEPTCONN, std.mem.asBytes(&listening).ptr, &len)) != .SUCCESS or
        listening == 0) return error.InvalidInheritedSocket;
}

fn drainDeadline(config: Config, routing: *const state.Routing, pump: *const state.ServerPump, now: i96) i96 {
    if (config.drain_timeout_ms) |ms| return now + @as(i96, ms) * std.time.ns_per_ms;
    const admitted = if (routing.queued_origins) |scheduler| scheduler.latestDeadline(now) else now;
    return @max(admitted, pump.latestPendingUpgradeDeadline(now)) + 500 * std.time.ns_per_ms;
}

fn openHttpsListener(io: std.Io, config: *const Config, port: u16, inherited: ?i32) !core_io.os_driver.TcpListener {
    if (inherited) |fd| {
        if (comptime builtin.os.tag == .windows or builtin.os.tag == .freestanding) return error.InvalidInheritedSocket;
        errdefer core_io.listen_fds.closeFdPosix(fd);
        if (config.https_bind != null) return error.ConflictingHttpsBind;
        if (!core_io.listen_fds.classifySocketPosix(fd).isTcp()) return error.InvalidInheritedSocket;
        const ip = core_io.listen_fds.queryBoundIpPosix(fd) orelse return error.InvalidInheritedSocket;
        return core_io.os_driver.TcpListener.fromInheritedFd(@intCast(fd), core_io.os_driver.fromIpAddress(ip));
    }
    const ip: std.Io.net.IpAddress = if (config.https_bind) |host| blk: {
        if (config.h3_max != 0 or config.stun_max != 0) return error.ConflictingHttpsBind;
        if (std.mem.indexOfAny(u8, host, "[]%") != null) return error.InvalidHttpsBind;
        break :blk std.Io.net.IpAddress.parse(host, port) catch return error.InvalidHttpsBind;
    } else .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = port } };
    return core_io.os_driver.TcpListener.bindIp(io, ip, 128);
}

fn runOwned(allocator: std.mem.Allocator, io: std.Io, config: Config, storage: RunStorage) !void {
    const control = storage.control;
    try control.lifecycle.enter();
    defer control.lifecycle.leave();

    // Accept ownership before any other startup work can fail. Invalid sets
    // and overlapping calls have not transferred ownership to this run.
    var activation = config.inherited_fds;
    if (activation) |*act| {
        try act.validateUniqueFds();
        for (act.slice(), 0..) |entry, i| {
            if (act.isAdopted(@intCast(i))) continue;
            if (!core_io.listen_fds.isFdOpenPosix(entry.fd)) return error.InvalidFd;
        }
    }
    defer if (activation) |*act| {
        _ = act.closeUnusedPosix();
    };

    const pump = storage.pump;
    const traffic = storage.traffic;
    const routing = storage.routing;
    const responses = storage.responses;
    // Standalone handlers can retain a default response across run calls.
    // Explicit server storage is exclusive through the last release callback.
    defer if (control != &state.default_control) {
        std.debug.assert(responses.inUse() == 0);
        std.debug.assert(traffic.live_scrapes.load(.acquire) == 0);
    };

    // Restore the calling thread's mask after both UDP workers have stopped.
    const cancelation_mask = CancelationSignalMask.unblock();
    defer cancelation_mask.restore();
    control.reset();
    try control.startTurnFixture(io);
    defer control.stopTurnFixture();
    control.setPaused(config.start_paused);
    routing.* = .{};
    traffic.reset();

    if (config.drain_timeout_ms == 0) return error.InvalidDrainTimeout;
    const handover_enabled = config.start_paused or config.drain_timeout_ms != null;
    if (config.disable_origin_queue) return error.OriginQueueRequired;

    if (config.cors_origin) |origin| try endpoints.checkConfiguredCorsOrigin(origin);
    try state.sni.validateUnknownSniStartup(config.unknown_sni, config.h3_max);

    if (!build_options.enable_tls) {
        return error.TlsDisabled;
    }
    if (config.startup_lifecycle != null and !config.start_paused) {
        return error.InvalidPausedConfiguration;
    }
    if (config.start_paused) {
        if (activation == null and config.use_inherited_listen_fd) activation = try detectInheritedListenFds();
        try validatePausedStartup(config, if (activation) |*act| act else null);
    }

    var port: u16 = config.port;
    const max_requests: u32 = config.max_requests;
    var workers: u32 = std.math.clamp(config.workers, 1, state.workers_max);
    const h3_max: u32 = config.h3_max;
    const stun_max: u32 = config.stun_max;
    const stun_port: u16 = config.stun_port;
    const rate_limit_burst: u32 = config.rate_limit_burst;
    const proxy_v2: bool = config.proxy_v2;
    var cert_dir: ?[]const u8 = config.cert_dir;
    const mtls_dir: ?[]const u8 = config.mtls_dir;
    const mtls_provisioned_dir: ?[]const u8 = config.mtls_provisioned_dir;
    var static_dir: ?[]const u8 = config.static_dir;
    const static_root: ?[]const u8 = config.static_root;
    var cors_origin: ?[]const u8 = config.cors_origin;
    const origin_queue_prototype: bool = config.origin_queue_prototype;
    const routes_path: ?[]const u8 = config.routes_path;
    const config_path: ?[]const u8 = config.config_path;
    const cli_upstream: ?[]const u8 = config.cli_upstream;
    const acme_server: ?[]const u8 = config.acme_server;
    const acme_domain: []const u8 = config.acme_domain;
    const io_timeout_ms = if (config.io_timeout_ms == 0) proxy_relay.default_io_timeout_ms else config.io_timeout_ms;
    const max_body_bytes: u32 = config.max_body_bytes;
    var admin_token: ?[]const u8 = config.admin_token;
    const admin_token_path: ?[]const u8 = config.admin_token_path;
    const otlp_endpoint: ?[]const u8 = config.otlp_endpoint;
    const otlp_timeout_ms: u32 = config.otlp_timeout_ms;
    const unknown_sni = config.unknown_sni;

    var token_storage: ?[]u8 = null;
    defer if (token_storage) |bytes| {
        std.crypto.secureZero(u8, bytes);
        allocator.free(bytes);
    };
    try validateAdminTokenConflict(admin_token, admin_token_path);
    if (admin_token_path) |path| {
        token_storage = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(http_wire.header_bytes_max));
        admin_token = std.mem.trimEnd(u8, token_storage.?, "\r\n");
        if (admin_token.?.len == 0) return error.EmptyAdminToken;
    }
    if (admin_token) |token| {
        if (!state.admin_policy.validToken(token)) return error.InvalidAdminToken;
    }

    if (config_path) |cpath| {
        var cfg_buf: [16384]u8 = undefined;
        const raw_cfg = try std.Io.Dir.cwd().readFile(io, cpath, &cfg_buf);
        routing.proxy_config = try http_server.proxy.ProxyConfig.parseJson(raw_cfg);
        if (routing.proxy_config.listen_port) |p| port = p;
        if (routing.proxy_config.workers) |w| workers = std.math.clamp(w, 1, state.workers_max);
        if (cert_dir == null and routing.proxy_config.cert_dir.len > 0) cert_dir = routing.proxy_config.cert_dir.slice();
        if (static_dir == null and routing.proxy_config.static_dir.len > 0) static_dir = routing.proxy_config.static_dir.slice();
        if (cors_origin == null and routing.proxy_config.cors_origin.len > 0) {
            const origin = routing.proxy_config.cors_origin.slice();
            try endpoints.checkConfiguredCorsOrigin(origin);
            cors_origin = origin;
        }
    }
    if (mtls_provisioned_dir != null) {
        if (mtls_dir != null) return error.ConflictingMtlsDirectories;
        if (cert_dir != null or acme_server != null) return error.ConflictingCertificateSources;
    }
    const issuer_endpoint = if (acme_server) |spec| blk: {
        if (mtls_dir != null) return error.ConflictingCertificateSources;
        if (cert_dir == null) cert_dir = ".sluice-acme";
        break :blk try issuance.Endpoint.init(spec, acme_domain);
    } else null;
    if (cli_upstream) |up_spec| {
        const hp = try http_server.proxy.parseHostPort(up_spec);
        try routing.proxy_config.addRoute("*", "/", hp.host, hp.port, false);
        routing.proxy_config.routes[routing.proxy_config.route_count - 1].allow_websocket = true;
    }

    if (config.admin_listen != null and config.admin_unix != null) {
        return error.ConflictingAdminListeners;
    }

    if (static_root) |sroot| {
        if (sroot.len == 0 or std.mem.indexOfScalar(u8, sroot, 0) != null) return error.InvalidStaticRoot;
    }

    if (config.admission_dir) |dir| {
        if (builtin.os.tag != .linux) return error.AdmissionUnsupported;
        if (routes_path == null) return error.AdmissionRequiresManagedQueue;
        try core_io.admission.validateDirectory(dir);
    }

    if (routes_path) |path| {
        if (routing.proxy_config.route_count != 0) return error.CompetingProxyTables;
        const raw = try state.routes.readDocument(allocator, io, path);
        defer allocator.free(raw);
        var why: ?http_server.route_preview.Diagnostic = null;
        routing.managed_routes = state.routes.Control.initWithOptions(allocator, io, path, raw, &why, .{
            .allow_static_routes = static_root != null,
            .allow_admission_routes = config.admission_dir != null,
        }) catch |err| {
            if (why) |v| std.debug.print("route {d}: {s}\n", .{ v.route_index, v.reason });
            return err;
        };
    }
    defer if (routing.managed_routes) |*routes_owner| {
        routes_owner.deinit();
        routing.managed_routes = null;
    };
    routing.installRouteMeters(traffic);

    // Declared before the listeners so its shutdown runs after every request path stops.
    var otlp_worker: ?std.Io.Future(void) = null;
    defer if (otlp_worker) |*worker| {
        const exporter = traffic.span_exporter.?;
        exporter.shutdown(io, worker);
        traffic.span_exporter = null;
        allocator.destroy(exporter);
    };
    if (otlp_endpoint) |text| {
        const endpoint = try telemetry.otlp_export.Endpoint.parse(text);
        const exporter = try allocator.create(state.SpanExporter);
        errdefer allocator.destroy(exporter);
        try exporter.configure(allocator, endpoint, .{
            .attempt_timeout_ms = otlp_timeout_ms,
            .shutdown_timeout_ms = otlp_timeout_ms,
            .resolver_command = config.otlp_resolver_command,
            .resolver_environ = config.resolver_environ,
        });
        otlp_worker = try io.concurrent(state.SpanExporter.run, .{ exporter, io });
        traffic.span_exporter = exporter;
        std.debug.print("sluice-server exporting spans to {s} (OTLP/HTTP JSON)\n", .{text});
    }

    control.webrtc_session.local_port = stun_port;
    control.workers_configured = @intCast(workers);

    if (rate_limit_burst > 0) {
        control.rate_limiter = http_middleware.TokenBucketTable(64).init(rate_limit_burst, 1);
    }

    var ca_path_buf: [512]u8 = undefined;
    var cert_path_buf: [512]u8 = undefined;
    var key_path_buf: [512]u8 = undefined;
    var cacert_pem_path: ?[]const u8 = null;
    var cert_pem_path: ?[]const u8 = null;
    var key_pem_path: ?[]const u8 = null;
    var cert_status: []const u8 = "ephemeral";
    var provisioned_identity: ?pki.x509.MtlsServerIdentity = null;
    defer if (provisioned_identity) |*identity| identity.deinit();

    if (mtls_dir) |mdir| {
        var root_ca = try pki.x509.generateCa("Sluice Root CA", null, 1, 86400);
        defer root_ca.deinit();
        var inter_ca = try pki.x509.generateCa("Sluice Intermediate CA", &root_ca, 2, 43200);
        defer inter_ca.deinit();
        var srv_leaf = try pki.x509.issueLeaf(&inter_ca, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 100, 3600);
        defer srv_leaf.deinit();
        var cli_leaf = try pki.x509.issueLeaf(&inter_ca, "worker-1", "URI:spiffe://prod/worker-1", .client_auth, 200, 3600);
        defer cli_leaf.deinit();

        var dir = try acme_tls.openSecureKeyDir(io, mdir);
        defer dir.close(io);

        var buf1: [8192]u8 = @splat(0);
        var buf2: [8192]u8 = @splat(0);
        var chain_buf: [16384]u8 = @splat(0);
        defer std.crypto.secureZero(u8, &buf2);

        const ca_pem = try pki.x509.exportCertPem(root_ca.cert, &buf1);
        try acme.storage.writeFileAtomic(io, dir, "ca.pem", ca_pem);

        const inter_pem = try pki.x509.exportCertPem(inter_ca.cert, &buf2);
        const srv_cert_pem = try pki.x509.exportCertPem(srv_leaf.cert, &buf1);
        const srv_chain = try std.fmt.bufPrint(&chain_buf, "{s}{s}", .{ srv_cert_pem, inter_pem });
        try acme.storage.writeFileAtomic(io, dir, "server.crt", srv_chain);

        const cli_cert_pem = try pki.x509.exportCertPem(cli_leaf.cert, &buf1);
        const cli_chain = try std.fmt.bufPrint(&chain_buf, "{s}{s}", .{ cli_cert_pem, inter_pem });
        try acme.storage.writeFileAtomic(io, dir, "client.crt", cli_chain);

        const srv_key_pem = try pki.x509.exportKeyPem(srv_leaf.pkey, &buf2);
        try acme.storage.writeKeyFileAtomic(io, dir, "server.key", srv_key_pem);
        const cli_key_pem = try pki.x509.exportKeyPem(cli_leaf.pkey, &buf2);
        try acme.storage.writeKeyFileAtomic(io, dir, "client.key", cli_key_pem);

        cacert_pem_path = try std.fmt.bufPrint(&ca_path_buf, "{s}/ca.pem", .{mdir});
        cert_pem_path = try std.fmt.bufPrint(&cert_path_buf, "{s}/server.crt", .{mdir});
        key_pem_path = try std.fmt.bufPrint(&key_path_buf, "{s}/server.key", .{mdir});
        cert_status = "mtls-ca-chain";
    } else if (mtls_provisioned_dir) |pdir| {
        provisioned_identity = try acme_tls.loadProvisionedIdentity(io, pdir);
        cert_status = "mtls-provisioned";
    } else if (cert_dir) |cdir| {
        const reloaded = try acme_tls.ensureCertDirPemFiles(io, cdir);
        var dir = try acme_tls.openSecureKeyDir(io, cdir);
        defer dir.close(io);
        const resolved = try acme.storage.resolveActiveCertPaths(io, dir, cdir, &cert_path_buf, &key_path_buf);
        cert_pem_path = resolved.cert_path;
        key_pem_path = resolved.key_path;
        cert_status = if (reloaded) "reloaded-pem" else "generated+saved-pem";
    }

    const effective_max_body_bytes: u32 = @min(
        if (max_body_bytes == 0) 12_288 else max_body_bytes,
        @as(u32, @intCast(http_server.stream_pump.req_buf_bytes)),
    );
    try pump.initInPlace(io, .{
        .cacert_pem_path = cacert_pem_path,
        .cert_pem_path = cert_pem_path,
        .key_pem_path = key_pem_path,
        .idle_timeout_ns = @as(i64, io_timeout_ms) * std.time.ns_per_ms,
        .max_body_bytes = effective_max_body_bytes,
        .enable_h2 = build_options.enable_h2,
        .min_version = config.tls_min_version,
        .unknown_sni = unknown_sni,
    });
    defer pump.deinit();
    if (config.start_paused) pump.stopAccepting();

    const handoff = proxy_relay.QueuedProxyHandoff{ .io = io, .pump = pump, .traffic = traffic, .routing = routing };
    if (origin_queue_prototype or routing.managed_routes != null or routing.proxy_config.route_count > 0) {
        const scheduler = try allocator.create(state.origin_queue.Scheduler);
        scheduler.* = .{
            .admission_dir = config.admission_dir,
            .timeout_ns = @as(i64, io_timeout_ms) * std.time.ns_per_ms,
            .connect_timeout_ns = @as(i64, @min(io_timeout_ms, proxy_relay.default_connect_timeout_ms)) * std.time.ns_per_ms,
        };
        routing.queued_origins = scheduler;
    }
    defer if (routing.queued_origins) |scheduler| {
        scheduler.deinit(handoff);
        allocator.destroy(scheduler);
        routing.queued_origins = null;
    };

    if (provisioned_identity) |*identity| {
        defer {
            identity.deinit();
            provisioned_identity = null;
        }
        control.provisioned = .{
            .generation = try pump.filter_ctx.reloadServerCredentials(identity.ctx),
            .leaf_sha256 = identity.leaf_sha256,
            .client_ca_sha256 = identity.client_ca_sha256,
        };
    }
    // Stop the HTTP/3 worker first, then join any pending publication
    // while the two listener contexts are still available for installation.
    var h3_slot: ?http_wire.quic_h3.H3ContextSlot = null;
    defer if (h3_slot) |slot| http_wire.quic_h3.deinitH3ServerContext(slot.current);
    var issuer: ?*issuance.Issuer = null;
    defer {
        if (issuer) |owner| {
            owner.deinit(io, &pump.filter_ctx, if (h3_slot) |*slot| slot else null);
            allocator.destroy(owner);
        }
        control.issuance = .{};
    }
    if (mtls_provisioned_dir == null) try issuance.recordInstalled(control, pump, pump.filter_ctx.cert_generation);
    if (issuer_endpoint) |endpoint| {
        const owner = try allocator.create(issuance.Issuer);
        errdefer allocator.destroy(owner);
        owner.* = .{
            .control = control,
            .endpoint = endpoint,
            .dir = try acme_tls.openSecureKeyDir(io, cert_dir.?),
            .ca_file = config.acme_ca_file,
        };
        issuer = owner;
        control.issuance.domain = endpoint.domain;
        control.issuance.responder = config.http01_responder orelse &owner.responder;
        owner.restoreSchedule(io);
    }
    const require_client_cert = cacert_pem_path != null or mtls_provisioned_dir != null;
    const body_policy = state.ServerPump.H2BodyPolicy.bind(state.Routing, routing, dispatch.streamH2AtHeaders);
    pump.setStreamRequestBodies(routing.queued_origins != null);
    if (routing.queued_origins != null) {
        pump.delegateHttp1StreamedBodyDeadline();
        pump.stream_h2_at_headers = &body_policy;
    }
    if (proxy_v2) {
        pump.setProxyV2Mode(.required);
        // Trust loopback proxy peers (127.0.0.0/8) on the local listener by default.
        try pump.allowTrustedProxyIpv4(.{ 127, 0, 0, 1 }, 8);
    }

    if (activation == null and config.use_inherited_listen_fd) {
        activation = try detectInheritedListenFds();
    }
    var adopted_any_fd = false;

    const inherited_https_fd: ?i32 = if (activation) |*act| blk: {
        if (act.takeByRole(.https)) |entry| break :blk entry.fd;
        if (act.takeUnknownByTransport(.tcp)) |entry| break :blk entry.fd;
        break :blk null;
    } else null;
    if (inherited_https_fd != null) adopted_any_fd = true;

    var listener = try openHttpsListener(io, &config, port, inherited_https_fd);
    var listener_closed = false;
    defer if (!listener_closed) listener.close(io);
    const saved_signals = if (config.install_signal_handlers) SavedShutdownSignals.install() else SavedShutdownSignals{};
    defer saved_signals.restore();

    var isolated_admin: ?admin_listener.AdminListener = null;
    const inherited_admin_fd: ?i32 = if (activation) |*act|
        if (act.takeByRole(.admin)) |entry| entry.fd else null
    else
        null;
    if (inherited_admin_fd) |fd| {
        adopted_any_fd = true;
        isolated_admin = (if (storage.admin) |slots|
            admin_listener.AdminListener.adoptInheritedFdWithStorage(fd, admin_token != null, slots)
        else
            admin_listener.AdminListener.adoptInheritedFd(fd, admin_token != null)) catch |err| {
            core_io.poller.closeSocket(@intCast(fd));
            return err;
        };
        control.admin_isolated.store(true, .release);
    } else if (config.admin_listen) |spec| {
        isolated_admin = try (if (storage.admin) |slots|
            admin_listener.AdminListener.bindLoopbackWithStorage(io, spec, slots)
        else
            admin_listener.AdminListener.bindLoopback(io, spec));
        control.admin_isolated.store(true, .release);
    } else if (config.admin_unix) |upath| {
        isolated_admin = try (if (storage.admin) |slots|
            admin_listener.AdminListener.bindUnixWithStorage(io, upath, slots)
        else
            admin_listener.AdminListener.bindUnix(io, upath));
        control.admin_isolated.store(true, .release);
    }
    defer if (isolated_admin) |*al| al.deinit(io);
    if (isolated_admin) |*al| {
        al.control = control;
        al.traffic = traffic;
        al.table = routing;
    }

    if (config.startup_lifecycle != null) {
        control.admin_isolated.store(true, .release);
    }

    if (routes_path != null and (admin_token == null or admin_token.?.len == 0)) {
        const unix_admin_active = if (isolated_admin) |al| al.mode == .unix else false;
        if (!unix_admin_active and config.startup_lifecycle == null) return error.ManagedRoutesRequireAdminToken;
    }

    var companion_http: ?http_companion.HttpCompanionListener = null;
    const inherited_http_fd: ?i32 = if (activation) |*act|
        if (act.takeByRole(.http)) |entry| entry.fd else null
    else
        null;
    if (inherited_http_fd) |fd| {
        adopted_any_fd = true;
        const redirect_port = config.http_redirect_port orelse listener.bound_addr.port;
        companion_http = (if (storage.companion) |slots|
            http_companion.HttpCompanionListener.adoptInheritedFdWithStorage(fd, 80, redirect_port, slots)
        else
            http_companion.HttpCompanionListener.adoptInheritedFd(fd, 80, redirect_port)) catch |err| {
            core_io.poller.closeSocket(@intCast(fd));
            return err;
        };
    } else if (config.http_listen) |hspec| {
        const redirect_port = config.http_redirect_port orelse listener.bound_addr.port;
        companion_http = try (if (storage.companion) |slots|
            http_companion.HttpCompanionListener.bindWithStorage(io, hspec, redirect_port, slots)
        else
            http_companion.HttpCompanionListener.bind(io, hspec, redirect_port));
    }
    defer if (companion_http) |*ch| ch.deinit(io);
    if (companion_http) |*ch| ch.requests_total = &traffic.requests_total;

    if (h3_max > 0 and !build_options.enable_quic) return error.CryptoDisabled;

    var h3_udp: ?core_io.os_driver.UdpSocket = null;
    const inherited_quic_fd: ?i32 = if (h3_max > 0) (if (activation) |*act| blk: {
        if (act.takeByRole(.quic)) |entry| break :blk entry.fd;
        if (act.takeUnknownByTransport(.udp)) |entry| break :blk entry.fd;
        break :blk null;
    } else null) else null;
    if (inherited_quic_fd) |fd| {
        if (core_io.listen_fds.classifySocketPosix(fd) != .udp_inet) {
            core_io.poller.closeSocket(@intCast(fd));
            return error.InvalidInheritedSocket;
        }
        const quic_port = core_io.listen_fds.queryBoundPortPosix(fd, 0);
        if (quic_port == 0) {
            core_io.poller.closeSocket(@intCast(fd));
            return error.InvalidInheritedSocket;
        }
        adopted_any_fd = true;
        h3_udp = core_io.os_driver.UdpSocket.fromInheritedFd(
            @intCast(fd),
            .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = quic_port },
        );
    } else if (h3_max > 0) {
        h3_udp = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = listener.bound_addr.port });
    }
    defer if (h3_udp) |*u| u.close(io);

    // Close any inherited descriptors that did not match a configured role
    // before spawning background tasks or entering the event loop.
    if (activation) |*act| {
        _ = act.closeUnusedPosix();
    }

    var stun_udp: ?core_io.os_driver.UdpSocket = null;
    var stun_task: ?std.Io.Future(void) = null;
    defer if (stun_udp) |*u| u.close(io);
    defer if (stun_task) |*task| task.cancel(io);
    if (stun_max > 0) {
        stun_udp = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = stun_port });
        control.webrtc_session.local_port = stun_udp.?.bound_addr.port;
        stun_task = try io.concurrent(acme_tls.stunWorkerMain, .{acme_tls.StunJob{
            .control = control,
            .io = io,
            .sock = &stun_udp.?,
            .stun_max = stun_max,
        }});
    }

    var h3_draining = std.atomic.Value(bool).init(false);
    var h3_active_peers = std.atomic.Value(u32).init(0);
    var h3_worker_done = std.atomic.Value(bool).init(false);
    var h3_task: ?std.Io.Future(void) = null;
    defer if (h3_task) |*task| task.cancel(io);
    if (h3_udp) |*udp| {
        h3_slot = .{ .current = try http_wire.quic_h3.initH3ServerContext() };
        try pki.x509.copyServerCredentials(pump.filter_ctx.ssl_ctx.?, h3_slot.?.current);
        h3_task = try io.concurrent(acme_tls.h3WorkerMain, .{acme_tls.H3Job{
            .io = io,
            .sock = udp,
            .tls_slot = &h3_slot.?,
            .auth = .{
                .control = control,
                .traffic = traffic,
                .io = io,
                .token = admin_token,
                .require_client_cert = require_client_cert,
                .cors_origin = cors_origin,
                .stop_requested = config.stop_requested,
            },
            .h3_max = h3_max,
            .draining = &h3_draining,
            .active_peers = &h3_active_peers,
            .done = &h3_worker_done,
        }});
    }

    if (config.startup_lifecycle) |hook| {
        if (config.stop_requested) |stop| {
            if (stop.load(.acquire)) control.draining.store(true, .release);
        }
        var candidate = lifecycle.Candidate.init(io, control, traffic, routing, pump, config.stop_requested);
        hook.run(&candidate) catch |err| {
            control.setPaused(true);
            pump.stopAccepting();
            return err;
        };
        if (config.stop_requested) |stop| {
            if (stop.load(.acquire)) control.draining.store(true, .release);
        }
        if (control.isDraining()) {
            control.setPaused(true);
            pump.stopAccepting();
            return error.Draining;
        }
        if (control.isPaused()) return error.StartupNotActivated;
    }

    // Publish readiness only after every requested listener and worker has started.
    if (isolated_admin) |*al| {
        if (al.mode != .unix) {
            if (config.admin_bound_port) |bp| bp.store(al.bound_port, .release);
        }
    }
    if (companion_http) |*ch| {
        if (config.http_bound_port) |bp| bp.store(ch.bound_port, .release);
    }
    if (config.bound_port) |bp| bp.store(listener.bound_addr.port, .release);

    const sock_mode: []const u8 = if (adopted_any_fd) "listen_fds" else "bind";
    std.debug.print(
        "sluice-server listening on https://{f} (pump=TlsPump, socket={s}, proxy_v2={any}, TCP {s}h1+ws+sse+whip+multipart, UDP h3_port={?d} h3_max={d} stun_max={d}@{d}, cert={s}, tls_min={s}, rate_limit={d})\n",
        .{ listener.boundIp(), sock_mode, proxy_v2, if (build_options.enable_h2) "h2+" else "", if (h3_udp) |u| u.bound_addr.port else null, h3_max, stun_max, if (stun_udp) |u| u.bound_addr.port else 0, cert_status, formatTlsMinVersion(config.tls_min_version), rate_limit_burst },
    );

    var app = admin_handlers.AppServer{};
    const h3_reload: ?*http_wire.quic_h3.H3ContextSlot = if (h3_slot) |*slot| slot else null;
    var rotate_serial: c_long = 2;

    var drain_deadline_ns: ?i96 = null;
    var listener_invalid_draining = false;
    while (true) {
        if (config.stop_requested) |stop| {
            if (stop.load(.acquire)) control.draining.store(true, .release);
        }
        const is_draining = control.isDraining();
        const hit_max = (max_requests > 0 and traffic.requests_total.load(.acquire) >= max_requests);
        if (is_draining) app.beginDrain();

        if (is_draining or hit_max or listener_invalid_draining) {
            control.renewals_stopped.store(true, .release);
            h3_draining.store(true, .release);
            if (handover_enabled and is_draining and !hit_max) pump.advanceHandoverDrain() else pump.stopAccepting();
            if (!listener_closed) {
                listener.close(io);
                listener_closed = true;
            }
            if (companion_http) |*ch| ch.stopAccepting(io);
            if (isolated_admin) |*al| al.stopAccepting(io);
            const h3_idle = h3_task == null or h3_worker_done.load(.acquire) or h3_active_peers.load(.acquire) == 0;
            if (h3_idle) {
                if (h3_task) |*task| {
                    task.cancel(io);
                    h3_task = null;
                }
                if (h3_udp) |*u| {
                    u.close(io);
                    h3_udp = null;
                }
            }
            const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
            if (drain_deadline_ns == null) {
                drain_deadline_ns = drainDeadline(config, routing, pump, now_ns);
            }
            const admin_idle = isolated_admin == null or !isolated_admin.?.hasActivePeers();
            const http_idle = companion_http == null or !companion_http.?.hasActivePeers();
            if ((pump.activeCount() == 0 and admin_idle and http_idle and h3_idle) or now_ns >= drain_deadline_ns.?) {
                if (listener_invalid_draining and !is_draining and !hit_max) {
                    return error.AcceptFailed;
                }
                break;
            }
        } else if (issuer) |owner| {
            owner.tick(io, &pump.filter_ctx, h3_reload);
        }

        // Do not consume a manual reload between preparing and installing
        // the default contexts. The pending flag survives until the next tick.
        const rotation = if (issuer != null and issuer.?.publishing()) null else control.takeRequestedRotation();
        if (rotation) |requested| {
            if (mtls_provisioned_dir) |pdir| {
                // Each rotation reads a fresh checked snapshot; a refused one keeps the
                // current certificate. Requests that arrive during the reload queue another.
                const installed = acme_tls.rotateProvisionedIdentity(io, pump, h3_reload, pdir);
                control.lockState();
                const prov = &control.provisioned.?;
                if (installed) |next| {
                    prov.generation = next.generation;
                    prov.leaf_sha256 = next.leaf_sha256;
                    prov.client_ca_sha256 = next.client_ca_sha256;
                } else |_| {}
                prov.rotations_completed = requested;
                control.unlockState();
            } else if (mtls_dir == null and cert_dir != null) {
                const cdir = cert_dir.?;
                if (acme_tls.openSecureKeyDir(io, cdir)) |opened| {
                    var cdir_handle = opened;
                    defer cdir_handle.close(io);
                    if (acme.storage.resolveActiveCertPaths(io, cdir_handle, cdir, &cert_path_buf, &key_path_buf)) |paths| {
                        cert_pem_path = paths.cert_path;
                        key_pem_path = paths.key_path;
                        if (acme_tls.reloadListenerTls(io, pump, h3_reload, cacert_pem_path, paths.cert_path, paths.key_path, rotate_serial)) |gen| {
                            try issuance.recordInstalled(control, pump, gen);
                        } else |_| {}
                    } else |_| {}
                } else |_| {}
            } else if (cert_pem_path != null and key_pem_path != null) {
                if (acme_tls.reloadListenerTls(io, pump, h3_reload, cacert_pem_path, cert_pem_path, key_pem_path, rotate_serial)) |gen| {
                    try issuance.recordInstalled(control, pump, gen);
                } else |_| {}
            } else if (acme_tls.reloadListenerTls(io, pump, h3_reload, null, null, null, rotate_serial)) |gen| {
                rotate_serial += 1;
                try issuance.recordInstalled(control, pump, gen);
            } else |_| {}
        }

        if (isolated_admin) |*al| {
            al.tick(io, pump, &app, admin_token);
        }
        // An admin request can change admission during this tick. Never
        // re-enable a drained listener, even if activation and drain coincide.
        if (handover_enabled and !is_draining and control.isDraining()) continue;
        if (config.start_paused and !listener_closed) pump.accept_enabled = !control.isPaused();
        if (companion_http) |*ch| {
            ch.tick(io, config.http01_responder orelse control.issuance.responder);
        }

        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
        var poll_ms: i32 = if ((routing.queued_origins != null and routing.queued_origins.?.busy()) or (isolated_admin != null and isolated_admin.?.hasActivePeers()) or (companion_http != null and companion_http.?.hasActivePeers())) 2 else 20;
        if (drain_deadline_ns) |deadline| {
            if (now_ns >= deadline) continue;
            poll_ms = @intCast(@min(poll_ms, @divTrunc(deadline - now_ns + std.time.ns_per_ms - 1, std.time.ns_per_ms)));
        }
        if (routing.queued_origins) |scheduler| {
            // Retain the timeout as a ceiling for deadlines, buffered work and
            // companion services that have no pollable wake source.
            const capacity = origin_queue.Scheduler.wake_capacity;
            var wakes: [capacity]http_server.stream_pump.WakeInterest = undefined;
            _ = pump.stepPollWithWake(io, &listener, poll_ms, now_ns, capacity, scheduler.wakeInterests(handoff, &wakes));
        } else {
            pump.stepPoll(io, &listener, poll_ms, now_ns);
        }
        traffic.inflight_conns.store(pump.activeCount(), .release);

        while (pump.pollEvent()) |ev| {
            switch (ev) {
                .http_request => |req_ev| {
                    const draining_now = (control.isDraining() and !handover_enabled) or listener_invalid_draining;
                    if (!draining_now and (max_requests == 0 or traffic.requests_total.load(.acquire) < max_requests)) {
                        dispatch.dispatchPumpRequestWithOptions(io, pump, &app, req_ev, .{
                            .handover = handover_enabled,
                            .control = control,
                            .traffic = traffic,
                            .table = routing,
                            .responses = responses,
                            .static_dir = static_dir,
                            .static_root = static_root,
                            .cors_origin = cors_origin,
                            .admin_token = admin_token,
                            .require_client_cert = require_client_cert,
                            .io_timeout_ms = io_timeout_ms,
                        });
                    } else {
                        var observation = state.Observation.start(io, traffic, control);
                        if (req_ev.stream_id > 0) {
                            const busy = http_server.Response{ .status = 503, .body = .{ .slice = "draining" } };
                            observation.respond(pump, req_ev, &busy) catch {};
                        } else {
                            pump.closeConn(req_ev.conn_id);
                        }
                        observation.finish(io);
                    }
                },
                .ws_frame => |ws_ev| {
                    // Echoes have no retry queue. Preserve an already queued Close.
                    pump.sendWsFrame(ws_ev.conn_id, ws_ev.opcode, ws_ev.slice()) catch |err| switch (err) {
                        error.ConnectionClosing => {},
                        else => pump.closeConn(ws_ev.conn_id),
                    };
                },
                .closed => |closed| if (routing.queued_origins) |scheduler| scheduler.cancel(closed.conn_id, handoff),
                else => {},
            }
        }
        if (routing.queued_origins) |scheduler| {
            const gen_tag: [34]u8 = if (routing.managed_routes) |*ctrl| ctrl.tag else @splat(0);
            const tick_ns: i64 = @intCast(std.Io.Clock.awake.now(io).nanoseconds);
            var tick_handoff = handoff;
            tick_handoff.tick_ns = tick_ns;
            scheduler.tick(tick_ns, gen_tag, tick_handoff);
        }
        _ = pump.tick(now_ns);
        const now_draining = control.isDraining();
        const now_hit_max = (max_requests > 0 and traffic.requests_total.load(.acquire) >= max_requests);
        if (!now_draining and !now_hit_max and !listener_invalid_draining and pump.isListenerInvalid()) {
            listener_invalid_draining = true;
            pump.stopAccepting();
            const fail_now_ns = std.Io.Clock.awake.now(io).nanoseconds;
            if (drain_deadline_ns == null) {
                drain_deadline_ns = drainDeadline(config, routing, pump, fail_now_ns);
            }
        }
    }
}

test "drain during startup survives reset and expires on shutdown" {
    var control: state.Control = .{};
    const lifetime = &control.lifecycle;
    lifetime.requestDrain();
    try lifetime.enter();
    lifetime.requestDrain();
    try std.testing.expectError(error.AlreadyRunning, lifetime.enter());
    control.reset();
    try std.testing.expect(control.isDraining());
    lifetime.leave();
    try lifetime.enter();
    defer lifetime.leave();
    control.reset();
    try std.testing.expect(!control.isDraining());
}

test "default startup failure preserves standalone responses and their release callbacks" {
    defer state.initGlobalDefaults();
    const slot = state.default_responses.acquire().?;
    defer state.StaticBufSlot.releaseFn(slot);
    var app = admin_handlers.AppServer{};
    var buf: [512]u8 = undefined;
    const response = app.dispatchRawWithContext("GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n", null, 0, null, &buf);
    try std.testing.expectEqual(200, response.status);
    const stream = response.body.stream;
    defer stream.releaseFn.?(stream.ctx);
    try std.testing.expectError(error.EmptyCorsOrigin, run(std.testing.allocator, std.testing.io, .{ .cors_origin = "" }));
    try std.testing.expect(slot.in_use.load(.acquire));
    try std.testing.expectEqual(1, state.default_traffic.live_scrapes.load(.acquire));
    try std.testing.expect((try stream.nextFn(stream.ctx, &buf)).? > 0);
}

test "required HTTP/3 startup failure leaves all readiness ports unpublished" {
    if (!build_options.enable_tls or builtin.os.tag == .windows) return error.SkipZigTest;
    const io = std.testing.io;
    defer state.initGlobalDefaults();
    var reserved = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer reserved.close(io);
    var https = std.atomic.Value(u16).init(0);
    var http = std.atomic.Value(u16).init(0);
    var admin = std.atomic.Value(u16).init(0);
    const stop = std.atomic.Value(bool).init(true);
    try std.testing.expectError(if (build_options.enable_quic) error.AddressInUse else error.CryptoDisabled, run(std.testing.allocator, io, .{
        .port = reserved.bound_addr.port,
        .h3_max = 1,
        .http_listen = "127.0.0.1:0",
        .admin_listen = "127.0.0.1:0",
        .admin_token = "fixture-token",
        .install_signal_handlers = false,
        .use_inherited_listen_fd = false,
        .bound_port = &https,
        .http_bound_port = &http,
        .admin_bound_port = &admin,
        .stop_requested = &stop,
    }));
    try std.testing.expectEqual(0, https.load(.acquire));
    try std.testing.expectEqual(0, http.load(.acquire));
    try std.testing.expectEqual(0, admin.load(.acquire));
}

test "embeddable ingress.run binds ephemeral port, rejects overlap, and restarts cleanly" {
    if (!build_options.enable_tls or builtin.os.tag == .windows) return;
    const io = std.testing.io;
    var bound_port = std.atomic.Value(u16).init(0);
    var err_seen = std.atomic.Value(bool).init(false);
    var stop = std.atomic.Value(bool).init(false);

    const Runner = struct {
        io: std.Io,
        bound_port: *std.atomic.Value(u16),
        err_seen: *std.atomic.Value(bool),
        stop: *const std.atomic.Value(bool),

        fn runThread(ctx: @This()) void {
            run(std.testing.allocator, ctx.io, .{
                .port = 0,
                .io_timeout_ms = 0,
                .install_signal_handlers = false,
                .use_inherited_listen_fd = false,
                .bound_port = ctx.bound_port,
                .stop_requested = ctx.stop,
            }) catch {
                ctx.err_seen.store(true, .release);
            };
        }
    };

    defer state.initGlobalDefaults();
    {
        const thread = try std.Thread.spawn(.{}, Runner.runThread, .{Runner{
            .io = io,
            .bound_port = &bound_port,
            .err_seen = &err_seen,
            .stop = &stop,
        }});
        defer thread.join();
        defer {
            stop.store(true, .release);
            beginDrain();
        }

        // Wait for listener bind (bounded at 2s).
        var spins: u32 = 0;
        while (bound_port.load(.acquire) == 0 and !err_seen.load(.acquire) and spins < 400) : (spins += 1) {
            try io.sleep(.fromMilliseconds(5), .awake);
        }
        try std.testing.expect(!err_seen.load(.acquire));
        try std.testing.expect(bound_port.load(.acquire) != 0);

        // A TCP-only service leaves the matching UDP port available.
        var udp = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = bound_port.load(.acquire) });
        defer udp.close(io);

        // Overlapping run must be rejected before resetting shared state.
        try std.testing.expectError(error.AlreadyRunning, run(std.testing.allocator, io, .{
            .port = 0,
            .cors_origin = "",
            .install_signal_handlers = false,
            .use_inherited_listen_fd = false,
        }));

        beginDrain();
    }

    state.default_traffic.hist.record(42);
    state.default_traffic.meters.finish(.{ .local = .health }, 42, false);
    state.default_traffic.spans.dropped = 3;
    _ = state.default_traffic.spans.push(.{ .trace_id = @splat(1), .span_id = @splat(2), .start_ns = 0, .duration_ns = 42, .status_code = 200 });
    state.default_traffic.proxy_forwarded.store(7, .release);
    state.default_control.whip_sessions = 2;
    bound_port.store(0, .release);
    stop.store(false, .release);
    {
        const thread = try std.Thread.spawn(.{}, Runner.runThread, .{Runner{
            .io = io,
            .bound_port = &bound_port,
            .err_seen = &err_seen,
            .stop = &stop,
        }});
        defer thread.join();
        defer {
            stop.store(true, .release);
            beginDrain();
        }

        var spins: u32 = 0;
        while (bound_port.load(.acquire) == 0 and !err_seen.load(.acquire) and spins < 400) : (spins += 1) {
            try io.sleep(.fromMilliseconds(5), .awake);
        }
        try std.testing.expect(!err_seen.load(.acquire));
        try std.testing.expect(bound_port.load(.acquire) != 0);
        beginDrain();
    }
    try std.testing.expectEqual(0, state.default_traffic.hist.total_count);
    try std.testing.expectEqual(0, state.default_traffic.meters.locals[@backingInt(state.meters.Local.health)].hist.total_count);
    try std.testing.expectEqual(0, state.default_traffic.spans.dropped);
    try std.testing.expectEqual(0, state.default_traffic.spans.len());
    try std.testing.expectEqual(0, state.default_traffic.proxy_forwarded.load(.acquire));
    try std.testing.expectEqual(0, state.default_control.whip_sessions);
}

test "embeddable ingress.run isolates admin listener and drains via POST /admin/drain" {
    if (!build_options.enable_tls or builtin.os.tag == .windows) return;
    const io = std.testing.io;
    var bound_port = std.atomic.Value(u16).init(0);
    var admin_port = std.atomic.Value(u16).init(0);
    var err_seen = std.atomic.Value(bool).init(false);
    var stop = std.atomic.Value(bool).init(false);

    const Runner = struct {
        io: std.Io,
        bound_port: *std.atomic.Value(u16),
        admin_port: *std.atomic.Value(u16),
        err_seen: *std.atomic.Value(bool),
        stop: *const std.atomic.Value(bool),

        fn runThread(ctx: @This()) void {
            run(std.testing.allocator, ctx.io, .{
                .port = 0,
                .admin_listen = "127.0.0.1:0",
                .admin_token = "iso-secret",
                .install_signal_handlers = false,
                .use_inherited_listen_fd = false,
                .bound_port = ctx.bound_port,
                .admin_bound_port = ctx.admin_port,
                .stop_requested = ctx.stop,
            }) catch {
                ctx.err_seen.store(true, .release);
            };
        }
    };

    defer state.initGlobalDefaults();
    const thread = try std.Thread.spawn(.{}, Runner.runThread, .{Runner{
        .io = io,
        .bound_port = &bound_port,
        .admin_port = &admin_port,
        .err_seen = &err_seen,
        .stop = &stop,
    }});
    defer thread.join();
    defer {
        stop.store(true, .release);
        beginDrain();
    }

    var spins: u32 = 0;
    while ((bound_port.load(.acquire) == 0 or admin_port.load(.acquire) == 0) and !err_seen.load(.acquire) and spins < 400) : (spins += 1) {
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    try std.testing.expect(!err_seen.load(.acquire));
    try std.testing.expect(bound_port.load(.acquire) != 0);
    try std.testing.expect(admin_port.load(.acquire) != 0);
    try std.testing.expect(state.default_control.admin_isolated.load(.acquire));

    // Query GET /admin/health on the isolated admin listener with valid bearer token.
    const admin_addr = std.Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = admin_port.load(.acquire) } };
    {
        var conn = try core_io.os_driver.TcpStream.connectIp(io, admin_addr);
        defer conn.close(io);
        try conn.writeAll(io, "GET /admin/health HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer iso-secret\r\n\r\n");
        var buf: [2048]u8 = undefined;
        var n: usize = 0;
        while (n < buf.len) {
            const got = conn.read(io, buf[n..]) catch break;
            if (got == 0) break;
            n += got;
        }
        try std.testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "\"status\":\"ok\"") != null);
    }

    // Trigger clean drain via POST /admin/drain on the isolated admin listener.
    {
        var conn = try core_io.os_driver.TcpStream.connectIp(io, admin_addr);
        defer conn.close(io);
        try conn.writeAll(io, "POST /admin/drain HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer iso-secret\r\n\r\n");
        var buf: [2048]u8 = undefined;
        var n: usize = 0;
        while (n < buf.len) {
            const got = conn.read(io, buf[n..]) catch break;
            if (got == 0) break;
            n += got;
        }
        try std.testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 200 OK\r\n"));
    }
}

test "ingress.run serves ACME HTTP-01 and HTTPS redirects on companion http_listen" {
    if (!build_options.enable_tls or builtin.os.tag == .windows) return;
    state.initGlobalDefaults();
    defer state.initGlobalDefaults();
    const io = std.testing.io;
    var bound_port = std.atomic.Value(u16).init(0);
    var http_port = std.atomic.Value(u16).init(0);
    var err_seen = std.atomic.Value(bool).init(false);
    var stop = std.atomic.Value(bool).init(false);

    var responder = acme.rfc8555.Http01Responder{};
    const far_future: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds) + 60 * std.time.ns_per_s);
    try responder.install("edge.example.com", "live-tok-01", "live-tok-01.key-auth", 42, far_future);

    const Runner = struct {
        io: std.Io,
        bound_port: *std.atomic.Value(u16),
        http_port: *std.atomic.Value(u16),
        err_seen: *std.atomic.Value(bool),
        stop: *const std.atomic.Value(bool),
        responder: *acme.rfc8555.Http01Responder,

        fn main(self: @This()) void {
            run(std.testing.allocator, self.io, .{
                .port = 0,
                .http_listen = "127.0.0.1:0",
                .http_redirect_port = 443,
                .http_bound_port = self.http_port,
                .http01_responder = self.responder,
                .install_signal_handlers = false,
                .use_inherited_listen_fd = false,
                .bound_port = self.bound_port,
                .stop_requested = self.stop,
            }) catch {
                self.err_seen.store(true, .release);
            };
        }
    };

    const thread = try std.Thread.spawn(.{}, Runner.main, .{Runner{
        .io = io,
        .bound_port = &bound_port,
        .http_port = &http_port,
        .err_seen = &err_seen,
        .stop = &stop,
        .responder = &responder,
    }});
    defer thread.join();
    defer {
        stop.store(true, .release);
        beginDrain();
    }

    var spins: u32 = 0;
    while ((bound_port.load(.acquire) == 0 or http_port.load(.acquire) == 0) and !err_seen.load(.acquire) and spins < 400) : (spins += 1) {
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    try std.testing.expect(!err_seen.load(.acquire));
    try std.testing.expect(bound_port.load(.acquire) != 0);
    try std.testing.expect(http_port.load(.acquire) != 0);

    const addr = std.Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = http_port.load(.acquire) } };
    {
        var conn = try core_io.os_driver.TcpStream.connectIp(io, addr);
        defer conn.close(io);
        try conn.writeAll(io, "GET /.well-known/acme-challenge/live-tok-01 HTTP/1.1\r\nHost: edge.example.com\r\n\r\n");
        var buf: [2048]u8 = undefined;
        var n: usize = 0;
        while (n < buf.len) {
            const got = conn.read(io, buf[n..]) catch break;
            if (got == 0) break;
            n += got;
        }
        try std.testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.endsWith(u8, buf[0..n], "\r\n\r\nlive-tok-01.key-auth"));
    }

    {
        var conn = try core_io.os_driver.TcpStream.connectIp(io, addr);
        defer conn.close(io);
        try conn.writeAll(io, "GET /app?x=1 HTTP/1.1\r\nHost: edge.example.com:80\r\n\r\n");
        var buf: [2048]u8 = undefined;
        var n: usize = 0;
        while (n < buf.len) {
            const got = conn.read(io, buf[n..]) catch break;
            if (got == 0) break;
            n += got;
        }
        try std.testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 308 Permanent Redirect\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "Location: https://edge.example.com/app?x=1\r\n") != null);
    }
}

test {
    _ = tls_stream;
    _ = @import("ownership_test.zig");
    _ = @import("instance_test.zig");
    _ = @import("admin_listener.zig");
    _ = @import("handover.zig");
    _ = @import("http_companion.zig");
    _ = @import("lifecycle.zig");
    _ = @import("lifecycle_test.zig");
    _ = @import("server_test.zig");
    _ = @import("ws_tunnel_test.zig");
}

test "ingress.run enforces static_root jail and serves per-route static_dir with SPA fallback and HEAD" {
    if (!build_options.enable_tls or builtin.os.tag == .windows) return;
    state.initGlobalDefaults();
    defer state.initGlobalDefaults();
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "root/sites/app");
    try tmp.dir.writeFile(io, .{ .sub_path = "secret.txt", .data = "OUTSIDE_SECRET" });
    try tmp.dir.writeFile(io, .{ .sub_path = "root/sites/app/index.html", .data = "<h1>SPA</h1>" });
    try tmp.dir.writeFile(io, .{ .sub_path = "root/sites/app/app.js", .data = "console.log('ok');" });

    var secret_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const secret_len = try tmp.dir.realPathFile(io, "secret.txt", &secret_path_buf);
    try tmp.dir.symLink(io, secret_path_buf[0..secret_len], "root/sites/app/leak.txt", .{});

    const routes_json =
        \\{"routes":[{"host":"app.test","path_prefix":"/","static_dir":"sites/app","spa_fallback":true}]}
    ;
    try tmp.dir.writeFile(io, .{ .sub_path = "routes.json", .data = routes_json });

    var routes_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const routes_len = try tmp.dir.realPathFile(io, "routes.json", &routes_path_buf);
    const routes_path = routes_path_buf[0..routes_len];

    var root_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPathFile(io, "root", &root_path_buf);
    const static_root = root_path_buf[0..root_len];

    // 1. Fail closed when static_root is unset.
    try std.testing.expectError(error.InvalidRoute, run(std.testing.allocator, io, .{
        .port = 0,
        .routes_path = routes_path,
        .admin_token = "test-static-root-token-123456",
        .install_signal_handlers = false,
        .use_inherited_listen_fd = false,
    }));

    // 2. Serve per-route static_dir over live TLS when static_root is configured.
    var bound_port = std.atomic.Value(u16).init(0);
    var err_seen = std.atomic.Value(bool).init(false);
    var stop = std.atomic.Value(bool).init(false);

    const Runner = struct {
        io: std.Io,
        routes_path: []const u8,
        static_root: []const u8,
        bound_port: *std.atomic.Value(u16),
        err_seen: *std.atomic.Value(bool),
        stop: *const std.atomic.Value(bool),

        fn main(self: @This()) void {
            run(std.testing.allocator, self.io, .{
                .port = 0,
                .routes_path = self.routes_path,
                .static_root = self.static_root,
                .admin_token = "test-static-root-token-123456",
                .install_signal_handlers = false,
                .use_inherited_listen_fd = false,
                .bound_port = self.bound_port,
                .stop_requested = self.stop,
            }) catch {
                self.err_seen.store(true, .release);
            };
        }
    };

    const thread = try std.Thread.spawn(.{}, Runner.main, .{Runner{
        .io = io,
        .routes_path = routes_path,
        .static_root = static_root,
        .bound_port = &bound_port,
        .err_seen = &err_seen,
        .stop = &stop,
    }});
    defer thread.join();
    defer {
        stop.store(true, .release);
        beginDrain();
    }

    var spins: u32 = 0;
    while (bound_port.load(.acquire) == 0 and !err_seen.load(.acquire) and spins < 400) : (spins += 1) {
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    try std.testing.expect(!err_seen.load(.acquire));
    const port = bound_port.load(.acquire);
    try std.testing.expect(port != 0);

    const addr = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port };
    const allow_local = client.SsrfPolicy{ .allow_loopback = true };
    var wire_scratch: [16384]u8 = undefined;
    var resp_buf: [4096]u8 = undefined;

    // GET / -> index.html
    const r_idx = try client.requestTls13(io, addr, .{
        .request = .{ .host = "app.test", .path = "/", .ssrf_policy = allow_local, .read_timeout_ms = 2_000 },
        .server_name = "localhost",
        .verify_peer = false,
    }, &wire_scratch, &resp_buf);
    try std.testing.expectEqual(@as(u16, 200), r_idx.status);
    try std.testing.expectEqualStrings("<h1>SPA</h1>", r_idx.body);

    // GET /deep/spa/route -> SPA fallback index.html
    const r_spa = try client.requestTls13(io, addr, .{
        .request = .{ .host = "app.test", .path = "/deep/spa/route", .ssrf_policy = allow_local, .read_timeout_ms = 2_000 },
        .server_name = "localhost",
        .verify_peer = false,
    }, &wire_scratch, &resp_buf);
    try std.testing.expectEqual(@as(u16, 200), r_spa.status);
    try std.testing.expectEqualStrings("<h1>SPA</h1>", r_spa.body);

    // HEAD /app.js -> 200 with Content-Length: 18 and empty body on wire
    const r_head = try client.requestTls13(io, addr, .{
        .request = .{ .method = .HEAD, .host = "app.test", .path = "/app.js", .ssrf_policy = allow_local, .read_timeout_ms = 2_000 },
        .server_name = "localhost",
        .verify_peer = false,
    }, &wire_scratch, &resp_buf);
    try std.testing.expectEqual(@as(u16, 200), r_head.status);
    try std.testing.expectEqual(@as(usize, 0), r_head.body.len);

    // GET /leak.txt (symlink escape) -> 404 Not Found
    const r_leak = try client.requestTls13(io, addr, .{
        .request = .{ .host = "app.test", .path = "/leak.txt", .ssrf_policy = allow_local, .read_timeout_ms = 2_000 },
        .server_name = "localhost",
        .verify_peer = false,
    }, &wire_scratch, &resp_buf);
    try std.testing.expectEqual(@as(u16, 404), r_leak.status);
}

fn bindDetachedLoopbackTcpFd(io: std.Io) !struct { fd: i32, port: u16 } {
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 32);
    defer listener.close(io);
    const port = listener.bound_addr.port;
    const dup_fd = try core_io.listen_fds.dupFdPosix(@intCast(listener.handle()));
    return .{ .fd = dup_fd, .port = port };
}

test "HTTPS bind defaults to IPv4 loopback and rejects malformed or ambiguous overrides" {
    const t = std.testing;
    var listener = try openHttpsListener(t.io, &.{}, 0, null);
    defer listener.close(t.io);
    try t.expectEqual([4]u8{ 127, 0, 0, 1 }, listener.boundIp().ip4.bytes);
    try t.expect(listener.boundIp().getPort() != 0);
    for ([_][]const u8{ "", "example.com", "[::1]", "fe80::1%en0", "127.0.0.1:443" }) |bad| {
        try t.expectError(error.InvalidHttpsBind, openHttpsListener(t.io, &.{ .https_bind = bad }, 0, null));
    }
    try t.expectError(error.ConflictingHttpsBind, openHttpsListener(t.io, &.{ .https_bind = "::1", .h3_max = 1 }, 0, null));
    try t.expectError(error.ConflictingHttpsBind, openHttpsListener(t.io, &.{ .https_bind = "::1", .stun_max = 1 }, 0, null));
    if (comptime builtin.os.tag != .windows) {
        const fd = try core_io.listen_fds.dupFdPosix(@intCast(listener.handle()));
        try t.expectError(error.ConflictingHttpsBind, openHttpsListener(t.io, &.{ .https_bind = "::1" }, 0, fd));
        try t.expect(!core_io.listen_fds.isFdOpenPosix(fd));
    }
}

test "direct and inherited HTTPS listeners retain the same IPv6 address and ephemeral port" {
    const t = std.testing;
    var listener = openHttpsListener(t.io, &.{ .https_bind = "::1" }, 0, null) catch |err| switch (@as(anyerror, err)) {
        error.AddressUnavailable, error.AddressNotAvailable, error.NetworkUnreachable, error.AddressFamilyUnsupported => return error.SkipZigTest,
        else => return err,
    };
    defer listener.close(t.io);
    try t.expect(listener.boundIp().ip6.isLoopBack());
    try t.expect(listener.boundIp().getPort() != 0);
    if (comptime builtin.os.tag != .windows) {
        const fd = try core_io.listen_fds.dupFdPosix(@intCast(listener.handle()));
        var adopted = try openHttpsListener(t.io, &.{}, 8443, fd);
        defer adopted.close(t.io);
        try t.expectEqualDeep(listener.boundIp(), adopted.boundIp());
    }
}

test "paused startup enforces a single named listening socket and isolated managed control" {
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const t = std.testing;
    try t.expectError(error.OriginQueueRequired, run(t.allocator, t.io, .{ .disable_origin_queue = true, .drain_timeout_ms = 1000 }));
    const socket = try bindDetachedLoopbackTcpFd(t.io);
    defer core_io.listen_fds.closeFdPosix(socket.fd);
    const cfg = Config{ .start_paused = true, .admin_unix = "private.sock", .admin_token = "fixture", .routes_path = "routes.json" };
    const Set = core_io.listen_fds.ActivationSet;
    try t.expectError(error.MissingInheritedHttpsListener, validatePausedStartup(cfg, null));
    const unnamed = try Set.fromSlice(&.{.{ .fd = socket.fd }});
    try t.expectError(error.InvalidInheritedSocket, validatePausedStartup(cfg, &unnamed));
    var named = try Set.fromSlice(&.{.{ .fd = socket.fd, .name = "https" }});
    try validatePausedStartup(cfg, &named);
    inline for (.{ "admin_unix", "admin_token", "routes_path" }) |field| {
        var invalid = cfg;
        @field(invalid, field) = null;
        try t.expectError(error.InvalidPausedConfiguration, validatePausedStartup(invalid, &named));
    }
    var companion = cfg;
    companion.http_listen = "127.0.0.1:0";
    try t.expectError(error.InvalidPausedConfiguration, validatePausedStartup(companion, &named));
    var quic = cfg;
    quic.h3_max = 1;
    try t.expectError(error.InvalidPausedConfiguration, validatePausedStartup(quic, &named));
    named.markAdopted(0);
    try t.expectError(error.InvalidInheritedSocket, validatePausedStartup(cfg, &named));
}

test "stopAccepting leaves the shared listener and queued client live for a successor" {
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const t = std.testing;
    const io = t.io;
    var owner = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer owner.close(io);
    var pump = try http_server.stream_pump.HttpPump(1, 4).init(io, .{});
    defer pump.deinit();
    var peer = try core_io.os_driver.TcpStream.connectIp(io, owner.boundIp());
    defer peer.close(io);
    // The client must already be queued when the retiring pump gets its turn.
    try t.expect(owner.waitReadable(1000));
    {
        const copy = try core_io.listen_fds.dupFdPosix(@intCast(owner.handle()));
        var inherited = core_io.os_driver.TcpListener.fromInheritedFd(copy, owner.bound_addr);
        defer inherited.close(io);
        pump.stopAccepting();
        pump.stepPoll(io, &inherited, 0, 1);
        try t.expectEqual(0, pump.activeCount());
        try t.expect(core_io.listen_fds.isFdOpenPosix(copy));
    }
    var server = try owner.acceptIfReady() orelse return error.QueuedClientLost;
    defer server.close(io);
    try peer.writeAll(io, "x");
    var buf: [1]u8 = undefined;
    try t.expectEqualStrings("x", buf[0..try server.read(io, &buf)]);
}

test "explicit sockets transfer only after admission and validation, even on early startup failure" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    const t = std.testing;
    const server = try t.allocator.create(Server);
    defer t.allocator.destroy(server);
    server.init();
    const socket = try bindDetachedLoopbackTcpFd(t.io);
    const set = try core_io.listen_fds.ActivationSet.fromSlice(&.{
        .{ .fd = socket.fd, .name = "https" },
    });
    var invalid = set;
    invalid.entries[1] = invalid.entries[0];
    invalid.count = 2;
    try t.expectError(error.InvalidFd, server.run(t.allocator, t.io, .{ .inherited_fds = invalid }));
    try t.expect(core_io.listen_fds.isFdOpenPosix(socket.fd));
    invalid.entries[1].fd = try core_io.listen_fds.dupFdPosix(socket.fd);
    core_io.listen_fds.closeFdPosix(invalid.entries[1].fd);
    try t.expectError(error.InvalidFd, server.run(t.allocator, t.io, .{ .inherited_fds = invalid, .cors_origin = "" }));
    try t.expect(core_io.listen_fds.isFdOpenPosix(socket.fd));
    {
        try server.control.lifecycle.enter();
        defer server.control.lifecycle.leave();
        try t.expectError(error.AlreadyRunning, server.run(t.allocator, t.io, .{ .inherited_fds = set }));
        try t.expect(core_io.listen_fds.isFdOpenPosix(socket.fd));
    }
    try t.expectError(error.EmptyCorsOrigin, server.run(t.allocator, t.io, .{
        .inherited_fds = set,
        .cors_origin = "",
    }));
    try t.expect(!core_io.listen_fds.isFdOpenPosix(socket.fd));
}

test "caller-owned server recovers from failed startup and adopts only explicit listeners" {
    if (!build_options.enable_tls or builtin.os.tag == .windows) return error.SkipZigTest;
    const io = std.testing.io;
    const server = try std.testing.allocator.create(Server);
    defer std.testing.allocator.destroy(server);
    server.init();
    const stop = std.atomic.Value(bool).init(true);
    var port = std.atomic.Value(u16).init(0);
    const consumed = inherited_listen_fd_consumed.load(.acquire);
    try std.testing.expectError(error.InvalidHttpListenAddress, server.run(std.testing.allocator, io, .{
        .port = 0,
        .bound_port = &port,
        .admin_listen = "127.0.0.1:0",
        .http_listen = "bad-address",
        .stop_requested = &stop,
    }));
    try std.testing.expectEqual(0, port.load(.acquire));
    const socket = try bindDetachedLoopbackTcpFd(io);
    const set = try core_io.listen_fds.ActivationSet.fromSlice(&.{
        .{ .fd = socket.fd, .name = "https" },
    });
    try server.run(std.testing.allocator, io, .{
        .port = 0,
        .bound_port = &port,
        .admin_listen = "127.0.0.1:0",
        .http_listen = "127.0.0.1:0",
        .inherited_fds = set,
        .stop_requested = &stop,
    });
    try std.testing.expectEqual(socket.port, port.load(.acquire));
    try std.testing.expectEqual(consumed, inherited_listen_fd_consumed.load(.acquire));
}

test "ingress.run adopts named LISTEN_FDS (https, http, admin) and closes unused fds" {
    if (!build_options.enable_tls or builtin.os.tag == .windows) return;
    state.initGlobalDefaults();
    defer state.initGlobalDefaults();
    const io = std.testing.io;

    const https_sock = try bindDetachedLoopbackTcpFd(io);
    const http_sock = try bindDetachedLoopbackTcpFd(io);
    const admin_sock = try bindDetachedLoopbackTcpFd(io);
    const unused_sock = try bindDetachedLoopbackTcpFd(io);

    const set = try core_io.listen_fds.ActivationSet.fromSlice(&.{
        .{ .fd = https_sock.fd, .name = "https" },
        .{ .fd = http_sock.fd, .name = "http" },
        .{ .fd = admin_sock.fd, .name = "admin" },
        .{ .fd = unused_sock.fd, .name = "unused-extra" },
    });

    var bound_port = std.atomic.Value(u16).init(0);
    var http_port = std.atomic.Value(u16).init(0);
    var admin_port = std.atomic.Value(u16).init(0);
    var err_seen = std.atomic.Value(bool).init(false);
    var stop = std.atomic.Value(bool).init(false);

    const Runner = struct {
        io: std.Io,
        set: core_io.listen_fds.ActivationSet,
        bound_port: *std.atomic.Value(u16),
        http_port: *std.atomic.Value(u16),
        admin_port: *std.atomic.Value(u16),
        err_seen: *std.atomic.Value(bool),
        stop: *const std.atomic.Value(bool),

        fn runThread(ctx: @This()) void {
            run(std.testing.allocator, ctx.io, .{
                .port = 0,
                .admin_token = "handover-secret",
                .install_signal_handlers = false,
                .use_inherited_listen_fd = false,
                .inherited_fds = ctx.set,
                .bound_port = ctx.bound_port,
                .http_bound_port = ctx.http_port,
                .admin_bound_port = ctx.admin_port,
                .stop_requested = ctx.stop,
            }) catch {
                ctx.err_seen.store(true, .release);
            };
        }
    };

    const thread = try std.Thread.spawn(.{}, Runner.runThread, .{Runner{
        .io = io,
        .set = set,
        .bound_port = &bound_port,
        .http_port = &http_port,
        .admin_port = &admin_port,
        .err_seen = &err_seen,
        .stop = &stop,
    }});
    defer thread.join();
    defer {
        stop.store(true, .release);
        beginDrain();
    }

    var spins: u32 = 0;
    while ((bound_port.load(.acquire) == 0 or http_port.load(.acquire) == 0 or admin_port.load(.acquire) == 0) and !err_seen.load(.acquire) and spins < 400) : (spins += 1) {
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    try std.testing.expect(!err_seen.load(.acquire));
    try std.testing.expectEqual(https_sock.port, bound_port.load(.acquire));
    try std.testing.expectEqual(http_sock.port, http_port.load(.acquire));
    try std.testing.expectEqual(admin_sock.port, admin_port.load(.acquire));

    // Unused descriptor must have been closed before entering the event loop.
    try std.testing.expect(!core_io.listen_fds.isFdOpenPosix(unused_sock.fd));

    // Companion plain-HTTP inherited fd serves 308 redirect to inherited HTTPS port.
    {
        const http_addr = std.Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = http_sock.port } };
        var conn = try core_io.os_driver.TcpStream.connectIp(io, http_addr);
        defer conn.close(io);
        try conn.writeAll(io, "GET /hello HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n");
        var buf: [1024]u8 = undefined;
        var n: usize = 0;
        while (n < buf.len) {
            const got = conn.read(io, buf[n..]) catch break;
            if (got == 0) break;
            n += got;
        }
        try std.testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 308 Permanent Redirect\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "https://example.test:") != null);
    }

    // Isolated admin inherited fd serves /admin/health and triggers clean drain via /admin/drain.
    const admin_addr = std.Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = admin_sock.port } };
    {
        var conn = try core_io.os_driver.TcpStream.connectIp(io, admin_addr);
        defer conn.close(io);
        try conn.writeAll(io, "GET /admin/health HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer handover-secret\r\n\r\n");
        var buf: [2048]u8 = undefined;
        var n: usize = 0;
        while (n < buf.len) {
            const got = conn.read(io, buf[n..]) catch break;
            if (got == 0) break;
            n += got;
        }
        try std.testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "\"status\":\"ok\"") != null);
    }
    {
        var conn = try core_io.os_driver.TcpStream.connectIp(io, admin_addr);
        defer conn.close(io);
        try conn.writeAll(io, "POST /admin/drain HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer handover-secret\r\n\r\n");
        var buf: [2048]u8 = undefined;
        var n: usize = 0;
        while (n < buf.len) {
            const got = conn.read(io, buf[n..]) catch break;
            if (got == 0) break;
            n += got;
        }
        try std.testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 200 OK\r\n"));
    }
}

test "zero-downtime socket handover: old instance drains while new instance accepts queued connections" {
    if (!build_options.enable_tls or builtin.os.tag == .windows) return;
    state.initGlobalDefaults();
    defer state.initGlobalDefaults();
    const io = std.testing.io;

    // Supervisor binds the listening sockets once and hands dup'd descriptors to each generation.
    const supervisor_https = try bindDetachedLoopbackTcpFd(io);
    defer core_io.listen_fds.closeFdPosix(supervisor_https.fd);
    const supervisor_http = try bindDetachedLoopbackTcpFd(io);
    defer core_io.listen_fds.closeFdPosix(supervisor_http.fd);

    const dup_https_a = try core_io.listen_fds.dupFdPosix(supervisor_https.fd);
    const dup_http_a = try core_io.listen_fds.dupFdPosix(supervisor_http.fd);

    const Runner = struct {
        io: std.Io,
        set: core_io.listen_fds.ActivationSet,
        bound_port: *std.atomic.Value(u16),
        http_port: *std.atomic.Value(u16),
        err_seen: *std.atomic.Value(bool),
        stop: *const std.atomic.Value(bool),

        fn runThread(ctx: @This()) void {
            run(std.testing.allocator, ctx.io, .{
                .port = 0,
                .install_signal_handlers = false,
                .use_inherited_listen_fd = false,
                .inherited_fds = ctx.set,
                .bound_port = ctx.bound_port,
                .http_bound_port = ctx.http_port,
                .stop_requested = ctx.stop,
            }) catch {
                ctx.err_seen.store(true, .release);
            };
        }
    };

    const http_addr = std.Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = supervisor_http.port } };

    // Generation A adopts the sockets, serves a live request, then drains and exits.
    {
        const set_a = try core_io.listen_fds.ActivationSet.fromSlice(&.{
            .{ .fd = dup_https_a, .name = "https" },
            .{ .fd = dup_http_a, .name = "http" },
        });
        var bound_port = std.atomic.Value(u16).init(0);
        var http_port = std.atomic.Value(u16).init(0);
        var err_seen = std.atomic.Value(bool).init(false);
        var stop = std.atomic.Value(bool).init(false);

        const thread_a = try std.Thread.spawn(.{}, Runner.runThread, .{Runner{
            .io = io,
            .set = set_a,
            .bound_port = &bound_port,
            .http_port = &http_port,
            .err_seen = &err_seen,
            .stop = &stop,
        }});
        defer thread_a.join();
        defer {
            stop.store(true, .release);
            beginDrain();
        }

        var spins: u32 = 0;
        while ((bound_port.load(.acquire) == 0 or http_port.load(.acquire) == 0) and !err_seen.load(.acquire) and spins < 400) : (spins += 1) {
            try io.sleep(.fromMilliseconds(5), .awake);
        }
        try std.testing.expect(!err_seen.load(.acquire));

        var conn_a = try core_io.os_driver.TcpStream.connectIp(io, http_addr);
        defer conn_a.close(io);
        try conn_a.writeAll(io, "GET /gen-a HTTP/1.1\r\nHost: handover.test\r\nConnection: close\r\n\r\n");
        var buf: [1024]u8 = undefined;
        var n: usize = 0;
        while (n < buf.len) {
            const got = conn_a.read(io, buf[n..]) catch break;
            if (got == 0) break;
            n += got;
        }
        try std.testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 308 Permanent Redirect\r\n"));
        beginDrain();
    }

    // While no worker process is active, a client connects to the supervisor-held socket;
    // the kernel accept queue holds it without ECONNREFUSED until Generation B starts.
    var queued_conn = try core_io.os_driver.TcpStream.connectIp(io, http_addr);
    defer queued_conn.close(io);
    try queued_conn.writeAll(io, "GET /gen-b HTTP/1.1\r\nHost: handover.test\r\nConnection: close\r\n\r\n");

    const dup_https_b = try core_io.listen_fds.dupFdPosix(supervisor_https.fd);
    const dup_http_b = try core_io.listen_fds.dupFdPosix(supervisor_http.fd);

    {
        const set_b = try core_io.listen_fds.ActivationSet.fromSlice(&.{
            .{ .fd = dup_https_b, .name = "https" },
            .{ .fd = dup_http_b, .name = "http" },
        });
        var bound_port = std.atomic.Value(u16).init(0);
        var http_port = std.atomic.Value(u16).init(0);
        var err_seen = std.atomic.Value(bool).init(false);
        var stop = std.atomic.Value(bool).init(false);

        const thread_b = try std.Thread.spawn(.{}, Runner.runThread, .{Runner{
            .io = io,
            .set = set_b,
            .bound_port = &bound_port,
            .http_port = &http_port,
            .err_seen = &err_seen,
            .stop = &stop,
        }});
        defer thread_b.join();
        defer {
            stop.store(true, .release);
            beginDrain();
        }

        var spins: u32 = 0;
        while ((bound_port.load(.acquire) == 0 or http_port.load(.acquire) == 0) and !err_seen.load(.acquire) and spins < 400) : (spins += 1) {
            try io.sleep(.fromMilliseconds(5), .awake);
        }
        try std.testing.expect(!err_seen.load(.acquire));

        var buf: [1024]u8 = undefined;
        var n: usize = 0;
        while (n < buf.len) {
            const got = queued_conn.read(io, buf[n..]) catch break;
            if (got == 0) break;
            n += got;
        }
        try std.testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 308 Permanent Redirect\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "/gen-b") != null);
        beginDrain();
    }
}

test "inherited activation rejects mismatched socket transport and closes unused quic fd when h3_max is zero" {
    if (!build_options.enable_tls or builtin.os.tag == .windows) return;
    state.initGlobalDefaults();
    defer state.initGlobalDefaults();
    const io = std.testing.io;

    // Passing a UDP socket labeled "https" must fail closed with InvalidInheritedSocket.
    {
        const udp_rc = std.posix.system.socket(std.posix.AF.INET, std.posix.SOCK.DGRAM, 0);
        try std.testing.expectEqual(std.posix.E.SUCCESS, std.posix.errno(udp_rc));
        const udp_fd: i32 = @intCast(udp_rc);
        var sin = std.posix.sockaddr.in{
            .family = std.posix.AF.INET,
            .port = 0,
            .addr = @bitCast([4]u8{ 127, 0, 0, 1 }),
        };
        try std.testing.expectEqual(
            std.posix.E.SUCCESS,
            std.posix.errno(std.posix.system.bind(udp_fd, @ptrCast(&sin), @sizeOf(std.posix.sockaddr.in))),
        );
        const set = try core_io.listen_fds.ActivationSet.fromSlice(&.{
            .{ .fd = udp_fd, .name = "https" },
        });
        try std.testing.expectError(error.InvalidInheritedSocket, run(std.testing.allocator, io, .{
            .port = 0,
            .install_signal_handlers = false,
            .use_inherited_listen_fd = false,
            .inherited_fds = set,
        }));
        try std.testing.expect(!core_io.listen_fds.isFdOpenPosix(udp_fd));
    }

    // Legacy unit name (role .unknown) falls back by transport for HTTPS, and an
    // inherited QUIC fd is closed immediately when h3_max == 0.
    {
        const https_sock = try bindDetachedLoopbackTcpFd(io);
        const udp_rc = std.posix.system.socket(std.posix.AF.INET, std.posix.SOCK.DGRAM, 0);
        try std.testing.expectEqual(std.posix.E.SUCCESS, std.posix.errno(udp_rc));
        const quic_fd: i32 = @intCast(udp_rc);
        var sin = std.posix.sockaddr.in{
            .family = std.posix.AF.INET,
            .port = 0,
            .addr = @bitCast([4]u8{ 127, 0, 0, 1 }),
        };
        try std.testing.expectEqual(
            std.posix.E.SUCCESS,
            std.posix.errno(std.posix.system.bind(quic_fd, @ptrCast(&sin), @sizeOf(std.posix.sockaddr.in))),
        );
        const set = try core_io.listen_fds.ActivationSet.fromSlice(&.{
            .{ .fd = https_sock.fd, .name = "sluice.socket" },
            .{ .fd = quic_fd, .name = "quic" },
        });
        var bound_port = std.atomic.Value(u16).init(0);
        var err_seen = std.atomic.Value(bool).init(false);
        var stop = std.atomic.Value(bool).init(false);

        const Ctx = struct {
            io: std.Io,
            set: core_io.listen_fds.ActivationSet,
            bound_port: *std.atomic.Value(u16),
            err_seen: *std.atomic.Value(bool),
            stop: *const std.atomic.Value(bool),
            fn main(ctx: @This()) void {
                run(std.testing.allocator, ctx.io, .{
                    .port = 0,
                    .h3_max = 0,
                    .install_signal_handlers = false,
                    .use_inherited_listen_fd = false,
                    .inherited_fds = ctx.set,
                    .bound_port = ctx.bound_port,
                    .stop_requested = ctx.stop,
                }) catch {
                    ctx.err_seen.store(true, .release);
                };
            }
        };

        const th = try std.Thread.spawn(.{}, Ctx.main, .{Ctx{
            .io = io,
            .set = set,
            .bound_port = &bound_port,
            .err_seen = &err_seen,
            .stop = &stop,
        }});
        defer th.join();
        defer {
            stop.store(true, .release);
            beginDrain();
        }

        var spins: u32 = 0;
        while (bound_port.load(.acquire) == 0 and !err_seen.load(.acquire) and spins < 400) : (spins += 1) {
            try io.sleep(.fromMilliseconds(5), .awake);
        }
        try std.testing.expect(!err_seen.load(.acquire));
        try std.testing.expectEqual(https_sock.port, bound_port.load(.acquire));
        // Unused QUIC fd must already be closed while the server is running.
        try std.testing.expect(!core_io.listen_fds.isFdOpenPosix(quic_fd));
        beginDrain();
    }
}

test "TLS minimum version parses only 1.2 and 1.3 and defaults to TLS 1.3" {
    const t = std.testing;
    try t.expectEqual(TlsMinVersion.tls1_3, (Config{}).tls_min_version);
    try t.expectEqual(TlsMinVersion.tls1_2, try parseTlsMinVersion("1.2"));
    try t.expectEqual(TlsMinVersion.tls1_3, try parseTlsMinVersion("1.3"));
    for ([_][]const u8{ "", "1.1", "1.0", "1.4", "1", "tls1.2", "TLS1.3", "1.2 ", " 1.3", "1.20", "12", "1,2" }) |bad| {
        try t.expectError(error.InvalidTlsMinVersion, parseTlsMinVersion(bad));
    }
    for ([_]TlsMinVersion{ .tls1_2, .tls1_3 }) |version| {
        try t.expectEqual(version, try parseTlsMinVersion(formatTlsMinVersion(version)));
    }
}
