//! sluice-server: Direct-TLS 1.3 HTTP/1.1, HTTP/2, HTTP/3, WebSocket/SSE, and reverse-proxy server.

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const core_io = @import("core_io");
const tls = @import("tls");
const pki = @import("pki");
const acme = @import("acme");
const webrtc = @import("webrtc");
const http_wire = @import("http_wire");
const http_middleware = @import("http_middleware");
const http_server = @import("http_server");
const telemetry = @import("telemetry");

const c = http_wire.c_cores.c;

const state = @import("server_state.zig");
const admin_handlers = @import("admin_handlers.zig");
const endpoints = @import("endpoints.zig");
const proxy_relay = @import("proxy_relay.zig");
const acme_tls = @import("acme_tls.zig");
const dispatch = @import("dispatch.zig");

fn handleShutdownSignal(_: std.posix.SIG) callconv(.c) void {
    state.global_draining.store(true, .release);
    const fd = state.global_listen_fd.swap(-1, .acq_rel);
    if (fd >= 0) {
        _ = std.posix.system.close(fd);
    }
}

fn installShutdownSignals() void {
    if (builtin.os.tag == .windows) return;
    const act = std.posix.Sigaction{
        .handler = .{ .handler = handleShutdownSignal },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.TERM, &act, null);
    std.posix.sigaction(std.posix.SIG.INT, &act, null);
}

fn detectInheritedListenFd() ?i32 {
    if (builtin.os.tag == .windows) return null;
    const raw_fds = std.c.getenv("LISTEN_FDS") orelse return null;
    const raw_pid = std.c.getenv("LISTEN_PID");
    const fds_slice = std.mem.span(raw_fds);
    const pid_slice: ?[]const u8 = if (raw_pid) |p| std.mem.span(p) else null;
    const self_pid: i32 = @intCast(std.c.getpid());
    const range = (core_io.listen_fds.parseEnv(@intCast(self_pid), pid_slice, fds_slice) catch return null) orelse return null;
    if (range.count == 0) return null;
    return range.fdAt(0);
}

/// Returns the value for the option just read, or null when the arguments end.
/// Values are otherwise returned as given, including ones that begin with '-';
/// an identity-source option in that position is refused with error.MissingOptionValue instead of being accepted as an operand.
pub fn nextOperand(args: anytype) error{MissingOptionValue}!?[]const u8 {
    const operand = args.next() orelse return null;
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

pub fn main(init: std.process.Init) !void {
    // Deferred first so it runs last: after the UDP worker cancel defers below,
    // and before the runtime restores signal dispositions when main returns.
    const cancelation_mask = CancelationSignalMask.unblock();
    defer cancelation_mask.restore();
    const io = init.io;
    state.initGlobalDefaults();

    var port: u16 = 8443;
    var max_requests: u32 = 0;
    var workers: u32 = 1;
    var h3_max: u32 = 0;
    var stun_max: u32 = 0;
    var stun_port: u16 = webrtc.default_media_port_base;
    var rate_limit_burst: u32 = 0;
    var proxy_v2 = false;
    var show_help = false;
    var cert_dir: ?[]const u8 = null;
    var mtls_dir: ?[]const u8 = null;
    var mtls_provisioned_dir: ?[]const u8 = null;
    var static_dir: ?[]const u8 = null;
    var cors_origin: ?[]const u8 = null;
    var origin_queue_prototype = false;
    var disable_origin_queue = false;
    var routes_path: ?[]const u8 = null;
    var config_path: ?[]const u8 = null;
    var cli_upstream: ?[]const u8 = null;
    var acme_server: ?[]const u8 = null;
    var acme_domain: []const u8 = "localhost";
    var io_timeout_ms: u32 = 5_000;
    var max_body_bytes: u32 = 12_288;
    var admin_token: ?[]const u8 = null;
    var admin_token_path: ?[]const u8 = null;
    var h3_probe_port: ?u16 = null;
    var h3_probe_path: []const u8 = "/healthz";
    var otlp_endpoint: ?[]const u8 = null;
    var otlp_timeout_ms: u32 = 2_000;
    var unknown_sni: http_server.tls_filter.UnknownSniPolicy = .default_certificate;

    // Parsed once. Option values point into the iterator's storage on
    // Windows, so it lives until main returns, after every consumer.
    var args = try init.minimal.args.iterateAllocator(init.gpa);
    defer args.deinit();
    _ = args.next();
    var first_arg = true;
    while (args.next()) |arg| {
        if (first_arg and std.mem.eql(u8, arg, state.otlp_resolve_subcommand)) {
            const host = args.next() orelse return error.MissingResolverHost;
            const lifetime_ms = args.next() orelse return error.MissingResolverLifetime;
            if (args.next() != null) return error.UnexpectedArgument;
            return telemetry.otlp_resolve.helperMain(io, host, lifetime_ms);
        }
        if (first_arg and std.mem.eql(u8, arg, "routes")) {
            if (!std.mem.eql(u8, args.next() orelse "", "diff")) return error.ExpectedRoutesDiff;
            const old = args.next() orelse return error.MissingOldTable;
            const new = args.next() orelse return error.MissingCandidateTable;
            if (args.next() != null) return error.UnexpectedArgument;
            return state.routes.offlineDiff(init, old, new);
        }
        first_arg = false;
        // Every error below is an option without a usable value.
        errdefer std.debug.print("{s} requires a value\n", .{arg});
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            show_help = true;
        } else if (std.mem.eql(u8, arg, "--port")) {
            if (try nextOperand(&args)) |p_str| port = std.fmt.parseInt(u16, p_str, 10) catch 8443;
        } else if (std.mem.eql(u8, arg, "--workers")) {
            if (try nextOperand(&args)) |w_str| {
                const parsed = std.fmt.parseInt(u32, w_str, 10) catch 1;
                workers = std.math.clamp(parsed, 1, state.workers_max);
            }
        } else if (std.mem.eql(u8, arg, "--max-requests")) {
            if (try nextOperand(&args)) |n_str| max_requests = std.fmt.parseInt(u32, n_str, 10) catch 0;
        } else if (std.mem.eql(u8, arg, "--h3-once")) {
            h3_max = 1;
        } else if (std.mem.eql(u8, arg, "--h3-max")) {
            if (try nextOperand(&args)) |h_str| h3_max = std.fmt.parseInt(u32, h_str, 10) catch 0;
        } else if (std.mem.eql(u8, arg, "--stun-max")) {
            if (try nextOperand(&args)) |s_str| stun_max = std.fmt.parseInt(u32, s_str, 10) catch 0;
        } else if (std.mem.eql(u8, arg, "--stun-port")) {
            if (try nextOperand(&args)) |sp_str| stun_port = std.fmt.parseInt(u16, sp_str, 10) catch webrtc.default_media_port_base;
        } else if (std.mem.eql(u8, arg, "--rate-limit")) {
            if (try nextOperand(&args)) |r_str| rate_limit_burst = std.fmt.parseInt(u32, r_str, 10) catch 0;
        } else if (std.mem.eql(u8, arg, "--proxy-v2")) {
            proxy_v2 = true;
        } else if (std.mem.eql(u8, arg, "--cors-origin")) {
            const value = args.next() orelse return error.MissingCorsOrigin;
            if (value.len != 0 and value[0] == '-') return error.MissingCorsOrigin;
            cors_origin = value;
        } else if (std.mem.eql(u8, arg, "--static-dir")) {
            static_dir = try nextOperand(&args);
        } else if (std.mem.eql(u8, arg, "--cert-dir")) {
            const value = args.next() orelse return error.MissingCertDir;
            if (value.len == 0 or value[0] == '-') return error.MissingCertDir;
            cert_dir = value;
        } else if (std.mem.eql(u8, arg, "--mtls-dir")) {
            const value = args.next() orelse return error.MissingMtlsDir;
            if (value.len == 0 or value[0] == '-') return error.MissingMtlsDir;
            mtls_dir = value;
        } else if (std.mem.eql(u8, arg, "--mtls-provisioned-dir")) {
            const dir_arg = args.next() orelse return error.MissingMtlsProvisionedDir;
            if (dir_arg.len == 0) return error.EmptyMtlsProvisionedDir;
            if (dir_arg[0] == '-') return error.MissingMtlsProvisionedDir;
            mtls_provisioned_dir = dir_arg;
        } else if (std.mem.eql(u8, arg, "--origin-queue-prototype")) {
            origin_queue_prototype = true;
        } else if (std.mem.eql(u8, arg, "--disable-origin-queue")) {
            disable_origin_queue = true;
        } else if (std.mem.eql(u8, arg, "--routes-file")) {
            routes_path = try nextOperand(&args) orelse return error.MissingRouteTable;
        } else if (std.mem.eql(u8, arg, "--config")) {
            config_path = try nextOperand(&args);
        } else if (std.mem.eql(u8, arg, "--upstream")) {
            cli_upstream = try nextOperand(&args);
        } else if (std.mem.eql(u8, arg, "--acme-server")) {
            const value = args.next() orelse return error.MissingAcmeServer;
            if (value.len == 0 or value[0] == '-') return error.MissingAcmeServer;
            acme_server = value;
        } else if (std.mem.eql(u8, arg, "--acme-domain")) {
            if (try nextOperand(&args)) |d| acme_domain = d;
        } else if (std.mem.eql(u8, arg, "--io-timeout-ms")) {
            if (try nextOperand(&args)) |t_str| {
                io_timeout_ms = std.fmt.parseInt(u32, t_str, 10) catch 5_000;
            }
        } else if (std.mem.eql(u8, arg, "--max-body-bytes")) {
            if (try nextOperand(&args)) |b_str| max_body_bytes = std.fmt.parseInt(u32, b_str, 10) catch 12_288;
        } else if (std.mem.eql(u8, arg, "--admin-token-file")) {
            admin_token_path = try nextOperand(&args) orelse return error.MissingAdminTokenFile;
        } else if (std.mem.eql(u8, arg, "--admin-token")) {
            admin_token = try nextOperand(&args) orelse return error.MissingAdminToken;
            if (admin_token.?.len == 0) return error.EmptyAdminToken;
        } else if (std.mem.eql(u8, arg, "--h3-probe")) {
            if ((try nextOperand(&args))) |p_str| h3_probe_port = std.fmt.parseInt(u16, p_str, 10) catch null;
            if ((try nextOperand(&args))) |path_str| h3_probe_path = path_str;
        } else if (std.mem.eql(u8, arg, "--otlp-endpoint")) {
            otlp_endpoint = (try nextOperand(&args)) orelse return error.MissingOtlpEndpoint;
        } else if (std.mem.eql(u8, arg, "--otlp-timeout-ms")) {
            const t_str = (try nextOperand(&args)) orelse return error.MissingOtlpTimeout;
            otlp_timeout_ms = std.fmt.parseInt(u32, t_str, 10) catch return error.InvalidOtlpTimeout;
            if (otlp_timeout_ms == 0) return error.InvalidOtlpTimeout;
        } else if (std.mem.eql(u8, arg, "--unknown-sni")) {
            const policy_str = (try nextOperand(&args)) orelse return error.MissingUnknownSniPolicy;
            unknown_sni = try state.sni.parseUnknownSniPolicy(policy_str);
        }
    }

    if (cors_origin) |origin| try endpoints.checkConfiguredCorsOrigin(origin);
    try state.sni.validateUnknownSniStartup(unknown_sni, h3_max);
    if (show_help) {
        std.debug.print(
            "sluice-server — TlsPump-powered single-binary direct-TLS 1.3 (TCP h2+h1+ws+sse, UDP h3+stun, ACME hot-swap, mTLS, Proxy, Static, Admin) server\n" ++
                "Usage: sluice-server routes diff OLD.json NEW.json\n" ++
                "       sluice-server [--routes-file TABLE.json --admin-token TOKEN] [--origin-queue-prototype]\n" ++
                "       sluice-server [--port <port>] [--workers <1..16>] [--max-requests <n>] [--h3-max <n>]\n" ++
                "                     [--stun-max <n>] [--stun-port <port>] [--static-dir <dir>] [--rate-limit <burst>]\n" ++
                "                     [--cors-origin <origin>] [--proxy-v2] [--cert-dir <dir>]\n" ++
                "                     [--mtls-dir <dir> | --mtls-provisioned-dir <dir>]\n" ++
                "                     [--config <sluice.json>] [--upstream <host:port>] [--acme-server <host:port>]\n" ++
                "                     [--acme-domain <host>] [--admin-token <token> | --admin-token-file <file>] [--h3-probe <port> <path>]\n" ++
                "                     [--otlp-endpoint http[s]://<host>[:port][/path]] [--otlp-timeout-ms <n>]\n" ++
                "                     [--unknown-sni <default|reject-uncovered>]\n" ++
                "  --unknown-sni      TCP TLS unknown-SNI policy (cannot combine non-default with --h3-max > 0)\n" ++
                "  --cors-origin      one exact origin or *, printable ASCII without spaces, at most {d} bytes\n" ++
                "  --mtls-dir              generate a loopback test CA, server identity and client identity into <dir>\n" ++
                "  --mtls-provisioned-dir  read ca.pem (client CA), server.crt (leaf and issuers) and server.key from <dir>;\n" ++
                "                          nothing is generated or written there\n",
            .{endpoints.cors_origin_bytes_max},
        );
        return;
    }

    if (!build_options.enable_tls) {
        std.debug.print("sluice-server requires -Dprofile=tls, h2, or full (AWS-LC TLS 1.3)\n", .{});
        return;
    }

    var token_storage: ?[]u8 = null;
    defer if (token_storage) |bytes| {
        std.crypto.secureZero(u8, bytes);
        init.gpa.free(bytes);
    };
    if (admin_token_path) |path| {
        if (admin_token != null) return error.ConflictingAdminCredentials;
        token_storage = try std.Io.Dir.cwd().readFileAlloc(io, path, init.gpa, .limited(http_wire.header_bytes_max));
        admin_token = std.mem.trimEnd(u8, token_storage.?, "\r\n");
        if (admin_token.?.len == 0) return error.EmptyAdminToken;
    }
    if (admin_token) |token| {
        if (!state.admin_policy.validToken(token)) return error.InvalidAdminToken;
    }

    if (h3_probe_port) |target_port| {
        const res = try http_wire.quic_h3.h3GetWithOptions(io, target_port, h3_probe_path, .{
            .verify_peer = false,
            .insecure_skip_verify = true,
        });
        std.debug.print("HTTP/3 {s} {s}\n", .{ res.status[0..res.status_len], res.body[0..res.body_len] });
        return;
    }

    if (config_path) |cpath| {
        var cfg_buf: [16384]u8 = undefined;
        const raw_cfg = try std.Io.Dir.cwd().readFile(io, cpath, &cfg_buf);
        state.global_proxy_config = try http_server.proxy.ProxyConfig.parseJson(raw_cfg);
        if (state.global_proxy_config.listen_port) |p| port = p;
        if (state.global_proxy_config.workers) |w| workers = std.math.clamp(w, 1, state.workers_max);
        if (cert_dir == null and state.global_proxy_config.cert_dir.len > 0) cert_dir = state.global_proxy_config.cert_dir.slice();
        if (static_dir == null and state.global_proxy_config.static_dir.len > 0) static_dir = state.global_proxy_config.static_dir.slice();
        if (cors_origin == null and state.global_proxy_config.cors_origin.len > 0) {
            const origin = state.global_proxy_config.cors_origin.slice();
            try endpoints.checkConfiguredCorsOrigin(origin);
            cors_origin = origin;
        }
    }
    if (mtls_provisioned_dir != null) {
        if (mtls_dir != null) return error.ConflictingMtlsDirectories;
        if (cert_dir != null or acme_server != null) return error.ConflictingCertificateSources;
    }
    if (cli_upstream) |up_spec| {
        const hp = try http_server.proxy.parseHostPort(up_spec);
        try state.global_proxy_config.addRoute("*", "/", hp.host, hp.port, false);
    }

    if (routes_path) |path| {
        if (state.global_proxy_config.route_count != 0) return error.CompetingProxyTables;
        if (admin_token == null or admin_token.?.len == 0) return error.ManagedRoutesRequireAdminToken;
        const raw = try state.routes.readDocument(init.gpa, io, path);
        defer init.gpa.free(raw);
        var why: ?http_server.route_preview.Diagnostic = null;
        state.managed_routes = state.routes.Control.init(init.gpa, io, path, raw, &why) catch |err| {
            if (why) |v| std.debug.print("route {d}: {s}\n", .{ v.route_index, v.reason });
            return err;
        };
    }
    defer if (state.managed_routes) |*control| control.deinit();
    state.installRouteMeters();

    // The resolver helper re-executes this binary. On Linux `/proc/self/exe`
    // still names the running image after the file is replaced on disk.
    var self_exe_buf: [std.fs.max_path_bytes]u8 = undefined;
    const self_exe: []const u8 = if (builtin.os.tag == .linux)
        "/proc/self/exe"
    else if (otlp_endpoint != null)
        self_exe_buf[0..try std.process.executablePath(io, &self_exe_buf)]
    else
        "";
    const otlp_resolver_command = [_][]const u8{ self_exe, state.otlp_resolve_subcommand };
    // Declared before the listeners so its shutdown runs after every request path stops.
    var otlp_worker: ?std.Io.Future(void) = null;
    defer if (otlp_worker) |*worker| {
        const exporter = state.global_span_exporter.?;
        exporter.shutdown(io, worker);
        state.global_span_exporter = null;
        init.gpa.destroy(exporter);
    };
    if (otlp_endpoint) |text| {
        const endpoint = try telemetry.otlp_export.Endpoint.parse(text);
        const exporter = try init.gpa.create(state.SpanExporter);
        errdefer init.gpa.destroy(exporter);
        try exporter.configure(init.gpa, endpoint, .{
            .attempt_timeout_ms = otlp_timeout_ms,
            .shutdown_timeout_ms = otlp_timeout_ms,
            .resolver_command = &otlp_resolver_command,
            .resolver_environ = init.minimal.environ,
        });
        otlp_worker = try io.concurrent(state.SpanExporter.run, .{ exporter, io });
        state.global_span_exporter = exporter;
        std.debug.print("sluice-server exporting spans to {s} (OTLP/HTTP JSON)\n", .{text});
    }

    const handoff = proxy_relay.QueuedProxyHandoff{ .io = io, .pump = &state.global_pump };
    const effective_io_timeout_ms: u32 = if (io_timeout_ms > 0) io_timeout_ms else proxy_relay.default_io_timeout_ms;
    if (!disable_origin_queue and (origin_queue_prototype or state.managed_routes != null or state.global_proxy_config.route_count > 0)) {
        const scheduler = try init.gpa.create(state.origin_queue.Scheduler);
        scheduler.* = .{
            .timeout_ns = @as(i64, effective_io_timeout_ms) * std.time.ns_per_ms,
            .connect_timeout_ns = @as(i64, @min(effective_io_timeout_ms, proxy_relay.default_connect_timeout_ms)) * std.time.ns_per_ms,
        };
        state.queued_origins = scheduler;
    }
    defer if (state.queued_origins) |scheduler| {
        scheduler.deinit(handoff);
        init.gpa.destroy(scheduler);
        state.queued_origins = null;
    };

    state.global_webrtc_session.local_port = stun_port;
    state.global_workers_configured = @intCast(workers);

    if (rate_limit_burst > 0) {
        state.global_rate_limiter = http_middleware.TokenBucketTable(64).init(rate_limit_burst, 1);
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
    const pump = &state.global_pump;
    try pump.initInPlace(io, .{
        .cacert_pem_path = cacert_pem_path,
        .cert_pem_path = cert_pem_path,
        .key_pem_path = key_pem_path,
        .idle_timeout_ns = @as(i64, io_timeout_ms) * 1_000_000,
        .max_body_bytes = effective_max_body_bytes,
        .enable_h2 = build_options.enable_h2,
        .unknown_sni = unknown_sni,
    });
    defer pump.deinit();
    if (provisioned_identity) |*identity| {
        defer {
            identity.deinit();
            provisioned_identity = null;
        }
        state.global_provisioned = .{
            .generation = try pump.filter_ctx.reloadServerCredentials(identity.ctx),
            .leaf_sha256 = identity.leaf_sha256,
            .client_ca_sha256 = identity.client_ca_sha256,
        };
    }
    const require_client_cert = cacert_pem_path != null or mtls_provisioned_dir != null;
    pump.setStreamRequestBodies(state.queued_origins != null);
    if (proxy_v2) {
        pump.setProxyV2Mode(.required);
        // Trust loopback proxy peers (127.0.0.0/8) on the local listener by default.
        try pump.allowTrustedProxyIpv4(.{ 127, 0, 0, 1 }, 8);
    }

    const inherited_fd = detectInheritedListenFd();
    var listener = if (inherited_fd) |fd|
        core_io.os_driver.TcpListener.fromInheritedFd(@intCast(fd), .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port })
    else
        try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port }, 128);
    state.global_listen_fd.store(@intCast(listener.handle()), .release);
    installShutdownSignals();
    defer {
        if (state.global_listen_fd.swap(-1, .acq_rel) >= 0) listener.close(io);
    }

    var h3_slot: ?http_wire.quic_h3.H3ContextSlot = null;
    defer if (h3_slot) |slot| http_wire.quic_h3.deinitH3ServerContext(slot.current);
    var h3_udp: ?core_io.os_driver.UdpSocket = null;
    if (h3_max > 0 or inherited_fd == null) {
        h3_udp = core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = listener.bound_addr.port }) catch null;
    }
    defer if (h3_udp) |*u| u.close(io);

    var h3_task: ?std.Io.Future(void) = null;
    defer if (h3_task) |*task| task.cancel(io);
    if (h3_max > 0 and h3_udp != null) {
        if (comptime !build_options.enable_c_cores) return error.CryptoDisabled;
        h3_slot = .{ .current = try http_wire.quic_h3.initH3ServerContext() };
        try pki.x509.copyServerCredentials(pump.filter_ctx.ssl_ctx.?, h3_slot.?.current);
        h3_task = try io.concurrent(acme_tls.h3WorkerMain, .{acme_tls.H3Job{
            .io = io,
            .sock = &h3_udp.?,
            .tls_slot = &h3_slot.?,
            .auth = .{ .io = io, .token = admin_token, .require_client_cert = require_client_cert, .cors_origin = cors_origin },
            .h3_max = h3_max,
        }});
    }

    var stun_udp: ?core_io.os_driver.UdpSocket = null;
    var stun_task: ?std.Io.Future(void) = null;
    defer if (stun_udp) |*u| u.close(io);
    defer if (stun_task) |*task| task.cancel(io);
    if (stun_max > 0) {
        stun_udp = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = stun_port });
        state.global_webrtc_session.local_port = stun_udp.?.bound_addr.port;
        stun_task = try io.concurrent(acme_tls.stunWorkerMain, .{acme_tls.StunJob{
            .io = io,
            .sock = &stun_udp.?,
            .stun_max = stun_max,
        }});
    }

    var acme_cert_path_buf: [512]u8 = undefined;
    var acme_key_path_buf: [512]u8 = undefined;
    const effective_acme_dir = cert_dir orelse ".sluice-acme";

    var acme_thread: ?std.Thread = null;
    defer if (acme_thread) |t| t.join();
    if (acme_server) |aspec| {
        var check_dir = try acme_tls.openSecureKeyDir(io, effective_acme_dir);
        check_dir.close(io);
        const ahp = try http_server.proxy.parseHostPort(aspec);
        acme_thread = try std.Thread.spawn(.{}, acme_tls.runLiveAcmeIssuance, .{acme_tls.AcmeJob{
            .io = io,
            .acme_host = ahp.host,
            .acme_port = ahp.port,
            .domain = acme_domain,
            .cert_dir = effective_acme_dir,
        }});
    }

    const sock_mode: []const u8 = if (inherited_fd != null) "listen_fds" else "bind";
    std.debug.print(
        "sluice-server listening on https://127.0.0.1:{d} (pump=TlsPump, socket={s}, proxy_v2={any}, TCP h2+h1+ws+sse+whip+multipart, UDP h3_max={d} stun_max={d}@{d}, cert={s}, rate_limit={d})\n",
        .{ listener.bound_addr.port, sock_mode, proxy_v2, h3_max, stun_max, state.global_webrtc_session.local_port, cert_status, rate_limit_burst },
    );

    var app = admin_handlers.AppServer{};
    const h3_reload: ?*http_wire.quic_h3.H3ContextSlot = if (h3_slot) |*slot| slot else null;
    var rotate_serial: c_long = 2;

    var drain_deadline_ns: ?i96 = null;
    var listener_invalid_draining = false;
    while (true) {
        const is_draining = state.global_draining.load(.acquire);
        const hit_max = (max_requests > 0 and state.global_requests_total.load(.acquire) >= max_requests);
        if (is_draining) app.beginDrain();

        if (is_draining or hit_max or listener_invalid_draining) {
            pump.stopAccepting();
            const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
            if (drain_deadline_ns == null) {
                const admitted = if (state.queued_origins) |scheduler| scheduler.latestDeadline(now_ns) else now_ns;
                drain_deadline_ns = admitted + 500 * std.time.ns_per_ms;
            }
            if (pump.activeCount() == 0 or now_ns >= drain_deadline_ns.?) {
                if (listener_invalid_draining and !is_draining and !hit_max) {
                    return error.AcceptFailed;
                }
                break;
            }
        }

        // Race-free live ACME PEM hot-swap on the pump's own thread.
        if (state.global_acme_reload_pending.swap(false, .acq_rel)) {
            if (acme_tls.openSecureKeyDir(io, effective_acme_dir)) |opened| {
                var adir = opened;
                defer adir.close(io);
                if (acme.storage.resolveActiveCertPaths(io, adir, effective_acme_dir, &acme_cert_path_buf, &acme_key_path_buf)) |paths| {
                    if (acme_tls.reloadListenerTls(io, pump, h3_reload, cacert_pem_path, paths.cert_path, paths.key_path, rotate_serial)) |gen| {
                        state.lockState();
                        state.global_acme_generation = @intCast(gen);
                        state.unlockState();
                    } else |_| {}
                } else |_| {}
            } else |_| {}
        }
        if (state.takeRequestedRotation()) |requested| {
            if (mtls_provisioned_dir) |pdir| {
                // Each rotation reads a fresh checked snapshot; a refused one keeps the
                // current certificate. Requests that arrive during the reload queue another.
                const installed = acme_tls.rotateProvisionedIdentity(io, pump, h3_reload, pdir);
                state.lockState();
                const prov = &state.global_provisioned.?;
                if (installed) |next| {
                    prov.generation = next.generation;
                    prov.leaf_sha256 = next.leaf_sha256;
                    prov.client_ca_sha256 = next.client_ca_sha256;
                } else |_| {}
                prov.rotations_completed = requested;
                state.unlockState();
            } else if (mtls_dir == null and cert_dir != null) {
                const cdir = cert_dir.?;
                if (acme_tls.openSecureKeyDir(io, cdir)) |opened| {
                    var cdir_handle = opened;
                    defer cdir_handle.close(io);
                    if (acme.storage.resolveActiveCertPaths(io, cdir_handle, cdir, &cert_path_buf, &key_path_buf)) |paths| {
                        cert_pem_path = paths.cert_path;
                        key_pem_path = paths.key_path;
                        if (acme_tls.reloadListenerTls(io, pump, h3_reload, cacert_pem_path, paths.cert_path, paths.key_path, rotate_serial)) |gen| {
                            state.lockState();
                            state.global_acme_generation = @intCast(gen);
                            state.unlockState();
                        } else |_| {}
                    } else |_| {}
                } else |_| {}
            } else if (cert_pem_path != null and key_pem_path != null) {
                if (acme_tls.reloadListenerTls(io, pump, h3_reload, cacert_pem_path, cert_pem_path, key_pem_path, rotate_serial)) |gen| {
                    state.lockState();
                    state.global_acme_generation = @intCast(gen);
                    state.unlockState();
                } else |_| {}
            } else if (acme_tls.reloadListenerTls(io, pump, h3_reload, null, null, null, rotate_serial)) |gen| {
                rotate_serial += 1;
                state.lockState();
                state.global_acme_generation = @intCast(gen);
                state.unlockState();
            } else |_| {}
        }

        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
        const poll_ms: i32 = if (state.queued_origins != null and state.queued_origins.?.busy()) 2 else 20;
        pump.stepPoll(io, &listener, poll_ms, now_ns);
        state.global_inflight_conns.store(pump.activeCount(), .release);

        while (pump.pollEvent()) |ev| {
            switch (ev) {
                .http_request => |req_ev| {
                    if (max_requests == 0 or state.global_requests_total.load(.acquire) < max_requests) {
                        dispatch.dispatchPumpRequest(io, pump, &app, req_ev, static_dir, cors_origin, admin_token, require_client_cert, io_timeout_ms);
                    } else {
                        var observation = state.Observation.begin(io);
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
                    pump.sendWsFrame(ws_ev.conn_id, ws_ev.opcode, ws_ev.slice()) catch {};
                },
                .closed => |closed| if (state.queued_origins) |scheduler| scheduler.cancel(closed.conn_id, handoff),
                else => {},
            }
        }
        if (state.queued_origins) |scheduler| {
            const gen_tag: [34]u8 = if (state.managed_routes) |*ctrl| ctrl.tag else @splat(0);
            scheduler.tick(@intCast(std.Io.Clock.awake.now(io).nanoseconds), gen_tag, handoff);
        }
        _ = pump.tick(now_ns);
        const now_draining = state.global_draining.load(.acquire);
        const now_hit_max = (max_requests > 0 and state.global_requests_total.load(.acquire) >= max_requests);
        if (!now_draining and !now_hit_max and !listener_invalid_draining and pump.isListenerInvalid()) {
            listener_invalid_draining = true;
            pump.stopAccepting();
            const fail_now_ns = std.Io.Clock.awake.now(io).nanoseconds;
            if (drain_deadline_ns == null) {
                const admitted = if (state.queued_origins) |scheduler| scheduler.latestDeadline(fail_now_ns) else fail_now_ns;
                drain_deadline_ns = admitted + 500 * std.time.ns_per_ms;
            }
        }
    }
}

test {
    _ = @import("server_test.zig");
}
