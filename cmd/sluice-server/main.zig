//! sluice-server: Thin CLI wrapper around `ingress.run`.

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const ingress = @import("ingress");
const http_wire = @import("http_wire");
const telemetry = @import("telemetry");
const webrtc = @import("webrtc");

pub const nextOperand = ingress.nextOperand;
pub const CancelationSignalMask = ingress.CancelationSignalMask;

pub fn main(init: std.process.Init) !void {
    const io = init.io;

    var cfg: ingress.Config = .{
        .resolver_environ = init.minimal.environ,
    };
    var show_help = false;
    var h3_probe_port: ?u16 = null;
    var h3_probe_path: []const u8 = "/healthz";

    // Pre-scan all raw arguments so a preceding value-taking option cannot
    // swallow an inline --admin-token flag and bypass rejection.
    {
        var scan = try init.minimal.args.iterateAllocator(init.gpa);
        defer scan.deinit();
        _ = scan.next();
        while (scan.next()) |raw_arg| {
            if (isInlineAdminTokenArg(raw_arg)) {
                std.debug.print("sluice-server: --admin-token is not supported; pass --admin-token-file <path> instead\n", .{});
                return error.InlineAdminTokenNotSupported;
            }
        }
    }

    // Parsed once. Option values point into the iterator's storage on
    // Windows, so it lives until main returns, after every consumer.
    var args = try init.minimal.args.iterateAllocator(init.gpa);
    defer args.deinit();
    _ = args.next();
    var first_arg = true;
    while (args.next()) |arg| {
        if (first_arg and std.mem.eql(u8, arg, ingress.otlp_resolve_subcommand)) {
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
            return ingress.offlineRoutesDiff(init, old, new);
        }
        first_arg = false;
        // Every error below is an option without a usable value.
        errdefer std.debug.print("{s} requires a value\n", .{arg});
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            show_help = true;
        } else if (std.mem.eql(u8, arg, "--port")) {
            if (try nextOperand(&args)) |p_str| cfg.port = std.fmt.parseInt(u16, p_str, 10) catch 8443;
        } else if (std.mem.eql(u8, arg, "--https-bind")) {
            cfg.https_bind = try nextOperand(&args) orelse return error.MissingHttpsBind;
        } else if (std.mem.eql(u8, arg, "--workers")) {
            if (try nextOperand(&args)) |w_str| {
                const parsed = std.fmt.parseInt(u32, w_str, 10) catch 1;
                cfg.workers = std.math.clamp(parsed, 1, ingress.workers_max);
            }
        } else if (std.mem.eql(u8, arg, "--max-requests")) {
            if (try nextOperand(&args)) |n_str| cfg.max_requests = std.fmt.parseInt(u32, n_str, 10) catch 0;
        } else if (std.mem.eql(u8, arg, "--start-paused")) {
            cfg.start_paused = true;
        } else if (std.mem.eql(u8, arg, "--drain-timeout-ms")) {
            const value = try nextOperand(&args) orelse return error.MissingDrainTimeout;
            cfg.drain_timeout_ms = std.fmt.parseInt(u32, value, 10) catch return error.InvalidDrainTimeout;
            if (cfg.drain_timeout_ms.? == 0) return error.InvalidDrainTimeout;
        } else if (std.mem.eql(u8, arg, "--h3-once")) {
            cfg.h3_max = 1;
        } else if (std.mem.eql(u8, arg, "--h3-max")) {
            const value = try nextOperand(&args) orelse return error.MissingH3Max;
            cfg.h3_max = std.fmt.parseInt(u32, value, 10) catch return error.InvalidH3Max;
        } else if (std.mem.eql(u8, arg, "--stun-max")) {
            if (try nextOperand(&args)) |s_str| cfg.stun_max = std.fmt.parseInt(u32, s_str, 10) catch 0;
        } else if (std.mem.eql(u8, arg, "--stun-port")) {
            if (try nextOperand(&args)) |sp_str| cfg.stun_port = std.fmt.parseInt(u16, sp_str, 10) catch webrtc.default_media_port_base;
        } else if (std.mem.eql(u8, arg, "--rate-limit")) {
            if (try nextOperand(&args)) |r_str| cfg.rate_limit_burst = std.fmt.parseInt(u32, r_str, 10) catch 0;
        } else if (std.mem.eql(u8, arg, "--proxy-v2")) {
            cfg.proxy_v2 = true;
        } else if (std.mem.eql(u8, arg, "--cors-origin")) {
            const value = args.next() orelse return error.MissingCorsOrigin;
            if (value.len != 0 and value[0] == '-') return error.MissingCorsOrigin;
            cfg.cors_origin = value;
        } else if (std.mem.eql(u8, arg, "--static-dir")) {
            cfg.static_dir = try nextOperand(&args);
        } else if (std.mem.eql(u8, arg, "--static-root")) {
            const value = args.next() orelse return error.MissingStaticRoot;
            if (value.len == 0 or value[0] == '-') return error.MissingStaticRoot;
            cfg.static_root = value;
        } else if (std.mem.eql(u8, arg, "--admission-dir")) {
            const value = try nextOperand(&args) orelse return error.MissingAdmissionDir;
            if (value.len == 0 or value[0] == '-') return error.MissingAdmissionDir;
            cfg.admission_dir = value;
        } else if (std.mem.eql(u8, arg, "--cert-dir")) {
            const value = args.next() orelse return error.MissingCertDir;
            if (value.len == 0 or value[0] == '-') return error.MissingCertDir;
            cfg.cert_dir = value;
        } else if (std.mem.eql(u8, arg, "--mtls-dir")) {
            const value = args.next() orelse return error.MissingMtlsDir;
            if (value.len == 0 or value[0] == '-') return error.MissingMtlsDir;
            cfg.mtls_dir = value;
        } else if (std.mem.eql(u8, arg, "--mtls-provisioned-dir")) {
            const dir_arg = args.next() orelse return error.MissingMtlsProvisionedDir;
            if (dir_arg.len == 0) return error.EmptyMtlsProvisionedDir;
            if (dir_arg[0] == '-') return error.MissingMtlsProvisionedDir;
            cfg.mtls_provisioned_dir = dir_arg;
        } else if (std.mem.eql(u8, arg, "--origin-queue-prototype")) {
            cfg.origin_queue_prototype = true;
        } else if (std.mem.eql(u8, arg, "--disable-origin-queue")) {
            return error.OriginQueueRequired;
        } else if (std.mem.eql(u8, arg, "--routes-file")) {
            cfg.routes_path = try nextOperand(&args) orelse return error.MissingRouteTable;
        } else if (std.mem.eql(u8, arg, "--config")) {
            cfg.config_path = try nextOperand(&args);
        } else if (std.mem.eql(u8, arg, "--upstream")) {
            cfg.cli_upstream = try nextOperand(&args);
        } else if (std.mem.eql(u8, arg, "--acme-server")) {
            const value = args.next() orelse return error.MissingAcmeServer;
            if (value.len == 0 or value[0] == '-') return error.MissingAcmeServer;
            cfg.acme_server = value;
        } else if (std.mem.eql(u8, arg, "--acme-ca-file")) {
            const value = try nextOperand(&args) orelse return error.MissingAcmeCaFile;
            if (value.len == 0 or value[0] == '-') return error.MissingAcmeCaFile;
            cfg.acme_ca_file = value;
        } else if (std.mem.eql(u8, arg, "--acme-domain")) {
            const value = try nextOperand(&args) orelse return error.MissingAcmeDomain;
            if (value.len == 0 or value[0] == '-') return error.MissingAcmeDomain;
            cfg.acme_domain = value;
        } else if (std.mem.eql(u8, arg, "--io-timeout-ms")) {
            const value = try nextOperand(&args) orelse return error.MissingIoTimeout;
            cfg.io_timeout_ms = std.fmt.parseInt(u32, value, 10) catch return error.InvalidIoTimeout;
        } else if (std.mem.eql(u8, arg, "--max-body-bytes")) {
            if (try nextOperand(&args)) |b_str| cfg.max_body_bytes = std.fmt.parseInt(u32, b_str, 10) catch 12_288;
        } else if (std.mem.eql(u8, arg, "--admin-token-file")) {
            cfg.admin_token_path = try nextOperand(&args) orelse return error.MissingAdminTokenFile;
        } else if (try parseAdminTokenFileEquals(arg)) |token_path| {
            cfg.admin_token_path = token_path;
        } else if (std.mem.eql(u8, arg, "--admin-listen")) {
            const value = args.next() orelse return error.MissingAdminListen;
            if (value.len == 0 or value[0] == '-') return error.MissingAdminListen;
            cfg.admin_listen = value;
        } else if (std.mem.eql(u8, arg, "--admin-unix")) {
            const value = args.next() orelse return error.MissingAdminUnix;
            if (value.len == 0 or value[0] == '-') return error.MissingAdminUnix;
            cfg.admin_unix = value;
        } else if (std.mem.eql(u8, arg, "--http-listen")) {
            const value = args.next() orelse return error.MissingHttpListen;
            if (value.len == 0 or value[0] == '-') return error.MissingHttpListen;
            cfg.http_listen = value;
        } else if (std.mem.eql(u8, arg, "--http-redirect-port")) {
            const value = args.next() orelse return error.MissingHttpRedirectPort;
            cfg.http_redirect_port = std.fmt.parseInt(u16, value, 10) catch return error.InvalidHttpRedirectPort;
            if (cfg.http_redirect_port.? == 0) return error.InvalidHttpRedirectPort;
        } else if (std.mem.eql(u8, arg, "--h3-probe")) {
            const value = try nextOperand(&args) orelse return error.MissingH3ProbePort;
            h3_probe_port = std.fmt.parseInt(u16, value, 10) catch return error.InvalidH3ProbePort;
            if (h3_probe_port.? == 0) return error.InvalidH3ProbePort;
            if ((try nextOperand(&args))) |path_str| h3_probe_path = path_str;
        } else if (std.mem.eql(u8, arg, "--otlp-endpoint")) {
            cfg.otlp_endpoint = (try nextOperand(&args)) orelse return error.MissingOtlpEndpoint;
        } else if (std.mem.eql(u8, arg, "--otlp-timeout-ms")) {
            const t_str = (try nextOperand(&args)) orelse return error.MissingOtlpTimeout;
            cfg.otlp_timeout_ms = std.fmt.parseInt(u32, t_str, 10) catch return error.InvalidOtlpTimeout;
            if (cfg.otlp_timeout_ms == 0) return error.InvalidOtlpTimeout;
        } else if (std.mem.eql(u8, arg, "--unknown-sni")) {
            const policy_str = (try nextOperand(&args)) orelse return error.MissingUnknownSniPolicy;
            cfg.unknown_sni = try ingress.parseUnknownSniPolicy(policy_str);
        } else if (std.mem.eql(u8, arg, "--tls-min-version")) {
            const version_str = (try nextOperand(&args)) orelse return error.MissingTlsMinVersion;
            cfg.tls_min_version = try ingress.parseTlsMinVersion(version_str);
        }
    }

    if (cfg.cors_origin) |origin| try ingress.checkConfiguredCorsOrigin(origin);
    try ingress.validateUnknownSniStartup(cfg.unknown_sni, cfg.h3_max);
    if (show_help) {
        std.debug.print(
            "sluice-server: TlsPump-powered single-binary direct-TLS 1.3 (TCP h2+h1+ws+sse, UDP h3+stun, ACME hot-swap, mTLS, Proxy, Static, Admin) server\n" ++
                "Usage: sluice-server routes diff OLD.json NEW.json\n" ++
                "       sluice-server [--routes-file TABLE.json --admin-token-file <file>]\n" ++
                "       sluice-server [--https-bind <ip>] [--port <port>] [--workers <1..16>] [--max-requests <n>] [--h3-max <n>]\n" ++
                "                     [--stun-max <n>] [--stun-port <port>] [--static-dir <dir>] [--static-root <dir>] [--rate-limit <burst>]\n" ++
                "                     [--admission-dir <absolute Linux provider directory>]\n" ++
                "                     [--cors-origin <origin>] [--proxy-v2] [--cert-dir <dir>]\n" ++
                "                     [--mtls-dir <dir> | --mtls-provisioned-dir <dir>]\n" ++
                "                     [--config <sluice.json>] [--upstream <host:port|[IPv6]:port>] [--acme-server <host:port>]\n" ++
                "                     [--acme-domain <host>] [--acme-ca-file <pem>] [--admin-token-file <file>]\n" ++
                "                     [--admin-listen <loopback:port> | --admin-unix <path>] [--http-listen <addr:port>]\n" ++
                "                     [--start-paused] [--drain-timeout-ms <n>]\n" ++
                "                     [--http-redirect-port <port>] [--h3-probe <port> <path>]\n" ++
                "                     [--otlp-endpoint http[s]://<host>[:port][/path]] [--otlp-timeout-ms <n>]\n" ++
                "                     [--unknown-sni <default|reject-uncovered>] [--tls-min-version <1.2|1.3>]\n" ++
                "  --workers          worker count for the /admin/io/offload simulation (one TCP pump)\n" ++
                "  --h3-max           HTTP/3 request limit (0 disables UDP for HTTP/3, --h3-once sets 1)\n" ++
                "  --io-timeout-ms    proxy I/O timeout in ms (default 5000, connect capped at 1000)\n" ++
                "  --start-paused     wait for admin activation of one inherited https listener\n" ++
                "                     requires --routes-file, --admin-unix and --admin-token-file\n" ++
                "  --https-bind       bind HTTPS to an IPv4 or bare IPv6 literal (default 127.0.0.1, incompatible with inherited HTTPS, H3 or STUN)\n" ++
                "  --drain-timeout-ms graceful handover deadline in ms from drain start (positive)\n" ++
                "  --acme-server      HTTPS issuer at localhost or IPv4 host:port, directory path /directory\n" ++
                "  --acme-ca-file     PEM trust roots for the issuer connection\n" ++
                "  --unknown-sni      TCP TLS unknown-SNI policy (cannot combine non-default with --h3-max > 0)\n" ++
                "  --tls-min-version  lowest TCP TLS version (default 1.3; 1.2 adds ECDHE AEAD suites, HTTP/3 stays 1.3)\n" ++
                "  --cors-origin      one exact origin or *, printable ASCII without spaces, at most {d} bytes\n" ++
                "  --mtls-dir              generate a loopback test CA, server identity and client identity into <dir>\n" ++
                "  --mtls-provisioned-dir  read ca.pem (client CA), server.crt (leaf and issuers) and server.key from <dir>;\n" ++
                "                          nothing is generated or written there\n",
            .{ingress.cors_origin_bytes_max},
        );
        return;
    }

    if (!build_options.enable_tls) {
        std.debug.print("sluice-server requires -Dprofile=tls, h2, or full (AWS-LC TLS 1.3)\n", .{});
        return error.TlsDisabled;
    }

    try ingress.validateAdminTokenConflict(cfg.admin_token, cfg.admin_token_path);

    if (h3_probe_port) |target_port| {
        const status = try http_wire.quic_h3.h3GetStatus(io, target_port, h3_probe_path, .{
            .verify_peer = false,
            .insecure_skip_verify = true,
        });
        std.debug.print("HTTP/3 {d}\n", .{status});
        return;
    }

    // The resolver helper re-executes this CLI binary. On Linux `/proc/self/exe`
    // still names the running image after the file is replaced on disk.
    var self_exe_buf: [std.fs.max_path_bytes]u8 = undefined;
    const self_exe: []const u8 = if (builtin.os.tag == .linux)
        "/proc/self/exe"
    else if (cfg.otlp_endpoint != null)
        self_exe_buf[0..try std.process.executablePath(io, &self_exe_buf)]
    else
        "";
    const otlp_resolver_command = [_][]const u8{ self_exe, ingress.otlp_resolve_subcommand };
    if (cfg.otlp_endpoint != null) {
        cfg.otlp_resolver_command = &otlp_resolver_command;
    }

    try ingress.run(init.gpa, io, cfg);
}

fn isInlineAdminTokenArg(arg: []const u8) bool {
    return std.mem.eql(u8, arg, "--admin-token") or std.mem.startsWith(u8, arg, "--admin-token=");
}

fn parseAdminTokenFileEquals(arg: []const u8) error{MissingAdminTokenFile}!?[]const u8 {
    const prefix = "--admin-token-file=";
    if (!std.mem.startsWith(u8, arg, prefix)) return null;
    const value = arg[prefix.len..];
    if (value.len == 0) return error.MissingAdminTokenFile;
    return value;
}

test "sluice-server CLI forwards nextOperand and CancelationSignalMask from ingress" {
    try std.testing.expect(@TypeOf(nextOperand) == @TypeOf(ingress.nextOperand));
    try std.testing.expect(CancelationSignalMask == ingress.CancelationSignalMask);
}

test "sluice-server CLI rejects inline --admin-token flags while allowing --admin-token-file" {
    try std.testing.expect(isInlineAdminTokenArg("--admin-token"));
    try std.testing.expect(isInlineAdminTokenArg("--admin-token=fixture-secret"));
    try std.testing.expect(!isInlineAdminTokenArg("--admin-token-file"));
    try std.testing.expect(!isInlineAdminTokenArg("--admin-token-file=/etc/sluice/admin.token"));
    try std.testing.expectEqualStrings(
        "/etc/sluice/admin.token",
        (try parseAdminTokenFileEquals("--admin-token-file=/etc/sluice/admin.token")).?,
    );
    try std.testing.expectEqual(@as(?[]const u8, null), try parseAdminTokenFileEquals("--admin-token-file"));
    try std.testing.expectError(error.MissingAdminTokenFile, parseAdminTokenFileEquals("--admin-token-file="));
}
