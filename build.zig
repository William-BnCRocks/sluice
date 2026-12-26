const std = @import("std");
const aws_lc_recipe = @import("vendor/aws-lc/recipe.zig");

// Standalone examples fetch dependencies next to their own source. Keep the
// format check independent of which consumers have already been built.
fn exampleOutputs(b: *std.Build) ![]const std.Build.LazyPath {
    if (!b.isRoot()) return &.{};
    const io = b.graph.io;
    var examples = b.root.openDir(io, "examples", .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => {
            b.dependOnDirectoryContents(b.path("."));
            return &.{};
        },
        else => return err,
    };
    defer examples.close(io);
    // An example can fetch dependencies after the root build has been cached.
    b.dependOnDirectoryContents(b.path("examples"));
    var outputs: std.ArrayList(std.Build.LazyPath) = .empty;
    var walker = try examples.walkSelectively(b.allocator);
    defer walker.deinit();
    while (try walker.next(io)) |entry| {
        if (entry.kind != .directory) continue;
        const path = b.path(b.pathJoin(&.{ "examples", entry.path }));
        if (std.mem.eql(u8, entry.basename, ".zig-cache") or
            std.mem.eql(u8, entry.basename, "zig-out") or
            std.mem.eql(u8, entry.basename, "zig-pkg"))
        {
            try outputs.append(b.allocator, path);
        } else {
            b.dependOnDirectoryContents(path);
            try walker.enter(io, entry);
        }
    }
    return outputs.items;
}

pub fn build(b: *std.Build) !void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const certificate_policy = b.addModule("certificate_policy", .{
        .root_source_file = b.path("packages/tls/certificate_policy.zig"),
        .target = target,
        .optimize = optimize,
    });
    const ip_identity = b.addModule("ip_identity", .{
        .root_source_file = b.path("packages/tls/ip_identity.zig"),
        .target = target,
        .optimize = optimize,
    });
    const client_handshake = b.addModule("client_handshake", .{
        .root_source_file = b.path("packages/tls/client_handshake.zig"),
        .target = target,
        .optimize = optimize,
    });
    // The core HTTPS TLS client is derived at build time from the compiler's
    // own std source; packages/tls/derive_client.zig refuses unaudited sources.
    const std_tls_client = std.Build.LazyPath.zig_lib.path(b, "std/crypto/tls/Client.zig");
    const derive_module = b.createModule(.{
        .root_source_file = b.path("packages/tls/derive_client.zig"),
        .target = b.graph.host,
    });
    derive_module.addAnonymousImport("std_tls_client", .{ .root_source_file = std_tls_client });
    const derive_tool = b.addExecutable(.{ .name = "derive_tls_client", .root_module = derive_module });
    const derive = b.addRunArtifact(derive_tool);
    derive.addFileArg(std_tls_client);
    _ = b.addModule("verified_tls_client", .{
        .root_source_file = derive.addOutputFileArg("Client.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "certificate_policy", .module = certificate_policy },
            .{ .name = "ip_identity", .module = ip_identity },
            .{ .name = "client_handshake", .module = client_handshake },
        },
    });

    const Profile = enum { core, tls, h2, full };
    // `core` is the default on every target: C is compiled only on request.
    const profile_opt: Profile = b.option(Profile, "profile", "Transport profile: core (pure Zig, no C; the default), tls (AWS-LC), h2 (AWS-LC + nghttp2), full (all C cores)") orelse .core;
    const explicit_c_cores = b.option(bool, "c_cores", "Compile and link all C protocol cores, or with false none (default: true for -Dprofile=full)");
    const enable_c_cores = explicit_c_cores orelse (profile_opt == .full);
    const allow_c_deps = if (explicit_c_cores) |v| v else (profile_opt != .core);
    const default_tls = allow_c_deps and ((profile_opt != .core) or enable_c_cores);
    const default_h2 = allow_c_deps and ((profile_opt == .h2 or profile_opt == .full) or enable_c_cores);
    const default_quic = allow_c_deps and ((profile_opt == .full) or enable_c_cores);
    const enable_tls = b.option(bool, "tls", "Compile and link AWS-LC for TLS 1.3, TlsPump, and wss://") orelse default_tls;
    const enable_h2 = b.option(bool, "h2", "Compile and link nghttp2 for HTTP/2 ALPN multiplexing") orelse default_h2;
    const enable_quic = b.option(bool, "quic", "Compile and link ngtcp2 + nghttp3 for QUIC / HTTP/3") orelse (default_quic and enable_tls);
    if (enable_quic and !enable_tls) {
        std.log.err("-Dquic=true requires TLS, enable it with -Dtls=true", .{});
        b.invalid_user_input = true;
        return;
    }
    const default_aws_lc_no_getenv = (optimize != .debug) and target.result.abi.isMusl();
    const aws_lc_no_getenv = b.option(
        bool,
        "aws-lc-no-getenv",
        "Compile out getenv() reads in bundled AWS-LC (OPENSSL_ia32cap/armcap, SSL_CERT_FILE/DIR, console UI, crypto policy); defaults to true on static musl release builds",
    ) orelse default_aws_lc_no_getenv;

    const build_options = b.addOptions();
    if (b.option(u32, "ingress-clients", "TCP client slots per ingress pump (64, 128, 256 or 512)")) |clients| {
        switch (clients) {
            64, 128, 256, 512 => build_options.addOption(u32, "ingress_clients", clients),
            else => @panic("-Dingress-clients must be 64, 128, 256 or 512"),
        }
    }
    addProtocolOptions(build_options, enable_tls, enable_h2, enable_quic, aws_lc_no_getenv);
    const build_options_mod = build_options.createModule();

    // Opt-in AWS-LC + nghttp2 + ngtcp2 + nghttp3 static libraries (lazy fetched only when enabled).
    var libnghttp2: ?*std.Build.Step.Compile = null;
    var libngtcp2: ?*std.Build.Step.Compile = null;
    var libnghttp3: ?*std.Build.Step.Compile = null;
    var libcrypto: ?*std.Build.Step.Compile = null;
    var libssl: ?*std.Build.Step.Compile = null;

    var nghttp2_dep: ?*std.Build.Dependency = null;
    var ngtcp2_dep: ?*std.Build.Dependency = null;
    var nghttp3_dep: ?*std.Build.Dependency = null;

    if (enable_tls) {
        if (b.lazyDependency("aws_lc", .{})) |upstream| {
            // One libcrypto and one libssl, shared by every module below.
            const aws_lc = aws_lc_recipe.addLibraries(b, upstream, target, optimize);
            libcrypto = aws_lc.crypto;
            libssl = aws_lc.ssl;
            if (aws_lc_no_getenv) {
                disableAwsLcGetenv(b, libcrypto.?);
                disableAwsLcGetenv(b, libssl.?);
            }
        }
    }

    if (enable_h2) {
        if (b.lazyDependency("nghttp2", .{})) |dep| {
            nghttp2_dep = dep;
            libnghttp2 = buildNghttp2(b, dep, target, optimize);
        }
    }

    if (enable_quic and libcrypto != null and libssl != null) {
        if (b.lazyDependency("nghttp3", .{})) |dep3| {
            nghttp3_dep = dep3;
            libnghttp3 = buildNghttp3(b, dep3, target, optimize);
        }
        if (b.lazyDependency("ngtcp2", .{})) |dept| {
            ngtcp2_dep = dept;
            libngtcp2 = buildNgtcp2(b, dept, target, optimize, libcrypto.?, libssl.?);
        }
    }

    // Independent composable modules (13 packages).
    const core_io_mod = b.addModule("core_io", .{
        .root_source_file = b.path("packages/core-io/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const tls_mod = b.addModule("tls", .{
        .root_source_file = b.path("packages/tls/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = enable_tls,
    });
    if (enable_tls and libcrypto != null and libssl != null) {
        const tls_tc = b.addTranslateC(.{
            .root_source_file = b.path("packages/tls/tls_c.h"),
            .target = target,
            .optimize = optimize,
        });
        tls_tc.addIncludePath(libcrypto.?.getEmittedIncludeTree());
        tls_mod.addImport("tls_c", tls_tc.createModule());
        tls_mod.linkLibrary(libssl.?);
        tls_mod.linkLibrary(libcrypto.?);
    }

    const pki_mod = b.addModule("pki", .{
        .root_source_file = b.path("packages/pki/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = enable_tls,
    });
    if (enable_tls and libcrypto != null and libssl != null) {
        const pki_tc = b.addTranslateC(.{
            .root_source_file = b.path("packages/pki/pki_c.h"),
            .target = target,
            .optimize = optimize,
        });
        pki_tc.addIncludePath(libcrypto.?.getEmittedIncludeTree());
        pki_mod.addImport("pki_c", pki_tc.createModule());
        pki_mod.linkLibrary(libssl.?);
        pki_mod.linkLibrary(libcrypto.?);
    }

    // Permanently pure-Zig, zero-C, zero-network HTTP/1.1 framing codec submodule
    // for strictly offline / no-TLS downstream builds regardless of -Dprofile.
    const http_framing_mod = b.addModule("http_framing", .{
        .root_source_file = b.path("packages/http-wire/framing.zig"),
        .target = target,
        .optimize = optimize,
    });

    // Pure RFC 7932 decoder without sockets, files or C code.
    const brotli_mod = b.addModule("brotli", .{
        .root_source_file = b.path("packages/brotli/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    // Bounded decoding of gzip, deflate, br and zstd bodies, for any HTTP version.
    const content_coding_mod = b.addModule("content_coding", .{
        .root_source_file = b.path("packages/content-coding/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "brotli", .module = brotli_mod }},
    });

    const any_c_proto = enable_tls or enable_h2 or enable_quic;
    const http_wire_mod = b.addModule("http_wire", .{
        .root_source_file = b.path("packages/http-wire/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = any_c_proto,
    });

    if (any_c_proto) {
        const tc = b.addTranslateC(.{
            .root_source_file = b.path("packages/http-wire/c_cores.h"),
            .target = target,
            .optimize = optimize,
        });
        if (enable_tls and libcrypto != null and libssl != null) {
            tc.defineCMacro("SLUICE_ENABLE_TLS", "1");
            tc.addIncludePath(libcrypto.?.getEmittedIncludeTree());
            http_wire_mod.linkLibrary(libssl.?);
            http_wire_mod.linkLibrary(libcrypto.?);
        }
        if (enable_h2 and nghttp2_dep != null and libnghttp2 != null) {
            tc.defineCMacro("SLUICE_ENABLE_H2", "1");
            tc.addIncludePath(nghttp2_dep.?.path("lib/includes"));
            http_wire_mod.linkLibrary(libnghttp2.?);
        }
        if (enable_quic and ngtcp2_dep != null and nghttp3_dep != null and libngtcp2 != null and libnghttp3 != null) {
            tc.defineCMacro("SLUICE_ENABLE_QUIC", "1");
            tc.addIncludePath(ngtcp2_dep.?.path("lib/includes"));
            tc.addIncludePath(ngtcp2_dep.?.path("crypto/includes"));
            tc.addIncludePath(nghttp3_dep.?.path("lib/includes"));
            http_wire_mod.linkLibrary(libngtcp2.?);
            http_wire_mod.linkLibrary(libnghttp3.?);
        }
        http_wire_mod.addImport("c_proto", tc.createModule());
    }

    // The OTLP exporter authenticates `https` collectors with the verified client.
    const telemetry_tls_import: std.Build.Module.Import = .{ .name = "verified_tls_client", .module = b.modules.get("verified_tls_client").? };
    const telemetry_mod = b.addModule("telemetry", .{
        .root_source_file = b.path("packages/telemetry/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{telemetry_tls_import},
    });

    const http_middleware_mod = b.addModule("http_middleware", .{
        .root_source_file = b.path("packages/http-middleware/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "http_wire", .module = http_wire_mod },
        },
    });

    const acme_mod = b.addModule("acme", .{
        .root_source_file = b.path("packages/acme/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "core_io", .module = core_io_mod },
            .{ .name = "tls", .module = tls_mod },
            .{ .name = "certificate_policy", .module = certificate_policy },
        },
    });

    const client_mod = b.addModule("client", .{
        .root_source_file = b.path("packages/client/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    const client_modules = ClientModules{
        .core_io = core_io_mod,
        .tls = tls_mod,
        .pki = pki_mod,
        .http_framing = http_framing_mod,
        .http_wire = http_wire_mod,
        .brotli = brotli_mod,
        .content_coding = content_coding_mod,
        .client = client_mod,
        .certificate_policy = certificate_policy,
        .ip_identity = ip_identity,
        .client_handshake = client_handshake,
        .verified_tls_client = b.modules.get("verified_tls_client").?,
    };
    client_modules.addImports(build_options_mod);

    const realtime_mod = b.addModule("realtime", .{
        .root_source_file = b.path("packages/realtime/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const webrtc_mod = b.addModule("webrtc", .{
        .root_source_file = b.path("packages/webrtc/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "core_io", .module = core_io_mod },
        },
    });

    const cluster_mod = b.addModule("cluster", .{
        .root_source_file = b.path("packages/cluster/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "tls", .module = tls_mod },
        },
    });

    const http_server_mod = b.addModule("http_server", .{
        .root_source_file = b.path("packages/http-server/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "core_io", .module = core_io_mod },
            .{ .name = "tls", .module = tls_mod },
            .{ .name = "pki", .module = pki_mod },
            .{ .name = "acme", .module = acme_mod },
            .{ .name = "cluster", .module = cluster_mod },
            .{ .name = "http_wire", .module = http_wire_mod },
            .{ .name = "http_middleware", .module = http_middleware_mod },
            .{ .name = "realtime", .module = realtime_mod },
            .{ .name = "telemetry", .module = telemetry_mod },
            .{ .name = "build_options", .module = build_options_mod },
        },
    });

    // Embeddable ingress server runtime (TLS 1.3 TCP h2/h1/ws/sse, UDP h3/stun, proxy, ACME, mTLS, admin).
    const ingress_imports = [_]std.Build.Module.Import{
        .{ .name = "core_io", .module = core_io_mod },
        .{ .name = "tls", .module = tls_mod },
        .{ .name = "pki", .module = pki_mod },
        .{ .name = "acme", .module = acme_mod },
        .{ .name = "client", .module = client_mod },
        .{ .name = "realtime", .module = realtime_mod },
        .{ .name = "webrtc", .module = webrtc_mod },
        .{ .name = "cluster", .module = cluster_mod },
        .{ .name = "http_wire", .module = http_wire_mod },
        .{ .name = "http_middleware", .module = http_middleware_mod },
        .{ .name = "http_server", .module = http_server_mod },
        .{ .name = "telemetry", .module = telemetry_mod },
        .{ .name = "build_options", .module = build_options_mod },
    };
    const ingress_mod = b.addModule("ingress", .{
        .root_source_file = b.path("packages/ingress/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &ingress_imports,
    });

    // Unified umbrella module re-exporting all 13 packages for downstream consumers (Milestone 40).
    const sluice_mod = b.addModule("sluice", .{
        .root_source_file = b.path("packages/sluice/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "core_io", .module = core_io_mod },
            .{ .name = "tls", .module = tls_mod },
            .{ .name = "pki", .module = pki_mod },
            .{ .name = "http_framing", .module = http_framing_mod },
            .{ .name = "brotli", .module = brotli_mod },
            .{ .name = "content_coding", .module = content_coding_mod },
            .{ .name = "http_wire", .module = http_wire_mod },
            .{ .name = "http_middleware", .module = http_middleware_mod },
            .{ .name = "acme", .module = acme_mod },
            .{ .name = "client", .module = client_mod },
            .{ .name = "realtime", .module = realtime_mod },
            .{ .name = "webrtc", .module = webrtc_mod },
            .{ .name = "cluster", .module = cluster_mod },
            .{ .name = "http_server", .module = http_server_mod },
            .{ .name = "telemetry", .module = telemetry_mod },
            .{ .name = "ingress", .module = ingress_mod },
        },
    });

    // Modules that need no sockets, libc or C. `zig build wasm-check` compiles
    // each for wasm32-freestanding; hold a new pure codec to the same check by
    // appending its module name.
    const wasm_check_step = addWasmCheck(b, optimize, &.{
        "brotli",
        "certificate_policy",
        "client_handshake",
        "content_coding",
        "http_framing",
        "ip_identity",
        "realtime",
        "verified_tls_client",
    });
    // Everything below needs an operating system, so a WebAssembly or
    // freestanding `zig build` of this package checks the modules above and
    // stops. Dependents still get every module declared above.
    if (b.isRoot() and (target.result.cpu.arch.isWasm() or target.result.os.tag == .freestanding)) {
        b.getInstallStep().dependOn(wasm_check_step);
        return;
    }

    // Runnable deterministic simulation demo.
    const demo_exe = b.addExecutable(.{
        .name = "sim-demo",
        .root_module = b.createModule(.{
            .root_source_file = b.path("examples/sim-demo/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "core_io", .module = core_io_mod },
                .{ .name = "tls", .module = tls_mod },
                .{ .name = "pki", .module = pki_mod },
                .{ .name = "http_wire", .module = http_wire_mod },
                .{ .name = "http_middleware", .module = http_middleware_mod },
                .{ .name = "acme", .module = acme_mod },
                .{ .name = "client", .module = client_mod },
                .{ .name = "realtime", .module = realtime_mod },
                .{ .name = "webrtc", .module = webrtc_mod },
                .{ .name = "cluster", .module = cluster_mod },
                .{ .name = "http_server", .module = http_server_mod },
                .{ .name = "telemetry", .module = telemetry_mod },
            },
        }),
    });
    b.installArtifact(demo_exe);

    // Runnable single-binary direct-TLS 1.3 server CLI (thin wrapper over packages/ingress).
    const server_cli_mod = b.createModule(.{
        .root_source_file = b.path("cmd/sluice-server/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "ingress", .module = ingress_mod },
            .{ .name = "http_wire", .module = http_wire_mod },
            .{ .name = "telemetry", .module = telemetry_mod },
            .{ .name = "webrtc", .module = webrtc_mod },
            .{ .name = "build_options", .module = build_options_mod },
        },
    });
    const server_exe = b.addExecutable(.{
        .name = "sluice-server",
        .root_module = server_cli_mod,
    });
    b.installArtifact(server_exe);

    // Runnable hardened outbound TLS 1.3 HTTP/1.1 client with SSRF IP guard & mTLS.
    const cli_http1_mod = b.createModule(.{
        .root_source_file = b.path("cmd/http1_exchange.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "core_io", .module = core_io_mod },
            .{ .name = "client", .module = client_mod },
            .{ .name = "http_wire", .module = http_wire_mod },
        },
    });
    const client_cli_mod = b.createModule(.{
        .root_source_file = b.path("cmd/sluice-client/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "core_io", .module = core_io_mod },
            .{ .name = "tls", .module = tls_mod },
            .{ .name = "client", .module = client_mod },
            .{ .name = "pki", .module = pki_mod },
            .{ .name = "http_wire", .module = http_wire_mod },
            .{ .name = "build_options", .module = build_options_mod },
        },
    });
    client_cli_mod.addImport("cli_http1", cli_http1_mod);
    const client_exe = b.addExecutable(.{
        .name = "sluice-client",
        .root_module = client_cli_mod,
    });
    b.installArtifact(client_exe);

    // Runnable multi-threaded TLS 1.3 HTTP/1.1, HTTP/2 & HTTP/3 load generator (Milestone 23).
    const load_cli_mod = b.createModule(.{
        .root_source_file = b.path("cmd/sluice-load/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "core_io", .module = core_io_mod },
            .{ .name = "tls", .module = tls_mod },
            .{ .name = "pki", .module = pki_mod },
            .{ .name = "http_wire", .module = http_wire_mod },
            .{ .name = "telemetry", .module = telemetry_mod },
            .{ .name = "build_options", .module = build_options_mod },
        },
    });
    load_cli_mod.addImport("cli_http1", cli_http1_mod);
    const load_exe = b.addExecutable(.{
        .name = "sluice-load",
        .root_module = load_cli_mod,
    });
    b.installArtifact(load_exe);

    // Adversarial self-attack security verifier (Milestone 47).
    const audit_cli_mod = b.createModule(.{
        .root_source_file = b.path("cmd/sluice-audit/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "core_io", .module = core_io_mod },
            .{ .name = "tls", .module = tls_mod },
            .{ .name = "pki", .module = pki_mod },
            .{ .name = "http_wire", .module = http_wire_mod },
            .{ .name = "build_options", .module = build_options_mod },
        },
    });
    const audit_exe = b.addExecutable(.{
        .name = "sluice-audit",
        .root_module = audit_cli_mod,
    });
    b.installArtifact(audit_exe);
    const run_audit = b.addRunArtifact(audit_exe);
    const live_audit_step = b.step("live-audit", "Run adversarial security probes against a live sluice-server");
    live_audit_step.dependOn(&run_audit.step);

    // Zero-C-dep static HTTP/1.1 dev server CLI for local web and WASM workflows.
    // Built on a dedicated C-free core module graph so `sluice-static` never links
    // libc or C TLS/HTTP libraries regardless of top-level `-Dprofile`.
    const static_http_wire_mod = b.createModule(.{
        .root_source_file = b.path("packages/http-wire/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "http_framing", .module = http_framing_mod },
        },
    });
    const static_http_middleware_mod = b.createModule(.{
        .root_source_file = b.path("packages/http-middleware/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "http_wire", .module = static_http_wire_mod },
        },
    });
    const static_dev_server_mod = b.createModule(.{
        .root_source_file = b.path("packages/http-server/static_dev_server.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "core_io", .module = core_io_mod },
            .{ .name = "http_wire", .module = static_http_wire_mod },
            .{ .name = "http_middleware", .module = static_http_middleware_mod },
        },
    });
    const static_cli_mod = b.createModule(.{
        .root_source_file = b.path("cmd/sluice-static/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "static_dev_server", .module = static_dev_server_mod },
        },
    });
    const static_exe = b.addExecutable(.{
        .name = "sluice-static",
        .root_module = static_cli_mod,
    });
    b.installArtifact(static_exe);
    _ = addStaticDevServerStepForArtifact(b, static_exe, .{});
    _ = &addStaticDevServerStep;

    // Live operator-provisioned mTLS check against the server binary over loopback TCP and QUIC.
    const provisioned_mtls_exe = b.addExecutable(.{
        .name = "provisioned-mtls-test",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/provisioned_mtls.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "core_io", .module = core_io_mod },
                .{ .name = "pki", .module = pki_mod },
                .{ .name = "acme", .module = acme_mod },
                .{ .name = "client", .module = client_mod },
                .{ .name = "http_wire", .module = http_wire_mod },
                .{ .name = "build_options", .module = build_options_mod },
            },
        }),
    });
    const run_provisioned_mtls = b.addRunArtifact(provisioned_mtls_exe);
    run_provisioned_mtls.setCwd(b.path("."));
    run_provisioned_mtls.addArtifactArg(server_exe);
    const provisioned_mtls_step = b.step("provisioned-mtls", "Run live --mtls-provisioned-dir server starts with verified loopback TCP and QUIC clients and admin revocations");
    if (target.result.os.tag == .linux and enable_tls and enable_h2 and enable_quic) {
        provisioned_mtls_step.dependOn(&run_provisioned_mtls.step);
    } else {
        provisioned_mtls_step.dependOn(&b.addFail("The provisioned-mtls fixture requires a Linux target and -Dprofile=full").step);
    }

    // End-to-end check that `-Daws-lc-no-getenv=true` eliminates getenv ELF symbols
    // and prevents SSL_CERT_FILE/SSL_CERT_DIR from widening TLS/mTLS trust.
    const aws_lc_no_getenv_exe = b.addExecutable(.{
        .name = "aws-lc-no-getenv-test",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/aws_lc_no_getenv.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "core_io", .module = core_io_mod },
                .{ .name = "pki", .module = pki_mod },
                .{ .name = "client", .module = client_mod },
                .{ .name = "http_server", .module = http_server_mod },
                .{ .name = "build_options", .module = build_options_mod },
            },
        }),
    });
    const run_aws_lc_no_getenv = b.addRunArtifact(aws_lc_no_getenv_exe);
    run_aws_lc_no_getenv.setCwd(b.path("."));
    run_aws_lc_no_getenv.addArtifactArg(aws_lc_no_getenv_exe);
    if (libcrypto) |lc| run_aws_lc_no_getenv.addArtifactArg(lc);
    if (libssl) |ls| run_aws_lc_no_getenv.addArtifactArg(ls);
    const aws_lc_no_getenv_step = b.step(
        "aws-lc-no-getenv-test",
        "Verify zero getenv symbols and SSL_CERT_FILE/SSL_CERT_DIR isolation under -Daws-lc-no-getenv=true",
    );
    if (target.result.os.tag == .linux and enable_tls and aws_lc_no_getenv) {
        aws_lc_no_getenv_step.dependOn(&run_aws_lc_no_getenv.step);
    } else {
        aws_lc_no_getenv_step.dependOn(&b.addFail("aws-lc-no-getenv-test requires a Linux target with -Dprofile=tls|h2|full and -Daws-lc-no-getenv=true (default on musl release builds)").step);
    }

    // Hot-path microbenchmark runner (Milestone 16).
    const bench_exe = b.addExecutable(.{
        .name = "sluice-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("examples/bench/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "core_io", .module = core_io_mod },
                .{ .name = "tls", .module = tls_mod },
                .{ .name = "http_middleware", .module = http_middleware_mod },
                .{ .name = "http_server", .module = http_server_mod },
            },
        }),
    });
    const run_bench = b.addRunArtifact(bench_exe);
    const bench_step = b.step("bench", "Run zero-allocation hot-path throughput benchmarks");
    bench_step.dependOn(&run_bench.step);

    const run_cmd = b.addRunArtifact(demo_exe);
    const run_step = b.step("run", "Run the deterministic SimNet + comptime server demo");
    run_step.dependOn(&run_cmd.step);

    // Test-only driver. Keep it out of installed artifacts and independent of TLS.
    const replay_mod = b.createModule(.{
        .root_source_file = b.path("tools/sim_replay.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "core_io", .module = core_io_mod }},
    });
    const replay = b.addRunArtifact(b.addExecutable(.{ .name = "sim-replay", .root_module = replay_mod }));
    replay.addPassthruArgs();
    replay.has_side_effects = true;
    const replay_step = b.step("sim-check", "Replay deterministic duplex streams (-- --seed N --count N)");
    replay_step.dependOn(&replay.step);

    // Unified test step covering all 13 packages.
    const test_step = b.step("test", "Run all package unit and deterministic simulation tests");
    const test_filters = b.option(
        []const []const u8,
        "test-filter",
        "Run only tests whose name contains TEXT, in test or a test-<name> step (repeatable; a filter that matches no test fails)",
    ) orelse &.{};
    const test_filter_mod = b.createModule(.{
        .root_source_file = b.path("tools/test_filter.zig"),
        .target = b.graph.host,
    });
    const test_filter_exe = b.addExecutable(.{ .name = "test-filter", .root_module = test_filter_mod });
    const run_filtered_tests = addFilteredRun(b, test_filter_exe, test_filters);
    // OTLP exporter tests launch this resolver helper instead of the test binary.
    const otlp_resolve_fixture = b.addExecutable(.{
        .name = "otlp-resolve-fixture",
        .root_module = b.createModule(.{
            .root_source_file = b.path("packages/telemetry/otlp_resolve_fixture.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "telemetry", .module = telemetry_mod }},
        }),
    });
    // `zig build otlp-tls-test`: exports to a loopback HTTPS collector that
    // presents a certificate from a throwaway CA trusted only by the fixture.
    const otlp_tls_fixture = b.addExecutable(.{
        .name = "otlp-tls-fixture",
        .root_module = b.createModule(.{
            .root_source_file = b.path("packages/telemetry/otlp_tls_fixture.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "telemetry", .module = telemetry_mod }},
        }),
    });
    const run_otlp_tls = b.addSystemCommand(&.{"python3"});
    run_otlp_tls.addFileArg(b.path("tests/otlp_tls.py"));
    run_otlp_tls.addArtifactArg(otlp_tls_fixture);
    run_otlp_tls.addArtifactArg(otlp_resolve_fixture);
    run_otlp_tls.has_side_effects = true;
    const otlp_tls_step = b.step("otlp-tls-test", "Export spans to a loopback HTTPS collector with a private test CA (needs python3 and openssl)");
    otlp_tls_step.dependOn(&run_otlp_tls.step);
    // `zig build tls-client-test`: the pure-Zig TLS client against openssl
    // s_server and scripted hostile servers on loopback.
    const tls_client_fixture = b.addExecutable(.{
        .name = "tls-client-fixture",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/tls_client_fixture.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "client", .module = client_mod }},
        }),
    });
    const run_tls_client = b.addSystemCommand(&.{"python3"});
    run_tls_client.addFileArg(b.path("tests/tls_client.py"));
    run_tls_client.addArtifactArg(tls_client_fixture);
    run_tls_client.has_side_effects = true;
    const tls_client_step = b.step("tls-client-test", "Connect the pure-Zig TLS client to openssl s_server and to hostile servers (needs python3 and openssl)");
    tls_client_step.dependOn(&run_tls_client.step);
    const capacity_step = b.step("listener-capacity-test", "Exercise 1024 concurrent HTTP application connections on Linux");
    if (target.result.os.tag == .linux) {
        const fixture = b.addExecutable(.{
            .name = "listener-capacity",
            .root_module = b.createModule(.{
                .root_source_file = b.path("tests/listener_capacity.zig"),
                .target = target,
                .optimize = optimize,
                .imports = &.{.{ .name = "sluice", .module = sluice_mod }},
            }),
        });
        const run_capacity = b.addSystemCommand(&.{"python3"});
        run_capacity.addFileArg(b.path("tests/listener_capacity.py"));
        run_capacity.addArtifactArg(fixture);
        run_capacity.has_side_effects = true;
        capacity_step.dependOn(&run_capacity.step);
    } else {
        capacity_step.dependOn(&b.addFail("listener-capacity-test requires Linux").step);
    }
    const stream_step = b.step("tls-stream-test", "Exercise TLS stream relay and shared-listener handover on Linux");
    if (target.result.os.tag == .linux and enable_tls) {
        const stream_fixture = b.addExecutable(.{
            .name = "tls-stream-fixture",
            .root_module = b.createModule(.{
                .root_source_file = b.path("tests/tls_stream_fixture.zig"),
                .target = target,
                .optimize = optimize,
                .imports = &.{
                    .{ .name = "ingress", .module = ingress_mod },
                    .{ .name = "core_io", .module = core_io_mod },
                },
            }),
        });
        const run_stream = b.addSystemCommand(&.{"python3"});
        run_stream.addFileArg(b.path("tests/tls_stream.py"));
        run_stream.addArtifactArg(stream_fixture);
        if (b.option(u32, "stream-test-rounds", "Shared TLS listener handovers in the loopback test")) |rounds| {
            run_stream.addArgs(&.{ "--rounds", b.fmt("{d}", .{rounds}) });
        }
        run_stream.has_side_effects = true;
        stream_step.dependOn(&run_stream.step);
    } else {
        stream_step.dependOn(&b.addFail("tls-stream-test requires Linux and -Dprofile=tls, h2 or full").step);
    }
    const otlp_test_options = b.addOptions();
    otlp_test_options.addOptionPath("resolver_fixture", otlp_resolve_fixture.getEmittedBin());
    const otlp_test_import: std.Build.Module.Import = .{ .name = "otlp_test_options", .module = otlp_test_options.createModule() };
    const ingress_test_mod = b.createModule(.{
        .root_source_file = b.path("packages/ingress/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &(ingress_imports ++ .{otlp_test_import}),
    });
    const NamedTest = struct {
        step_name: []const u8,
        desc: []const u8,
        mod: *std.Build.Module,
    };
    const named_tests = [_]NamedTest{
        .{ .step_name = "test-sim", .desc = "Check stream replay and its failure detection", .mod = replay_mod },
        .{
            .step_name = "test-origin-queue",
            .desc = "Run reverse-proxy origin queue unit tests",
            .mod = b.createModule(.{
                .root_source_file = b.path("packages/ingress/origin_queue.zig"),
                .target = target,
                .optimize = optimize,
                .imports = &.{
                    .{ .name = "core_io", .module = core_io_mod },
                    .{ .name = "http_wire", .module = http_wire_mod },
                    .{ .name = "http_server", .module = http_server_mod },
                    .{ .name = "telemetry", .module = telemetry_mod },
                    .{ .name = "build_options", .module = build_options_mod },
                },
            }),
        },
        .{ .step_name = "test-core-io", .desc = "Run core-io unit and simulation tests", .mod = core_io_mod },
        .{ .step_name = "test-tls", .desc = "Run tls package unit tests", .mod = tls_mod },
        .{ .step_name = "test-pki", .desc = "Run pki package unit tests", .mod = pki_mod },
        .{ .step_name = "test-http-framing", .desc = "Run offline zero-C http-framing codec tests", .mod = http_framing_mod },
        .{ .step_name = "test-brotli", .desc = "Run brotli decoder tests", .mod = brotli_mod },
        .{ .step_name = "test-content-coding", .desc = "Run HTTP content decoding tests", .mod = content_coding_mod },
        .{ .step_name = "test-http-wire", .desc = "Run http-wire parser and framing tests", .mod = http_wire_mod },
        .{
            .step_name = "test-telemetry",
            .desc = "Run telemetry and OTLP unit tests",
            .mod = b.createModule(.{
                .root_source_file = b.path("packages/telemetry/root.zig"),
                .target = target,
                .optimize = optimize,
                .imports = &.{ otlp_test_import, telemetry_tls_import },
            }),
        },
        .{ .step_name = "test-http-middleware", .desc = "Run http-middleware unit tests", .mod = http_middleware_mod },
        .{ .step_name = "test-acme", .desc = "Run acme package unit tests", .mod = acme_mod },
        .{ .step_name = "test-client", .desc = "Run client package unit tests", .mod = client_mod },
        .{ .step_name = "test-realtime", .desc = "Run realtime package unit tests", .mod = realtime_mod },
        .{ .step_name = "test-webrtc", .desc = "Run webrtc package unit tests", .mod = webrtc_mod },
        .{ .step_name = "test-cluster", .desc = "Run cluster package unit tests", .mod = cluster_mod },
        .{ .step_name = "test-http-server", .desc = "Run http-server unit and pump tests", .mod = http_server_mod },
        .{ .step_name = "test-ingress", .desc = "Run embeddable ingress server package tests", .mod = ingress_test_mod },
        .{ .step_name = "test-sluice", .desc = "Run sluice umbrella package tests", .mod = sluice_mod },
        .{
            .step_name = "test-native-pumps",
            .desc = "Drive the public HTTP and WebSocket pump over loopback TCP",
            .mod = b.createModule(.{
                .root_source_file = b.path("packages/sluice/native_pump_test.zig"),
                .target = target,
                .optimize = optimize,
                .imports = &.{.{ .name = "sluice", .module = sluice_mod }},
            }),
        },
        .{ .step_name = "test-server", .desc = "Run sluice-server CLI unit tests", .mod = server_cli_mod },
        .{ .step_name = "test-client-cli", .desc = "Run sluice-client CLI unit tests", .mod = client_cli_mod },
        .{ .step_name = "test-load-cli", .desc = "Run sluice-load CLI unit tests", .mod = load_cli_mod },
        .{ .step_name = "test-audit-cli", .desc = "Run sluice-audit CLI unit tests", .mod = audit_cli_mod },
        .{ .step_name = "test-static-cli", .desc = "Run sluice-static CLI unit tests", .mod = static_cli_mod },
        .{ .step_name = "test-ip-identity", .desc = "Run IP identity unit tests", .mod = ip_identity },
        .{ .step_name = "test-certificate-policy", .desc = "Run certificate policy and system roots unit tests", .mod = certificate_policy },
        .{ .step_name = "test-derive-tls", .desc = "Run build-time TLS client derivation unit tests", .mod = derive_module },
        .{ .step_name = "test-verified-tls-client", .desc = "Run unit tests of the derived TLS client", .mod = b.modules.get("verified_tls_client").? },
        .{ .step_name = "test-client-handshake", .desc = "Run TLS client handshake codec unit tests", .mod = client_handshake },
        .{
            .step_name = "test-tls-client-script",
            .desc = "Run the derived TLS client against scripted servers in memory",
            .mod = b.createModule(.{
                .root_source_file = b.path("packages/tls/client_script_test.zig"),
                .target = target,
                .optimize = optimize,
                .imports = &.{.{ .name = "verified_tls_client", .module = b.modules.get("verified_tls_client").? }},
            }),
        },
        .{ .step_name = "test-filter-tool", .desc = "Run -Dtest-filter runner unit tests", .mod = test_filter_mod },
        .{
            .step_name = "test-wasm-imports",
            .desc = "Run the wasm-check import reader unit tests",
            .mod = b.createModule(.{
                .root_source_file = b.path("tools/wasm_imports.zig"),
                .target = target,
                .optimize = optimize,
            }),
        },
        .{
            .step_name = "test-audit-boundaries",
            .desc = "Run boundary audit and repo-map unit tests",
            .mod = b.createModule(.{
                .root_source_file = b.path("tools/audit_boundaries.zig"),
                .target = target,
                .optimize = optimize,
            }),
        },
    };
    for (named_tests) |entry| {
        const unit_tests = b.addTest(.{ .root_module = entry.mod });
        const fast_step = b.step(entry.step_name, entry.desc);
        if (test_filters.len == 0) {
            const run_tests = b.addRunArtifact(unit_tests);
            fast_step.dependOn(&run_tests.step);
            test_step.dependOn(&run_tests.step);
            if (entry.mod == test_filter_mod) {
                const one_match = addFilteredRun(b, test_filter_exe, &.{"only named tests count"});
                addTestBinary(b, one_match, entry.step_name, unit_tests);
                one_match.setName("test filter runs a matching test");
                one_match.expectStdErrMatch("test-filter-tool: test_filter.test.only named tests count as filter matches\n  pass, 0 errors logged, 0 leaks\n");
                one_match.expectExitCode(0);
                fast_step.dependOn(&one_match.step);
                test_step.dependOn(&one_match.step);
                const zero_match = addFilteredRun(b, test_filter_exe, &.{"no-such-test"});
                addTestBinary(b, zero_match, entry.step_name, unit_tests);
                zero_match.setName("test filter without a match fails");
                zero_match.expectExitCode(1);
                zero_match.expectStdErrMatch("-Dtest-filter=no-such-test matched no tests in test-filter-tool");
                fast_step.dependOn(&zero_match.step);
                test_step.dependOn(&zero_match.step);
                const interrupted = addFilteredRun(b, test_filter_exe, &.{ "stops the binary", "matches after the stop" });
                addTestBinary(b, interrupted, "fixture", b.addTest(.{ .root_module = b.createModule(.{
                    .root_source_file = b.path("tools/test_filter_fixture.zig"),
                    .target = b.graph.host,
                }) }));
                interrupted.setName("test filter counts matches after an interrupted test");
                interrupted.expectExitCode(1);
                // Exact, so an unmatched-filter error for the second filter fails the check.
                interrupted.expectStdErrEqual("fixture: test_filter_fixture.test.stops the binary\nerror: fixture stopped in this test (EndOfStream); later matches in it did not run\n");
                fast_step.dependOn(&interrupted.step);
                test_step.dependOn(&interrupted.step);
            }
            continue;
        }
        const run_tests = addFilteredRun(b, test_filter_exe, test_filters);
        for ([_]*std.Build.Step.Run{ run_tests, run_filtered_tests }) |run| {
            addTestBinary(b, run, entry.step_name, unit_tests);
            run.has_side_effects = true;
        }
        fast_step.dependOn(&run_tests.step);
    }
    if (test_filters.len != 0) test_step.dependOn(&run_filtered_tests.step);

    const audit_step = b.step("audit", "Check formatting, boundary invariants, package tests, and cross-compile Windows and mobile PIC client targets");
    const fmt_check = b.addFmt(.{
        .paths = &.{ b.path("build.zig"), b.path("build.zig.zon"), b.path("packages"), b.path("cmd"), b.path("examples"), b.path("tools") },
        .exclude_paths = try exampleOutputs(b),
        .check = true,
    });
    const fmt_step = b.step("fmt-check", "Check Zig source formatting, including standalone examples");
    fmt_step.dependOn(&fmt_check.step);
    audit_step.dependOn(fmt_step);
    if (test_filters.len != 0) {
        audit_step.dependOn(&b.addFail("audit runs every test; -Dtest-filter applies to test and the test-<name> steps").step);
    }
    const boundary_audit_exe = b.addExecutable(.{
        .name = "audit-boundaries",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/audit_boundaries.zig"),
            .target = b.graph.host,
            .optimize = .Debug,
        }),
    });
    const run_boundary_audit = b.addRunArtifact(boundary_audit_exe);
    run_boundary_audit.setCwd(b.path("."));
    const audit_boundaries_step = b.step("audit-boundaries", "Check TLS and socket boundary invariants across packages/ and cmd/");
    audit_boundaries_step.dependOn(&run_boundary_audit.step);
    const run_audit_map = b.addRunArtifact(boundary_audit_exe);
    run_audit_map.addArg("--map");
    run_audit_map.setCwd(b.path("."));
    const audit_map_step = b.step("audit-map", "Print live non-test/test line counts and per-package test targets across packages/ and cmd/");
    audit_map_step.dependOn(&run_audit_map.step);
    audit_step.dependOn(audit_boundaries_step);
    audit_step.dependOn(test_step);
    const windows = b.resolveTargetQuery(.{ .cpu_arch = .x86_64, .os_tag = .windows });
    const core_cross_options = b.addOptions();
    addProtocolOptions(core_cross_options, false, false, false, false);
    const core_cross_options_mod = core_cross_options.createModule();
    const win = client_modules.forCoreTarget(b, windows, optimize, core_cross_options_mod, null);
    for ([_]*std.Build.Module{ win.core_io, win.client }) |mod| {
        const cross_tests = b.addTest(.{ .root_module = mod });
        _ = cross_tests.getEmittedBin();
        audit_step.dependOn(&cross_tests.step);
    }

    const check_mobile_pic_step = b.step(
        "check-mobile-pic",
        "Cross-compile PIC-safe ReleaseSafe static libraries for the client module on aarch64-linux-android and aarch64-ios",
    );
    const MobilePicTarget = struct {
        name: []const u8,
        query: std.Target.Query,
    };
    const mobile_pic_targets = [_]MobilePicTarget{
        .{ .name = "sluice-mobile-pic-android", .query = .{ .cpu_arch = .aarch64, .os_tag = .linux, .abi = .android } },
        .{ .name = "sluice-mobile-pic-ios", .query = .{ .cpu_arch = .aarch64, .os_tag = .ios } },
    };
    for (mobile_pic_targets) |mobile_target| {
        const resolved = b.resolveTargetQuery(mobile_target.query);
        const mobile_mods = client_modules.forCoreTarget(b, resolved, .ReleaseSafe, core_cross_options_mod, true);
        const probe_mod = b.createModule(.{
            .root_source_file = b.path("tests/mobile_pic_client.zig"),
            .target = resolved,
            .optimize = .ReleaseSafe,
            .pic = true,
            .imports = &.{
                .{ .name = "client", .module = mobile_mods.client },
            },
        });
        const probe_lib = b.addLibrary(.{
            .name = mobile_target.name,
            .linkage = .static,
            .root_module = probe_mod,
        });
        _ = probe_lib.getEmittedBin();
        check_mobile_pic_step.dependOn(&probe_lib.step);
    }
    audit_step.dependOn(check_mobile_pic_step);

    const enable_sinebar = b.option(
        bool,
        "enable-sinebar",
        "Enable lazy test-only Sinebar verification matrix (zig build audit-sinebar)",
    ) orelse false;
    const AuditProfileOpt = enum { smoke, deep };
    const audit_profile_opt = b.option(
        AuditProfileOpt,
        "audit-profile",
        "Time budget profile for audit-sinebar (smoke or deep)",
    ) orelse .smoke;

    const audit_sinebar_step = b.step(
        "audit-sinebar",
        "Run lazy Sinebar BFS/VirtualClock and OOM verification matrix across Debug, ReleaseSafe, and ReleaseFast",
    );
    if (!enable_sinebar) {
        audit_sinebar_step.dependOn(&b.addFail("audit-sinebar: pass -Denable-sinebar=true to fetch and run the lazy Sinebar verification matrix").step);
    } else if (b.lazyImport(@This(), "sinebar")) |sinebar_build| {
        if (b.lazyDependency("sinebar", .{})) |sinebar_dep| {
            const sinebar_mod = sinebar_dep.module("sinebar");
            sinebar_build.addAuditMatrix(b, audit_sinebar_step, .{
                .name = "sluice-sinebar-audit",
                .root_source_file = b.path("tools/sinebar_audit.zig"),
                .target = target,
                .modes = &.{ .debug, .safe, .fast },
                .profile = switch (audit_profile_opt) {
                    .smoke => .smoke,
                    .deep => .deep,
                },
                .imports = &.{
                    .{ .name = "sinebar", .module = sinebar_mod },
                },
                .make_imports = makeSinebarAuditImports,
                .configure_module = configureSinebarAuditModule,
            });
        }
    }
    addCFreeCheck(b);
}

/// Compiles each named module for wasm32-freestanding through
/// tools/wasm_check.zig, which forces analysis of its public functions. Refuses
/// a module that links libc or C, and a .wasm that imports from its host.
fn addWasmCheck(b: *std.Build, optimize: std.builtin.OptimizeMode, names: []const []const u8) *std.Build.Step {
    const step = b.step("wasm-check", "Compile the socket-free modules for wasm32-freestanding without libc or C (zig-out/wasm-check)");
    const wasm = b.resolveTargetQuery(.{ .cpu_arch = .wasm32, .os_tag = .freestanding });
    const imports_tool = b.addExecutable(.{
        .name = "wasm-imports",
        .root_module = b.createModule(.{ .root_source_file = b.path("tools/wasm_imports.zig"), .target = b.graph.host }),
    });
    var copies: std.AutoHashMapUnmanaged(*std.Build.Module, *std.Build.Module) = .empty;
    for (names) |name| {
        const source = b.modules.get(name) orelse std.debug.panic("wasm-check: no module named {s}", .{name});
        if (firstNativeInput(b, source)) |found| {
            step.dependOn(&b.addFail(b.fmt("wasm-check: module {s} links {s}", .{ name, found })).step);
            continue;
        }
        const options = b.addOptions();
        options.addOption([]const u8, "name", name);
        const check = b.addExecutable(.{
            .name = name,
            .root_module = b.createModule(.{
                .root_source_file = b.path("tools/wasm_check.zig"),
                .target = wasm,
                .optimize = optimize,
                .imports = &.{
                    .{ .name = "subject", .module = retargetModule(b, source, wasm, optimize, &copies) },
                    .{ .name = "wasm_check_options", .module = options.createModule() },
                },
            }),
        });
        check.entry = .disabled;
        check.rdynamic = true;
        const install = b.addInstallArtifact(check, .{ .dest_dir = .{ .override = .{ .custom = "wasm-check" } } });
        step.dependOn(&install.step);
        const no_imports = b.addRunArtifact(imports_tool);
        no_imports.addArtifactArg(check);
        step.dependOn(&no_imports.step);
    }
    return step;
}

/// A copy of `source` and of everything it imports, for another target. It takes
/// no link inputs along, so `firstNativeInput` must have passed `source`.
fn retargetModule(
    b: *std.Build,
    source: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    copies: *std.AutoHashMapUnmanaged(*std.Build.Module, *std.Build.Module),
) *std.Build.Module {
    if (copies.get(source)) |copy| return copy;
    const copy = b.createModule(.{ .root_source_file = source.root_source_file, .target = target, .optimize = optimize });
    // Recorded before the imports, which may lead back here.
    copies.put(b.allocator, source, copy) catch @panic("OOM");
    for (source.import_table.keys(), source.import_table.values()) |name, import| {
        copy.addImport(name, retargetModule(b, import, target, optimize, copies));
    }
    return copy;
}

/// The first input that is not Zig in `root`'s module graph, following imports
/// and linked libraries, or null.
fn firstNativeInput(b: *std.Build, root: *std.Build.Module) ?[]const u8 {
    var pending: std.ArrayList(*std.Build.Module) = .empty;
    var seen: std.AutoHashMapUnmanaged(*std.Build.Module, void) = .empty;
    pending.append(b.allocator, root) catch @panic("OOM");
    while (pending.pop()) |mod| {
        if ((seen.getOrPut(b.allocator, mod) catch @panic("OOM")).found_existing) continue;
        if (mod.link_libc == true) return "libc";
        if (mod.link_libcpp == true) return "libc++";
        if (mod.frameworks.count() != 0) return "a framework";
        for (mod.link_objects.items) |object| switch (object) {
            .other_step => |library| pending.append(b.allocator, library.root_module) catch @panic("OOM"),
            .c_source_file, .c_source_files => return "C or C++ sources",
            .assembly_file => return "assembly",
            .static_path => return "a prebuilt object",
            .system_lib => |library| return b.fmt("system library {s}", .{library.name}),
            .win32_resource_file => return "a resource file",
        };
        pending.appendSlice(b.allocator, mod.import_table.values()) catch @panic("OOM");
    }
    return null;
}

/// Call after every step is declared. The check fails when any compile step
/// reachable from a top-level step has an input that is not Zig.
fn addCFreeCheck(b: *std.Build) void {
    const step = b.step("c-free-check", "Check that no step of this configuration compiles C, C++ or assembly or links libc");
    var pending: std.ArrayList(*std.Build.Step) = .empty;
    var seen: std.AutoHashMapUnmanaged(*std.Build.Step, void) = .empty;
    for (b.top_level_steps.values()) |top| pending.append(b.allocator, &top.step) catch @panic("OOM");
    while (pending.pop()) |next| {
        if ((seen.getOrPut(b.allocator, next) catch @panic("OOM")).found_existing) continue;
        pending.appendSlice(b.allocator, next.dependencies.items) catch @panic("OOM");
        const compile = next.cast(std.Build.Step.Compile) orelse continue;
        if (firstNativeInput(b, compile.root_module)) |found| {
            step.dependOn(&b.addFail(b.fmt("c-free-check: {s} links {s}", .{ compile.name, found })).step);
        }
    }
}

/// The caller adds each package with `addTestBinary`.
fn addFilteredRun(b: *std.Build, exe: *std.Build.Step.Compile, filters: []const []const u8) *std.Build.Step.Run {
    const run = b.addRunArtifact(exe);
    for (filters) |filter| {
        if (filter.len == 0) std.process.fatal("-Dtest-filter needs a non-empty test name", .{});
        run.addArgs(&.{ "--filter", filter });
    }
    return run;
}

/// `addRunArtifact` applies -fqemu, -fwine and -fdarling only to the program it
/// starts. The filter runner starts `tests` itself, so it is told what to use.
fn addTestBinary(b: *std.Build, run: *std.Build.Step.Run, step_name: []const u8, tests: *std.Build.Step.Compile) void {
    const target = tests.rootModuleTarget();
    const host = b.graph.host.result;
    switch (std.zig.system.getExternalExecutor(b.graph.io, &target, .{
        .host_cpu_arch = host.cpu.arch,
        .host_os_tag = host.os.tag,
        .link_mode = .static,
        .link_libc = false,
    })) {
        .qemu => |program| {
            run.addThirdPartyEnabledArgQemu(.{ .enabled = b.fmt("--emulator={s}", .{program}) });
            // Omitted by the build runner unless --libc-runtimes is given.
            if (target.isGnuLibC() and tests.dependsOnSystemLibrary("c")) {
                const triple = std.zig.target.glibcRuntimeTriple(b.allocator, target.cpu.arch, target.os.tag, target.abi) catch @panic("OOM");
                run.addPrefixedDirectoryArg("--libc-runtimes=", .{ .relative = .{ .base = .libc_runtimes, .sub_path = triple } });
            }
        },
        .wine => |program| run.addThirdPartyEnabledArgWine(.{ .enabled = b.fmt("--emulator={s}", .{program}) }),
        .darling => |program| run.addThirdPartyEnabledArgDarling(.{ .enabled = b.fmt("--emulator={s}", .{program}) }),
        else => {},
    }
    run.addArg(step_name);
    run.addArtifactArg(tests);
}

fn makeSinebarAuditImports(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) []const std.Build.Module.Import {
    const core_opts = b.addOptions();
    addProtocolOptions(core_opts, false, false, false, false);
    const core_opts_mod = core_opts.createModule();

    const core_io = b.createModule(.{
        .root_source_file = b.path("packages/core-io/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    const tls = b.createModule(.{
        .root_source_file = b.path("packages/tls/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "core_io", .module = core_io },
            .{ .name = "build_options", .module = core_opts_mod },
        },
    });
    const http_framing = b.createModule(.{
        .root_source_file = b.path("packages/http-wire/framing.zig"),
        .target = target,
        .optimize = optimize,
    });
    const http_wire = b.createModule(.{
        .root_source_file = b.path("packages/http-wire/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "http_framing", .module = http_framing },
            .{ .name = "core_io", .module = core_io },
            .{ .name = "tls", .module = tls },
            .{ .name = "build_options", .module = core_opts_mod },
        },
    });
    const cluster = b.createModule(.{
        .root_source_file = b.path("packages/cluster/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "tls", .module = tls },
        },
    });
    const derive_client = b.createModule(.{
        .root_source_file = b.path("packages/tls/derive_client.zig"),
        .target = target,
        .optimize = optimize,
    });
    const route_preview = b.createModule(.{
        .root_source_file = b.path("packages/http-server/route_preview.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "http_wire", .module = http_wire },
        },
    });

    const imports = b.allocator.alloc(std.Build.Module.Import, 3) catch @panic("OOM");
    imports[0] = .{ .name = "cluster", .module = cluster };
    imports[1] = .{ .name = "derive_client", .module = derive_client };
    imports[2] = .{ .name = "route_preview", .module = route_preview };
    return imports;
}

fn configureSinebarAuditModule(
    b: *std.Build,
    mod: *std.Build.Module,
    _: std.Build.ResolvedTarget,
    _: std.builtin.OptimizeMode,
) void {
    const std_tls_client = std.Build.LazyPath.zig_lib.path(b, "std/crypto/tls/Client.zig");
    mod.addAnonymousImport("std_tls_client", .{ .root_source_file = std_tls_client });
}

fn addProtocolOptions(options: *std.Build.Step.Options, tls: bool, h2: bool, quic: bool, aws_lc_no_getenv: bool) void {
    options.addOption(bool, "enable_c_cores", tls and h2 and quic);
    options.addOption(bool, "enable_tls", tls);
    options.addOption(bool, "enable_h2", h2);
    options.addOption(bool, "enable_quic", quic);
    options.addOption(bool, "aws_lc_no_getenv", aws_lc_no_getenv);
}

fn disableAwsLcGetenv(b: *std.Build, lib: *std.Build.Step.Compile) void {
    const mod = lib.root_module;
    mod.addIncludePath(b.path("packages/tls"));
    for (mod.link_objects.items) |link_obj| {
        switch (link_obj) {
            .c_source_files => |csf| {
                if (!hasCOrCppStandardFlag(csf.flags)) continue;
                const flags = b.allocator.alloc([]const u8, csf.flags.len + 2) catch @panic("OOM");
                @memcpy(flags[0..csf.flags.len], csf.flags);
                flags[csf.flags.len] = "-include";
                flags[csf.flags.len + 1] = b.root.joinString(b.allocator, "packages/tls/sluice_aws_lc_no_getenv.h") catch @panic("OOM");
                csf.flags = flags;
            },
            else => {},
        }
    }
}

fn hasCOrCppStandardFlag(flags: []const []const u8) bool {
    for (flags) |flag| {
        if (std.mem.startsWith(u8, flag, "-std=")) return true;
    }
    return false;
}

const ClientModules = struct {
    core_io: *std.Build.Module,
    tls: *std.Build.Module,
    pki: *std.Build.Module,
    http_framing: *std.Build.Module,
    http_wire: *std.Build.Module,
    brotli: *std.Build.Module,
    content_coding: *std.Build.Module,
    client: *std.Build.Module,
    certificate_policy: *std.Build.Module,
    ip_identity: *std.Build.Module,
    client_handshake: *std.Build.Module,
    verified_tls_client: *std.Build.Module,

    fn addImports(mods: ClientModules, options: *std.Build.Module) void {
        mods.tls.addImport("core_io", mods.core_io);
        mods.tls.addImport("build_options", options);
        mods.pki.addImport("tls", mods.tls);
        mods.pki.addImport("build_options", options);
        mods.http_wire.addImport("http_framing", mods.http_framing);
        mods.http_wire.addImport("core_io", mods.core_io);
        mods.http_wire.addImport("tls", mods.tls);
        mods.http_wire.addImport("build_options", options);
        mods.client.addImport("core_io", mods.core_io);
        mods.client.addImport("tls", mods.tls);
        mods.client.addImport("pki", mods.pki);
        mods.client.addImport("http_wire", mods.http_wire);
        mods.client.addImport("content_coding", mods.content_coding);
        mods.client.addImport("verified_tls_client", mods.verified_tls_client);
        mods.client.addImport("build_options", options);
    }

    fn forCoreTarget(
        mods: ClientModules,
        b: *std.Build,
        target: std.Build.ResolvedTarget,
        optimize: std.builtin.OptimizeMode,
        options: *std.Build.Module,
        pic: ?bool,
    ) ClientModules {
        var core: ClientModules = undefined;
        inline for (@typeInfo(ClientModules).@"struct".field_names) |name| {
            @field(core, name) = b.createModule(.{
                .root_source_file = @field(mods, name).root_source_file,
                .target = target,
                .optimize = optimize,
                .pic = pic,
            });
        }
        core.verified_tls_client.addImport("certificate_policy", core.certificate_policy);
        core.verified_tls_client.addImport("ip_identity", core.ip_identity);
        core.verified_tls_client.addImport("client_handshake", core.client_handshake);
        core.content_coding.addImport("brotli", core.brotli);
        core.addImports(options);
        return core;
    }
};

fn buildNghttp2(
    b: *std.Build,
    dep: *std.Build.Dependency,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Step.Compile {
    const mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    mod.addIncludePath(dep.path("lib/includes"));
    mod.addIncludePath(dep.path("lib"));
    mod.addCMacro("BUILDING_NGHTTP2", "1");
    mod.addCMacro("NGHTTP2_STATICLIB", "1");
    mod.addCMacro("HAVE_ARPA_INET_H", "1");
    mod.addCMacro("HAVE_NETINET_IN_H", "1");
    mod.addCMacro("HAVE_TIME_H", "1");
    mod.addCSourceFiles(.{
        .root = dep.path(""),
        .files = &.{
            "lib/nghttp2_alpn.c",
            "lib/nghttp2_buf.c",
            "lib/nghttp2_callbacks.c",
            "lib/nghttp2_debug.c",
            "lib/nghttp2_extpri.c",
            "lib/nghttp2_frame.c",
            "lib/nghttp2_hd.c",
            "lib/nghttp2_hd_huffman.c",
            "lib/nghttp2_hd_huffman_data.c",
            "lib/nghttp2_helper.c",
            "lib/nghttp2_http.c",
            "lib/nghttp2_map.c",
            "lib/nghttp2_mem.c",
            "lib/nghttp2_option.c",
            "lib/nghttp2_outbound_item.c",
            "lib/nghttp2_pq.c",
            "lib/nghttp2_priority_spec.c",
            "lib/nghttp2_queue.c",
            "lib/nghttp2_ratelim.c",
            "lib/nghttp2_rcbuf.c",
            "lib/nghttp2_session.c",
            "lib/nghttp2_stream.c",
            "lib/nghttp2_submit.c",
            "lib/nghttp2_time.c",
            "lib/nghttp2_version.c",
            "lib/sfparse.c",
        },
        .flags = &.{ "-std=c11", "-fno-sanitize=undefined" },
    });
    return b.addLibrary(.{ .name = "nghttp2", .linkage = .static, .root_module = mod });
}

fn buildNghttp3(
    b: *std.Build,
    dep: *std.Build.Dependency,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Step.Compile {
    const mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    mod.addIncludePath(dep.path("lib/includes"));
    mod.addIncludePath(dep.path("lib"));
    mod.addCMacro("BUILDING_NGHTTP3", "1");
    mod.addCMacro("NGHTTP3_STATICLIB", "1");
    mod.addCMacro("HAVE_ARPA_INET_H", "1");
    mod.addCMacro("HAVE_NETINET_IN_H", "1");
    mod.addCSourceFiles(.{
        .root = dep.path(""),
        .files = &.{
            "lib/nghttp3_balloc.c",
            "lib/nghttp3_buf.c",
            "lib/nghttp3_callbacks.c",
            "lib/nghttp3_conn.c",
            "lib/nghttp3_conv.c",
            "lib/nghttp3_debug.c",
            "lib/nghttp3_err.c",
            "lib/nghttp3_frame.c",
            "lib/nghttp3_gaptr.c",
            "lib/nghttp3_http.c",
            "lib/nghttp3_idtr.c",
            "lib/nghttp3_ksl.c",
            "lib/nghttp3_map.c",
            "lib/nghttp3_mem.c",
            "lib/nghttp3_objalloc.c",
            "lib/nghttp3_opl.c",
            "lib/nghttp3_pq.c",
            "lib/nghttp3_qpack.c",
            "lib/nghttp3_qpack_huffman.c",
            "lib/nghttp3_qpack_huffman_data.c",
            "lib/nghttp3_range.c",
            "lib/nghttp3_ratelim.c",
            "lib/nghttp3_rcbuf.c",
            "lib/nghttp3_ringbuf.c",
            "lib/nghttp3_settings.c",
            "lib/nghttp3_str.c",
            "lib/nghttp3_stream.c",
            "lib/nghttp3_tnode.c",
            "lib/nghttp3_unreachable.c",
            "lib/nghttp3_vec.c",
            "lib/nghttp3_version.c",
            "lib/sfparse/sfparse.c",
        },
        .flags = &.{ "-std=c11", "-fno-sanitize=undefined" },
    });
    return b.addLibrary(.{ .name = "nghttp3", .linkage = .static, .root_module = mod });
}

fn buildNgtcp2(
    b: *std.Build,
    dep: *std.Build.Dependency,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    libcrypto: *std.Build.Step.Compile,
    libssl: *std.Build.Step.Compile,
) *std.Build.Step.Compile {
    const mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    mod.addIncludePath(dep.path("lib/includes"));
    mod.addIncludePath(dep.path("lib"));
    mod.addIncludePath(dep.path("crypto/includes"));
    mod.addIncludePath(dep.path("crypto"));
    mod.addIncludePath(libcrypto.getEmittedIncludeTree());
    mod.addCMacro("BUILDING_NGTCP2", "1");
    mod.addCMacro("NGTCP2_STATICLIB", "1");
    mod.addCMacro("HAVE_ARPA_INET_H", "1");
    mod.addCMacro("HAVE_NETINET_IN_H", "1");
    if (target.result.os.tag == .linux) mod.addCMacro("HAVE_ENDIAN_H", "1");
    mod.addCSourceFiles(.{
        .root = dep.path(""),
        .files = &.{
            "crypto/boringssl/boringssl.c",
            "crypto/shared.c",
            "lib/ngtcp2_acktr.c",
            "lib/ngtcp2_addr.c",
            "lib/ngtcp2_balloc.c",
            "lib/ngtcp2_bbr.c",
            "lib/ngtcp2_buf.c",
            "lib/ngtcp2_callbacks.c",
            "lib/ngtcp2_cc.c",
            "lib/ngtcp2_cid.c",
            "lib/ngtcp2_conn.c",
            "lib/ngtcp2_conn_info.c",
            "lib/ngtcp2_conv.c",
            "lib/ngtcp2_crypto.c",
            "lib/ngtcp2_dcidtr.c",
            "lib/ngtcp2_err.c",
            "lib/ngtcp2_fmt.c",
            "lib/ngtcp2_frame_chain.c",
            "lib/ngtcp2_gaptr.c",
            "lib/ngtcp2_idtr.c",
            "lib/ngtcp2_ksl.c",
            "lib/ngtcp2_log.c",
            "lib/ngtcp2_map.c",
            "lib/ngtcp2_mem.c",
            "lib/ngtcp2_objalloc.c",
            "lib/ngtcp2_opl.c",
            "lib/ngtcp2_path.c",
            "lib/ngtcp2_pcg.c",
            "lib/ngtcp2_pkt.c",
            "lib/ngtcp2_pmtud.c",
            "lib/ngtcp2_ppe.c",
            "lib/ngtcp2_pq.c",
            "lib/ngtcp2_pv.c",
            "lib/ngtcp2_qlog.c",
            "lib/ngtcp2_range.c",
            "lib/ngtcp2_ratelim.c",
            "lib/ngtcp2_ringbuf.c",
            "lib/ngtcp2_rob.c",
            "lib/ngtcp2_rst.c",
            "lib/ngtcp2_rtb.c",
            "lib/ngtcp2_settings.c",
            "lib/ngtcp2_str.c",
            "lib/ngtcp2_strm.c",
            "lib/ngtcp2_transport_params.c",
            "lib/ngtcp2_unreachable.c",
            "lib/ngtcp2_vec.c",
            "lib/ngtcp2_version.c",
            "lib/ngtcp2_wf.c",
        },
        .flags = &.{ "-std=c11", "-fno-sanitize=undefined" },
    });
    mod.linkLibrary(libssl);
    mod.linkLibrary(libcrypto);
    return b.addLibrary(.{ .name = "ngtcp2", .linkage = .static, .root_module = mod });
}

pub const StaticDevServerStepOptions = struct {
    name: []const u8 = "serve",
    description: []const u8 = "Serve static web assets over HTTP/1.1 with Sluice (zero C deps)",
    host: []const u8 = "127.0.0.1",
    default_port: u16 = 8080,
    roots: []const []const u8 = &.{},
    index_file: []const u8 = "index.html",
    depends_on: []const *std.Build.Step = &.{},
};

fn addStaticDevServerStepForArtifact(
    b: *std.Build,
    exe: *std.Build.Step.Compile,
    opts: StaticDevServerStepOptions,
) *std.Build.Step {
    const run_cmd = b.addRunArtifact(exe);
    run_cmd.addArgs(&.{ "--host", opts.host });
    run_cmd.addArgs(&.{ "--port", b.fmt("{d}", .{opts.default_port}) });
    run_cmd.addArgs(&.{ "--index", opts.index_file });
    for (opts.roots) |root| {
        run_cmd.addArgs(&.{ "--root", root });
    }
    for (opts.depends_on) |dep_step| {
        run_cmd.step.dependOn(dep_step);
    }
    run_cmd.addPassthruArgs();
    const step = b.step(opts.name, opts.description);
    step.dependOn(&run_cmd.step);
    return step;
}

/// Wires a `zig build <name>` step (default `serve`) backed by Sluice's
/// zero-C-dep `sluice-static` binary for downstream Zig/WASM web consumers.
pub fn addStaticDevServerStep(
    b: *std.Build,
    sluice_dep: *std.Build.Dependency,
    opts: StaticDevServerStepOptions,
) *std.Build.Step {
    return addStaticDevServerStepForArtifact(b, sluice_dep.artifact("sluice-static"), opts);
}
