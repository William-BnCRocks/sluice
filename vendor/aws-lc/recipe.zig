//! Builds AWS-LC's libcrypto and libssl with the Zig build system, no CMake,
//! Perl or Go.
//!
//! Adapted from `vendor/aws-lc/build.zig` of ztls (MIT, see LICENSE beside this
//! file). sources.zig and gen_sources.py are unchanged copies.
//!
//! The file lists come from upstream's CMake build through gen_sources.py;
//! see that script for how to regenerate them after an upgrade. Targets
//! without a list build the portable C code with OPENSSL_NO_ASM. So does
//! x86_64 Windows: upstream's assembly there is NASM syntax, which Zig cannot
//! assemble.

const std = @import("std");
const sources = @import("sources.zig");

pub const Libraries = struct {
    crypto: *std.Build.Step.Compile,
    /// Links `crypto`.
    ssl: *std.Build.Step.Compile,
};

/// `upstream` is the AWS-LC release archive that sources.zig was generated
/// from. Neither library is added to the install step.
pub fn addLibraries(
    b: *std.Build,
    upstream: *std.Build.Dependency,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) Libraries {
    // AWS-LC is built optimized even in Debug builds: a debug build makes
    // handshakes and tests needlessly slow.
    const lib_optimize: std.builtin.OptimizeMode = if (optimize == .debug) .safe else optimize;

    const mod = b.createModule(.{
        .target = target,
        .optimize = lib_optimize,
        .link_libc = true,
        // Constant-time code does things UBSan traps on (shifts of signed
        // values, unaligned loads behind memcpy-free casts); upstream does not
        // build with it either.
        .sanitize_c = .off,
    });

    const t = target.result;
    const platform: ?sources.Target = switch (t.os.tag) {
        .linux => switch (t.cpu.arch) {
            .x86_64 => sources.x86_64_linux,
            .aarch64 => sources.aarch64_linux,
            else => null,
        },
        .macos => switch (t.cpu.arch) {
            .x86_64 => sources.x86_64_macos,
            .aarch64 => sources.aarch64_macos,
            else => null,
        },
        .windows => switch (t.cpu.arch) {
            .aarch64 => sources.aarch64_windows,
            else => null,
        },
        else => null,
    };

    const defines: []const []const u8 = if (platform) |p| p.defines else &.{
        "BORINGSSL_IMPLEMENTATION",
        "BORINGSSL_RELEASE_BUILD",
        "AWS_LC_STDALIGN_AVAILABLE",
        "AWS_LC_BUILTIN_SWAP_SUPPORTED",
        "OPENSSL_NO_ASM",
        "DISABLE_CPU_JITTER_ENTROPY",
    };
    addDefines(mod, defines);
    if (t.os.tag == .windows) mod.linkSystemLibrary("ws2_32", .{});
    mod.addIncludePath(upstream.path("include"));
    mod.addIncludePath(upstream.path("third_party/s2n-bignum/s2n-bignum-imported/include"));

    mod.addCSourceFiles(.{
        .root = upstream.path(""),
        .files = sources.c,
        .flags = &.{
            "-std=gnu11",
            "-fno-common",
            "-fvisibility=hidden",
            "-Wno-unused-parameter",
        },
    });
    if (platform) |p| {
        mod.addCSourceFiles(.{
            .root = upstream.path(""),
            .files = p.@"asm",
            .flags = &.{"-Wa,--noexecstack"},
        });
    }

    const crypto = b.addLibrary(.{
        .name = "crypto",
        .linkage = .static,
        .root_module = mod,
    });
    crypto.installHeadersDirectory(upstream.path("include"), "", .{});

    // libssl is C++, built as upstream does without exceptions or RTTI,
    // against Zig's own libc++. The files that do I/O by themselves are left
    // out (gen_sources.py, SKIP_SSL).
    const ssl_mod = b.createModule(.{
        .target = target,
        .optimize = lib_optimize,
        .link_libc = true,
        .link_libcpp = true,
        .sanitize_c = .off,
    });
    addDefines(ssl_mod, defines);
    ssl_mod.addIncludePath(upstream.path("include"));
    ssl_mod.addCSourceFiles(.{
        .root = upstream.path(""),
        .files = sources.ssl,
        .flags = &.{
            "-std=gnu++11",
            "-fno-common",
            "-fvisibility=hidden",
            "-fno-exceptions",
            "-fno-rtti",
            "-Wno-unused-parameter",
        },
    });
    ssl_mod.linkLibrary(crypto);

    const ssl = b.addLibrary(.{
        .name = "ssl",
        .linkage = .static,
        .root_module = ssl_mod,
    });
    return .{ .crypto = crypto, .ssl = ssl };
}

fn addDefines(mod: *std.Build.Module, defines: []const []const u8) void {
    for (defines) |d| {
        if (std.mem.indexOfScalar(u8, d, '=')) |eq| {
            mod.addCMacro(d[0..eq], d[eq + 1 ..]);
        } else {
            mod.addCMacro(d, "1");
        }
    }
    if (mod.resolved_target.?.result.os.tag == .windows) {
        // As upstream's CMakeLists.txt; WIN32_LEAN_AND_MEAN also keeps
        // wincrypt.h's X509_NAME macro out of the X.509 code.
        mod.addCMacro("WIN32_LEAN_AND_MEAN", "1");
        mod.addCMacro("NOMINMAX", "1");
        mod.addCMacro("_CRT_SECURE_NO_WARNINGS", "1");
    }
    // Upstream sets this on the FIPS module and the assembly only; it just
    // keeps s2n-bignum's symbols hidden, which is right for everything.
    mod.addCMacro("S2N_BN_HIDE_SYMBOLS", "1");
}
