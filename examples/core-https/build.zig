const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // `core` keeps sluice free of C dependencies (no AWS-LC, nghttp2, ngtcp2 or
    // nghttp3), so nothing is fetched or compiled besides Zig sources.
    const sluice_dep = b.dependency("sluice", .{
        .target = target,
        .optimize = optimize,
        .profile = .core,
    });

    // `std.crypto.tls.Client` plus a switch that keeps `--ca-file` roots
    // exclusive on Windows, derived in the build cache from this compiler's
    // own lib/std. The tool refuses sources it has not audited.
    const derive_tool = b.addExecutable(.{
        .name = "derive_tls_client",
        .root_module = b.createModule(.{
            .root_source_file = b.path("derive_tls_client.zig"),
            .target = b.graph.host,
        }),
    });
    const derive = b.addRunArtifact(derive_tool);
    derive.addFileArg(std.Build.LazyPath.zig_lib.path(b, "std/crypto/tls/Client.zig"));
    const tls_client = b.createModule(.{
        .root_source_file = derive.addOutputFileArg("Client.zig"),
        .target = target,
        .optimize = optimize,
    });

    const root_module = b.createModule(.{
        .root_source_file = b.path("main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "sluice", .module = sluice_dep.module("sluice") },
            .{ .name = "tls_client", .module = tls_client },
        },
    });

    const exe = b.addExecutable(.{
        .name = "core-https",
        .root_module = root_module,
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.addPassthruArgs();
    const run_step = b.step("run", "Fetch one HTTPS URL with the core-profile consumer");
    run_step.dependOn(&run_cmd.step);

    const unit_tests = b.addTest(.{ .root_module = root_module });
    const test_step = b.step("test", "Run the example's offline unit tests");
    test_step.dependOn(&b.addRunArtifact(unit_tests).step);
    const tool_tests = b.addTest(.{ .root_module = derive_tool.root_module });
    test_step.dependOn(&b.addRunArtifact(tool_tests).step);
}
