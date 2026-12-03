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

    const root_module = b.createModule(.{
        .root_source_file = b.path("main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "sluice", .module = sluice_dep.module("sluice") },
            .{ .name = "tls_client", .module = sluice_dep.module("verified_tls_client") },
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
    const test_step = b.step("test", "Run the example, certificate policy and derive tool unit tests");
    test_step.dependOn(&b.addRunArtifact(unit_tests).step);
    const policy_tests = b.addTest(.{ .root_module = sluice_dep.module("certificate_policy") });
    test_step.dependOn(&b.addRunArtifact(policy_tests).step);
    const tool_module = b.createModule(.{
        .root_source_file = sluice_dep.path("packages/tls/derive_client.zig"),
        .target = b.graph.host,
    });
    tool_module.addAnonymousImport("std_tls_client", .{
        .root_source_file = std.Build.LazyPath.zig_lib.path(b, "std/crypto/tls/Client.zig"),
    });
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = tool_module })).step);
}
