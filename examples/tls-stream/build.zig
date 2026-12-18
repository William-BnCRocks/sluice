const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const sluice_dep = b.dependency("sluice", .{
        .profile = b.option(enum { tls }, "profile", "Sluice transport profile") orelse .tls,
        .target = target,
        .optimize = optimize,
    });

    const exe = b.addExecutable(.{
        .name = "tls-stream",
        .root_module = b.createModule(.{
            .root_source_file = b.path("main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "sluice", .module = sluice_dep.module("sluice") },
            },
        }),
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.addPassthruArgs();
    const run_step = b.step("run", "Run the loopback TLS stream proxy");
    run_step.dependOn(&run_cmd.step);
}
