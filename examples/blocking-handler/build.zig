const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const sluice_dep = b.dependency("sluice", .{
        // Pure Zig unless asked: -Dprofile=full adds TLS, HTTP/2 and HTTP/3.
        .profile = b.option(enum { core, tls, h2, full }, "profile", "Sluice transport profile") orelse .core,
        .target = target,
        .optimize = optimize,
    });

    const exe = b.addExecutable(.{
        .name = "blocking-handler",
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
    const run_step = b.step("run", "Run the bounded blocking-handler HTTP listener example");
    run_step.dependOn(&run_cmd.step);
}
