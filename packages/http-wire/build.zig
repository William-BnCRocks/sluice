const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const http_framing_mod = b.addModule("http_framing", .{
        .root_source_file = b.path("framing.zig"),
        .target = target,
        .optimize = optimize,
    });

    const unit_tests = b.addTest(.{ .root_module = http_framing_mod });
    const run_tests = b.addRunArtifact(unit_tests);
    const test_step = b.step("test", "Run offline zero-C http-framing codec tests");
    test_step.dependOn(&run_tests.step);
}
