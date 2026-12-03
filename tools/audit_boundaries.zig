//! audit_boundaries: Compile-time / CI structural ratchet for Sluice.
//! Fails `zig build audit` if any new non-test file introduces raw `SSL_CTX_new(`,
//! `SSL_set_fd(`, or `SSL_VERIFY_NONE` outside `packages/tls/ctx.zig` and the
//! explicit shrinking burn-down allowlist.

const std = @import("std");

const Rule = struct {
    name: []const u8,
    needle: []const u8,
    allowlist: []const []const u8,
};

const rules = [_]Rule{
    .{
        .name = "raw SSL_CTX_new (use tls.ctx.createServerCtx / createClientCtx)",
        .needle = "SSL_CTX_new(",
        .allowlist = &.{
            "packages/tls/ctx.zig",
            // Burn-down allowlist: shrink to zero as remaining surfaces migrate onto tls.ctx.
            "packages/client/root.zig",
            "packages/http-server/serve.zig",
            "packages/http-server/live_loopback.zig",
            "packages/http-wire/quic_h3.zig",
            "packages/pki/x509.zig",
            "cmd/sluice-audit/main.zig",
            "cmd/sluice-load/main.zig",
        },
    },
    .{
        .name = "raw SSL_set_fd (route TLS over memory BIO pairs)",
        .needle = "SSL_set_fd(",
        .allowlist = &.{
            // Burn-down allowlist: shrink to zero as PR #54 and CLI wrappers land.
            "packages/client/root.zig",
            "packages/http-server/serve.zig",
            "packages/http-server/live_loopback.zig",
            "cmd/sluice-audit/main.zig",
            "cmd/sluice-client/main.zig",
            "cmd/sluice-load/main.zig",
        },
    },
    .{
        .name = "raw SSL_VERIFY_NONE (use tls.ctx.ClientCtxConfig.insecure_skip_verify)",
        .needle = "SSL_VERIFY_NONE",
        .allowlist = &.{
            "packages/tls/ctx.zig",
            // Burn-down allowlist: shrink to zero as remaining surfaces migrate onto tls.ctx.
            "packages/http-wire/quic_h3.zig",
            "cmd/sluice-load/main.zig",
        },
    },
};

fn isAllowed(rel_path: []const u8, allowlist: []const []const u8) bool {
    for (allowlist) |allowed| {
        if (std.mem.eql(u8, rel_path, allowed)) return true;
    }
    return false;
}

fn scanFile(io: std.Io, allocator: std.mem.Allocator, rel_path: []const u8, violations: *u32) !void {
    const cwd = std.Io.Dir.cwd();
    const content = try cwd.readFileAlloc(io, rel_path, allocator, .limited(2 * 1024 * 1024));
    defer allocator.free(content);

    var lines = std.mem.splitScalar(u8, content, '\n');
    var line_no: usize = 0;
    var in_test_block = false;
    var test_brace_depth: i32 = 0;

    while (lines.next()) |raw_line| {
        line_no += 1;
        const trimmed = std.mem.trim(u8, raw_line, " \t\r");

        // Skip single-line comments.
        if (std.mem.startsWith(u8, trimmed, "//")) continue;

        // Track top-level `test "..." { ... }` blocks so unit tests remain free to construct fixtures.
        if (!in_test_block and (std.mem.startsWith(u8, trimmed, "test \"") or std.mem.startsWith(u8, trimmed, "test {"))) {
            in_test_block = true;
            test_brace_depth = 0;
        }

        if (in_test_block) {
            for (trimmed) |ch| {
                if (ch == '{') test_brace_depth += 1;
                if (ch == '}') test_brace_depth -= 1;
            }
            if (test_brace_depth <= 0 and std.mem.indexOfScalar(u8, trimmed, '}') != null) {
                in_test_block = false;
            }
            continue;
        }

        // Strip trailing inline comments before matching.
        const code = if (std.mem.indexOf(u8, trimmed, "//")) |idx| trimmed[0..idx] else trimmed;
        for (rules) |rule| {
            if (std.mem.indexOf(u8, code, rule.needle) != null) {
                if (!isAllowed(rel_path, rule.allowlist)) {
                    std.debug.print(
                        "audit_boundaries VIOLATION: {s}:{d}: {s}\n",
                        .{ rel_path, line_no, rule.name },
                    );
                    violations.* += 1;
                }
            }
        }
    }
}

fn scanDir(io: std.Io, allocator: std.mem.Allocator, root_rel: []const u8, violations: *u32) !void {
    const cwd = std.Io.Dir.cwd();
    var dir = try cwd.openDir(io, root_rel, .{ .iterate = true });
    defer dir.close(io);

    var walker = try dir.walk(allocator);
    defer walker.deinit();

    while (try walker.next(io)) |entry| {
        if (entry.kind != .file) continue;
        if (!std.mem.endsWith(u8, entry.path, ".zig")) continue;
        if (std.mem.endsWith(u8, entry.path, "_test.zig")) continue;
        const full_rel = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ root_rel, entry.path });
        defer allocator.free(full_rel);
        // Normalize Windows backslashes if ever run on Windows.
        for (full_rel) |*ch| {
            if (ch.* == '\\') ch.* = '/';
        }
        try scanFile(io, allocator, full_rel, violations);
    }
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const allocator = init.gpa;
    var violations: u32 = 0;

    try scanDir(io, allocator, "packages", &violations);
    try scanDir(io, allocator, "cmd", &violations);

    if (violations > 0) {
        std.debug.print("audit_boundaries FAILED: {d} boundary violation(s)\n", .{violations});
        return error.BoundaryAuditFailed;
    }
    std.debug.print("audit_boundaries PASSED (0 boundary violations)\n", .{});
}
