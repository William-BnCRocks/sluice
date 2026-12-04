//! audit_boundaries: Compile-time / CI structural ratchet for Sluice.
//! Tokenizes Zig source files with `std.zig.Tokenizer` (ignoring comments,
//! string literals, and top-level `test` blocks) and fails `zig build audit`
//! if any new non-test file introduces raw `SSL_CTX_new(`, `SSL_set_fd(`,
//! `SSL_VERIFY_NONE`, or `posix.socket(` outside their allowed boundaries.

const std = @import("std");

const MatchKind = enum {
    call_ident, // <ident> followed by '('
    ident, // standalone identifier token
    posix_socket_call, // 'posix' '.' 'socket' '('
};

const Rule = struct {
    name: []const u8,
    kind: MatchKind,
    ident: []const u8,
    allowlist: []const []const u8,
};

const rules = [_]Rule{
    .{
        .name = "raw SSL_CTX_new (use tls.ctx.createServerCtx / createClientCtx)",
        .kind = .call_ident,
        .ident = "SSL_CTX_new",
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
        .kind = .call_ident,
        .ident = "SSL_set_fd",
        .allowlist = &.{
            // Burn-down allowlist: shrink to zero as CLI wrappers migrate onto memory BIOs.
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
        .kind = .ident,
        .ident = "SSL_VERIFY_NONE",
        .allowlist = &.{
            "packages/tls/ctx.zig",
            // Burn-down allowlist: shrink to zero as remaining surfaces migrate onto tls.ctx.
            "packages/http-wire/quic_h3.zig",
            "cmd/sluice-load/main.zig",
        },
    },
    .{
        .name = "raw posix.socket (seal OS socket creation inside packages/core-io/)",
        .kind = .posix_socket_call,
        .ident = "socket",
        .allowlist = &.{
            "packages/core-io/",
        },
    },
};

fn isAllowed(rel_path: []const u8, allowlist: []const []const u8) bool {
    for (allowlist) |allowed| {
        if (std.mem.endsWith(u8, allowed, "/")) {
            if (std.mem.startsWith(u8, rel_path, allowed)) return true;
        } else if (std.mem.eql(u8, rel_path, allowed)) {
            return true;
        }
    }
    return false;
}

fn lineNumberAt(source: []const u8, byte_offset: usize) usize {
    const end = @min(byte_offset, source.len);
    var line: usize = 1;
    for (source[0..end]) |ch| {
        if (ch == '\n') line += 1;
    }
    return line;
}

const TokenSlice = struct {
    tag: std.zig.Token.Tag,
    loc: std.zig.Token.Loc,
};

fn scanSource(source: [:0]const u8, rel_path: []const u8, allocator: std.mem.Allocator, violations: *u32) !void {
    var tokens: std.ArrayList(TokenSlice) = .empty;
    defer tokens.deinit(allocator);

    var tokenizer = std.zig.Tokenizer.init(source);
    while (true) {
        const tok = tokenizer.next();
        if (tok.tag == .eof) break;
        try tokens.append(allocator, .{ .tag = tok.tag, .loc = tok.loc });
    }

    var brace_depth: u32 = 0;
    var in_test_header = false;
    var in_test_block = false;
    var test_brace_depth: u32 = 0;

    const items = tokens.items;
    for (items, 0..) |tok, i| {
        if (in_test_block) {
            if (tok.tag == .l_brace) {
                test_brace_depth += 1;
            } else if (tok.tag == .r_brace) {
                test_brace_depth -= 1;
                if (test_brace_depth == 0) {
                    in_test_block = false;
                }
            }
            continue;
        }

        if (in_test_header) {
            if (tok.tag == .l_brace) {
                in_test_header = false;
                in_test_block = true;
                test_brace_depth = 1;
            }
            continue;
        }

        if (tok.tag == .keyword_test and brace_depth == 0) {
            in_test_header = true;
            continue;
        }

        if (tok.tag == .l_brace) {
            brace_depth += 1;
            continue;
        }
        if (tok.tag == .r_brace) {
            if (brace_depth > 0) brace_depth -= 1;
            continue;
        }

        if (tok.tag != .identifier) continue;
        const lexeme = source[tok.loc.start..tok.loc.end];

        for (rules) |rule| {
            const matched = switch (rule.kind) {
                .ident => std.mem.eql(u8, lexeme, rule.ident),
                .call_ident => std.mem.eql(u8, lexeme, rule.ident) and
                    (i + 1 < items.len and items[i + 1].tag == .l_paren),
                .posix_socket_call => blk: {
                    if (!std.mem.eql(u8, lexeme, "socket")) break :blk false;
                    if (i < 2 or i + 1 >= items.len) break :blk false;
                    if (items[i + 1].tag != .l_paren) break :blk false;
                    if (items[i - 1].tag != .period) break :blk false;
                    if (items[i - 2].tag != .identifier) break :blk false;
                    const prev_lex = source[items[i - 2].loc.start..items[i - 2].loc.end];
                    break :blk std.mem.eql(u8, prev_lex, "posix");
                },
            };
            if (matched and !isAllowed(rel_path, rule.allowlist)) {
                const line_no = lineNumberAt(source, tok.loc.start);
                std.debug.print(
                    "audit_boundaries VIOLATION: {s}:{d}: {s}\n",
                    .{ rel_path, line_no, rule.name },
                );
                violations.* += 1;
            }
        }
    }
}

fn scanFile(io: std.Io, allocator: std.mem.Allocator, rel_path: []const u8, violations: *u32) !void {
    const cwd = std.Io.Dir.cwd();
    const content = try cwd.readFileAllocOptions(io, rel_path, allocator, .limited(2 * 1024 * 1024), .of(u8), 0);
    defer allocator.free(content);
    try scanSource(content, rel_path, allocator, violations);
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
