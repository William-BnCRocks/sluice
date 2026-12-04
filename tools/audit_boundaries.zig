//! audit_boundaries: Compile-time / CI structural ratchet for Sluice.
//! Tokenizes all Zig source files under `packages/`, `cmd/`, and `examples/`
//! (including `*_test.zig` outside top-level `test` blocks) with `std.zig.Tokenizer`
//! (ignoring comments and ordinary string literals, decoding quoted `@"..."`
//! identifiers) and enforces per-file occurrence count caps that cannot grow for:
//! - `SSL_CTX_new` symbol references (use `tls.ctx.createServerCtx` / `createClientCtx`)
//! - `SSL_set_fd` symbol references (route TLS over memory BIO pairs)
//! - `SSL_VERIFY_NONE` symbol references and literal-`0` verify modes in
//!   `SSL_CTX_set_verify` / `SSL_set_verify`
//! - raw OS socket creation calls (`posix.socket(`, `linux.socket(`, `system.socket(`,
//!   `ws2_32.socket(`, `c.socket(`, and direct aliases of `std.posix` / `std.os.linux`)
//!   outside `packages/core-io/`.

const std = @import("std");

const MatchKind = enum {
    ident, // any identifier reference (including @"..." quoted identifiers)
    verify_literal_zero, // SSL_CTX_set_verify(..., 0, ...) or SSL_set_verify(..., 0, ...)
    raw_socket_call, // <os_ns>.socket( where <os_ns> is posix/linux/system/ws2_32/c or alias
};

const AllowEntry = struct {
    path: []const u8,
    max_count: u32, // 0xFFFFFFFF for directory prefix exemptions ending in '/'
};

const Rule = struct {
    name: []const u8,
    kind: MatchKind,
    ident: []const u8,
    allowlist: []const AllowEntry,
};

const rules = [_]Rule{
    .{
        .name = "raw SSL_CTX_new (use tls.ctx.createServerCtx / createClientCtx)",
        .kind = .ident,
        .ident = "SSL_CTX_new",
        .allowlist = &.{
            .{ .path = "packages/tls/ctx.zig", .max_count = 2 },
            // Burn-down ratchet: per-file counts may shrink but never grow.
            .{ .path = "packages/client/root.zig", .max_count = 2 },
            .{ .path = "packages/client/streaming_socket_test.zig", .max_count = 1 },
            .{ .path = "packages/http-server/serve.zig", .max_count = 2 },
            .{ .path = "packages/http-server/live_loopback.zig", .max_count = 2 },
            .{ .path = "packages/http-wire/quic_h3.zig", .max_count = 3 },
            .{ .path = "packages/pki/x509.zig", .max_count = 2 },
            .{ .path = "cmd/sluice-audit/main.zig", .max_count = 3 },
            .{ .path = "cmd/sluice-load/main.zig", .max_count = 1 },
        },
    },
    .{
        .name = "raw SSL_set_fd (route TLS over memory BIO pairs)",
        .kind = .ident,
        .ident = "SSL_set_fd",
        .allowlist = &.{
            // Burn-down ratchet: per-file counts may shrink but never grow.
            .{ .path = "packages/client/root.zig", .max_count = 2 },
            .{ .path = "packages/client/streaming_socket_test.zig", .max_count = 1 },
            .{ .path = "packages/http-server/serve.zig", .max_count = 1 },
            .{ .path = "packages/http-server/live_loopback.zig", .max_count = 1 },
            .{ .path = "cmd/sluice-audit/main.zig", .max_count = 3 },
            .{ .path = "cmd/sluice-client/main.zig", .max_count = 1 },
            .{ .path = "cmd/sluice-load/main.zig", .max_count = 2 },
        },
    },
    .{
        .name = "raw SSL_VERIFY_NONE (use tls.ctx.ClientCtxConfig.insecure_skip_verify)",
        .kind = .ident,
        .ident = "SSL_VERIFY_NONE",
        .allowlist = &.{
            .{ .path = "packages/tls/ctx.zig", .max_count = 1 },
            // Burn-down ratchet: per-file counts may shrink but never grow.
            .{ .path = "packages/http-wire/quic_h3.zig", .max_count = 2 },
            .{ .path = "cmd/sluice-load/main.zig", .max_count = 1 },
        },
    },
    .{
        .name = "literal 0 verify mode in SSL_CTX_set_verify / SSL_set_verify",
        .kind = .verify_literal_zero,
        .ident = "SSL_CTX_set_verify",
        .allowlist = &.{},
    },
    .{
        .name = "raw OS socket creation (seal OS sockets inside packages/core-io/)",
        .kind = .raw_socket_call,
        .ident = "socket",
        .allowlist = &.{
            .{ .path = "packages/core-io/", .max_count = std.math.maxInt(u32) },
            // Burn-down ratchet: existing Linux socket helper in origin_queue.zig.
            .{ .path = "cmd/sluice-server/origin_queue.zig", .max_count = 1 },
        },
    },
};

fn maxAllowed(rel_path: []const u8, allowlist: []const AllowEntry) u32 {
    for (allowlist) |entry| {
        if (std.mem.endsWith(u8, entry.path, "/")) {
            if (std.mem.startsWith(u8, rel_path, entry.path)) return entry.max_count;
        } else if (std.mem.eql(u8, rel_path, entry.path)) {
            return entry.max_count;
        }
    }
    return 0;
}

fn lineNumberAt(source: []const u8, byte_offset: usize) usize {
    const end = @min(byte_offset, source.len);
    var line: usize = 1;
    for (source[0..end]) |ch| {
        if (ch == '\n') line += 1;
    }
    return line;
}

/// Decodes a Zig identifier token lexeme, stripping `@"..."` quotes when present.
fn decodeIdent(raw: []const u8) []const u8 {
    if (raw.len >= 3 and raw[0] == '@' and raw[1] == '"' and raw[raw.len - 1] == '"') {
        return raw[2 .. raw.len - 1];
    }
    return raw;
}

const TokenSlice = struct {
    tag: std.zig.Token.Tag,
    loc: std.zig.Token.Loc,
};

fn isSocketNamespace(name: []const u8, aliases: []const []const u8) bool {
    const builtins = [_][]const u8{ "posix", "linux", "system", "ws2_32", "c" };
    for (builtins) |b| {
        if (std.mem.eql(u8, name, b)) return true;
    }
    for (aliases) |a| {
        if (std.mem.eql(u8, name, a)) return true;
    }
    return false;
}

fn isZeroLiteral(raw: []const u8) bool {
    if (std.mem.eql(u8, raw, "0")) return true;
    if (std.mem.eql(u8, raw, "0x0") or std.mem.eql(u8, raw, "0x00")) return true;
    if (std.mem.eql(u8, raw, "0b0") or std.mem.eql(u8, raw, "0o0")) return true;
    return false;
}

/// Checks whether a `SSL_CTX_set_verify(` or `SSL_set_verify(` call passes literal `0` as its 2nd arg.
fn isVerifyLiteralZeroCall(source: []const u8, items: []const TokenSlice, ident_idx: usize) bool {
    if (ident_idx + 1 >= items.len or items[ident_idx + 1].tag != .l_paren) return false;
    var depth: u32 = 0;
    var arg_idx: u32 = 0;
    var j: usize = ident_idx + 2;
    while (j < items.len) : (j += 1) {
        const tag = items[j].tag;
        if (tag == .l_paren or tag == .l_bracket or tag == .l_brace) {
            depth += 1;
            continue;
        }
        if (tag == .r_paren or tag == .r_bracket or tag == .r_brace) {
            if (depth == 0) break;
            depth -= 1;
            continue;
        }
        if (depth == 0 and tag == .comma) {
            arg_idx += 1;
            if (arg_idx == 1 and j + 1 < items.len) {
                const next = items[j + 1];
                if (next.tag == .number_literal) {
                    const num = source[next.loc.start..next.loc.end];
                    // Ensure the entire 2nd argument is just the zero literal (followed by ',' or ')')
                    if (isZeroLiteral(num) and j + 2 < items.len and
                        (items[j + 2].tag == .comma or items[j + 2].tag == .r_paren))
                    {
                        return true;
                    }
                }
                return false;
            }
        }
    }
    return false;
}

fn scanSource(source: [:0]const u8, rel_path: []const u8, allocator: std.mem.Allocator, violations: *u32) !void {
    var tokens: std.ArrayList(TokenSlice) = .empty;
    defer tokens.deinit(allocator);

    var tokenizer = std.zig.Tokenizer.init(source);
    while (true) {
        const tok = tokenizer.next();
        if (tok.tag == .eof) break;
        try tokens.append(allocator, .{ .tag = tok.tag, .loc = tok.loc });
    }

    // Collect direct namespace aliases like `const os = std.posix;` or `const lx = std.os.linux;`
    var socket_aliases: std.ArrayList([]const u8) = .empty;
    defer socket_aliases.deinit(allocator);

    const items = tokens.items;
    for (items, 0..) |tok, i| {
        if (tok.tag == .keyword_const and i + 5 < items.len and
            items[i + 1].tag == .identifier and
            items[i + 2].tag == .equal and
            items[i + 3].tag == .identifier and
            items[i + 4].tag == .period and
            items[i + 5].tag == .identifier)
        {
            const alias_name = decodeIdent(source[items[i + 1].loc.start..items[i + 1].loc.end]);
            const rhs_a = decodeIdent(source[items[i + 3].loc.start..items[i + 3].loc.end]);
            const rhs_b = decodeIdent(source[items[i + 5].loc.start..items[i + 5].loc.end]);
            if (std.mem.eql(u8, rhs_a, "std") and std.mem.eql(u8, rhs_b, "posix")) {
                try socket_aliases.append(allocator, alias_name);
            } else if (std.mem.eql(u8, rhs_a, "std") and std.mem.eql(u8, rhs_b, "os") and
                i + 7 < items.len and items[i + 6].tag == .period and items[i + 7].tag == .identifier)
            {
                const rhs_c = decodeIdent(source[items[i + 7].loc.start..items[i + 7].loc.end]);
                if (std.mem.eql(u8, rhs_c, "linux") or std.mem.eql(u8, rhs_c, "windows")) {
                    try socket_aliases.append(allocator, alias_name);
                }
            }
        }
    }

    var counts: [rules.len]u32 = @splat(0);
    var first_line: [rules.len]usize = @splat(0);

    var brace_depth: u32 = 0;
    var in_test_header = false;
    var in_test_block = false;
    var test_brace_depth: u32 = 0;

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
        const lexeme = decodeIdent(source[tok.loc.start..tok.loc.end]);

        for (rules, 0..) |rule, r_idx| {
            const matched = switch (rule.kind) {
                .ident => std.mem.eql(u8, lexeme, rule.ident),
                .verify_literal_zero => (std.mem.eql(u8, lexeme, "SSL_CTX_set_verify") or
                    std.mem.eql(u8, lexeme, "SSL_set_verify")) and
                    isVerifyLiteralZeroCall(source, items, i),
                .raw_socket_call => blk: {
                    if (!std.mem.eql(u8, lexeme, "socket")) break :blk false;
                    if (i < 2 or i + 1 >= items.len) break :blk false;
                    if (items[i + 1].tag != .l_paren) break :blk false;
                    if (items[i - 1].tag != .period) break :blk false;
                    if (items[i - 2].tag != .identifier) break :blk false;
                    const prev_lex = decodeIdent(source[items[i - 2].loc.start..items[i - 2].loc.end]);
                    break :blk isSocketNamespace(prev_lex, socket_aliases.items);
                },
            };
            if (matched) {
                counts[r_idx] += 1;
                if (first_line[r_idx] == 0) {
                    first_line[r_idx] = lineNumberAt(source, tok.loc.start);
                }
            }
        }
    }

    for (rules, 0..) |rule, r_idx| {
        const count = counts[r_idx];
        if (count == 0) continue;
        const cap = maxAllowed(rel_path, rule.allowlist);
        if (count > cap) {
            std.debug.print(
                "audit_boundaries VIOLATION: {s}:{d}: {s} (found {d}, allowed {d})\n",
                .{ rel_path, first_line[r_idx], rule.name, count, cap },
            );
            violations.* += (count - cap);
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
    var dir = cwd.openDir(io, root_rel, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return err,
    };
    defer dir.close(io);

    var walker = try dir.walk(allocator);
    defer walker.deinit();

    while (try walker.next(io)) |entry| {
        if (entry.kind != .file) continue;
        if (!std.mem.endsWith(u8, entry.path, ".zig")) continue;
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
    try scanDir(io, allocator, "examples", &violations);

    if (violations > 0) {
        std.debug.print("audit_boundaries FAILED: {d} boundary violation(s)\n", .{violations});
        return error.BoundaryAuditFailed;
    }
    std.debug.print("audit_boundaries PASSED (0 boundary violations)\n", .{});
}
