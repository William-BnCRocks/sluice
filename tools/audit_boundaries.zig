//! audit_boundaries: Minimal zero-inference token ratchet and live repo map for Sluice.
//!
//! Scope:
//! - Single-pass `std.zig.Tokenizer` scan over `packages/`, `cmd/`, and `examples/`
//!   (ignoring comments, string literals, and top-level `test { ... }` blocks) enforcing
//!   per-file occurrence caps that cannot grow for:
//!   - `SSL_CTX_new` (use `tls.ctx.createServerCtx` / `createClientCtx`)
//!   - `SSL_set_fd` (route TLS over memory BIO pairs)
//!   - `SSL_VERIFY_NONE` (use `tls.ctx.ClientCtxConfig.insecure_skip_verify`)
//!   - `SSL_CTX_set_verify` / `SSL_set_verify` calls whose 2nd argument does not
//!     explicitly pass `SSL_VERIFY_PEER`
//!   - direct `<os_ns>.socket` (`posix`, `linux`, `system`, `ws2_32`, `windows`, `c`)
//!     outside `packages/core-io/`
//! - `--map`: prints a live file-to-test-target map with non-test (`code_lines`) and
//!   `test` (`test_lines`) counts (informational only; never fails CI on file size).
//!
//! Non-goals:
//! - This tool is intentionally NOT a Zig type-checker, alias tracker, `@field`
//!   evaluator, or escape-obfuscation scanner.
//! - C/TLS/OS-shim isolation and pure-module boundaries are enforced by `build.zig`
//!   module scoping and compiler checks rather than source-level inference.

const std = @import("std");

const MatchKind = enum {
    ident,
    verify_mode_missing_peer,
    os_socket,
};

const AllowEntry = struct {
    path: []const u8,
    max_count: u32, // std.math.maxInt(u32) for directory prefix exemptions ending in '/'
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
            .{ .path = "packages/client/streaming_socket_test.zig", .max_count = 1 },
            .{ .path = "packages/pki/x509.zig", .max_count = 2 },
            .{ .path = "cmd/sluice-audit/main.zig", .max_count = 3 },
        },
    },
    .{
        .name = "raw SSL_set_fd (route TLS over memory BIO pairs)",
        .kind = .ident,
        .ident = "SSL_set_fd",
        .allowlist = &.{
            // Burn-down ratchet: per-file counts may shrink but never grow.
            .{ .path = "packages/client/streaming_socket_test.zig", .max_count = 1 },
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
        },
    },
    .{
        .name = "SSL_CTX_set_verify / SSL_set_verify without explicit SSL_VERIFY_PEER mode",
        .kind = .verify_mode_missing_peer,
        .ident = "SSL_CTX_set_verify",
        .allowlist = &.{
            .{ .path = "packages/tls/ctx.zig", .max_count = 1 },
            .{ .path = "packages/http-server/tls_filter.zig", .max_count = 1 },
            .{ .path = "packages/pki/x509.zig", .max_count = 1 },
        },
    },
    .{
        .name = "raw OS socket reference (seal OS sockets inside packages/core-io/)",
        .kind = .os_socket,
        .ident = "socket",
        .allowlist = &.{
            .{ .path = "packages/core-io/", .max_count = std.math.maxInt(u32) },
        },
    },
};

const LineBreakdown = struct {
    code_lines: u32,
    test_lines: u32,
};

fn countLines(source: []const u8) u32 {
    if (source.len == 0) return 0;
    var lines: u32 = 0;
    for (source) |ch| {
        if (ch == '\n') lines += 1;
    }
    if (source[source.len - 1] != '\n') lines += 1;
    return lines;
}

/// Splits a file's line count into non-test lines (`code_lines`) and top-level
/// `test { ... }` block lines (`test_lines`) using `std.zig.Tokenizer`.
fn countCodeAndTestLines(source: [:0]const u8) LineBreakdown {
    const total = countLines(source);
    if (total == 0) return .{ .code_lines = 0, .test_lines = 0 };

    var tokenizer = std.zig.Tokenizer.init(source);
    var brace_depth: u32 = 0;
    var in_test_header = false;
    var in_test_block = false;
    var test_brace_depth: u32 = 0;
    var test_start_line: usize = 0;
    var last_test_end_line: usize = 0;
    var cursor_idx: usize = 0;
    var cursor_line: usize = 1;
    var test_lines: u32 = 0;

    while (true) {
        const tok = tokenizer.next();
        if (tok.tag == .eof) break;

        if (in_test_block) {
            if (tok.tag == .l_brace) {
                test_brace_depth += 1;
            } else if (tok.tag == .r_brace) {
                test_brace_depth -= 1;
                if (test_brace_depth == 0) {
                    const end_line = advanceLine(source, &cursor_idx, &cursor_line, tok.loc.start);
                    const effective_start = @max(test_start_line, last_test_end_line + 1);
                    if (end_line >= effective_start) {
                        test_lines += @intCast(end_line - effective_start + 1);
                    }
                    if (end_line > last_test_end_line) {
                        last_test_end_line = end_line;
                    }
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
            test_start_line = advanceLine(source, &cursor_idx, &cursor_line, tok.loc.start);
            continue;
        }

        if (tok.tag == .l_brace) {
            brace_depth += 1;
        } else if (tok.tag == .r_brace and brace_depth > 0) {
            brace_depth -= 1;
        }
    }

    const clamped_test = @min(test_lines, total);
    return .{
        .code_lines = total - clamped_test,
        .test_lines = clamped_test,
    };
}

fn advanceLine(source: []const u8, cursor_idx: *usize, cursor_line: *usize, target_offset: usize) usize {
    const end = @min(target_offset, source.len);
    while (cursor_idx.* < end) : (cursor_idx.* += 1) {
        if (source[cursor_idx.*] == '\n') cursor_line.* += 1;
    }
    return cursor_line.*;
}

fn testTargetFor(rel_path: []const u8) []const u8 {
    if (std.mem.eql(u8, rel_path, "packages/ingress/origin_queue.zig")) return "zig build test-origin-queue";
    if (std.mem.startsWith(u8, rel_path, "packages/ingress/")) return "zig build test-ingress -Dprofile=full";
    if (std.mem.eql(u8, rel_path, "cmd/http1_exchange.zig")) return "zig build test-client-cli test-load-cli -Dprofile=full";
    if (std.mem.startsWith(u8, rel_path, "cmd/sluice-server/")) return "zig build test-server -Dprofile=full";
    if (std.mem.startsWith(u8, rel_path, "cmd/sluice-client/")) return "zig build test-client-cli -Dprofile=tls";
    if (std.mem.startsWith(u8, rel_path, "cmd/sluice-load/")) return "zig build test-load-cli -Dprofile=full";
    if (std.mem.startsWith(u8, rel_path, "cmd/sluice-audit/")) return "zig build -Dprofile=full";
    if (std.mem.startsWith(u8, rel_path, "packages/core-io/")) return "zig build test-core-io";
    if (std.mem.eql(u8, rel_path, "packages/tls/ip_identity.zig")) return "zig build test-ip-identity";
    if (std.mem.eql(u8, rel_path, "packages/tls/certificate_policy.zig") or
        std.mem.eql(u8, rel_path, "packages/tls/system_roots.zig")) return "zig build test-certificate-policy";
    if (std.mem.eql(u8, rel_path, "packages/tls/derive_client.zig")) return "zig build test-derive-tls";
    if (std.mem.eql(u8, rel_path, "packages/tls/client_handshake.zig")) return "zig build test-client-handshake";
    if (std.mem.eql(u8, rel_path, "packages/tls/client_script_test.zig")) return "zig build test-tls-client-script";
    if (std.mem.startsWith(u8, rel_path, "packages/tls/")) return "zig build test-tls -Dprofile=tls";
    if (std.mem.startsWith(u8, rel_path, "packages/pki/")) return "zig build test-pki -Dprofile=tls";
    if (std.mem.startsWith(u8, rel_path, "packages/brotli/")) return "zig build test-brotli";
    if (std.mem.startsWith(u8, rel_path, "packages/content-coding/")) return "zig build test-content-coding";
    if (std.mem.eql(u8, rel_path, "packages/http-wire/h2_driver.zig")) return "zig build test-http-wire -Dprofile=h2";
    if (std.mem.startsWith(u8, rel_path, "packages/http-wire/quic_h3") or
        std.mem.eql(u8, rel_path, "packages/http-wire/c_cores.zig")) return "zig build test-http-wire -Dprofile=full";
    if (std.mem.eql(u8, rel_path, "packages/http-wire/framing.zig") or
        std.mem.eql(u8, rel_path, "packages/http-wire/multipart.zig") or
        std.mem.eql(u8, rel_path, "packages/http-wire/streaming.zig")) return "zig build test-http-framing -Dprofile=core";
    if (std.mem.startsWith(u8, rel_path, "packages/http-wire/")) return "zig build test-http-wire -Dprofile=full";
    if (std.mem.startsWith(u8, rel_path, "packages/http-middleware/")) return "zig build test-http-middleware";
    if (std.mem.eql(u8, rel_path, "packages/http-server/live_loopback.zig")) return "zig build test-http-server -Dprofile=full";
    if (std.mem.eql(u8, rel_path, "packages/http-server/tls_filter.zig") or
        std.mem.eql(u8, rel_path, "packages/http-server/tls_pump.zig") or
        std.mem.startsWith(u8, rel_path, "packages/http-server/stream_pump")) return "zig build test-http-server -Dprofile=h2";
    if (std.mem.eql(u8, rel_path, "packages/http-server/serve.zig") or
        std.mem.eql(u8, rel_path, "packages/http-server/serve_tls.zig") or
        std.mem.eql(u8, rel_path, "packages/http-server/serve_tls_test.zig") or
        std.mem.eql(u8, rel_path, "packages/http-server/serve_test.zig")) return "zig build test-http-server -Dprofile=tls";
    if (std.mem.startsWith(u8, rel_path, "packages/http-server/")) return "zig build test-http-server -Dprofile=full";
    if (std.mem.startsWith(u8, rel_path, "packages/acme/")) return "zig build test-acme";
    if (std.mem.startsWith(u8, rel_path, "packages/client/")) return "zig build test-client -Dprofile=tls";
    if (std.mem.eql(u8, rel_path, "packages/telemetry/otlp_tls_fixture.zig")) return "zig build otlp-tls-test";
    if (std.mem.startsWith(u8, rel_path, "packages/telemetry/")) return "zig build test-telemetry";
    if (std.mem.startsWith(u8, rel_path, "packages/realtime/")) return "zig build test-realtime";
    if (std.mem.startsWith(u8, rel_path, "packages/webrtc/")) return "zig build test-webrtc";
    if (std.mem.startsWith(u8, rel_path, "packages/cluster/")) return "zig build test-cluster";
    if (std.mem.eql(u8, rel_path, "packages/sluice/native_pump_test.zig")) return "zig build test-native-pumps -Dprofile=core";
    if (std.mem.startsWith(u8, rel_path, "packages/sluice/")) return "zig build test-sluice";
    return "zig build test -Dprofile=full";
}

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

fn isOsSocketNamespace(name: []const u8) bool {
    const namespaces = [_][]const u8{ "posix", "linux", "system", "ws2_32", "windows", "c" };
    for (namespaces) |ns| {
        if (std.mem.eql(u8, name, ns)) return true;
    }
    return false;
}

fn isAllowedVerifyFlagIdent(name: []const u8) bool {
    return std.mem.eql(u8, name, "c") or
        std.mem.eql(u8, name, "SSL_VERIFY_PEER") or
        std.mem.eql(u8, name, "SSL_VERIFY_FAIL_IF_NO_PEER_CERT") or
        std.mem.eql(u8, name, "SSL_VERIFY_CLIENT_ONCE");
}

/// Peeks forward from a `SSL_CTX_set_verify` / `SSL_set_verify` identifier with a
/// value-copied tokenizer and returns true only when immediately followed by `(ctx, mode, cb)`
/// whose 2nd argument explicitly includes `SSL_VERIFY_PEER` using only safe flag tokens.
fn isValidVerifyPeerCall(source: []const u8, after_callee: std.zig.Tokenizer) bool {
    var peek = after_callee;
    if (peek.next().tag != .l_paren) return false;
    var depth: u32 = 0;
    var arg_idx: u32 = 0;
    var arg1_has_tokens = false;
    var has_verify_peer = false;

    while (true) {
        const tok = peek.next();
        if (tok.tag == .eof) return false;
        if (tok.tag == .l_paren or tok.tag == .l_bracket or tok.tag == .l_brace) {
            if (arg_idx == 1) return false;
            depth += 1;
            continue;
        }
        if (tok.tag == .r_paren or tok.tag == .r_bracket or tok.tag == .r_brace) {
            if (depth == 0) break;
            depth -= 1;
            continue;
        }
        if (depth == 0 and tok.tag == .comma) {
            arg_idx += 1;
            if (arg_idx >= 2) break;
            continue;
        }
        if (arg_idx == 1) {
            arg1_has_tokens = true;
            switch (tok.tag) {
                .period, .pipe => {},
                .identifier => {
                    const id = source[tok.loc.start..tok.loc.end];
                    if (!isAllowedVerifyFlagIdent(id)) return false;
                    if (std.mem.eql(u8, id, "SSL_VERIFY_PEER")) has_verify_peer = true;
                },
                else => return false,
            }
        }
    }
    return arg1_has_tokens and has_verify_peer;
}

fn scanSource(
    source: [:0]const u8,
    rel_path: []const u8,
    violations: *u32,
    quiet: bool,
) void {
    var counts: [rules.len]u32 = @splat(0);
    var first_line: [rules.len]usize = @splat(0);

    var tokenizer = std.zig.Tokenizer.init(source);
    var brace_depth: u32 = 0;
    var in_test_header = false;
    var in_test_block = false;
    var test_brace_depth: u32 = 0;

    var prev2_tag: std.zig.Token.Tag = .eof;
    var prev2_lex: []const u8 = "";
    var prev1_tag: std.zig.Token.Tag = .eof;
    var prev1_lex: []const u8 = "";

    while (true) {
        const tok = tokenizer.next();
        if (tok.tag == .eof) break;

        if (in_test_block) {
            if (tok.tag == .l_brace) {
                test_brace_depth += 1;
            } else if (tok.tag == .r_brace) {
                test_brace_depth -= 1;
                if (test_brace_depth == 0) {
                    in_test_block = false;
                    prev2_tag = .eof;
                    prev1_tag = .eof;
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

        const lexeme = source[tok.loc.start..tok.loc.end];

        if (tok.tag == .l_brace) {
            brace_depth += 1;
        } else if (tok.tag == .r_brace and brace_depth > 0) {
            brace_depth -= 1;
        } else if (tok.tag == .identifier) {
            for (rules, 0..) |rule, r_idx| {
                const matched = switch (rule.kind) {
                    .ident => std.mem.eql(u8, lexeme, rule.ident),
                    .verify_mode_missing_peer => (std.mem.eql(u8, lexeme, "SSL_CTX_set_verify") or
                        std.mem.eql(u8, lexeme, "SSL_set_verify")) and
                        !isValidVerifyPeerCall(source, tokenizer),
                    .os_socket => std.mem.eql(u8, lexeme, "socket") and
                        prev1_tag == .period and
                        prev2_tag == .identifier and
                        isOsSocketNamespace(prev2_lex),
                };
                if (matched) {
                    counts[r_idx] += 1;
                    if (first_line[r_idx] == 0) {
                        first_line[r_idx] = lineNumberAt(source, tok.loc.start);
                    }
                }
            }
        }

        prev2_tag = prev1_tag;
        prev2_lex = prev1_lex;
        prev1_tag = tok.tag;
        prev1_lex = lexeme;
    }

    for (rules, 0..) |rule, r_idx| {
        const count = counts[r_idx];
        if (count == 0) continue;
        const cap = maxAllowed(rel_path, rule.allowlist);
        if (count > cap) {
            if (!quiet) {
                std.debug.print(
                    "audit_boundaries VIOLATION: {s}:{d}: {s} (found {d}, allowed {d})\n",
                    .{ rel_path, first_line[r_idx], rule.name, count, cap },
                );
            }
            violations.* += (count - cap);
        }
    }
}

fn scanFile(io: std.Io, allocator: std.mem.Allocator, rel_path: []const u8, violations: *u32) !void {
    const cwd = std.Io.Dir.cwd();
    const content = try cwd.readFileAllocOptions(io, rel_path, allocator, .limited(2 * 1024 * 1024), .of(u8), 0);
    defer allocator.free(content);
    scanSource(content, rel_path, violations, false);
}

fn scanDir(io: std.Io, allocator: std.mem.Allocator, root_rel: []const u8, violations: *u32) !void {
    const cwd = std.Io.Dir.cwd();
    var dir = cwd.openDir(io, root_rel, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return err,
    };
    defer dir.close(io);

    var walker = try dir.walkSelectively(allocator);
    defer walker.deinit();

    while (try walker.next(io)) |entry| {
        if (entry.kind == .directory) {
            if (std.mem.eql(u8, root_rel, "examples") and
                (std.mem.eql(u8, entry.basename, ".zig-cache") or
                    std.mem.eql(u8, entry.basename, "zig-out") or
                    std.mem.eql(u8, entry.basename, "zig-pkg"))) continue;
            try walker.enter(io, entry);
            continue;
        }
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

const MapEntry = struct {
    raw_rel: []u8,
    display_rel: []u8,
};

fn printDirMap(io: std.Io, allocator: std.mem.Allocator, root_rel: []const u8, out: *std.Io.Writer) !void {
    var dir = try std.Io.Dir.cwd().openDir(io, root_rel, .{ .iterate = true });
    defer dir.close(io);

    var walker = try dir.walk(allocator);
    defer walker.deinit();

    var entries: std.ArrayList(MapEntry) = .empty;
    defer {
        for (entries.items) |e| {
            allocator.free(e.raw_rel);
            allocator.free(e.display_rel);
        }
        entries.deinit(allocator);
    }
    while (try walker.next(io)) |entry| {
        if (entry.kind != .file) continue;
        if (!std.mem.endsWith(u8, entry.path, ".zig")) continue;
        const raw_rel = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ root_rel, entry.path });
        errdefer allocator.free(raw_rel);
        const display_rel = try allocator.dupe(u8, raw_rel);
        errdefer allocator.free(display_rel);
        for (display_rel) |*ch| {
            if (ch.* == '\\') ch.* = '/';
        }
        try entries.append(allocator, .{ .raw_rel = raw_rel, .display_rel = display_rel });
    }
    std.mem.sort(MapEntry, entries.items, {}, struct {
        fn lessThan(_: void, a: MapEntry, b: MapEntry) bool {
            const ord = std.mem.order(u8, a.display_rel, b.display_rel);
            if (ord != .eq) return ord == .lt;
            return std.mem.lessThan(u8, a.raw_rel, b.raw_rel);
        }
    }.lessThan);

    for (entries.items) |entry| {
        const source = try std.Io.Dir.cwd().readFileAllocOptions(io, entry.raw_rel, allocator, .limited(4 * 1024 * 1024), .of(u8), 0);
        defer allocator.free(source);
        const stats = countCodeAndTestLines(source);
        const target = testTargetFor(entry.display_rel);
        try out.print("{s}\t{d}\t{d}\t{s}\n", .{ entry.display_rel, stats.code_lines, stats.test_lines, target });
    }
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const allocator = init.gpa;

    var print_map = false;
    var args = try init.minimal.args.iterateAllocator(allocator);
    defer args.deinit();
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--map")) print_map = true;
    }

    if (print_map) {
        var out_buf: [4096]u8 = undefined;
        var stdout_writer = std.Io.File.stdout().writer(io, &out_buf);
        const out = &stdout_writer.interface;
        try out.writeAll("path\tcode_lines\ttest_lines\ttest_target\n");
        try printDirMap(io, allocator, "packages", out);
        try printDirMap(io, allocator, "cmd", out);
        try out.flush();
        return;
    }

    var violations: u32 = 0;

    try scanDir(io, allocator, "packages", &violations);
    try scanDir(io, allocator, "cmd", &violations);
    try scanDir(io, allocator, "examples", &violations);

    if (violations > 0) {
        std.debug.print("audit_boundaries FAILED: {d} boundary violation(s)\n", .{violations});
        std.process.exit(1);
    }
    std.debug.print("audit_boundaries PASSED: 0 boundary violations\n", .{});
}

test "audit_boundaries ratchets raw TLS, non-peer verify modes, and OS socket tokens outside test blocks" {
    {
        var v: u32 = 0;
        scanSource(
            "pub fn f() void {\n" ++
                "    _ = c.SSL_CTX_new;\n" ++
                "    _ = c.SSL_set_fd;\n" ++
                "    _ = c.SSL_VERIFY_NONE;\n" ++
                "    c.SSL_CTX_set_verify(ctx, 0, null);\n" ++
                "    c.SSL_set_verify(ssl, mode_var, null);\n" ++
                "    _ = std.posix.socket;\n" ++
                "}\n",
            "packages/app/foo.zig",
            &v,
            true,
        );
        try std.testing.expectEqual(@as(u32, 6), v);
    }

    // Explicit SSL_VERIFY_PEER calls, comments, strings, top-level test blocks, and unrelated `.socket` fields pass.
    {
        var v: u32 = 0;
        scanSource(
            "// SSL_CTX_new std.posix.socket\n" ++
                "pub fn f(s: anytype) void {\n" ++
                "    c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);\n" ++
                "    _ = \"SSL_VERIFY_NONE\";\n" ++
                "    _ = s.socket.handle;\n" ++
                "}\n" ++
                "test \"allowed in tests\" {\n" ++
                "    _ = c.SSL_CTX_new;\n" ++
                "    _ = std.posix.socket;\n" ++
                "}\n",
            "packages/app/foo.zig",
            &v,
            true,
        );
        try std.testing.expectEqual(@as(u32, 0), v);
    }

    // packages/core-io/ is exempt from the OS socket rule.
    {
        var v: u32 = 0;
        scanSource(
            "pub fn f() void { _ = std.posix.socket; }\n",
            "packages/core-io/os_driver.zig",
            &v,
            true,
        );
        try std.testing.expectEqual(@as(u32, 0), v);
    }
}

test "audit_boundaries separates non-test code lines from test blocks without hard-failing on size" {
    const gpa = std.testing.allocator;
    const sample: [:0]const u8 =
        "const std = @import(\"std\");\n" ++
        "pub fn add(a: u32, b: u32) u32 {\n" ++
        "    return a + b;\n" ++
        "}\n" ++
        "\n" ++
        "test \"add works\" {\n" ++
        "    try std.testing.expectEqual(@as(u32, 3), add(1, 2));\n" ++
        "}\n";

    const stats = countCodeAndTestLines(sample);
    try std.testing.expectEqual(@as(u32, 5), stats.code_lines);
    try std.testing.expectEqual(@as(u32, 3), stats.test_lines);

    var big_buf: std.ArrayList(u8) = .empty;
    defer big_buf.deinit(gpa);
    for (0..700) |_| {
        try big_buf.appendSlice(gpa, "// line\n");
    }
    const big_src = try big_buf.toOwnedSliceSentinel(gpa, 0);
    defer gpa.free(big_src);
    var v: u32 = 0;
    scanSource(big_src, "packages/core-io/large_ok.zig", &v, true);
    try std.testing.expectEqual(@as(u32, 0), v);
}

test "countCodeAndTestLines unions same-line test blocks and testTargetFor routes TLS, telemetry, and HTTP wire files" {
    const same_line = countCodeAndTestLines("test \"a\" {} test \"b\" {}\nconst x: u32 = 1;\n");
    try std.testing.expectEqual(@as(u32, 1), same_line.code_lines);
    try std.testing.expectEqual(@as(u32, 1), same_line.test_lines);

    try std.testing.expectEqualStrings("zig build test-ip-identity", testTargetFor("packages/tls/ip_identity.zig"));
    try std.testing.expectEqualStrings("zig build test-certificate-policy", testTargetFor("packages/tls/certificate_policy.zig"));
    try std.testing.expectEqualStrings("zig build test-certificate-policy", testTargetFor("packages/tls/system_roots.zig"));
    try std.testing.expectEqualStrings("zig build test-derive-tls", testTargetFor("packages/tls/derive_client.zig"));
    try std.testing.expectEqualStrings("zig build test-client-handshake", testTargetFor("packages/tls/client_handshake.zig"));
    try std.testing.expectEqualStrings("zig build test-tls-client-script", testTargetFor("packages/tls/client_script_test.zig"));
    try std.testing.expectEqualStrings("zig build otlp-tls-test", testTargetFor("packages/telemetry/otlp_tls_fixture.zig"));
    try std.testing.expectEqualStrings("zig build test-http-wire -Dprofile=h2", testTargetFor("packages/http-wire/h2_driver.zig"));
    try std.testing.expectEqualStrings("zig build test-http-wire -Dprofile=full", testTargetFor("packages/http-wire/quic_h3.zig"));
    try std.testing.expectEqualStrings("zig build test-http-framing -Dprofile=core", testTargetFor("packages/http-wire/framing.zig"));
    try std.testing.expectEqualStrings("zig build test-http-framing -Dprofile=core", testTargetFor("packages/http-wire/multipart.zig"));
    try std.testing.expectEqualStrings("zig build test-http-framing -Dprofile=core", testTargetFor("packages/http-wire/streaming.zig"));
    try std.testing.expectEqualStrings("zig build test-http-server -Dprofile=full", testTargetFor("packages/http-server/live_loopback.zig"));
    try std.testing.expectEqualStrings("zig build test-http-server -Dprofile=h2", testTargetFor("packages/http-server/stream_pump.zig"));
    try std.testing.expectEqualStrings("zig build test-http-server -Dprofile=h2", testTargetFor("packages/http-server/stream_pump_test.zig"));
    try std.testing.expectEqualStrings("zig build test-http-server -Dprofile=tls", testTargetFor("packages/http-server/serve.zig"));
    try std.testing.expectEqualStrings("zig build test-http-server -Dprofile=tls", testTargetFor("packages/http-server/serve_tls.zig"));
    try std.testing.expectEqualStrings("zig build test-http-server -Dprofile=tls", testTargetFor("packages/http-server/serve_tls_test.zig"));
    try std.testing.expectEqualStrings("zig build test-http-server -Dprofile=tls", testTargetFor("packages/http-server/serve_test.zig"));
    try std.testing.expectEqualStrings("zig build test-origin-queue", testTargetFor("packages/ingress/origin_queue.zig"));
    try std.testing.expectEqualStrings("zig build test-native-pumps -Dprofile=core", testTargetFor("packages/sluice/native_pump_test.zig"));
    try std.testing.expectEqualStrings("zig build test-ingress -Dprofile=full", testTargetFor("packages/ingress/root.zig"));
    try std.testing.expectEqualStrings("zig build test-server -Dprofile=full", testTargetFor("cmd/sluice-server/main.zig"));
}
