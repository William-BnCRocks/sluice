//! audit_boundaries: Compile-time / CI structural ratchet for Sluice.
//! Tokenizes all Zig source files under `packages/`, `cmd/`, and `examples/`
//! (including `*_test.zig` outside top-level `test` blocks) with `std.zig.Tokenizer`
//! (ignoring comments and ordinary string literals, decoding quoted `@"..."`
//! identifiers, and inspecting `@field(..., "...")` string arguments) and enforces
//! per-file occurrence count caps that cannot grow for:
//! - `SSL_CTX_new` symbol references (use `tls.ctx.createServerCtx` / `createClientCtx`)
//! - `SSL_set_fd` symbol references (route TLS over memory BIO pairs)
//! - `SSL_VERIFY_NONE` symbol references
//! - `SSL_CTX_set_verify` / `SSL_set_verify` calls or references that do not
//!   explicitly pass `SSL_VERIFY_PEER`
//! - raw OS socket references (`<os_ns>.socket` and `@field(<os_ns>, "socket")`
//!   where `<os_ns>` is `posix`, `linux`, `system`, `ws2_32`, `c`, or an alias)
//!   outside `packages/core-io/`.
//! Pass `--map` to print a live file-to-test-target map with non-test and
//! test line counts (purely informational; never fails CI on file size).

const std = @import("std");

const MatchKind = enum {
    ident, // identifier reference (including @"..." and @field(..., "..."))
    verify_mode_missing_peer, // SSL_CTX_set_verify / SSL_set_verify without explicit SSL_VERIFY_PEER mode
    raw_socket_ref, // <os_ns>.socket or @field(<os_ns>, "socket") with or without '('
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
        .kind = .raw_socket_ref,
        .ident = "socket",
        .allowlist = &.{
            .{ .path = "packages/core-io/", .max_count = std.math.maxInt(u32) },
            // Burn-down ratchet: existing Linux socket helper in origin_queue.zig.
            .{ .path = "cmd/sluice-server/origin_queue.zig", .max_count = 1 },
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
    if (std.mem.eql(u8, rel_path, "cmd/sluice-server/origin_queue.zig")) return "zig build test-origin-queue";
    if (std.mem.startsWith(u8, rel_path, "cmd/sluice-server/")) return "zig build test-server -Dprofile=full";
    if (std.mem.startsWith(u8, rel_path, "cmd/sluice-client/")) return "zig build test-client-cli -Dprofile=tls";
    if (std.mem.startsWith(u8, rel_path, "cmd/sluice-load/")) return "zig build test-load-cli -Dprofile=full";
    if (std.mem.startsWith(u8, rel_path, "cmd/sluice-audit/")) return "zig build -Dprofile=full";
    if (std.mem.startsWith(u8, rel_path, "packages/core-io/")) return "zig build test-core-io";
    if (std.mem.eql(u8, rel_path, "packages/tls/ip_identity.zig")) return "zig build test-ip-identity";
    if (std.mem.eql(u8, rel_path, "packages/tls/certificate_policy.zig") or
        std.mem.eql(u8, rel_path, "packages/tls/system_roots.zig")) return "zig build test-certificate-policy";
    if (std.mem.eql(u8, rel_path, "packages/tls/derive_client.zig")) return "zig build test-derive-tls";
    if (std.mem.startsWith(u8, rel_path, "packages/tls/")) return "zig build test-tls -Dprofile=tls";
    if (std.mem.startsWith(u8, rel_path, "packages/pki/")) return "zig build test-pki -Dprofile=tls";
    if (std.mem.eql(u8, rel_path, "packages/http-wire/h2_driver.zig")) return "zig build test-http-wire -Dprofile=h2";
    if (std.mem.eql(u8, rel_path, "packages/http-wire/quic_h3.zig") or
        std.mem.eql(u8, rel_path, "packages/http-wire/c_cores.zig")) return "zig build test-http-wire -Dprofile=full";
    if (std.mem.startsWith(u8, rel_path, "packages/http-wire/")) return "zig build test-http-wire";
    if (std.mem.startsWith(u8, rel_path, "packages/http-middleware/")) return "zig build test-http-middleware";
    if (std.mem.eql(u8, rel_path, "packages/http-server/live_loopback.zig")) return "zig build test-http-server -Dprofile=full";
    if (std.mem.eql(u8, rel_path, "packages/http-server/tls_filter.zig") or
        std.mem.eql(u8, rel_path, "packages/http-server/tls_pump.zig") or
        std.mem.eql(u8, rel_path, "packages/http-server/stream_pump.zig") or
        std.mem.eql(u8, rel_path, "packages/http-server/stream_pump_test.zig")) return "zig build test-http-server -Dprofile=h2";
    if (std.mem.eql(u8, rel_path, "packages/http-server/serve.zig") or
        std.mem.eql(u8, rel_path, "packages/http-server/serve_tls.zig") or
        std.mem.eql(u8, rel_path, "packages/http-server/serve_tls_test.zig") or
        std.mem.eql(u8, rel_path, "packages/http-server/serve_test.zig")) return "zig build test-http-server -Dprofile=tls";
    if (std.mem.startsWith(u8, rel_path, "packages/http-server/")) return "zig build test-http-server";
    if (std.mem.startsWith(u8, rel_path, "packages/acme/")) return "zig build test-acme";
    if (std.mem.startsWith(u8, rel_path, "packages/client/")) return "zig build test-client -Dprofile=tls";
    if (std.mem.eql(u8, rel_path, "packages/telemetry/otlp_tls_fixture.zig")) return "zig build otlp-tls-test";
    if (std.mem.startsWith(u8, rel_path, "packages/telemetry/")) return "zig build test-telemetry";
    if (std.mem.startsWith(u8, rel_path, "packages/realtime/")) return "zig build test-realtime";
    if (std.mem.startsWith(u8, rel_path, "packages/webrtc/")) return "zig build test-webrtc";
    if (std.mem.startsWith(u8, rel_path, "packages/cluster/")) return "zig build test-cluster";
    if (std.mem.startsWith(u8, rel_path, "packages/sluice/")) return "zig build test-sluice";
    return "zig build test";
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

fn hexVal(ch: u8) ?u8 {
    if (ch >= '0' and ch <= '9') return ch - '0';
    if (ch >= 'a' and ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' and ch <= 'F') return ch - 'A' + 10;
    return null;
}

fn unescapeZigBytes(inner: []const u8, buf: *[128]u8) []const u8 {
    if (std.mem.indexOfScalar(u8, inner, '\\') == null) return inner;
    var out_len: usize = 0;
    var i: usize = 0;
    while (i < inner.len and out_len < buf.len) {
        if (inner[i] != '\\' or i + 1 >= inner.len) {
            buf[out_len] = inner[i];
            out_len += 1;
            i += 1;
            continue;
        }
        const esc = inner[i + 1];
        switch (esc) {
            'n' => {
                buf[out_len] = '\n';
                out_len += 1;
                i += 2;
            },
            'r' => {
                buf[out_len] = '\r';
                out_len += 1;
                i += 2;
            },
            't' => {
                buf[out_len] = '\t';
                out_len += 1;
                i += 2;
            },
            '\\', '"', '\'' => {
                buf[out_len] = esc;
                out_len += 1;
                i += 2;
            },
            'x' => {
                if (i + 3 < inner.len) {
                    if (hexVal(inner[i + 2])) |hi| {
                        if (hexVal(inner[i + 3])) |lo| {
                            buf[out_len] = (hi << 4) | lo;
                            out_len += 1;
                            i += 4;
                            continue;
                        }
                    }
                }
                buf[out_len] = inner[i];
                out_len += 1;
                i += 1;
            },
            'u' => {
                if (i + 3 < inner.len and inner[i + 2] == '{') {
                    if (std.mem.indexOfScalarPos(u8, inner, i + 3, '}')) |close_brace| {
                        const hex_slice = inner[i + 3 .. close_brace];
                        if (std.fmt.parseInt(u21, hex_slice, 16) catch null) |cp| {
                            var utf8_tmp: [4]u8 = undefined;
                            if (std.unicode.utf8Encode(cp, &utf8_tmp) catch null) |enc_len| {
                                if (out_len + enc_len <= buf.len) {
                                    @memcpy(buf[out_len .. out_len + enc_len], utf8_tmp[0..enc_len]);
                                    out_len += enc_len;
                                    i = close_brace + 1;
                                    continue;
                                }
                            }
                        }
                    }
                }
                buf[out_len] = inner[i];
                out_len += 1;
                i += 1;
            },
            else => {
                buf[out_len] = esc;
                out_len += 1;
                i += 2;
            },
        }
    }
    return buf[0..out_len];
}

/// Decodes a Zig identifier token lexeme, stripping `@"..."` quotes and unescaping when present.
fn decodeIdent(raw: []const u8, buf: *[128]u8) []const u8 {
    if (raw.len >= 3 and raw[0] == '@' and raw[1] == '"' and raw[raw.len - 1] == '"') {
        return unescapeZigBytes(raw[2 .. raw.len - 1], buf);
    }
    return raw;
}

/// Unquotes and unescapes a Zig string literal token `"..."`.
fn decodeStringLiteral(raw: []const u8, buf: *[128]u8) ?[]const u8 {
    if (raw.len >= 2 and raw[0] == '"' and raw[raw.len - 1] == '"') {
        return unescapeZigBytes(raw[1 .. raw.len - 1], buf);
    }
    return null;
}

const TokenSlice = struct {
    tag: std.zig.Token.Tag,
    loc: std.zig.Token.Loc,
};

fn isBuiltinSocketNamespace(name: []const u8) bool {
    const builtins = [_][]const u8{ "posix", "linux", "system", "ws2_32", "windows", "c" };
    for (builtins) |b| {
        if (std.mem.eql(u8, name, b)) return true;
    }
    return false;
}

fn isSocketNamespace(name: []const u8, aliases: []const []const u8) bool {
    if (isBuiltinSocketNamespace(name)) return true;
    for (aliases) |a| {
        if (std.mem.eql(u8, name, a)) return true;
    }
    return false;
}

fn isAllowedVerifyFlagIdent(name: []const u8) bool {
    return std.mem.eql(u8, name, "c") or
        std.mem.eql(u8, name, "SSL_VERIFY_PEER") or
        std.mem.eql(u8, name, "SSL_VERIFY_FAIL_IF_NO_PEER_CERT") or
        std.mem.eql(u8, name, "SSL_VERIFY_CLIENT_ONCE");
}

/// Returns true only when the token at `callee_end_idx` is immediately followed by `(ctx, mode, cb)`
/// whose 2nd argument (`mode`) explicitly includes `SSL_VERIFY_PEER` and contains only safe flag
/// combination tokens (`c`, `.`, `|`, `SSL_VERIFY_PEER`, `SSL_VERIFY_FAIL_IF_NO_PEER_CERT`,
/// `SSL_VERIFY_CLIENT_ONCE`). Any alias without `(`, literal `0`, cast `@as(c_int, 0)`, variable,
/// or `SSL_VERIFY_NONE` returns false (flagged).
fn isValidVerifyPeerCall(source: []const u8, items: []const TokenSlice, callee_end_idx: usize) bool {
    if (callee_end_idx + 1 >= items.len or items[callee_end_idx + 1].tag != .l_paren) return false;
    var depth: u32 = 0;
    var arg_idx: u32 = 0;
    var arg1_start: ?usize = null;
    var arg1_end: ?usize = null;
    var j: usize = callee_end_idx + 2;
    while (j < items.len) : (j += 1) {
        const tag = items[j].tag;
        if (tag == .l_paren or tag == .l_bracket or tag == .l_brace) {
            depth += 1;
            continue;
        }
        if (tag == .r_paren or tag == .r_bracket or tag == .r_brace) {
            if (depth == 0) {
                if (arg_idx == 1 and arg1_start != null and arg1_end == null) {
                    arg1_end = j;
                }
                break;
            }
            depth -= 1;
            continue;
        }
        if (depth == 0 and tag == .comma) {
            arg_idx += 1;
            if (arg_idx == 1) {
                arg1_start = j + 1;
            } else if (arg_idx == 2) {
                arg1_end = j;
                break;
            }
        }
    }
    const start = arg1_start orelse return false;
    const end = arg1_end orelse return false;
    if (start >= end) return false;

    var has_verify_peer = false;
    var esc_buf: [128]u8 = undefined;
    for (items[start..end]) |tok| {
        switch (tok.tag) {
            .period, .pipe => {},
            .identifier => {
                const id = decodeIdent(source[tok.loc.start..tok.loc.end], &esc_buf);
                if (!isAllowedVerifyFlagIdent(id)) return false;
                if (std.mem.eql(u8, id, "SSL_VERIFY_PEER")) has_verify_peer = true;
            },
            else => return false,
        }
    }
    return has_verify_peer;
}

const FieldBuiltinCall = struct {
    lhs_start: usize,
    lhs_end: usize,
    field_name: []const u8,
    close_paren_idx: usize,
};

/// Parses `@field(lhs_expr, "field_name")` starting at `builtin_idx`.
fn parseFieldBuiltin(source: []const u8, items: []const TokenSlice, builtin_idx: usize, esc_buf: *[128]u8) ?FieldBuiltinCall {
    if (builtin_idx + 1 >= items.len or items[builtin_idx + 1].tag != .l_paren) return null;
    const lhs_start = builtin_idx + 2;
    var depth: u32 = 0;
    var comma_idx: ?usize = null;
    var close_idx: ?usize = null;
    var j: usize = lhs_start;
    while (j < items.len) : (j += 1) {
        const tag = items[j].tag;
        if (tag == .l_paren or tag == .l_bracket or tag == .l_brace) {
            depth += 1;
            continue;
        }
        if (tag == .r_paren or tag == .r_bracket or tag == .r_brace) {
            if (depth == 0) {
                close_idx = j;
                break;
            }
            depth -= 1;
            continue;
        }
        if (depth == 0 and tag == .comma and comma_idx == null) {
            comma_idx = j;
        }
    }
    const c_idx = comma_idx orelse return null;
    const r_idx = close_idx orelse return null;
    if (c_idx + 1 >= r_idx) return null;
    const field_tok = items[c_idx + 1];
    if (field_tok.tag != .string_literal) return null;
    const field_name = decodeStringLiteral(source[field_tok.loc.start..field_tok.loc.end], esc_buf) orelse return null;
    return .{
        .lhs_start = lhs_start,
        .lhs_end = c_idx,
        .field_name = field_name,
        .close_paren_idx = r_idx,
    };
}

fn rangeHasSocketNamespace(
    source: []const u8,
    items: []const TokenSlice,
    start: usize,
    end: usize,
    aliases: []const []const u8,
) bool {
    if (start >= end or end > items.len) return false;
    var esc_buf: [128]u8 = undefined;
    for (items[start..end]) |tok| {
        if (tok.tag == .identifier) {
            const id = decodeIdent(source[tok.loc.start..tok.loc.end], &esc_buf);
            if (isSocketNamespace(id, aliases)) return true;
        } else if (tok.tag == .string_literal) {
            if (decodeStringLiteral(source[tok.loc.start..tok.loc.end], &esc_buf)) |s| {
                if (isSocketNamespace(s, aliases)) return true;
            }
        }
    }
    return false;
}

/// Unwraps grouped receiver expressions like `(std.posix).socket` or `((os)).socket`
/// while excluding function-call receivers like `foo().socket`.
fn unwrapReceiverIdentBeforePeriod(
    source: []const u8,
    items: []const TokenSlice,
    period_idx: usize,
    esc_buf: *[128]u8,
) ?[]const u8 {
    if (period_idx == 0) return null;
    var cur: usize = period_idx - 1;
    while (items[cur].tag == .r_paren) {
        var depth: u32 = 1;
        var k: usize = cur;
        var matched_open: ?usize = null;
        while (k > 0) {
            k -= 1;
            if (items[k].tag == .r_paren) {
                depth += 1;
            } else if (items[k].tag == .l_paren) {
                depth -= 1;
                if (depth == 0) {
                    matched_open = k;
                    break;
                }
            }
        }
        const open_idx = matched_open orelse return null;
        if (open_idx + 1 >= cur) return null;
        if (open_idx > 0 and (items[open_idx - 1].tag == .identifier or items[open_idx - 1].tag == .builtin)) {
            return null;
        }
        cur -= 1;
    }
    if (items[cur].tag != .identifier) return null;
    return decodeIdent(source[items[cur].loc.start..items[cur].loc.end], esc_buf);
}

fn scanSource(
    source: [:0]const u8,
    rel_path: []const u8,
    allocator: std.mem.Allocator,
    violations: *u32,
    quiet: bool,
) !void {
    var tokens: std.ArrayList(TokenSlice) = .empty;
    defer tokens.deinit(allocator);

    var tokenizer = std.zig.Tokenizer.init(source);
    while (true) {
        const tok = tokenizer.next();
        if (tok.tag == .eof) break;
        try tokens.append(allocator, .{ .tag = tok.tag, .loc = tok.loc });
    }

    // Collect namespace aliases to a fixed point so declaration order does not matter.
    var socket_aliases: std.ArrayList([]const u8) = .empty;
    var alias_buffers: std.ArrayList([]u8) = .empty;
    defer {
        for (alias_buffers.items) |b| allocator.free(b);
        alias_buffers.deinit(allocator);
        socket_aliases.deinit(allocator);
    }

    const items = tokens.items;
    var progress = true;
    while (progress) {
        progress = false;
        for (items, 0..) |tok, i| {
            if ((tok.tag == .keyword_const or tok.tag == .keyword_var) and i + 3 < items.len and
                items[i + 1].tag == .identifier and
                items[i + 2].tag == .equal)
            {
                var lhs_buf: [128]u8 = undefined;
                const alias_name = decodeIdent(source[items[i + 1].loc.start..items[i + 1].loc.end], &lhs_buf);
                if (isSocketNamespace(alias_name, socket_aliases.items)) continue;
                var j: usize = i + 3;
                var rhs_has_std_or_alias = false;
                var rhs_has_os_ns = false;
                var rhs_calls_fn = false;
                while (j < items.len and items[j].tag != .semicolon) : (j += 1) {
                    if (items[j].tag == .l_paren) {
                        rhs_calls_fn = true;
                    } else if (items[j].tag == .identifier) {
                        var rhs_buf: [128]u8 = undefined;
                        const id = decodeIdent(source[items[j].loc.start..items[j].loc.end], &rhs_buf);
                        if (std.mem.eql(u8, id, "std") or isSocketNamespace(id, socket_aliases.items)) {
                            rhs_has_std_or_alias = true;
                        }
                        if (isSocketNamespace(id, socket_aliases.items)) {
                            rhs_has_os_ns = true;
                        }
                    } else if (items[j].tag == .string_literal) {
                        var str_buf: [128]u8 = undefined;
                        if (decodeStringLiteral(source[items[j].loc.start..items[j].loc.end], &str_buf)) |s| {
                            if (isSocketNamespace(s, socket_aliases.items)) {
                                rhs_has_os_ns = true;
                            }
                        }
                    }
                }
                if (!rhs_calls_fn and rhs_has_std_or_alias and rhs_has_os_ns) {
                    const duped = try allocator.dupe(u8, alias_name);
                    try alias_buffers.append(allocator, duped);
                    try socket_aliases.append(allocator, duped);
                    progress = true;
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

        if (tok.tag == .builtin) {
            const b_lex = source[tok.loc.start..tok.loc.end];
            if (std.mem.eql(u8, b_lex, "@field")) {
                var fb_buf: [128]u8 = undefined;
                if (parseFieldBuiltin(source, items, i, &fb_buf)) |fb| {
                    for (rules, 0..) |rule, r_idx| {
                        const matched = switch (rule.kind) {
                            .ident => std.mem.eql(u8, fb.field_name, rule.ident),
                            .verify_mode_missing_peer => (std.mem.eql(u8, fb.field_name, "SSL_CTX_set_verify") or
                                std.mem.eql(u8, fb.field_name, "SSL_set_verify")) and
                                !isValidVerifyPeerCall(source, items, fb.close_paren_idx),
                            .raw_socket_ref => std.mem.eql(u8, fb.field_name, "socket") and
                                rangeHasSocketNamespace(source, items, fb.lhs_start, fb.lhs_end, socket_aliases.items),
                        };
                        if (matched) {
                            counts[r_idx] += 1;
                            if (first_line[r_idx] == 0) {
                                first_line[r_idx] = lineNumberAt(source, tok.loc.start);
                            }
                        }
                    }
                }
            }
            continue;
        }

        if (tok.tag != .identifier) continue;
        var lex_buf: [128]u8 = undefined;
        const lexeme = decodeIdent(source[tok.loc.start..tok.loc.end], &lex_buf);

        for (rules, 0..) |rule, r_idx| {
            const matched = switch (rule.kind) {
                .ident => std.mem.eql(u8, lexeme, rule.ident),
                .verify_mode_missing_peer => (std.mem.eql(u8, lexeme, "SSL_CTX_set_verify") or
                    std.mem.eql(u8, lexeme, "SSL_set_verify")) and
                    !isValidVerifyPeerCall(source, items, i),
                .raw_socket_ref => blk: {
                    if (!std.mem.eql(u8, lexeme, "socket")) break :blk false;
                    if (i < 2) break :blk false;
                    if (items[i - 1].tag != .period) break :blk false;
                    var prev_buf: [128]u8 = undefined;
                    const prev_lex = unwrapReceiverIdentBeforePeriod(source, items, i - 1, &prev_buf) orelse break :blk false;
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
    try scanSource(content, rel_path, allocator, violations, false);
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

test "audit_boundaries flags socket function aliases, @field bypasses, and cast-zero verify modes" {
    const gpa = std.testing.allocator;

    // 1. Socket function alias without '('
    {
        var v: u32 = 0;
        try scanSource(
            "const std = @import(\"std\");\npub fn f() void { const make_socket = std.posix.socket; _ = make_socket; }\n",
            "packages/app/foo.zig",
            gpa,
            &v,
            true,
        );
        try std.testing.expectEqual(@as(u32, 1), v);
    }

    // 2. Transitive namespace alias (`const sys = std.posix.system; _ = sys.socket;`)
    {
        var v: u32 = 0;
        try scanSource(
            "const std = @import(\"std\");\npub fn f() void { const sys = std.posix.system; _ = sys.socket; }\n",
            "packages/app/foo.zig",
            gpa,
            &v,
            true,
        );
        try std.testing.expectEqual(@as(u32, 1), v);
    }

    // 3. @field(c, "SSL_CTX_new") and @field(std.posix, "socket")
    {
        var v: u32 = 0;
        try scanSource(
            "pub fn f() void { _ = @field(c, \"SSL_CTX_new\"); _ = @field(std.posix, \"socket\"); }\n",
            "packages/app/foo.zig",
            gpa,
            &v,
            true,
        );
        try std.testing.expectEqual(@as(u32, 2), v);
    }

    // 4. Cast zero and non-SSL_VERIFY_PEER modes in SSL_CTX_set_verify / SSL_set_verify
    {
        var v: u32 = 0;
        try scanSource(
            "pub fn f() void {\n" ++
                "    c.SSL_CTX_set_verify(ctx, @as(c_int, 0), null);\n" ++
                "    c.SSL_set_verify(ssl, mode_var, null);\n" ++
                "    const fn_ptr = c.SSL_CTX_set_verify;\n" ++
                "    _ = fn_ptr;\n" ++
                "}\n",
            "packages/app/foo.zig",
            gpa,
            &v,
            true,
        );
        try std.testing.expectEqual(@as(u32, 3), v);
    }

    // 5. Explicit SSL_VERIFY_PEER and unrelated `.socket` field access pass with 0 violations
    {
        var v: u32 = 0;
        try scanSource(
            "pub fn f(s: anytype) void {\n" ++
                "    c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);\n" ++
                "    _ = s.socket.handle;\n" ++
                "}\n",
            "packages/app/foo.zig",
            gpa,
            &v,
            true,
        );
        try std.testing.expectEqual(@as(u32, 0), v);
    }

    // 6. Hex-escaped @field / @"...", out-of-order alias chain, and grouped (std.posix).socket receiver
    {
        var v: u32 = 0;
        try scanSource(
            "const api = backend;\n" ++
                "const backend = std.posix;\n" ++
                "pub fn f() void {\n" ++
                "    _ = @field(c, \"\\x53SL_CTX_new\");\n" ++
                "    _ = c.@\"\\x53SL_set_fd\";\n" ++
                "    _ = (std.posix).socket;\n" ++
                "    _ = api.socket;\n" ++
                "}\n",
            "packages/app/foo.zig",
            gpa,
            &v,
            true,
        );
        try std.testing.expectEqual(@as(u32, 4), v);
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

    // Large file with no boundary violations passes audit_boundaries cleanly (size is advisory in --map).
    var big_buf: std.ArrayList(u8) = .empty;
    defer big_buf.deinit(gpa);
    for (0..700) |_| {
        try big_buf.appendSlice(gpa, "// line\n");
    }
    const big_src = try big_buf.toOwnedSliceSentinel(gpa, 0);
    defer gpa.free(big_src);
    var v: u32 = 0;
    try scanSource(big_src, "packages/core-io/large_ok.zig", gpa, &v, true);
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
    try std.testing.expectEqualStrings("zig build otlp-tls-test", testTargetFor("packages/telemetry/otlp_tls_fixture.zig"));
    try std.testing.expectEqualStrings("zig build test-http-wire -Dprofile=h2", testTargetFor("packages/http-wire/h2_driver.zig"));
    try std.testing.expectEqualStrings("zig build test-http-wire -Dprofile=full", testTargetFor("packages/http-wire/quic_h3.zig"));
    try std.testing.expectEqualStrings("zig build test-http-server -Dprofile=full", testTargetFor("packages/http-server/live_loopback.zig"));
    try std.testing.expectEqualStrings("zig build test-http-server -Dprofile=h2", testTargetFor("packages/http-server/stream_pump.zig"));
    try std.testing.expectEqualStrings("zig build test-http-server -Dprofile=h2", testTargetFor("packages/http-server/stream_pump_test.zig"));
    try std.testing.expectEqualStrings("zig build test-http-server -Dprofile=tls", testTargetFor("packages/http-server/serve.zig"));
    try std.testing.expectEqualStrings("zig build test-http-server -Dprofile=tls", testTargetFor("packages/http-server/serve_tls.zig"));
    try std.testing.expectEqualStrings("zig build test-http-server -Dprofile=tls", testTargetFor("packages/http-server/serve_tls_test.zig"));
    try std.testing.expectEqualStrings("zig build test-http-server -Dprofile=tls", testTargetFor("packages/http-server/serve_test.zig"));
}
