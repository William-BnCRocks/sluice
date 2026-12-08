//! Single-dispatcher runtime management of per-name SNI TLS certificates (`/admin/sni`).

const std = @import("std");
const build_options = @import("build_options");
const pki = @import("pki");
const http_wire = @import("http_wire");
const http_server = @import("http_server");

const tls_filter = http_server.tls_filter;
const UnknownSniPolicy = tls_filter.UnknownSniPolicy;

pub const reply_bytes_max: usize = 512;
const pem_chain_bytes_max: usize = 16 * 1024;
const pem_key_bytes_max: usize = 8 * 1024;

pub const Reply = struct {
    status: u16,
    body: []const u8,
    allow: ?[]const u8 = null,
};

pub const PemParts = struct {
    chain: []const u8,
    key: []const u8,
};

pub fn parseUnknownSniPolicy(value: []const u8) error{InvalidUnknownSniPolicy}!UnknownSniPolicy {
    if (std.mem.eql(u8, value, "default")) return .default_certificate;
    if (std.mem.eql(u8, value, "reject-uncovered")) return .reject_uncovered;
    if (std.mem.eql(u8, value, "reject")) return .reject;
    return error.InvalidUnknownSniPolicy;
}

pub fn validateUnknownSniStartup(
    unknown_sni: tls_filter.UnknownSniPolicy,
    h3_max: u32,
) error{ UnsupportedUnknownSniBootstrap, UnsupportedH3UnknownSniPolicy }!void {
    // The SNI table starts empty on CLI startup; `.reject` would block the default
    // localhost identity before `/admin/sni` can install the first certificate.
    if (unknown_sni == .reject) return error.UnsupportedUnknownSniBootstrap;
    // HTTP/3 uses a separate TLS context without the TCP SNI table/callback.
    if (h3_max > 0 and unknown_sni != .default_certificate) return error.UnsupportedH3UnknownSniPolicy;
}

pub fn formatUnknownSniPolicy(policy: UnknownSniPolicy) []const u8 {
    return switch (policy) {
        .default_certificate => "default",
        .reject_uncovered => "reject-uncovered",
        .reject => "reject",
    };
}

/// Splits a concatenated PEM payload containing one or more `CERTIFICATE` blocks
/// and exactly one unencrypted private-key block into separate chain and key slices.
/// Rejects trailing/interstitial non-whitespace garbage, unknown PEM labels, and duplicate keys.
pub fn splitPemBundle(raw: []const u8, chain_out: []u8, key_out: []u8) !PemParts {
    const begin_prefix = "-----BEGIN ";
    const end_prefix = "-----END ";
    const dash_suffix = "-----";

    var chain_len: usize = 0;
    var key_len: usize = 0;
    var saw_cert = false;
    var saw_key = false;
    var pos: usize = 0;

    while (pos < raw.len) {
        while (pos < raw.len and isAsciiSpace(raw[pos])) : (pos += 1) {}
        if (pos == raw.len) break;

        if (!std.mem.startsWith(u8, raw[pos..], begin_prefix)) return error.InvalidPemBody;
        const block_start = pos;
        const label_start = pos + begin_prefix.len;
        const line_end_rel = std.mem.indexOfScalar(u8, raw[label_start..], '\n') orelse return error.InvalidPemBody;
        var header_line = raw[label_start .. label_start + line_end_rel];
        if (header_line.len > 0 and header_line[header_line.len - 1] == '\r') {
            header_line = header_line[0 .. header_line.len - 1];
        }
        if (!std.mem.endsWith(u8, header_line, dash_suffix)) return error.InvalidPemBody;
        const label = header_line[0 .. header_line.len - dash_suffix.len];
        if (label.len == 0 or label.len > 48) return error.InvalidPemBody;

        var end_marker_buf: [80]u8 = undefined;
        const end_marker = std.fmt.bufPrint(&end_marker_buf, "{s}{s}{s}", .{ end_prefix, label, dash_suffix }) catch return error.InvalidPemBody;

        const body_start = label_start + line_end_rel + 1;
        const end_rel = std.mem.indexOf(u8, raw[body_start..], end_marker) orelse return error.InvalidPemBody;
        var block_end = body_start + end_rel + end_marker.len;
        if (block_end < raw.len and raw[block_end] == '\r') block_end += 1;
        if (block_end < raw.len and raw[block_end] == '\n') {
            block_end += 1;
        } else if (block_end < raw.len) {
            return error.InvalidPemBody;
        }

        const block = raw[block_start..block_end];
        if (std.mem.eql(u8, label, "CERTIFICATE")) {
            if (chain_len + block.len + 1 > chain_out.len) return error.PayloadTooLarge;
            @memcpy(chain_out[chain_len .. chain_len + block.len], block);
            chain_len += block.len;
            if (block[block.len - 1] != '\n') {
                chain_out[chain_len] = '\n';
                chain_len += 1;
            }
            saw_cert = true;
        } else if (std.mem.eql(u8, label, "PRIVATE KEY") or
            std.mem.eql(u8, label, "EC PRIVATE KEY") or
            std.mem.eql(u8, label, "RSA PRIVATE KEY"))
        {
            if (saw_key) return error.MultiplePrivateKeys;
            if (block.len + 1 > key_out.len) return error.PayloadTooLarge;
            @memcpy(key_out[0..block.len], block);
            key_len = block.len;
            if (block[block.len - 1] != '\n') {
                key_out[key_len] = '\n';
                key_len += 1;
            }
            saw_key = true;
        } else {
            return error.InvalidPemBody;
        }

        pos = block_end;
    }

    if (!saw_cert) return error.MissingCertificate;
    if (!saw_key) return error.MissingPrivateKey;
    return .{ .chain = chain_out[0..chain_len], .key = key_out[0..key_len] };
}

fn skipJsonSpace(raw: []const u8, pos: *usize) void {
    while (pos.* < raw.len and isAsciiSpace(raw[pos.*])) : (pos.* += 1) {}
}

fn parseHexDigit(b: u8) ?u16 {
    return switch (b) {
        '0'...'9' => b - '0',
        'a'...'f' => b - 'a' + 10,
        'A'...'F' => b - 'A' + 10,
        else => null,
    };
}

fn parseJsonUnicodeEscape(raw: []const u8, pos: *usize) !u21 {
    if (pos.* + 4 > raw.len) return error.InvalidJson;
    var val: u16 = 0;
    for (0..4) |_| {
        const d = parseHexDigit(raw[pos.*]) orelse return error.InvalidJson;
        val = (val << 4) | d;
        pos.* += 1;
    }
    // Reject lone or surrogate code points; PEM is ASCII.
    if (val >= 0xD800 and val <= 0xDFFF) return error.InvalidJson;
    return @intCast(val);
}

fn decodeJsonStringInto(raw: []const u8, pos: *usize, out: []u8) !usize {
    if (pos.* >= raw.len or raw[pos.*] != '"') return error.InvalidJson;
    pos.* += 1;
    var out_len: usize = 0;
    while (pos.* < raw.len) {
        const b = raw[pos.*];
        pos.* += 1;
        if (b == '"') return out_len;
        if (b < 0x20) return error.InvalidJson;
        if (b != '\\') {
            if (out_len >= out.len) return error.PayloadTooLarge;
            out[out_len] = b;
            out_len += 1;
            continue;
        }
        if (pos.* >= raw.len) return error.InvalidJson;
        const esc = raw[pos.*];
        pos.* += 1;
        switch (esc) {
            '"', '\\', '/' => {
                if (out_len >= out.len) return error.PayloadTooLarge;
                out[out_len] = esc;
                out_len += 1;
            },
            'b' => {
                if (out_len >= out.len) return error.PayloadTooLarge;
                out[out_len] = 0x08;
                out_len += 1;
            },
            'f' => {
                if (out_len >= out.len) return error.PayloadTooLarge;
                out[out_len] = 0x0C;
                out_len += 1;
            },
            'n' => {
                if (out_len >= out.len) return error.PayloadTooLarge;
                out[out_len] = '\n';
                out_len += 1;
            },
            'r' => {
                if (out_len >= out.len) return error.PayloadTooLarge;
                out[out_len] = '\r';
                out_len += 1;
            },
            't' => {
                if (out_len >= out.len) return error.PayloadTooLarge;
                out[out_len] = '\t';
                out_len += 1;
            },
            'u' => {
                const cp = try parseJsonUnicodeEscape(raw, pos);
                var utf8_buf: [4]u8 = undefined;
                const n = std.unicode.utf8Encode(cp, &utf8_buf) catch return error.InvalidJson;
                if (out_len + n > out.len) return error.PayloadTooLarge;
                @memcpy(out[out_len .. out_len + n], utf8_buf[0..n]);
                out_len += n;
            },
            else => return error.InvalidJson,
        }
    }
    return error.InvalidJson;
}

/// Zero-heap streaming JSON object decoder for `{"cert_pem":"...","key_pem":"..."}`.
/// Decodes escapes directly into `chain_out` and `key_out` so line-broken PEM payloads
/// up to the full cert/key bounds never exhaust an intermediate scratch arena.
fn parseJsonBundle(raw: []const u8, chain_out: []u8, key_out: []u8) !PemParts {
    var pos: usize = 0;
    skipJsonSpace(raw, &pos);
    if (pos >= raw.len or raw[pos] != '{') return error.InvalidJson;
    pos += 1;

    var saw_cert = false;
    var saw_key = false;
    var chain_len: usize = 0;
    var key_len: usize = 0;
    var field_buf: [32]u8 = undefined;

    skipJsonSpace(raw, &pos);
    if (pos < raw.len and raw[pos] == '}') return error.MissingCertificate;

    while (true) {
        skipJsonSpace(raw, &pos);
        const field_len = decodeJsonStringInto(raw, &pos, &field_buf) catch |err| switch (err) {
            error.PayloadTooLarge => return error.InvalidJson,
            else => return err,
        };
        const field = field_buf[0..field_len];

        skipJsonSpace(raw, &pos);
        if (pos >= raw.len or raw[pos] != ':') return error.InvalidJson;
        pos += 1;
        skipJsonSpace(raw, &pos);

        if (std.mem.eql(u8, field, "cert_pem")) {
            if (saw_cert) return error.InvalidJson;
            chain_len = try decodeJsonStringInto(raw, &pos, chain_out);
            saw_cert = true;
        } else if (std.mem.eql(u8, field, "key_pem")) {
            if (saw_key) return error.InvalidJson;
            key_len = try decodeJsonStringInto(raw, &pos, key_out);
            saw_key = true;
        } else {
            return error.InvalidJson;
        }

        skipJsonSpace(raw, &pos);
        if (pos >= raw.len) return error.InvalidJson;
        if (raw[pos] == ',') {
            pos += 1;
            continue;
        }
        if (raw[pos] == '}') {
            pos += 1;
            break;
        }
        return error.InvalidJson;
    }

    skipJsonSpace(raw, &pos);
    if (pos != raw.len) return error.InvalidJson;
    if (!saw_cert or chain_len == 0) return error.MissingCertificate;
    if (!saw_key or key_len == 0) return error.MissingPrivateKey;
    return .{ .chain = chain_out[0..chain_len], .key = key_out[0..key_len] };
}

fn isJsonContentType(content_type: ?[]const u8) bool {
    const ct = content_type orelse return false;
    const semi = std.mem.indexOfScalar(u8, ct, ';') orelse ct.len;
    const media = std.mem.trim(u8, ct[0..semi], " \t");
    return std.ascii.eqlIgnoreCase(media, "application/json");
}

fn isAsciiSpace(b: u8) bool {
    return b == ' ' or b == '\t' or b == '\r' or b == '\n';
}

pub fn handle(
    io: std.Io,
    filter_ctx: *tls_filter.Tls13BioFilter.Context,
    method: http_wire.Method,
    path: []const u8,
    content_type: ?[]const u8,
    body: []const u8,
    scratch: []u8,
) Reply {
    if (std.mem.eql(u8, path, "/admin/sni")) {
        if (method != .GET) {
            return .{ .status = 405, .body = "{\"error\":\"method_not_allowed\"}", .allow = "GET" };
        }
        const json = std.fmt.bufPrint(
            scratch,
            "{{\"count\":{d},\"capacity\":{d},\"generation\":{d},\"unknown_sni\":\"{s}\"}}",
            .{
                filter_ctx.sniHostCount(),
                tls_filter.sni_hosts_max,
                filter_ctx.cert_generation,
                formatUnknownSniPolicy(filter_ctx.unknown_sni),
            },
        ) catch return .{ .status = 500, .body = "{\"error\":\"reply_buffer_full\"}" };
        return .{ .status = 200, .body = json };
    }

    const prefix = "/admin/sni/";
    if (!std.mem.startsWith(u8, path, prefix)) {
        return .{ .status = 404, .body = "{\"error\":\"unknown_sni_operation\"}" };
    }
    const raw_host = path[prefix.len..];
    if (raw_host.len == 0 or std.mem.indexOfScalar(u8, raw_host, '/') != null) {
        return .{ .status = 404, .body = "{\"error\":\"unknown_sni_operation\"}" };
    }
    if (method != .GET and method != .PUT and method != .DELETE) {
        return .{ .status = 405, .body = "{\"error\":\"method_not_allowed\"}", .allow = "GET, PUT, DELETE" };
    }

    const clean_host = tls_filter.validateSniHost(raw_host) catch {
        return .{ .status = 400, .body = "{\"error\":\"InvalidHost\"}" };
    };

    switch (method) {
        .GET => {
            if (!filter_ctx.hasSniHost(clean_host)) {
                return .{ .status = 404, .body = "{\"error\":\"sni_host_not_found\"}" };
            }
            const json = std.fmt.bufPrint(
                scratch,
                "{{\"host\":\"{s}\",\"present\":true,\"generation\":{d}}}",
                .{ clean_host, filter_ctx.cert_generation },
            ) catch return .{ .status = 500, .body = "{\"error\":\"reply_buffer_full\"}" };
            return .{ .status = 200, .body = json };
        },
        .PUT => {
            var chain_buf: [pem_chain_bytes_max]u8 = undefined;
            var key_buf: [pem_key_bytes_max]u8 = undefined;
            defer std.crypto.secureZero(u8, &chain_buf);
            defer std.crypto.secureZero(u8, &key_buf);

            const parts = (if (isJsonContentType(content_type))
                parseJsonBundle(body, &chain_buf, &key_buf)
            else
                splitPemBundle(body, &chain_buf, &key_buf)) catch |err| {
                const status: u16 = if (err == error.PayloadTooLarge) 413 else 400;
                const detail = std.fmt.bufPrint(scratch, "{{\"error\":\"{s}\"}}", .{@errorName(err)}) catch
                    return .{ .status = status, .body = "{\"error\":\"invalid_sni_payload\"}" };
                return .{ .status = status, .body = detail };
            };

            if (comptime !build_options.enable_tls) {
                return .{ .status = 501, .body = "{\"error\":\"TlsCoresDisabled\"}" };
            }
            const now_epoch = std.Io.Clock.real.now(io).toSeconds();
            const gen = filter_ctx.setSniPem(clean_host, parts.chain, parts.key, now_epoch) catch |err| {
                const status: u16 = if (err == error.SniTableFull) 409 else 400;
                const detail = std.fmt.bufPrint(scratch, "{{\"error\":\"{s}\"}}", .{@errorName(err)}) catch
                    return .{ .status = status, .body = "{\"error\":\"sni_install_failed\"}" };
                return .{ .status = status, .body = detail };
            };
            const json = std.fmt.bufPrint(
                scratch,
                "{{\"host\":\"{s}\",\"generation\":{d},\"count\":{d}}}",
                .{ clean_host, gen, filter_ctx.sniHostCount() },
            ) catch return .{ .status = 500, .body = "{\"error\":\"reply_buffer_full\"}" };
            return .{ .status = 200, .body = json };
        },
        .DELETE => {
            if (!filter_ctx.removeSniHost(clean_host)) {
                return .{ .status = 404, .body = "{\"error\":\"sni_host_not_found\"}" };
            }
            const json = std.fmt.bufPrint(
                scratch,
                "{{\"host\":\"{s}\",\"removed\":true,\"generation\":{d},\"count\":{d}}}",
                .{ clean_host, filter_ctx.cert_generation, filter_ctx.sniHostCount() },
            ) catch return .{ .status = 500, .body = "{\"error\":\"reply_buffer_full\"}" };
            return .{ .status = 200, .body = json };
        },
        else => unreachable,
    }
}

test "parseUnknownSniPolicy and formatUnknownSniPolicy round-trip and fail closed" {
    const t = std.testing;
    try t.expectEqual(UnknownSniPolicy.default_certificate, try parseUnknownSniPolicy("default"));
    try t.expectEqual(UnknownSniPolicy.reject_uncovered, try parseUnknownSniPolicy("reject-uncovered"));
    try t.expectEqual(UnknownSniPolicy.reject, try parseUnknownSniPolicy("reject"));
    try t.expectEqualStrings("default", formatUnknownSniPolicy(.default_certificate));
    try t.expectEqualStrings("reject-uncovered", formatUnknownSniPolicy(.reject_uncovered));
    try t.expectEqualStrings("reject", formatUnknownSniPolicy(.reject));
    try t.expectError(error.InvalidUnknownSniPolicy, parseUnknownSniPolicy(""));
    try t.expectError(error.InvalidUnknownSniPolicy, parseUnknownSniPolicy("allow"));
}

test "splitPemBundle separates cert chain and private key and rejects malformed bundles" {
    const t = std.testing;
    const sample =
        "-----BEGIN CERTIFICATE-----\nAAA=\n-----END CERTIFICATE-----\n" ++
        "-----BEGIN CERTIFICATE-----\nBBB=\n-----END CERTIFICATE-----\n" ++
        "-----BEGIN PRIVATE KEY-----\nKKK=\n-----END PRIVATE KEY-----\n";
    var chain_buf: [512]u8 = undefined;
    var key_buf: [256]u8 = undefined;
    const parts = try splitPemBundle(sample, &chain_buf, &key_buf);
    try t.expect(std.mem.indexOf(u8, parts.chain, "AAA=") != null);
    try t.expect(std.mem.indexOf(u8, parts.chain, "BBB=") != null);
    try t.expect(std.mem.indexOf(u8, parts.key, "KKK=") != null);

    try t.expectError(error.MissingPrivateKey, splitPemBundle(
        "-----BEGIN CERTIFICATE-----\nAAA=\n-----END CERTIFICATE-----\n",
        &chain_buf,
        &key_buf,
    ));
    try t.expectError(error.MissingCertificate, splitPemBundle(
        "-----BEGIN PRIVATE KEY-----\nKKK=\n-----END PRIVATE KEY-----\n",
        &chain_buf,
        &key_buf,
    ));
    try t.expectError(error.MultiplePrivateKeys, splitPemBundle(
        sample ++ "-----BEGIN EC PRIVATE KEY-----\nZZZ=\n-----END EC PRIVATE KEY-----\n",
        &chain_buf,
        &key_buf,
    ));
    try t.expectError(error.InvalidPemBody, splitPemBundle(
        sample ++ "trailing-garbage",
        &chain_buf,
        &key_buf,
    ));
    try t.expectError(error.InvalidPemBody, splitPemBundle(
        "-----BEGIN CERTIFICATE-----\nAAA=\n-----END CERTIFICATE-----\n" ++
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nKKK=\n-----END ENCRYPTED PRIVATE KEY-----\n",
        &chain_buf,
        &key_buf,
    ));
}

test "sni_control handle supports GET, PUT (raw PEM and JSON), replace, wildcard, and DELETE" {
    if (!build_options.enable_tls) return;
    const t = std.testing;
    const io = t.io;

    var ctx = try tls_filter.Tls13BioFilter.Context.init(io, .{ .unknown_sni = .reject_uncovered });
    defer ctx.deinit();

    var scratch: [reply_bytes_max]u8 = undefined;
    const initial = handle(io, &ctx, .GET, "/admin/sni", null, "", &scratch);
    try t.expectEqual(@as(u16, 200), initial.status);
    try t.expect(std.mem.indexOf(u8, initial.body, "\"count\":0") != null);
    try t.expect(std.mem.indexOf(u8, initial.body, "\"unknown_sni\":\"reject-uncovered\"") != null);

    var ca = try pki.x509.generateCa("SNI Control CA", null, 1, 86400);
    defer ca.deinit();
    var leaf1 = try pki.x509.issueLeaf(&ca, "app.example.test", "DNS:app.example.test", .server_auth, 10, 3600);
    defer leaf1.deinit();
    var leaf2 = try pki.x509.issueLeaf(&ca, "app.example.test", "DNS:app.example.test", .server_auth, 11, 3600);
    defer leaf2.deinit();
    var wild = try pki.x509.issueLeaf(&ca, "wild.test", "DNS:*.wild.test", .server_auth, 12, 3600);
    defer wild.deinit();

    var cert1_buf: [4096]u8 = undefined;
    var key1_buf: [4096]u8 = undefined;
    var cert2_buf: [4096]u8 = undefined;
    var key2_buf: [4096]u8 = undefined;
    var wild_cert_buf: [4096]u8 = undefined;
    var wild_key_buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &key1_buf);
    defer std.crypto.secureZero(u8, &key2_buf);
    defer std.crypto.secureZero(u8, &wild_key_buf);

    const cert1_pem = try pki.x509.exportCertPem(leaf1.cert, &cert1_buf);
    const key1_pem = try pki.x509.exportKeyPem(leaf1.pkey, &key1_buf);
    const cert2_pem = try pki.x509.exportCertPem(leaf2.cert, &cert2_buf);
    const key2_pem = try pki.x509.exportKeyPem(leaf2.pkey, &key2_buf);
    const wild_cert_pem = try pki.x509.exportCertPem(wild.cert, &wild_cert_buf);
    const wild_key_pem = try pki.x509.exportKeyPem(wild.pkey, &wild_key_buf);

    // 1. PUT raw PEM bundle.
    var bundle_buf: [8192]u8 = undefined;
    defer std.crypto.secureZero(u8, &bundle_buf);
    const raw_bundle = try std.fmt.bufPrint(&bundle_buf, "{s}{s}", .{ cert1_pem, key1_pem });
    const put1 = handle(io, &ctx, .PUT, "/admin/sni/app.example.test", "application/x-pem-file", raw_bundle, &scratch);
    try t.expectEqual(@as(u16, 200), put1.status);
    try t.expect(std.mem.indexOf(u8, put1.body, "\"count\":1") != null);

    // 2. GET /admin/sni/<host> finds it; mismatched host cert is rejected without changing state.
    const get1 = handle(io, &ctx, .GET, "/admin/sni/APP.EXAMPLE.TEST.", null, "", &scratch);
    try t.expectEqual(@as(u16, 200), get1.status);
    try t.expect(std.mem.indexOf(u8, get1.body, "\"present\":true") != null);

    const bad_host = handle(io, &ctx, .PUT, "/admin/sni/other.example.test", null, raw_bundle, &scratch);
    try t.expectEqual(@as(u16, 400), bad_host.status);
    try t.expect(std.mem.indexOf(u8, bad_host.body, "CertHostMismatch") != null);
    try t.expectEqual(@as(usize, 1), ctx.sniHostCount());

    // 3. Replace existing host using JSON payload.
    var json_buf: [8192]u8 = undefined;
    defer std.crypto.secureZero(u8, &json_buf);
    var json_w: std.Io.Writer = .fixed(&json_buf);
    try std.json.Stringify.value(.{ .cert_pem = cert2_pem, .key_pem = key2_pem }, .{}, &json_w);
    const put2 = handle(io, &ctx, .PUT, "/admin/sni/app.example.test", "application/json; charset=utf-8", json_w.buffered(), &scratch);
    try t.expectEqual(@as(u16, 200), put2.status);
    try t.expectEqual(@as(usize, 1), ctx.sniHostCount());

    // 4. Push wildcard entry and delete both.
    const wild_bundle = try std.fmt.bufPrint(&bundle_buf, "{s}{s}", .{ wild_cert_pem, wild_key_pem });
    const put_wild = handle(io, &ctx, .PUT, "/admin/sni/*.wild.test", null, wild_bundle, &scratch);
    try t.expectEqual(@as(u16, 200), put_wild.status);
    try t.expectEqual(@as(usize, 2), ctx.sniHostCount());

    const del1 = handle(io, &ctx, .DELETE, "/admin/sni/app.example.test", null, "", &scratch);
    try t.expectEqual(@as(u16, 200), del1.status);
    try t.expectEqual(@as(usize, 1), ctx.sniHostCount());

    const del_missing = handle(io, &ctx, .DELETE, "/admin/sni/app.example.test", null, "", &scratch);
    try t.expectEqual(@as(u16, 404), del_missing.status);

    const bad_method = handle(io, &ctx, .POST, "/admin/sni", null, "", &scratch);
    try t.expectEqual(@as(u16, 405), bad_method.status);
    try t.expectEqualStrings("GET", bad_method.allow.?);
}

test "parseJsonBundle decodes large line-broken PEM payloads directly into output buffers" {
    var json_buf: [12 * 1024]u8 = undefined;
    var pos: usize = 0;
    const prefix = "{\"cert_pem\":\"-----BEGIN CERTIFICATE-----\\n";
    @memcpy(json_buf[pos .. pos + prefix.len], prefix);
    pos += prefix.len;
    // 70 lines * 64 chars + \n = ~4.6 KiB raw cert_pem with many \n escapes.
    const line = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB\\n";
    for (0..70) |_| {
        @memcpy(json_buf[pos .. pos + line.len], line);
        pos += line.len;
    }
    const mid = "-----END CERTIFICATE-----\\n\",\"key_pem\":\"-----BEGIN PRIVATE KEY-----\\n";
    @memcpy(json_buf[pos .. pos + mid.len], mid);
    pos += mid.len;
    for (0..6) |_| {
        @memcpy(json_buf[pos .. pos + line.len], line);
        pos += line.len;
    }
    const suffix = "-----END PRIVATE KEY-----\\n\"}";
    @memcpy(json_buf[pos .. pos + suffix.len], suffix);
    pos += suffix.len;

    var chain_buf: [pem_chain_bytes_max]u8 = undefined;
    var key_buf: [pem_key_bytes_max]u8 = undefined;
    const parts = try parseJsonBundle(json_buf[0..pos], &chain_buf, &key_buf);
    try std.testing.expect(parts.chain.len > 4_000);
    try std.testing.expect(parts.key.len > 350);
    try std.testing.expect(std.mem.startsWith(u8, parts.chain, "-----BEGIN CERTIFICATE-----\n"));
    try std.testing.expect(std.mem.endsWith(u8, parts.key, "-----END PRIVATE KEY-----\n"));

    // Unknown fields, duplicate keys, and trailing garbage fail closed.
    try std.testing.expectError(error.InvalidJson, parseJsonBundle("{\"cert_pem\":\"a\",\"key_pem\":\"b\",\"extra\":\"c\"}", &chain_buf, &key_buf));
    try std.testing.expectError(error.InvalidJson, parseJsonBundle("{\"cert_pem\":\"a\",\"cert_pem\":\"b\",\"key_pem\":\"c\"}", &chain_buf, &key_buf));
    try std.testing.expectError(error.InvalidJson, parseJsonBundle("{\"cert_pem\":\"a\",\"key_pem\":\"b\"} trailing", &chain_buf, &key_buf));

    // Decoded payload exceeding output capacity still returns PayloadTooLarge.
    var tiny: [16]u8 = undefined;
    try std.testing.expectError(error.PayloadTooLarge, parseJsonBundle(json_buf[0..pos], &tiny, &key_buf));
}
