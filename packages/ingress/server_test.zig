//! Unit and integration tests for sluice-server handlers, policies, and workers.

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const core_io = @import("core_io");
const tls = @import("tls");
const pki = @import("pki");
const acme = @import("acme");
const webrtc = @import("webrtc");
const http_wire = @import("http_wire");
const http_middleware = @import("http_middleware");
const http_server = @import("http_server");
const telemetry = @import("telemetry");

const state = @import("server_state.zig");
const admin_handlers = @import("admin_handlers.zig");
const client = @import("client");
const dispatch = @import("dispatch.zig");
const endpoints = @import("endpoints.zig");
const proxy_relay = @import("proxy_relay.zig");
const acme_tls = @import("acme_tls.zig");
const main_mod = @import("root.zig");

test "upload summary is valid JSON holding raw browser backslash values" {
    const head = "POST /upload HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=b\r\n\r\n";
    const req = head ++
        "--b\r\nContent-Disposition: form-data; name=\"C:\\dir\\\"\r\n\r\nab\r\n" ++
        "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\\b.txt\\\"\r\n" ++
        "Content-Type: text/plain\r\n\r\ncde\r\n--b--\r\n";
    var out: [endpoints.upload_json_bytes_max]u8 = undefined;
    const resp = endpoints.handleMultipartUpload(req, &out);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqualStrings("application/json", resp.content_type.?);
    const json = resp.body.slice;
    try std.testing.expectEqualStrings(
        "{\"parts\":2,\"total_bytes\":5,\"first_field\":\"C:\\\\dir\\\\\",\"last_filename\":\"a\\\\b.txt\\\\\"}",
        json,
    );
    const Summary = struct { parts: u32, total_bytes: usize, first_field: []const u8, last_filename: []const u8 };
    const parsed = try std.json.parseFromSlice(Summary, std.testing.allocator, json, .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(u32, 2), parsed.value.parts);
    try std.testing.expectEqual(@as(usize, 5), parsed.value.total_bytes);
    try std.testing.expectEqualStrings("C:\\dir\\", parsed.value.first_field);
    try std.testing.expectEqualStrings("a\\b.txt\\", parsed.value.last_filename);

    var small: [16]u8 = undefined;
    try std.testing.expectEqual(@as(u16, 500), endpoints.handleMultipartUpload(req, &small).status);
    const latin1 = head ++ "--b\r\nContent-Disposition: form-data; name=\"caf\xe9\"\r\n\r\nx\r\n--b--\r\n";
    try std.testing.expectEqual(@as(u16, 400), endpoints.handleMultipartUpload(latin1, &out).status);
}

const UploadSummary = struct { parts: u32, total_bytes: usize, first_field: []const u8, last_filename: []const u8 };

/// Writes a multipart /upload request into `buf`. Each part is (name byte, name length,
/// optional filename byte and length, body length); names and filenames are runs of one byte.
fn writeUploadRequest(buf: []u8, parts: []const struct {
    name: u8,
    name_len: usize,
    filename: ?struct { byte: u8, len: usize } = null,
    body_len: usize = 1,
}) ![]const u8 {
    var w: std.Io.Writer = .fixed(buf);
    try w.writeAll("POST /upload HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=b\r\n\r\n");
    for (parts) |part| {
        try w.writeAll("--b\r\nContent-Disposition: form-data; name=\"");
        try w.splatByteAll(part.name, part.name_len);
        try w.writeByte('"');
        if (part.filename) |f| {
            try w.writeAll("; filename=\"");
            try w.splatByteAll(f.byte, f.len);
            try w.writeByte('"');
        }
        try w.writeAll("\r\n\r\n");
        try w.splatByteAll('x', part.body_len);
        try w.writeAll("\r\n");
    }
    try w.writeAll("--b--\r\n");
    return w.buffered();
}

test "upload JSON envelope with maximal counts fits its reserved bytes" {
    var buf: [endpoints.upload_json_envelope_bytes_max]u8 = undefined;
    var json: std.Io.Writer = .fixed(&buf);
    try std.json.Stringify.value(UploadSummary{
        .parts = std.math.maxInt(u32),
        .total_bytes = std.math.maxInt(usize),
        .first_field = "",
        .last_filename = "",
    }, .{}, &json);
    try std.testing.expect(json.buffered().len <= endpoints.upload_json_envelope_bytes_max);
}

test "upload 240-backslash first name fits the production buffer" {
    var req_buf: [1024]u8 = undefined;
    const req = try writeUploadRequest(&req_buf, &.{.{ .name = '\\', .name_len = 240, .body_len = 7 }});
    var out: [endpoints.upload_json_bytes_max]u8 = undefined;
    const resp = endpoints.handleMultipartUpload(req, &out);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqualStrings("application/json", resp.content_type.?);
    const parsed = try std.json.parseFromSlice(UploadSummary, std.testing.allocator, resp.body.slice, .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(u32, 1), parsed.value.parts);
    try std.testing.expectEqual(@as(usize, 7), parsed.value.total_bytes);
    const backslashes: [240]u8 = @splat('\\');
    try std.testing.expectEqualStrings(&backslashes, parsed.value.first_field);
    try std.testing.expectEqualStrings("", parsed.value.last_filename);
}

test "upload metadata at the combined limit with worst-case escapes is accepted" {
    // 0x01 escapes to `\u0001` (6 bytes), the widest std.json escape; the HTML pass admits it.
    // The limit is split between the two emitted strings. The middle part's long filename and
    // body are not emitted, so they do not count toward the limit.
    const first_len = 300;
    const last_len = endpoints.upload_metadata_bytes_max - first_len;
    var req_buf: [8192]u8 = undefined;
    const req = try writeUploadRequest(&req_buf, &.{
        .{ .name = 0x01, .name_len = first_len },
        .{ .name = 'm', .name_len = 1, .filename = .{ .byte = 'z', .len = 2000 }, .body_len = 4000 },
        .{ .name = '\t', .name_len = 3, .filename = .{ .byte = 0x01, .len = last_len }, .body_len = 2 },
    });
    var out: [endpoints.upload_json_bytes_max]u8 = undefined;
    const resp = endpoints.handleMultipartUpload(req, &out);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expect(resp.body.slice.len > endpoints.upload_metadata_bytes_max * endpoints.upload_json_escape_bytes_max);
    const parsed = try std.json.parseFromSlice(UploadSummary, std.testing.allocator, resp.body.slice, .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(u32, 3), parsed.value.parts);
    try std.testing.expectEqual(@as(usize, 1 + 4000 + 2), parsed.value.total_bytes);
    const first_expected: [first_len]u8 = @splat(0x01);
    const last_expected: [last_len]u8 = @splat(0x01);
    try std.testing.expectEqualStrings(&first_expected, parsed.value.first_field);
    try std.testing.expectEqualStrings(&last_expected, parsed.value.last_filename);
}

test "upload metadata one byte over the combined limit is 413" {
    var req_buf: [2048]u8 = undefined;
    var out: [endpoints.upload_json_bytes_max]u8 = undefined;
    const split = try writeUploadRequest(&req_buf, &.{
        .{ .name = 0x01, .name_len = 300 },
        .{ .name = 'f', .name_len = 1, .filename = .{ .byte = 0x01, .len = endpoints.upload_metadata_bytes_max - 300 + 1 } },
    });
    const resp = endpoints.handleMultipartUpload(split, &out);
    try std.testing.expectEqual(@as(u16, 413), resp.status);
    try std.testing.expectEqualStrings("upload metadata too large", resp.body.slice);

    const single = try writeUploadRequest(&req_buf, &.{.{ .name = '\\', .name_len = endpoints.upload_metadata_bytes_max + 1 }});
    try std.testing.expectEqual(@as(u16, 413), endpoints.handleMultipartUpload(single, &out).status);
}

test "TURN fixture expiry follows wall time at admission, independent of pump time" {
    var app = admin_handlers.AppServer{};
    var buf: [512]u8 = undefined;
    const raw = "GET /webrtc/turn-credentials HTTP/1.1\r\nHost: localhost\r\n\r\n";
    var observation = state.Observation.begin(std.testing.io);
    for ([_]i64{ 1_800_000_000, 1_900_000_000 }) |now| {
        observation.admission.epoch_ns = now * std.time.ns_per_s + 123;
        const resp = app.dispatchRawWithContext(raw, null, 42, &observation, &buf);
        try std.testing.expectEqual(@as(u16, 200), resp.status);
        var expected: [80]u8 = undefined;
        const username = try std.fmt.bufPrint(&expected, "\"username\":\"{d}:sluice-peer\"", .{now + 3600});
        try std.testing.expect(std.mem.indexOf(u8, resp.body.slice, username) != null);
        try std.testing.expect(std.mem.indexOf(u8, resp.body.slice, "\"fixture\":true") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp.body.slice, "\"ttl\":3600") != null);
    }
}

test "admin replies retain their own formatted response until consumed" {
    var app = admin_handlers.AppServer{};
    var first_buf: [512]u8 = undefined;
    var second_buf: [512]u8 = undefined;
    const first = app.dispatchRawWithContext("GET /admin/cluster/status HTTP/1.1\r\nHost: localhost\r\n\r\n", null, 0, null, &first_buf);
    try std.testing.expectEqual(@as(u16, 200), first.status);
    const saved = try std.testing.allocator.dupe(u8, first.body.slice);
    defer std.testing.allocator.free(saved);
    const second = app.dispatchRawWithContext("GET /admin/io/offload HTTP/1.1\r\nHost: localhost\r\n\r\n", null, 0, null, &second_buf);
    try std.testing.expectEqual(@as(u16, 200), second.status);
    try std.testing.expect(!std.mem.eql(u8, first.body.slice, second.body.slice));
    try std.testing.expectEqualStrings(saved, first.body.slice);
}

test "provisioned renewals are queued and report the installed identity" {
    var app = admin_handlers.AppServer{};
    state.default_control.provisioned = .{ .generation = 3, .leaf_sha256 = @splat(0xab), .client_ca_sha256 = @splat(0xcd) };
    defer state.default_control.provisioned = null;
    defer state.default_control.ephemeral_rotate_pending.store(false, .release);
    const issuer_generation = state.default_control.issuance.generation;
    const issuer_state = state.default_control.issuance.phase;
    const installed = "\"generation\":3,\"active_cert\":\"sha256:abababababababababababababababababababababababababababababababab\"," ++
        "\"client_ca\":\"sha256:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\"}";

    var buf: [512]u8 = undefined;
    const queued = app.dispatchRawWithContext("POST /admin/acme/renew HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n", null, 0, null, &buf);
    try std.testing.expectEqual(@as(u16, 202), queued.status);
    try std.testing.expectEqualStrings("{\"queued\":true,\"source\":\"provisioned\",\"rotations_requested\":1,\"rotations_completed\":0," ++ installed, queued.body.slice);
    try std.testing.expect(state.default_control.ephemeral_rotate_pending.load(.acquire));
    const status = app.dispatchRawWithContext("GET /admin/acme/status HTTP/1.1\r\nHost: localhost\r\n\r\n", null, 0, null, &buf);
    try std.testing.expectEqual(@as(u16, 200), status.status);
    try std.testing.expectEqualStrings("{\"source\":\"provisioned\",\"rotations_requested\":1,\"rotations_completed\":0," ++ installed, status.body.slice);
    try std.testing.expectEqual(issuer_generation, state.default_control.issuance.generation);
    try std.testing.expectEqual(issuer_state, state.default_control.issuance.phase);

    const renew = "POST /admin/acme/renew HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n";
    _ = app.dispatchRawWithContext(renew, null, 0, null, &buf);
    try std.testing.expectEqual(@as(?u64, 2), state.default_control.takeRequestedRotation());
    try std.testing.expectEqual(@as(?u64, null), state.default_control.takeRequestedRotation());
    _ = app.dispatchRawWithContext(renew, null, 0, null, &buf);
    try std.testing.expectEqual(@as(?u64, 3), state.default_control.takeRequestedRotation());
}

test "admin revocations reach the per-request peer check" {
    defer state.default_control.revocations = .{};
    defer state.default_control.revocation_sync = .{};
    var app = admin_handlers.AppServer{};
    var buf: [512]u8 = undefined;
    const long_serial = [_]u8{ 0x7f, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    var long_peer: tls.PeerCert = .{
        .subject_cn = "long",
        .san_uri = "",
        .serial = 0x51C3,
        .serial_len = long_serial.len,
        .issuer_sha256 = @splat(0x11),
        .sha256 = @splat(0),
        .not_after_epoch = 0,
    };
    @memcpy(long_peer.serial_bytes[0..long_serial.len], &long_serial);
    const synced_peer: tls.PeerCert = .{ .subject_cn = "synced", .san_uri = "", .serial = 701, .issuer_sha256 = @splat(0x22), .sha256 = @splat(0), .not_after_epoch = 0 };
    const valid_peer: tls.PeerCert = .{ .subject_cn = "valid", .san_uri = "", .serial = 702, .issuer_sha256 = @splat(0x22), .sha256 = @splat(0), .not_after_epoch = 0 };
    try std.testing.expect(!state.default_control.isRevokedPeer(&long_peer));

    // Leading zero octets in the admin text match the canonical certificate serial.
    const add = app.dispatchRawWithContext("POST /admin/revocations/add?serial=0x00007f0102030405060708090a0b0c0d0e0f HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n", null, 0, null, &buf);
    try std.testing.expectEqual(@as(u16, 200), add.status);
    try std.testing.expect(state.default_control.isRevokedPeer(&long_peer));
    try std.testing.expect(!state.default_control.isRevokedPeer(&synced_peer));

    const sync = app.dispatchRawWithContext("POST /admin/cluster/revoke-sync/1/701 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n", null, 0, null, &buf);
    try std.testing.expectEqual(@as(u16, 200), sync.status);
    try std.testing.expect(state.default_control.isRevokedPeer(&synced_peer));
    try std.testing.expect(!state.default_control.isRevokedPeer(&valid_peer));
    try std.testing.expectEqual(@as(u32, 2), state.default_control.revocations.count);
}

test "revocation sync takes the operator serial forms and refuses invalid serials before any change" {
    defer state.default_control.revocations = .{};
    defer state.default_control.revocation_sync = .{};
    var app = admin_handlers.AppServer{};
    var buf: [512]u8 = undefined;
    const Case = struct { target: []const u8, status: u16, body: []const u8 };
    for ([_]Case{
        .{ .target = "/admin/cluster/revoke-sync/1/0", .status = 400, .body = "invalid serial" },
        .{ .target = "/admin/cluster/revoke-sync/1/0x", .status = 400, .body = "invalid serial" },
        .{ .target = "/admin/cluster/revoke-sync/1/0x0000", .status = 400, .body = "invalid serial" },
        .{ .target = "/admin/cluster/revoke-sync/1/5q", .status = 400, .body = "invalid serial" },
        .{ .target = "/admin/cluster/revoke-sync/1/18446744073709551616", .status = 400, .body = "invalid serial" },
        .{ .target = "/admin/cluster/revoke-sync/1/0x7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f", .status = 400, .body = "invalid serial" },
        .{ .target = "/admin/cluster/revoke-sync/1/701", .status = 200, .body = "{\"applied_version\":1,\"added\":1,\"revoked_count\":1}" },
        .{ .target = "/admin/cluster/revoke-sync/2/0", .status = 400, .body = "invalid serial" },
        // A full 20-byte serial in hex.
        .{ .target = "/admin/cluster/revoke-sync/2/0x7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f", .status = 200, .body = "{\"applied_version\":2,\"added\":1,\"revoked_count\":2}" },
        // Stale and repeated deltas are acknowledged without change.
        .{ .target = "/admin/cluster/revoke-sync/2/702", .status = 200, .body = "{\"applied_version\":2,\"added\":0,\"revoked_count\":2}" },
        .{ .target = "/admin/cluster/revoke-sync/3/0x00000000000002BD", .status = 200, .body = "{\"applied_version\":3,\"added\":0,\"revoked_count\":2}" },
    }) |case| {
        var request: [256]u8 = undefined;
        const raw = try std.fmt.bufPrint(&request, "POST {s} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n", .{case.target});
        const res = app.dispatchRawWithContext(raw, null, 0, null, &buf);
        try std.testing.expectEqual(case.status, res.status);
        try std.testing.expectEqualStrings(case.body, res.body.slice);
    }
    const s20: [tls.serial_bytes_max]u8 = @splat(0x7f);
    try std.testing.expect(state.default_control.revocations.isRevokedBytesWildcard(&s20));
    try std.testing.expect(state.default_control.revocations.isRevokedWildcard(701));
    try std.testing.expect(!state.default_control.revocations.isRevoked(702));
}

test "option values never consume the identity-source option" {
    const Args = struct {
        items: []const []const u8,
        pub fn next(self: *@This()) ?[]const u8 {
            if (self.items.len == 0) return null;
            defer self.items = self.items[1..];
            return self.items[0];
        }
    };
    var args: Args = .{ .items = &.{ "8444", "-token-", "--mtls-provisioned-dir", "operator" } };
    try std.testing.expectEqualStrings("8444", (try main_mod.nextOperand(&args)).?);
    // Other values keep their existing syntax, including a leading '-'.
    try std.testing.expectEqualStrings("-token-", (try main_mod.nextOperand(&args)).?);
    try std.testing.expectError(error.MissingOptionValue, main_mod.nextOperand(&args));
    try std.testing.expectEqualStrings("operator", args.next().?);
    try std.testing.expectEqual(null, try main_mod.nextOperand(&args));
}

test "authenticated HTTP/3 requests use the deployed trust and route policy" {
    if (!build_options.enable_quic) return error.SkipZigTest;
    var auth: admin_handlers.H3Auth = .{ .io = std.testing.io, .token = "fixture-token", .require_client_cert = true, .cors_origin = "https://ops.example" };
    try @import("h3_auth_test.zig").run(acme_tls.initH3Tls, admin_handlers.h3AppDispatch, &auth);
}

test "HTTP/3 admission refuses guarded state changes before invoking the handler" {
    if (!build_options.enable_quic) return error.SkipZigTest;
    const io = std.testing.io;
    var auth: admin_handlers.H3Auth = .{ .io = io, .token = "fixture-token", .require_client_cert = false, .cors_origin = "https://ops.example" };
    // No TLS fields are consulted by the handler in bearer-only mode.
    var placeholder: u8 = 0;
    var request: http_wire.quic_h3.H3Request = .{
        .method = "POST",
        .path = "/admin/drain",
        .authorization = "Bearer fixture-token",
        .ssl = &placeholder,
        .fetch_site = null,
        .early_data = false,
        .preflight = false,
        .origin = "https://outside.example",
    };
    var status: [8]u8 = undefined;
    var body: [256]u8 = undefined;
    const preflight = admin_handlers.h3AppDispatch(&auth, .{
        .method = "OPTIONS",
        .path = "/admin/health",
        .authorization = null,
        .ssl = &placeholder,
        .fetch_site = null,
        .early_data = false,
        .preflight = true,
        .origin = "https://ops.example",
    }, &status, &body);
    try std.testing.expectEqualStrings("204", status[0..preflight.status_len]);
    try std.testing.expect(preflight.preflight);
    preflight.on_handoff.?(&auth, true);
    const origin = admin_handlers.h3AppDispatch(&auth, request, &status, &body);
    try std.testing.expectEqualStrings("403", status[0..origin.status_len]);
    const canceled_before = state.default_traffic.meters.locals[@backingInt(state.meters.Local.rejected)].canceled;
    origin.on_handoff.?(&auth, false);
    try std.testing.expectEqual(canceled_before + 1, state.default_traffic.meters.locals[@backingInt(state.meters.Local.rejected)].canceled);
    try std.testing.expect(!state.default_control.draining.load(.acquire));

    state.default_control.rate_limiter = http_middleware.TokenBucketTable(64).init(1, 1);
    defer state.default_control.rate_limiter = null;
    // Exhaust this bucket at a future test timestamp so machine speed cannot refill it.
    try std.testing.expect(state.default_control.rate_limiter.?.allow(1, std.math.maxInt(i64)));
    request.origin = "https://ops.example";
    const limited = admin_handlers.h3AppDispatch(&auth, request, &status, &body);
    try std.testing.expectEqualStrings("429", status[0..limited.status_len]);
    try std.testing.expect(limited.retry_after_one_second);
    limited.on_handoff.?(&auth, true);
    try std.testing.expect(!state.default_control.draining.load(.acquire));
}

test "startup CORS origin bound admits ordinary and maximal origins only" {
    try endpoints.validateCorsOrigin("https://app.example");
    try endpoints.validateCorsOrigin("*");
    const longest: [endpoints.cors_origin_bytes_max + 1]u8 = @splat('a');
    try endpoints.validateCorsOrigin(longest[0..endpoints.cors_origin_bytes_max]);
    try std.testing.expectError(error.CorsOriginTooLong, endpoints.validateCorsOrigin(&longest));
    try std.testing.expectError(error.EmptyCorsOrigin, endpoints.validateCorsOrigin(""));
    try std.testing.expectError(error.InvalidCorsOrigin, endpoints.validateCorsOrigin("https://app.example\r\nX: y"));
    try std.testing.expectError(error.InvalidCorsOrigin, endpoints.validateCorsOrigin(" https://app.example"));
}

test "completed HTTP/3 responses reach both the push queue and the pull ring" {
    if (!build_options.enable_quic) return error.SkipZigTest;
    const io = std.testing.io;
    const exporter = try std.testing.allocator.create(state.SpanExporter);
    defer std.testing.allocator.destroy(exporter);
    try exporter.configure(std.testing.allocator, try telemetry.otlp_export.Endpoint.parse("http://127.0.0.1:9/v1/traces"), .{});
    state.default_traffic.span_exporter = exporter;
    defer state.default_traffic.span_exporter = null;
    while (state.default_traffic.spans.pop()) |_| {}

    var auth: admin_handlers.H3Auth = .{ .io = io, .token = "fixture-token", .require_client_cert = false, .cors_origin = null };
    var placeholder: u8 = 0;
    var request: http_wire.quic_h3.H3Request = .{
        .method = "GET",
        .path = "/healthz",
        .authorization = null,
        .ssl = &placeholder,
        .fetch_site = null,
        .early_data = false,
        .preflight = false,
        .origin = null,
        .traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    };
    var status: [8]u8 = undefined;
    var body: [4096]u8 = undefined;
    const before_ns: i64 = @intCast(std.Io.Clock.real.now(io).nanoseconds);
    const health = admin_handlers.h3AppDispatch(&auth, request, &status, &body);
    try std.testing.expectEqualStrings("200", status[0..health.status_len]);
    health.on_handoff.?(&auth, true);
    // A failed handoff counts as canceled and produces no span.
    const dropped = admin_handlers.h3AppDispatch(&auth, request, &status, &body);
    dropped.on_handoff.?(&auth, false);

    const s = exporter.stats();
    try std.testing.expectEqual(@as(u64, 1), s.accepted);
    try std.testing.expectEqual(@as(u32, 1), s.queued);
    const rec = exporter.items[0];
    try std.testing.expectEqualStrings("4bf92f3577b34da6a3ce929d0e0e4736", &std.fmt.bytesToHex(rec.trace_id, .lower));
    try std.testing.expectEqualStrings("00f067aa0ba902b7", &std.fmt.bytesToHex(rec.parent_span_id.?, .lower));
    try std.testing.expect(!std.mem.eql(u8, &rec.span_id, &rec.parent_span_id.?));
    try std.testing.expect(rec.start_ns >= before_ns);
    try std.testing.expectEqual(@as(u16, 200), rec.status_code);
    try std.testing.expectEqualStrings("GET /healthz", rec.name.slice());

    request.path = "/admin/spans";
    request.authorization = "Bearer fixture-token";
    request.traceparent = null;
    const pull = admin_handlers.h3AppDispatch(&auth, request, &status, &body);
    try std.testing.expectEqualStrings("200", status[0..pull.status_len]);
    try std.testing.expect(std.mem.indexOf(u8, body[0..pull.body_len], "\"parentSpanId\":\"00f067aa0ba902b7\",\"name\":\"GET /healthz\"") != null);
    pull.on_handoff.?(&auth, true);
    try std.testing.expectEqual(@as(u32, 2), exporter.stats().queued);
    try std.testing.expectEqualStrings("GET /admin/spans", exporter.items[1].name.slice());
}

test "a stalled collector lookup leaves requests, metrics and pulls responsive and is reaped on shutdown" {
    if (!build_options.enable_quic) return error.SkipZigTest;
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    const exporter = try gpa.create(state.SpanExporter);
    defer gpa.destroy(exporter);
    // The fixture helper stalls for 20 s, far beyond the 300 ms attempt timeout.
    const command = [_][]const u8{ @import("otlp_test_options").resolver_fixture, "stall" };
    try exporter.configure(gpa, try telemetry.otlp_export.Endpoint.parse("http://collector.test:4318/v1/traces"), .{
        .flush_interval_ms = 10,
        .attempt_timeout_ms = 300,
        .shutdown_timeout_ms = 300,
        .resolver_command = &command,
    });
    var worker = try io.concurrent(state.SpanExporter.run, .{ exporter, io });
    var worker_live = true;
    defer if (worker_live) exporter.shutdown(io, &worker);
    state.default_traffic.span_exporter = exporter;
    defer state.default_traffic.span_exporter = null;
    while (state.default_traffic.spans.pop()) |_| {}

    var auth: admin_handlers.H3Auth = .{ .io = io, .token = "fixture-token", .require_client_cert = false, .cors_origin = null };
    var placeholder: u8 = 0;
    var request: http_wire.quic_h3.H3Request = .{
        .method = "GET",
        .path = "/healthz",
        .authorization = null,
        .ssl = &placeholder,
        .fetch_site = null,
        .early_data = false,
        .preflight = false,
        .origin = null,
        .traceparent = null,
    };
    var status: [8]u8 = undefined;
    var body: [8192]u8 = undefined;
    const first = admin_handlers.h3AppDispatch(&auth, request, &status, &body);
    first.on_handoff.?(&auth, true);
    for (0..500) |_| {
        if (exporter.resolver.launches.load(.acquire) != 0) break;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try std.testing.expect(exporter.resolver.launches.load(.acquire) != 0);

    // Local work completes while lookups stall and are killed at each deadline.
    const started = std.Io.Clock.awake.now(io);
    for (0..20) |_| {
        const health = admin_handlers.h3AppDispatch(&auth, request, &status, &body);
        try std.testing.expectEqualStrings("200", status[0..health.status_len]);
        health.on_handoff.?(&auth, true);
        try io.sleep(.fromMilliseconds(40), .awake);
    }
    request.authorization = "Bearer fixture-token";
    request.path = "/metrics";
    const metrics = admin_handlers.h3AppDispatch(&auth, request, &status, &body);
    try std.testing.expectEqualStrings("200", status[0..metrics.status_len]);
    const scrape = metrics.external_body.?;
    try std.testing.expect(std.mem.indexOf(u8, scrape.bytes, "sluice_otlp_export_failed_attempts_total ") != null);
    scrape.release(scrape.ctx);
    metrics.on_handoff.?(&auth, true);
    request.path = "/admin/spans";
    const pull = admin_handlers.h3AppDispatch(&auth, request, &status, &body);
    try std.testing.expectEqualStrings("200", status[0..pull.status_len]);
    try std.testing.expect(std.mem.indexOf(u8, body[0..pull.body_len], "\"name\":\"GET /healthz\"") != null);
    pull.on_handoff.?(&auth, true);
    try std.testing.expect(started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() < 3_000);
    try std.testing.expect(exporter.stats().failed_attempts >= 1);
    try std.testing.expectEqual(@as(u64, 0), exporter.stats().exported);

    const stopping = std.Io.Clock.awake.now(io);
    worker_live = false;
    exporter.shutdown(io, &worker);
    try std.testing.expect(stopping.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() < 2_000);
    try std.testing.expect(telemetry.otlp_resolve.helperReleased(exporter.resolver.last_helper.load(.acquire)));
    try std.testing.expect(!telemetry.otlp_resolve.unreapedChildExists());
    const s = exporter.stats();
    try std.testing.expectEqual(s.accepted, s.dropped_export_failed);
    try std.testing.expectEqual(@as(u64, 23), s.accepted);
}

test {
    _ = state.meters;
    _ = state.admin_policy;
    _ = state.routes;
    _ = state.sni;
}

test "a STUN worker canceled while it answers a datagram exits instead of waiting for the next one" {
    var script: acme_tls.ScriptedStun = .{ .outcomes = &.{null}, .cancel_sends = true };
    script.run(4);
    try std.testing.expectEqual(@as(usize, 1), script.sends);
    try std.testing.expectEqual(@as(usize, 1), script.receives);
}

test "a STUN worker skips per-datagram receive errors without spending its budget, and stops on fatal ones" {
    // A budget of one still answers the request behind two per-datagram errors, then stops.
    var transient: acme_tls.ScriptedStun = .{ .outcomes = &.{ error.PortUnreachable, error.MessageOversize, null, null } };
    transient.run(1);
    try std.testing.expectEqual(@as(usize, 3), transient.receives);
    try std.testing.expectEqual(@as(usize, 1), transient.sends);

    // A descriptor or resource error ends the worker on the spot, budget left or not.
    var fatal: acme_tls.ScriptedStun = .{ .outcomes = &.{ error.MessageOversize, error.SystemResources, null } };
    fatal.run(4);
    try std.testing.expectEqual(@as(usize, 2), fatal.receives);
    try std.testing.expectEqual(@as(usize, 0), fatal.sends);
}

test "the cancelation signal mask is unblocked for workers and restored as inherited" {
    if (!main_mod.CancelationSignalMask.supported) return error.SkipZigTest;
    // The mask is per thread, so this changes only the test runner's own thread, and the
    // runner's mask is put back on every path. No signal is raised.
    var original: std.posix.sigset_t = undefined;
    std.posix.sigprocmask(std.posix.SIG.SETMASK, null, &original);
    defer std.posix.sigprocmask(std.posix.SIG.SETMASK, &original, null);

    var io_only = std.posix.sigemptyset();
    std.posix.sigaddset(&io_only, .IO);
    for ([_]bool{ true, false }) |inherited_blocked| {
        const how: u32 = if (inherited_blocked) std.posix.SIG.BLOCK else std.posix.SIG.UNBLOCK;
        std.posix.sigprocmask(how, &io_only, null);

        const mask = main_mod.CancelationSignalMask.unblock();
        var current: std.posix.sigset_t = undefined;
        std.posix.sigprocmask(std.posix.SIG.SETMASK, null, &current);
        try std.testing.expect(!std.posix.sigismember(&current, .IO));

        mask.restore();
        std.posix.sigprocmask(std.posix.SIG.SETMASK, null, &current);
        try std.testing.expectEqual(inherited_blocked, std.posix.sigismember(&current, .IO));
    }
}

test "proxy_relay.handleReverseProxy fails closed on unparsable upstream host without dialing loopback" {
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
    defer listener.close(io);

    var route = http_server.proxy.ProxyRoute{};
    try route.host.set("app.example.com");
    try route.path_prefix.set("/");
    try route.upstream_host.set("unparsable.example.invalid");
    route.upstream_port = listener.bound_addr.port;

    var out: [4096]u8 = undefined;
    const req = "GET /hello HTTP/1.1\r\nHost: app.example.com\r\n\r\n";
    const res = proxy_relay.handleReverseProxy(io, &route, req, .GET, .{ 127, 0, 0, 1 }, &out);
    try std.testing.expect(!res.valid_upstream);
    try std.testing.expectEqual(@as(u16, 502), res.status);
    // Confirm zero loopback connection attempts reached the listener.
    try std.testing.expect((try listener.acceptIfReady()) == null);

    // Positive control: a valid loopback upstream connects and reaches the same listener.
    try route.upstream_host.set("127.0.0.1");
    var client_conn = try core_io.os_driver.TcpStream.connect(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = listener.bound_addr.port });
    defer client_conn.close(io);
    var accepted = (try listener.acceptIfReady()).?;
    defer accepted.close(io);
}

test "proxy_relay.handleReverseProxyWithTimeouts returns 504 on expired connect deadline and stalled upstream" {
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
    defer listener.close(io);

    var route = http_server.proxy.ProxyRoute{};
    try route.host.set("app.example.com");
    try route.path_prefix.set("/");
    try route.upstream_host.set("127.0.0.1");
    route.upstream_port = listener.bound_addr.port;

    var out: [4096]u8 = undefined;
    const req = "GET /slow HTTP/1.1\r\nHost: app.example.com\r\n\r\n";

    // Connect deadline of 0 ms expires immediately -> 504 Gateway Timeout.
    const expired_connect = proxy_relay.handleReverseProxyWithTimeouts(io, &route, req, .GET, .{ 127, 0, 0, 1 }, &out, 0, 500);
    try std.testing.expect(!expired_connect.valid_upstream);
    try std.testing.expectEqual(@as(u16, 504), expired_connect.status);

    // Accepted connection that never replies hits the bounded I/O deadline -> 504 Gateway Timeout.
    const stalled = proxy_relay.handleReverseProxyWithTimeouts(io, &route, req, .GET, .{ 127, 0, 0, 1 }, &out, 1_000, 100);
    try std.testing.expect(!stalled.valid_upstream);
    try std.testing.expectEqual(@as(u16, 504), stalled.status);
    if (try listener.acceptIfReady()) |accepted_conn| {
        var c = accepted_conn;
        c.close(io);
    }
}

test "ACME rejects invalid issuer hosts, wildcard HTTP-01, and renewal without an issuer" {
    const issuer = @import("issuance.zig");
    try std.testing.expectError(error.InvalidAcmeHost, issuer.Endpoint.init("not-an-ip.example.invalid:14000", "localhost"));
    try std.testing.expectError(error.InvalidHost, issuer.Endpoint.init("localhost:14000", "*.example.test"));

    state.initGlobalDefaults();
    var app = admin_handlers.AppServer{};
    var buf: [512]u8 = undefined;
    const reply = app.dispatchRawWithContext("POST /admin/acme/renew HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n", null, 0, null, &buf);
    try std.testing.expectEqual(@as(u16, 501), reply.status);
    try std.testing.expectEqual(@as(?u64, null), state.default_control.takeRequestedRotation());
}

test "dispatch /admin/sni live push, SNI selection, unknown-SNI rejection, and delete over loopback TLS" {
    if (!build_options.enable_tls) return;
    const t = std.testing;
    const io = t.io;

    const pump = try t.allocator.create(state.ServerPump);
    defer t.allocator.destroy(pump);
    try pump.initInPlace(io, .{
        .idle_timeout_ns = 3_000_000_000,
        .max_body_bytes = 12 * 1024,
        .enable_h2 = false,
        .unknown_sni = .reject_uncovered,
    });
    defer pump.deinit();

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
    defer listener.close(io);
    const addr = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = listener.bound_addr.port };

    var done = std.atomic.Value(bool).init(false);
    const LoopCtx = struct {
        io: std.Io,
        pump: *state.ServerPump,
        listener: *core_io.os_driver.TcpListener,
        done: *std.atomic.Value(bool),

        fn run(ctx: @This()) void {
            var app: admin_handlers.AppServer = .{};
            while (!ctx.done.load(.acquire)) {
                const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(ctx.io).nanoseconds));
                ctx.pump.stepPoll(ctx.io, ctx.listener, 5, now_ns);
                while (ctx.pump.pollEvent()) |ev| {
                    switch (ev) {
                        .http_request => |req_ev| {
                            dispatch.dispatchPumpRequest(ctx.io, ctx.pump, &app, req_ev, null, null, "sni-secret", false, 2_000);
                        },
                        else => {},
                    }
                }
                _ = ctx.pump.tick(now_ns);
            }
        }
    };

    const server_thread = try std.Thread.spawn(.{}, LoopCtx.run, .{LoopCtx{
        .io = io,
        .pump = pump,
        .listener = &listener,
        .done = &done,
    }});
    defer {
        done.store(true, .release);
        server_thread.join();
    }

    var ca = try pki.x509.generateCa("Live SNI Test CA", null, 1, 86400);
    defer ca.deinit();
    var leaf = try pki.x509.issueLeaf(&ca, "tenant.test", "DNS:tenant.test", .server_auth, 101, 3600);
    defer leaf.deinit();

    var ca_buf: [4096]u8 = undefined;
    var cert_buf: [4096]u8 = undefined;
    var key_buf: [4096]u8 = undefined;
    var bundle_buf: [8192]u8 = undefined;
    defer std.crypto.secureZero(u8, &key_buf);
    defer std.crypto.secureZero(u8, &bundle_buf);

    const ca_pem = try pki.x509.exportCertPem(ca.cert, &ca_buf);
    const cert_pem = try pki.x509.exportCertPem(leaf.cert, &cert_buf);
    const key_pem = try pki.x509.exportKeyPem(leaf.pkey, &key_buf);
    const bundle = try std.fmt.bufPrint(&bundle_buf, "{s}{s}", .{ cert_pem, key_pem });

    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "ca.pem", .data = ca_pem });
    var ca_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const ca_path_len = try tmp.dir.realPathFile(io, "ca.pem", &ca_path_buf);
    const ca_path = ca_path_buf[0..ca_path_len];

    var wire_scratch: [16384]u8 = undefined;
    var resp_buf: [4096]u8 = undefined;
    const allow_local = client.SsrfPolicy{ .allow_loopback = true };

    // 1. Unknown SNI before push is rejected with a fatal TLS alert (verify_peer=false ensures server-side rejection).
    try t.expectError(error.TlsHandshakeFailed, client.requestTls13(io, addr, .{
        .request = .{
            .host = "tenant.test",
            .path = "/healthz",
            .ssrf_policy = allow_local,
            .read_timeout_ms = 2_000,
        },
        .server_name = "tenant.test",
        .verify_peer = false,
    }, &wire_scratch, &resp_buf));

    // 2. Unauthenticated PUT /admin/sni/tenant.test is challenged (401).
    const unauth = try client.requestTls13(io, addr, .{
        .request = .{
            .method = .PUT,
            .host = "localhost",
            .path = "/admin/sni/tenant.test",
            .body = bundle,
            .ssrf_policy = allow_local,
            .read_timeout_ms = 2_000,
        },
        .server_name = "localhost",
        .verify_peer = false,
    }, &wire_scratch, &resp_buf);
    try t.expectEqual(@as(u16, 401), unauth.status);

    // 3. Authenticated PUT /admin/sni/tenant.test installs the per-name certificate.
    const auth_hdrs = [_]http_wire.Header{
        .{ .name = "Authorization", .value = "Bearer sni-secret" },
        .{ .name = "Content-Type", .value = "application/x-pem-file" },
    };
    const put_res = try client.requestTls13(io, addr, .{
        .request = .{
            .method = .PUT,
            .host = "localhost",
            .path = "/admin/sni/tenant.test",
            .headers = &auth_hdrs,
            .body = bundle,
            .ssrf_policy = allow_local,
            .read_timeout_ms = 2_000,
        },
        .server_name = "localhost",
        .verify_peer = false,
    }, &wire_scratch, &resp_buf);
    try t.expectEqual(@as(u16, 200), put_res.status);
    try t.expect(std.mem.indexOf(u8, put_res.body, "\"count\":1") != null);

    // 4. Verified TLS 1.3 handshake with SNI tenant.test succeeds and serves /healthz.
    const ok_res = try client.requestTls13(io, addr, .{
        .request = .{
            .host = "tenant.test",
            .path = "/healthz",
            .ssrf_policy = allow_local,
            .read_timeout_ms = 2_000,
        },
        .server_name = "tenant.test",
        .cacert_pem_path = ca_path,
        .verify_peer = true,
    }, &wire_scratch, &resp_buf);
    try t.expectEqual(@as(u16, 200), ok_res.status);
    try t.expectEqualStrings("ok", ok_res.body);

    // 5. Uninstalled SNI other.test is still rejected with a fatal TLS alert.
    try t.expectError(error.TlsHandshakeFailed, client.requestTls13(io, addr, .{
        .request = .{
            .host = "other.test",
            .path = "/healthz",
            .ssrf_policy = allow_local,
            .read_timeout_ms = 2_000,
        },
        .server_name = "other.test",
        .verify_peer = false,
    }, &wire_scratch, &resp_buf));

    // 6. Authenticated DELETE /admin/sni/tenant.test removes it and restores rejection.
    const del_res = try client.requestTls13(io, addr, .{
        .request = .{
            .method = .DELETE,
            .host = "localhost",
            .path = "/admin/sni/tenant.test",
            .headers = &auth_hdrs,
            .ssrf_policy = allow_local,
            .read_timeout_ms = 2_000,
        },
        .server_name = "localhost",
        .verify_peer = false,
    }, &wire_scratch, &resp_buf);
    try t.expectEqual(@as(u16, 200), del_res.status);
    try t.expect(std.mem.indexOf(u8, del_res.body, "\"count\":0") != null);

    try t.expectError(error.TlsHandshakeFailed, client.requestTls13(io, addr, .{
        .request = .{
            .host = "tenant.test",
            .path = "/healthz",
            .ssrf_policy = allow_local,
            .read_timeout_ms = 2_000,
        },
        .server_name = "tenant.test",
        .verify_peer = false,
    }, &wire_scratch, &resp_buf));
}

test "validateUnknownSniStartup rejects unbootstrappable reject mode and H3 policy mismatch" {
    const t = std.testing;
    try state.sni.validateUnknownSniStartup(.default_certificate, 0);
    try state.sni.validateUnknownSniStartup(.default_certificate, 8);
    try state.sni.validateUnknownSniStartup(.reject_uncovered, 0);
    try t.expectError(error.UnsupportedUnknownSniBootstrap, state.sni.validateUnknownSniStartup(.reject, 0));
    try t.expectError(error.UnsupportedUnknownSniBootstrap, state.sni.validateUnknownSniStartup(.reject, 8));
    try t.expectError(error.UnsupportedH3UnknownSniPolicy, state.sni.validateUnknownSniStartup(.reject_uncovered, 8));
}

test "live loopback TLS reverse proxy upgrades allow_websocket route and tunnels RFC 6455 frames end-to-end" {
    if (!build_options.enable_tls) return;
    const t = std.testing;
    const io = t.io;
    const realtime = @import("realtime");

    // 1. Bind a real loopback TCP upstream that performs RFC 6455 handshake and echoes one text frame.
    var up_listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer up_listener.close(io);
    const up_port = up_listener.bound_addr.port;

    const UpCtx = struct {
        io: std.Io,
        listener: *core_io.os_driver.TcpListener,
        saw_upgrade: *std.atomic.Value(bool),
        stop: *std.atomic.Value(bool),

        fn readBounded(ctx: @This(), sock: core_io.poller.SocketHandle, dst: []u8, deadline_ns: i64) ?usize {
            while (!ctx.stop.load(.acquire)) {
                const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(ctx.io).nanoseconds));
                if (now_ns >= deadline_ns) return null;
                switch (core_io.poller.recvNonBlocking(sock, dst)) {
                    .bytes => |n| return n,
                    .eof => return 0,
                    .would_block => ctx.io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {},
                    .err => return null,
                }
            }
            return null;
        }

        fn writeBounded(ctx: @This(), sock: core_io.poller.SocketHandle, data: []const u8, deadline_ns: i64) bool {
            var off: usize = 0;
            while (off < data.len and !ctx.stop.load(.acquire)) {
                const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(ctx.io).nanoseconds));
                if (now_ns >= deadline_ns) return false;
                switch (core_io.poller.sendNonBlocking(sock, data[off..])) {
                    .bytes => |n| off += n,
                    .would_block => ctx.io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {},
                    .err => return false,
                }
            }
            return off == data.len;
        }

        fn run(ctx: @This()) void {
            const deadline_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(ctx.io).nanoseconds) + 5 * std.time.ns_per_s);
            const listen_fd = ctx.listener.handle();
            var sock: core_io.poller.SocketHandle = core_io.poller.invalid_socket;
            while (!ctx.stop.load(.acquire)) {
                const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(ctx.io).nanoseconds));
                if (now_ns >= deadline_ns) return;
                switch (core_io.poller.acceptPeerNonBlocking(listen_fd)) {
                    .accepted => |peer| {
                        sock = peer.handle;
                        break;
                    },
                    .would_block => ctx.io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {},
                    .err => return,
                }
            }
            if (!core_io.poller.isValid(sock)) return;
            defer core_io.poller.closeSocket(sock);

            var req_buf: [4096]u8 = undefined;
            var req_len: usize = 0;
            while (req_len < req_buf.len) {
                const n = readBounded(ctx, sock, req_buf[req_len..], deadline_ns) orelse return;
                if (n == 0) return;
                req_len += n;
                if (std.mem.indexOf(u8, req_buf[0..req_len], "\r\n\r\n") != null) break;
            }
            const head = req_buf[0..req_len];
            if (std.mem.indexOf(u8, head, "Upgrade: websocket\r\n") != null) {
                ctx.saw_upgrade.store(true, .release);
            }
            const ws_key = endpoints.findHeaderValue(head, "Sec-WebSocket-Key") orelse return;
            var accept_key: [28]u8 = undefined;
            realtime.computeAcceptKey(ws_key, &accept_key);

            var resp_buf: [256]u8 = undefined;
            const resp = std.fmt.bufPrint(
                &resp_buf,
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: chat\r\n\r\n",
                .{accept_key},
            ) catch return;
            if (!writeBounded(ctx, sock, resp, deadline_ns)) return;

            // Read one masked client WebSocket text frame and echo it back unmasked.
            var frame_buf: [512]u8 = undefined;
            var frame_len: usize = 0;
            while (frame_len < frame_buf.len) {
                const n = readBounded(ctx, sock, frame_buf[frame_len..], deadline_ns) orelse return;
                if (n == 0) return;
                frame_len += n;
                const fh = realtime.parseFrameHeader(frame_buf[0..frame_len], true) catch |err| switch (err) {
                    error.Incomplete => continue,
                    else => return,
                };
                const total = fh.header_len + @as(usize, @intCast(fh.payload_len));
                if (frame_len < total) continue;
                var payload: [128]u8 = undefined;
                const plen: usize = @intCast(fh.payload_len);
                @memcpy(payload[0..plen], frame_buf[fh.header_len..total]);
                for (payload[0..plen], 0..) |*b, idx| b.* ^= fh.mask_key[idx & 3];

                var reply_payload: [160]u8 = undefined;
                const reply_text = std.fmt.bufPrint(&reply_payload, "echo:{s}", .{payload[0..plen]}) catch return;
                var enc_buf: [256]u8 = undefined;
                const enc = realtime.encodeServerFrame(.text, true, reply_text, &enc_buf) catch return;
                _ = writeBounded(ctx, sock, enc, deadline_ns);
                return;
            }
        }
    };

    var saw_upgrade = std.atomic.Value(bool).init(false);
    var up_stop = std.atomic.Value(bool).init(false);
    const up_thread = try std.Thread.spawn(.{}, UpCtx.run, .{UpCtx{
        .io = io,
        .listener = &up_listener,
        .saw_upgrade = &saw_upgrade,
        .stop = &up_stop,
    }});
    var up_joined = false;
    defer {
        up_stop.store(true, .release);
        if (!up_joined) up_thread.join();
    }

    // 2. Configure managed routes with allow_websocket=true and start live TlsPump + origin_queue.
    var route_json_buf: [512]u8 = undefined;
    const route_json = try std.fmt.bufPrint(
        &route_json_buf,
        "{{\"routes\":[{{\"host\":\"ws.test\",\"path_prefix\":\"/chat\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":{d},\"strip_prefix\":true,\"allow_websocket\":true}}]}}",
        .{up_port},
    );
    var diag: ?http_server.route_preview.Diagnostic = null;
    var control = try state.routes.Control.init(t.allocator, io, "test-routes.json", route_json, &diag);
    defer control.deinit();

    const prev_routes = state.default_routing.managed_routes;
    const prev_sched = state.default_routing.queued_origins;
    state.default_routing.managed_routes = control;
    state.default_routing.installRouteMeters(&state.default_traffic);
    defer {
        state.default_routing.managed_routes = prev_routes;
        state.default_routing.installRouteMeters(&state.default_traffic);
        state.default_routing.queued_origins = prev_sched;
    }

    const sched = try t.allocator.create(state.origin_queue.Scheduler);
    defer t.allocator.destroy(sched);
    sched.* = .{};
    state.default_routing.queued_origins = sched;

    const pump = try t.allocator.create(state.ServerPump);
    defer t.allocator.destroy(pump);
    try pump.initInPlace(io, .{
        .idle_timeout_ns = 3_000_000_000,
        .max_body_bytes = 12 * 1024,
        .enable_h2 = false,
    });
    defer pump.deinit();

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
    defer listener.close(io);
    const addr = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = listener.bound_addr.port };

    var done = std.atomic.Value(bool).init(false);
    const LoopCtx = struct {
        io: std.Io,
        pump: *state.ServerPump,
        listener: *core_io.os_driver.TcpListener,
        sched: *state.origin_queue.Scheduler,
        done: *std.atomic.Value(bool),

        fn run(ctx: @This()) void {
            var app: admin_handlers.AppServer = .{};
            const handoff = proxy_relay.QueuedProxyHandoff{ .io = ctx.io, .pump = ctx.pump };
            defer ctx.sched.deinit(handoff);
            while (!ctx.done.load(.acquire)) {
                const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(ctx.io).nanoseconds));
                ctx.pump.stepPoll(ctx.io, ctx.listener, 5, now_ns);
                while (ctx.pump.pollEvent()) |ev| {
                    switch (ev) {
                        .http_request => |req_ev| {
                            dispatch.dispatchPumpRequest(ctx.io, ctx.pump, &app, req_ev, null, null, null, false, 2_000);
                        },
                        .closed => |cl| ctx.sched.cancel(cl.conn_id, handoff),
                        else => {},
                    }
                }
                const gen: [34]u8 = if (state.default_routing.managed_routes) |*c| c.tag else @splat(0);
                ctx.sched.tick(now_ns, gen, handoff);
                _ = ctx.pump.tick(now_ns);
            }
        }
    };

    const server_thread = try std.Thread.spawn(.{}, LoopCtx.run, .{LoopCtx{
        .io = io,
        .pump = pump,
        .listener = &listener,
        .sched = sched,
        .done = &done,
    }});
    defer {
        done.store(true, .release);
        server_thread.join();
    }

    // 3. Connect TLS 1.3 client, perform WebSocket upgrade, send masked frame, verify echoed server frame.
    var tls_ctx = try client.TlsClientContext.init(io, .{ .verify_peer = false });
    defer tls_ctx.deinit();
    var conn = try client.TlsClientConnection.connect(io, &tls_ctx, addr, .{
        .server_name = "localhost",
        .enforce_ssrf = false,
        .read_timeout_ms = 2_000,
        .write_timeout_ms = 2_000,
    });
    defer conn.deinit();

    const TlsRw = struct {
        fn flushTxUntil(c: *client.TlsClientConnection, io_val: std.Io, deadline_ns: i64) !void {
            var wire: [4096]u8 = undefined;
            while (c.pipe.pendingCiphertext() > 0) {
                const n = c.pipe.drainCiphertext(&wire);
                if (n == 0) break;
                var off: usize = 0;
                while (off < n) {
                    const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io_val).nanoseconds));
                    if (now_ns >= deadline_ns) return error.TlsWriteTimeout;
                    switch (c.stream.sendNonBlocking(wire[off..n])) {
                        .bytes => |w| off += w,
                        .would_block => io_val.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {},
                        .err => return error.TlsWriteFailed,
                    }
                }
            }
        }

        fn flushTx(c: *client.TlsClientConnection, io_val: std.Io) !void {
            const deadline_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io_val).nanoseconds) + 3 * std.time.ns_per_s);
            try flushTxUntil(c, io_val, deadline_ns);
        }

        fn writeAll(c: *client.TlsClientConnection, io_val: std.Io, data: []const u8) !void {
            const deadline_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io_val).nanoseconds) + 3 * std.time.ns_per_s);
            var off: usize = 0;
            while (off < data.len) {
                const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io_val).nanoseconds));
                if (now_ns >= deadline_ns) return error.TlsWriteTimeout;
                switch (c.pipe.writePlain(data[off..])) {
                    .wrote => |w| {
                        off += w;
                        try flushTxUntil(c, io_val, deadline_ns);
                    },
                    .want_write => try flushTxUntil(c, io_val, deadline_ns),
                    else => return error.TlsWriteFailed,
                }
            }
        }

        fn readSome(c: *client.TlsClientConnection, io_val: std.Io, out: []u8) !usize {
            var raw: [4096]u8 = undefined;
            var attempts: usize = 0;
            while (attempts < 4000) : (attempts += 1) {
                switch (c.pipe.readPlain(out)) {
                    .bytes => |n| return n,
                    .eof => return 0,
                    .want_write => try flushTx(c, io_val),
                    .want_read => {
                        switch (c.stream.recvNonBlocking(&raw)) {
                            .bytes => |got| _ = try c.pipe.feedCiphertext(raw[0..got]),
                            .would_block => io_val.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {},
                            .eof => {
                                c.pipe.eofCiphertext();
                                return 0;
                            },
                            .err => return error.TlsReadFailed,
                        }
                    },
                    .failed => return error.TlsReadFailed,
                }
            }
            return error.TimedOut;
        }
    };

    const ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
    var expected_accept: [28]u8 = undefined;
    realtime.computeAcceptKey(ws_key, &expected_accept);
    const upgrade_req =
        "GET /chat/live HTTP/1.1\r\n" ++
        "Host: ws.test\r\n" ++
        "Upgrade: websocket\r\n" ++
        "Connection: Upgrade\r\n" ++
        "Sec-WebSocket-Key: " ++ ws_key ++ "\r\n" ++
        "Sec-WebSocket-Version: 13\r\n" ++
        "Sec-WebSocket-Protocol: chat\r\n\r\n";
    try TlsRw.writeAll(&conn, io, upgrade_req);

    var rx_buf: [1024]u8 = undefined;
    var rx_len: usize = 0;
    while (rx_len < rx_buf.len) {
        const n = try TlsRw.readSome(&conn, io, rx_buf[rx_len..]);
        if (n == 0) break;
        rx_len += n;
        if (std.mem.indexOf(u8, rx_buf[0..rx_len], "\r\n\r\n") != null) break;
    }
    const resp_head = rx_buf[0..rx_len];
    try t.expect(std.mem.startsWith(u8, resp_head, "HTTP/1.1 101 Switching Protocols\r\n"));
    try t.expect(std.mem.indexOf(u8, resp_head, &expected_accept) != null);
    try t.expect(std.mem.indexOf(u8, resp_head, "Sec-WebSocket-Protocol: chat\r\n") != null);

    const msg = "hello-ws-proxy";
    const mask = [4]u8{ 0x37, 0xfa, 0x21, 0x3d };
    var cli_frame: [2 + 4 + msg.len]u8 = undefined;
    cli_frame[0] = 0x81;
    cli_frame[1] = 0x80 | @as(u8, @intCast(msg.len));
    cli_frame[2..6].* = mask;
    @memcpy(cli_frame[6..], msg);
    for (cli_frame[6..], 0..) |*b, idx| b.* ^= mask[idx & 3];
    try TlsRw.writeAll(&conn, io, &cli_frame);

    var echo_buf: [256]u8 = undefined;
    var echo_len: usize = 0;
    var got_echo = false;
    while (echo_len < echo_buf.len) {
        const n = try TlsRw.readSome(&conn, io, echo_buf[echo_len..]);
        if (n == 0) break;
        echo_len += n;
        const fh = realtime.parseFrameHeader(echo_buf[0..echo_len], false) catch |err| switch (err) {
            error.Incomplete => continue,
            else => return err,
        };
        const total = fh.header_len + @as(usize, @intCast(fh.payload_len));
        if (echo_len >= total) {
            try t.expectEqual(realtime.WsOpcode.text, fh.opcode);
            try t.expectEqualStrings("echo:hello-ws-proxy", echo_buf[fh.header_len..total]);
            got_echo = true;
            break;
        }
    }
    try t.expect(got_echo);

    up_thread.join();
    up_joined = true;
    try t.expect(saw_upgrade.load(.acquire));
}
