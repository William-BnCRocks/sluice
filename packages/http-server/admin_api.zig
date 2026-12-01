//! admin_api: Zero-allocation local control-plane dispatcher for Unix-socket
//! or loopback-only administration: /admin/health, /admin/drain, /admin/metrics,
//! and /admin/revocations/add.

const std = @import("std");
const assert = std.debug.assert;
const tls = @import("tls");
const telemetry = @import("telemetry");

pub const AdminResponse = struct {
    status: u16,
    body: []const u8,
};

pub const AdminState = struct {
    draining: *std.atomic.Value(bool),
    revocations: *tls.RevocationList,
    histogram: *const telemetry.LatencyHistogram,
    spans_dropped: u64 = 0,
};

/// Handles local admin control-plane requests into a caller-supplied output buffer.
pub fn dispatchAdmin(
    state: *AdminState,
    method: []const u8,
    path: []const u8,
    out_buf: []u8,
) AdminResponse {
    if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, path, "/admin/health")) {
        const msg = if (state.draining.load(.acquire)) "{\"status\":\"draining\"}" else "{\"status\":\"ok\"}";
        return .{ .status = 200, .body = msg };
    }

    if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, path, "/admin/drain")) {
        state.draining.store(true, .release);
        return .{ .status = 200, .body = "{\"draining\":true}" };
    }

    if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, path, "/admin/metrics")) {
        const prom = telemetry.formatPrometheus(state.histogram, state.spans_dropped, out_buf) catch
            return .{ .status = 500, .body = "buffer too small" };
        return .{ .status = 200, .body = prom };
    }

    const rev_prefix = "/admin/revocations/add?serial=";
    if (std.mem.eql(u8, method, "POST") and std.mem.startsWith(u8, path, rev_prefix)) {
        const serial_str = path[rev_prefix.len..];
        var serial_buf: [tls.serial_bytes_max]u8 = undefined;
        const norm_serial = tls.RevocationList.parseSerialText(serial_str, &serial_buf) catch
            return .{ .status = 400, .body = "invalid serial" };
        state.revocations.revokeBytes(norm_serial) catch |err| switch (err) {
            error.InvalidSerial => return .{ .status = 400, .body = "invalid serial" },
            error.RevocationListFull => return .{ .status = 507, .body = "revocation list full" },
        };
        return .{ .status = 200, .body = "{\"revoked\":true}" };
    }

    return .{ .status = 404, .body = "not found" };
}

test "admin_api handles health, drain, metrics, and runtime mTLS revocation" {
    var draining = std.atomic.Value(bool).init(false);
    var rev = tls.RevocationList{};
    var hist = telemetry.LatencyHistogram{};
    hist.record(1_000_000);

    var state = AdminState{
        .draining = &draining,
        .revocations = &rev,
        .histogram = &hist,
        .spans_dropped = 2,
    };

    var buf: [2048]u8 = undefined;
    const h1 = dispatchAdmin(&state, "GET", "/admin/health", &buf);
    try std.testing.expectEqual(@as(u16, 200), h1.status);
    try std.testing.expectEqualStrings("{\"status\":\"ok\"}", h1.body);

    const d = dispatchAdmin(&state, "POST", "/admin/drain", &buf);
    try std.testing.expectEqual(@as(u16, 200), d.status);
    try std.testing.expect(draining.load(.acquire));

    const h2 = dispatchAdmin(&state, "GET", "/admin/health", &buf);
    try std.testing.expectEqualStrings("{\"status\":\"draining\"}", h2.body);

    const m = dispatchAdmin(&state, "GET", "/admin/metrics", &buf);
    try std.testing.expectEqual(@as(u16, 200), m.status);
    try std.testing.expect(std.mem.indexOf(u8, m.body, "sluice_spans_dropped_total 2") != null);

    const r = dispatchAdmin(&state, "POST", "/admin/revocations/add?serial=778899", &buf);
    try std.testing.expectEqual(@as(u16, 200), r.status);
    try std.testing.expect(rev.isRevoked(778899));

    const r16 = dispatchAdmin(&state, "POST", "/admin/revocations/add?serial=0x0102030405060708090a0b0c0d0e0f10", &buf);
    try std.testing.expectEqual(@as(u16, 200), r16.status);
    const s16 = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10 };
    try std.testing.expect(rev.isRevokedBytes(&s16));
}
