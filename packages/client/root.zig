//! client: Hardened outbound TCP/UDP/HTTP client primitives:
//! - Post-DNS SSRF IP filter (blocks loopback, RFC 1918, link-local, metadata, ULA, IPv4-mapped IPv6)
//! - Happy Eyeballs v2 (RFC 8305) IPv6/IPv4 address interleaver
//! - Fixed-capacity per-host connection pool
//! - Circuit breaker state machine
//! - mTLS client certificate bundle attachment

const std = @import("std");
const assert = std.debug.assert;
const tls = @import("tls");
const http_wire = @import("http_wire");
pub const ChunkedDecoder = http_wire.ChunkedDecoder;
pub const SseDecoder = http_wire.SseDecoder;
pub const SseEvent = http_wire.SseEvent;

pub const pool_capacity_max: u32 = 1024;
pub const happy_eyeballs_delay_ms: u32 = 250;

pub const IpAddr = union(enum) {
    v4: [4]u8,
    v6: [16]u8,
};

pub const Endpoint = struct {
    ip: IpAddr,
    port: u16,
};

pub const SsrfPolicy = struct {
    allow_loopback: bool = false,
    allow_rfc1918: bool = false,
};

/// Post-DNS SSRF guard: returns true if the resolved IP must be blocked for
/// untrusted outbound requests (loopback, private RFC 1918, CGNAT, link-local /
/// cloud metadata 169.254.169.254, multicast, IPv6 ULA/loopback/link-local,
/// and IPv4-mapped IPv6 addresses).
pub fn isSsrfBlocked(ip: IpAddr) bool {
    return isSsrfBlockedWithPolicy(ip, .{});
}

/// Configurable SSRF guard that can explicitly opt into loopback (`127.0.0.0/8`,
/// `::1`) or RFC 1918 private ranges for local daemon clients while always
/// blocking cloud metadata (`169.254.0.0/16`), CGNAT, link-local, unspecified,
/// and multicast addresses.
pub fn isSsrfBlockedWithPolicy(ip: IpAddr, policy: SsrfPolicy) bool {
    return switch (ip) {
        .v4 => |a| isIpv4Blocked(a, policy),
        .v6 => |b| isIpv6Blocked(b, policy),
    };
}

fn isIpv4Blocked(a: [4]u8, policy: SsrfPolicy) bool {
    if (a[0] == 0) return true; // 0.0.0.0/8
    if (a[0] == 169 and a[1] == 254) return true; // 169.254.0.0/16 (link-local & cloud metadata)
    if (a[0] == 100 and (a[1] >= 64 and a[1] <= 127)) return true; // 100.64.0.0/10 (CGNAT)
    if (a[0] >= 224) return true; // multicast (224/4) & reserved/broadcast (240/4)
    if (a[0] == 127) return !policy.allow_loopback; // 127.0.0.0/8 (loopback)
    if (a[0] == 10) return !policy.allow_rfc1918; // 10.0.0.0/8 (RFC 1918)
    if (a[0] == 172 and (a[1] >= 16 and a[1] <= 31)) return !policy.allow_rfc1918; // 172.16.0.0/12 (RFC 1918)
    if (a[0] == 192 and a[1] == 168) return !policy.allow_rfc1918; // 192.168.0.0/16 (RFC 1918)
    return false;
}

fn isIpv6Blocked(b: [16]u8, policy: SsrfPolicy) bool {
    // Unspecified (::) is always blocked; loopback (::1) respects allow_loopback.
    const first_15_zero = std.mem.allEqual(u8, b[0..15], 0);
    if (first_15_zero and b[15] == 0) return true;
    if (first_15_zero and b[15] == 1) return !policy.allow_loopback;

    // IPv4-mapped IPv6 (::ffff:0:0/96): delegate to IPv4 rules.
    const is_v4_mapped = std.mem.allEqual(u8, b[0..10], 0) and b[10] == 0xFF and b[11] == 0xFF;
    if (is_v4_mapped) {
        return isIpv4Blocked(.{ b[12], b[13], b[14], b[15] }, policy);
    }

    // Unique Local Address (fc00::/7).
    if ((b[0] & 0xFE) == 0xFC) return !policy.allow_rfc1918;
    // Link-local (fe80::/10).
    if (b[0] == 0xFE and (b[1] & 0xC0) == 0x80) return true;
    // Multicast (ff00::/8).
    if (b[0] == 0xFF) return true;

    return false;
}

/// Happy Eyeballs v2 (RFC 8305) interleaver: alternates IPv6 and IPv4 candidates
/// starting with IPv6, skipping SSRF-blocked addresses when `enforce_ssrf` is true.
pub fn interleaveHappyEyeballs(
    candidates: []const Endpoint,
    enforce_ssrf: bool,
    out: []Endpoint,
) []Endpoint {
    return interleaveHappyEyeballsWithPolicy(candidates, enforce_ssrf, .{}, out);
}

pub fn interleaveHappyEyeballsWithPolicy(
    candidates: []const Endpoint,
    enforce_ssrf: bool,
    policy: SsrfPolicy,
    out: []Endpoint,
) []Endpoint {
    var v6_idx: usize = 0;
    var v4_idx: usize = 0;
    var out_len: usize = 0;
    var pick_v6 = true;

    while (out_len < out.len) {
        const chosen = if (pick_v6)
            nextMatching(candidates, &v6_idx, true, enforce_ssrf, policy) orelse
                nextMatching(candidates, &v4_idx, false, enforce_ssrf, policy)
        else
            nextMatching(candidates, &v4_idx, false, enforce_ssrf, policy) orelse
                nextMatching(candidates, &v6_idx, true, enforce_ssrf, policy);

        if (chosen) |ep| {
            out[out_len] = ep;
            out_len += 1;
            pick_v6 = !pick_v6;
        } else {
            break;
        }
    }
    return out[0..out_len];
}

fn nextMatching(
    candidates: []const Endpoint,
    cursor: *usize,
    want_v6: bool,
    enforce_ssrf: bool,
    policy: SsrfPolicy,
) ?Endpoint {
    while (cursor.* < candidates.len) {
        const ep = candidates[cursor.*];
        cursor.* += 1;
        const is_v6 = (ep.ip == .v6);
        if (is_v6 != want_v6) continue;
        if (enforce_ssrf and isSsrfBlockedWithPolicy(ep.ip, policy)) continue;
        return ep;
    }
    return null;
}

pub const ClientTlsConfig = struct {
    client_cert: ?*const tls.CertBundle = null,
    server_name: []const u8,
    verify_peer: bool = true,
};

pub const CircuitState = enum(u8) {
    closed = 0,
    open = 1,
    half_open = 2,
};

/// Deterministic circuit breaker with zero heap allocation.
pub const CircuitBreaker = struct {
    state: CircuitState = .closed,
    consecutive_failures: u32 = 0,
    failure_threshold: u32 = 5,
    cooldown_ns: i64 = 10_000_000_000,
    opened_at_ns: i64 = 0,

    pub fn allowRequest(self: *CircuitBreaker, now_ns: i64) bool {
        assert(now_ns >= 0);
        return switch (self.state) {
            .closed => true,
            .open => {
                if (now_ns - self.opened_at_ns >= self.cooldown_ns) {
                    self.state = .half_open;
                    return true;
                }
                return false;
            },
            .half_open => true,
        };
    }

    pub fn recordSuccess(self: *CircuitBreaker) void {
        self.consecutive_failures = 0;
        self.state = .closed;
    }

    pub fn recordFailure(self: *CircuitBreaker, now_ns: i64) void {
        assert(now_ns >= 0);
        self.consecutive_failures += 1;
        if (self.state == .half_open or self.consecutive_failures >= self.failure_threshold) {
            self.state = .open;
            self.opened_at_ns = now_ns;
        }
    }
};

/// Fixed-capacity outbound connection pool with idle TTL eviction.
pub fn ConnectionPool(comptime capacity_max: u32) type {
    comptime {
        assert(capacity_max > 0);
        assert(capacity_max <= pool_capacity_max);
    }

    return struct {
        const Self = @This();

        pub const Slot = struct {
            host_hash: u64 = 0,
            conn_id: u64 = 0,
            last_used_ns: i64 = 0,
            in_use: bool = false,
            occupied: bool = false,
        };

        idle_ttl_ns: i64,
        slots: [capacity_max]Slot = @splat(.{}),

        pub fn init(idle_ttl_ns: i64) Self {
            assert(idle_ttl_ns > 0);
            return .{ .idle_ttl_ns = idle_ttl_ns };
        }

        /// Checks out an idle non-expired connection for `host_hash`, if available.
        pub fn acquire(self: *Self, host_hash: u64, now_ns: i64) ?u64 {
            assert(now_ns >= 0);
            for (&self.slots) |*slot| {
                if (slot.occupied and !slot.in_use) {
                    if (now_ns - slot.last_used_ns > self.idle_ttl_ns) {
                        slot.occupied = false;
                        continue;
                    }
                    if (slot.host_hash == host_hash) {
                        slot.in_use = true;
                        slot.last_used_ns = now_ns;
                        return slot.conn_id;
                    }
                }
            }
            return null;
        }

        /// Returns a connection to the pool (or inserts a newly opened one).
        pub fn release(self: *Self, host_hash: u64, conn_id: u64, now_ns: i64) error{PoolFull}!void {
            assert(conn_id > 0);
            assert(now_ns >= 0);

            for (&self.slots) |*slot| {
                if (slot.occupied and slot.conn_id == conn_id) {
                    slot.in_use = false;
                    slot.last_used_ns = now_ns;
                    return;
                }
            }

            for (&self.slots) |*slot| {
                if (!slot.occupied) {
                    slot.* = .{
                        .host_hash = host_hash,
                        .conn_id = conn_id,
                        .last_used_ns = now_ns,
                        .in_use = false,
                        .occupied = true,
                    };
                    return;
                }
            }
            return error.PoolFull;
        }
    };
}

test "SSRF filter blocks private, metadata, and IPv4-mapped IPv6 addresses" {
    try std.testing.expect(isSsrfBlocked(.{ .v4 = .{ 127, 0, 0, 1 } }));
    try std.testing.expect(isSsrfBlocked(.{ .v4 = .{ 10, 0, 0, 5 } }));
    try std.testing.expect(isSsrfBlocked(.{ .v4 = .{ 169, 254, 169, 254 } }));
    try std.testing.expect(isSsrfBlocked(.{ .v4 = .{ 172, 16, 0, 1 } }));
    try std.testing.expect(isSsrfBlocked(.{ .v4 = .{ 192, 168, 1, 1 } }));
    try std.testing.expect(!isSsrfBlocked(.{ .v4 = .{ 1, 1, 1, 1 } }));
    try std.testing.expect(!isSsrfBlocked(.{ .v4 = .{ 93, 184, 216, 34 } }));

    // IPv4-mapped IPv6 ::ffff:169.254.169.254 must be blocked.
    try std.testing.expect(isSsrfBlocked(.{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 169, 254, 169, 254 } }));
    // IPv6 loopback ::1 and ULA fd00::1 must be blocked.
    try std.testing.expect(isSsrfBlocked(.{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } }));
    try std.testing.expect(isSsrfBlocked(.{ .v6 = .{ 0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } }));
    // Public IPv6 2606:2800:220:1::1 is allowed.
    try std.testing.expect(!isSsrfBlocked(.{ .v6 = .{ 0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 1 } }));
}

test "Happy Eyeballs interleaves IPv6 and IPv4 while stripping SSRF targets" {
    const candidates = [_]Endpoint{
        .{ .ip = .{ .v4 = .{ 169, 254, 169, 254 } }, .port = 80 }, // blocked
        .{ .ip = .{ .v4 = .{ 1, 1, 1, 1 } }, .port = 443 },
        .{ .ip = .{ .v6 = .{ 0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11 } }, .port = 443 },
        .{ .ip = .{ .v4 = .{ 1, 0, 0, 1 } }, .port = 443 },
    };
    var out: [4]Endpoint = undefined;
    const ordered = interleaveHappyEyeballs(&candidates, true, &out);
    try std.testing.expectEqual(@as(usize, 3), ordered.len);
    try std.testing.expect(ordered[0].ip == .v6);
    try std.testing.expect(ordered[1].ip == .v4);
    try std.testing.expect(ordered[2].ip == .v4);
}

test "CircuitBreaker and ConnectionPool enforce bounds and transitions" {
    var cb = CircuitBreaker{ .failure_threshold = 2, .cooldown_ns = 100 };
    try std.testing.expect(cb.allowRequest(0));
    cb.recordFailure(10);
    try std.testing.expectEqual(CircuitState.closed, cb.state);
    cb.recordFailure(20);
    try std.testing.expectEqual(CircuitState.open, cb.state);
    try std.testing.expect(!cb.allowRequest(50));
    try std.testing.expect(cb.allowRequest(120));
    try std.testing.expectEqual(CircuitState.half_open, cb.state);
    cb.recordSuccess();
    try std.testing.expectEqual(CircuitState.closed, cb.state);

    var pool = ConnectionPool(2).init(500);
    try pool.release(99, 1, 100);
    try std.testing.expectEqual(@as(?u64, 1), pool.acquire(99, 200));
    try std.testing.expectEqual(@as(?u64, null), pool.acquire(99, 200));
    try pool.release(99, 1, 250);
    // Expired after idle_ttl_ns (500).
    try std.testing.expectEqual(@as(?u64, null), pool.acquire(99, 800));
}

test "SsrfPolicy allows opt-in loopback or RFC 1918 while keeping metadata blocked" {
    const loopback_only = SsrfPolicy{ .allow_loopback = true };
    try std.testing.expect(!isSsrfBlockedWithPolicy(.{ .v4 = .{ 127, 0, 0, 1 } }, loopback_only));
    try std.testing.expect(!isSsrfBlockedWithPolicy(.{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } }, loopback_only));
    try std.testing.expect(!isSsrfBlockedWithPolicy(.{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 127, 0, 0, 1 } }, loopback_only));
    try std.testing.expect(isSsrfBlockedWithPolicy(.{ .v4 = .{ 169, 254, 169, 254 } }, loopback_only));
    try std.testing.expect(isSsrfBlockedWithPolicy(.{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 169, 254, 169, 254 } }, loopback_only));
    try std.testing.expect(isSsrfBlockedWithPolicy(.{ .v4 = .{ 192, 168, 1, 1 } }, loopback_only));
    try std.testing.expect(isSsrfBlockedWithPolicy(.{ .v4 = .{ 0, 0, 0, 0 } }, loopback_only));

    const rfc1918_only = SsrfPolicy{ .allow_rfc1918 = true };
    try std.testing.expect(!isSsrfBlockedWithPolicy(.{ .v4 = .{ 10, 0, 0, 5 } }, rfc1918_only));
    try std.testing.expect(!isSsrfBlockedWithPolicy(.{ .v4 = .{ 172, 16, 0, 1 } }, rfc1918_only));
    try std.testing.expect(!isSsrfBlockedWithPolicy(.{ .v4 = .{ 192, 168, 1, 1 } }, rfc1918_only));
    try std.testing.expect(isSsrfBlockedWithPolicy(.{ .v4 = .{ 127, 0, 0, 1 } }, rfc1918_only));
    try std.testing.expect(isSsrfBlockedWithPolicy(.{ .v4 = .{ 169, 254, 169, 254 } }, rfc1918_only));
}
