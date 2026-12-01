//! client: Hardened outbound TCP/UDP/HTTP client primitives:
//! - Post-DNS SSRF IP filter (blocks loopback, RFC 1918, link-local, metadata, ULA, IPv4-mapped IPv6)
//! - Happy Eyeballs v2 (RFC 8305) IPv6/IPv4 address interleaver
//! - Fixed-capacity per-host connection pool
//! - Circuit breaker state machine
//! - mTLS client certificate bundle attachment
//! - `SsrfPolicy` (opt-in `allow_loopback` / `allow_rfc1918`; metadata always blocked)
//! - Bounded zero-allocation `HttpClient` for `http://` and pure-Zig TLS `https://`

const std = @import("std");
const assert = std.debug.assert;
const tls = @import("tls");
pub const http_client = @import("http_client.zig");
pub const HttpClient = http_client.HttpClient;
pub const HttpClientConfig = http_client.HttpClientConfig;
pub const HttpClientError = http_client.HttpClientError;
pub const ClientBuffers = http_client.ClientBuffers;
pub const ClientRequest = http_client.Request;
pub const ClientResponse = http_client.Response;
pub const TlsTrust = http_client.TlsTrust;
pub const Url = http_client.Url;
pub const UrlScheme = http_client.Scheme;
pub const parseUrl = http_client.parseUrl;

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

/// Post-DNS SSRF guard: returns true if the resolved IP must be blocked for
/// untrusted outbound requests (loopback, private RFC 1918, CGNAT, link-local /
/// cloud metadata 169.254.169.254, multicast, IPv6 ULA/loopback/link-local,
/// and IPv4-mapped IPv6 addresses).
pub fn isSsrfBlocked(ip: IpAddr) bool {
    return switch (ip) {
        .v4 => |a| isIpv4Blocked(a),
        .v6 => |b| isIpv6Blocked(b),
    };
}

fn isIpv4Blocked(a: [4]u8) bool {
    if (a[0] == 0) return true; // 0.0.0.0/8
    if (a[0] == 10) return true; // 10.0.0.0/8 (RFC 1918)
    if (a[0] == 100 and (a[1] >= 64 and a[1] <= 127)) return true; // 100.64.0.0/10 (CGNAT)
    if (a[0] == 127) return true; // 127.0.0.0/8 (loopback)
    if (a[0] == 169 and a[1] == 254) return true; // 169.254.0.0/16 (link-local & cloud metadata)
    if (a[0] == 172 and (a[1] >= 16 and a[1] <= 31)) return true; // 172.16.0.0/12 (RFC 1918)
    if (a[0] == 192 and a[1] == 168) return true; // 192.168.0.0/16 (RFC 1918)
    if (a[0] >= 224) return true; // multicast (224/4) & reserved/broadcast (240/4)
    return false;
}

fn isIpv6Blocked(b: [16]u8) bool {
    // Unspecified (::) and loopback (::1).
    const first_15_zero = std.mem.allEqual(u8, b[0..15], 0);
    if (first_15_zero and (b[15] == 0 or b[15] == 1)) return true;

    // IPv4-mapped IPv6 (::ffff:0:0/96): delegate to IPv4 rules.
    const is_v4_mapped = std.mem.allEqual(u8, b[0..10], 0) and b[10] == 0xFF and b[11] == 0xFF;
    if (is_v4_mapped) {
        return isIpv4Blocked(.{ b[12], b[13], b[14], b[15] });
    }

    // Unique Local Address (fc00::/7).
    if ((b[0] & 0xFE) == 0xFC) return true;
    // Link-local (fe80::/10).
    if (b[0] == 0xFE and (b[1] & 0xC0) == 0x80) return true;
    // Multicast (ff00::/8).
    if (b[0] == 0xFF) return true;

    return false;
}

pub const AddressClass = enum(u8) {
    public,
    loopback,
    private,
    /// Never reachable through `SsrfPolicy`: unspecified, link-local, cloud
    /// metadata, CGNAT, multicast, reserved, and broadcast ranges.
    forbidden,
};

/// Classifies `ip` for SSRF policy decisions. IPv4-mapped (`::ffff:a.b.c.d`),
/// IPv4-compatible (`::a.b.c.d`), NAT64 (`64:ff9b::/96`), and 6to4 (`2002::/16`)
/// IPv6 forms are classified by their embedded IPv4 address.
pub fn classifyAddress(ip: IpAddr) AddressClass {
    return switch (ip) {
        .v4 => |a| classifyIpv4(a),
        .v6 => |b| classifyIpv6(b),
    };
}

fn classifyIpv4(a: [4]u8) AddressClass {
    if (a[0] == 127) return .loopback;
    if (a[0] == 10) return .private;
    if (a[0] == 172 and (a[1] >= 16 and a[1] <= 31)) return .private;
    if (a[0] == 192 and a[1] == 168) return .private;
    if (isIpv4Blocked(a)) return .forbidden;
    return .public;
}

fn classifyIpv6(b: [16]u8) AddressClass {
    const first_10_zero = std.mem.allEqual(u8, b[0..10], 0);
    const embedded: [4]u8 = .{ b[12], b[13], b[14], b[15] };

    if (first_10_zero and b[10] == 0 and b[11] == 0) {
        if (std.mem.allEqual(u8, b[12..15], 0) and b[15] == 1) return .loopback; // ::1
        if (std.mem.allEqual(u8, b[12..16], 0)) return .forbidden; // ::
        return classifyIpv4(embedded); // deprecated IPv4-compatible ::a.b.c.d
    }
    if (first_10_zero and b[10] == 0xFF and b[11] == 0xFF) return classifyIpv4(embedded);
    // NAT64 well-known prefix 64:ff9b::/96.
    const nat64_prefix = [_]u8{ 0x00, 0x64, 0xFF, 0x9B, 0, 0, 0, 0, 0, 0, 0, 0 };
    if (std.mem.eql(u8, b[0..12], &nat64_prefix)) return classifyIpv4(embedded);
    // 6to4 2002:AABB:CCDD::/48 embeds IPv4 AA.BB.CC.DD.
    if (b[0] == 0x20 and b[1] == 0x02) return classifyIpv4(.{ b[2], b[3], b[4], b[5] });
    // AWS IMDS IPv6 endpoint fd00:ec2::254 sits inside ULA but is cloud metadata.
    const aws_imds_v6 = [16]u8{ 0xFD, 0x00, 0x0E, 0xC2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54 };
    if (std.mem.eql(u8, &b, &aws_imds_v6)) return .forbidden;
    if ((b[0] & 0xFE) == 0xFC) return .private; // ULA fc00::/7
    if (isIpv6Blocked(b)) return .forbidden;
    return .public;
}

/// Outbound SSRF policy applied to every resolved peer address before connect.
/// Defaults block everything `isSsrfBlocked` blocks. Cloud metadata
/// (`169.254.0.0/16`, `fd00:ec2::254`), link-local, `0.0.0.0/8`, `::`,
/// CGNAT, multicast, and their IPv4-mapped/NAT64/6to4 forms are always blocked.
pub const SsrfPolicy = struct {
    /// Permit `127.0.0.0/8` and `::1` (and their IPv6-embedded forms).
    allow_loopback: bool = false,
    /// Permit RFC 1918 (`10/8`, `172.16/12`, `192.168/16`) and IPv6 ULA `fc00::/7`.
    allow_rfc1918: bool = false,

    pub fn isBlocked(self: SsrfPolicy, ip: IpAddr) bool {
        return switch (classifyAddress(ip)) {
            .public => false,
            .loopback => !self.allow_loopback,
            .private => !self.allow_rfc1918,
            .forbidden => true,
        };
    }

    pub fn check(self: SsrfPolicy, ip: IpAddr) error{SsrfBlocked}!void {
        if (self.isBlocked(ip)) return error.SsrfBlocked;
    }
};

/// Happy Eyeballs v2 (RFC 8305) interleaver: alternates IPv6 and IPv4 candidates
/// starting with IPv6, skipping SSRF-blocked addresses when `enforce_ssrf` is true.
pub fn interleaveHappyEyeballs(
    candidates: []const Endpoint,
    enforce_ssrf: bool,
    out: []Endpoint,
) []Endpoint {
    var v6_idx: usize = 0;
    var v4_idx: usize = 0;
    var out_len: usize = 0;
    var pick_v6 = true;

    while (out_len < out.len) {
        const chosen = if (pick_v6)
            nextMatching(candidates, &v6_idx, true, enforce_ssrf) orelse
                nextMatching(candidates, &v4_idx, false, enforce_ssrf)
        else
            nextMatching(candidates, &v4_idx, false, enforce_ssrf) orelse
                nextMatching(candidates, &v6_idx, true, enforce_ssrf);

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
) ?Endpoint {
    while (cursor.* < candidates.len) {
        const ep = candidates[cursor.*];
        cursor.* += 1;
        const is_v6 = (ep.ip == .v6);
        if (is_v6 != want_v6) continue;
        if (enforce_ssrf and isSsrfBlocked(ep.ip)) continue;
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

test "SsrfPolicy defaults match isSsrfBlocked and allowances never unlock metadata" {
    const samples = [_]IpAddr{
        .{ .v4 = .{ 127, 0, 0, 1 } },
        .{ .v4 = .{ 10, 1, 2, 3 } },
        .{ .v4 = .{ 172, 20, 0, 1 } },
        .{ .v4 = .{ 192, 168, 0, 1 } },
        .{ .v4 = .{ 169, 254, 169, 254 } },
        .{ .v4 = .{ 0, 0, 0, 0 } },
        .{ .v4 = .{ 100, 100, 100, 200 } },
        .{ .v4 = .{ 224, 0, 0, 1 } },
        .{ .v4 = .{ 255, 255, 255, 255 } },
        .{ .v4 = .{ 8, 8, 8, 8 } },
        .{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } },
        .{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } },
        .{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 169, 254, 169, 254 } },
        .{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 127, 0, 0, 1 } },
        .{ .v6 = .{ 0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } },
        .{ .v6 = .{ 0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } },
        .{ .v6 = .{ 0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 1 } },
    };
    const default_policy = SsrfPolicy{};
    for (samples) |ip| {
        if (isSsrfBlocked(ip)) try std.testing.expect(default_policy.isBlocked(ip));
    }

    const permissive = SsrfPolicy{ .allow_loopback = true, .allow_rfc1918 = true };
    try std.testing.expect(!permissive.isBlocked(.{ .v4 = .{ 127, 0, 0, 1 } }));
    try std.testing.expect(!permissive.isBlocked(.{ .v4 = .{ 10, 0, 0, 1 } }));
    try std.testing.expect(!permissive.isBlocked(.{ .v4 = .{ 192, 168, 1, 1 } }));
    try std.testing.expect(!permissive.isBlocked(.{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } }));
    try std.testing.expect(!permissive.isBlocked(.{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 10, 0, 0, 1 } }));

    const localhost_only = SsrfPolicy{ .allow_loopback = true };
    try std.testing.expect(!localhost_only.isBlocked(.{ .v4 = .{ 127, 0, 0, 1 } }));
    try std.testing.expect(localhost_only.isBlocked(.{ .v4 = .{ 10, 0, 0, 1 } }));

    // Metadata, link-local, unspecified, and CGNAT stay blocked under every allowance.
    const always = [_]IpAddr{
        .{ .v4 = .{ 169, 254, 169, 254 } },
        .{ .v4 = .{ 169, 254, 0, 1 } },
        .{ .v4 = .{ 0, 0, 0, 0 } },
        .{ .v4 = .{ 0, 1, 2, 3 } },
        .{ .v4 = .{ 100, 100, 100, 200 } },
        .{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } },
        .{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 169, 254, 169, 254 } },
        .{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 169, 254, 169, 254 } },
        .{ .v6 = .{ 0x00, 0x64, 0xFF, 0x9B, 0, 0, 0, 0, 0, 0, 0, 0, 169, 254, 169, 254 } },
        .{ .v6 = .{ 0x20, 0x02, 169, 254, 169, 254, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } },
        .{ .v6 = .{ 0xFD, 0x00, 0x0E, 0xC2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54 } },
        .{ .v6 = .{ 0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } },
    };
    for (always) |ip| {
        try std.testing.expect(permissive.isBlocked(ip));
        try std.testing.expectError(error.SsrfBlocked, permissive.check(ip));
    }
    try permissive.check(.{ .v4 = .{ 93, 184, 216, 34 } });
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

test {
    _ = http_client;
}
