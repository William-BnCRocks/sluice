//! conn_pipeline: Pure sans-IO connection state machine (`ConnPipeline`) and bounded backpressured `ByteRing` splice.

const std = @import("std");
const assert = std.debug.assert;
const core_io = @import("core_io");
const snapshot = @import("snapshot.zig");

pub const ring_capacity_default: usize = 32 * 1024;
pub const peek_buf_bytes: usize = 16 * 1024 + core_io.proxy_v2.header_bytes_max;

/// Fixed-capacity power-of-two byte ring buffer with zero heap allocation
/// and 75% high-water-mark backpressure signaling.
pub fn ByteRing(comptime capacity: usize) type {
    comptime {
        assert(capacity > 0);
        assert(std.math.isPowerOfTwo(capacity));
    }

    return struct {
        const Self = @This();
        const mask: usize = capacity - 1;
        pub const high_water_bytes: usize = @max(1, (capacity * 3) / 4);

        buf: [capacity]u8 = @splat(0),
        head: usize = 0,
        len: usize = 0,

        pub fn clear(self: *Self) void {
            std.crypto.secureZero(u8, &self.buf);
            self.head = 0;
            self.len = 0;
        }

        pub fn availableRead(self: *const Self) usize {
            return self.len;
        }

        pub fn availableWrite(self: *const Self) usize {
            return capacity - self.len;
        }

        pub fn isBackpressured(self: *const Self) bool {
            return self.len >= high_water_bytes;
        }

        pub fn write(self: *Self, src: []const u8) usize {
            const avail = self.availableWrite();
            const n = @min(avail, src.len);
            if (n == 0) return 0;

            const tail = (self.head + self.len) & mask;
            const first = @min(n, capacity - tail);
            @memcpy(self.buf[tail .. tail + first], src[0..first]);
            if (n > first) {
                @memcpy(self.buf[0 .. n - first], src[first..n]);
            }
            self.len += n;
            return n;
        }

        pub fn read(self: *Self, dst: []u8) usize {
            const n = @min(self.len, dst.len);
            if (n == 0) return 0;

            const first = @min(n, capacity - self.head);
            @memcpy(dst[0..first], self.buf[self.head .. self.head + first]);
            if (n > first) {
                @memcpy(dst[first..n], self.buf[0 .. n - first]);
            }
            self.head = (self.head + n) & mask;
            self.len -= n;
            return n;
        }
    };
}

pub const SniPeekResult = union(enum) {
    incomplete,
    found: []const u8,
    no_sni,
    invalid,
};

/// Pure-Zig zero-allocation TLS ClientHello SNI extension parser (RFC 6066 / 8446).
/// Reassembles handshake bytes across one or more consecutive TLS Handshake (`0x16`)
/// records and extracts `server_name` (`host_name`, type `0x00`) into `host_out` as
/// soon as the SNI extension bytes have arrived (even before trailing padding or
/// extensions of an oversized ClientHello finish arriving).
pub fn parseClientHelloSniInto(raw: []const u8, host_out: *[snapshot.host_bytes_max]u8) SniPeekResult {
    if (raw.len < 5) return .incomplete;

    var hs_buf: [16384]u8 = undefined;
    var hs_avail: usize = 0;
    var rec_off: usize = 0;
    var saw_non_handshake_record = false;

    while (rec_off < raw.len) {
        if (raw.len - rec_off < 5) break;
        if (raw[rec_off] != 0x16 or raw[rec_off + 1] != 0x03 or raw[rec_off + 2] > 0x04) {
            if (rec_off == 0) return .invalid;
            saw_non_handshake_record = true;
            break;
        }
        const rec_len: usize = std.mem.readInt(u16, raw[rec_off + 3 ..][0..2], .big);
        if (rec_len == 0 or rec_len > 16384) return .invalid;

        const avail_in_rec = @min(rec_len, raw.len - (rec_off + 5));
        const copy_len = @min(avail_in_rec, hs_buf.len - hs_avail);
        @memcpy(hs_buf[hs_avail .. hs_avail + copy_len], raw[rec_off + 5 .. rec_off + 5 + copy_len]);
        hs_avail += copy_len;

        if (avail_in_rec < rec_len) break;
        rec_off += 5 + rec_len;
    }

    const wait_or_invalid: SniPeekResult = if (saw_non_handshake_record) .invalid else .incomplete;
    const hs = hs_buf[0..hs_avail];
    if (hs.len == 0) return wait_or_invalid;
    if (hs[0] != 0x01) return .invalid; // ClientHello
    if (hs.len < 4) return wait_or_invalid;

    const hs_len: usize = (@as(usize, hs[1]) << 16) | (@as(usize, hs[2]) << 8) | @as(usize, hs[3]);
    const end: usize = 4 + hs_len;
    if (end > 65536) return .invalid;

    var pos: usize = 4;

    // client_version(2) + random(32)
    if (pos + 34 > end) return .invalid;
    if (pos + 34 > hs.len) return wait_or_invalid;
    pos += 34;

    // session_id
    if (pos + 1 > end) return .invalid;
    if (pos + 1 > hs.len) return wait_or_invalid;
    const sid_len: usize = hs[pos];
    pos += 1;
    if (sid_len > 32 or pos + sid_len > end) return .invalid;
    if (pos + sid_len > hs.len) return wait_or_invalid;
    pos += sid_len;

    // cipher_suites
    if (pos + 2 > end) return .invalid;
    if (pos + 2 > hs.len) return wait_or_invalid;
    const cs_len: usize = std.mem.readInt(u16, hs[pos..][0..2], .big);
    pos += 2;
    if (cs_len == 0 or (cs_len & 1) != 0 or pos + cs_len > end) return .invalid;
    if (pos + cs_len > hs.len) return wait_or_invalid;
    pos += cs_len;

    // compression_methods
    if (pos + 1 > end) return .invalid;
    if (pos + 1 > hs.len) return wait_or_invalid;
    const comp_len: usize = hs[pos];
    pos += 1;
    if (comp_len == 0 or pos + comp_len > end) return .invalid;
    if (pos + comp_len > hs.len) return wait_or_invalid;
    pos += comp_len;

    // extensions (optional)
    if (pos == end) return .no_sni;
    if (pos + 2 > end) return .invalid;
    if (pos + 2 > hs.len) return wait_or_invalid;
    const ext_total: usize = std.mem.readInt(u16, hs[pos..][0..2], .big);
    pos += 2;
    if (pos + ext_total != end) return .invalid;
    const ext_end = pos + ext_total;

    while (pos < ext_end) {
        if (pos + 4 > ext_end) return .invalid;
        if (pos + 4 > hs.len) return wait_or_invalid;
        const ext_type: u16 = std.mem.readInt(u16, hs[pos..][0..2], .big);
        const ext_len: usize = std.mem.readInt(u16, hs[pos + 2 ..][0..2], .big);
        pos += 4;
        if (pos + ext_len > ext_end) return .invalid;
        if (pos + ext_len > hs.len) return wait_or_invalid;

        if (ext_type == 0x0000) {
            if (ext_len < 2) return .invalid;
            const list_len: usize = std.mem.readInt(u16, hs[pos..][0..2], .big);
            if (2 + list_len > ext_len) return .invalid;
            var p: usize = pos + 2;
            const list_end = p + list_len;
            while (p + 3 <= list_end) {
                const name_type = hs[p];
                const name_len: usize = std.mem.readInt(u16, hs[p + 1 ..][0..2], .big);
                p += 3;
                if (p + name_len > list_end) return .invalid;
                if (name_type == 0x00 and name_len > 0 and name_len <= snapshot.host_bytes_max) {
                    @memcpy(host_out[0..name_len], hs[p .. p + name_len]);
                    return .{ .found = host_out[0..name_len] };
                }
                p += name_len;
            }
            return .no_sni;
        }
        pos += ext_len;
    }
    return .no_sni;
}

pub const trusted_proxies_max: usize = 32;

/// Fixed-capacity IPv4 CIDR allowlist gating which immediate socket peers are permitted
/// to supply pre-TLS PROXY protocol v2 headers.
pub const TrustedProxyList = struct {
    pub const CidrV4 = struct {
        net_u32: u32 = 0,
        mask_u32: u32 = 0,
    };

    entries: [trusted_proxies_max]CidrV4 = @splat(.{}),
    count: u32 = 0,

    pub fn clear(self: *TrustedProxyList) void {
        self.count = 0;
    }

    pub fn allowIpv4(
        self: *TrustedProxyList,
        net_ip: [4]u8,
        prefix_len: u8,
    ) error{ InvalidPrefixLength, TooManyEntries }!void {
        if (prefix_len > 32) return error.InvalidPrefixLength;
        if (self.count >= trusted_proxies_max) return error.TooManyEntries;
        const mask: u32 = if (prefix_len == 0)
            0
        else
            ~(@as(u32, 0)) << @intCast(32 - prefix_len);
        const ip_u32 = std.mem.readInt(u32, &net_ip, .big);
        self.entries[self.count] = .{
            .net_u32 = ip_u32 & mask,
            .mask_u32 = mask,
        };
        self.count += 1;
    }

    pub fn isTrusted(self: *const TrustedProxyList, peer: core_io.proxy_v2.Endpoint) bool {
        const ip: [4]u8 = switch (peer) {
            .inet4 => |v4| v4.src_ip,
            .inet6 => |v6| blk: {
                if (std.mem.allEqual(u8, v6.src_ip[0..10], 0) and v6.src_ip[10] == 0xFF and v6.src_ip[11] == 0xFF) {
                    break :blk .{ v6.src_ip[12], v6.src_ip[13], v6.src_ip[14], v6.src_ip[15] };
                }
                return false;
            },
            .unspec => return false,
        };
        const ip_u32 = std.mem.readInt(u32, &ip, .big);
        for (self.entries[0..self.count]) |e| {
            if ((ip_u32 & e.mask_u32) == e.net_u32) return true;
        }
        return false;
    }
};

pub const Stage = enum(u8) {
    proxy_v2_peek,
    sni_peek,
    l4_splice,
    tls_ready,
    closed,
};

pub const CloseCause = enum(u8) {
    none,
    invalid_proxy_v2,
    unknown_sni,
    invalid_client_hello,
    peek_overflow,
    peer_eof,
    app_closed,
};

/// Pure sans-IO connection pipeline state machine pinning an `IngressSnapshot`
/// generation for its lifetime and multiplexing PROXY v2, SNI peek, and
/// bounded-memory full-duplex byte splicing.
pub const ConnPipeline = struct {
    store: ?*snapshot.SnapshotStore = null,
    handle: ?snapshot.SnapshotHandle = null,
    route_pin: ?snapshot.RoutePin = null,
    stage: Stage = .closed,
    close_cause: CloseCause = .none,
    peer_is_trusted_proxy: bool = false,
    client_endpoint: core_io.proxy_v2.Endpoint = .unspec,
    matched_route: ?*const snapshot.IngressRoute = null,

    peek_buf: [peek_buf_bytes]u8 = @splat(0),
    peek_len: usize = 0,

    sni_buf: [snapshot.host_bytes_max]u8 = @splat(0),
    sni_len: u16 = 0,

    d2u: ByteRing(ring_capacity_default) = .{},
    u2d: ByteRing(ring_capacity_default) = .{},

    /// Initializes a connection pipeline defaulting `peer_is_trusted_proxy` to `false`
    /// (fail-closed against untrusted PROXY v2 spoofing; callers that have verified the
    /// immediate peer against a trusted proxy allowlist use `initWithTrust(..., true)`).
    pub fn init(
        store: *snapshot.SnapshotStore,
        initial_endpoint: core_io.proxy_v2.Endpoint,
    ) ConnPipeline {
        return initWithTrust(store, initial_endpoint, false);
    }

    /// Initializes a connection pipeline with an explicit `peer_is_trusted_proxy` flag.
    /// When `peer_is_trusted_proxy == false`, PROXY v2 headers are never accepted from the peer:
    /// `.required` mode closes immediately with `.invalid_proxy_v2`, and `.optional` mode
    /// skips PROXY v2 parsing directly to `.sni_peek` so untrusted peers cannot spoof `client_endpoint`.
    pub fn initWithTrust(
        store: *snapshot.SnapshotStore,
        initial_endpoint: core_io.proxy_v2.Endpoint,
        peer_is_trusted_proxy: bool,
    ) ConnPipeline {
        const h = store.acquire();
        if (h.snapshot.proxy_v2_mode.requiredHeader() and !peer_is_trusted_proxy) {
            return .{
                .store = store,
                .handle = h,
                .stage = .closed,
                .close_cause = .invalid_proxy_v2,
                .peer_is_trusted_proxy = false,
                .client_endpoint = initial_endpoint,
            };
        }
        const start_stage: Stage = if (h.snapshot.proxy_v2_mode == .off or !peer_is_trusted_proxy)
            .sni_peek
        else
            .proxy_v2_peek;
        return .{
            .store = store,
            .handle = h,
            .stage = start_stage,
            .peer_is_trusted_proxy = peer_is_trusted_proxy,
            .client_endpoint = initial_endpoint,
        };
    }

    pub fn deinit(self: *ConnPipeline, store: *snapshot.SnapshotStore) void {
        if (self.route_pin) |pin| {
            store.releaseRoute(pin);
            self.route_pin = null;
            self.handle = null;
        } else if (self.handle) |h| {
            store.release(h);
            self.handle = null;
        }
        std.crypto.secureZero(u8, &self.peek_buf);
        self.d2u.clear();
        self.u2d.clear();
        self.stage = .closed;
    }

    pub fn sniHost(self: *const ConnPipeline) []const u8 {
        return self.sni_buf[0..self.sni_len];
    }

    pub fn pauseDownstreamRead(self: *const ConnPipeline) bool {
        return self.stage == .l4_splice and self.d2u.isBackpressured();
    }

    pub fn pauseUpstreamRead(self: *const ConnPipeline) bool {
        return self.stage == .l4_splice and self.u2d.isBackpressured();
    }

    /// Feeds raw bytes received from the downstream client socket.
    /// Returns the number of bytes accepted (callers respect backpressure when `< raw.len`).
    /// Once `.tls_ready` is reached for a TLS-terminating route, callers drain the peeked
    /// ClientHello via `drainPeekedTls` into the TLS engine and feed subsequent bytes directly
    /// to TLS (`feedDownstream` returns `0` in `.tls_ready`).
    pub fn feedDownstream(self: *ConnPipeline, raw: []const u8) usize {
        if (self.stage == .closed or self.stage == .tls_ready or raw.len == 0) return 0;

        if (self.stage == .l4_splice) {
            return self.d2u.write(raw);
        }

        const avail = self.peek_buf.len - self.peek_len;
        if (avail == 0) {
            self.closeWith(.peek_overflow);
            return 0;
        }
        const take = @min(avail, raw.len);
        @memcpy(self.peek_buf[self.peek_len .. self.peek_len + take], raw[0..take]);
        self.peek_len += take;

        self.advancePreStages();
        if (self.stage == .l4_splice and take < raw.len) {
            const extra = self.d2u.write(raw[take..]);
            return take + extra;
        }
        return take;
    }

    /// Drains the peeked ClientHello bytes buffered during `.sni_peek` after the pipeline
    /// reaches `.tls_ready`, handing them off to the TLS termination layer (`Tls13BioFilter`).
    pub fn drainPeekedTls(self: *ConnPipeline, out: []u8) usize {
        if (self.stage != .tls_ready or self.peek_len == 0 or out.len == 0) return 0;
        const n = @min(self.peek_len, out.len);
        @memcpy(out[0..n], self.peek_buf[0..n]);
        self.consumePeekPrefix(n);
        return n;
    }

    /// Feeds raw bytes received from the upstream backend socket.
    pub fn feedUpstream(self: *ConnPipeline, raw: []const u8) usize {
        if (self.stage != .l4_splice or raw.len == 0) return 0;
        return self.u2d.write(raw);
    }

    /// Drains bytes queued for the upstream backend socket.
    pub fn drainToUpstream(self: *ConnPipeline, out: []u8) usize {
        return self.d2u.read(out);
    }

    /// Drains bytes queued for the downstream client socket.
    pub fn drainToDownstream(self: *ConnPipeline, out: []u8) usize {
        return self.u2d.read(out);
    }

    fn closeWith(self: *ConnPipeline, cause: CloseCause) void {
        self.stage = .closed;
        self.close_cause = cause;
    }

    fn consumePeekPrefix(self: *ConnPipeline, n: usize) void {
        assert(n <= self.peek_len);
        const rem = self.peek_len - n;
        if (rem > 0) {
            std.mem.copyForwards(u8, self.peek_buf[0..rem], self.peek_buf[n..self.peek_len]);
        }
        self.peek_len = rem;
    }

    fn advancePreStages(self: *ConnPipeline) void {
        const h = self.handle orelse {
            self.closeWith(.app_closed);
            return;
        };

        if (self.stage == .proxy_v2_peek) {
            const slice = self.peek_buf[0..self.peek_len];
            // In optional mode, if the first bytes cannot match the 12-byte PROXY v2 signature,
            // bypass directly to SNI peek without consuming any bytes.
            if (h.snapshot.proxy_v2_mode == .optional) {
                const cmp_len = @min(slice.len, core_io.proxy_v2.signature.len);
                if (!std.mem.eql(u8, slice[0..cmp_len], core_io.proxy_v2.signature[0..cmp_len])) {
                    self.stage = .sni_peek;
                }
            }
            if (self.stage == .proxy_v2_peek) {
                const text = h.snapshot.proxy_v2_mode == .required_v1_or_v2 and slice.len != 0 and slice[0] == 'P';
                const result = if (text) core_io.proxy_v1.parse(slice) else core_io.proxy_v2.parse(slice);
                const hdr = result catch |err| switch (err) {
                    error.Incomplete => return,
                    else => {
                        self.closeWith(.invalid_proxy_v2);
                        return;
                    },
                };
                if (self.peer_is_trusted_proxy and hdr.command == .proxy and hdr.endpoint != .unspec) {
                    self.client_endpoint = hdr.endpoint;
                }
                self.consumePeekPrefix(hdr.consumed_bytes);
                self.stage = .sni_peek;
            }
        }

        if (self.stage == .sni_peek) {
            const slice = self.peek_buf[0..self.peek_len];
            var parsed_host_buf: [snapshot.host_bytes_max]u8 = undefined;
            switch (parseClientHelloSniInto(slice, &parsed_host_buf)) {
                .incomplete => return,
                .invalid => {
                    self.closeWith(.invalid_client_hello);
                    return;
                },
                .no_sni => {
                    self.closeWith(.unknown_sni);
                    return;
                },
                .found => |host| {
                    @memcpy(self.sni_buf[0..host.len], host);
                    self.sni_len = @intCast(host.len);
                    const route = h.snapshot.matchSni(host) orelse {
                        self.closeWith(.unknown_sni);
                        return;
                    };
                    if (self.store) |st| {
                        const pin = st.pinRouteOnHandle(h, route) orelse {
                            self.closeWith(.app_closed);
                            return;
                        };
                        self.route_pin = pin;
                        self.handle = null;
                    }
                    self.matched_route = route;
                    if (route.l4_passthrough) {
                        if (route.proxy_v2_write) {
                            var pv2_buf: [core_io.proxy_v2.inet6_header_bytes]u8 = undefined;
                            const pv2 = core_io.proxy_v2.encode(.proxy, .stream, self.client_endpoint, &pv2_buf) catch {
                                self.closeWith(.invalid_proxy_v2);
                                return;
                            };
                            _ = self.d2u.write(pv2);
                        }
                        // Forward the intact ClientHello (and any buffered bytes) to upstream.
                        const pushed = self.d2u.write(self.peek_buf[0..self.peek_len]);
                        assert(pushed == self.peek_len);
                        self.peek_len = 0;
                        self.stage = .l4_splice;
                    } else {
                        self.stage = .tls_ready;
                    }
                },
            }
        }
    }
};

fn buildTestClientHello(sni: []const u8, out: []u8) []const u8 {
    return buildTestClientHelloWithPadding(sni, 0, false, out);
}

fn buildTestClientHelloWithPadding(
    sni: []const u8,
    pad_len: u16,
    pad_before_sni: bool,
    out: []u8,
) []const u8 {
    // Construct a valid TLS 1.3 ClientHello record containing SNI + optional RFC 7685 padding extension (0x0015).
    var hs: [16384]u8 = @splat(0);
    var p: usize = 4; // reserve 4-byte TLS Handshake header
    // legacy_version = TLS 1.2 (0x0303)
    hs[p] = 0x03;
    hs[p + 1] = 0x03;
    p += 2;
    // random (32 bytes)
    p += 32;
    // session_id_len = 0
    hs[p] = 0;
    p += 1;
    // cipher_suites (2 bytes len + 1 suite = TLS_AES_128_GCM_SHA256)
    std.mem.writeInt(u16, hs[p..][0..2], 2, .big);
    p += 2;
    hs[p] = 0x13;
    hs[p + 1] = 0x01;
    p += 2;
    // compression_methods (1 byte len + null)
    hs[p] = 1;
    hs[p + 1] = 0;
    p += 2;
    // extensions: SNI (0x0000) + optional padding (0x0015)
    const sni_ext_len: u16 = @intCast(2 + 1 + 2 + sni.len);
    const pad_ext_total: u16 = if (pad_len > 0) 4 + pad_len else 0;
    const total_ext_len: u16 = 4 + sni_ext_len + pad_ext_total;
    std.mem.writeInt(u16, hs[p..][0..2], total_ext_len, .big);
    p += 2;

    if (pad_len > 0 and pad_before_sni) {
        std.mem.writeInt(u16, hs[p..][0..2], 0x0015, .big);
        std.mem.writeInt(u16, hs[p + 2 ..][0..2], pad_len, .big);
        p += 4 + pad_len;
    }

    std.mem.writeInt(u16, hs[p..][0..2], 0x0000, .big);
    std.mem.writeInt(u16, hs[p + 2 ..][0..2], sni_ext_len, .big);
    p += 4;
    std.mem.writeInt(u16, hs[p..][0..2], @intCast(1 + 2 + sni.len), .big);
    p += 2;
    hs[p] = 0x00; // host_name
    p += 1;
    std.mem.writeInt(u16, hs[p..][0..2], @intCast(sni.len), .big);
    p += 2;
    @memcpy(hs[p .. p + sni.len], sni);
    p += sni.len;

    if (pad_len > 0 and !pad_before_sni) {
        std.mem.writeInt(u16, hs[p..][0..2], 0x0015, .big);
        std.mem.writeInt(u16, hs[p + 2 ..][0..2], pad_len, .big);
        p += 4 + pad_len;
    }

    const hs_body_len = p - 4;
    hs[0] = 0x01; // ClientHello
    hs[1] = @intCast((hs_body_len >> 16) & 0xFF);
    hs[2] = @intCast((hs_body_len >> 8) & 0xFF);
    hs[3] = @intCast(hs_body_len & 0xFF);

    out[0] = 0x16;
    out[1] = 0x03;
    out[2] = 0x01;
    std.mem.writeInt(u16, out[3..5], @intCast(p), .big);
    @memcpy(out[5 .. 5 + p], hs[0..p]);
    return out[0 .. 5 + p];
}

test "ConnPipeline parses PROXY v2 + ClientHello SNI, multi-record and oversized ClientHello, and rejects v1 or unknown SNI" {
    try std.testing.expectEqual(@as(usize, 1), ByteRing(1).high_water_bytes);

    const alloc = std.testing.allocator;
    const store = try alloc.create(snapshot.SnapshotStore);
    defer alloc.destroy(store);
    store.initInPlace();

    const specs = [_]snapshot.RouteSpec{
        .{
            .host = "app.example.com",
            .upstream_host = "127.0.0.1",
            .upstream_port = 10443,
            .l4_passthrough = true,
            .proxy_v2_write = true,
        },
        .{
            .host = "term.example.com",
            .upstream_host = "127.0.0.1",
            .upstream_port = 8080,
            .l4_passthrough = false,
        },
    };
    try std.testing.expectEqual(@as(u64, 1), store.apply(&specs, .required, .overwrite_and_strip).applied);

    // 1. Valid PROXY v2 + ClientHello for app.example.com -> L4 splice with PROXY v2 header prepended.
    var pipe = ConnPipeline.initWithTrust(store, .unspec, true);
    defer pipe.deinit(store);

    var pv2_in: [core_io.proxy_v2.inet4_header_bytes]u8 = undefined;
    const pv2_wire = try core_io.proxy_v2.encode(.proxy, .stream, .{
        .inet4 = .{ .src_ip = .{ 198, 51, 100, 42 }, .dst_ip = .{ 10, 0, 0, 1 }, .src_port = 51234, .dst_port = 443 },
    }, &pv2_in);
    var ch_buf: [512]u8 = undefined;
    const ch_wire = buildTestClientHello("app.example.com", &ch_buf);

    // Feed incrementally across split segments.
    _ = pipe.feedDownstream(pv2_wire[0..10]);
    try std.testing.expectEqual(Stage.proxy_v2_peek, pipe.stage);
    _ = pipe.feedDownstream(pv2_wire[10..]);
    try std.testing.expectEqual(Stage.sni_peek, pipe.stage);
    _ = pipe.feedDownstream(ch_wire);
    try std.testing.expectEqual(Stage.l4_splice, pipe.stage);
    try std.testing.expectEqualStrings("app.example.com", pipe.sniHost());
    try std.testing.expectEqual(@as(u16, 10443), pipe.matched_route.?.upstream_port);

    // Verify upstream receives PROXY v2 header carrying 198.51.100.42 followed by intact ClientHello.
    var up_out: [1024]u8 = undefined;
    const up_n = pipe.drainToUpstream(&up_out);
    const up_pv2 = try core_io.proxy_v2.parse(up_out[0..up_n]);
    try std.testing.expectEqualSlices(u8, &.{ 198, 51, 100, 42 }, &up_pv2.endpoint.inet4.src_ip);
    try std.testing.expectEqualSlices(u8, ch_wire, up_out[up_pv2.consumed_bytes..up_n]);

    // 2. Multi-record ClientHello split across two TLS Handshake (0x16) records.
    {
        const hs_only = ch_wire[5..];
        const split_at: usize = hs_only.len - 8; // splits right inside the SNI hostname
        var multi_rec: [512]u8 = undefined;
        multi_rec[0] = 0x16;
        multi_rec[1] = 0x03;
        multi_rec[2] = 0x01;
        std.mem.writeInt(u16, multi_rec[3..5], @intCast(split_at), .big);
        @memcpy(multi_rec[5 .. 5 + split_at], hs_only[0..split_at]);
        const r2_off = 5 + split_at;
        const r2_len = hs_only.len - split_at;
        multi_rec[r2_off] = 0x16;
        multi_rec[r2_off + 1] = 0x03;
        multi_rec[r2_off + 2] = 0x01;
        std.mem.writeInt(u16, multi_rec[r2_off + 3 ..][0..2], @intCast(r2_len), .big);
        @memcpy(multi_rec[r2_off + 5 .. r2_off + 5 + r2_len], hs_only[split_at..]);
        const multi_wire = multi_rec[0 .. r2_off + 5 + r2_len];

        var mp = ConnPipeline.initWithTrust(store, .unspec, true);
        defer mp.deinit(store);
        _ = mp.feedDownstream(pv2_wire);
        _ = mp.feedDownstream(multi_wire[0 .. 5 + split_at]);
        try std.testing.expectEqual(Stage.sni_peek, mp.stage);
        _ = mp.feedDownstream(multi_wire[5 + split_at ..]);
        try std.testing.expectEqual(Stage.l4_splice, mp.stage);
        try std.testing.expectEqualStrings("app.example.com", mp.sniHost());
    }

    // 3. Oversized single-record ClientHello (10 KiB padding BEFORE SNI) routes cleanly and streams intact.
    {
        var big_ch_buf: [12 * 1024]u8 = undefined;
        const big_ch = buildTestClientHelloWithPadding("app.example.com", 10 * 1024, true, &big_ch_buf);
        var bp = ConnPipeline.initWithTrust(store, .unspec, true);
        defer bp.deinit(store);
        _ = bp.feedDownstream(pv2_wire);
        const accepted = bp.feedDownstream(big_ch);
        try std.testing.expectEqual(big_ch.len, accepted);
        try std.testing.expectEqual(Stage.l4_splice, bp.stage);
        try std.testing.expectEqualStrings("app.example.com", bp.sniHost());

        var big_out: [12 * 1024]u8 = undefined;
        const big_n = bp.drainToUpstream(&big_out);
        const big_pv2 = try core_io.proxy_v2.parse(big_out[0..big_n]);
        try std.testing.expectEqualSlices(u8, big_ch, big_out[big_pv2.consumed_bytes..big_n]);
    }

    // 4. TLS-terminating route (term.example.com) reaches .tls_ready and drains ClientHello via drainPeekedTls.
    {
        var tp = ConnPipeline.initWithTrust(store, .unspec, true);
        defer tp.deinit(store);
        _ = tp.feedDownstream(pv2_wire);
        const ch_term = buildTestClientHello("term.example.com", &ch_buf);
        _ = tp.feedDownstream(ch_term);
        try std.testing.expectEqual(Stage.tls_ready, tp.stage);
        try std.testing.expectEqual(@as(usize, 0), tp.feedDownstream("extra-bytes"));
        var tls_in: [512]u8 = undefined;
        const drained_tls = tp.drainPeekedTls(&tls_in);
        try std.testing.expectEqualSlices(u8, ch_term, tls_in[0..drained_tls]);
    }

    // 5. Default ConnPipeline.init (peer_is_trusted_proxy == false) on .required mode fails closed immediately with .invalid_proxy_v2.
    {
        var untrusted = ConnPipeline.init(store, .unspec);
        defer untrusted.deinit(store);
        try std.testing.expect(!untrusted.peer_is_trusted_proxy);
        try std.testing.expectEqual(Stage.closed, untrusted.stage);
        try std.testing.expectEqual(CloseCause.invalid_proxy_v2, untrusted.close_cause);
    }

    // 6. PROXY v1 text header must be rejected when mode = .required.
    var bad_v1 = ConnPipeline.initWithTrust(store, .unspec, true);
    defer bad_v1.deinit(store);
    _ = bad_v1.feedDownstream("PROXY TCP4 1.2.3.4 5.6.7.8 1234 443\r\n");
    try std.testing.expectEqual(Stage.closed, bad_v1.stage);
    try std.testing.expectEqual(CloseCause.invalid_proxy_v2, bad_v1.close_cause);

    // 7. Unknown SNI must be closed cleanly.
    var bad_sni = ConnPipeline.initWithTrust(store, .unspec, true);
    defer bad_sni.deinit(store);
    _ = bad_sni.feedDownstream(pv2_wire);
    const ch_unknown = buildTestClientHello("evil.example.com", &ch_buf);
    _ = bad_sni.feedDownstream(ch_unknown);
    try std.testing.expectEqual(Stage.closed, bad_sni.stage);
    try std.testing.expectEqual(CloseCause.unknown_sni, bad_sni.close_cause);
}

test "trusted dual PROXY mode accepts a fragmented v1 prelude before SNI" {
    const t = std.testing;
    const store = try t.allocator.create(snapshot.SnapshotStore);
    defer t.allocator.destroy(store);
    store.initInPlace();
    const specs = [_]snapshot.RouteSpec{
        .{ .host = "app.example.com", .upstream_host = "127.0.0.1", .upstream_port = 9000 },
    };
    _ = store.apply(&specs, .required_v1_or_v2, .overwrite_and_strip);
    var untrusted = ConnPipeline.init(store, .unspec);
    defer untrusted.deinit(store);
    try t.expectEqual(Stage.closed, untrusted.stage);
    var pipe = ConnPipeline.initWithTrust(store, .unspec, true);
    defer pipe.deinit(store);
    _ = pipe.feedDownstream("PROXY TCP6 2001:db8::1 ::1 1234 443\r");
    try t.expectEqual(Stage.proxy_v2_peek, pipe.stage);
    var ch_buf: [512]u8 = undefined;
    ch_buf[0] = '\n';
    var hello: [512]u8 = undefined;
    const bytes = buildTestClientHello("app.example.com", &hello);
    @memcpy(ch_buf[1..][0..bytes.len], bytes);
    _ = pipe.feedDownstream(ch_buf[0 .. bytes.len + 1]);
    try t.expectEqual(Stage.tls_ready, pipe.stage);
    try t.expectEqual(1234, pipe.client_endpoint.inet6.src_port);
    try t.expectEqualStrings("app.example.com", pipe.sniHost());
}

test "ConnPipeline streams 16 MiB through a 32 KiB ring buffer under asymmetric stalls with zero data loss" {
    const alloc = std.testing.allocator;
    const store = try alloc.create(snapshot.SnapshotStore);
    defer alloc.destroy(store);
    store.initInPlace();

    const specs = [_]snapshot.RouteSpec{
        .{ .host = "stream.example.com", .upstream_host = "127.0.0.1", .upstream_port = 9000, .l4_passthrough = true },
    };
    _ = store.apply(&specs, .off, .overwrite_and_strip);

    var pipe = ConnPipeline.init(store, .unspec);
    defer pipe.deinit(store);

    var ch_buf: [512]u8 = undefined;
    const ch_wire = buildTestClientHello("stream.example.com", &ch_buf);
    _ = pipe.feedDownstream(ch_wire);
    try std.testing.expectEqual(Stage.l4_splice, pipe.stage);

    // Drain initial ClientHello from upstream ring.
    var discard: [512]u8 = undefined;
    try std.testing.expectEqual(ch_wire.len, pipe.drainToUpstream(&discard));

    const total_bytes: usize = 16 * 1024 * 1024;
    var tx_hasher = std.crypto.hash.sha2.Sha256.init(.{});
    var rx_hasher = std.crypto.hash.sha2.Sha256.init(.{});

    var tx_chunk: [4096]u8 = undefined;
    var rx_chunk: [137]u8 = undefined; // Asymmetric prime drain size to stress wrap-around + backpressure
    var sent: usize = 0;
    var received: usize = 0;
    var saw_backpressure = false;

    while (received < total_bytes) {
        const prev_sent = sent;
        const prev_received = received;
        if (sent < total_bytes and !pipe.pauseDownstreamRead()) {
            const want = @min(tx_chunk.len, total_bytes - sent);
            for (0..want) |i| {
                tx_chunk[i] = @truncate((sent + i) *% 31 +% 7);
            }
            const accepted = pipe.feedDownstream(tx_chunk[0..want]);
            tx_hasher.update(tx_chunk[0..accepted]);
            sent += accepted;
        }
        if (pipe.pauseDownstreamRead()) saw_backpressure = true;

        const drained = pipe.drainToUpstream(&rx_chunk);
        if (drained > 0) {
            rx_hasher.update(rx_chunk[0..drained]);
            received += drained;
        }
        try std.testing.expect(sent > prev_sent or received > prev_received);
    }

    var tx_digest: [32]u8 = undefined;
    var rx_digest: [32]u8 = undefined;
    tx_hasher.final(&tx_digest);
    rx_hasher.final(&rx_digest);
    try std.testing.expect(saw_backpressure);
    try std.testing.expectEqualSlices(u8, &tx_digest, &rx_digest);
}

test "ConnPipeline.init defaults peer_is_trusted_proxy to false so untrusted peers cannot spoof PROXY v2 in optional or required mode" {
    var store = snapshot.SnapshotStore{};
    store.initInPlace();
    const specs = [_]snapshot.RouteSpec{
        .{ .host = "secure.example.com", .path_prefix = "/", .upstream_host = "10.0.0.1", .upstream_port = 8443, .l4_passthrough = true },
    };

    // 1. In .required mode, ConnPipeline.init fails closed immediately with .invalid_proxy_v2.
    _ = store.apply(&specs, .required, .overwrite_and_strip);
    const untrusted_ep = core_io.proxy_v2.Endpoint{
        .inet4 = .{ .src_ip = .{ 198, 51, 100, 50 }, .dst_ip = .{ 10, 0, 0, 1 }, .src_port = 50000, .dst_port = 443 },
    };
    var pipe_req = ConnPipeline.init(&store, untrusted_ep);
    defer pipe_req.deinit(&store);
    try std.testing.expectEqual(Stage.closed, pipe_req.stage);
    try std.testing.expectEqual(CloseCause.invalid_proxy_v2, pipe_req.close_cause);

    // 2. In .optional mode, ConnPipeline.init starts in .sni_peek and never accepts a forged PROXY v2 header.
    _ = store.apply(&specs, .optional, .overwrite_and_strip);
    var pipe_opt = ConnPipeline.init(&store, untrusted_ep);
    defer pipe_opt.deinit(&store);
    try std.testing.expectEqual(Stage.sni_peek, pipe_opt.stage);
    var pv2_buf: [core_io.proxy_v2.inet4_header_bytes]u8 = undefined;
    const forged_pv2 = try core_io.proxy_v2.encode(.proxy, .stream, .{
        .inet4 = .{ .src_ip = .{ 10, 0, 0, 99 }, .dst_ip = .{ 10, 0, 0, 1 }, .src_port = 1234, .dst_port = 443 },
    }, &pv2_buf);
    _ = pipe_opt.feedDownstream(forged_pv2);
    try std.testing.expectEqual([4]u8{ 198, 51, 100, 50 }, pipe_opt.client_endpoint.inet4.src_ip);
}

test "ConnPipeline upgrades SnapshotHandle to RoutePin on SNI match and respects per-upstream drain" {
    var store = snapshot.SnapshotStore{};
    store.initInPlace();
    const specs = [_]snapshot.RouteSpec{
        .{ .host = "sni.example.com", .path_prefix = "/", .upstream_host = "10.99.0.1", .upstream_port = 9443, .l4_passthrough = true },
    };
    _ = store.apply(&specs, .off, .overwrite_and_strip);

    var pipe = ConnPipeline.init(&store, .unspec);
    var ch_buf: [512]u8 = undefined;
    const ch = buildTestClientHello("sni.example.com", &ch_buf);
    _ = pipe.feedDownstream(ch);
    try std.testing.expectEqual(Stage.l4_splice, pipe.stage);
    try std.testing.expect(pipe.route_pin != null);
    try std.testing.expectEqual(@as(u32, 1), store.countUpstreamInFlight("10.99.0.1", 9443));

    // Draining 10.99.0.1:9443 sees the active ConnPipeline connection and blocks new SNI connections.
    const d1 = try store.drainUpstream("10.99.0.1", 9443, 1_000, 0);
    try std.testing.expectEqual(@as(u32, 1), d1.remaining);

    var blocked_pipe = ConnPipeline.init(&store, .unspec);
    defer blocked_pipe.deinit(&store);
    _ = blocked_pipe.feedDownstream(ch);
    try std.testing.expectEqual(Stage.closed, blocked_pipe.stage);
    try std.testing.expectEqual(CloseCause.app_closed, blocked_pipe.close_cause);

    pipe.deinit(&store);
    try std.testing.expectEqual(@as(u32, 0), store.countUpstreamInFlight("10.99.0.1", 9443));
}
