//! client: Zero-heap outbound TCP/UDP/HTTP/1.1 & TLS 1.3 client with SSRF filtering, Happy Eyeballs v2, connection pooling, and circuit breaking.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const build_options = @import("build_options");
const core_io = @import("core_io");
const tls = @import("tls");
const pki = @import("pki");
const http_wire = @import("http_wire");

const windows_socket = @import("windows_socket.zig");

const c = if (build_options.enable_tls) http_wire.c_cores.c else struct {};

pub const ChunkedDecoder = http_wire.ChunkedDecoder;
pub const SseDecoder = http_wire.SseDecoder;
pub const SseEvent = http_wire.SseEvent;
pub const OutboundRequest = http_wire.OutboundRequest;
pub const ParsedResponse = http_wire.ParsedResponse;
pub const encodeHttp1Request = http_wire.encodeHttp1Request;
pub const parseHttp1ResponseHead = http_wire.parseHttp1ResponseHead;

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
/// blocking cloud metadata (`169.254.0.0/16`, `fd00:ec2::254`), CGNAT, link-local,
/// site-local, unspecified, and multicast addresses.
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

    // IPv4-compatible IPv6 (::/96, deprecated RFC 4291 §2.5.5.1): unwrap embedded IPv4.
    if (std.mem.allEqual(u8, b[0..12], 0)) {
        return isIpv4Blocked(.{ b[12], b[13], b[14], b[15] }, policy);
    }

    // IPv4-mapped IPv6 (::ffff:0:0/96): delegate to IPv4 rules.
    if (std.mem.allEqual(u8, b[0..10], 0) and b[10] == 0xFF and b[11] == 0xFF) {
        return isIpv4Blocked(.{ b[12], b[13], b[14], b[15] }, policy);
    }

    // SIIT IPv4-translated IPv6 (::ffff:0:0:0/96, RFC 2765): delegate to IPv4 rules.
    if (std.mem.allEqual(u8, b[0..8], 0) and b[8] == 0xFF and b[9] == 0xFF and b[10] == 0 and b[11] == 0) {
        return isIpv4Blocked(.{ b[12], b[13], b[14], b[15] }, policy);
    }

    // NAT64 well-known prefix (64:ff9b::/96, RFC 6052) and local-use prefix (64:ff9b:1::/48, RFC 8215).
    if (b[0] == 0x00 and b[1] == 0x64 and b[2] == 0xFF and b[3] == 0x9B) {
        if (std.mem.allEqual(u8, b[4..12], 0)) {
            return isIpv4Blocked(.{ b[12], b[13], b[14], b[15] }, policy);
        }
        // RFC 8215 local-use NAT64 prefix (64:ff9b:1::/48) can embed IPv4 across /48, /56, /64, /72, or /96
        // suffix layouts; block the entire local-use prefix unconditionally so metadata/loopback cannot hide in non-/96 offsets.
        if (b[4] == 0x00 and b[5] == 0x01) {
            return true;
        }
    }

    // 6to4 (2002::/16, RFC 3056): embedded IPv4 is in bytes 2..6.
    if (b[0] == 0x20 and b[1] == 0x02) {
        return isIpv4Blocked(.{ b[2], b[3], b[4], b[5] }, policy);
    }

    // Teredo (2001:0000::/32, RFC 4380): client IPv4 is in bytes 12..16 XOR 0xff, server IPv4 in bytes 4..8.
    if (b[0] == 0x20 and b[1] == 0x01 and b[2] == 0x00 and b[3] == 0x00) {
        const client_v4 = [4]u8{ b[12] ^ 0xFF, b[13] ^ 0xFF, b[14] ^ 0xFF, b[15] ^ 0xFF };
        const server_v4 = [4]u8{ b[4], b[5], b[6], b[7] };
        if (isIpv4Blocked(client_v4, policy) or isIpv4Blocked(server_v4, policy)) return true;
    }

    // IPv6 cloud metadata address (fd00:ec2::254) is ALWAYS blocked, even when allow_rfc1918 is true.
    const ec2_metadata_v6 = [16]u8{ 0xFD, 0x00, 0x0E, 0xC2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54 };
    if (std.mem.eql(u8, &b, &ec2_metadata_v6)) return true;

    // Unique Local Address (fc00::/7).
    if ((b[0] & 0xFE) == 0xFC) return !policy.allow_rfc1918;
    // Link-local (fe80::/10) and deprecated site-local (fec0::/10).
    if (b[0] == 0xFE and ((b[1] & 0xC0) == 0x80 or (b[1] & 0xC0) == 0xC0)) return true;
    // Multicast (ff00::/8).
    if (b[0] == 0xFF) return true;

    return false;
}

fn isIpv4LiteralStr(s: []const u8) bool {
    var it = std.mem.splitScalar(u8, s, '.');
    var count: usize = 0;
    while (it.next()) |part| : (count += 1) {
        if (count >= 4 or part.len == 0 or part.len > 3) return false;
        _ = std.fmt.parseInt(u8, part, 10) catch return false;
    }
    return count == 4;
}

fn isIpLiteralStr(host: []const u8) bool {
    const trimmed = if (host.len >= 2 and host[0] == '[' and host[host.len - 1] == ']')
        host[1 .. host.len - 1]
    else
        host;
    if (std.mem.indexOfScalar(u8, trimmed, ':') != null) return true;
    return isIpv4LiteralStr(trimmed);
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

/// Pluggable zero-heap byte transport vtable for deterministic in-process / `SimNet`
/// HTTP/1.1 client testing as well as live TCP and TLS 1.3 sockets.
pub const Transport = struct {
    ctx: *anyopaque,
    writeAllFn: *const fn (ctx: *anyopaque, data: []const u8) anyerror!void,
    readFn: *const fn (ctx: *anyopaque, buf: []u8) anyerror!usize,
    /// Watch for peer input as well as writable space when an upload stalls.
    /// The probe borrows the exchange for this call only. Keep the same pending
    /// write across probe calls and propagate probe errors.
    writeUploadFn: ?*const fn (ctx: *anyopaque, data: []const u8, probe: ResponseProbe) anyerror!void = null,
    /// During an upload, return available response bytes or null without waiting.
    readAvailableFn: ?*const fn (ctx: *anyopaque, buf: []u8) anyerror!?usize = null,
    /// Check cancellation and deadlines when delivering already-buffered bytes.
    checkActiveFn: ?*const fn (ctx: *anyopaque) anyerror!void = null,

    fn checkActive(self: Transport) !void {
        if (self.checkActiveFn) |check| try check(self.ctx);
    }
};

pub const Upload = @import("upload.zig").Upload;
pub const ResponseProbe = @import("upload.zig").ResponseProbe;
pub const CancelToken = core_io.CancelToken;

pub const ResponseSink = struct {
    ctx: *anyopaque,
    /// Inspect final status and headers before selecting the destination.
    /// Returning an error aborts the exchange without writing to the sink.
    /// Blocking callbacks and writers must handle caller cancellation.
    selectWriter: *const fn (*anyopaque, *const ResponseHead) anyerror!*std.Io.Writer,
};

pub const RequestOptions = struct {
    method: http_wire.Method = .GET,
    path: []const u8 = "/",
    host: []const u8 = "localhost",
    headers: []const http_wire.Header = &.{},
    body: []const u8 = "",
    /// When set, body must be empty. Keep the reader and its source storage
    /// disjoint from both wire_scratch and head_buf.
    upload: ?Upload = null,
    /// Complete exchanges stream the body to this sink and return streamed_bytes.
    /// Its writer storage must be disjoint from both exchange buffers.
    response_sink: ?ResponseSink = null,
    ssrf_policy: SsrfPolicy = .{},
    enforce_ssrf: bool = true,
    read_timeout_ms: u32 = 5_000,
    write_timeout_ms: u32 = 5_000,
    /// Overall wall-clock deadline in milliseconds across the entire HTTP/1.1 or TLS 1.3 exchange
    /// (`0` disables the overall wall-clock deadline and enforces only per-operation `read_timeout_ms` / `write_timeout_ms`
    /// plus `idle_timeout_ms` when set).
    total_timeout_ms: u32 = 30_000,
    /// Progress-based idle timeout in milliseconds across dial, TLS negotiation, request/upload writes,
    /// and response reads. Resets whenever bytes are transferred (`0` disables progress-based idle tracking).
    idle_timeout_ms: u32 = 0,
    /// Optional lock-free cooperative cancellation token checked alongside `std.Io.checkCancel()`.
    cancel_token: ?*const CancelToken = null,
    /// Optional cap on the number of `transport.readFn` calls allowed across a single response head or body phase
    /// (`0` disables the call-count cap and relies on `max_body_bytes` plus time deadlines; set `> 0` to bound
    /// deterministic in-memory transports that have no wall-clock advancement).
    max_read_calls: u32 = 0,
    max_body_bytes: u64 = 48 * 1024,
    keep_alive: bool = false,
};

pub const TlsRequestOptions = struct {
    request: RequestOptions = .{},
    server_name: [:0]const u8 = "localhost",
    verify_peer: bool = true,
    cacert_pem_path: ?[]const u8 = null,
    cert_pem_path: ?[]const u8 = null,
    key_pem_path: ?[]const u8 = null,
    harness: ?*const pki.x509.LoopbackMtlsHarness = null,
    present_harness_client_cert: bool = false,
    expected_spki_sha256: ?[32]u8 = null,
    revocations: ?*const tls.RevocationList = null,
};

pub const ClientResponse = struct {
    status: u16,
    parsed: ParsedResponse,
    body: []const u8,
    /// Present when a response_sink received the body. In that case body is empty.
    streamed_bytes: ?u64 = null,

    pub fn getHeader(self: *const ClientResponse, name: []const u8) ?[]const u8 {
        return self.parsed.getHeader(name);
    }
};

pub const ResponseHead = struct {
    status: u16,
    parsed: ParsedResponse,
    initial_body: []const u8,
    method: http_wire.Method = .GET,
    max_read_calls: u32 = 0,
    body_started: bool = false,

    pub fn getHeader(self: *const ResponseHead, name: []const u8) ?[]const u8 {
        return self.parsed.getHeader(name);
    }

    fn isBodyless(self: *const ResponseHead) bool {
        return self.method == .HEAD or self.status < 200 or self.status == 204 or self.status == 304;
    }

    fn checkInitialFraming(self: *const ResponseHead) !void {
        if (self.status == 101) return;
        if (self.isBodyless()) {
            if (self.initial_body.len != 0) return error.UnexpectedResponseBytes;
        } else if (self.parsed.content_length) |size| {
            if (self.initial_body.len > size) return error.UnexpectedResponseBytes;
        }
    }

    /// Copies this response body once, starting with the bytes borrowed from head_buf.
    /// Keep head_buf, scratch, and writer storage disjoint. Keep head_buf alive
    /// through the call. Use one outstanding request per transport. A bodyless
    /// response retains initial_body, including bytes after a 101 upgrade.
    /// Supply at least two scratch bytes for chunked bodies and
    /// one for other bodies. The caller flushes the writer. Close the transport
    /// on error, as the writer can already contain a prefix.
    pub fn writeBodyTo(self: *ResponseHead, transport: Transport, writer: *std.Io.Writer, scratch: []u8, limit: u64) !u64 {
        if (self.body_started) return error.BodyAlreadyRead;
        self.body_started = true;
        try transport.checkActive();
        try self.checkInitialFraming();
        if (self.isBodyless()) return 0;
        const length = self.parsed.content_length;
        if (length) |size| {
            if (size > limit) return error.PayloadTooLarge;
            if (size == 0) return 0;
        }

        var initial = self.initial_body;
        self.initial_body = &.{};
        const chunked = self.parsed.chunked;
        const raw = if (chunked) scratch[0 .. scratch.len / 2] else scratch;
        if (raw.len == 0) return error.BufferTooSmall;
        const decoded = scratch[raw.len..];
        var decoder = ChunkedDecoder{};
        var written: u64 = 0;
        var reads: u32 = 0;
        while (true) {
            // One extra byte distinguishes a close-delimited body at its limit from overflow.
            const capacity: usize = @intCast(if (length) |size|
                @min(raw.len, size - written)
            else if (!chunked)
                @min(raw.len, (limit - written) +| 1)
            else
                raw.len);
            const input = if (initial.len != 0) blk: {
                const prefix = initial[0..@min(capacity, initial.len)];
                initial = initial[prefix.len..];
                break :blk prefix;
            } else blk: {
                if (self.max_read_calls > 0 and reads >= self.max_read_calls) return error.ReadTimeout;
                reads +|= 1;
                const n = try transport.readFn(transport.ctx, raw[0..capacity]);
                break :blk raw[0..n];
            };
            if (input.len == 0) {
                if (chunked or length != null) return error.Incomplete;
                return written;
            }
            const payload = if (chunked) blk: {
                const fed = try decoder.feed(input, decoded);
                if (fed.done and (fed.consumed != input.len or initial.len != 0)) return error.UnexpectedResponseBytes;
                assert(fed.consumed == input.len);
                break :blk decoded[0..fed.written];
            } else input;
            if (payload.len > limit - written) return error.PayloadTooLarge;
            if (payload.len != 0) {
                try writer.writeAll(payload);
                try transport.checkActive();
            }
            written += payload.len;
            if ((chunked and decoder.isDone()) or length == written) return written;
        }
    }
};

fn buffersOverlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const start_a = @intFromPtr(a.ptr);
    const start_b = @intFromPtr(b.ptr);
    return if (start_a <= start_b) start_b - start_a < a.len else start_a - start_b < b.len;
}

/// Encodes and sends `opts` over `transport`, wipes `wire_scratch` with `secureZero`
/// immediately after write (and on any encoding error), skips 1xx interim response
/// heads (`100`..`199` except `101 Switching Protocols`), and returns the final
/// response head plus any initial body bytes already received. A streaming upload
/// can receive a rejection before sending its full body. Close a caller-owned
/// connection after an upload rejection. Streaming uploads and response sinks
/// require disjoint wire_scratch and head_buf storage.
fn monotonicNowNs() i96 {
    return std.Io.Clock.awake.now(std.Io.Threaded.global_single_threaded.io()).nanoseconds;
}

const GuardedTransport = struct {
    inner: Transport,
    cancel: ?*const CancelToken = null,
    idle_timeout_ms: u32 = 0,
    idle_deadline_ns: ?i96 = null,

    fn needsWrapping(inner: Transport, opts: RequestOptions) bool {
        if (inner.checkActiveFn != null) return false;
        return opts.cancel_token != null or opts.idle_timeout_ms > 0;
    }

    fn init(inner: Transport, opts: RequestOptions) GuardedTransport {
        const track_idle: u32 = if (inner.checkActiveFn == null) opts.idle_timeout_ms else 0;
        return .{
            .inner = inner,
            .cancel = opts.cancel_token,
            .idle_timeout_ms = track_idle,
            .idle_deadline_ns = if (track_idle > 0)
                monotonicNowNs() + (@as(i96, track_idle) * std.time.ns_per_ms)
            else
                null,
        };
    }

    fn noteProgress(self: *GuardedTransport) void {
        if (self.idle_timeout_ms > 0) {
            self.idle_deadline_ns = monotonicNowNs() + (@as(i96, self.idle_timeout_ms) * std.time.ns_per_ms);
        }
    }

    fn checkLocal(self: *const GuardedTransport) error{ Canceled, IdleTimeout }!void {
        if (self.cancel) |tok| try tok.check();
        if (self.idle_deadline_ns) |dl| {
            if (monotonicNowNs() >= dl) return error.IdleTimeout;
        }
    }

    fn transport(self: *GuardedTransport) Transport {
        return .{
            .ctx = self,
            .writeAllFn = writeAll,
            .writeUploadFn = if (self.inner.writeUploadFn != null) writeUpload else null,
            .readFn = read,
            .readAvailableFn = if (self.inner.readAvailableFn != null) readAvailable else null,
            .checkActiveFn = checkActive,
        };
    }

    fn checkActive(ctx_raw: *anyopaque) anyerror!void {
        const self: *GuardedTransport = @ptrCast(@alignCast(ctx_raw));
        try self.checkLocal();
        try self.inner.checkActive();
    }

    fn writeAll(ctx_raw: *anyopaque, data: []const u8) anyerror!void {
        const self: *GuardedTransport = @ptrCast(@alignCast(ctx_raw));
        try self.checkLocal();
        try self.inner.writeAllFn(self.inner.ctx, data);
        try self.checkLocal();
        if (data.len > 0) self.noteProgress();
    }

    fn writeUpload(ctx_raw: *anyopaque, data: []const u8, probe: ResponseProbe) anyerror!void {
        const self: *GuardedTransport = @ptrCast(@alignCast(ctx_raw));
        try self.checkLocal();
        try self.inner.writeUploadFn.?(self.inner.ctx, data, probe);
        try self.checkLocal();
        if (data.len > 0) self.noteProgress();
    }

    fn read(ctx_raw: *anyopaque, buf: []u8) anyerror!usize {
        const self: *GuardedTransport = @ptrCast(@alignCast(ctx_raw));
        try self.checkLocal();
        const n = try self.inner.readFn(self.inner.ctx, buf);
        try self.checkLocal();
        if (n > 0) self.noteProgress();
        return n;
    }

    fn readAvailable(ctx_raw: *anyopaque, buf: []u8) anyerror!?usize {
        const self: *GuardedTransport = @ptrCast(@alignCast(ctx_raw));
        try self.checkLocal();
        const res = try self.inner.readAvailableFn.?(self.inner.ctx, buf);
        try self.checkLocal();
        if (res) |n| {
            if (n > 0) self.noteProgress();
        }
        return res;
    }
};

fn readResponseHeadOnTransportInner(
    transport: Transport,
    opts: RequestOptions,
    wire_scratch: []u8,
    head_buf: []u8,
) !ResponseHead {
    if ((opts.upload != null or opts.response_sink != null) and buffersOverlap(wire_scratch, head_buf)) {
        return error.OverlappingBuffers;
    }
    if (opts.upload) |upload| {
        if (buffersOverlap(upload.reader.buffer, wire_scratch) or buffersOverlap(upload.reader.buffer, head_buf)) {
            return error.OverlappingBuffers;
        }
    }
    try transport.checkActive();
    var receiver: HeadReader = .{ .head_buf = head_buf };
    if (try sendRequest(transport, opts, wire_scratch, &receiver)) |early| return early;
    return (try receiver.readHead(transport, opts, false)).?;
}

pub fn readResponseHeadOnTransport(
    transport: Transport,
    opts: RequestOptions,
    wire_scratch: []u8,
    head_buf: []u8,
) !ResponseHead {
    if (GuardedTransport.needsWrapping(transport, opts)) {
        var guarded = GuardedTransport.init(transport, opts);
        return readResponseHeadOnTransportInner(guarded.transport(), opts, wire_scratch, head_buf);
    }
    return readResponseHeadOnTransportInner(transport, opts, wire_scratch, head_buf);
}

const HeadReader = struct {
    head_buf: []u8,
    total: usize = 0,
    interim_count: u32 = 0,
    interim_bytes_total: usize = 0,
    read_calls: u32 = 0,

    fn readHead(self: *HeadReader, transport: Transport, opts: RequestOptions, available_only: bool) !?ResponseHead {
        while (true) {
            while (self.total > 0) {
                const check_slice = self.head_buf[0..@min(self.total, http_wire.header_bytes_max)];
                const parsed = parseHttp1ResponseHead(check_slice) catch |err| switch (err) {
                    error.Incomplete => break,
                    else => return err,
                };
                // Skip 1xx interim responses (100 Continue, 102 Processing, 103 Early Hints),
                // except 101 Switching Protocols, bounded by count and cumulative header bytes.
                if (parsed.status >= 100 and parsed.status < 200 and parsed.status != 101) {
                    self.interim_count += 1;
                    self.interim_bytes_total += parsed.body_offset;
                    if (self.interim_count > 8 or self.interim_bytes_total > http_wire.header_bytes_max) {
                        return error.HeadersTooLarge;
                    }
                    const rem = self.total - parsed.body_offset;
                    if (rem > 0) {
                        std.mem.copyForwards(u8, self.head_buf[0..rem], self.head_buf[parsed.body_offset..self.total]);
                    }
                    self.total = rem;
                    continue;
                }
                return .{
                    .status = parsed.status,
                    .parsed = parsed,
                    .initial_body = self.head_buf[parsed.body_offset..self.total],
                    .method = opts.method,
                    .max_read_calls = opts.max_read_calls,
                };
            }

            if (self.total >= self.head_buf.len or self.total >= http_wire.header_bytes_max) return error.HeadersTooLarge;
            if (opts.max_read_calls > 0 and self.read_calls >= opts.max_read_calls) return error.ReadTimeout;
            const dest = self.head_buf[self.total..];
            const n = if (available_only)
                (try transport.readAvailableFn.?(transport.ctx, dest)) orelse return null
            else
                try transport.readFn(transport.ctx, dest);
            self.read_calls += 1;
            if (n == 0) return error.Incomplete;
            self.total += n;
        }
    }
};

const UploadResponse = struct {
    receiver: *HeadReader,
    transport: Transport,
    opts: *const RequestOptions,
    early: ?ResponseHead = null,

    fn readAvailable(self: *UploadResponse) !?ResponseHead {
        if (self.transport.readAvailableFn == null) return null;
        const head = (try self.receiver.readHead(self.transport, self.opts.*, true)) orelse return null;
        if (head.status < 300) return error.IncompleteUpload;
        return head;
    }

    fn check(ctx: *anyopaque) anyerror!void {
        const self: *UploadResponse = @ptrCast(@alignCast(ctx));
        self.early = try self.readAvailable();
        if (self.early != null) return error.EarlyResponse;
    }
};

fn sendRequest(transport: Transport, opts: RequestOptions, wire_scratch: []u8, receiver: *HeadReader) !?ResponseHead {
    defer std.crypto.secureZero(u8, wire_scratch);
    const req = OutboundRequest{
        .method = opts.method,
        .path = opts.path,
        .host = opts.host,
        .headers = opts.headers,
        .body = opts.body,
        .keep_alive = opts.keep_alive,
    };
    if (opts.upload) |upload| {
        if (opts.body.len != 0) return error.ConflictingRequestBody;
        const head = try http_wire.encodeHttp1RequestHead(req, upload.length, wire_scratch);
        try transport.writeAllFn(transport.ctx, head);
        std.crypto.secureZero(u8, wire_scratch[0..head.len]);
        var response: UploadResponse = .{ .receiver = receiver, .transport = transport, .opts = &opts };
        const probe: ResponseProbe = .{ .ctx = &response, .checkFn = UploadResponse.check };
        const upload_writer = if (transport.readAvailableFn != null) transport.writeUploadFn else null;
        var remaining = upload.length;
        while (remaining != 0) {
            try transport.checkActive();
            if (try response.readAvailable()) |early| return early;
            const n: usize = @intCast(@min(remaining, wire_scratch.len));
            const block = wire_scratch[0..n];
            try upload.reader.readSliceAll(block);
            const sent = if (upload_writer) |writeUpload|
                writeUpload(transport.ctx, block, probe)
            else
                transport.writeAllFn(transport.ctx, block);
            sent catch |write_err| {
                if (response.early) |early| return early;
                if (write_err == error.Canceled or write_err == error.IncompleteUpload) return write_err;
                if (response.readAvailable() catch |read_err| {
                    if (read_err == error.Canceled) return read_err;
                    return write_err;
                }) |early| return early;
                return write_err;
            };
            remaining -= n;
        }
    } else {
        const wire = try encodeHttp1Request(req, wire_scratch);
        try transport.writeAllFn(transport.ctx, wire);
    }
    return null;
}

/// Executes a complete bounded HTTP/1.1 request/response exchange over `transport`
/// with automatic `secureZero` wiping of outbound request headers, `Content-Length`
/// framing, and `Transfer-Encoding: chunked` decoding via `ChunkedDecoder`.
pub fn executeOnTransport(
    transport: Transport,
    opts: RequestOptions,
    wire_scratch: []u8,
    resp_buf: []u8,
) !ClientResponse {
    if (GuardedTransport.needsWrapping(transport, opts)) {
        var guarded = GuardedTransport.init(transport, opts);
        return executeOnTransportInner(guarded.transport(), opts, wire_scratch, resp_buf);
    }
    return executeOnTransportInner(transport, opts, wire_scratch, resp_buf);
}

fn executeOnTransportInner(
    transport: Transport,
    opts: RequestOptions,
    wire_scratch: []u8,
    resp_buf: []u8,
) !ClientResponse {
    var head = try readResponseHeadOnTransportInner(transport, opts, wire_scratch, resp_buf);
    try head.checkInitialFraming();
    if (opts.response_sink) |sink| {
        const writer = try sink.selectWriter(sink.ctx, &head);
        defer std.crypto.secureZero(u8, wire_scratch);
        const count = try head.writeBodyTo(transport, writer, wire_scratch, opts.max_body_bytes);
        return .{ .status = head.status, .parsed = head.parsed, .body = "", .streamed_bytes = count };
    }
    const body_offset: usize = head.parsed.body_offset;
    var total = body_offset + head.initial_body.len;
    if (head.isBodyless()) {
        return .{ .status = head.status, .parsed = head.parsed, .body = resp_buf[body_offset..body_offset] };
    }
    if (head.parsed.chunked) {
        const body_buf = resp_buf[body_offset..];
        var writer: std.Io.Writer = .fixed(body_buf);
        var scratch: [2 * 4096]u8 = undefined;
        _ = try head.writeBodyTo(transport, &writer, &scratch, @min(body_buf.len, opts.max_body_bytes));
        return .{ .status = head.status, .parsed = head.parsed, .body = writer.buffered() };
    }

    if (head.parsed.content_length) |cl| {
        if (cl > opts.max_body_bytes or cl > resp_buf.len - body_offset) {
            return error.PayloadTooLarge;
        }
        const target_total = body_offset + @as(usize, @intCast(cl));
        var cl_reads: u32 = 0;
        while (total < target_total) {
            if (opts.max_read_calls > 0 and cl_reads >= opts.max_read_calls) return error.ReadTimeout;
            cl_reads +|= 1;
            const n = try transport.readFn(transport.ctx, resp_buf[total..target_total]);
            if (n == 0) return error.Incomplete;
            total += n;
        }
        return .{
            .status = head.status,
            .parsed = head.parsed,
            .body = resp_buf[body_offset..target_total],
        };
    }

    // Read until EOF when neither Content-Length nor chunked is present.
    if (total - body_offset > opts.max_body_bytes) return error.PayloadTooLarge;
    var eof_reads: u32 = 0;
    while (true) {
        if (opts.max_read_calls > 0 and eof_reads >= opts.max_read_calls) return error.ReadTimeout;
        eof_reads +|= 1;
        const body_len = total - body_offset;
        if (body_len >= opts.max_body_bytes or total >= resp_buf.len) {
            var probe: [1]u8 = undefined;
            const n = try transport.readFn(transport.ctx, &probe);
            if (n == 0) break;
            return error.PayloadTooLarge;
        }
        const max_rem: usize = @intCast(@min(resp_buf.len - total, opts.max_body_bytes - body_len));
        const n = try transport.readFn(transport.ctx, resp_buf[total .. total + max_rem]);
        if (n == 0) break;
        total += n;
    }
    return .{
        .status = head.status,
        .parsed = head.parsed,
        .body = resp_buf[body_offset..total],
    };
}

fn computeDeadlineFromTimeoutMs(io: std.Io, timeout_ms: u32) ?i96 {
    if (timeout_ms == 0) return null;
    const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
    return now_ns + (@as(i96, timeout_ms) * std.time.ns_per_ms);
}

fn combineDeadlines(a: ?i96, b: ?i96) ?i96 {
    if (a) |da| {
        if (b) |db| return @min(da, db);
        return da;
    }
    return b;
}

fn checkDeadline(io: std.Io, deadline: ?i96) error{ReadTimeout}!void {
    if (deadline) |dl| {
        if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.ReadTimeout;
    }
}

fn computeWaitBudgetMs(io: std.Io, step_deadline_ns: ?i96) error{ReadTimeout}!i32 {
    if (step_deadline_ns) |dl| {
        const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
        if (now_ns >= dl) return error.ReadTimeout;
        const max_wait_ns: i96 = @as(i96, std.math.maxInt(i32)) * std.time.ns_per_ms;
        const rem_ns = @min(dl - now_ns, max_wait_ns);
        const rem_ms_i96 = @max(@as(i96, 1), @divTrunc(rem_ns + (std.time.ns_per_ms - 1), std.time.ns_per_ms));
        return @intCast(@min(@as(i96, std.math.maxInt(i32)), rem_ms_i96));
    }
    return 60_000;
}

const TransferBudget = struct {
    io: std.Io,
    cancel: ?*const CancelToken = null,
    total_deadline_ns: ?i96 = null,
    idle_timeout_ms: u32 = 0,
    idle_deadline_ns: ?i96 = null,
    per_read_ms: u32 = 0,
    per_write_ms: u32 = 0,

    fn init(io: std.Io, opts: RequestOptions) TransferBudget {
        return .{
            .io = io,
            .cancel = opts.cancel_token,
            .total_deadline_ns = computeDeadlineFromTimeoutMs(io, opts.total_timeout_ms),
            .idle_timeout_ms = opts.idle_timeout_ms,
            .idle_deadline_ns = computeDeadlineFromTimeoutMs(io, opts.idle_timeout_ms),
            .per_read_ms = opts.read_timeout_ms,
            .per_write_ms = opts.write_timeout_ms,
        };
    }

    fn noteProgress(self: *TransferBudget) void {
        if (self.idle_timeout_ms > 0) {
            self.idle_deadline_ns = computeDeadlineFromTimeoutMs(self.io, self.idle_timeout_ms);
        }
    }

    fn checkActive(self: *const TransferBudget) error{ Canceled, ReadTimeout, IdleTimeout }!void {
        try core_io.poller.checkCanceled(self.io, self.cancel);
        const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (self.total_deadline_ns) |dl| {
            if (now_ns >= dl) return error.ReadTimeout;
        }
        if (self.idle_deadline_ns) |dl| {
            if (now_ns >= dl) return error.IdleTimeout;
        }
    }

    fn combinedBaseDeadline(self: *const TransferBudget) ?i96 {
        return combineDeadlines(self.total_deadline_ns, self.idle_deadline_ns);
    }

    fn effectiveReadDeadline(self: *const TransferBudget) ?i96 {
        return combineDeadlines(self.combinedBaseDeadline(), computeDeadlineFromTimeoutMs(self.io, self.per_read_ms));
    }

    fn effectiveWriteDeadline(self: *const TransferBudget) ?i96 {
        return combineDeadlines(self.combinedBaseDeadline(), computeDeadlineFromTimeoutMs(self.io, self.per_write_ms));
    }

    fn effectiveStepDeadline(self: *const TransferBudget, per_op_ms: u32) ?i96 {
        return combineDeadlines(self.combinedBaseDeadline(), computeDeadlineFromTimeoutMs(self.io, per_op_ms));
    }

    fn classifyTimeoutError(self: *const TransferBudget, is_write: bool, err: anyerror) anyerror {
        if (err != error.ReadTimeout) return err;
        const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (self.total_deadline_ns) |dl| {
            if (now_ns >= dl) return error.ReadTimeout;
        }
        if (self.idle_deadline_ns) |dl| {
            if (now_ns >= dl) return error.IdleTimeout;
        }
        return if (is_write) error.WriteTimeout else error.ReadTimeout;
    }

    fn classifyConnectError(self: *const TransferBudget, err: anyerror) anyerror {
        if (err != error.ConnectionTimedOut and err != error.Timeout) return err;
        const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (self.total_deadline_ns) |dl| {
            if (now_ns >= dl) return error.ReadTimeout;
        }
        if (self.idle_deadline_ns) |dl| {
            if (now_ns >= dl) return error.IdleTimeout;
        }
        return err;
    }
};

/// Budget-backed TCP `Transport` enforcing `total_timeout_ms`, `idle_timeout_ms`,
/// per-operation read/write timeouts, and `cancel_token` across both head and
/// streaming body reads.
pub const TcpTransport = TcpTransportCtx;

const TcpTransportCtx = struct {
    io: std.Io,
    stream: *core_io.os_driver.TcpStream,
    per_read_ms: u32 = 0,
    per_write_ms: u32 = 0,
    deadline_ns: ?i96 = null,
    idle_timeout_ms: u32 = 0,
    idle_deadline_ns: ?i96 = null,
    cancel: ?*const CancelToken = null,

    pub fn init(io: std.Io, stream: *core_io.os_driver.TcpStream, opts: RequestOptions) TcpTransportCtx {
        return fromBudget(stream, TransferBudget.init(io, opts));
    }

    fn fromBudget(stream: *core_io.os_driver.TcpStream, budget: TransferBudget) TcpTransportCtx {
        return .{
            .io = budget.io,
            .stream = stream,
            .per_read_ms = budget.per_read_ms,
            .per_write_ms = budget.per_write_ms,
            .deadline_ns = budget.total_deadline_ns,
            .idle_timeout_ms = budget.idle_timeout_ms,
            .idle_deadline_ns = budget.idle_deadline_ns,
            .cancel = budget.cancel,
        };
    }

    fn budgetView(self: *const TcpTransportCtx) TransferBudget {
        return .{
            .io = self.io,
            .cancel = self.cancel,
            .total_deadline_ns = self.deadline_ns,
            .idle_timeout_ms = self.idle_timeout_ms,
            .idle_deadline_ns = self.idle_deadline_ns,
            .per_read_ms = self.per_read_ms,
            .per_write_ms = self.per_write_ms,
        };
    }

    fn noteProgress(self: *TcpTransportCtx) void {
        if (self.idle_timeout_ms > 0) {
            self.idle_deadline_ns = computeDeadlineFromTimeoutMs(self.io, self.idle_timeout_ms);
        }
    }

    fn currentIdleDeadline(ctx_raw: *const anyopaque) ?i96 {
        const self: *const TcpTransportCtx = @ptrCast(@alignCast(ctx_raw));
        return self.idle_deadline_ns;
    }

    pub fn transport(self: *TcpTransportCtx) Transport {
        return .{
            .ctx = self,
            .writeAllFn = writeAll,
            .writeUploadFn = writeUpload,
            .readFn = read,
            .readAvailableFn = readAvailable,
            .checkActiveFn = checkActive,
        };
    }

    fn checkActive(ctx_raw: *anyopaque) anyerror!void {
        const self: *@This() = @ptrCast(@alignCast(ctx_raw));
        try self.budgetView().checkActive();
    }

    fn writeAll(ctx_raw: *anyopaque, data: []const u8) anyerror!void {
        const self: *TcpTransportCtx = @ptrCast(@alignCast(ctx_raw));
        return self.writeBytes(data, null);
    }

    fn writeUpload(ctx_raw: *anyopaque, data: []const u8, probe: ResponseProbe) anyerror!void {
        const self: *@This() = @ptrCast(@alignCast(ctx_raw));
        return self.writeBytes(data, probe);
    }

    fn writeBytes(self: *@This(), data: []const u8, probe: ?ResponseProbe) !void {
        // Darwin can block in sendto despite MSG_DONTWAIT on a blocking descriptor.
        const needs_nonblock = comptime builtin.os.tag != .windows and builtin.os.tag != .linux;
        const was_nonblocking = if (needs_nonblock) blk: {
            const nb = self.stream.isNonBlockingPosix() orelse return error.WriteFailed;
            if (!nb and !self.stream.setNonBlocking()) return error.WriteFailed;
            break :blk nb;
        } else false;
        defer if (needs_nonblock and !was_nonblocking) {
            _ = self.stream.setBlocking();
        };

        var remaining = data;
        while (remaining.len != 0) {
            try self.budgetView().checkActive();
            const per_write_dl = computeDeadlineFromTimeoutMs(self.io, self.per_write_ms);
            const fixed_write_dl = combineDeadlines(self.deadline_ns, per_write_dl);
            if (remaining.len != data.len) if (probe) |p| try p.check();
            const n = if (comptime builtin.os.tag == .windows) blk: {
                const socket = self.stream.handle();
                const result = if (probe) |p|
                    windows_socket.writeWatchingWithCancel(
                        self.io,
                        socket,
                        remaining,
                        fixed_write_dl,
                        .{ .ctx = self, .getFn = currentIdleDeadline },
                        p,
                        self.cancel,
                    )
                else
                    windows_socket.writeWithCancel(
                        self.io,
                        socket,
                        remaining,
                        combineDeadlines(fixed_write_dl, self.idle_deadline_ns),
                        self.cancel,
                    );
                break :blk result catch |err| return self.budgetView().classifyTimeoutError(true, err);
            } else blk: {
                while (true) {
                    const cur_b = self.budgetView();
                    try core_io.poller.checkCanceled(self.io, self.cancel);
                    const step = combineDeadlines(fixed_write_dl, cur_b.idle_deadline_ns);
                    checkDeadline(self.io, step) catch |err| return cur_b.classifyTimeoutError(true, err);
                    switch (self.stream.sendNonBlocking(remaining)) {
                        .bytes => |n| break :blk n,
                        .would_block => {
                            self.stream.waitReady(self.io, probe != null, true, step, self.cancel) catch |err| return cur_b.classifyTimeoutError(true, err);
                            if (probe) |p| try p.check();
                        },
                        .err => return error.WriteFailed,
                    }
                }
            };
            if (n == 0) return error.WriteFailed;
            self.noteProgress();
            remaining = remaining[n..];
        }
        try self.budgetView().checkActive();
    }

    fn readAvailable(ctx_raw: *anyopaque, buf: []u8) anyerror!?usize {
        const self: *TcpTransportCtx = @ptrCast(@alignCast(ctx_raw));
        const b = self.budgetView();
        try b.checkActive();
        if (comptime builtin.os.tag == .windows) {
            const res = windows_socket.readAvailableWithCancel(self.io, self.stream.handle(), buf, b.combinedBaseDeadline(), self.cancel) catch |err| {
                return b.classifyTimeoutError(false, err);
            };
            if (res) |n| {
                if (n > 0) self.noteProgress();
            }
            return res;
        }
        if (!self.stream.hasPendingInput()) return null;
        const n = try self.stream.read(self.io, buf);
        if (n > 0) self.noteProgress();
        return n;
    }

    fn read(ctx_raw: *anyopaque, buf: []u8) anyerror!usize {
        const self: *TcpTransportCtx = @ptrCast(@alignCast(ctx_raw));
        const b = self.budgetView();
        try b.checkActive();
        const eff_dl = b.effectiveReadDeadline();
        if (comptime builtin.os.tag == .windows) {
            const n = windows_socket.readWithCancel(self.io, self.stream.handle(), buf, eff_dl, self.cancel) catch |err| {
                return b.classifyTimeoutError(false, err);
            };
            if (n > 0) self.noteProgress();
            return n;
        }
        self.stream.waitReady(self.io, true, false, eff_dl, self.cancel) catch |err| {
            return b.classifyTimeoutError(false, err);
        };
        const n = self.stream.read(self.io, buf) catch |err| {
            const any_err: anyerror = err;
            if (any_err == error.WouldBlock or any_err == error.ConnectionTimedOut) {
                return b.classifyTimeoutError(false, error.ReadTimeout);
            }
            if (eff_dl) |dl| {
                if (std.Io.Clock.awake.now(self.io).nanoseconds >= dl) {
                    return b.classifyTimeoutError(false, error.ReadTimeout);
                }
            }
            return err;
        };
        if (n > 0) self.noteProgress();
        if (self.deadline_ns) |dl| {
            if (std.Io.Clock.awake.now(self.io).nanoseconds > dl) return error.ReadTimeout;
        }
        return n;
    }
};

/// Sends an HTTP/1.1 request over an already-connected `TcpStream`, wiping `wire_scratch`
/// and returning the parsed `ResponseHead` while leaving `stream` open for streaming reads
/// without mutating the caller's socket receive timeout configuration.
///
/// Note: `readResponseHead` enforces `opts.total_timeout_ms`, `opts.idle_timeout_ms`, and
/// `opts.cancel_token` only for the request send and response head read. Callers that also
/// stream the response body via `ResponseHead.writeBodyTo` with shared idle/total/cancel
/// budgets should initialize a `TcpTransport` (`TcpTransport.init(io, stream, opts)`) and
/// pass `tcp.transport()` to both `readResponseHeadOnTransport` and `head.writeBodyTo`.
pub fn readResponseHead(
    io: std.Io,
    stream: *core_io.os_driver.TcpStream,
    opts: RequestOptions,
    wire_scratch: []u8,
    head_buf: []u8,
) !ResponseHead {
    const budget = TransferBudget.init(io, opts);
    try budget.checkActive();
    var tctx = TcpTransportCtx.fromBudget(stream, budget);
    return readResponseHeadOnTransport(tctx.transport(), opts, wire_scratch, head_buf);
}

/// Connects to `addr` (enforcing `opts.ssrf_policy`), applies read/write/idle timeouts
/// and cooperative cancellation, wipes outbound credential headers after write, and
/// returns the decoded `ClientResponse`.
pub fn requestHttp1(
    io: std.Io,
    addr: core_io.Address,
    opts: RequestOptions,
    wire_scratch: []u8,
    resp_buf: []u8,
) !ClientResponse {
    if (opts.enforce_ssrf and isSsrfBlockedWithPolicy(.{ .v4 = addr.ip_v4 }, opts.ssrf_policy)) {
        return error.SsrfBlocked;
    }
    var budget = TransferBudget.init(io, opts);
    try budget.checkActive();

    const dial_deadline = budget.combinedBaseDeadline();
    var stream = core_io.os_driver.TcpStream.connectBounded(io, addr, dial_deadline, budget.cancel) catch |err| {
        return budget.classifyConnectError(err);
    };
    defer stream.close(io);
    budget.noteProgress();
    stream.setTimeouts(opts.read_timeout_ms, opts.write_timeout_ms);

    var tctx = TcpTransportCtx.fromBudget(&stream, budget);
    const response = try executeOnTransport(tctx.transport(), opts, wire_scratch, resp_buf);
    try tctx.budgetView().checkActive();
    return response;
}

const TlsTransportCtx = if (build_options.enable_tls) struct {
    io: std.Io,
    stream: *const core_io.os_driver.TcpStream,
    ssl: *c.SSL,
    net_bio: *c.BIO,
    peer_eof: bool = false,
    rx_err: bool = false,
    tx_stash: [4096]u8 = undefined,
    tx_stash_off: usize = 0,
    tx_stash_len: usize = 0,
    per_read_ms: u32 = 0,
    per_write_ms: u32 = 0,
    deadline_ns: ?i96 = null,
    idle_timeout_ms: u32 = 0,
    idle_deadline_ns: ?i96 = null,
    cancel: ?*const CancelToken = null,

    const bio_buf_bytes: usize = 32 * 1024;

    fn fromBudget(stream: *const core_io.os_driver.TcpStream, ssl: *c.SSL, net_bio: *c.BIO, budget: TransferBudget) @This() {
        return .{
            .io = budget.io,
            .stream = stream,
            .ssl = ssl,
            .net_bio = net_bio,
            .per_read_ms = budget.per_read_ms,
            .per_write_ms = budget.per_write_ms,
            .deadline_ns = budget.total_deadline_ns,
            .idle_timeout_ms = budget.idle_timeout_ms,
            .idle_deadline_ns = budget.idle_deadline_ns,
            .cancel = budget.cancel,
        };
    }

    fn budgetView(self: *const @This()) TransferBudget {
        return .{
            .io = self.io,
            .cancel = self.cancel,
            .total_deadline_ns = self.deadline_ns,
            .idle_timeout_ms = self.idle_timeout_ms,
            .idle_deadline_ns = self.idle_deadline_ns,
            .per_read_ms = self.per_read_ms,
            .per_write_ms = self.per_write_ms,
        };
    }

    fn noteProgress(self: *@This()) void {
        if (self.idle_timeout_ms > 0) {
            self.idle_deadline_ns = computeDeadlineFromTimeoutMs(self.io, self.idle_timeout_ms);
        }
    }

    fn checkActive(ctx_raw: *anyopaque) anyerror!void {
        const self: *@This() = @ptrCast(@alignCast(ctx_raw));
        try self.budgetView().checkActive();
    }

    fn writeAll(ctx_raw: *anyopaque, data: []const u8) anyerror!void {
        const self: *@This() = @ptrCast(@alignCast(ctx_raw));
        return self.writeBytes(data, null);
    }

    fn writeUpload(ctx_raw: *anyopaque, data: []const u8, probe: ResponseProbe) anyerror!void {
        const self: *@This() = @ptrCast(@alignCast(ctx_raw));
        return self.writeBytes(data, probe);
    }

    /// Pulls any immediately available ciphertext bytes from `self.stream` into `self.net_bio`.
    fn pullAvailableCiphertext(self: *@This()) !bool {
        var moved = false;
        var raw_buf: [16 * 1024]u8 = undefined;
        while (!self.peer_eof and !self.rx_err) {
            const space = c.BIO_ctrl_get_write_guarantee(self.net_bio);
            if (space == 0) break;
            const cap = @min(raw_buf.len, space);
            switch (self.stream.recvNonBlocking(raw_buf[0..cap])) {
                .bytes => |n| {
                    if (n == 0) break;
                    const w = c.BIO_write(self.net_bio, &raw_buf, @intCast(n));
                    if (w <= 0 or @as(usize, @intCast(w)) != n) return error.TlsIoFailed;
                    self.noteProgress();
                    moved = true;
                },
                .would_block => break,
                .eof => {
                    self.peer_eof = true;
                    _ = c.BIO_shutdown_wr(self.net_bio);
                    break;
                },
                .err => {
                    // Defer surfacing socket read errors (such as ECONNRESET after an early
                    // error response) until any ciphertext already pulled into net_bio is drained.
                    self.rx_err = true;
                    _ = c.BIO_shutdown_wr(self.net_bio);
                    break;
                },
            }
        }
        return moved;
    }

    /// Non-blocking drain of pending outbound ciphertext using `self.tx_stash` so
    /// partial writes on `.would_block` are preserved in order for subsequent flushes.
    fn tryFlushNetBioNonBlocking(self: *@This()) void {
        while (true) {
            if (self.tx_stash_off >= self.tx_stash_len) {
                self.tx_stash_off = 0;
                self.tx_stash_len = 0;
                if (c.BIO_ctrl_pending(self.net_bio) == 0) break;
                const n = c.BIO_read(self.net_bio, &self.tx_stash, self.tx_stash.len);
                if (n <= 0) break;
                self.tx_stash_len = @intCast(n);
            }
            switch (self.stream.sendNonBlocking(self.tx_stash[self.tx_stash_off..self.tx_stash_len])) {
                .bytes => |sent| {
                    self.tx_stash_off += sent;
                    self.noteProgress();
                },
                .would_block, .err => break,
            }
        }
    }

    /// Flushes all pending outbound ciphertext from `self.tx_stash` and `self.net_bio` onto `self.stream`.
    fn flushNetBio(self: *@This(), fixed_dl: ?i96, is_write_op: bool, probe: ?ResponseProbe) !void {
        while (true) {
            if (self.tx_stash_off >= self.tx_stash_len) {
                self.tx_stash_off = 0;
                self.tx_stash_len = 0;
                if (c.BIO_ctrl_pending(self.net_bio) == 0) break;
                const n = c.BIO_read(self.net_bio, &self.tx_stash, self.tx_stash.len);
                if (n <= 0) break;
                self.tx_stash_len = @intCast(n);
            }
            while (self.tx_stash_off < self.tx_stash_len) {
                const b = self.budgetView();
                try core_io.poller.checkCanceled(self.io, self.cancel);
                const step_dl = combineDeadlines(fixed_dl, b.idle_deadline_ns);
                checkDeadline(self.io, step_dl) catch |err| return b.classifyTimeoutError(is_write_op, err);
                switch (self.stream.sendNonBlocking(self.tx_stash[self.tx_stash_off..self.tx_stash_len])) {
                    .bytes => |sent| {
                        self.tx_stash_off += sent;
                        self.noteProgress();
                    },
                    .would_block => {
                        self.stream.waitReady(self.io, probe != null, true, step_dl, self.cancel) catch |err| switch (err) {
                            error.ReadTimeout => return b.classifyTimeoutError(is_write_op, error.ReadTimeout),
                            error.Canceled => return err,
                            error.SocketPollFailed => return error.TlsIoFailed,
                        };
                        if (probe) |p| try p.check();
                    },
                    .err => return error.TlsIoFailed,
                }
            }
        }
    }

    fn connectHandshake(self: *@This()) !void {
        if (!self.stream.setNonBlocking()) return error.TlsHandshakeFailed;
        while (true) {
            try self.budgetView().checkActive();
            const rc = c.SSL_connect(self.ssl);
            const fixed_write_dl = combineDeadlines(self.deadline_ns, computeDeadlineFromTimeoutMs(self.io, self.per_write_ms));
            self.flushNetBio(fixed_write_dl, true, null) catch |err| switch (err) {
                error.TlsIoFailed => return error.TlsHandshakeFailed,
                else => |e| return e,
            };
            if (rc == 1) {
                self.noteProgress();
                return;
            }
            const ssl_err = c.SSL_get_error(self.ssl, rc);
            if (ssl_err == c.SSL_ERROR_WANT_WRITE) continue;
            if (ssl_err == c.SSL_ERROR_WANT_READ) {
                const pulled = self.pullAvailableCiphertext() catch return error.TlsHandshakeFailed;
                if (pulled) continue;
                if (self.peer_eof or self.rx_err) return error.TlsHandshakeFailed;

                const cur_b = self.budgetView();
                const step_dl = cur_b.effectiveReadDeadline();
                self.stream.waitReady(self.io, true, false, step_dl, self.cancel) catch |err| switch (err) {
                    error.ReadTimeout => return cur_b.classifyTimeoutError(false, error.ReadTimeout),
                    error.Canceled => return err,
                    error.SocketPollFailed => return error.TlsHandshakeFailed,
                };
                _ = self.pullAvailableCiphertext() catch return error.TlsHandshakeFailed;
                continue;
            }
            return error.TlsHandshakeFailed;
        }
    }

    fn shutdownBestEffort(self: *@This()) void {
        _ = c.SSL_shutdown(self.ssl);
        self.tryFlushNetBioNonBlocking();
    }

    fn writeBytes(self: *@This(), data: []const u8, probe: ?ResponseProbe) !void {
        if (!self.stream.setNonBlocking()) return error.TlsWriteFailed;
        var written: usize = 0;
        while (written < data.len) {
            if (written != 0) if (probe) |p| try p.check();
            // Cap each SSL_write to one TLS record (~16 KiB) so idle progress is
            // observed promptly on slow links without stalling on a multi-record buffer.
            const rem = @min(data.len - written, @as(usize, 16 * 1024));
            const per_write_dl = computeDeadlineFromTimeoutMs(self.io, self.per_write_ms);
            const fixed_write_dl = combineDeadlines(self.deadline_ns, per_write_dl);
            while (true) {
                const b = self.budgetView();
                try core_io.poller.checkCanceled(self.io, self.cancel);
                const step_dl = combineDeadlines(fixed_write_dl, b.idle_deadline_ns);
                checkDeadline(self.io, step_dl) catch |err| return b.classifyTimeoutError(true, err);
                const n = c.SSL_write(self.ssl, data.ptr + written, @intCast(rem));
                self.flushNetBio(fixed_write_dl, true, probe) catch |err| switch (err) {
                    error.TlsIoFailed => return error.TlsWriteFailed,
                    else => |e| return e,
                };
                if (n > 0) {
                    written += @intCast(n);
                    self.noteProgress();
                    break;
                }
                const cur_b = self.budgetView();
                const cur_step_dl = combineDeadlines(fixed_write_dl, cur_b.idle_deadline_ns);
                const ssl_err = c.SSL_get_error(self.ssl, n);
                if (ssl_err == c.SSL_ERROR_WANT_WRITE) {
                    if (probe) |p| try p.check();
                    continue;
                }
                if (ssl_err == c.SSL_ERROR_WANT_READ) {
                    const pulled = self.pullAvailableCiphertext() catch return error.TlsWriteFailed;
                    if (pulled) {
                        if (probe) |p| try p.check();
                        continue;
                    }
                    if (self.peer_eof or self.rx_err) return error.TlsWriteFailed;
                    self.stream.waitReady(
                        self.io,
                        true,
                        false,
                        cur_step_dl,
                        self.cancel,
                    ) catch |err| return cur_b.classifyTimeoutError(true, err);
                    _ = self.pullAvailableCiphertext() catch return error.TlsWriteFailed;
                    if (probe) |p| try p.check();
                    continue;
                }
                return error.TlsWriteFailed;
            }
        }
        try self.budgetView().checkActive();
    }

    fn readAvailable(ctx_raw: *anyopaque, buf: []u8) anyerror!?usize {
        const self: *@This() = @ptrCast(@alignCast(ctx_raw));
        try self.budgetView().checkActive();
        if (!self.stream.setNonBlocking()) return error.TlsReadFailed;
        _ = self.pullAvailableCiphertext() catch return error.TlsReadFailed;
        const rbio = c.SSL_get_rbio(self.ssl);
        const rbio_pending = if (rbio != null) c.BIO_ctrl_pending(rbio) else 0;
        if (c.SSL_has_pending(self.ssl) == 0 and rbio_pending == 0 and !self.peer_eof and !self.rx_err) {
            return null;
        }
        const n = c.SSL_read(self.ssl, buf.ptr, @intCast(@min(buf.len, std.math.maxInt(c_int))));
        // Non-blocking drain of any alert or post-handshake control record queued by SSL_read,
        // retaining any unsent suffix in `self.tx_stash` for subsequent flushes.
        self.tryFlushNetBioNonBlocking();
        if (n > 0) {
            self.noteProgress();
            return @intCast(n);
        }
        const ssl_err = c.SSL_get_error(self.ssl, n);
        return switch (ssl_err) {
            c.SSL_ERROR_ZERO_RETURN => 0,
            c.SSL_ERROR_WANT_READ => if (self.peer_eof or self.rx_err) error.TlsReadFailed else null,
            c.SSL_ERROR_WANT_WRITE => null,
            else => error.TlsReadFailed,
        };
    }

    fn read(ctx_raw: *anyopaque, buf: []u8) anyerror!usize {
        const self: *@This() = @ptrCast(@alignCast(ctx_raw));
        if (!self.stream.setNonBlocking()) return error.TlsReadFailed;
        const per_read_dl = computeDeadlineFromTimeoutMs(self.io, self.per_read_ms);
        const fixed_read_dl = combineDeadlines(self.deadline_ns, per_read_dl);

        while (true) {
            const b = self.budgetView();
            const eff_dl = combineDeadlines(fixed_read_dl, b.idle_deadline_ns);
            try core_io.poller.checkCanceled(self.io, self.cancel);
            if (eff_dl) |dl| {
                if (std.Io.Clock.awake.now(self.io).nanoseconds >= dl) {
                    return b.classifyTimeoutError(false, error.ReadTimeout);
                }
            }
            _ = self.pullAvailableCiphertext() catch return error.TlsReadFailed;
            const n = c.SSL_read(self.ssl, buf.ptr, @intCast(@min(buf.len, std.math.maxInt(c_int))));
            // Best-effort non-blocking drain of control records without blocking on leftover
            // upload ciphertext in `tx_stash` / `net_bio` when reading an early error response.
            self.tryFlushNetBioNonBlocking();
            if (n > 0) {
                self.noteProgress();
                if (self.deadline_ns) |dl| {
                    if (std.Io.Clock.awake.now(self.io).nanoseconds > dl) return error.ReadTimeout;
                }
                return @intCast(n);
            }
            const cur_b = self.budgetView();
            const cur_eff_dl = combineDeadlines(fixed_read_dl, cur_b.idle_deadline_ns);
            const ssl_err = c.SSL_get_error(self.ssl, n);
            if (ssl_err == c.SSL_ERROR_ZERO_RETURN) return 0;
            if (ssl_err == c.SSL_ERROR_WANT_WRITE) {
                self.flushNetBio(fixed_read_dl, false, null) catch |err| switch (err) {
                    error.TlsIoFailed => return error.TlsReadFailed,
                    else => |e| return e,
                };
                continue;
            }
            if (ssl_err == c.SSL_ERROR_WANT_READ) {
                const pulled = self.pullAvailableCiphertext() catch return error.TlsReadFailed;
                if (pulled) continue;
                if (self.peer_eof or self.rx_err) return error.TlsReadFailed;
                self.stream.waitReady(
                    self.io,
                    true,
                    false,
                    cur_eff_dl,
                    self.cancel,
                ) catch |err| switch (err) {
                    error.ReadTimeout => return cur_b.classifyTimeoutError(false, error.ReadTimeout),
                    error.Canceled => return err,
                    error.SocketPollFailed => return error.TlsReadFailed,
                };
                _ = self.pullAvailableCiphertext() catch return error.TlsReadFailed;
                continue;
            }
            if (cur_eff_dl) |dl| {
                if (std.Io.Clock.awake.now(self.io).nanoseconds >= dl) {
                    return cur_b.classifyTimeoutError(false, error.ReadTimeout);
                }
            }
            return error.TlsReadFailed;
        }
    }
} else struct {};

/// Connects over TLS 1.3 (enforcing `tls_opts.request.ssrf_policy`, minimum TLS 1.3,
/// SNI, optional CA/client certs or `LoopbackMtlsHarness`, optional SPKI SHA-256 pin,
/// and optional `RevocationList`), wipes outbound credential headers with `secureZero`,
/// and returns the decoded `ClientResponse`.
pub fn requestTls13(
    io: std.Io,
    addr: core_io.Address,
    tls_opts: TlsRequestOptions,
    wire_scratch: []u8,
    resp_buf: []u8,
) !ClientResponse {
    if (!build_options.enable_tls) return error.TlsCoresDisabled;
    if (tls_opts.server_name.len == 0 or std.mem.indexOfScalar(u8, tls_opts.server_name, 0) != null) {
        return error.SslSetHostFailed;
    }
    if (tls_opts.request.enforce_ssrf and
        isSsrfBlockedWithPolicy(.{ .v4 = addr.ip_v4 }, tls_opts.request.ssrf_policy))
    {
        return error.SsrfBlocked;
    }

    const use_default_paths = tls_opts.verify_peer and tls_opts.harness == null and tls_opts.cacert_pem_path == null;
    const ssl_ctx_raw = try tls.ctx.createClientCtx(.{
        .verify_peer = tls_opts.verify_peer,
        .use_default_verify_paths = use_default_paths,
        .insecure_skip_verify = !tls_opts.verify_peer,
    });
    defer tls.ctx.freeCtx(ssl_ctx_raw);
    const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(ssl_ctx_raw));

    if (tls_opts.harness) |h| {
        try h.configureClientSslCtx(ssl_ctx, tls_opts.present_harness_client_cert);
    } else if (tls_opts.cacert_pem_path != null or tls_opts.cert_pem_path != null or tls_opts.key_pem_path != null) {
        try pki.x509.loadPemFilesIntoSslCtx(
            io,
            ssl_ctx,
            tls_opts.cacert_pem_path,
            tls_opts.cert_pem_path,
            tls_opts.key_pem_path,
        );
    }

    var budget = TransferBudget.init(io, tls_opts.request);
    try budget.checkActive();

    var stream = core_io.os_driver.TcpStream.connectBounded(io, addr, budget.combinedBaseDeadline(), budget.cancel) catch |err| {
        return budget.classifyConnectError(err);
    };
    defer stream.close(io);
    budget.noteProgress();
    stream.setTimeouts(tls_opts.request.read_timeout_ms, tls_opts.request.write_timeout_ms);

    const ssl = c.SSL_new(ssl_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(ssl);

    var int_bio_opt: ?*c.BIO = null;
    var net_bio_opt: ?*c.BIO = null;
    if (c.BIO_new_bio_pair(&int_bio_opt, TlsTransportCtx.bio_buf_bytes, &net_bio_opt, TlsTransportCtx.bio_buf_bytes) != 1) {
        return error.BioPairFailed;
    }
    const net_bio = net_bio_opt orelse return error.BioPairFailed;
    defer _ = c.BIO_free(net_bio);
    c.SSL_set_bio(ssl, int_bio_opt, int_bio_opt);

    try tls.ctx.bindPeerIdentity(ssl, tls_opts.server_name, tls_opts.verify_peer);

    var tctx = TlsTransportCtx.fromBudget(&stream, ssl, net_bio, budget);
    try tctx.connectHandshake();
    defer tctx.shutdownBestEffort();

    if (tls_opts.expected_spki_sha256 != null or tls_opts.revocations != null) {
        const peer_cert = c.SSL_get_peer_certificate(ssl) orelse return error.MissingPeerCertificate;
        defer c.X509_free(peer_cert);
        if (tls_opts.expected_spki_sha256) |pin| {
            if (!(try pki.x509.verifySpkiPin(peer_cert, pin))) return error.SpkiPinMismatch;
        }
        if (tls_opts.revocations) |rev| {
            const raw_serial = try pki.x509.extractCertSerialBytes(peer_cert);
            const issuer_sha256 = try pki.x509.computeIssuerSha256(peer_cert);
            if (rev.isRevokedBytesForIssuer(issuer_sha256, raw_serial.slice())) return error.PeerCertificateRevoked;
        }
    }

    const response = try executeOnTransport(.{
        .ctx = &tctx,
        .writeAllFn = TlsTransportCtx.writeAll,
        .writeUploadFn = TlsTransportCtx.writeUpload,
        .readFn = TlsTransportCtx.read,
        .readAvailableFn = TlsTransportCtx.readAvailable,
        .checkActiveFn = TlsTransportCtx.checkActive,
    }, tls_opts.request, wire_scratch, resp_buf);
    try tctx.budgetView().checkActive();
    return response;
}

test "requestTls13 pins hybrid PQ groups and rejects P-384-only TLS 1.3 servers" {
    if (!build_options.enable_tls or builtin.os.tag == .windows) return;
    const io = std.testing.io;

    var leaf = try pki.x509.issueLeaf(null, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 1, 3600);
    defer leaf.deinit();

    const Srv = struct {
        io: std.Io,
        listener: *core_io.os_driver.TcpListener,
        leaf: *pki.x509.KeyCertPair,
        groups: [:0]const u8,
        out_group: *u16,

        fn run(ctx: @This()) void {
            const ssl_ctx_raw = tls.ctx.createServerCtx(.{ .groups = ctx.groups }) catch return;
            defer tls.ctx.freeCtx(ssl_ctx_raw);
            const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(ssl_ctx_raw));
            // Clear server group preference so the server follows the client's group order,
            // proving that requestTls13 offers X25519MLKEM768 ahead of classical X25519.
            _ = c.SSL_CTX_clear_options(ssl_ctx, c.SSL_OP_CIPHER_SERVER_PREFERENCE);
            if (c.SSL_CTX_use_certificate(ssl_ctx, @ptrCast(@alignCast(ctx.leaf.cert))) != 1) return;
            if (c.SSL_CTX_use_PrivateKey(ssl_ctx, @ptrCast(@alignCast(ctx.leaf.pkey))) != 1) return;
            var peer = ctx.listener.accept(ctx.io) catch return;
            defer peer.close(ctx.io);
            const ssl = c.SSL_new(ssl_ctx) orelse return;
            defer c.SSL_free(ssl);
            if (c.SSL_set_fd(ssl, @intCast(peer.handle())) != 1) return;
            if (c.SSL_accept(ssl) != 1) return;
            ctx.out_group.* = tls.ctx.negotiatedGroupId(ssl);
            var req_buf: [512]u8 = undefined;
            const n = c.SSL_read(ssl, &req_buf, req_buf.len);
            if (n > 0) {
                const resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                _ = c.SSL_write(ssl, resp.ptr, @intCast(resp.len));
            }
            _ = c.SSL_shutdown(ssl);
        }
    };

    // 1. Server offering only P-384 is rejected by requestTls13.
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
        defer listener.close(io);
        var neg_group: u16 = 0;
        const th = try std.Thread.spawn(.{}, Srv.run, .{Srv{
            .io = io,
            .listener = &listener,
            .leaf = &leaf,
            .groups = "P-384",
            .out_group = &neg_group,
        }});
        defer th.join();

        var wire: [1024]u8 = undefined;
        var rbuf: [1024]u8 = undefined;
        try std.testing.expectError(
            error.TlsHandshakeFailed,
            requestTls13(
                io,
                listener.bound_addr,
                .{
                    .verify_peer = false,
                    .request = .{ .enforce_ssrf = false, .read_timeout_ms = 2000, .total_timeout_ms = 5000 },
                },
                &wire,
                &rbuf,
            ),
        );
        try std.testing.expectEqual(@as(u16, 0), neg_group);
    }

    // 2. Server offering X25519:X25519MLKEM768 negotiates hybrid X25519MLKEM768 (0x11EC) with requestTls13.
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
        defer listener.close(io);
        var neg_group: u16 = 0;
        const th = try std.Thread.spawn(.{}, Srv.run, .{Srv{
            .io = io,
            .listener = &listener,
            .leaf = &leaf,
            .groups = "X25519:X25519MLKEM768",
            .out_group = &neg_group,
        }});
        defer th.join();

        var wire: [1024]u8 = undefined;
        var rbuf: [1024]u8 = undefined;
        const res = try requestTls13(
            io,
            listener.bound_addr,
            .{
                .verify_peer = false,
                .request = .{ .enforce_ssrf = false, .read_timeout_ms = 2000, .total_timeout_ms = 5000 },
            },
            &wire,
            &rbuf,
        );
        try std.testing.expectEqual(@as(u16, 200), res.status);
        try std.testing.expectEqual(tls.ctx.hybrid_x25519_mlkem768_id, neg_group);
    }
}

test "SSRF filter blocks private, metadata, IPv6 transition ranges, and fd00:ec2::254" {
    try std.testing.expect(isSsrfBlocked(.{ .v4 = .{ 127, 0, 0, 1 } }));
    try std.testing.expect(isSsrfBlocked(.{ .v4 = .{ 10, 0, 0, 5 } }));
    try std.testing.expect(isSsrfBlocked(.{ .v4 = .{ 169, 254, 169, 254 } }));
    try std.testing.expect(isSsrfBlocked(.{ .v4 = .{ 172, 16, 0, 1 } }));
    try std.testing.expect(isSsrfBlocked(.{ .v4 = .{ 192, 168, 1, 1 } }));
    try std.testing.expect(!isSsrfBlocked(.{ .v4 = .{ 1, 1, 1, 1 } }));
    try std.testing.expect(!isSsrfBlocked(.{ .v4 = .{ 93, 184, 216, 34 } }));

    // IPv4-mapped IPv6 ::ffff:169.254.169.254 must be blocked.
    try std.testing.expect(isSsrfBlocked(.{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 169, 254, 169, 254 } }));
    // NAT64 64:ff9b::169.254.169.254, SIIT ::ffff:0:169.254.169.254, 6to4 2002:a9fe:a9fe::1, Teredo, and site-local fec0::1 must be blocked.
    try std.testing.expect(isSsrfBlocked(.{ .v6 = .{ 0x00, 0x64, 0xFF, 0x9B, 0, 0, 0, 0, 0, 0, 0, 0, 169, 254, 169, 254 } }));
    try std.testing.expect(isSsrfBlocked(.{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0, 0, 169, 254, 169, 254 } }));
    try std.testing.expect(isSsrfBlocked(.{ .v6 = .{ 0x20, 0x02, 169, 254, 169, 254, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } }));
    try std.testing.expect(isSsrfBlocked(.{ .v6 = .{ 0x20, 0x01, 0x00, 0x00, 8, 8, 8, 8, 0, 0, 0, 0, 169 ^ 0xFF, 254 ^ 0xFF, 169 ^ 0xFF, 254 ^ 0xFF } }));
    try std.testing.expect(isSsrfBlocked(.{ .v6 = .{ 0xFE, 0xC0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } }));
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
    // IPv6 cloud metadata fd00:ec2::254 remains blocked even when allow_rfc1918 is true!
    try std.testing.expect(isSsrfBlockedWithPolicy(.{ .v6 = .{ 0xFD, 0x00, 0x0E, 0xC2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54 } }, rfc1918_only));
}

test "executeOnTransport skips 1xx interim responses, decodes chunked/exact-fit bodies, and wipes wire_scratch" {
    const MockTransport = struct {
        tx_captured: [512]u8 = @splat(0),
        tx_len: usize = 0,
        rx_data: []const u8,
        rx_off: usize = 0,

        fn writeAll(ctx_raw: *anyopaque, data: []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx_raw));
            @memcpy(self.tx_captured[0..data.len], data);
            self.tx_len = data.len;
        }

        fn read(ctx_raw: *anyopaque, buf: []u8) anyerror!usize {
            const self: *@This() = @ptrCast(@alignCast(ctx_raw));
            if (self.rx_off >= self.rx_data.len) return 0;
            const n = @min(@min(buf.len, 7), self.rx_data.len - self.rx_off);
            @memcpy(buf[0..n], self.rx_data[self.rx_off .. self.rx_off + n]);
            self.rx_off += n;
            return n;
        }
    };

    var mock = MockTransport{
        .rx_data = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
    };
    var wire_scratch: [512]u8 = @splat(0);
    var resp_buf: [512]u8 = undefined;

    const resp = try executeOnTransport(.{
        .ctx = &mock,
        .writeAllFn = MockTransport.writeAll,
        .readFn = MockTransport.read,
    }, .{
        .method = .POST,
        .path = "/v1/jobs",
        .host = "api.example.com",
        .headers = &.{.{ .name = "Authorization", .value = "Bearer super-secret-token" }},
        .body = "ping",
    }, &wire_scratch, &resp_buf);

    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqualStrings("hello world", resp.body);
    try std.testing.expect(std.mem.indexOf(u8, mock.tx_captured[0..mock.tx_len], "Bearer super-secret-token") != null);
    try std.testing.expect(std.mem.allEqual(u8, &wire_scratch, 0));

    // Close-delimited body exceeding max_body_bytes in the initial read must fail with PayloadTooLarge.
    var mock_oversized = MockTransport{
        .rx_data = "HTTP/1.1 200 OK\r\n\r\n0123456789abcdef",
    };
    try std.testing.expectError(error.PayloadTooLarge, executeOnTransport(.{
        .ctx = &mock_oversized,
        .writeAllFn = MockTransport.writeAll,
        .readFn = MockTransport.read,
    }, .{
        .max_body_bytes = 5,
    }, &wire_scratch, &resp_buf));
}

test "TCP upload checks the exchange deadline before sending the next block" {
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 1);
    defer listener.close(io);
    var stream = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    var peer = try listener.accept(io);
    defer peer.close(io);
    {
        defer stream.close(io);
        var ctx: TcpTransportCtx = .{ .io = io, .stream = &stream, .deadline_ns = null };
        try TcpTransportCtx.writeAll(&ctx, "head");
        ctx.deadline_ns = std.Io.Clock.awake.now(io).nanoseconds;
        try std.testing.expectError(error.ReadTimeout, TcpTransportCtx.writeAll(&ctx, "late body"));
    }
    var received: [16]u8 = undefined;
    var n: usize = 0;
    while (n < received.len) {
        const count = try peer.read(io, received[n..]);
        if (count == 0) break;
        n += count;
    }
    try std.testing.expectEqualStrings("head", received[0..n]);
}

test "TCP upload enforces its deadline while a socket write is backpressured" {
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 1);
    defer listener.close(io);
    var stream = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    defer stream.close(io);
    var peer = try listener.accept(io);
    defer peer.close(io);
    const size: c_int = 4096;
    try std.posix.setsockopt(stream.handle(), std.posix.SOL.SOCKET, std.posix.SO.SNDBUF, &std.mem.toBytes(size));
    try std.posix.setsockopt(peer.handle(), std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, &std.mem.toBytes(size));
    stream.setTimeouts(0, 5000);

    const started = std.Io.Clock.awake.now(io);
    var ctx: TcpTransportCtx = .{ .io = io, .stream = &stream, .deadline_ns = computeDeadlineFromTimeoutMs(io, 50) };
    const block: [256 * 1024]u8 = @splat('u');
    try std.testing.expectError(error.ReadTimeout, TcpTransportCtx.writeAll(&ctx, &block));
    try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds - started.nanoseconds < 3 * std.time.ns_per_s);
}

test "canceling a POSIX socket wait returns before its deadline" {
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 1);
    defer listener.close(io);
    var stream = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    defer stream.close(io);
    var peer = try listener.accept(io);
    defer peer.close(io);
    var started: std.Io.Event = .unset;
    var task = try io.concurrent(struct {
        fn wait(task_io: std.Io, s: *const core_io.os_driver.TcpStream, ready: *std.Io.Event) !void {
            ready.set(task_io);
            try s.waitReady(task_io, true, false, computeDeadlineFromTimeoutMs(task_io, 5000), null);
        }
    }.wait, .{ io, &stream, &started });
    defer _ = task.cancel(io) catch {};
    try started.wait(io);
    try io.sleep(.fromMilliseconds(25), .awake);
    try std.testing.expectError(error.Canceled, task.cancel(io));
}

test "TCP progress renews the write timeout and preserves caller socket flags" {
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 1);
    defer listener.close(io);
    const size: c_int = 32 * 1024;
    try std.posix.setsockopt(listener.handle(), std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, &std.mem.toBytes(size));
    var stream = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    defer stream.close(io);
    try std.posix.setsockopt(stream.handle(), std.posix.SOL.SOCKET, std.posix.SO.SNDBUF, &std.mem.toBytes(size));
    var peer = try listener.accept(io);
    defer peer.close(io);
    const Drain = struct {
        fn run(p: *core_io.os_driver.TcpStream, thread_io: std.Io) void {
            var buf: [8192]u8 = undefined;
            var total: usize = 0;
            while (total < 512 * 1024) {
                thread_io.sleep(.fromMilliseconds(8), .awake) catch return;
                const n = p.read(thread_io, &buf) catch return;
                if (n == 0) return;
                total += n;
            }
        }
    };
    peer.setTimeouts(2000, 0);
    const thread = try std.Thread.spawn(.{}, Drain.run, .{ &peer, io });
    defer thread.join();
    const block: [512 * 1024]u8 = @splat(1);
    const flags = std.posix.system.fcntl(stream.handle(), std.posix.F.GETFL, @as(usize, 0));
    var ctx: TcpTransportCtx = .{ .io = io, .stream = &stream, .per_write_ms = 250, .deadline_ns = null };
    try TcpTransportCtx.writeAll(&ctx, &block);
    try std.testing.expectEqual(flags, std.posix.system.fcntl(stream.handle(), std.posix.F.GETFL, @as(usize, 0)));
}

test "TCP writer selection exhausts the deadline before delivering prefetched body bytes" {
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 1);
    defer listener.close(io);
    var stream = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    defer stream.close(io);
    var peer = try listener.accept(io);
    defer peer.close(io);
    const reply = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx";
    try peer.writeAll(io, reply);

    var tcp: TcpTransportCtx = .{ .io = io, .stream = &stream, .deadline_ns = null };
    const Sink = struct {
        tcp: *TcpTransportCtx,
        writer: std.Io.Writer,
        selected: bool = false,
        fn select(ctx: *anyopaque, head: *const ResponseHead) !*std.Io.Writer {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            try std.testing.expectEqual(200, head.status);
            try std.testing.expectEqualStrings("x", head.initial_body);
            self.selected = true;
            self.tcp.deadline_ns = std.Io.Clock.awake.now(self.tcp.io).nanoseconds;
            return &self.writer;
        }
    };
    var out: [1]u8 = undefined;
    var sink: Sink = .{ .tcp = &tcp, .writer = .fixed(&out) };
    var wire: [128]u8 = undefined;
    var head: [128]u8 = undefined;
    var transport = tcp.transport();
    transport.readFn = struct {
        fn readReply(ctx: *anyopaque, dest: []u8) !usize {
            var n: usize = 0;
            while (n < reply.len) {
                const count = try TcpTransportCtx.read(ctx, dest[n..reply.len]);
                if (count == 0) return error.Incomplete;
                n += count;
            }
            return n;
        }
    }.readReply;
    try std.testing.expectError(error.ReadTimeout, executeOnTransport(transport, .{
        .response_sink = .{ .ctx = &sink, .selectWriter = Sink.select },
    }, &wire, &head));
    try std.testing.expect(sink.selected);
    try std.testing.expectEqual(0, sink.writer.buffered().len);
}

test "requestHttp1 enforces SsrfPolicy before connect and completes live loopback exchange" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;

    var wire_scratch: [512]u8 = undefined;
    var resp_buf: [512]u8 = undefined;

    // Default SsrfPolicy blocks 127.0.0.1 before opening a socket.
    try std.testing.expectError(error.SsrfBlocked, requestHttp1(
        io,
        .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 80 },
        .{},
        &wire_scratch,
        &resp_buf,
    ));

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    var listener_closed = false;
    defer if (!listener_closed) listener.close(io);

    var stop = std.atomic.Value(bool).init(false);
    const srv_thread = try std.Thread.spawn(.{}, struct {
        fn run(l: *core_io.os_driver.TcpListener, thread_io: std.Io, done: *std.atomic.Value(bool)) void {
            _ = l.setListenerNonBlocking();
            var accepted_peer: ?core_io.os_driver.TcpStream = null;
            while (!done.load(.acquire)) {
                accepted_peer = l.acceptIfReady() catch return;
                if (accepted_peer != null) break;
                thread_io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch return;
            }
            var peer = accepted_peer orelse return;
            defer peer.close(thread_io);
            _ = peer.setNonBlocking();
            var rx: [512]u8 = undefined;
            while (!done.load(.acquire)) {
                switch (peer.recvNonBlocking(&rx)) {
                    .bytes => |n| if (n > 0) break,
                    .would_block => thread_io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch return,
                    .eof, .err => return,
                }
            }
            const reply = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nclient-ok";
            var written: usize = 0;
            while (written < reply.len and !done.load(.acquire)) {
                switch (peer.sendNonBlocking(reply[written..])) {
                    .bytes => |n| written += n,
                    .would_block => thread_io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch return,
                    .err => return,
                }
            }
        }
    }.run, .{ &listener, io, &stop });
    defer {
        stop.store(true, .release);
        srv_thread.join();
        if (!listener_closed) {
            listener.close(io);
            listener_closed = true;
        }
    }

    const resp = try requestHttp1(
        io,
        listener.bound_addr,
        .{
            .path = "/status",
            .ssrf_policy = .{ .allow_loopback = true },
        },
        &wire_scratch,
        &resp_buf,
    );
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqualStrings("client-ok", resp.body);

    if (comptime build_options.enable_tls) {
        try std.testing.expectError(error.SslSetHostFailed, requestTls13(
            io,
            listener.bound_addr,
            .{
                .server_name = "",
                .request = .{ .ssrf_policy = .{ .allow_loopback = true } },
            },
            &wire_scratch,
            &resp_buf,
        ));
    }
}

test "client readResponseHeadOnTransport and requestHttp1 enforce overall read deadline against single-byte drip peers" {
    const DripCtx = struct {
        pos: usize = 0,
        payload: []const u8 = "HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n0123456789abcdef",
        fn writeAll(_: *anyopaque, _: []const u8) anyerror!void {}
        fn readOneByte(ctx_raw: *anyopaque, out: []u8) anyerror!usize {
            const self: *@This() = @ptrCast(@alignCast(ctx_raw));
            if (self.pos >= self.payload.len) return 0;
            out[0] = self.payload[self.pos];
            self.pos += 1;
            return 1;
        }
    };

    var drip = DripCtx{};
    var wire_scratch: [512]u8 = undefined;
    var resp_buf: [512]u8 = undefined;

    // 1. In-memory drip peer exceeding max_read_calls during header read fails with error.ReadTimeout.
    try std.testing.expectError(
        error.ReadTimeout,
        executeOnTransport(
            .{ .ctx = &drip, .writeAllFn = DripCtx.writeAll, .readFn = DripCtx.readOneByte },
            .{ .max_read_calls = 10 },
            &wire_scratch,
            &resp_buf,
        ),
    );

    // 2. In-memory drip peer succeeding on header (1 call) but exceeding max_read_calls = 4 during body read fails with error.ReadTimeout.
    const BodyDripCtx = struct {
        calls: u32 = 0,
        fn writeAll(_: *anyopaque, _: []const u8) anyerror!void {}
        fn read(ctx_raw: *anyopaque, out: []u8) anyerror!usize {
            const self: *@This() = @ptrCast(@alignCast(ctx_raw));
            self.calls += 1;
            if (self.calls == 1) {
                const head = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";
                @memcpy(out[0..head.len], head);
                return head.len;
            }
            out[0] = 'x';
            return 1;
        }
    };
    var body_drip = BodyDripCtx{};
    try std.testing.expectError(
        error.ReadTimeout,
        executeOnTransport(
            .{ .ctx = &body_drip, .writeAllFn = BodyDripCtx.writeAll, .readFn = BodyDripCtx.read },
            .{ .max_read_calls = 4 },
            &wire_scratch,
            &resp_buf,
        ),
    );

    // 3. Live loopback socket: peer drips chunks spaced 30 ms apart with per-read timeout 120 ms
    // and overall total_timeout_ms = 55 ms; requestHttp1 must abort with error.ReadTimeout
    // rather than hanging across arbitrary reads.
    if (comptime builtin.os.tag != .windows) {
        const io = std.testing.io;
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
        defer listener.close(io);

        const ServerArgs = struct {
            io: std.Io,
            listener: *core_io.os_driver.TcpListener,
        };
        const srv = try std.Thread.spawn(.{}, struct {
            fn run(args: ServerArgs) void {
                var peer = args.listener.accept(args.io) catch return;
                defer peer.close(args.io);
                var req_tmp: [256]u8 = undefined;
                _ = peer.read(args.io, &req_tmp) catch return;
                peer.writeAll(args.io, "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n") catch return;
                for (0..4) |_| {
                    args.io.sleep(std.Io.Duration.fromMilliseconds(30), .awake) catch return;
                    peer.writeAll(args.io, "a") catch return;
                }
            }
        }.run, .{ServerArgs{ .io = io, .listener = &listener }});
        defer srv.join();

        const res = requestHttp1(
            io,
            listener.bound_addr,
            .{
                .read_timeout_ms = 120,
                .total_timeout_ms = 55,
                .enforce_ssrf = false,
            },
            &wire_scratch,
            &resp_buf,
        );
        try std.testing.expectError(error.ReadTimeout, res);
    }

    // 4. Default max_read_calls = 0 allows > 4096 single-byte reads when within max_body_bytes.
    const LargeSingleByteCtx = struct {
        pos: usize = 0,
        head: []const u8 = "HTTP/1.1 200 OK\r\nContent-Length: 4200\r\n\r\n",
        body_len: usize = 4200,
        fn writeAll(_: *anyopaque, _: []const u8) anyerror!void {}
        fn readOneByte(ctx_raw: *anyopaque, out: []u8) anyerror!usize {
            const self: *@This() = @ptrCast(@alignCast(ctx_raw));
            const total_len = self.head.len + self.body_len;
            if (self.pos >= total_len) return 0;
            out[0] = if (self.pos < self.head.len) self.head[self.pos] else 'z';
            self.pos += 1;
            return 1;
        }
    };
    var large_drip = LargeSingleByteCtx{};
    var large_resp_buf: [4600]u8 = undefined;
    const large_resp = try executeOnTransport(
        .{ .ctx = &large_drip, .writeAllFn = LargeSingleByteCtx.writeAll, .readFn = LargeSingleByteCtx.readOneByte },
        .{},
        &wire_scratch,
        &large_resp_buf,
    );
    try std.testing.expectEqual(@as(u16, 200), large_resp.status);
    try std.testing.expectEqual(@as(usize, 4200), large_resp.body.len);

    // 5. Steady peer sending chunks every 30 ms over ~90 ms succeeds when read_timeout_ms = 80
    // and total_timeout_ms = 0 (disabling the overall deadline while keeping per-read timeout),
    // and stalled TLS 1.3 handshake times out promptly when read_timeout_ms = 0, total_timeout_ms = 55.
    if (comptime builtin.os.tag != .windows) {
        const io = std.testing.io;
        var steady_listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
        defer steady_listener.close(io);

        const SteadyArgs = struct {
            io: std.Io,
            listener: *core_io.os_driver.TcpListener,
        };
        const steady_srv = try std.Thread.spawn(.{}, struct {
            fn run(args: SteadyArgs) void {
                var peer = args.listener.accept(args.io) catch return;
                defer peer.close(args.io);
                var req_tmp: [256]u8 = undefined;
                _ = peer.read(args.io, &req_tmp) catch return;
                peer.writeAll(args.io, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n") catch return;
                for (0..3) |_| {
                    args.io.sleep(std.Io.Duration.fromMilliseconds(30), .awake) catch return;
                    peer.writeAll(args.io, "k") catch return;
                }
            }
        }.run, .{SteadyArgs{ .io = io, .listener = &steady_listener }});
        defer steady_srv.join();

        const steady_resp = try requestHttp1(
            io,
            steady_listener.bound_addr,
            .{
                .read_timeout_ms = 80,
                .total_timeout_ms = 0,
                .enforce_ssrf = false,
            },
            &wire_scratch,
            &resp_buf,
        );
        try std.testing.expectEqual(@as(u16, 200), steady_resp.status);
        try std.testing.expectEqualStrings("kkk", steady_resp.body);

        if (comptime build_options.enable_tls) {
            var stall_listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
            defer stall_listener.close(io);

            const stall_srv = try std.Thread.spawn(.{}, struct {
                fn run(args: SteadyArgs) void {
                    var peer = args.listener.accept(args.io) catch return;
                    defer peer.close(args.io);
                    args.io.sleep(std.Io.Duration.fromMilliseconds(140), .awake) catch return;
                }
            }.run, .{SteadyArgs{ .io = io, .listener = &stall_listener }});
            defer stall_srv.join();

            try std.testing.expectError(
                error.ReadTimeout,
                requestTls13(
                    io,
                    stall_listener.bound_addr,
                    .{
                        .verify_peer = false,
                        .request = .{
                            .read_timeout_ms = 0,
                            .total_timeout_ms = 55,
                            .enforce_ssrf = false,
                        },
                    },
                    &wire_scratch,
                    &resp_buf,
                ),
            );
        }
    }
}

test "requestTls13 enforces issuer-scoped RevocationList across two CAs sharing a leaf serial" {
    if (comptime builtin.os.tag == .windows or !build_options.enable_tls) return;
    const io = std.testing.io;

    var ca_a = try pki.x509.generateCa("client-rev-ca-a", null, 1, 3600);
    defer ca_a.deinit();
    var leaf_a = try pki.x509.issueLeaf(&ca_a, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 100, 3600);
    defer leaf_a.deinit();

    var ca_b = try pki.x509.generateCa("client-rev-ca-b", null, 1, 3600);
    defer ca_b.deinit();
    var leaf_b = try pki.x509.issueLeaf(&ca_b, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 100, 3600);
    defer leaf_b.deinit();

    var rev = tls.RevocationList{};
    const ca_a_digest = try pki.x509.computeSubjectSha256(ca_a.cert);
    try rev.revokeForIssuer(ca_a_digest, 100);

    const SrvCtx = struct {
        io: std.Io,
        listener: *core_io.os_driver.TcpListener,
        leaf: *pki.x509.KeyCertPair,

        fn run(ctx: @This()) void {
            const ssl_ctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return;
            defer c.SSL_CTX_free(ssl_ctx);
            if (c.SSL_CTX_use_certificate(ssl_ctx, @ptrCast(@alignCast(ctx.leaf.cert))) != 1) return;
            if (c.SSL_CTX_use_PrivateKey(ssl_ctx, @ptrCast(@alignCast(ctx.leaf.pkey))) != 1) return;
            var peer = ctx.listener.accept(ctx.io) catch return;
            defer peer.close(ctx.io);
            const ssl = c.SSL_new(ssl_ctx) orelse return;
            defer c.SSL_free(ssl);
            var int_bio: ?*c.BIO = null;
            var net_bio_opt: ?*c.BIO = null;
            if (c.BIO_new_bio_pair(&int_bio, 32 * 1024, &net_bio_opt, 32 * 1024) != 1) return;
            const net_bio = net_bio_opt orelse return;
            defer _ = c.BIO_free(net_bio);
            c.SSL_set_bio(ssl, int_bio, int_bio);
            var tctx = TlsTransportCtx.fromBudget(&peer, ssl, net_bio, TransferBudget.init(ctx.io, .{ .read_timeout_ms = 3_000, .write_timeout_ms = 3_000 }));
            if (!peer.setNonBlocking()) return;
            while (true) {
                const rc = c.SSL_accept(ssl);
                tctx.flushNetBio(null, true, null) catch return;
                if (rc == 1) break;
                const ssl_err = c.SSL_get_error(ssl, rc);
                if (ssl_err == c.SSL_ERROR_WANT_WRITE) continue;
                if (ssl_err == c.SSL_ERROR_WANT_READ) {
                    const pulled = tctx.pullAvailableCiphertext() catch return;
                    if (pulled) continue;
                    if (tctx.peer_eof or tctx.rx_err) return;
                    peer.waitReady(ctx.io, true, false, tctx.budgetView().effectiveReadDeadline(), null) catch return;
                    _ = tctx.pullAvailableCiphertext() catch return;
                    continue;
                }
                return;
            }
            var req_buf: [512]u8 = undefined;
            const n = TlsTransportCtx.read(&tctx, &req_buf) catch 0;
            if (n > 0) {
                const resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                TlsTransportCtx.writeAll(&tctx, resp) catch {};
            }
            tctx.shutdownBestEffort();
        }
    };

    // Server A (CA A, serial 100) must be rejected as PeerCertificateRevoked.
    {
        var listener_a = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
        defer listener_a.close(io);
        const th_a = try std.Thread.spawn(.{}, SrvCtx.run, .{SrvCtx{ .io = io, .listener = &listener_a, .leaf = &leaf_a }});
        defer th_a.join();

        var wire: [1024]u8 = undefined;
        var rbuf: [1024]u8 = undefined;
        try std.testing.expectError(
            error.PeerCertificateRevoked,
            requestTls13(
                io,
                listener_a.bound_addr,
                .{
                    .verify_peer = false,
                    .revocations = &rev,
                    .request = .{ .enforce_ssrf = false, .read_timeout_ms = 2000, .total_timeout_ms = 5000 },
                },
                &wire,
                &rbuf,
            ),
        );
    }

    // Server B (CA B, same serial 100) must succeed because revocation is scoped to CA A.
    for ([_]bool{ false, true }) |stream_response| {
        var listener_b = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
        defer listener_b.close(io);
        const th_b = try std.Thread.spawn(.{}, SrvCtx.run, .{SrvCtx{ .io = io, .listener = &listener_b, .leaf = &leaf_b }});
        defer th_b.join();

        var wire: [1024]u8 = undefined;
        var rbuf: [1024]u8 = undefined;
        var body: [2]u8 = undefined;
        var writer: std.Io.Writer = .fixed(&body);
        const sink = ResponseSink{
            .ctx = &writer,
            .selectWriter = struct {
                fn select(ctx: *anyopaque, head: *const ResponseHead) !*std.Io.Writer {
                    if (head.status != 200 or head.parsed.content_length != 2) return error.UnexpectedResponse;
                    return @ptrCast(@alignCast(ctx));
                }
            }.select,
        };
        const resp = try requestTls13(
            io,
            listener_b.bound_addr,
            .{
                .verify_peer = false,
                .revocations = &rev,
                .request = .{
                    .enforce_ssrf = false,
                    .read_timeout_ms = 2000,
                    .total_timeout_ms = 5000,
                    .response_sink = if (stream_response) sink else null,
                },
            },
            &wire,
            &rbuf,
        );
        try std.testing.expectEqual(@as(u16, 200), resp.status);
        if (stream_response) {
            try std.testing.expectEqual(2, resp.streamed_bytes.?);
            try std.testing.expectEqualStrings("ok", writer.buffered());
        } else try std.testing.expectEqualStrings("ok", resp.body);
    }
}

test {
    _ = windows_socket;
    _ = @import("streaming_test.zig");
    _ = @import("streaming_socket_test.zig");
}

test "requestHttp1 progressing transfer exceeds idle_timeout_ms when bytes keep flowing" {
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
    defer listener.close(io);

    const Server = struct {
        fn run(srv_io: std.Io, l: *core_io.os_driver.TcpListener) void {
            var conn = l.accept(srv_io) catch return;
            defer conn.close(srv_io);
            var req_buf: [512]u8 = undefined;
            _ = conn.read(srv_io, &req_buf) catch return;
            conn.writeAll(srv_io, "HTTP/1.1 200 OK\r\nContent-Length: 24\r\nConnection: close\r\n\r\n") catch return;
            for (0..6) |_| {
                srv_io.sleep(std.Io.Duration.fromMilliseconds(40), .awake) catch return;
                conn.writeAll(srv_io, "abcd") catch return;
            }
        }
    };
    const thr = try std.Thread.spawn(.{}, Server.run, .{ io, &listener });
    defer thr.join();

    var wire: [512]u8 = undefined;
    var resp: [512]u8 = undefined;
    const r = try requestHttp1(io, listener.bound_addr, .{
        .method = .GET,
        .path = "/progress",
        .host = "127.0.0.1",
        .enforce_ssrf = false,
        .read_timeout_ms = 0,
        .write_timeout_ms = 0,
        .total_timeout_ms = 0,
        .idle_timeout_ms = 140,
    }, &wire, &resp);
    try std.testing.expectEqual(@as(u16, 200), r.status);
    try std.testing.expectEqualStrings("abcdabcdabcdabcdabcdabcd", r.body);
}

test "requestHttp1 exits with IdleTimeout when peer never replies" {
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
    defer listener.close(io);

    var stop = std.atomic.Value(bool).init(false);
    const Server = struct {
        fn run(srv_io: std.Io, l: *core_io.os_driver.TcpListener, done: *std.atomic.Value(bool)) void {
            var conn = l.accept(srv_io) catch return;
            defer conn.close(srv_io);
            while (!done.load(.acquire)) {
                srv_io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch break;
            }
        }
    };
    const thr = try std.Thread.spawn(.{}, Server.run, .{ io, &listener, &stop });
    defer {
        stop.store(true, .release);
        thr.join();
    }

    var wire: [512]u8 = undefined;
    var resp: [512]u8 = undefined;
    const start_ns = std.Io.Clock.awake.now(io).nanoseconds;
    try std.testing.expectError(error.IdleTimeout, requestHttp1(io, listener.bound_addr, .{
        .method = .GET,
        .path = "/silent",
        .host = "127.0.0.1",
        .enforce_ssrf = false,
        .read_timeout_ms = 5_000,
        .write_timeout_ms = 5_000,
        .total_timeout_ms = 5_000,
        .idle_timeout_ms = 100,
    }, &wire, &resp));
    const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - start_ns, std.time.ns_per_ms);
    try std.testing.expect(elapsed_ms < 1_500);
}

test "requestHttp1 exits with IdleTimeout when upload peer stops reading" {
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
    defer listener.close(io);

    var stop = std.atomic.Value(bool).init(false);
    const Server = struct {
        fn run(srv_io: std.Io, l: *core_io.os_driver.TcpListener, done: *std.atomic.Value(bool)) void {
            var conn = l.accept(srv_io) catch return;
            defer conn.close(srv_io);
            while (!done.load(.acquire)) {
                srv_io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch break;
            }
        }
    };
    const thr = try std.Thread.spawn(.{}, Server.run, .{ io, &listener, &stop });
    defer {
        stop.store(true, .release);
        thr.join();
    }

    const BigUpload = struct {
        remaining: u64 = 16 * 1024 * 1024,
        reader: std.Io.Reader,

        fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
            const self: *@This() = @fieldParentPtr("reader", r);
            if (self.remaining == 0) return error.EndOfStream;
            const chunk = limit.minInt(@intCast(@min(self.remaining, 16 * 1024)));
            var zeros: [16 * 1024]u8 = @splat('Z');
            const n = try w.write(zeros[0..chunk]);
            self.remaining -= n;
            return n;
        }
    };
    var reader_buf: [1024]u8 = undefined;
    var up = BigUpload{
        .reader = .{
            .vtable = &.{ .stream = BigUpload.stream },
            .buffer = &reader_buf,
            .seek = 0,
            .end = 0,
        },
    };
    var wire: [16 * 1024]u8 = undefined;
    var resp: [1024]u8 = undefined;
    const start_ns = std.Io.Clock.awake.now(io).nanoseconds;
    try std.testing.expectError(error.IdleTimeout, requestHttp1(io, listener.bound_addr, .{
        .method = .POST,
        .path = "/upload",
        .host = "127.0.0.1",
        .enforce_ssrf = false,
        .upload = .{ .reader = &up.reader, .length = up.remaining },
        .read_timeout_ms = 5_000,
        .write_timeout_ms = 5_000,
        .total_timeout_ms = 5_000,
        .idle_timeout_ms = 120,
    }, &wire, &resp));
    const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - start_ns, std.time.ns_per_ms);
    try std.testing.expect(elapsed_ms < 2_000);
}

test "CancelToken aborts stalled requestHttp1 promptly and releases the socket" {
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
    var listener_closed = false;
    defer if (!listener_closed) listener.close(io);

    var stop = std.atomic.Value(bool).init(false);
    var accepted = std.atomic.Value(bool).init(false);
    var peer_saw_eof = std.atomic.Value(bool).init(false);
    const Server = struct {
        fn run(
            srv_io: std.Io,
            l: *core_io.os_driver.TcpListener,
            done: *std.atomic.Value(bool),
            got_conn: *std.atomic.Value(bool),
            saw_eof: *std.atomic.Value(bool),
        ) void {
            _ = l.setListenerNonBlocking();
            var accepted_peer: ?core_io.os_driver.TcpStream = null;
            while (!done.load(.acquire)) {
                accepted_peer = l.acceptIfReady() catch return;
                if (accepted_peer != null) break;
                srv_io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch return;
            }
            var peer = accepted_peer orelse return;
            defer peer.close(srv_io);
            _ = peer.setNonBlocking();
            got_conn.store(true, .release);
            // Poll for request bytes and then EOF after the canceled client closes its socket.
            var eof_buf: [512]u8 = undefined;
            while (!done.load(.acquire)) {
                switch (peer.recvNonBlocking(&eof_buf)) {
                    .eof => {
                        saw_eof.store(true, .release);
                        return;
                    },
                    .err => return,
                    else => {},
                }
                srv_io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch return;
            }
        }
    };
    const srv_thr = try std.Thread.spawn(.{}, Server.run, .{ io, &listener, &stop, &accepted, &peer_saw_eof });
    defer {
        stop.store(true, .release);
        srv_thr.join();
        if (!listener_closed) {
            listener.close(io);
            listener_closed = true;
        }
    }

    var token = CancelToken{};
    const Canceler = struct {
        fn run(c_io: std.Io, tok: *CancelToken, got_conn: *std.atomic.Value(bool), done: *std.atomic.Value(bool)) void {
            while (!got_conn.load(.acquire) and !done.load(.acquire)) {
                c_io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch return;
            }
            if (done.load(.acquire)) return;
            c_io.sleep(std.Io.Duration.fromMilliseconds(25), .awake) catch {};
            tok.cancel();
        }
    };
    const cancel_thr = try std.Thread.spawn(.{}, Canceler.run, .{ io, &token, &accepted, &stop });
    defer {
        stop.store(true, .release);
        cancel_thr.join();
    }

    var wire: [512]u8 = undefined;
    var resp: [512]u8 = undefined;
    const start_ns = std.Io.Clock.awake.now(io).nanoseconds;
    try std.testing.expectError(error.Canceled, requestHttp1(io, listener.bound_addr, .{
        .method = .GET,
        .path = "/cancel-me",
        .host = "127.0.0.1",
        .enforce_ssrf = false,
        .read_timeout_ms = 5_000,
        .write_timeout_ms = 5_000,
        .total_timeout_ms = 5_000,
        .cancel_token = &token,
    }, &wire, &resp));
    const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - start_ns, std.time.ns_per_ms);
    try std.testing.expect(elapsed_ms < 1_000);

    // Pre-canceled token aborts dial immediately without connecting.
    try std.testing.expectError(error.Canceled, core_io.os_driver.TcpStream.connectBounded(io, listener.bound_addr, null, &token));
    try std.testing.expectError(error.Canceled, requestHttp1(io, listener.bound_addr, .{
        .method = .GET,
        .path = "/pre-canceled",
        .host = "127.0.0.1",
        .enforce_ssrf = false,
        .cancel_token = &token,
    }, &wire, &resp));

    // Extreme maxInt(i96) deadline never panics on millisecond rounding.
    var live_conn = try core_io.os_driver.TcpStream.connectBounded(io, listener.bound_addr, std.math.maxInt(i96), null);
    live_conn.close(io);

    for (0..40) |_| {
        if (peer_saw_eof.load(.acquire)) break;
        try io.sleep(std.Io.Duration.fromMilliseconds(10), .awake);
    }
    try std.testing.expect(peer_saw_eof.load(.acquire));
}

test "executeOnTransport and readResponseHeadOnTransport enforce cancel_token and idle_timeout_ms" {
    const DummyTransport = struct {
        writes: usize = 0,
        reads: usize = 0,
        cancel_after_write: ?*CancelToken = null,
        sleep_ms_on_read: u32 = 0,
        io: std.Io,

        fn writeAll(ctx_raw: *anyopaque, _: []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx_raw));
            self.writes += 1;
            if (self.cancel_after_write) |tok| tok.cancel();
        }

        fn read(ctx_raw: *anyopaque, buf: []u8) anyerror!usize {
            const self: *@This() = @ptrCast(@alignCast(ctx_raw));
            self.reads += 1;
            if (self.sleep_ms_on_read > 0) {
                self.io.sleep(std.Io.Duration.fromMilliseconds(self.sleep_ms_on_read), .awake) catch {};
            }
            const msg = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
            const n = @min(buf.len, msg.len);
            @memcpy(buf[0..n], msg[0..n]);
            return n;
        }

        fn transport(self: *@This()) Transport {
            return .{ .ctx = self, .writeAllFn = writeAll, .readFn = read };
        }
    };

    const io = std.testing.io;
    var wire: [256]u8 = undefined;
    var resp: [256]u8 = undefined;

    // 1. Pre-canceled token aborts before the first transport callback.
    var pre_canceled = CancelToken{};
    pre_canceled.cancel();
    var d1 = DummyTransport{ .io = io };
    try std.testing.expectError(error.Canceled, readResponseHeadOnTransport(d1.transport(), .{
        .method = .GET,
        .path = "/",
        .host = "example.com",
        .cancel_token = &pre_canceled,
    }, &wire, &resp));
    try std.testing.expectEqual(@as(usize, 0), d1.writes);
    try std.testing.expectEqual(@as(usize, 0), d1.reads);

    // 2. Cancellation triggered during write aborts before read.
    var mid_cancel = CancelToken{};
    var d2 = DummyTransport{ .io = io, .cancel_after_write = &mid_cancel };
    try std.testing.expectError(error.Canceled, executeOnTransport(d2.transport(), .{
        .method = .GET,
        .path = "/",
        .host = "example.com",
        .cancel_token = &mid_cancel,
    }, &wire, &resp));
    try std.testing.expectEqual(@as(usize, 1), d2.writes);
    try std.testing.expectEqual(@as(usize, 0), d2.reads);

    // 3. Stalled custom transport read callback triggers error.IdleTimeout.
    var d3 = DummyTransport{ .io = io, .sleep_ms_on_read = 120 };
    try std.testing.expectError(error.IdleTimeout, executeOnTransport(d3.transport(), .{
        .method = .GET,
        .path = "/",
        .host = "example.com",
        .idle_timeout_ms = 40,
    }, &wire, &resp));
}

test "requestTls13 enforces idle_timeout_ms and CancelToken during stalled TLS negotiation" {
    if (!build_options.enable_tls) return error.SkipZigTest;
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
    var listener_closed = false;
    defer if (!listener_closed) listener.close(io);

    var stop = std.atomic.Value(bool).init(false);
    var accepted_count = std.atomic.Value(u32).init(0);
    const SilentTlsPeer = struct {
        fn run(
            srv_io: std.Io,
            l: *core_io.os_driver.TcpListener,
            done: *std.atomic.Value(bool),
            accepted: *std.atomic.Value(u32),
        ) void {
            _ = l.setListenerNonBlocking();
            for (0..2) |_| {
                var accepted_peer: ?core_io.os_driver.TcpStream = null;
                while (!done.load(.acquire)) {
                    accepted_peer = l.acceptIfReady() catch return;
                    if (accepted_peer != null) break;
                    srv_io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch return;
                }
                var peer = accepted_peer orelse return;
                defer peer.close(srv_io);
                _ = peer.setNonBlocking();
                _ = accepted.fetchAdd(1, .acq_rel);
                var buf: [512]u8 = undefined;
                while (!done.load(.acquire)) {
                    srv_io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch break;
                    if (peer.recvNonBlocking(&buf) == .eof) break;
                }
            }
        }
    };
    const thr = try std.Thread.spawn(.{}, SilentTlsPeer.run, .{ io, &listener, &stop, &accepted_count });
    defer {
        stop.store(true, .release);
        thr.join();
        if (!listener_closed) {
            listener.close(io);
            listener_closed = true;
        }
    }

    var wire: [512]u8 = undefined;
    var resp: [512]u8 = undefined;

    // 1. Stalled TLS handshake hits IdleTimeout.
    const start_ns = std.Io.Clock.awake.now(io).nanoseconds;
    try std.testing.expectError(error.IdleTimeout, requestTls13(io, listener.bound_addr, .{
        .server_name = "localhost",
        .verify_peer = false,
        .request = .{
            .method = .GET,
            .path = "/tls-idle",
            .host = "localhost",
            .enforce_ssrf = false,
            .read_timeout_ms = 5_000,
            .write_timeout_ms = 5_000,
            .total_timeout_ms = 5_000,
            .idle_timeout_ms = 100,
        },
    }, &wire, &resp));
    const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - start_ns, std.time.ns_per_ms);
    try std.testing.expect(elapsed_ms < 1_500);

    // 2. Explicit CancelToken aborts stalled TLS handshake promptly.
    var token = CancelToken{};
    const Canceler = struct {
        fn run(c_io: std.Io, tok: *CancelToken, accepted: *std.atomic.Value(u32), done: *std.atomic.Value(bool)) void {
            while (accepted.load(.acquire) < 2 and !done.load(.acquire)) {
                c_io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch return;
            }
            if (done.load(.acquire)) return;
            c_io.sleep(std.Io.Duration.fromMilliseconds(25), .awake) catch {};
            tok.cancel();
        }
    };
    const cancel_thr = try std.Thread.spawn(.{}, Canceler.run, .{ io, &token, &accepted_count, &stop });
    defer {
        stop.store(true, .release);
        cancel_thr.join();
    }

    const cancel_start = std.Io.Clock.awake.now(io).nanoseconds;
    try std.testing.expectError(error.Canceled, requestTls13(io, listener.bound_addr, .{
        .server_name = "localhost",
        .verify_peer = false,
        .request = .{
            .method = .GET,
            .path = "/tls-cancel",
            .host = "localhost",
            .enforce_ssrf = false,
            .read_timeout_ms = 5_000,
            .write_timeout_ms = 5_000,
            .total_timeout_ms = 5_000,
            .cancel_token = &token,
        },
    }, &wire, &resp));
    const cancel_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - cancel_start, std.time.ns_per_ms);
    try std.testing.expect(cancel_ms < 1_000);
}

test "requestTls13 requires TLS close_notify for close-delimited responses and rejects raw TCP EOF" {
    if (!build_options.enable_tls) return error.SkipZigTest;
    const io = std.testing.io;
    var ca = try pki.x509.generateCa("client-eof-ca", null, 1, 3600);
    defer ca.deinit();
    var leaf = try pki.x509.issueLeaf(&ca, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 200, 3600);
    defer leaf.deinit();

    const CloseDelimitSrv = struct {
        io: std.Io,
        listener: *core_io.os_driver.TcpListener,
        leaf: *pki.x509.KeyCertPair,
        send_close_notify: bool,

        fn run(ctx: @This()) void {
            const ssl_ctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return;
            defer c.SSL_CTX_free(ssl_ctx);
            if (c.SSL_CTX_use_certificate(ssl_ctx, @ptrCast(@alignCast(ctx.leaf.cert))) != 1) return;
            if (c.SSL_CTX_use_PrivateKey(ssl_ctx, @ptrCast(@alignCast(ctx.leaf.pkey))) != 1) return;
            var peer = ctx.listener.accept(ctx.io) catch return;
            defer peer.close(ctx.io);
            const ssl = c.SSL_new(ssl_ctx) orelse return;
            defer c.SSL_free(ssl);
            var int_bio: ?*c.BIO = null;
            var net_bio_opt: ?*c.BIO = null;
            if (c.BIO_new_bio_pair(&int_bio, 32 * 1024, &net_bio_opt, 32 * 1024) != 1) return;
            const net_bio = net_bio_opt orelse return;
            defer _ = c.BIO_free(net_bio);
            c.SSL_set_bio(ssl, int_bio, int_bio);
            var tctx = TlsTransportCtx.fromBudget(&peer, ssl, net_bio, TransferBudget.init(ctx.io, .{ .read_timeout_ms = 3_000, .write_timeout_ms = 3_000 }));
            if (!peer.setNonBlocking()) return;
            while (true) {
                const rc = c.SSL_accept(ssl);
                tctx.flushNetBio(null, true, null) catch return;
                if (rc == 1) break;
                const ssl_err = c.SSL_get_error(ssl, rc);
                if (ssl_err == c.SSL_ERROR_WANT_WRITE) continue;
                if (ssl_err == c.SSL_ERROR_WANT_READ) {
                    const pulled = tctx.pullAvailableCiphertext() catch return;
                    if (pulled) continue;
                    if (tctx.peer_eof or tctx.rx_err) return;
                    peer.waitReady(ctx.io, true, false, tctx.budgetView().effectiveReadDeadline(), null) catch return;
                    _ = tctx.pullAvailableCiphertext() catch return;
                    continue;
                }
                return;
            }
            var req_buf: [512]u8 = undefined;
            const n = TlsTransportCtx.read(&tctx, &req_buf) catch 0;
            if (n > 0) {
                const resp = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nclose-delimited-ok";
                TlsTransportCtx.writeAll(&tctx, resp) catch {};
            }
            if (ctx.send_close_notify) {
                tctx.shutdownBestEffort();
            }
        }
    };

    var wire: [1024]u8 = undefined;
    var rbuf: [1024]u8 = undefined;

    // 1. Raw TCP FIN without TLS close_notify must fail with error.TlsReadFailed.
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
        defer listener.close(io);
        const th = try std.Thread.spawn(.{}, CloseDelimitSrv.run, .{CloseDelimitSrv{
            .io = io,
            .listener = &listener,
            .leaf = &leaf,
            .send_close_notify = false,
        }});
        defer th.join();

        try std.testing.expectError(error.TlsReadFailed, requestTls13(io, listener.bound_addr, .{
            .verify_peer = false,
            .request = .{ .enforce_ssrf = false, .read_timeout_ms = 2_000, .total_timeout_ms = 5_000 },
        }, &wire, &rbuf));
    }

    // 2. Clean TLS close_notify completes the close-delimited response with status 200.
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
        defer listener.close(io);
        const th = try std.Thread.spawn(.{}, CloseDelimitSrv.run, .{CloseDelimitSrv{
            .io = io,
            .listener = &listener,
            .leaf = &leaf,
            .send_close_notify = true,
        }});
        defer th.join();

        const resp = try requestTls13(io, listener.bound_addr, .{
            .verify_peer = false,
            .request = .{ .enforce_ssrf = false, .read_timeout_ms = 2_000, .total_timeout_ms = 5_000 },
        }, &wire, &rbuf);
        try std.testing.expectEqual(@as(u16, 200), resp.status);
        try std.testing.expectEqualStrings("close-delimited-ok", resp.body);
    }
}

test "requestTls13 reads multi-record early 413 response while upload socket is backpressured" {
    if (builtin.os.tag == .windows or !build_options.enable_tls) return error.SkipZigTest;
    const io = std.testing.io;

    var ca = try pki.x509.generateCa("client-413-ca", null, 1, 3600);
    defer ca.deinit();
    var leaf = try pki.x509.issueLeaf(&ca, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 201, 3600);
    defer leaf.deinit();

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
    defer listener.close(io);

    const body_len: usize = 20 * 1024;
    const ServerCtx = struct {
        io: std.Io,
        listener: *core_io.os_driver.TcpListener,
        leaf: *pki.x509.KeyCertPair,

        fn run(ctx: *@This()) void {
            const ssl_ctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return;
            defer c.SSL_CTX_free(ssl_ctx);
            _ = c.SSL_CTX_set_min_proto_version(ssl_ctx, c.TLS1_3_VERSION);
            if (c.SSL_CTX_use_certificate(ssl_ctx, @ptrCast(@alignCast(ctx.leaf.cert))) != 1) return;
            if (c.SSL_CTX_use_PrivateKey(ssl_ctx, @ptrCast(@alignCast(ctx.leaf.pkey))) != 1) return;

            var conn = ctx.listener.accept(ctx.io) catch return;
            defer conn.close(ctx.io);

            const ssl = c.SSL_new(ssl_ctx) orelse return;
            defer c.SSL_free(ssl);
            var int_bio: ?*c.BIO = null;
            var net_bio_opt: ?*c.BIO = null;
            if (c.BIO_new_bio_pair(&int_bio, 32 * 1024, &net_bio_opt, 32 * 1024) != 1) return;
            const net_bio = net_bio_opt orelse return;
            defer _ = c.BIO_free(net_bio);
            c.SSL_set_bio(ssl, int_bio, int_bio);

            _ = conn.setNonBlocking();
            var raw_buf: [16 * 1024]u8 = undefined;
            const dl = computeDeadlineFromTimeoutMs(ctx.io, 5_000);
            while (true) {
                const rc = c.SSL_accept(ssl);
                while (c.BIO_ctrl_pending(net_bio) > 0) {
                    const out_n = c.BIO_read(net_bio, &raw_buf, raw_buf.len);
                    if (out_n <= 0) break;
                    var off: usize = 0;
                    const total: usize = @intCast(out_n);
                    while (off < total) {
                        switch (conn.sendNonBlocking(raw_buf[off..total])) {
                            .bytes => |sent| off += sent,
                            .would_block => conn.waitReady(ctx.io, false, true, dl, null) catch return,
                            .err => return,
                        }
                    }
                }
                if (rc == 1) break;
                const err = c.SSL_get_error(ssl, rc);
                if (err == c.SSL_ERROR_WANT_WRITE) continue;
                if (err == c.SSL_ERROR_WANT_READ) {
                    const space = c.BIO_ctrl_get_write_guarantee(net_bio);
                    if (space == 0) return;
                    switch (conn.recvNonBlocking(raw_buf[0..@min(raw_buf.len, space)])) {
                        .bytes => |n| {
                            if (n > 0) _ = c.BIO_write(net_bio, &raw_buf, @intCast(n));
                        },
                        .would_block => conn.waitReady(ctx.io, true, false, dl, null) catch return,
                        .eof, .err => return,
                    }
                    continue;
                }
                return;
            }

            // Do not drain the client's 4 MiB upload body; let the client's send buffer fill,
            // then send a multi-record (>16 KiB) 413 response so follow-up reads must run while
            // upload ciphertext remains queued on the client side.
            ctx.io.sleep(std.Io.Duration.fromMilliseconds(80), .awake) catch {};

            var resp_head: [128]u8 = undefined;
            const head = std.fmt.bufPrint(
                &resp_head,
                "HTTP/1.1 413 Payload Too Large\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
                .{body_len},
            ) catch return;
            var payload: [body_len]u8 = @splat('R');

            const parts = [_][]const u8{ head, &payload };
            for (parts) |part| {
                var off: usize = 0;
                while (off < part.len) {
                    const wn = c.SSL_write(ssl, part.ptr + off, @intCast(@min(part.len - off, 8192)));
                    while (c.BIO_ctrl_pending(net_bio) > 0) {
                        const out_n = c.BIO_read(net_bio, &raw_buf, raw_buf.len);
                        if (out_n <= 0) break;
                        var boff: usize = 0;
                        const total: usize = @intCast(out_n);
                        while (boff < total) {
                            switch (conn.sendNonBlocking(raw_buf[boff..total])) {
                                .bytes => |sent| boff += sent,
                                .would_block => conn.waitReady(ctx.io, false, true, dl, null) catch return,
                                .err => return,
                            }
                        }
                    }
                    if (wn > 0) {
                        off += @intCast(wn);
                    } else {
                        const err = c.SSL_get_error(ssl, wn);
                        if (err == c.SSL_ERROR_WANT_WRITE) continue;
                        return;
                    }
                }
            }
            _ = c.SSL_shutdown(ssl);
            while (c.BIO_ctrl_pending(net_bio) > 0) {
                const out_n = c.BIO_read(net_bio, &raw_buf, raw_buf.len);
                if (out_n <= 0) break;
                var boff: usize = 0;
                const total: usize = @intCast(out_n);
                while (boff < total) {
                    switch (conn.sendNonBlocking(raw_buf[boff..total])) {
                        .bytes => |sent| boff += sent,
                        .would_block => break,
                        .err => return,
                    }
                }
            }
        }
    };

    var sctx = ServerCtx{ .io = io, .listener = &listener, .leaf = &leaf };
    var th = try std.Thread.spawn(.{}, ServerCtx.run, .{&sctx});
    defer th.join();

    const upload_buf = try std.testing.allocator.alloc(u8, 4 * 1024 * 1024);
    defer std.testing.allocator.free(upload_buf);
    @memset(upload_buf, 'U');
    var fixed_reader = std.Io.Reader.fixed(upload_buf);

    var resp_buf: [body_len + 4096]u8 = undefined;
    var wire_scratch: [4096]u8 = undefined;
    const resp = try requestTls13(
        io,
        listener.bound_addr,
        .{
            .verify_peer = false,
            .request = .{
                .method = .POST,
                .host = "localhost",
                .path = "/upload",
                .upload = .{
                    .reader = &fixed_reader,
                    .length = upload_buf.len,
                },
                .enforce_ssrf = false,
                .read_timeout_ms = 2_000,
                .write_timeout_ms = 2_000,
                .total_timeout_ms = 5_000,
                .max_body_bytes = body_len,
            },
        },
        &wire_scratch,
        &resp_buf,
    );
    try std.testing.expectEqual(@as(u16, 413), resp.status);
    try std.testing.expectEqual(body_len, resp.body.len);
    try std.testing.expect(std.mem.allEqual(u8, resp.body, 'R'));
}
