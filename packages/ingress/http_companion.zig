//! Companion plain-HTTP/1.1 listener (typically `:80`) for ACME HTTP-01
//! challenge responses (`/.well-known/acme-challenge/<token>`) and HTTPS
//! redirects (`308 Permanent Redirect`).
//!
//! Runs synchronously in bounded, non-blocking ticks on the main ingress event
//! loop thread so it shares zero locks with `TlsPump` and never stalls public
//! TLS traffic on slow or silent plain-HTTP peers.

const std = @import("std");
const core_io = @import("core_io");
const acme = @import("acme");
const http_wire = @import("http_wire");
const http_server = @import("http_server");
const state = @import("server_state.zig");

pub const max_accepts_per_tick: usize = 8;
pub const max_peers: usize = 16;
pub const max_io_iters_per_tick: usize = 16;
pub const req_buf_bytes: usize = 8_192;
pub const tx_buf_bytes: usize = 4_096;
pub const location_buf_bytes: usize = 2_048;
pub const peer_io_timeout_ms: i64 = 2_000;
pub const peer_drain_timeout_ms: i64 = 100;
pub const peer_drain_bytes_max: usize = 64 * 1024;

/// Parses a `host:port` bind specification for the companion plain-HTTP
/// listener (`0.0.0.0:80`, `127.0.0.1:8080`, `localhost:8080`, `[::]:80`,
/// `[::1]:8080`).
pub fn parseListenAddr(spec: []const u8) error{InvalidHttpListenAddress}!std.Io.net.IpAddress {
    if (spec.len == 0) return error.InvalidHttpListenAddress;

    var host: []const u8 = undefined;
    var port_str: []const u8 = undefined;
    var is_bracketed = false;

    if (spec[0] == '[') {
        const close = std.mem.indexOfScalar(u8, spec, ']') orelse return error.InvalidHttpListenAddress;
        if (close + 2 > spec.len or spec[close + 1] != ':') return error.InvalidHttpListenAddress;
        host = spec[1..close];
        port_str = spec[close + 2 ..];
        is_bracketed = true;
    } else {
        const colon = std.mem.lastIndexOfScalar(u8, spec, ':') orelse return error.InvalidHttpListenAddress;
        host = spec[0..colon];
        port_str = spec[colon + 1 ..];
    }

    if (host.len == 0 or port_str.len == 0) return error.InvalidHttpListenAddress;
    const port = std.fmt.parseInt(u16, port_str, 10) catch return error.InvalidHttpListenAddress;

    if (!is_bracketed and std.ascii.eqlIgnoreCase(host, "localhost")) {
        return .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = port } };
    }

    if (is_bracketed) {
        const ip6 = std.Io.net.Ip6Address.parse(host, port) catch return error.InvalidHttpListenAddress;
        return .{ .ip6 = ip6 };
    }

    const ip4 = std.Io.net.Ip4Address.parse(host, port) catch return error.InvalidHttpListenAddress;
    return .{ .ip4 = ip4 };
}

/// Extracts and validates the host portion (stripping any valid `:port` suffix)
/// from an HTTP `Host` header for safe inclusion in an `https://` `Location`
/// header. Returns `null` if the host is empty, malformed, or contains
/// characters that could break URL or header framing.
pub fn extractRedirectHost(raw_host: []const u8) ?[]const u8 {
    const trimmed = std.mem.trim(u8, raw_host, " \t");
    if (trimmed.len == 0 or trimmed.len > 260) return null;

    var host_part: []const u8 = trimmed;
    if (trimmed[0] == '[') {
        const close = std.mem.indexOfScalar(u8, trimmed, ']') orelse return null;
        if (close <= 1) return null;
        host_part = trimmed[0 .. close + 1];
        const rest = trimmed[close + 1 ..];
        if (rest.len > 0) {
            if (rest[0] != ':' or rest.len < 2) return null;
            const parsed_port = std.fmt.parseInt(u16, rest[1..], 10) catch return null;
            if (parsed_port == 0) return null;
        }
        for (host_part[1 .. host_part.len - 1]) |ch| {
            const ok = (ch >= '0' and ch <= '9') or
                (ch >= 'a' and ch <= 'f') or
                (ch >= 'A' and ch <= 'F') or
                ch == ':' or ch == '.';
            if (!ok) return null;
        }
        return host_part;
    }

    if (std.mem.indexOfScalar(u8, trimmed, ':')) |colon| {
        if (std.mem.indexOfScalar(u8, trimmed[colon + 1 ..], ':') != null) return null;
        host_part = trimmed[0..colon];
        const port_slice = trimmed[colon + 1 ..];
        if (port_slice.len == 0) return null;
        const parsed_port = std.fmt.parseInt(u16, port_slice, 10) catch return null;
        if (parsed_port == 0) return null;
    }

    if (host_part.len == 0 or host_part.len > 253) return null;
    for (host_part) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or
            (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or
            ch == '.' or ch == '-';
        if (!ok) return null;
    }
    if (host_part[0] == '.' or host_part[0] == '-') return null;
    return host_part;
}

/// Formats an `https://` redirect `Location` URL for `raw_host`, `https_port`,
/// and origin-form `target`. Omits `:443` when `https_port == 443`.
pub fn formatHttpsLocation(
    raw_host: []const u8,
    https_port: u16,
    target: []const u8,
    out_buf: []u8,
) error{ InvalidHost, InvalidTarget, TargetTooLong }![]const u8 {
    const host = extractRedirectHost(raw_host) orelse return error.InvalidHost;
    if (target.len == 0 or target[0] != '/') return error.InvalidTarget;
    for (target) |ch| {
        if (ch <= 0x20 or ch == 0x7f) return error.InvalidTarget;
    }

    if (https_port == 443 or https_port == 0) {
        return std.fmt.bufPrint(out_buf, "https://{s}{s}", .{ host, target }) catch error.TargetTooLong;
    }
    return std.fmt.bufPrint(out_buf, "https://{s}:{d}{s}", .{ host, https_port, target }) catch error.TargetTooLong;
}

const PeerPhase = enum {
    reading,
    writing,
    draining,
};

const PeerSlot = struct {
    active: bool = false,
    phase: PeerPhase = .reading,
    sock: core_io.poller.SocketHandle = core_io.poller.invalid_socket,
    deadline_ns: i96 = 0,
    req_buf: [req_buf_bytes]u8 = undefined,
    req_len: usize = 0,
    tx_buf: [tx_buf_bytes]u8 = undefined,
    tx_len: usize = 0,
    tx_off: usize = 0,
    drained_bytes: usize = 0,

    fn reset(self: *PeerSlot) void {
        if (core_io.poller.isValid(self.sock)) {
            core_io.poller.closeSocket(self.sock);
        }
        self.active = false;
        self.phase = .reading;
        self.sock = core_io.poller.invalid_socket;
        self.deadline_ns = 0;
        self.req_len = 0;
        self.tx_len = 0;
        self.tx_off = 0;
        self.drained_bytes = 0;
    }
};

pub const Storage = struct {
    slots: [max_peers]PeerSlot = @splat(.{}),

    pub fn closeAll(self: *Storage) void {
        for (&self.slots) |*slot| {
            slot.reset();
        }
    }
};

var default_storage: Storage = .{};
var default_storage_in_use: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);

pub const HttpCompanionListener = struct {
    tcp: ?core_io.os_driver.TcpListener = null,
    bound_port: u16 = 0,
    https_port: u16 = 443,
    storage: *Storage = &default_storage,
    owns_default_storage: bool = false,

    /// Binds a companion plain-HTTP listener backed by the process-wide static
    /// storage pool. Returns `error.DefaultStorageInUse` if another listener
    /// created via `bind` is already active; callers needing multiple
    /// concurrent listeners should use `bindWithStorage` with separate
    /// `Storage` instances.
    pub fn bind(io: std.Io, spec: []const u8, https_port: u16) !HttpCompanionListener {
        if (default_storage_in_use.cmpxchgStrong(false, true, .acq_rel, .acquire) != null) {
            return error.DefaultStorageInUse;
        }
        errdefer default_storage_in_use.store(false, .release);
        var listener = try bindWithStorage(io, spec, https_port, &default_storage);
        listener.owns_default_storage = true;
        return listener;
    }

    pub fn bindWithStorage(io: std.Io, spec: []const u8, https_port: u16, storage: *Storage) !HttpCompanionListener {
        const ip = try parseListenAddr(spec);
        var listener = try core_io.os_driver.TcpListener.bindIp(io, ip, 64);
        errdefer listener.close(io);
        _ = listener.setListenerNonBlocking();
        storage.closeAll();
        return .{
            .tcp = listener,
            .bound_port = listener.bound_addr.port,
            .https_port = https_port,
            .storage = storage,
            .owns_default_storage = false,
        };
    }

    /// Adopts an already-bound TCP listening descriptor (from systemd
    /// `LISTEN_FDS` / `LISTEN_FDNAMES`) backed by the process-wide static
    /// storage pool.
    pub fn adoptInheritedFd(fd: i32, port: u16, https_port: u16) !HttpCompanionListener {
        if (default_storage_in_use.cmpxchgStrong(false, true, .acq_rel, .acquire) != null) {
            return error.DefaultStorageInUse;
        }
        errdefer default_storage_in_use.store(false, .release);
        var listener = try adoptInheritedFdWithStorage(fd, port, https_port, &default_storage);
        listener.owns_default_storage = true;
        return listener;
    }

    pub fn adoptInheritedFdWithStorage(fd: i32, port: u16, https_port: u16, storage: *Storage) !HttpCompanionListener {
        if (comptime @import("builtin").os.tag == .windows) return error.InvalidHttpListenAddress;
        const kind = core_io.listen_fds.classifySocketPosix(fd);
        if (!kind.isTcp()) return error.InvalidHttpListenAddress;
        const resolved_port = core_io.listen_fds.queryBoundPortPosix(fd, port);
        var listener = core_io.os_driver.TcpListener.fromInheritedFd(
            @intCast(fd),
            .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = resolved_port },
        );
        _ = listener.setListenerNonBlocking();
        storage.closeAll();
        return .{
            .tcp = listener,
            .bound_port = resolved_port,
            .https_port = https_port,
            .storage = storage,
            .owns_default_storage = false,
        };
    }

    /// Stops accepting new plain-HTTP connections while allowing already
    /// accepted peers to finish writing their responses during drain.
    pub fn stopAccepting(self: *HttpCompanionListener, io: std.Io) void {
        if (self.tcp) |*t| {
            t.close(io);
            self.tcp = null;
        }
    }

    pub fn deinit(self: *HttpCompanionListener, io: std.Io) void {
        self.stopAccepting(io);
        self.storage.closeAll();
        if (self.owns_default_storage) {
            self.owns_default_storage = false;
            default_storage_in_use.store(false, .release);
        }
    }

    pub fn hasActivePeers(self: *const HttpCompanionListener) bool {
        for (&self.storage.slots) |*slot| {
            if (slot.active) return true;
        }
        return false;
    }

    fn allocSlot(self: *HttpCompanionListener) ?*PeerSlot {
        for (&self.storage.slots) |*slot| {
            if (!slot.active) return slot;
        }
        return null;
    }

    fn hasFreeSlot(self: *const HttpCompanionListener) bool {
        for (&self.storage.slots) |*slot| {
            if (!slot.active) return true;
        }
        return false;
    }

    /// Reclaims timed-out peers, accepts queued connections when slots are
    /// available, and advances pending reads, writes, and half-close drains
    /// without blocking.
    pub fn tick(
        self: *HttpCompanionListener,
        io: std.Io,
        http01_responder: ?*acme.rfc8555.Http01Responder,
    ) void {
        const now_ns = std.Io.Clock.awake.now(io).nanoseconds;

        // First advance existing peers and reclaim expired slots so new
        // connections are never accepted and dropped when slots are full.
        for (&self.storage.slots) |*slot| {
            if (!slot.active) continue;
            if (now_ns >= slot.deadline_ns) {
                if (slot.phase == .reading) {
                    queueSimpleResponse(slot, 408, "Request Timeout", "text/plain", "request timeout", &.{}, false);
                    _ = core_io.poller.sendNonBlocking(slot.sock, slot.tx_buf[0..slot.tx_len]);
                }
                slot.reset();
                continue;
            }
            if (slot.phase == .reading) {
                self.advanceRead(slot, http01_responder, now_ns);
            }
            if (slot.active and slot.phase == .writing) {
                advanceWrite(slot, now_ns);
            }
            if (slot.active and slot.phase == .draining) {
                advanceDrain(slot);
            }
        }

        if (self.tcp) |*tcp_listener| {
            const lfd = tcp_listener.handle();
            if (core_io.poller.isValid(lfd)) {
                var accepted: usize = 0;
                while (accepted < max_accepts_per_tick and self.hasFreeSlot()) : (accepted += 1) {
                    const peer = switch (core_io.poller.acceptPeerNonBlocking(lfd)) {
                        .accepted => |p| p.handle,
                        .would_block, .err => break,
                    };
                    const slot = self.allocSlot() orelse {
                        core_io.poller.closeSocket(peer);
                        break;
                    };
                    slot.active = true;
                    slot.phase = .reading;
                    slot.sock = peer;
                    slot.deadline_ns = now_ns + peer_io_timeout_ms * std.time.ns_per_ms;
                    slot.req_len = 0;
                    slot.tx_len = 0;
                    slot.tx_off = 0;
                    slot.drained_bytes = 0;
                    self.advanceRead(slot, http01_responder, now_ns);
                    if (slot.active and slot.phase == .writing) {
                        advanceWrite(slot, now_ns);
                    }
                    if (slot.active and slot.phase == .draining) {
                        advanceDrain(slot);
                    }
                }
            }
        }
    }

    fn advanceRead(
        self: *const HttpCompanionListener,
        slot: *PeerSlot,
        http01_responder: ?*acme.rfc8555.Http01Responder,
        now_ns: i96,
    ) void {
        var iters: usize = 0;
        while (iters < max_io_iters_per_tick) : (iters += 1) {
            if (std.mem.indexOf(u8, slot.req_buf[0..slot.req_len], "\r\n\r\n")) |sep| {
                self.dispatchRequest(slot, slot.req_buf[0 .. sep + 4], http01_responder, now_ns);
                return;
            }
            if (slot.req_len >= slot.req_buf.len) {
                queueSimpleResponse(slot, 431, "Request Header Fields Too Large", "text/plain", "headers too large", &.{}, false);
                return;
            }
            switch (core_io.poller.recvNonBlocking(slot.sock, slot.req_buf[slot.req_len..])) {
                .bytes => |n| {
                    slot.req_len += n;
                    if (std.mem.indexOf(u8, slot.req_buf[0..slot.req_len], "\r\n\r\n")) |sep| {
                        self.dispatchRequest(slot, slot.req_buf[0 .. sep + 4], http01_responder, now_ns);
                        return;
                    }
                },
                .would_block => return,
                .eof, .err => {
                    slot.reset();
                    return;
                },
            }
        }
    }

    fn dispatchRequest(
        self: *const HttpCompanionListener,
        slot: *PeerSlot,
        head_bytes: []const u8,
        http01_responder: ?*acme.rfc8555.Http01Responder,
        now_ns: i96,
    ) void {
        _ = state.global_requests_total.fetchAdd(1, .acq_rel);

        const parsed = http_wire.parseHttp1Head(head_bytes) catch {
            queueSimpleResponse(slot, 400, "Bad Request", "text/plain", "bad request", &.{}, false);
            return;
        };

        const is_head = parsed.method == .HEAD;
        const origin_target = parsed.originPath();
        const clean_path = http_server.route_preview.pathWithoutQuery(origin_target);
        const host_hdr = parsed.getHeader("Host");

        // Route 1: ACME HTTP-01 challenge responder. Never redirect misses to HTTPS.
        if (std.mem.startsWith(u8, clean_path, acme.rfc8555.http01_prefix)) {
            if (parsed.method != .GET and !is_head) {
                queueSimpleResponse(slot, 405, "Method Not Allowed", "text/plain", "method not allowed", &.{
                    .{ .name = "Allow", .value = "GET, HEAD" },
                    .{ .name = "Cache-Control", .value = "no-store" },
                }, false);
                return;
            }

            const now_i64: i64 = @intCast(@max(0, now_ns));
            var key_auth_copy: [acme.rfc8555.key_auth_bytes_max]u8 = undefined;
            if (http01_responder) |responder| {
                // Query as GET under responder lock so HEAD still advertises
                // the exact key-auth Content-Length without racing writers.
                const reply = responder.serveInto(.GET, clean_path, host_hdr, now_i64, &key_auth_copy);
                if (reply.status == 200) {
                    queueAcmeOk(slot, reply.body, is_head);
                    return;
                }
            } else {
                // Fallback to the ingress process's built-in ACME challenge slot
                // only when no explicit Http01Responder is wired.
                const token = clean_path[acme.rfc8555.http01_prefix.len..];
                if (token.len > 0 and std.mem.indexOfScalar(u8, token, '/') == null) {
                    var key_auth_len: usize = 0;
                    var matched = false;
                    state.lockState();
                    const expected = state.global_acme_token_buf[0..state.global_acme_token_len];
                    if (expected.len > 0 and std.mem.eql(u8, token, expected) and state.global_acme_keyauth_len <= key_auth_copy.len) {
                        key_auth_len = state.global_acme_keyauth_len;
                        @memcpy(key_auth_copy[0..key_auth_len], state.global_acme_keyauth_buf[0..key_auth_len]);
                        matched = true;
                    }
                    state.unlockState();
                    if (matched) {
                        queueAcmeOk(slot, key_auth_copy[0..key_auth_len], is_head);
                        return;
                    }
                }
            }

            queueSimpleResponse(slot, 404, "Not Found", "text/plain", "challenge not found", &.{
                .{ .name = "Cache-Control", .value = "no-store" },
            }, is_head);
            return;
        }

        // Route 2: Permanent HTTPS redirect for all other plain-HTTP requests.
        const raw_host = host_hdr orelse {
            queueSimpleResponse(slot, 400, "Bad Request", "text/plain", "missing host", &.{}, is_head);
            return;
        };

        var loc_buf: [location_buf_bytes]u8 = undefined;
        const location = formatHttpsLocation(raw_host, self.https_port, origin_target, &loc_buf) catch |err| switch (err) {
            error.TargetTooLong => {
                queueSimpleResponse(slot, 414, "URI Too Long", "text/plain", "uri too long", &.{}, is_head);
                return;
            },
            error.InvalidHost, error.InvalidTarget => {
                queueSimpleResponse(slot, 400, "Bad Request", "text/plain", "bad request", &.{}, is_head);
                return;
            },
        };

        queueSimpleResponse(slot, 308, "Permanent Redirect", "text/plain", "", &.{
            .{ .name = "Location", .value = location },
        }, is_head);
    }
};

const ExtraHeader = struct {
    name: []const u8,
    value: []const u8,
};

fn queueAcmeOk(slot: *PeerSlot, key_auth: []const u8, is_head: bool) void {
    const body = if (is_head) "" else key_auth;
    const written = std.fmt.bufPrint(
        &slot.tx_buf,
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
        .{ key_auth.len, body },
    ) catch {
        queueSimpleResponse(slot, 500, "Internal Server Error", "text/plain", "response too large", &.{}, is_head);
        return;
    };
    slot.tx_len = written.len;
    slot.tx_off = 0;
    slot.phase = .writing;
}

fn queueSimpleResponse(
    slot: *PeerSlot,
    status: u16,
    reason: []const u8,
    content_type: []const u8,
    body: []const u8,
    extra: []const ExtraHeader,
    is_head: bool,
) void {
    var pos: usize = 0;
    const head = std.fmt.bufPrint(
        slot.tx_buf[pos..],
        "HTTP/1.1 {d} {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n",
        .{ status, reason, content_type, body.len },
    ) catch {
        slot.reset();
        return;
    };
    pos += head.len;

    for (extra) |hdr| {
        const line = std.fmt.bufPrint(slot.tx_buf[pos..], "{s}: {s}\r\n", .{ hdr.name, hdr.value }) catch {
            slot.reset();
            return;
        };
        pos += line.len;
    }

    const wire_body = if (is_head) "" else body;
    const tail = std.fmt.bufPrint(slot.tx_buf[pos..], "\r\n{s}", .{wire_body}) catch {
        slot.reset();
        return;
    };
    pos += tail.len;

    slot.tx_len = pos;
    slot.tx_off = 0;
    slot.phase = .writing;
}

fn advanceWrite(slot: *PeerSlot, now_ns: i96) void {
    var iters: usize = 0;
    while (iters < max_io_iters_per_tick and slot.tx_off < slot.tx_len) : (iters += 1) {
        switch (core_io.poller.sendNonBlocking(slot.sock, slot.tx_buf[slot.tx_off..slot.tx_len])) {
            .bytes => |n| {
                slot.tx_off += n;
            },
            .would_block => return,
            .err => {
                slot.reset();
                return;
            },
        }
    }
    if (slot.tx_off >= slot.tx_len) {
        // Half-close our write side and drain any unread request body bytes
        // briefly before closing so the kernel does not emit TCP RST over an
        // unread receive queue (e.g., 308 redirect to a POST with a body).
        core_io.poller.shutdownWrite(slot.sock);
        slot.phase = .draining;
        slot.drained_bytes = 0;
        const drain_deadline = now_ns + peer_drain_timeout_ms * std.time.ns_per_ms;
        slot.deadline_ns = @min(slot.deadline_ns, drain_deadline);
    }
}

fn advanceDrain(slot: *PeerSlot) void {
    var discard: [1024]u8 = undefined;
    var iters: usize = 0;
    while (iters < max_io_iters_per_tick) : (iters += 1) {
        switch (core_io.poller.recvNonBlocking(slot.sock, &discard)) {
            .bytes => |n| {
                slot.drained_bytes += n;
                if (slot.drained_bytes >= peer_drain_bytes_max) {
                    slot.reset();
                    return;
                }
            },
            .would_block => return,
            .eof, .err => {
                slot.reset();
                return;
            },
        }
    }
}

// ============================================================================
// Tests
// ============================================================================

test "parseListenAddr accepts IPv4, localhost, and bracketed IPv6 and rejects invalid forms" {
    const v4 = try parseListenAddr("0.0.0.0:80");
    try std.testing.expectEqual(@as(u16, 80), v4.ip4.port);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0 }, &v4.ip4.bytes);

    const lh = try parseListenAddr("localhost:8080");
    try std.testing.expectEqual(@as(u16, 8080), lh.ip4.port);
    try std.testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, &lh.ip4.bytes);

    const v6 = try parseListenAddr("[::1]:8080");
    try std.testing.expectEqual(@as(u16, 8080), v6.ip6.port);

    try std.testing.expectError(error.InvalidHttpListenAddress, parseListenAddr(""));
    try std.testing.expectError(error.InvalidHttpListenAddress, parseListenAddr("127.0.0.1"));
    try std.testing.expectError(error.InvalidHttpListenAddress, parseListenAddr("[::1]"));
    try std.testing.expectError(error.InvalidHttpListenAddress, parseListenAddr("example.com:80"));
}

test "formatHttpsLocation omits :443, preserves non-443 ports, strips existing port, and rejects invalid inputs" {
    var buf: [location_buf_bytes]u8 = undefined;

    try std.testing.expectEqualStrings(
        "https://app.example.com/hello?a=1",
        try formatHttpsLocation("app.example.com:80", 443, "/hello?a=1", &buf),
    );
    try std.testing.expectEqualStrings(
        "https://app.example.com:8443/hello",
        try formatHttpsLocation("app.example.com:8080", 8443, "/hello", &buf),
    );
    try std.testing.expectEqualStrings(
        "https://[::1]:8443/status",
        try formatHttpsLocation("[::1]:8080", 8443, "/status", &buf),
    );
    try std.testing.expectError(error.InvalidHost, formatHttpsLocation("bad host:80", 443, "/", &buf));
    try std.testing.expectError(error.InvalidHost, formatHttpsLocation("evil.com/path", 443, "/", &buf));
    try std.testing.expectError(error.InvalidTarget, formatHttpsLocation("example.com", 443, "*", &buf));
    try std.testing.expectError(error.InvalidTarget, formatHttpsLocation("example.com", 443, "/bad\r\nInject: 1", &buf));
}

fn exchangeCompanionHttp(
    io: std.Io,
    companion: *HttpCompanionListener,
    responder: ?*acme.rfc8555.Http01Responder,
    request: []const u8,
    out_buf: []u8,
) ![]const u8 {
    const addr = std.Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = companion.bound_port } };
    var conn = try core_io.os_driver.TcpStream.connectIp(io, addr);
    defer conn.close(io);
    _ = conn.setNonBlocking();

    var sent: usize = 0;
    var received: usize = 0;
    const deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + 2_000 * std.time.ns_per_ms;
    while (std.Io.Clock.awake.now(io).nanoseconds < deadline_ns) {
        if (sent < request.len) {
            switch (conn.sendNonBlocking(request[sent..])) {
                .bytes => |n| sent += n,
                .would_block => {},
                .err => return error.WriteFailed,
            }
        }
        companion.tick(io, responder);
        if (received < out_buf.len) {
            switch (conn.recvNonBlocking(out_buf[received..])) {
                .bytes => |n| received += n,
                .eof => break,
                .would_block => {},
                .err => break,
            }
        } else {
            break;
        }
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    return out_buf[0..received];
}

test "HttpCompanionListener serves ACME HTTP-01 GET/HEAD, 404 on unknown token, 405 on POST, and 308 HTTPS redirects" {
    const io = std.testing.io;
    var storage: Storage = .{};
    var companion = try HttpCompanionListener.bindWithStorage(io, "127.0.0.1:0", 8443, &storage);
    defer companion.deinit(io);

    var responder = acme.rfc8555.Http01Responder{};
    const far_future: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds) + 60 * std.time.ns_per_s);
    try responder.install("app.example.com", "tok-abc-123", "tok-abc-123.thumbprint", 1, far_future);

    var buf: [2048]u8 = undefined;

    // 1. Valid ACME HTTP-01 GET returns 200 text/plain with key authorization.
    {
        const resp = try exchangeCompanionHttp(
            io,
            &companion,
            &responder,
            "GET /.well-known/acme-challenge/tok-abc-123 HTTP/1.1\r\nHost: app.example.com:80\r\n\r\n",
            &buf,
        );
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, resp, "Content-Type: text/plain\r\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp, "Cache-Control: no-store\r\n") != null);
        try std.testing.expect(std.mem.endsWith(u8, resp, "\r\n\r\ntok-abc-123.thumbprint"));
    }

    // 2. Valid ACME HTTP-01 HEAD returns 200 with Content-Length and empty body.
    {
        const resp = try exchangeCompanionHttp(
            io,
            &companion,
            &responder,
            "HEAD /.well-known/acme-challenge/tok-abc-123 HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
            &buf,
        );
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, resp, "Content-Length: 22\r\n") != null);
        try std.testing.expect(std.mem.endsWith(u8, resp, "\r\n\r\n"));
    }

    // 3. Unknown ACME token returns 404 (never redirects to HTTPS).
    {
        const resp = try exchangeCompanionHttp(
            io,
            &companion,
            &responder,
            "GET /.well-known/acme-challenge/unknown-tok HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
            &buf,
        );
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 404 Not Found\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, resp, "Location:") == null);
    }

    // 4. HEAD error responses omit the message body while preserving Content-Length.
    {
        const resp = try exchangeCompanionHttp(
            io,
            &companion,
            &responder,
            "HEAD /.well-known/acme-challenge/unknown-tok HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
            &buf,
        );
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 404 Not Found\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, resp, "Content-Length: 19\r\n") != null);
        try std.testing.expect(std.mem.endsWith(u8, resp, "\r\n\r\n"));
    }

    // 5. POST to ACME challenge path returns 405 Method Not Allowed.
    {
        const resp = try exchangeCompanionHttp(
            io,
            &companion,
            &responder,
            "POST /.well-known/acme-challenge/tok-abc-123 HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
            &buf,
        );
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 405 Method Not Allowed\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, resp, "Allow: GET, HEAD\r\n") != null);
    }

    // 6. Regular HTTP request redirects to https://<host>:<https_port><path>.
    {
        const resp = try exchangeCompanionHttp(
            io,
            &companion,
            &responder,
            "GET /docs/intro?v=2 HTTP/1.1\r\nHost: app.example.com:80\r\n\r\n",
            &buf,
        );
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 308 Permanent Redirect\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, resp, "Location: https://app.example.com:8443/docs/intro?v=2\r\n") != null);
    }

    // 7. Absolute-form HTTP/1.1 requests redirect cleanly using originPath().
    {
        const resp = try exchangeCompanionHttp(
            io,
            &companion,
            &responder,
            "GET http://app.example.com:80/docs/abs?x=1 HTTP/1.1\r\nHost: app.example.com:80\r\n\r\n",
            &buf,
        );
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 308 Permanent Redirect\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, resp, "Location: https://app.example.com:8443/docs/abs?x=1\r\n") != null);
    }

    // 8. POST with an unread request body still receives 308 cleanly without TCP RST.
    {
        const body: [4096]u8 = @splat('x');
        var req_buf: [4800]u8 = undefined;
        const req = try std.fmt.bufPrint(
            &req_buf,
            "POST /upload HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: {d}\r\n\r\n{s}",
            .{ body.len, &body },
        );
        const resp = try exchangeCompanionHttp(io, &companion, &responder, req, &buf);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 308 Permanent Redirect\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, resp, "Location: https://app.example.com:8443/upload\r\n") != null);
    }
}

test "HttpCompanionListener fresh defaults do not serve fabricated ACME token and bind rejects overlapping default storage" {
    const io = std.testing.io;
    state.initGlobalDefaults();
    defer state.initGlobalDefaults();

    var first = try HttpCompanionListener.bind(io, "127.0.0.1:0", 443);
    defer first.deinit(io);

    try std.testing.expectError(error.DefaultStorageInUse, HttpCompanionListener.bind(io, "127.0.0.1:0", 443));

    var buf: [2048]u8 = undefined;
    const resp = try exchangeCompanionHttp(
        io,
        &first,
        null,
        "GET /.well-known/acme-challenge/tok-123 HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
        &buf,
    );
    try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 404 Not Found\r\n"));
}

test "Http01Responder.serveInto is safe under concurrent install and clear updates" {
    var responder = acme.rfc8555.Http01Responder{};
    var stop = std.atomic.Value(bool).init(false);

    const Writer = struct {
        responder: *acme.rfc8555.Http01Responder,
        stop: *const std.atomic.Value(bool),

        fn run(self: @This()) void {
            var i: u64 = 1;
            while (!self.stop.load(.acquire)) : (i += 1) {
                self.responder.install("edge.example.com", "concurrent-tok", "concurrent-tok.thumbprint", i, 1_000_000) catch {};
                _ = self.responder.clearByOrder(i);
            }
        }
    };

    const writer = try std.Thread.spawn(.{}, Writer.run, .{Writer{ .responder = &responder, .stop = &stop }});
    defer {
        stop.store(true, .release);
        writer.join();
    }

    var copy_buf: [acme.rfc8555.key_auth_bytes_max]u8 = undefined;
    var iter: usize = 0;
    while (iter < 2_000) : (iter += 1) {
        const reply = responder.serveInto(.GET, "/.well-known/acme-challenge/concurrent-tok", "edge.example.com", 500, &copy_buf);
        if (reply.status == 200) {
            try std.testing.expectEqualStrings("concurrent-tok.thumbprint", reply.body);
        } else {
            try std.testing.expectEqual(@as(u16, 404), reply.status);
        }
    }
}
