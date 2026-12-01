//! http_client: Bounded, zero-allocation outbound HTTP/1.1 client for `http://`
//! (plain TCP) and `https://` (pure-Zig `std.crypto.tls.Client`, 0 C deps).
//!
//! - All I/O buffers are caller-owned (`ClientBuffers`); responses decode into a
//!   caller-provided slice. No `std.mem.Allocator` is touched per request.
//! - `SsrfPolicy` is enforced on every resolved peer IP immediately before
//!   `connect`, so DNS rebinding cannot swap in a blocked address afterwards.
//! - Redirects are off by default (`max_redirects = 0`).
//! - Connect / read / write timeouts plus a total deadline are enforced with
//!   non-blocking sockets and `poll`.
//! - Bodies are framed strictly via `Content-Length` or the bounded
//!   `ChunkedDecoder`, capped by the response slice and `max_response_bytes`.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const Io = std.Io;
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const client = @import("root.zig");

const poller = core_io.poller;
const SocketHandle = poller.SocketHandle;
const TlsClient = std.crypto.tls.Client;

const is_windows = builtin.os.tag == .windows;

pub const url_bytes_max: u32 = 8 * 1024;
pub const resolved_addresses_max: u32 = 16;
pub const interim_responses_max: u32 = 8;
pub const redirects_max: u8 = 10;
pub const tls_buffer_len: usize = TlsClient.min_buffer_len;

pub const Scheme = enum(u8) {
    http,
    https,

    pub fn defaultPort(self: Scheme) u16 {
        return switch (self) {
            .http => 80,
            .https => 443,
        };
    }
};

pub const Url = struct {
    scheme: Scheme,
    /// Host without IPv6 brackets.
    host: []const u8,
    /// `host[:port]` exactly as written (IPv6 keeps brackets); used for `Host`.
    authority: []const u8,
    port: u16,
    /// origin-form target (`/path?query`); fragment stripped.
    target: []const u8,
    is_ipv6_literal: bool = false,
};

pub const UrlError = error{
    UrlTooLong,
    InvalidUrl,
    UnsupportedScheme,
    UserinfoNotAllowed,
    InvalidHost,
    InvalidPort,
    InvalidTarget,
};

fn isHostNameChar(ch: u8) bool {
    return switch (ch) {
        'a'...'z', 'A'...'Z', '0'...'9', '-', '.', '_' => true,
        else => false,
    };
}

/// Parses an absolute `http://` or `https://` URL without allocation. Rejects
/// userinfo (`user@host` SSRF confusion), backslashes, control bytes, spaces,
/// percent-encoded hosts, and IPv6 zone identifiers.
pub fn parseUrl(raw: []const u8) UrlError!Url {
    if (raw.len > url_bytes_max) return error.UrlTooLong;
    for (raw) |ch| {
        if (ch <= 0x20 or ch >= 0x7F or ch == '\\') return error.InvalidUrl;
    }

    const sep = std.mem.indexOf(u8, raw, "://") orelse return error.InvalidUrl;
    const scheme_str = raw[0..sep];
    const scheme: Scheme = if (std.ascii.eqlIgnoreCase(scheme_str, "http"))
        .http
    else if (std.ascii.eqlIgnoreCase(scheme_str, "https"))
        .https
    else
        return error.UnsupportedScheme;

    const rest = raw[sep + 3 ..];
    const authority_end = std.mem.indexOfAny(u8, rest, "/?#") orelse rest.len;
    const authority = rest[0..authority_end];
    if (authority.len == 0) return error.InvalidHost;
    if (std.mem.indexOfScalar(u8, authority, '@') != null) return error.UserinfoNotAllowed;

    var host: []const u8 = undefined;
    var port_str: ?[]const u8 = null;
    var is_v6 = false;
    if (authority[0] == '[') {
        const close = std.mem.indexOfScalar(u8, authority, ']') orelse return error.InvalidHost;
        host = authority[1..close];
        if (host.len < 2) return error.InvalidHost;
        for (host) |ch| {
            if (!std.ascii.isHex(ch) and ch != ':' and ch != '.') return error.InvalidHost;
        }
        is_v6 = true;
        const after = authority[close + 1 ..];
        if (after.len > 0) {
            if (after[0] != ':') return error.InvalidHost;
            port_str = after[1..];
        }
    } else {
        if (std.mem.indexOfScalar(u8, authority, ':')) |colon| {
            host = authority[0..colon];
            port_str = authority[colon + 1 ..];
        } else {
            host = authority;
        }
        if (host.len == 0 or host.len > 253) return error.InvalidHost;
        for (host) |ch| {
            if (!isHostNameChar(ch)) return error.InvalidHost;
        }
    }

    var port = scheme.defaultPort();
    if (port_str) |ps| {
        if (ps.len == 0 or ps.len > 5) return error.InvalidPort;
        var value: u32 = 0;
        for (ps) |ch| {
            if (ch < '0' or ch > '9') return error.InvalidPort;
            value = value * 10 + (ch - '0');
        }
        if (value == 0 or value > 65535) return error.InvalidPort;
        port = @intCast(value);
    }

    var target = rest[authority_end..];
    if (std.mem.indexOfScalar(u8, target, '#')) |hash| target = target[0..hash];
    if (target.len == 0) target = "/";
    if (target[0] != '/') return error.InvalidTarget;

    return .{
        .scheme = scheme,
        .host = host,
        .authority = authority,
        .port = port,
        .target = target,
        .is_ipv6_literal = is_v6,
    };
}

/// How `https://` server certificates are authenticated.
pub const TlsTrust = union(enum) {
    /// Secure default: `https://` requests fail with `error.TlsTrustNotConfigured`.
    none,
    /// Verify the chain against a caller-loaded CA bundle and the URL host name.
    /// The bundle is loaded (and owned) by the caller at setup time.
    bundle: struct {
        bundle: *std.crypto.Certificate.Bundle,
        lock: *Io.RwLock,
    },
    /// Accept a self-signed leaf (host name still verified). Testing only.
    self_signed,
    /// Skip all certificate and host verification. Never use with untrusted peers.
    insecure_no_verification,
};

pub const HttpClientConfig = struct {
    ssrf: client.SsrfPolicy = .{},
    tls_trust: TlsTrust = .none,
    /// 0 disables redirect following (the default); capped at `redirects_max`.
    max_redirects: u8 = 0,
    connect_timeout_ms: u32 = 5_000,
    read_timeout_ms: u32 = 10_000,
    write_timeout_ms: u32 = 10_000,
    /// Total wall budget per `request` call, across redirects.
    total_timeout_ms: u32 = 30_000,
    max_response_bytes: u32 = 1024 * 1024,
};

/// Caller-owned scratch for one in-flight request (~100 KiB). Reusable across
/// requests; sensitive regions are wiped after each request.
pub const ClientBuffers = struct {
    socket_read: [tls_buffer_len]u8 = undefined,
    socket_write: [tls_buffer_len]u8 = undefined,
    tls_read: [tls_buffer_len]u8 = undefined,
    tls_write: [tls_buffer_len]u8 = undefined,
    request_head: [http_wire.header_bytes_max]u8 = undefined,
    redirect_urls: [2][url_bytes_max]u8 = undefined,
};

pub const Request = struct {
    method: http_wire.Method = .GET,
    url: []const u8,
    headers: []const http_wire.Header = &.{},
    body: []const u8 = "",
};

pub const Response = struct {
    /// Header and reason slices borrow the caller's response buffer.
    head: http_wire.ParsedResponse,
    body: []const u8,
    peer: client.IpAddr,
    redirects_followed: u8 = 0,

    pub fn status(self: *const Response) u16 {
        return self.head.status;
    }

    pub fn getHeader(self: *const Response, name: []const u8) ?[]const u8 {
        return self.head.getHeader(name);
    }
};

pub const HttpClientError = error{
    Unsupported,
    SsrfBlocked,
    DnsLookupFailed,
    ConnectFailed,
    Timeout,
    ConnectionReset,
    UnexpectedEof,
    TlsTrustNotConfigured,
    TlsHandshakeFailed,
    TlsReadFailed,
    EntropyUnavailable,
    RequestTooLarge,
    ResponseTooLarge,
    TooManyRedirects,
    InsecureRedirect,
    InvalidRedirect,
} || UrlError || http_wire.EncodeError || http_wire.ResponseParseError || http_wire.ChunkedError;

const ConnError = error{ Timeout, ConnectionReset, BufferFull };

fn monotonicNs(io: Io) i64 {
    const ns = std.Io.Clock.awake.now(io).nanoseconds;
    return @intCast(@max(0, @min(ns, std.math.maxInt(i64))));
}

/// Non-blocking socket with poll-enforced per-operation timeouts and an
/// absolute deadline, exposed as `std.Io.Reader` / `std.Io.Writer` so it can
/// carry either plaintext HTTP or `std.crypto.tls.Client` records.
const Conn = struct {
    io: Io,
    fd: SocketHandle,
    deadline_ns: i64,
    read_timeout_ms: u32,
    write_timeout_ms: u32,
    last_err: ?ConnError = null,
    reader: Io.Reader,
    writer: Io.Writer,

    fn init(self: *Conn, io: Io, fd: SocketHandle, deadline_ns: i64, cfg: *const HttpClientConfig, bufs: *ClientBuffers) void {
        self.* = .{
            .io = io,
            .fd = fd,
            .deadline_ns = deadline_ns,
            .read_timeout_ms = cfg.read_timeout_ms,
            .write_timeout_ms = cfg.write_timeout_ms,
            .reader = .{
                .vtable = &.{ .stream = streamImpl, .readVec = readVecImpl },
                .buffer = &bufs.socket_read,
                .seek = 0,
                .end = 0,
            },
            .writer = .{
                .vtable = &.{ .drain = drainImpl },
                .buffer = &bufs.socket_write,
            },
        };
    }

    fn close(self: *Conn) void {
        poller.closeSocket(self.fd);
        self.fd = poller.invalid_socket;
    }

    fn budgetMs(self: *const Conn, op_timeout_ms: u32) ConnError!i32 {
        const remaining_ns = self.deadline_ns - monotonicNs(self.io);
        if (remaining_ns <= 0) return error.Timeout;
        const remaining_ms: u64 = @intCast(@divFloor(remaining_ns + 999_999, 1_000_000));
        const op_ms: u64 = if (op_timeout_ms == 0) remaining_ms else op_timeout_ms;
        return @intCast(@min(@min(op_ms, remaining_ms), std.math.maxInt(i32)));
    }

    fn waitReady(self: *const Conn, want_write: bool, op_timeout_ms: u32) ConnError!void {
        const timeout_ms = try self.budgetMs(op_timeout_ms);
        var pfd = [_]std.posix.pollfd{.{
            .fd = self.fd,
            .events = if (want_write) std.posix.POLL.OUT else std.posix.POLL.IN,
            .revents = 0,
        }};
        const ready = std.posix.poll(&pfd, timeout_ms) catch return error.ConnectionReset;
        if (ready == 0) return error.Timeout;
    }

    fn recvSome(self: *Conn, buf: []u8) ConnError!usize {
        assert(buf.len > 0);
        var attempts: u32 = 0;
        while (attempts < 1_000_000) : (attempts += 1) {
            switch (poller.recvNonBlocking(self.fd, buf)) {
                .bytes => |n| return n,
                .eof => return 0,
                .err => return error.ConnectionReset,
                .would_block => try self.waitReady(false, self.read_timeout_ms),
            }
        }
        return error.Timeout;
    }

    fn sendSome(self: *Conn, data: []const u8) ConnError!usize {
        assert(data.len > 0);
        var attempts: u32 = 0;
        while (attempts < 1_000_000) : (attempts += 1) {
            switch (poller.sendNonBlocking(self.fd, data)) {
                .bytes => |n| return n,
                .err => return error.ConnectionReset,
                .would_block => try self.waitReady(true, self.write_timeout_ms),
            }
        }
        return error.Timeout;
    }

    fn readVecImpl(io_r: *Io.Reader, data: [][]u8) Io.Reader.Error!usize {
        _ = data;
        const self: *Conn = @alignCast(@fieldParentPtr("reader", io_r));
        if (io_r.seek == io_r.end) {
            io_r.seek = 0;
            io_r.end = 0;
        }
        if (io_r.end == io_r.buffer.len) {
            self.last_err = error.BufferFull;
            return error.ReadFailed;
        }
        const n = self.recvSome(io_r.buffer[io_r.end..]) catch |err| {
            self.last_err = err;
            return error.ReadFailed;
        };
        if (n == 0) return error.EndOfStream;
        io_r.end += n;
        return 0;
    }

    fn streamImpl(io_r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        _ = w;
        _ = limit;
        var empty: [1][]u8 = .{&.{}};
        _ = try readVecImpl(io_r, &empty);
        return 0;
    }

    fn drainImpl(io_w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const self: *Conn = @alignCast(@fieldParentPtr("writer", io_w));
        const buffered = io_w.buffered();
        if (buffered.len > 0) {
            const n = self.sendSome(buffered) catch |err| {
                self.last_err = err;
                return error.WriteFailed;
            };
            return io_w.consume(n);
        }
        for (data[0 .. data.len - 1]) |chunk| {
            if (chunk.len == 0) continue;
            return self.sendSome(chunk) catch |err| {
                self.last_err = err;
                return error.WriteFailed;
            };
        }
        const pattern = data[data.len - 1];
        if (pattern.len == 0 or splat == 0) return 0;
        return self.sendSome(pattern) catch |err| {
            self.last_err = err;
            return error.WriteFailed;
        };
    }
};

fn toNetAddress(ep: client.Endpoint) Io.net.IpAddress {
    return switch (ep.ip) {
        .v4 => |a| .{ .ip4 = .{ .bytes = a, .port = ep.port } },
        .v6 => |b| .{ .ip6 = .{ .bytes = b, .port = ep.port } },
    };
}

fn fromNetAddress(addr: Io.net.IpAddress) client.Endpoint {
    return switch (addr) {
        .ip4 => |v4| .{ .ip = .{ .v4 = v4.bytes }, .port = v4.port },
        .ip6 => |v6| .{ .ip = .{ .v6 = v6.bytes }, .port = v6.port },
    };
}

/// Opens a non-blocking TCP socket and connects within `timeout_ms`.
fn connectWithTimeout(ep: client.Endpoint, timeout_ms: i32) HttpClientError!SocketHandle {
    if (comptime is_windows) return error.Unsupported;
    const posix = std.posix;
    const family: u32 = switch (ep.ip) {
        .v4 => posix.AF.INET,
        .v6 => posix.AF.INET6,
    };
    const cloexec: u32 = if (@hasDecl(posix.SOCK, "CLOEXEC")) posix.SOCK.CLOEXEC else 0;
    const sock_rc = posix.system.socket(family, posix.SOCK.STREAM | cloexec, 0);
    if (posix.errno(sock_rc) != .SUCCESS) return error.ConnectFailed;
    const fd: SocketHandle = @intCast(sock_rc);
    errdefer poller.closeSocket(fd);
    if (!poller.setNonBlocking(fd)) return error.ConnectFailed;

    const connect_rc = switch (ep.ip) {
        .v4 => |a| blk: {
            var sa: posix.sockaddr.in = .{
                .port = std.mem.nativeToBig(u16, ep.port),
                .addr = @bitCast(a),
            };
            break :blk posix.system.connect(fd, @ptrCast(&sa), @sizeOf(posix.sockaddr.in));
        },
        .v6 => |b| blk: {
            var sa: posix.sockaddr.in6 = .{
                .port = std.mem.nativeToBig(u16, ep.port),
                .flowinfo = 0,
                .addr = b,
                .scope_id = 0,
            };
            break :blk posix.system.connect(fd, @ptrCast(&sa), @sizeOf(posix.sockaddr.in6));
        },
    };
    switch (posix.errno(connect_rc)) {
        .SUCCESS => return fd,
        .INPROGRESS, .AGAIN, .INTR => {},
        else => return error.ConnectFailed,
    }

    var pfd = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.OUT, .revents = 0 }};
    const ready = posix.poll(&pfd, timeout_ms) catch return error.ConnectFailed;
    if (ready == 0) return error.Timeout;

    var so_error: i32 = 0;
    var len: posix.socklen_t = @sizeOf(i32);
    const gs_rc = posix.system.getsockopt(fd, posix.SOL.SOCKET, posix.SO.ERROR, @ptrCast(&so_error), &len);
    if (posix.errno(gs_rc) != .SUCCESS or so_error != 0) return error.ConnectFailed;

    const one: c_int = 1;
    posix.setsockopt(fd, posix.IPPROTO.TCP, posix.TCP.NODELAY, &std.mem.toBytes(one)) catch {};
    return fd;
}

pub const HttpClient = struct {
    io: Io,
    config: HttpClientConfig,
    buffers: *ClientBuffers,

    pub fn init(io: Io, buffers: *ClientBuffers, config: HttpClientConfig) HttpClient {
        assert(config.max_response_bytes > 0);
        return .{ .io = io, .config = config, .buffers = buffers };
    }

    pub fn get(self: *HttpClient, url: []const u8, response_buf: []u8) HttpClientError!Response {
        return self.request(.{ .url = url }, response_buf);
    }

    /// Performs one request (following up to `max_redirects` redirects) and
    /// decodes the response into `response_buf`. Header slices and `body` in the
    /// returned `Response` borrow `response_buf`.
    pub fn request(self: *HttpClient, req: Request, response_buf: []u8) HttpClientError!Response {
        const total_ns: i64 = @as(i64, @max(1, self.config.total_timeout_ms)) * std.time.ns_per_ms;
        const deadline_ns = monotonicNs(self.io) + total_ns;
        defer {
            std.crypto.secureZero(u8, &self.buffers.tls_read);
            std.crypto.secureZero(u8, &self.buffers.tls_write);
            std.crypto.secureZero(u8, &self.buffers.request_head);
        }

        var method = req.method;
        var body = req.body;
        var url = try parseUrl(req.url);
        var headers = req.headers;
        var filtered: [http_wire.headers_max]http_wire.Header = undefined;
        const redirect_cap = @min(self.config.max_redirects, redirects_max);
        var url_slot: u1 = 0;

        var hops: u8 = 0;
        while (true) : (hops += 1) {
            var resp = try self.exchange(&url, method, headers, body, response_buf, deadline_ns);
            resp.redirects_followed = hops;
            if (redirect_cap == 0 or !isRedirect(resp.head.status)) return resp;
            const location = resp.getHeader("Location") orelse return resp;
            if (hops >= redirect_cap) return error.TooManyRedirects;

            const next_raw = try resolveRedirect(&url, location, &self.buffers.redirect_urls[url_slot]);
            url_slot ^= 1;
            const next = parseUrl(next_raw) catch return error.InvalidRedirect;
            if (url.scheme == .https and next.scheme == .http) return error.InsecureRedirect;

            const same_origin = url.scheme == next.scheme and url.port == next.port and
                std.ascii.eqlIgnoreCase(url.host, next.host);
            if (!same_origin) headers = stripCredentialHeaders(headers, &filtered);

            const status = resp.head.status;
            if (status == 303 or ((status == 301 or status == 302) and method == .POST)) {
                if (method != .HEAD) method = .GET;
                body = "";
            }
            url = next;
        }
    }

    fn exchange(
        self: *HttpClient,
        url: *const Url,
        method: http_wire.Method,
        headers: []const http_wire.Header,
        body: []const u8,
        response_buf: []u8,
        deadline_ns: i64,
    ) HttpClientError!Response {
        if (url.scheme == .https and self.config.tls_trust == .none) return error.TlsTrustNotConfigured;

        const head = try http_wire.encodeRequestHead(&.{
            .method = method,
            .target = url.target,
            .host = url.authority,
            .headers = headers,
            .body = body,
        }, &self.buffers.request_head);

        var peer: client.Endpoint = undefined;
        const fd = try self.connectPeer(url, deadline_ns, &peer);
        var conn: Conn = undefined;
        conn.init(self.io, fd, deadline_ns, &self.config, self.buffers);
        defer conn.close();

        var resp: Response = undefined;
        switch (url.scheme) {
            .http => {
                try sendAll(&conn, &conn.writer, head, body);
                resp = try self.readResponse(&conn, null, &conn.reader, method, response_buf);
            },
            .https => {
                var tls_client = try self.handshake(&conn, url);
                try sendAll(&conn, &tls_client.writer, head, body);
                resp = try self.readResponse(&conn, &tls_client, &tls_client.reader, method, response_buf);
            },
        }
        resp.peer = peer.ip;
        return resp;
    }

    fn handshake(self: *HttpClient, conn: *Conn, url: *const Url) HttpClientError!TlsClient {
        var entropy: [TlsClient.Options.entropy_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &entropy);
        self.io.randomSecure(&entropy) catch return error.EntropyUnavailable;

        const ca: @FieldType(TlsClient.Options, "ca") = switch (self.config.tls_trust) {
            .none => return error.TlsTrustNotConfigured,
            .self_signed => .self_signed,
            .insecure_no_verification => .no_verification,
            // `failing` keeps the std OS-root rescan fallback allocation-free.
            .bundle => |b| .{ .bundle = .{
                .gpa = std.mem.Allocator.failing,
                .io = self.io,
                .lock = b.lock,
                .bundle = b.bundle,
            } },
        };
        const host: @FieldType(TlsClient.Options, "host") = switch (self.config.tls_trust) {
            .insecure_no_verification => .no_verification,
            else => .{ .explicit = url.host },
        };

        return TlsClient.init(&conn.reader, &conn.writer, .{
            .host = host,
            .ca = ca,
            .write_buffer = &self.buffers.tls_write,
            .read_buffer = &self.buffers.tls_read,
            .entropy = &entropy,
            .realtime_now = std.Io.Clock.real.now(self.io),
        }) catch {
            if (conn.last_err) |err| return mapConnError(err);
            return error.TlsHandshakeFailed;
        };
    }

    /// Resolves `url.host`, filters every candidate through `SsrfPolicy`, and
    /// connects to the first reachable allowed address.
    fn connectPeer(self: *HttpClient, url: *const Url, deadline_ns: i64, peer: *client.Endpoint) HttpClientError!SocketHandle {
        var candidates: [resolved_addresses_max]client.Endpoint = undefined;
        const resolved = try self.resolve(url, &candidates);

        var ordered_buf: [resolved_addresses_max]client.Endpoint = undefined;
        const ordered = client.interleaveHappyEyeballs(resolved, false, &ordered_buf);

        var last_err: HttpClientError = error.SsrfBlocked;
        for (ordered) |ep| {
            if (self.config.ssrf.isBlocked(ep.ip)) continue;
            const remaining_ns = deadline_ns - monotonicNs(self.io);
            if (remaining_ns <= 0) return error.Timeout;
            const remaining_ms: u64 = @intCast(@divFloor(remaining_ns + 999_999, 1_000_000));
            const op_ms: u64 = if (self.config.connect_timeout_ms == 0) remaining_ms else self.config.connect_timeout_ms;
            const timeout_ms: i32 = @intCast(@min(@min(op_ms, remaining_ms), std.math.maxInt(i32)));
            if (connectWithTimeout(ep, timeout_ms)) |fd| {
                peer.* = ep;
                return fd;
            } else |err| {
                last_err = err;
            }
        }
        return last_err;
    }

    fn resolve(self: *HttpClient, url: *const Url, out: *[resolved_addresses_max]client.Endpoint) HttpClientError![]const client.Endpoint {
        if (Io.net.IpAddress.parse(url.host, url.port)) |literal| {
            out[0] = fromNetAddress(literal);
            return out[0..1];
        } else |_| {
            if (url.is_ipv6_literal) return error.InvalidHost;
        }

        const host_name = Io.net.HostName.init(url.host) catch return error.InvalidHost;
        var lookup_buf: [32]Io.net.HostName.LookupResult = undefined;
        var queue: Io.Queue(Io.net.HostName.LookupResult) = .init(&lookup_buf);
        host_name.lookup(self.io, &queue, .{ .port = url.port }) catch return error.DnsLookupFailed;

        var count: usize = 0;
        while (queue.getOne(self.io)) |result| switch (result) {
            .address => |addr| {
                if (count < out.len) {
                    out[count] = fromNetAddress(addr);
                    count += 1;
                }
            },
            .canonical_name => {},
        } else |err| switch (err) {
            error.Closed => {},
            error.Canceled => return error.DnsLookupFailed,
        }
        if (count == 0) return error.DnsLookupFailed;
        return out[0..count];
    }

    fn readResponse(
        self: *HttpClient,
        conn: *Conn,
        tls_client: ?*TlsClient,
        r: *Io.Reader,
        method: http_wire.Method,
        response_buf: []u8,
    ) HttpClientError!Response {
        const cap = @min(response_buf.len, self.config.max_response_bytes);
        const buf = response_buf[0..cap];
        var total: usize = 0;

        var interim: u32 = 0;
        const head = while (interim <= interim_responses_max) : (interim += 1) {
            const parsed = while (true) {
                if (http_wire.parseResponseHead(buf[0..total])) |p| {
                    break p;
                } else |err| switch (err) {
                    error.Incomplete => {},
                    else => |e| return e,
                }
                if (total == buf.len) return error.ResponseTooLarge;
                total += try pull(conn, tls_client, r, buf[total..]);
            };
            if (!parsed.isInterim()) break parsed;
            // Discard 1xx interim heads and keep any bytes that followed them.
            const rest = total - parsed.body_offset;
            std.mem.copyForwards(u8, buf[0..rest], buf[parsed.body_offset..total]);
            total = rest;
        } else return error.InvalidStatusLine;

        const body_start: usize = head.body_offset;
        var resp = Response{ .head = head, .body = "", .peer = undefined };
        if (head.isBodyless(method)) return resp;

        if (head.chunked) {
            const out_len = try readChunkedBody(conn, tls_client, r, buf, body_start, total);
            resp.body = buf[body_start .. body_start + out_len];
        } else if (head.content_length) |cl| {
            if (cl > buf.len - body_start) return error.ResponseTooLarge;
            const end = body_start + @as(usize, @intCast(cl));
            while (total < end) {
                total += try pull(conn, tls_client, r, buf[total..end]);
            }
            resp.body = buf[body_start..end];
        } else {
            // Close-delimited body: read until EOF within the buffer bound.
            while (true) {
                if (total == buf.len) {
                    var probe: [1]u8 = undefined;
                    _ = pull(conn, tls_client, r, &probe) catch |err| switch (err) {
                        error.UnexpectedEof => break,
                        else => |e| return e,
                    };
                    return error.ResponseTooLarge;
                }
                total += pull(conn, tls_client, r, buf[total..]) catch |err| switch (err) {
                    error.UnexpectedEof => break,
                    else => |e| return e,
                };
            }
            resp.body = buf[body_start..total];
        }
        return resp;
    }
};

/// Decodes a chunked body in place: raw bytes land at the current decode
/// cursor and decoded output is written at or before them.
fn readChunkedBody(
    conn: *Conn,
    tls_client: ?*TlsClient,
    r: *Io.Reader,
    buf: []u8,
    body_start: usize,
    total: usize,
) HttpClientError!usize {
    var decoder = http_wire.ChunkedDecoder.init(buf.len - body_start);
    var out_pos = body_start;

    const first = try decoder.feed(buf[body_start..total], buf[body_start..]);
    out_pos += first.produced;
    if (first.done) return out_pos - body_start;
    assert(first.consumed == total - body_start);

    var tail: [256]u8 = undefined;
    while (true) {
        if (out_pos < buf.len) {
            const n = try pull(conn, tls_client, r, buf[out_pos..]);
            const step = try decoder.feed(buf[out_pos .. out_pos + n], buf[out_pos..]);
            out_pos += step.produced;
            if (step.done) break;
            assert(step.consumed == n);
        } else {
            // Buffer full of payload; only framing (CRLF, last chunk, trailers) may follow.
            const n = try pull(conn, tls_client, r, &tail);
            const step = try decoder.feed(tail[0..n], buf[out_pos..]);
            if (step.done) break;
            if (step.consumed < n) return error.ResponseTooLarge;
        }
    }
    return out_pos - body_start;
}

/// Copies at least one byte from `r` into `dest`, mapping transport errors.
fn pull(conn: *Conn, tls_client: ?*TlsClient, r: *Io.Reader, dest: []u8) HttpClientError!usize {
    assert(dest.len > 0);
    if (r.bufferedLen() == 0) {
        r.fillMore() catch |err| switch (err) {
            error.EndOfStream => return error.UnexpectedEof,
            error.ReadFailed => {
                if (conn.last_err) |e| return mapConnError(e);
                if (tls_client) |tc| {
                    if (tc.read_err) |e| switch (e) {
                        error.TlsConnectionTruncated => return error.UnexpectedEof,
                        else => {},
                    };
                }
                return error.TlsReadFailed;
            },
        };
    }
    const avail = r.buffered();
    const n = @min(avail.len, dest.len);
    @memcpy(dest[0..n], avail[0..n]);
    r.toss(n);
    return n;
}

fn sendAll(conn: *Conn, w: *Io.Writer, head: []const u8, body: []const u8) HttpClientError!void {
    w.writeAll(head) catch return mapWriteError(conn);
    w.writeAll(body) catch return mapWriteError(conn);
    w.flush() catch return mapWriteError(conn);
    if (w != &conn.writer) conn.writer.flush() catch return mapWriteError(conn);
}

fn mapWriteError(conn: *const Conn) HttpClientError {
    if (conn.last_err) |e| return mapConnError(e);
    return error.ConnectionReset;
}

fn mapConnError(err: ConnError) HttpClientError {
    return switch (err) {
        error.Timeout => error.Timeout,
        error.ConnectionReset => error.ConnectionReset,
        error.BufferFull => error.ResponseTooLarge,
    };
}

fn isRedirect(status: u16) bool {
    return switch (status) {
        301, 302, 303, 307, 308 => true,
        else => false,
    };
}

fn stripCredentialHeaders(headers: []const http_wire.Header, out: *[http_wire.headers_max]http_wire.Header) []const http_wire.Header {
    const sensitive = [_][]const u8{ "Authorization", "Proxy-Authorization", "Cookie" };
    var n: usize = 0;
    for (headers) |hdr| {
        const drop = for (sensitive) |s| {
            if (std.ascii.eqlIgnoreCase(hdr.name, s)) break true;
        } else false;
        if (drop or n == out.len) continue;
        out[n] = hdr;
        n += 1;
    }
    return out[0..n];
}

/// Resolves an absolute or origin-relative (`/path`) `Location` into `out`.
fn resolveRedirect(base: *const Url, location: []const u8, out: *[url_bytes_max]u8) HttpClientError![]const u8 {
    if (location.len == 0 or location.len > url_bytes_max) return error.InvalidRedirect;
    if (location[0] == '/') {
        if (location.len > 1 and (location[1] == '/' or location[1] == '\\')) return error.InvalidRedirect;
        const scheme = @tagName(base.scheme);
        return std.fmt.bufPrint(out, "{s}://{s}{s}", .{ scheme, base.authority, location }) catch return error.InvalidRedirect;
    }
    if (std.mem.indexOf(u8, location, "://") == null) return error.InvalidRedirect;
    @memcpy(out[0..location.len], location);
    return out[0..location.len];
}

test "parseUrl accepts http/https with ports, IPv6 literals, and default targets" {
    const a = try parseUrl("https://api.example.com/v1/x?y=1#frag");
    try std.testing.expectEqual(Scheme.https, a.scheme);
    try std.testing.expectEqualStrings("api.example.com", a.host);
    try std.testing.expectEqual(@as(u16, 443), a.port);
    try std.testing.expectEqualStrings("/v1/x?y=1", a.target);

    const b = try parseUrl("HTTP://example.com:8080");
    try std.testing.expectEqual(Scheme.http, b.scheme);
    try std.testing.expectEqual(@as(u16, 8080), b.port);
    try std.testing.expectEqualStrings("example.com:8080", b.authority);
    try std.testing.expectEqualStrings("/", b.target);

    const c = try parseUrl("http://[2606:4700::1111]:81/p");
    try std.testing.expect(c.is_ipv6_literal);
    try std.testing.expectEqualStrings("2606:4700::1111", c.host);
    try std.testing.expectEqualStrings("[2606:4700::1111]:81", c.authority);
    try std.testing.expectEqual(@as(u16, 81), c.port);
}

test "parseUrl rejects userinfo, bad schemes, ports, control bytes, and zone ids" {
    try std.testing.expectError(error.UserinfoNotAllowed, parseUrl("http://user@169.254.169.254/"));
    try std.testing.expectError(error.UserinfoNotAllowed, parseUrl("http://good.com@evil.com/"));
    try std.testing.expectError(error.UnsupportedScheme, parseUrl("ftp://example.com/"));
    try std.testing.expectError(error.UnsupportedScheme, parseUrl("file:///etc/passwd"));
    try std.testing.expectError(error.InvalidUrl, parseUrl("example.com/path"));
    try std.testing.expectError(error.InvalidUrl, parseUrl("http://exa mple.com/"));
    try std.testing.expectError(error.InvalidUrl, parseUrl("http://example.com/\r\nHost: x"));
    try std.testing.expectError(error.InvalidUrl, parseUrl("http://example.com\\@evil/"));
    try std.testing.expectError(error.InvalidPort, parseUrl("http://example.com:0/"));
    try std.testing.expectError(error.InvalidPort, parseUrl("http://example.com:65536/"));
    try std.testing.expectError(error.InvalidPort, parseUrl("http://example.com:/"));
    try std.testing.expectError(error.InvalidPort, parseUrl("http://example.com:8a/"));
    try std.testing.expectError(error.InvalidHost, parseUrl("http:///path"));
    try std.testing.expectError(error.InvalidHost, parseUrl("http://ex%41mple.com/"));
    try std.testing.expectError(error.InvalidHost, parseUrl("http://[fe80::1%25eth0]/"));
    try std.testing.expectError(error.InvalidHost, parseUrl("http://[::1/"));
    try std.testing.expectError(error.InvalidTarget, parseUrl("http://example.com?x=1"));
}

test "resolveRedirect handles absolute and origin-relative targets and rejects scheme-relative" {
    var out: [url_bytes_max]u8 = undefined;
    const base = try parseUrl("https://a.example:8443/start");
    try std.testing.expectEqualStrings("https://a.example:8443/next?q=1", try resolveRedirect(&base, "/next?q=1", &out));
    try std.testing.expectEqualStrings("https://b.example/x", try resolveRedirect(&base, "https://b.example/x", &out));
    try std.testing.expectError(error.InvalidRedirect, resolveRedirect(&base, "//evil.example/", &out));
    try std.testing.expectError(error.InvalidRedirect, resolveRedirect(&base, "relative/path", &out));

    var filtered: [http_wire.headers_max]http_wire.Header = undefined;
    const kept = stripCredentialHeaders(&.{
        .{ .name = "authorization", .value = "Bearer t" },
        .{ .name = "Accept", .value = "*/*" },
        .{ .name = "Cookie", .value = "s=1" },
    }, &filtered);
    try std.testing.expectEqual(@as(usize, 1), kept.len);
    try std.testing.expectEqualStrings("Accept", kept[0].name);
}

const TestServerArgs = struct {
    io: Io,
    listener: *core_io.os_driver.TcpListener,
    responses: []const []const u8,
    captured: *[2048]u8,
    captured_len: *usize,
};

/// Local test peer: accepts one connection per canned response, captures the
/// first request, and replies with the canned bytes.
fn runTestServer(args: TestServerArgs) void {
    for (args.responses, 0..) |wire, i| {
        var stream = args.listener.accept(args.io) catch return;
        defer stream.close(args.io);
        stream.setTimeouts(2_000, 2_000);
        var buf: [2048]u8 = undefined;
        var got: usize = 0;
        while (got < buf.len) {
            const n = stream.read(args.io, buf[got..]) catch break;
            if (n == 0) break;
            got += n;
            const head_end = std.mem.indexOf(u8, buf[0..got], "\r\n\r\n") orelse continue;
            const parsed = http_wire.parseHttp1Head(buf[0..got]) catch break;
            const cl: usize = @intCast(parsed.content_length orelse 0);
            if (got >= head_end + 4 + cl) break;
        }
        if (i == 0) {
            @memcpy(args.captured[0..got], buf[0..got]);
            args.captured_len.* = got;
        }
        stream.writeAll(args.io, wire) catch {};
    }
}

test "HttpClient SSRF policy blocks 127.0.0.1 and metadata by default before connecting" {
    if (is_windows) return;
    const io = std.testing.io;
    var bufs: ClientBuffers = .{};
    var http = HttpClient.init(io, &bufs, .{});
    var resp_buf: [256]u8 = undefined;
    try std.testing.expectError(error.SsrfBlocked, http.get("http://127.0.0.1:9/", &resp_buf));
    try std.testing.expectError(error.SsrfBlocked, http.get("http://169.254.169.254/latest/meta-data/", &resp_buf));
    try std.testing.expectError(error.SsrfBlocked, http.get("http://[::ffff:169.254.169.254]/", &resp_buf));

    var permissive = HttpClient.init(io, &bufs, .{ .ssrf = .{ .allow_loopback = true, .allow_rfc1918 = true } });
    try std.testing.expectError(error.SsrfBlocked, permissive.get("http://169.254.169.254/", &resp_buf));
    try std.testing.expectError(error.TlsTrustNotConfigured, permissive.get("https://127.0.0.1:9/", &resp_buf));
}

test "HttpClient round-trips Content-Length, chunked, and close-delimited responses against a local server" {
    if (is_windows) return;
    const io = std.testing.io;

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    const responses = [_][]const u8{
        "HTTP/1.1 201 Created\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\nhello world",
        "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nchunk\r\n7;x=y\r\ned-body\r\n0\r\nX-T: 1\r\n\r\n",
        "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nuntil-eof",
        "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\nshort",
        "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\nabc",
        "HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n",
    };
    var captured: [2048]u8 = undefined;
    var captured_len: usize = 0;
    const srv = try std.Thread.spawn(.{}, runTestServer, .{TestServerArgs{
        .io = io,
        .listener = &listener,
        .responses = &responses,
        .captured = &captured,
        .captured_len = &captured_len,
    }});
    defer srv.join();

    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/items?id=1", .{listener.bound_addr.port});

    var bufs: ClientBuffers = .{};
    var http = HttpClient.init(io, &bufs, .{
        .ssrf = .{ .allow_loopback = true },
        .read_timeout_ms = 2_000,
        .total_timeout_ms = 5_000,
    });
    var resp_buf: [1024]u8 = undefined;

    // 1. POST with Content-Length response.
    {
        const resp = try http.request(.{
            .method = .POST,
            .url = url,
            .headers = &.{.{ .name = "X-Trace", .value = "abc" }},
            .body = "{\"a\":1}",
        }, &resp_buf);
        try std.testing.expectEqual(@as(u16, 201), resp.status());
        try std.testing.expectEqualStrings("text/plain", resp.getHeader("content-type").?);
        try std.testing.expectEqualStrings("hello world", resp.body);
        try std.testing.expect(resp.peer == .v4);
    }
    const req_wire = captured[0..captured_len];
    try std.testing.expect(std.mem.startsWith(u8, req_wire, "POST /items?id=1 HTTP/1.1\r\nHost: 127.0.0.1:"));
    try std.testing.expect(std.mem.indexOf(u8, req_wire, "X-Trace: abc\r\nContent-Length: 7\r\nConnection: close\r\n\r\n{\"a\":1}") != null);

    // 2. Interim 100 then chunked body with extension and trailer.
    {
        const resp = try http.get(url, &resp_buf);
        try std.testing.expectEqual(@as(u16, 200), resp.status());
        try std.testing.expectEqualStrings("chunked-body", resp.body);
    }
    // 3. Close-delimited body.
    {
        const resp = try http.get(url, &resp_buf);
        try std.testing.expectEqualStrings("until-eof", resp.body);
    }
    // 4. Declared Content-Length larger than the response buffer is refused up front.
    try std.testing.expectError(error.ResponseTooLarge, http.get(url, &resp_buf));
    // 5. CL + TE smuggling response is rejected.
    try std.testing.expectError(error.AmbiguousFraming, http.get(url, &resp_buf));
    // 6. Redirects are off by default: the 302 is returned as-is.
    {
        const resp = try http.get(url, &resp_buf);
        try std.testing.expectEqual(@as(u16, 302), resp.status());
        try std.testing.expectEqualStrings("/elsewhere", resp.getHeader("location").?);
        try std.testing.expectEqual(@as(u8, 0), resp.redirects_followed);
    }
}

test "HttpClient follows bounded redirects only when enabled and enforces read timeouts" {
    if (is_windows) return;
    const io = std.testing.io;

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    const responses = [_][]const u8{
        "HTTP/1.1 303 See Other\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfinal",
    };
    var captured: [2048]u8 = undefined;
    var captured_len: usize = 0;
    const srv = try std.Thread.spawn(.{}, runTestServer, .{TestServerArgs{
        .io = io,
        .listener = &listener,
        .responses = &responses,
        .captured = &captured,
        .captured_len = &captured_len,
    }});

    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/start", .{listener.bound_addr.port});
    var bufs: ClientBuffers = .{};
    var http = HttpClient.init(io, &bufs, .{
        .ssrf = .{ .allow_loopback = true },
        .max_redirects = 2,
        .read_timeout_ms = 2_000,
    });
    var resp_buf: [512]u8 = undefined;
    const resp = try http.request(.{ .method = .POST, .url = url, .body = "x" }, &resp_buf);
    srv.join();
    try std.testing.expectEqual(@as(u16, 200), resp.status());
    try std.testing.expectEqualStrings("final", resp.body);
    try std.testing.expectEqual(@as(u8, 1), resp.redirects_followed);

    // A peer that accepts but never responds trips the read timeout.
    const silent = try std.Thread.spawn(.{}, struct {
        fn run(i: Io, l: *core_io.os_driver.TcpListener) void {
            var s = l.accept(i) catch return;
            defer s.close(i);
            var sink: [512]u8 = undefined;
            s.setTimeouts(1_500, 1_500);
            _ = s.read(i, &sink) catch {};
            _ = s.read(i, &sink) catch {};
        }
    }.run, .{ io, &listener });
    defer silent.join();
    var quick = HttpClient.init(io, &bufs, .{ .ssrf = .{ .allow_loopback = true }, .read_timeout_ms = 200 });
    const started = monotonicNs(io);
    try std.testing.expectError(error.Timeout, quick.get(url, &resp_buf));
    try std.testing.expect(monotonicNs(io) - started < 1_000 * std.time.ns_per_ms);
}

test "HttpClient https handshake failure against a non-TLS peer is bounded and clean" {
    if (is_windows) return;
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    const responses = [_][]const u8{"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"};
    var captured: [2048]u8 = undefined;
    var captured_len: usize = 0;
    const srv = try std.Thread.spawn(.{}, runTestServer, .{TestServerArgs{
        .io = io,
        .listener = &listener,
        .responses = &responses,
        .captured = &captured,
        .captured_len = &captured_len,
    }});
    defer srv.join();

    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "https://localhost:{d}/", .{listener.bound_addr.port});
    var bufs: ClientBuffers = .{};
    var http = HttpClient.init(io, &bufs, .{
        .ssrf = .{ .allow_loopback = true },
        .tls_trust = .self_signed,
        .read_timeout_ms = 1_000,
        .total_timeout_ms = 3_000,
    });
    var resp_buf: [256]u8 = undefined;
    if (http.get(url, &resp_buf)) |_| return error.TestUnexpectedResult else |_| {}
}
