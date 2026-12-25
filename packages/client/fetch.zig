//! One-call HTTP and HTTPS client for a URL, available in every profile.
//!
//! `fetch` parses the URL, resolves the host, checks every address against the
//! SSRF policy, connects, authenticates an `https` server and runs one bounded
//! HTTP/1.1 exchange. TLS is the pure-Zig `verified_tls_client`, so the `core`
//! profile needs no C code. Redirects are returned, not followed, and each call
//! uses its own connection.
//!
//! The exchange runs as a separate `std.Io` task, so a stalled lookup, connect,
//! handshake, write or read is canceled when its time is up. Canceling the
//! caller cancels the exchange too. One limit comes from the system: where
//! names resolve through a blocking `getaddrinfo` (glibc and macOS builds), a
//! lookup in progress ends before its timeout is reported.

const std = @import("std");
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const TlsClient = @import("verified_tls_client");
const root = @import("root.zig");
const policy = @import("policy.zig");

const Io = std.Io;
const net = Io.net;
const HostName = net.HostName;
const Certificate = std.crypto.Certificate;

/// Longest URL accepted by `fetch`.
pub const url_bytes_max = 8192;
/// Most addresses dialed for one host name.
pub const addresses_max = 8;
/// Room for the request line and headers, and the block size for bodies.
const scratch_bytes = 32 * 1024;

pub const Scheme = enum {
    http,
    https,

    pub fn defaultPort(self: Scheme) u16 {
        return switch (self) {
            .http => 80,
            .https => 443,
        };
    }
};

pub const UrlError = error{ InvalidUrl, UnsupportedScheme, UrlTooLong };

/// An `http` or `https` URL split into slices of its text.
pub const Url = struct {
    scheme: Scheme,
    /// DNS name or IP literal, with brackets around an IPv6 address.
    host: []const u8,
    port: u16,
    /// Path and query exactly as written, without the fragment. An empty path
    /// is `/`, stored in `path_buf` when a query follows it.
    target: []const u8,

    /// `path_buf` is used only for a URL such as `http://host?query`; it needs
    /// one byte more than the query.
    pub fn parse(text: []const u8, path_buf: []u8) UrlError!Url {
        if (text.len > url_bytes_max) return error.UrlTooLong;
        const separator = std.mem.indexOf(u8, text, "://") orelse return error.InvalidUrl;
        const scheme: Scheme = for (std.enums.values(Scheme)) |known| {
            if (std.ascii.eqlIgnoreCase(text[0..separator], @tagName(known))) break known;
        } else return if (isSchemeName(text[0..separator])) error.UnsupportedScheme else error.InvalidUrl;

        const rest = text[separator + "://".len ..];
        const start = std.mem.indexOfAny(u8, rest, "/?#") orelse rest.len;
        const end = std.mem.indexOfScalar(u8, rest, '#') orelse rest.len;
        const raw = rest[start..end];
        for (raw) |byte| if (byte <= 0x20 or byte >= 0x7f) return error.InvalidUrl;

        const authority = rest[0..start];
        const host_len = if (std.mem.startsWith(u8, authority, "["))
            (std.mem.indexOfScalar(u8, authority, ']') orelse return error.InvalidUrl) + 1
        else
            std.mem.indexOfScalar(u8, authority, ':') orelse authority.len;
        const host = authority[0..host_len];
        try checkHost(host);
        const port = if (host_len == authority.len) scheme.defaultPort() else blk: {
            if (authority[host_len] != ':') return error.InvalidUrl;
            const digits = authority[host_len + 1 ..];
            for (digits) |byte| if (!std.ascii.isDigit(byte)) return error.InvalidUrl;
            break :blk std.fmt.parseInt(u16, digits, 10) catch return error.InvalidUrl;
        };
        if (port == 0) return error.InvalidUrl;

        const target = if (raw.len == 0)
            "/"
        else if (raw[0] == '/')
            raw
        else
            std.fmt.bufPrint(path_buf, "/{s}", .{raw}) catch return error.UrlTooLong;
        return .{ .scheme = scheme, .host = host, .port = port, .target = target };
    }

    /// The address of an IP literal host, or null for a DNS name.
    pub fn address(self: Url) ?net.IpAddress {
        if (self.host[0] == '[') return net.IpAddress.parseIp6(self.host[1 .. self.host.len - 1], self.port) catch null;
        return net.IpAddress.parseIp4(self.host, self.port) catch null;
    }

    /// DNS name without the root dot, as SNI and certificate checks expect it
    /// (RFC 6066).
    fn dnsName(self: Url) []const u8 {
        return std.mem.cutSuffix(u8, self.host, ".") orelse self.host;
    }
};

fn isSchemeName(text: []const u8) bool {
    if (text.len == 0 or !std.ascii.isAlphabetic(text[0])) return false;
    for (text) |byte| switch (byte) {
        'a'...'z', 'A'...'Z', '0'...'9', '+', '-', '.' => {},
        else => return false,
    };
    return true;
}

/// Accepts a DNS name, a dotted-decimal IPv4 address or a bracketed IPv6
/// address without a zone. User information fails here because of its `@`.
fn checkHost(host: []const u8) error{InvalidUrl}!void {
    if (host.len == 0) return error.InvalidUrl;
    if (host[0] == '[') {
        _ = net.IpAddress.parseIp6(host[1 .. host.len - 1], 0) catch return error.InvalidUrl;
        return;
    }
    HostName.validate(host) catch return error.InvalidUrl;
    if (net.IpAddress.parseIp4(host, 0)) |_| return else |_| {}
    const name = std.mem.cutSuffix(u8, host, ".") orelse host;
    const last = if (std.mem.lastIndexOfScalar(u8, name, '.')) |dot| name[dot + 1 ..] else name;
    if (name.len == 0 or isNumericLabel(last)) return error.InvalidUrl;
}

/// Resolvers may read a name with a numeric last label as an IPv4 address in
/// abbreviated, octal or hexadecimal notation.
fn isNumericLabel(label: []const u8) bool {
    if (std.ascii.startsWithIgnoreCase(label, "0x")) {
        for (label[2..]) |byte| if (!std.ascii.isHex(byte)) return false;
        return true;
    }
    for (label) |byte| if (!std.ascii.isDigit(byte)) return false;
    return label.len != 0;
}

/// Trust anchors for `https` servers. Load once and share between calls to
/// avoid reading the system store for every request. Keep at a stable address
/// while in use; calls on several threads may share one value.
pub const Roots = struct {
    gpa: std.mem.Allocator,
    bundle: Certificate.Bundle,
    lock: Io.RwLock = .init,
    /// Windows only: let the system download a root that `bundle` lacks. The
    /// download cannot be canceled and may outlast the timeouts of `fetch`.
    /// Needs a thread-safe `gpa`.
    allow_system_fallback: bool = false,

    /// Loads the trust anchors of the operating system.
    pub fn system(gpa: std.mem.Allocator, io: Io) !Roots {
        var bundle: Certificate.Bundle = .empty;
        errdefer bundle.deinit(gpa);
        try TlsClient.rescanSystemRoots(&bundle, gpa, io, Io.Clock.real.now(io));
        return only(gpa, bundle);
    }

    /// Trusts exactly the anchors in `bundle`, for example a private CA loaded
    /// with `Bundle.addCertsFromFilePath`. Takes ownership of `bundle`, which
    /// was allocated with `gpa`, when it succeeds.
    pub fn only(gpa: std.mem.Allocator, bundle: Certificate.Bundle) error{EmptyTrustStore}!Roots {
        if (bundle.map.count() == 0) return error.EmptyTrustStore;
        return .{ .gpa = gpa, .bundle = bundle };
    }

    pub fn deinit(self: *Roots) void {
        self.bundle.deinit(self.gpa);
        self.* = undefined;
    }
};

pub const Trust = union(enum) {
    /// Load the operating system's anchors for this call.
    system,
    /// Use anchors the caller loaded.
    roots: *Roots,
};

pub const FetchOptions = struct {
    method: http_wire.Method = .GET,
    /// Extra request headers. `Host`, `Connection`, `Content-Length` and
    /// `Transfer-Encoding` are set by the client and refused here.
    headers: []const http_wire.Header = &.{},
    body: []const u8 = "",
    /// Streams a request body of known length instead of `body`.
    upload: ?root.Upload = null,
    /// Streams the response body to a writer instead of `response_buf`.
    response_sink: ?root.ResponseSink = null,
    /// Largest decoded response body.
    max_body_bytes: u64 = 64 * 1024 * 1024,
    trust: Trust = .system,
    /// Every resolved address is checked. Loopback and private networks need an
    /// explicit opt-in here or `enforce_ssrf = false`.
    ssrf_policy: policy.SsrfPolicy = .{},
    enforce_ssrf: bool = true,
    /// Bounds name resolution, TCP connect and TLS handshake together. Zero
    /// disables a timeout, here and below.
    connect_timeout_ms: u32 = 10_000,
    /// Longest wait for one socket write or for the next response bytes,
    /// including the time `upload` or `response_sink` takes in between.
    read_timeout_ms: u32 = 30_000,
    /// Bounds the whole call.
    total_timeout_ms: u32 = 60_000,
};

/// Runs one HTTP/1.1 request for `url` and returns the complete response.
///
/// The response head and body are stored in `response_buf`, which the result
/// borrows; a larger response fails with `HeadersTooLarge` or
/// `PayloadTooLarge`. `gpa` holds about 100 KiB of connection buffers during
/// the call, plus the system trust anchors for `Trust.system`, and is used from
/// another thread while the caller waits.
///
/// A server may answer before it has the whole request body. An early rejection
/// is returned with `early_upload_response` set and the rest of the body unsent;
/// an early success fails with `IncompleteUpload`.
///
/// Fails with `InvalidUrl`, `UnsupportedScheme` or `UrlTooLong` for a refused
/// URL, `SsrfBlocked` when no resolved address is permitted, `ConnectTimeout`,
/// `WriteTimeout`, `ReadTimeout` or `TotalTimeout` when a time limit expires,
/// and otherwise with the lookup, socket, certificate or framing error.
pub fn fetch(
    io: Io,
    gpa: std.mem.Allocator,
    url: []const u8,
    options: FetchOptions,
    response_buf: []u8,
) anyerror!root.ClientResponse {
    var path_buf: [url_bytes_max + 1]u8 = undefined;
    const target: Url = try .parse(url, &path_buf);
    if (options.upload != null and options.body.len != 0) return error.ConflictingRequestBody;

    const exchange = try gpa.create(Exchange);
    defer {
        // The buffers held the request, including any credentials.
        std.crypto.secureZero(u8, std.mem.asBytes(exchange));
        gpa.destroy(exchange);
    }
    exchange.io = io;
    exchange.gpa = gpa;
    exchange.url = target;
    exchange.options = &options;
    exchange.response_buf = response_buf;
    exchange.limits = .init(io, &options);

    var task = try io.concurrent(Exchange.run, .{exchange});
    while (true) {
        // Read the phase first: a later phase change ends the wait at once.
        const phase = exchange.limits.phase.load(.acquire);
        if (phase == @backingInt(Phase.finished)) return task.await(io);
        const until = exchange.limits.deadline.load(.acquire);
        if (now(io) >= until) return task.cancel(io) catch exchange.limits.expired(io, @fromBackingInt(phase));
        const timeout: Io.Timeout = if (until == never) .none else .{ .deadline = .{
            .raw = .{ .nanoseconds = until },
            .clock = .awake,
        } };
        io.futexWaitTimeout(u32, &exchange.limits.phase.raw, phase, timeout) catch |err| {
            _ = task.cancel(io) catch {};
            return err;
        };
    }
}

const never = std.math.maxInt(i64);

fn now(io: Io) i64 {
    return @intCast(Io.Clock.awake.now(io).nanoseconds);
}

fn after(io: Io, timeout_ms: u32) i64 {
    return if (timeout_ms == 0) never else now(io) + @as(i64, timeout_ms) * std.time.ns_per_ms;
}

const Phase = enum(u32) { connecting, writing, reading, finished };

/// Deadline of the current step, written by the exchange task and watched by
/// the caller of `fetch`.
const Limits = struct {
    /// Futex word holding a `Phase`.
    phase: std.atomic.Value(u32),
    /// `Clock.awake` nanoseconds. Within a phase it only moves later, so the
    /// watcher needs a wakeup only when the phase changes.
    deadline: std.atomic.Value(i64),
    total: i64,
    step_ms: u32,

    fn init(io: Io, options: *const FetchOptions) Limits {
        const total = after(io, options.total_timeout_ms);
        return .{
            .phase = .init(@backingInt(Phase.connecting)),
            .deadline = .init(@min(total, after(io, options.connect_timeout_ms))),
            .total = total,
            .step_ms = options.read_timeout_ms,
        };
    }

    fn step(self: *Limits, io: Io, phase: Phase) void {
        self.deadline.store(@min(self.total, after(io, self.step_ms)), .release);
        self.enter(io, phase);
    }

    fn enter(self: *Limits, io: Io, phase: Phase) void {
        if (self.phase.swap(@backingInt(phase), .acq_rel) == @backingInt(phase)) return;
        io.futexWake(u32, &self.phase.raw, 1);
    }

    fn expired(self: *const Limits, io: Io, phase: Phase) error{ ConnectTimeout, WriteTimeout, ReadTimeout, TotalTimeout } {
        if (now(io) >= self.total) return error.TotalTimeout;
        return switch (phase) {
            .connecting => error.ConnectTimeout,
            .writing => error.WriteTimeout,
            .reading, .finished => error.ReadTimeout,
        };
    }
};

/// State of one call. The TLS client and the socket reader and writer point
/// into it, so it stays at one address.
const Exchange = struct {
    io: Io,
    gpa: std.mem.Allocator,
    url: Url,
    options: *const FetchOptions,
    response_buf: []u8,
    limits: Limits,

    stream: net.Stream,
    socket_reader: net.Stream.Reader,
    socket_writer: net.Stream.Writer,
    /// `stream` again, for the part of an exchange that sends a request body
    /// and watches for a response at the same time. It has no time limits of
    /// its own: the caller of `fetch` cancels the task.
    tcp: root.TcpTransport,
    tcp_stream: core_io.os_driver.TcpStream,
    tls: TlsClient,
    // Each holds a whole TLS record; `http` uses only the socket buffers.
    socket_in: [TlsClient.min_buffer_len]u8,
    socket_out: [TlsClient.min_buffer_len]u8,
    plain_in: [TlsClient.min_buffer_len]u8,
    plain_out: [4096]u8,
    scratch: [scratch_bytes]u8,

    fn run(self: *Exchange) anyerror!root.ClientResponse {
        defer self.limits.enter(self.io, .finished);
        const io = self.io;
        self.stream = try self.connect();
        defer self.stream.close(io);
        self.socket_reader = self.stream.reader(io, &self.socket_in);
        self.socket_writer = self.stream.writer(io, &self.socket_out);
        self.tcp_stream = .{ .stream = self.stream, .peer_addr = .fromPeer(self.stream.socket.address) };
        self.tcp = .{ .io = io, .stream = &self.tcp_stream };
        if (self.url.scheme == .https) try self.handshake();

        var host_buf: [HostName.max_len + ":65535".len]u8 = undefined;
        const host = if (self.url.port == self.url.scheme.defaultPort())
            self.url.host
        else
            try std.fmt.bufPrint(&host_buf, "{s}:{d}", .{ self.url.host, self.url.port });

        // A body of any size goes out in scratch-sized blocks.
        var body_reader: Io.Reader = .fixed(self.options.body);
        const upload: ?root.Upload = self.options.upload orelse if (self.options.body.len != 0)
            .{ .reader = &body_reader, .length = self.options.body.len }
        else
            null;
        const response = try root.executeOnTransport(self.transport(), .{
            .method = self.options.method,
            .path = self.url.target,
            .host = host,
            .headers = self.options.headers,
            .upload = upload,
            .response_sink = self.options.response_sink,
            .max_body_bytes = self.options.max_body_bytes,
        }, &self.scratch, self.response_buf);
        if (self.url.scheme == .https and !response.early_upload_response) {
            // Not sent after a failure or an early response, where a peer that
            // stopped reading could hold the write.
            self.tls.end() catch {};
            self.socket_writer.interface.flush() catch {};
        }
        return response;
    }

    fn connect(self: *Exchange) !net.Stream {
        var candidates: Addresses = .{ .allowed = if (self.options.enforce_ssrf) self.options.ssrf_policy else null };
        if (self.url.address()) |literal| candidates.add(literal) else try candidates.lookup(self.io, self.url);
        if (candidates.len == 0) return error.SsrfBlocked;
        return candidates.connect(self.io);
    }

    fn handshake(self: *Exchange) !void {
        const io = self.io;
        var loaded: ?Roots = null;
        defer if (loaded) |*own| own.deinit();
        const roots = switch (self.options.trust) {
            .roots => |shared| shared,
            .system => blk: {
                loaded = try .system(self.gpa, io);
                break :blk &loaded.?;
            },
        };

        var entropy: [TlsClient.Options.entropy_len]u8 = undefined;
        try io.randomSecure(&entropy);
        defer std.crypto.secureZero(u8, &entropy);
        const literal = self.url.address();
        self.tls = TlsClient.init(&self.socket_reader.interface, &self.socket_writer.interface, .{
            .host = if (literal) |*address| .{ .ip_address = switch (address.*) {
                inline else => |*ip| &ip.bytes,
            } } else .{ .explicit = self.url.dnsName() },
            .ca = .{ .bundle = .{
                .gpa = roots.gpa,
                .io = io,
                .lock = &roots.lock,
                .bundle = &roots.bundle,
                .allow_system_fallback = roots.allow_system_fallback,
            } },
            .read_buffer = &self.plain_in,
            .write_buffer = &self.plain_out,
            .entropy = &entropy,
            .realtime_now = Io.Clock.real.now(io),
        }) catch |err| return self.socketError(err);
    }

    fn transport(self: *Exchange) root.Transport {
        return .{
            .ctx = self,
            .writeAllFn = writeAll,
            .writeUploadFn = writeUpload,
            .readFn = read,
            .readAvailableFn = readAvailable,
        };
    }

    fn writeAll(ctx: *anyopaque, data: []const u8) anyerror!void {
        const self: *Exchange = @ptrCast(@alignCast(ctx));
        self.limits.step(self.io, .writing);
        self.send(data) catch |err| return self.socketError(err);
    }

    fn send(self: *Exchange, data: []const u8) Io.Writer.Error!void {
        // Sealing plaintext into records does not send them; both layers
        // need a flush.
        if (self.url.scheme == .https) {
            try self.tls.writer.writeAll(data);
            try self.tls.writer.flush();
        } else try self.socket_writer.interface.writeAll(data);
        try self.socket_writer.interface.flush();
    }

    /// Sends one block of the request body and calls `probe` when response
    /// bytes arrive, also while the peer accepts no more input.
    fn writeUpload(ctx: *anyopaque, data: []const u8, probe: root.ResponseProbe) anyerror!void {
        const self: *Exchange = @ptrCast(@alignCast(ctx));
        self.limits.step(self.io, .writing);
        if (self.url.scheme == .http) return self.sendWatching(data, probe);
        const sealed = &self.socket_writer.interface;
        var rest = data;
        while (rest.len != 0) {
            // One record at a time fits the empty socket buffer, so sealing
            // never writes to the socket itself.
            const record = rest[0..@min(rest.len, std.crypto.tls.max_ciphertext_inner_record_len)];
            rest = rest[record.len..];
            self.tls.writer.writeAll(record) catch |err| return self.socketError(err);
            if (self.tls.writer.end != 0) self.tls.writer.flush() catch |err| return self.socketError(err);
            try self.sendWatching(sealed.buffered(), probe);
            _ = sealed.consumeAll();
        }
    }

    fn sendWatching(self: *Exchange, bytes: []const u8, probe: root.ResponseProbe) anyerror!void {
        return self.tcp.transport().writeUploadFn.?(&self.tcp, bytes, probe);
    }

    /// Returns response bytes that have already arrived, null when there are
    /// none, or 0 at the end of the stream.
    fn readAvailable(ctx: *anyopaque, buf: []u8) anyerror!?usize {
        const self: *Exchange = @ptrCast(@alignCast(ctx));
        const readSocket = self.tcp.transport().readAvailableFn.?;
        if (self.url.scheme == .http) return readSocket(&self.tcp, buf);

        const plain = &self.tls.reader;
        const sealed = &self.socket_reader.interface;
        while (plain.bufferedLen() == 0) {
            if (!hasRecord(sealed.buffered())) {
                sealed.rebase(sealed.buffer.len) catch |err| return self.socketError(err);
                const n = try readSocket(&self.tcp, sealed.buffer[sealed.end..]) orelse return null;
                // The TLS client reports the truncation.
                if (n == 0) return try self.take(plain, buf);
                sealed.end += n;
                continue;
            }
            // Opens the buffered record without reading the socket. It may be a
            // session ticket, which leaves no plaintext.
            plain.fillMore() catch |err| switch (err) {
                error.EndOfStream => return 0,
                error.ReadFailed => return self.socketError(err),
            };
        }
        return try self.take(plain, buf);
    }

    /// Whether the TLS client can process `bytes` without more input.
    fn hasRecord(bytes: []const u8) bool {
        const tls = std.crypto.tls;
        if (bytes.len < tls.record_header_len) return false;
        const len = std.mem.readInt(u16, bytes[3..5], .big);
        // The client refuses an oversized record by its header.
        return len > tls.max_ciphertext_len or bytes.len - tls.record_header_len >= len;
    }

    fn read(ctx: *anyopaque, buf: []u8) anyerror!usize {
        const self: *Exchange = @ptrCast(@alignCast(ctx));
        if (buf.len == 0) return 0;
        self.limits.step(self.io, .reading);
        return self.take(if (self.url.scheme == .https) &self.tls.reader else &self.socket_reader.interface, buf);
    }

    fn take(self: *Exchange, reader: *Io.Reader, buf: []u8) anyerror!usize {
        // Take what is buffered before waiting for more input. Over TLS the
        // stream ends only with `close_notify`; a bare TCP close is an error.
        const available = reader.peekGreedy(1) catch |err| switch (err) {
            error.EndOfStream => return 0,
            error.ReadFailed => return self.socketError(err),
        };
        const n = @min(available.len, buf.len);
        @memcpy(buf[0..n], available[0..n]);
        reader.toss(n);
        return n;
    }

    /// Replaces a generic `ReadFailed` or `WriteFailed` with its cause.
    fn socketError(self: *const Exchange, err: anyerror) anyerror {
        switch (err) {
            error.ReadFailed => {
                if (self.socket_reader.err) |cause| return cause;
                // The TLS client exists only after the handshake.
                const handshaken = self.limits.phase.load(.monotonic) != @backingInt(Phase.connecting);
                if (self.url.scheme == .https and handshaken) return self.tls.read_err orelse err;
            },
            error.WriteFailed => if (self.socket_writer.err) |cause| return cause,
            else => {},
        }
        return err;
    }
};

const Addresses = struct {
    /// Null permits every address.
    allowed: ?policy.SsrfPolicy,
    items: [addresses_max]net.IpAddress = undefined,
    len: usize = 0,

    /// Keeps the first `addresses_max` permitted addresses.
    fn add(self: *Addresses, address: net.IpAddress) void {
        if (self.allowed) |ssrf_policy| {
            const ip: policy.IpAddr = switch (address) {
                .ip4 => |a| .{ .v4 = a.bytes },
                .ip6 => |a| .{ .v6 = a.bytes },
            };
            if (policy.isSsrfBlockedWithPolicy(ip, ssrf_policy)) return;
        }
        if (self.len == addresses_max) return;
        self.items[self.len] = address;
        self.len += 1;
    }

    fn lookup(self: *Addresses, io: Io, url: Url) !void {
        // The lookup never blocks on a queue with room for 16 results.
        var results: [32]HostName.LookupResult = undefined;
        var queue: Io.Queue(HostName.LookupResult) = .init(&results);
        var task = io.async(HostName.lookup, .{ try HostName.init(url.host), io, &queue, .{ .port = url.port } });
        defer task.cancel(io) catch {};
        var resolved = false;
        while (queue.getOne(io)) |result| switch (result) {
            .address => |address| {
                resolved = true;
                self.add(address);
            },
            .canonical_name => {},
        } else |err| switch (err) {
            error.Canceled => |e| return e,
            error.Closed => try task.await(io),
        }
        if (!resolved) return error.UnknownHostName;
    }

    const Dialed = net.IpAddress.ConnectError!net.Stream;

    /// Dials all addresses at once and returns the first connection, so an
    /// unreachable address does not use up the connect timeout.
    fn connect(self: *const Addresses, io: Io) !net.Stream {
        var results: [addresses_max]Dialed = undefined;
        var queue: Io.Queue(Dialed) = .init(&results);
        var group: Io.Group = .init;
        defer {
            group.cancel(io);
            queue.close(io);
            while (queue.getOneUncancelable(io)) |loser| {
                if (loser) |stream| stream.close(io) else |_| {}
            } else |_| {}
        }
        for (self.items[0..self.len]) |address| group.async(io, dial, .{ io, address, &queue });
        var failure: net.IpAddress.ConnectError = error.ConnectionRefused;
        for (0..self.len) |_| {
            const result = queue.getOne(io) catch |err| switch (err) {
                error.Canceled => |e| return e,
                error.Closed => unreachable,
            };
            failure = if (result) |stream| return stream else |err| err;
        }
        return failure;
    }

    fn dial(io: Io, address: net.IpAddress, queue: *Io.Queue(Dialed)) Io.Cancelable!void {
        const result: Dialed = address.connect(io, .{ .mode = .stream });
        if (result) |_| {} else |err| if (err == error.Canceled) return error.Canceled;
        // The queue holds every result and closes after the group ends.
        queue.putOneUncancelable(io, result) catch unreachable;
    }
};
