//! Standalone HTTPS consumer for the zero-C-dependency `core` profile.
//!
//! sluice's core TCP transport (`core_io.os_driver.TcpStream`) carries the
//! ciphertext, the Zig standard-library TLS client (`std.crypto.tls.Client`)
//! authenticates the server against the URL host name, and
//! `sluice.executeOnTransport` runs one bounded HTTP/1.1 exchange over the
//! decrypted stream.
//!
//!     core-https [--connect IPV4:PORT] [--ca-file PEM] [--timeout-ms N] https://host[:port]/path
//!
//! `--connect` only changes where the TCP connection goes. SNI, certificate
//! host verification and the `Host` header always use the URL host name.

const std = @import("std");
const sluice = @import("sluice");

const Io = std.Io;
const TlsClient = std.crypto.tls.Client;
const Bundle = std.crypto.Certificate.Bundle;
const HostName = Io.net.HostName;
const Address = sluice.core_io.Address;
const TcpStream = sluice.core_io.os_driver.TcpStream;

pub const Target = struct {
    /// URL host name; used for the dial lookup, SNI, certificate verification and `Host`.
    host: []const u8,
    port: u16,
    /// Origin-form request target (`/path?query`), fragment removed.
    path: []const u8,
};

/// Parses an `https://` URL into borrowed slices of `url`. Only host names and
/// IPv4 literals are accepted because the core transport dials IPv4.
pub fn parseHttpsUrl(url: []const u8) error{ InvalidUrl, UnsupportedScheme }!Target {
    const uri = std.Uri.parse(url) catch return error.InvalidUrl;
    if (!std.ascii.eqlIgnoreCase(uri.scheme, "https")) return error.UnsupportedScheme;
    if (uri.user != null or uri.password != null) return error.InvalidUrl;
    const host = switch (uri.host orelse return error.InvalidUrl) {
        .raw, .percent_encoded => |bytes| bytes,
    };
    HostName.validate(host) catch return error.InvalidUrl;

    const authority_start = (std.mem.indexOf(u8, url, "://") orelse return error.InvalidUrl) + 3;
    const rest = url[authority_start..];
    const target_start = std.mem.indexOfAny(u8, rest, "/?#") orelse rest.len;
    const target_end = std.mem.indexOfScalar(u8, rest, '#') orelse rest.len;
    const path = rest[target_start..target_end];
    if (path.len != 0 and path[0] != '/') return error.InvalidUrl;
    return .{
        .host = host,
        .port = uri.port orelse 443,
        .path = if (path.len == 0) "/" else path,
    };
}

/// Resolves the URL host to an IPv4 address for the core transport.
pub fn resolveIpv4(io: Io, host: []const u8, port: u16) !Address {
    if (Io.net.Ip4Address.parse(host, port)) |ip4| {
        return .{ .ip_v4 = ip4.bytes, .port = port };
    } else |_| {}
    const name = try HostName.init(host);
    // `lookup` does not block with at least 16 queue slots, and closes the queue.
    var results: [16]HostName.LookupResult = undefined;
    var queue: Io.Queue(HostName.LookupResult) = .init(&results);
    try name.lookup(io, &queue, .{ .port = port, .family = .ip4 });
    while (queue.getOne(io)) |result| switch (result) {
        .address => |ip| switch (ip) {
            .ip4 => |ip4| return .{ .ip_v4 = ip4.bytes, .port = port },
            .ip6 => {},
        },
        .canonical_name => {},
    } else |err| switch (err) {
        error.Closed => return error.UnknownHostName,
        error.Canceled => |e| return e,
    }
}

/// Parses a `--connect` override such as `127.0.0.1:8443`.
pub fn parseDialOverride(text: []const u8) error{InvalidDialAddress}!Address {
    const ip = Io.net.IpAddress.parseLiteral(text) catch return error.InvalidDialAddress;
    return switch (ip) {
        .ip4 => |ip4| if (ip4.port == 0) error.InvalidDialAddress else .{ .ip_v4 = ip4.bytes, .port = ip4.port },
        .ip6 => error.InvalidDialAddress,
    };
}

pub const Trust = union(enum) {
    /// Operating-system trust store (`Bundle.rescan`).
    system,
    /// Only the PEM roots in this file (a private CA).
    ca_file: []const u8,
};

/// Fills a caller-owned `bundle`. The caller releases it with `bundle.deinit(gpa)`;
/// the TLS client borrows it only while `Connection.open` runs the handshake.
pub fn loadTrust(gpa: std.mem.Allocator, io: Io, trust: Trust, bundle: *Bundle) !void {
    const now = Io.Clock.real.now(io);
    switch (trust) {
        .system => try bundle.rescan(gpa, io, now),
        .ca_file => |path| if (std.fs.path.isAbsolute(path))
            try bundle.addCertsFromFilePathAbsolute(gpa, io, now, path)
        else
            try bundle.addCertsFromFilePath(gpa, io, now, Io.Dir.cwd(), path),
    }
    if (bundle.map.count() == 0) return error.EmptyTrustStore;
}

/// `std.Io.Reader` pulling TLS ciphertext from a sluice `TcpStream`, with an
/// overall wall-clock deadline on top of the socket receive timeout.
pub const SocketReader = struct {
    io: Io,
    stream: *const TcpStream,
    deadline_ns: i96,
    err: ?anyerror = null,
    interface: Io.Reader,

    pub fn init(io: Io, stream: *const TcpStream, deadline_ns: i96, buffer: []u8) SocketReader {
        return .{
            .io = io,
            .stream = stream,
            .deadline_ns = deadline_ns,
            .interface = .{ .vtable = &.{ .stream = streamFn }, .buffer = buffer, .seek = 0, .end = 0 },
        };
    }

    fn streamFn(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const self: *SocketReader = @alignCast(@fieldParentPtr("interface", r));
        if (Io.Clock.awake.now(self.io).nanoseconds >= self.deadline_ns) {
            self.err = error.ReadTimeout;
            return error.ReadFailed;
        }
        const dest = limit.slice(try w.writableSliceGreedy(1));
        const n = self.stream.read(self.io, dest) catch |err| {
            self.err = if (err == error.WouldBlock) error.ReadTimeout else err;
            return error.ReadFailed;
        };
        if (n == 0) return error.EndOfStream;
        w.advance(n);
        return n;
    }
};

/// `std.Io.Writer` pushing TLS ciphertext into a sluice `TcpStream`.
pub const SocketWriter = struct {
    io: Io,
    stream: *const TcpStream,
    err: ?anyerror = null,
    interface: Io.Writer,

    pub fn init(io: Io, stream: *const TcpStream, buffer: []u8) SocketWriter {
        return .{
            .io = io,
            .stream = stream,
            .interface = .{ .vtable = &.{ .drain = drain }, .buffer = buffer },
        };
    }

    fn send(self: *SocketWriter, bytes: []const u8) Io.Writer.Error!void {
        self.stream.writeAll(self.io, bytes) catch |err| {
            self.err = if (err == error.WouldBlock) error.WriteTimeout else err;
            return error.WriteFailed;
        };
    }

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const self: *SocketWriter = @alignCast(@fieldParentPtr("interface", w));
        try self.send(w.buffered());
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |bytes| {
            try self.send(bytes);
            n += bytes.len;
        }
        const pattern = data[data.len - 1];
        for (0..splat) |_| {
            try self.send(pattern);
            n += pattern.len;
        }
        return n;
    }
};

pub const ConnectOptions = struct {
    /// TCP destination; `null` resolves the URL host. SNI and certificate checks
    /// still use the URL host when this is set (for example a loopback fixture).
    dial: ?Address = null,
    /// Socket timeouts and overall deadline for the handshake plus exchange.
    timeout_ms: u32 = 10_000,
};

/// One TLS connection. It is self-referential (the TLS client points at the
/// socket adapters, which point at the stream and buffers): open it in place
/// and do not move it until `close`.
pub const Connection = struct {
    stream: TcpStream,
    socket_reader: SocketReader,
    socket_writer: SocketWriter,
    tls_client: TlsClient,
    /// Ciphertext in/out and plaintext in must each hold a full TLS record.
    ciphertext_in: [TlsClient.min_buffer_len]u8,
    ciphertext_out: [TlsClient.min_buffer_len]u8,
    plaintext_in: [TlsClient.min_buffer_len]u8,
    plaintext_out: [4096]u8,

    pub fn open(
        self: *Connection,
        io: Io,
        gpa: std.mem.Allocator,
        target: Target,
        ca_bundle: *Bundle,
        options: ConnectOptions,
    ) !void {
        const timeout_ms = @max(options.timeout_ms, 1);
        const deadline_ns = Io.Clock.awake.now(io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
        const dial = options.dial orelse try resolveIpv4(io, target.host, target.port);

        self.stream = try TcpStream.connect(io, dial);
        errdefer self.stream.close(io);
        self.stream.setTimeouts(timeout_ms, timeout_ms);
        self.socket_reader = .init(io, &self.stream, deadline_ns, &self.ciphertext_in);
        self.socket_writer = .init(io, &self.stream, &self.ciphertext_out);

        var entropy: [TlsClient.Options.entropy_len]u8 = undefined;
        io.random(&entropy);
        defer std.crypto.secureZero(u8, &entropy);
        // Only the handshake reads the bundle, so a private lock is sufficient.
        var ca_lock: Io.RwLock = .init;
        self.tls_client = TlsClient.init(&self.socket_reader.interface, &self.socket_writer.interface, .{
            .host = .{ .explicit = target.host },
            .ca = .{ .bundle = .{ .gpa = gpa, .io = io, .lock = &ca_lock, .bundle = ca_bundle } },
            .read_buffer = &self.plaintext_in,
            .write_buffer = &self.plaintext_out,
            .entropy = &entropy,
            .realtime_now = Io.Clock.real.now(io),
        }) catch |err| return self.ioError(err);
    }

    /// Sends `close_notify`, flushes it to the socket and closes the socket.
    pub fn close(self: *Connection, io: Io) void {
        self.tls_client.end() catch {};
        self.socket_writer.interface.flush() catch {};
        self.stream.close(io);
    }

    /// sluice transport vtable over the decrypted stream.
    pub fn transport(self: *Connection) sluice.Transport {
        return .{ .ctx = self, .writeAllFn = writeAll, .readFn = read };
    }

    fn writeAll(ctx: *anyopaque, data: []const u8) anyerror!void {
        const self: *Connection = @ptrCast(@alignCast(ctx));
        const plaintext = &self.tls_client.writer;
        plaintext.writeAll(data) catch |err| return self.ioError(err);
        // Seal buffered plaintext into TLS records, then push that ciphertext
        // onto the socket; neither layer flushes on its own.
        plaintext.flush() catch |err| return self.ioError(err);
        self.socket_writer.interface.flush() catch |err| return self.ioError(err);
    }

    fn read(ctx: *anyopaque, buf: []u8) anyerror!usize {
        const self: *Connection = @ptrCast(@alignCast(ctx));
        const plaintext = &self.tls_client.reader;
        // Hand out already-decrypted bytes first; only pull another record when
        // none are buffered (`readVec` would block for more after a partial copy).
        const available = plaintext.peekGreedy(1) catch |err| switch (err) {
            error.EndOfStream => return 0,
            error.ReadFailed => return self.tls_client.read_err orelse self.ioError(err),
        };
        const n = @min(available.len, buf.len);
        @memcpy(buf[0..n], available[0..n]);
        plaintext.toss(n);
        return n;
    }

    /// Replaces the generic `ReadFailed`/`WriteFailed` with the recorded cause.
    fn ioError(self: *const Connection, err: anyerror) anyerror {
        return switch (err) {
            error.ReadFailed => self.socket_reader.err orelse err,
            error.WriteFailed => self.socket_writer.err orelse err,
            else => err,
        };
    }
};

pub const FetchOptions = struct {
    connect: ConnectOptions = .{},
    max_body_bytes: u32 = 64 * 1024,
};

/// Performs one authenticated `GET`. The returned response borrows `resp_buf`;
/// `ca_bundle` stays owned by the caller and is only read during the handshake.
/// Time is bounded by the connection's socket timeouts and overall deadline;
/// `executeOnTransport` adds the HTTP framing and body-size limits.
pub fn fetch(
    io: Io,
    gpa: std.mem.Allocator,
    url: []const u8,
    ca_bundle: *Bundle,
    options: FetchOptions,
    conn: *Connection,
    wire_scratch: []u8,
    resp_buf: []u8,
) !sluice.ClientResponse {
    const target = try parseHttpsUrl(url);
    var host_header_buf: [HostName.max_len + ":65535".len]u8 = undefined;
    const host_header = if (target.port == 443)
        target.host
    else
        try std.fmt.bufPrint(&host_header_buf, "{s}:{d}", .{ target.host, target.port });

    try conn.open(io, gpa, target, ca_bundle, options.connect);
    defer conn.close(io);
    return sluice.executeOnTransport(conn.transport(), .{
        .method = .GET,
        .path = target.path,
        .host = host_header,
        .max_body_bytes = options.max_body_bytes,
    }, wire_scratch, resp_buf);
}

const usage =
    \\usage: core-https [--connect IPV4:PORT] [--ca-file PEM] [--timeout-ms N] https://host[:port]/path
    \\  --connect     dial this address instead of resolving the URL host;
    \\                the certificate is still verified against the URL host
    \\  --ca-file     trust only the PEM roots in this file (default: system trust store)
    \\  --timeout-ms  socket timeouts and overall deadline (default 10000)
    \\
;

fn fail(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("core-https: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;

    var url: ?[]const u8 = null;
    var trust: Trust = .system;
    var options: FetchOptions = .{};
    var args = try init.minimal.args.iterateAllocator(init.arena.allocator());
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--connect")) {
            const text = args.next() orelse fail("--connect needs IPV4:PORT", .{});
            options.connect.dial = parseDialOverride(text) catch fail("invalid --connect {s}", .{text});
        } else if (std.mem.eql(u8, arg, "--ca-file")) {
            trust = .{ .ca_file = args.next() orelse fail("--ca-file needs a path", .{}) };
        } else if (std.mem.eql(u8, arg, "--timeout-ms")) {
            const text = args.next() orelse fail("--timeout-ms needs a value", .{});
            options.connect.timeout_ms = std.fmt.parseInt(u32, text, 10) catch fail("invalid --timeout-ms {s}", .{text});
        } else if (url == null and !std.mem.startsWith(u8, arg, "-")) {
            url = arg;
        } else {
            std.debug.print("{s}", .{usage});
            std.process.exit(2);
        }
    }
    const url_text = url orelse {
        std.debug.print("{s}", .{usage});
        std.process.exit(2);
    };

    var ca_bundle: Bundle = .empty;
    defer ca_bundle.deinit(gpa);
    loadTrust(gpa, io, trust, &ca_bundle) catch |err| fail("loading trust: {t}", .{err});

    // About 66 KiB of TLS buffers; static so the example's stack stays small.
    const state = struct {
        var conn: Connection = undefined;
        var wire_scratch: [4096]u8 = undefined;
        var resp_buf: [96 * 1024]u8 = undefined;
    };
    const resp = fetch(io, gpa, url_text, &ca_bundle, options, &state.conn, &state.wire_scratch, &state.resp_buf) catch |err|
        fail("{t}", .{err});

    var out_buf: [1024]u8 = undefined;
    var stdout = Io.File.stdout().writerStreaming(io, &out_buf);
    try stdout.interface.print("HTTP {d}\n{s}\n", .{ resp.status, resp.body });
    try stdout.interface.flush();
}

test "parseHttpsUrl keeps the URL host and origin-form target" {
    const t = try parseHttpsUrl("https://service.example.test:8443/v1/items?limit=2#frag");
    try std.testing.expectEqualStrings("service.example.test", t.host);
    try std.testing.expectEqual(@as(u16, 8443), t.port);
    try std.testing.expectEqualStrings("/v1/items?limit=2", t.path);

    const root = try parseHttpsUrl("https://service.example.test");
    try std.testing.expectEqual(@as(u16, 443), root.port);
    try std.testing.expectEqualStrings("/", root.path);

    try std.testing.expectError(error.UnsupportedScheme, parseHttpsUrl("http://service.example.test/"));
    try std.testing.expectError(error.InvalidUrl, parseHttpsUrl("https://user@service.example.test/"));
    try std.testing.expectError(error.InvalidUrl, parseHttpsUrl("https://service.example.test?x=1"));
}

test "parseDialOverride accepts only IPv4 with a port" {
    const addr = try parseDialOverride("127.0.0.1:8443");
    try std.testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, &addr.ip_v4);
    try std.testing.expectEqual(@as(u16, 8443), addr.port);
    try std.testing.expectError(error.InvalidDialAddress, parseDialOverride("127.0.0.1"));
    try std.testing.expectError(error.InvalidDialAddress, parseDialOverride("[::1]:8443"));
    try std.testing.expectError(error.InvalidDialAddress, parseDialOverride("localhost:8443"));
}
