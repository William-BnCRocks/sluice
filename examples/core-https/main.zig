//! Standalone HTTPS consumer for the zero-C-dependency `core` profile.
//!
//! `std.Io.net.Stream` carries the ciphertext, `std.crypto.tls.Client`
//! authenticates the server against the URL's DNS host name, and
//! `sluice.executeOnTransport` runs one bounded HTTP/1.1 exchange over the
//! decrypted stream.
//!
//!     core-https [--connect IP:PORT] [--ca-file PEM] https://host[:port][/path][?query]
//!
//! `--connect` only changes where the TCP connection goes. SNI, certificate
//! host verification and the `Host` header always use the URL host name.
//!
//! Without `--ca-file` the server is checked against the OS trust store. With
//! it, only the file's roots are trusted. Sluice's verified TLS client is
//! Zig's TLS client with every certificate, peer and anchor, decoded and
//! checked by `packages/tls/certificate_policy.zig` before Zig parses it.
//!
//! The example sets no deadlines: a peer that stalls without closing keeps it
//! waiting. Run it under a supervisor (the fixture test uses a wall-clock
//! kill) or cancel the task through `std.Io` when a time bound is needed.

const std = @import("std");
const sluice = @import("sluice");

const Io = std.Io;
const net = Io.net;
const TlsClient = @import("tls_client");
const Bundle = std.crypto.Certificate.Bundle;

/// Largest decoded response body the example accepts.
pub const max_body_bytes: u32 = 64 * 1024;
/// `executeOnTransport` stores the response head and the decoded body in one
/// buffer, so sizing it for both leaves `max_body_bytes` as the only body limit.
pub const response_buffer_len = sluice.http_wire.header_bytes_max + max_body_bytes;

pub const Target = struct {
    /// URL DNS host name; used for the lookup, SNI, certificate verification and `Host`.
    host: []const u8,
    port: u16,
    /// Origin-form request target: the URL's path and query as written, `/`
    /// when the path is empty, fragment removed.
    path: []const u8,
};

// RFC 6066 uses DNS presentation form without the final root dot for SNI.
fn tlsDnsName(host: []const u8) []const u8 {
    return std.mem.cutSuffix(u8, host, ".") orelse host;
}

/// Parses an `https://` URL into slices of `url` (or of `path_buf` when an
/// empty path needs a leading `/`). Percent-encoding is preserved as written.
pub fn parseHttpsUrl(url: []const u8, path_buf: []u8) error{ InvalidUrl, UnsupportedScheme, UrlTooLong }!Target {
    const uri = std.Uri.parse(url) catch return error.InvalidUrl;
    if (!std.ascii.eqlIgnoreCase(uri.scheme, "https")) return error.UnsupportedScheme;
    if (uri.user != null or uri.password != null) return error.InvalidUrl;
    const host = switch (uri.host orelse return error.InvalidUrl) {
        .raw, .percent_encoded => |bytes| bytes,
    };
    // Certificates are checked against a DNS name, so IP literals are refused.
    net.HostName.validate(host) catch return error.InvalidUrl;
    const tls_name = tlsDnsName(host);
    if (tls_name.len == 0 or uri.port == 0) return error.InvalidUrl;
    const last_label = if (std.mem.lastIndexOfScalar(u8, tls_name, '.')) |dot| tls_name[dot + 1 ..] else tls_name;
    if (isNumericHostLabel(last_label)) return error.InvalidUrl;
    if (net.IpAddress.parse(tls_name, 0)) |_| return error.InvalidUrl else |_| {}

    // `std.Uri.parse` has validated the URL; slice the raw text after the
    // authority so the target keeps its original encoding.
    const rest = url[std.mem.indexOf(u8, url, "://").? + 3 ..];
    const start = std.mem.indexOfAny(u8, rest, "/?#") orelse rest.len;
    const end = std.mem.indexOfScalar(u8, rest, '#') orelse rest.len;
    const raw = rest[start..end];
    for (raw) |byte| if (byte <= 0x20 or byte >= 0x7f) return error.InvalidUrl;
    const path = if (raw.len != 0 and raw[0] == '/')
        raw
    else
        std.fmt.bufPrint(path_buf, "/{s}", .{raw}) catch return error.UrlTooLong;
    return .{ .host = host, .port = uri.port orelse 443, .path = path };
}

// Resolvers may interpret a numeric last label as an IPv4 address in
// single-number, abbreviated, octal or hexadecimal notation.
fn isNumericHostLabel(label: []const u8) bool {
    if (label.len == 0) return false;
    if (std.ascii.startsWithIgnoreCase(label, "0x")) {
        if (label.len == 2) return false;
        for (label[2..]) |byte| if (!std.ascii.isHex(byte)) return false;
    } else {
        for (label) |byte| if (!std.ascii.isDigit(byte)) return false;
    }
    return true;
}

/// Parses a `--connect` override such as `127.0.0.1:8443` or `[::1]:8443`.
pub fn parseDialOverride(text: []const u8) error{InvalidDialAddress}!net.IpAddress {
    const addr = net.IpAddress.parseLiteral(text) catch return error.InvalidDialAddress;
    if (addr.getPort() == 0) return error.InvalidDialAddress;
    return addr;
}

pub const Trust = union(enum) {
    /// Operating-system trust store (`TlsClient.rescanSystemRoots`; on Windows
    /// the OS may supply a missing root, which must then pass the same anchor policy).
    system,
    /// Only the PEM roots in this file (a private CA); the OS store is never consulted.
    ca_file: []const u8,
};

/// Trust anchors for TLS sessions. Free with `deinit`.
pub const Roots = struct {
    bundle: Bundle,
    allocator: std.mem.Allocator,
    lock: Io.RwLock = .init,
    /// True for `.ca_file`: a chain `bundle` does not authorize is rejected
    /// without asking the OS for a missing root.
    exclusive: bool,

    pub fn deinit(self: *Roots) void {
        self.bundle.deinit(self.allocator);
    }
};

/// The returned roots hold only the selected certificates and are owned by the caller.
pub fn loadTrust(gpa: std.mem.Allocator, io: Io, trust: Trust) !Roots {
    var bundle: Bundle = .empty;
    errdefer bundle.deinit(gpa);
    const now = Io.Clock.real.now(io);
    switch (trust) {
        .system => try TlsClient.rescanSystemRoots(&bundle, gpa, io, now),
        .ca_file => |path| if (std.fs.path.isAbsolute(path))
            try bundle.addCertsFromFilePathAbsolute(gpa, io, now, path)
        else
            try bundle.addCertsFromFilePath(gpa, io, now, Io.Dir.cwd(), path),
    }
    if (bundle.map.count() == 0) return error.EmptyTrustStore;
    return .{ .bundle = bundle, .allocator = gpa, .exclusive = trust == .ca_file };
}

/// One TLS connection. The TLS client points at the stream reader and writer,
/// which point at the buffers below: open it in place and do not move it
/// until `close`.
pub const Connection = struct {
    stream: net.Stream,
    stream_reader: net.Stream.Reader,
    stream_writer: net.Stream.Writer,
    tls_client: TlsClient,
    // Ciphertext in/out and plaintext in must each hold a full TLS record.
    ciphertext_in: [TlsClient.min_buffer_len]u8,
    ciphertext_out: [TlsClient.min_buffer_len]u8,
    plaintext_in: [TlsClient.min_buffer_len]u8,
    plaintext_out: [4096]u8,

    /// Dials `dial`, or resolves and dials `target.host` when it is null, then
    /// runs the TLS handshake. Concurrent sessions share the lock in `roots`.
    pub fn open(
        self: *Connection,
        io: Io,
        target: Target,
        dial: ?net.IpAddress,
        roots: *Roots,
    ) !void {
        self.stream = if (dial) |addr|
            try addr.connect(io, .{ .mode = .stream })
        else
            try (try net.HostName.init(target.host)).connect(io, target.port, .{ .mode = .stream });
        errdefer self.stream.close(io);
        self.stream_reader = self.stream.reader(io, &self.ciphertext_in);
        self.stream_writer = self.stream.writer(io, &self.ciphertext_out);

        var entropy: [TlsClient.Options.entropy_len]u8 = undefined;
        try io.randomSecure(&entropy);
        defer std.crypto.secureZero(u8, &entropy);
        self.tls_client = TlsClient.init(&self.stream_reader.interface, &self.stream_writer.interface, .{
            .host = .{ .explicit = tlsDnsName(target.host) },
            .ca = .{ .bundle = .{
                .gpa = roots.allocator,
                .io = io,
                .lock = &roots.lock,
                .bundle = &roots.bundle,
                .allow_system_fallback = !roots.exclusive,
            } },
            .read_buffer = &self.plaintext_in,
            .write_buffer = &self.plaintext_out,
            .entropy = &entropy,
            .realtime_now = Io.Clock.real.now(io),
        }) catch |err| return self.socketError(err);
    }

    /// Sends `close_notify`, flushes it to the socket and closes the socket.
    pub fn close(self: *Connection, io: Io) void {
        self.tls_client.end() catch {};
        self.stream_writer.interface.flush() catch {};
        self.stream.close(io);
    }

    /// sluice transport vtable over the decrypted stream.
    pub fn transport(self: *Connection) sluice.Transport {
        return .{ .ctx = self, .writeAllFn = writeAll, .readFn = read };
    }

    fn writeAll(ctx: *anyopaque, data: []const u8) anyerror!void {
        const self: *Connection = @ptrCast(@alignCast(ctx));
        const plaintext = &self.tls_client.writer;
        plaintext.writeAll(data) catch |err| return self.socketError(err);
        // Seal buffered plaintext into TLS records, then send that ciphertext;
        // neither writer flushes on its own.
        plaintext.flush() catch |err| return self.socketError(err);
        self.stream_writer.interface.flush() catch |err| return self.socketError(err);
    }

    fn read(ctx: *anyopaque, buf: []u8) anyerror!usize {
        const self: *Connection = @ptrCast(@alignCast(ctx));
        const plaintext = &self.tls_client.reader;
        // Return decrypted bytes that are already buffered before reading
        // another record; `readVec` can block for more after a partial copy.
        const available = plaintext.peekGreedy(1) catch |err| switch (err) {
            // Only after `close_notify`; a bare TCP close is `TlsConnectionTruncated`.
            error.EndOfStream => return 0,
            error.ReadFailed => return self.tls_client.read_err orelse self.socketError(err),
        };
        const n = @min(available.len, buf.len);
        @memcpy(buf[0..n], available[0..n]);
        plaintext.toss(n);
        return n;
    }

    /// Replaces a generic `ReadFailed`/`WriteFailed` with the socket's error.
    fn socketError(self: *const Connection, err: anyerror) anyerror {
        return switch (err) {
            error.ReadFailed => if (self.stream_reader.err) |e| e else err,
            error.WriteFailed => if (self.stream_writer.err) |e| e else err,
            else => err,
        };
    }
};

/// Performs one authenticated `GET` with `Connection: close`. The returned body
/// is complete: `executeOnTransport` reads exactly `Content-Length` bytes, a
/// chunked body through its last chunk, or an undelimited body up to
/// `close_notify`, and fails with `Incomplete`, `TlsConnectionTruncated` or
/// `PayloadTooLarge` otherwise. The response borrows `resp_buf`, which must
/// hold `response_buffer_len` bytes.
pub fn fetch(
    io: Io,
    target: Target,
    dial: ?net.IpAddress,
    roots: *Roots,
    conn: *Connection,
    wire_scratch: []u8,
    resp_buf: []u8,
) !sluice.ClientResponse {
    std.debug.assert(resp_buf.len >= response_buffer_len);
    var host_header_buf: [net.HostName.max_len + ":65535".len]u8 = undefined;
    const host_header = if (target.port == 443)
        target.host
    else
        try std.fmt.bufPrint(&host_header_buf, "{s}:{d}", .{ target.host, target.port });

    try conn.open(io, target, dial, roots);
    defer conn.close(io);
    return sluice.executeOnTransport(conn.transport(), .{
        .method = .GET,
        .path = target.path,
        .host = host_header,
        .max_body_bytes = max_body_bytes,
    }, wire_scratch, resp_buf);
}

const usage =
    \\usage: core-https [--connect IP:PORT] [--ca-file PEM] https://host[:port][/path][?query]
    \\  --connect  dial this address instead of resolving the URL host;
    \\             the certificate is still verified against the URL host
    \\  --ca-file  trust only the PEM roots in this file (default: OS trust store)
    \\
;

fn fail(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("core-https: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}

fn usageExit() noreturn {
    std.debug.print("{s}", .{usage});
    std.process.exit(2);
}

pub fn main(init: std.process.Init) void {
    run(init) catch |err| fail("{t}", .{err});
}

fn run(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;

    var url: ?[]const u8 = null;
    var trust: Trust = .system;
    var dial: ?net.IpAddress = null;
    var args = try init.minimal.args.iterateAllocator(init.arena.allocator());
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--connect")) {
            const text = args.next() orelse usageExit();
            dial = parseDialOverride(text) catch fail("invalid --connect {s}", .{text});
        } else if (std.mem.eql(u8, arg, "--ca-file")) {
            trust = .{ .ca_file = args.next() orelse usageExit() };
        } else if (url == null and !std.mem.startsWith(u8, arg, "-")) {
            url = arg;
        } else usageExit();
    }

    const state = struct {
        // About 70 KiB of TLS buffers plus the response buffer; static so the
        // stack stays small.
        var conn: Connection = undefined;
        var path_buf: [8192]u8 = undefined;
        var wire_scratch: [12 * 1024]u8 = undefined;
        var resp_buf: [response_buffer_len]u8 = undefined;
    };
    const target = parseHttpsUrl(url orelse usageExit(), &state.path_buf) catch |err| fail("{t}", .{err});

    var roots = try loadTrust(gpa, io, trust);
    defer roots.deinit();

    const resp = try fetch(io, target, dial, &roots, &state.conn, &state.wire_scratch, &state.resp_buf);

    var out_buf: [4096]u8 = undefined;
    var stdout = Io.File.stdout().writerStreaming(io, &out_buf);
    try stdout.interface.print("HTTP {d}\n{s}", .{ resp.status, resp.body });
    try stdout.interface.flush();
}

test "parseHttpsUrl keeps the URL host and origin-form target" {
    var buf: [64]u8 = undefined;
    const t = try parseHttpsUrl("https://service.example.test:8443/v1/items?limit=2#frag", &buf);
    try std.testing.expectEqualStrings("service.example.test", t.host);
    try std.testing.expectEqual(@as(u16, 8443), t.port);
    try std.testing.expectEqualStrings("/v1/items?limit=2", t.path);

    const root = try parseHttpsUrl("https://service.example.test", &buf);
    try std.testing.expectEqual(@as(u16, 443), root.port);
    try std.testing.expectEqualStrings("/", root.path);

    try std.testing.expectEqualStrings("/", (try parseHttpsUrl("https://service.example.test#frag", &buf)).path);
    try std.testing.expectEqualStrings("/?x=1", (try parseHttpsUrl("https://service.example.test?x=1", &buf)).path);
    try std.testing.expectEqualStrings("/?x=%2F", (try parseHttpsUrl("https://service.example.test:8443?x=%2F#f", &buf)).path);
    try std.testing.expectEqualStrings(
        "/a%20b/c%2Fd?q=%41&r=b%26c",
        (try parseHttpsUrl("https://service.example.test/a%20b/c%2Fd?q=%41&r=b%26c#x%20y", &buf)).path,
    );

    try std.testing.expectError(error.UnsupportedScheme, parseHttpsUrl("http://service.example.test/", &buf));
    try std.testing.expectError(error.InvalidUrl, parseHttpsUrl("https://user@service.example.test/", &buf));
    try std.testing.expectError(error.InvalidUrl, parseHttpsUrl("https://127.0.0.1/", &buf));
    try std.testing.expectError(error.InvalidUrl, parseHttpsUrl("https://[::1]/", &buf));
    var tiny: [2]u8 = undefined;
    try std.testing.expectError(error.UrlTooLong, parseHttpsUrl("https://service.example.test?x=1", &tiny));
}

test "absolute DNS names preserve their authority and exclude IP literals" {
    var buf: [128]u8 = undefined;
    const target = try parseHttpsUrl("https://service.example.test./", &buf);
    try std.testing.expectEqualStrings("service.example.test.", target.host);
    try std.testing.expectEqualStrings("service.example.test", tlsDnsName(target.host));
    try std.testing.expectError(error.InvalidUrl, parseHttpsUrl("https://127.0.0.1./", &buf));
}

test "HTTPS URLs require a DNS name, nonzero port and visible ASCII request target" {
    var buf: [128]u8 = undefined;
    for ([_][]const u8{
        "https://127.1/",             "https://2130706433/",        "https://0X7f000001./",
        "https://0177.0.0.1/",        "https://example.test:0/",    "https://example.test/a b",
        "https://example.test/?q=\r", "https://example.test/a\x00", "https://example.test/a\x7f",
    }) |url| try std.testing.expectError(error.InvalidUrl, parseHttpsUrl(url, &buf));
    try std.testing.expectEqualStrings("/a%20b", (try parseHttpsUrl("https://node42.example/a%20b", &buf)).path);
}

test "parseDialOverride needs an IP literal with a port" {
    const v4 = try parseDialOverride("127.0.0.1:8443");
    try std.testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, &v4.ip4.bytes);
    try std.testing.expectEqual(@as(u16, 8443), v4.getPort());
    const v6 = try parseDialOverride("[::1]:8443");
    try std.testing.expectEqual(@as(u16, 8443), v6.getPort());
    try std.testing.expectError(error.InvalidDialAddress, parseDialOverride("127.0.0.1"));
    try std.testing.expectError(error.InvalidDialAddress, parseDialOverride("127.0.0.1:0"));
    try std.testing.expectError(error.InvalidDialAddress, parseDialOverride("localhost:8443"));
}

test "the TLS client keeps the OS fallback unless it is switched off" {
    const BundleOptions = @FieldType(@FieldType(TlsClient.Options, "ca"), "bundle");
    var bundle: Bundle = .empty;
    var lock: Io.RwLock = .init;
    const stock: BundleOptions = .{ .gpa = std.testing.allocator, .io = std.testing.io, .lock = &lock, .bundle = &bundle };
    try std.testing.expect(stock.allow_system_fallback);
}
