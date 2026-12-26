//! One outgoing TCP or TLS connection to the host of a URL.
//!
//! `fetch` runs its HTTP/1.1 exchange over a `Connection`. A protocol that
//! drives the byte stream itself, such as HTTP/2, opens one with its own
//! `alpn_protocols` and reads `negotiatedProtocol` to learn what the server
//! chose. Address checks, trust and certificate rules are those of `fetch`.

const std = @import("std");
const TlsClient = @import("verified_tls_client");
const fetch = @import("fetch.zig");
const policy = @import("policy.zig");

const Io = std.Io;
const net = Io.net;

/// Oldest TLS version accepted from a server.
pub const MinTlsVersion = TlsClient.MinVersion;

pub const Options = struct {
    trust: fetch.Trust = .system,
    ssrf_policy: policy.SsrfPolicy = .{},
    enforce_ssrf: bool = true,
    /// Application protocols to offer an `https` server, best first, such as
    /// `&.{ "h2", "http/1.1" }`. The names must outlive the connection.
    alpn_protocols: []const []const u8 = &.{},
    /// See `FetchOptions.min_tls_version`.
    min_tls_version: MinTlsVersion = .tls_1_2,
    /// See `FetchOptions.spki_pins`.
    spki_pins: ?[]const [32]u8 = null,
};

/// The TLS client and the socket reader and writer point into this value, so
/// it stays at one address from `open` to `close`. It is about 90 KiB.
///
/// Nothing here has a time limit. Run `open` and all reads and writes in a task
/// and cancel it, as `fetch` does.
///
/// One task may read while another writes. A TLS 1.3 server can ask for new
/// sending keys at any time (`KeyUpdate`). Reading only notes the request; the
/// answer goes out ahead of the next bytes written, or with `flush` alone.
pub const Connection = struct {
    io: Io,
    stream: net.Stream,
    socket_reader: net.Stream.Reader,
    socket_writer: net.Stream.Writer,
    /// Defined for an `https` URL only.
    tls: TlsClient,
    secure: bool,
    // Each holds a whole TLS record; plain TCP uses only the socket buffers.
    socket_in: [TlsClient.min_buffer_len]u8,
    socket_out: [TlsClient.min_buffer_len]u8,
    /// Decrypting a record needs `min_buffer_len` free bytes, so this is room
    /// for one record next to `peek_max` unread bytes.
    plain_in: [TlsClient.min_buffer_len + peek_max]u8,
    plain_out: [4096]u8,

    /// Most bytes to request at once from `reader` with `peek` or `take`: an
    /// HTTP/2 frame of the default maximum size with its header.
    pub const peek_max = 16 * 1024 + 9;

    /// Connects to the URL's host and authenticates an `https` server. After a
    /// failure there is nothing to close. `gpa` is used during the call only,
    /// for `Trust.system`.
    ///
    /// Fails with `SpkiPinsNeedHttps` for pins with an `http` URL. A failed
    /// handshake reports the certificate or TLS error, for example
    /// `CertificateHostMismatch`, `TlsCertificateNotVerified`,
    /// `SpkiPinMismatch`, `TlsVersionBelowMinimum` or `TlsAlpnMismatch`.
    pub fn open(self: *Connection, io: Io, gpa: std.mem.Allocator, url: fetch.Url, options: Options) !void {
        if (url.scheme == .http and options.spki_pins != null) return error.SpkiPinsNeedHttps;
        self.io = io;
        self.secure = false;
        self.stream = try dial(io, url, options);
        errdefer self.stream.close(io);
        self.socket_reader = self.stream.reader(io, &self.socket_in);
        self.socket_writer = self.stream.writer(io, &self.socket_out);
        if (url.scheme == .https) try self.handshake(gpa, url, options);
    }

    /// Closes the socket without a TLS `close_notify`; see `end`.
    pub fn close(self: *Connection) void {
        self.stream.close(self.io);
    }

    /// Flushes, then ends the sending side of a TLS stream with `close_notify`.
    pub fn end(self: *Connection) Io.Writer.Error!void {
        if (self.secure) try self.tls.end();
        try self.socket_writer.interface.flush();
    }

    /// Received application bytes. A TLS stream ends only with the server's
    /// `close_notify`; a bare TCP close fails the read.
    pub fn reader(self: *Connection) *Io.Reader {
        return if (self.secure) &self.tls.reader else &self.socket_reader.interface;
    }

    /// Application bytes to send. Use `flush` of the connection afterwards;
    /// flushing the writer alone seals a TLS record but may not send it.
    pub fn writer(self: *Connection) *Io.Writer {
        return if (self.secure) &self.tls.writer else &self.socket_writer.interface;
    }

    pub fn flush(self: *Connection) Io.Writer.Error!void {
        if (self.secure) try self.tls.writer.flush();
        try self.socket_writer.interface.flush();
    }

    /// The entry of `alpn_protocols` that the server chose, or null when it
    /// chose none.
    pub fn negotiatedProtocol(self: *const Connection) ?[]const u8 {
        return if (self.secure) self.tls.alpn_protocol else null;
    }

    /// The cause behind a `ReadFailed` or `WriteFailed`; other errors are
    /// returned as they are.
    pub fn cause(self: *const Connection, err: anyerror) anyerror {
        switch (err) {
            error.ReadFailed => {
                if (self.socket_reader.err) |e| return e;
                if (self.secure) return self.tls.read_err orelse err;
            },
            error.WriteFailed => if (self.socket_writer.err) |e| return e,
            else => {},
        }
        return err;
    }

    fn dial(io: Io, url: fetch.Url, options: Options) !net.Stream {
        var candidates: fetch.Addresses = .{ .allowed = if (options.enforce_ssrf) options.ssrf_policy else null };
        if (url.address()) |literal| candidates.add(literal) else try candidates.lookup(io, url);
        if (candidates.len == 0) return error.SsrfBlocked;
        return candidates.connect(io);
    }

    fn handshake(self: *Connection, gpa: std.mem.Allocator, url: fetch.Url, options: Options) !void {
        const io = self.io;
        var loaded: ?fetch.Roots = null;
        defer if (loaded) |*own| own.deinit();
        const roots = switch (options.trust) {
            .roots => |shared| shared,
            .system => blk: {
                loaded = try .system(gpa, io);
                break :blk &loaded.?;
            },
        };

        var entropy: [TlsClient.Options.entropy_len]u8 = undefined;
        try io.randomSecure(&entropy);
        defer std.crypto.secureZero(u8, &entropy);
        const literal = url.address();
        self.tls = TlsClient.init(&self.socket_reader.interface, &self.socket_writer.interface, .{
            .host = if (literal) |*address| .{ .ip_address = switch (address.*) {
                inline else => |*ip| &ip.bytes,
            } } else .{ .explicit = url.dnsName() },
            .ca = .{ .bundle = .{
                .gpa = roots.gpa,
                .io = io,
                .lock = &roots.lock,
                .bundle = &roots.bundle,
                .allow_system_fallback = roots.allow_system_fallback,
            } },
            .alpn_protocols = options.alpn_protocols,
            .min_version = options.min_tls_version,
            .spki_pins = options.spki_pins,
            .read_buffer = &self.plain_in,
            .write_buffer = &self.plain_out,
            .entropy = &entropy,
            .realtime_now = Io.Clock.real.now(io),
        }) catch |err| return self.cause(err);
        self.secure = true;
    }
};
