//! Opt-in OTLP/HTTP JSON span push. Request completion copies a `SpanRecord`
//! into a fixed-capacity export queue; one background worker drains it in
//! batches and POSTs them to a collector with bounded attempts.
//!
//! Overload behavior: the queue drops the newest span when full (counted as
//! `dropped_queue_full`). A batch that the collector keeps failing is dropped
//! after `retry_max` retries (counted as `dropped_export_failed`). Producers
//! never block and never perform name resolution or network I/O.
//!
//! A collector name is resolved by a supervised helper process (see
//! `otlp_resolve`), never in this process; IP literals are dialed directly.
//! Each attempt dials the addresses itself and speaks HTTP/1.1 with
//! `std.http.Reader` over one plain or verified TLS connection. `https` uses
//! Sluice's `verified_tls_client`, which applies the shared certificate policy.
//!
//! Each attempt reads the complete HTTP response under the attempt deadline.
//! A 2xx reply counts as delivered only once its body is complete and is a
//! valid `ExportTraceServiceResponse`; `partialSuccess.rejectedSpans` splits
//! the batch into exported and collector-rejected spans and is never retried.

const std = @import("std");
const telemetry = @import("root.zig");
const otlp_resolve = @import("otlp_resolve.zig");
const assert = std.debug.assert;
const net = std.Io.net;
const HostName = net.HostName;
const HttpClient = std.http.Client;
const Certificate = std.crypto.Certificate;
const TlsClient = @import("verified_tls_client");
const TlsHost = @FieldType(TlsClient.Options, "host");
const SpanRecord = telemetry.SpanRecord;
const proto = telemetry.otlp_proto;
const Encoding = enum { json, traces, metrics };

/// Collector address parsed from `http[s]://HOST[:PORT][/PATH]`.
///
/// HOST is a DNS name, a dotted-decimal IPv4 literal or a bracketed IPv6
/// literal. A name whose last label is numeric, such as `127.1`, `0x7f.1` or
/// `127.0.0.1.`, is refused: resolvers may read it as an IPv4 address that the
/// certificate check would not see. The worker dials resolved addresses but keeps HOST for `Host`, TLS server name and
/// certificate verification. `https` uses the system root certificates; a
/// trailing dot is kept in `Host` and left out of the TLS server name. An IP
/// HOST sends no server name and must match an iPAddress subjectAltName of
/// the certificate byte for byte.
/// PORT defaults to 4318 and PATH defaults to `/v1/traces`.
pub const Endpoint = struct {
    pub const Scheme = enum { http, https };
    pub const default_port: u16 = 4318;
    pub const default_path = "/v1/traces";
    pub const target_bytes_max = 256;
    // Room for the longest DNS name or a bracketed IPv6 literal.
    const host_bytes_max = HostName.max_len;

    scheme: Scheme,
    port: u16,
    /// IPv6 literals keep their brackets, as in the URL authority.
    host_buf: [host_bytes_max]u8 = undefined,
    host_len: u16 = 0,
    target_buf: [target_bytes_max]u8 = undefined,
    target_len: u16 = 0,
    default_target: bool = false,

    /// Name or address to connect to, without IPv6 brackets.
    pub fn host(self: *const Endpoint) []const u8 {
        const h = self.host_buf[0..self.host_len];
        return if (h[0] == '[') h[1 .. h.len - 1] else h;
    }

    /// The address of an IP literal HOST, which needs no resolution.
    pub fn address(self: *const Endpoint) ?std.Io.net.IpAddress {
        return std.Io.net.IpAddress.parse(self.host(), self.port) catch null;
    }

    /// Request target: path plus optional query.
    pub fn path(self: *const Endpoint) []const u8 {
        return self.target_buf[0..self.target_len];
    }

    /// DNS presentation form without the root dot, as SNI and certificate
    /// host checks expect (RFC 6066).
    fn tlsName(self: *const Endpoint) []const u8 {
        const h = self.host();
        return std.mem.cutSuffix(u8, h, ".") orelse h;
    }

    /// Identity the collector certificate must prove. An address is never
    /// matched against DNS names or the common name; `ip` holds its bytes.
    fn tlsHost(self: *const Endpoint, ip: *[16]u8) TlsHost {
        const name = self.tlsName();
        return switch (std.Io.net.IpAddress.parse(name, 0) catch return .{ .explicit = name }) {
            .ip4 => |a| ip4: {
                ip[0..4].* = a.bytes;
                break :ip4 .{ .ip_address = ip[0..4] };
            },
            .ip6 => |a| ip6: {
                ip.* = a.bytes;
                break :ip6 .{ .ip_address = ip };
            },
        };
    }

    pub fn parse(text: []const u8) error{InvalidOtlpEndpoint}!Endpoint {
        const scheme: Scheme = if (std.ascii.startsWithIgnoreCase(text, "http://"))
            .http
        else if (std.ascii.startsWithIgnoreCase(text, "https://"))
            .https
        else
            return error.InvalidOtlpEndpoint;
        const rest = text[@tagName(scheme).len + "://".len ..];
        const slash = std.mem.indexOfScalar(u8, rest, '/') orelse rest.len;
        const auth = rest[0..slash];
        const target = if (slash == rest.len) default_path else rest[slash..];
        if (auth.len == 0 or target.len > target_bytes_max) return error.InvalidOtlpEndpoint;
        for (target) |ch| if (ch <= 0x20 or ch >= 0x7f or ch == '#') return error.InvalidOtlpEndpoint;

        var host_text: []const u8 = auth;
        var port_text: ?[]const u8 = null;
        if (auth[0] == '[') {
            const close = std.mem.indexOfScalar(u8, auth, ']') orelse return error.InvalidOtlpEndpoint;
            host_text = auth[0 .. close + 1];
            const literal = std.Io.net.IpAddress.parseIp6(auth[1..close], 0) catch return error.InvalidOtlpEndpoint;
            // A zone ("%25eth0") is rejected by the parse; a link-local
            // address would need one to be dialed.
            if (!otlp_resolve.dialable(literal)) return error.InvalidOtlpEndpoint;
            const after = auth[close + 1 ..];
            if (after.len != 0) {
                if (after[0] != ':') return error.InvalidOtlpEndpoint;
                port_text = after[1..];
            }
        } else {
            if (std.mem.indexOfScalar(u8, auth, ':')) |colon| {
                host_text = auth[0..colon];
                port_text = auth[colon + 1 ..];
            }
            // Rejects user info, IPv6 without brackets and other non-host bytes.
            if (host_text.len == 0) return error.InvalidOtlpEndpoint;
            HostName.validate(host_text) catch return error.InvalidOtlpEndpoint;
            if (std.Io.net.IpAddress.parseIp4(host_text, 0)) |_| {} else |_| {
                const name = std.mem.cutSuffix(u8, host_text, ".") orelse host_text;
                const last_label = if (std.mem.lastIndexOfScalar(u8, name, '.')) |dot| name[dot + 1 ..] else name;
                if (isNumericHostLabel(last_label)) return error.InvalidOtlpEndpoint;
            }
        }
        if (host_text.len > host_bytes_max) return error.InvalidOtlpEndpoint;
        const port = if (port_text) |p|
            std.fmt.parseInt(u16, p, 10) catch return error.InvalidOtlpEndpoint
        else
            default_port;
        if (port == 0) return error.InvalidOtlpEndpoint;

        var out: Endpoint = .{ .scheme = scheme, .port = port, .default_target = slash == rest.len };
        @memcpy(out.host_buf[0..host_text.len], host_text);
        out.host_len = @intCast(host_text.len);
        @memcpy(out.target_buf[0..target.len], target);
        out.target_len = @intCast(target.len);
        return out;
    }
};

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

pub const Options = struct {
    /// `service.name` resource attribute: 1-128 visible ASCII bytes without `"` or `\`.
    service_name: []const u8 = "sluice-server",
    /// Longest wait for a partial batch after the queue becomes nonempty.
    flush_interval_ms: u32 = 1_000,
    /// Bounds name resolution, connect, TLS, request write and the complete
    /// response read for one POST.
    attempt_timeout_ms: u32 = 2_000,
    /// Resolver helper argv before the host and lifetime arguments, required
    /// for a DNS-name endpoint; see `otlp_resolve`. Must outlive the exporter.
    resolver_command: []const []const u8 = &.{},
    /// Environment of the resolver helper on POSIX. Must outlive the exporter.
    resolver_environ: std.process.Environ = .empty,
    /// Retries per batch after the first attempt before the batch is dropped.
    retry_max: u8 = 2,
    /// Delay after a failed attempt; doubles per failure up to `backoff_max_ms`
    /// and resets after the collector answers with 2xx.
    backoff_initial_ms: u32 = 250,
    backoff_max_ms: u32 = 5_000,
    /// Upper bound for a delay requested with `Retry-After`.
    retry_after_max_ms: u32 = 30_000,
    /// Longest time `shutdown` waits for a final flush before canceling the worker.
    shutdown_timeout_ms: u32 = 2_000,
};

/// Snapshot of export accounting. Every accepted span ends up in exactly one of
/// `queued`, `in_flight`, `exported`, `collector_rejected`, `unconfirmed` or
/// `dropped_export_failed`.
pub const Stats = struct {
    signal: enum { spans, data_points } = .spans,
    accepted: u64 = 0,
    /// Accepted by the collector.
    exported: u64 = 0,
    /// Counted by the collector in `partialSuccess.rejectedSpans`.
    collector_rejected: u64 = 0,
    /// Sent in a request answered with 2xx whose body was not a valid
    /// response for the batch, so delivery could not be confirmed.
    unconfirmed: u64 = 0,
    /// Rejected at enqueue because the queue was full or already stopped.
    dropped_queue_full: u64 = 0,
    /// Dropped after a non-retryable status, exhausted retries or shutdown.
    dropped_export_failed: u64 = 0,
    failed_attempts: u64 = 0,
    /// Successful replies whose partial success carried only a message.
    partial_success_warnings: u64 = 0,
    queued: u32 = 0,
    in_flight: u32 = 0,
};

/// Writes Prometheus exposition lines for `stats`.
pub fn formatMetrics(stats: Stats, w: *std.Io.Writer) std.Io.Writer.Error!void {
    switch (stats.signal) {
        .spans => try writeMetrics(stats, w, "spans", ""),
        .data_points => try writeMetrics(stats, w, "data_points", "metrics_"),
    }
}

fn writeMetrics(stats: Stats, w: *std.Io.Writer, comptime unit: []const u8, comptime prefix: []const u8) std.Io.Writer.Error!void {
    const total = "sluice_otlp_export_" ++ unit ++ "_total";
    const queue = "sluice_otlp_export_queue_" ++ unit;
    const failures = "sluice_otlp_export_" ++ prefix ++ "failed_attempts_total";
    const warnings = "sluice_otlp_export_" ++ prefix ++ "partial_success_warnings_total";
    try w.print(
        "# TYPE " ++ total ++ " counter\n" ++
            total ++ "{{outcome=\"exported\"}} {d}\n" ++
            total ++ "{{outcome=\"collector_rejected\"}} {d}\n" ++
            total ++ "{{outcome=\"unconfirmed\"}} {d}\n" ++
            total ++ "{{outcome=\"dropped_queue_full\"}} {d}\n" ++
            total ++ "{{outcome=\"dropped_export_failed\"}} {d}\n" ++
            "# TYPE " ++ failures ++ " counter\n" ++
            failures ++ " {d}\n" ++
            "# TYPE " ++ warnings ++ " counter\n" ++
            warnings ++ " {d}\n" ++
            "# TYPE " ++ queue ++ " gauge\n" ++
            queue ++ " {d}\n",
        .{
            stats.exported,                 stats.collector_rejected,       stats.unconfirmed,
            stats.dropped_queue_full,       stats.dropped_export_failed,    stats.failed_attempts,
            stats.partial_success_warnings, stats.queued + stats.in_flight,
        },
    );
}

const service_name_bytes_max = 128;
// Fixed JSON around the spans, excluding the service name.
const batch_frame_bytes_max = 160;
// Largest `formatOtlpJsonBatch` span object plus its separator.
const span_json_bytes_max = 368;
/// Largest response body read from the collector.
pub const response_bytes_max = 16 * 1024;
// Bounds the parsed response document; a larger document is malformed here.
const response_parse_bytes_max = 32 * 1024;

/// A valid `ExportTraceServiceResponse` for one batch.
const Reply = proto.Reply;

const Outcome = union(enum) {
    /// 2xx with a complete and valid response body.
    delivered: Reply,
    /// 2xx with a complete body that is not a valid response for the batch.
    unconfirmed,
    /// Status that must not be retried.
    rejected,
    /// Retryable status or transport failure; `Retry-After` in milliseconds, or 0.
    retry: u64,
};

const Settlement = union(enum) { delivered: Reply, unconfirmed, dropped };

/// Progress of one attempt through its addresses, shared between the worker,
/// which bounds each address's share, and the attempt task, which dials.
/// Shares cover only the TCP connect: a connected address is committed, and
/// TLS and HTTP on it may use the rest of the attempt.
const Dial = struct {
    /// Futex word: `starting`, `dialing(i)`, `committed`, `abandoned` or
    /// `finished`. Only `dialing(i)` is bounded by `until[i]`.
    word: std.atomic.Value(u32) = .init(starting),
    /// The attempt's addresses, valid once `resolved`.
    addresses: otlp_resolve.Addresses = .{},
    resolved: bool = false,
    /// First address the next attempt task dials.
    next: u8 = 0,
    /// End of address i's share, written before `dialing(i)` is published.
    until: [otlp_resolve.addresses_max]std.Io.Clock.Timestamp = undefined,

    /// Resolving, or before the first dial.
    const starting: u32 = 0;
    /// Connected, or dialing the last address, which may use the time left.
    const committed: u32 = 1;
    /// The worker gave up on the address being dialed.
    const abandoned: u32 = 2;
    const finished: u32 = 3;
    const dialing_base: u32 = 0x100;

    fn dialing(i: usize) u32 {
        return dialing_base + @as(u32, @intCast(i));
    }

    fn dialingIndex(word: u32) ?usize {
        return if (word >= dialing_base) word - dialing_base else null;
    }
};

/// Largest response head, including its final empty line.
const head_bytes_max = 8192;

const ResponseScratch = struct {
    /// Copy of a response head.
    head: [head_bytes_max]u8,
    body: [response_bytes_max]u8,
    parse: [response_parse_bytes_max]u8,
};

/// Trust anchors for an `https` collector, owned by the export worker.
const Roots = struct {
    bundle: Certificate.Bundle = .empty,
    /// Shared with the TLS client while it reads the selected bundle.
    lock: std.Io.RwLock = .init,
    /// `bundle` holds the system roots or the anchors given to `trustOnly`.
    loaded: bool = false,

    /// Loads the system roots once. A failed scan leaves no partial bundle
    /// behind and is retried by the next attempt.
    fn load(self: *Roots, gpa: std.mem.Allocator, io: std.Io) !void {
        if (self.loaded) return;
        var fresh: Certificate.Bundle = .empty;
        defer fresh.deinit(gpa);
        try TlsClient.rescanSystemRoots(&fresh, gpa, io, std.Io.Clock.real.now(io));
        try self.adopt(&fresh);
    }

    /// Keeps a scanned bundle and leaves the previous one in `fresh`. A scan
    /// without a usable root is not kept, so roots installed later are found
    /// by the next attempt.
    fn adopt(self: *Roots, fresh: *Certificate.Bundle) error{NoTrustAnchors}!void {
        assert(!self.loaded);
        if (fresh.map.count() == 0) return error.NoTrustAnchors;
        std.mem.swap(Certificate.Bundle, &self.bundle, fresh);
        self.loaded = true;
    }

    fn deinit(self: *Roots, gpa: std.mem.Allocator) void {
        self.bundle.deinit(gpa);
        self.* = .{};
    }
};

/// The one connection of an attempt. The TLS client and the HTTP reader
/// point into these fields, so a session stays inside the exporter and is
/// used only by the attempt task that runs at the time.
const Session = struct {
    stream: net.Stream,
    socket_reader: net.Stream.Reader,
    socket_writer: net.Stream.Writer,
    tls: TlsClient,
    http: std.http.Reader,
    state: enum { closed, plain, tls } = .closed,
    /// Socket input and output each hold a whole TLS record.
    socket_in: [TlsClient.min_buffer_len]u8,
    socket_out: [TlsClient.min_buffer_len]u8,
    /// Decrypted input: a whole TLS record plus a complete response head.
    plain_in: [TlsClient.min_buffer_len + head_bytes_max]u8,
    plain_out: [4096]u8,

    fn open(self: *Session, io: std.Io, stream: net.Stream) void {
        assert(self.state == .closed);
        self.stream = stream;
        self.socket_reader = stream.reader(io, &self.socket_in);
        self.socket_writer = stream.writer(io, &self.socket_out);
        self.state = .plain;
    }

    /// Authenticates the collector as `endpoint`'s host against `roots`.
    fn handshake(self: *Session, io: std.Io, gpa: std.mem.Allocator, endpoint: *const Endpoint, roots: *Roots) !void {
        assert(self.state == .plain and roots.loaded);
        var entropy: [TlsClient.Options.entropy_len]u8 = undefined;
        try io.randomSecure(&entropy);
        defer std.crypto.secureZero(u8, &entropy);
        var ip: [16]u8 = undefined;
        self.tls = try TlsClient.init(&self.socket_reader.interface, &self.socket_writer.interface, .{
            .host = endpoint.tlsHost(&ip),
            .ca = .{
                .bundle = .{
                    .gpa = gpa,
                    .io = io,
                    .lock = &roots.lock,
                    .bundle = &roots.bundle,
                    // Online root retrieval can outlive the attempt deadline.
                    .allow_system_fallback = false,
                },
            },
            .read_buffer = &self.plain_in,
            .write_buffer = &self.plain_out,
            .entropy = &entropy,
            .realtime_now = std.Io.Clock.real.now(io),
        });
        self.state = .tls;
    }

    /// Starts reading responses on the session's plaintext stream.
    fn startHttp(self: *Session) void {
        self.http = .{
            .in = if (self.state == .tls) &self.tls.reader else &self.socket_reader.interface,
            .state = .ready,
            // Populated by `bodyReader`.
            .interface = undefined,
            .max_head_len = head_bytes_max,
            .side = .response,
        };
    }

    fn writer(self: *Session) *std.Io.Writer {
        return if (self.state == .tls) &self.tls.writer else &self.socket_writer.interface;
    }

    /// Sends everything written so far. TLS records are sealed first;
    /// neither layer flushes on its own.
    fn flush(self: *Session) std.Io.Writer.Error!void {
        if (self.state == .tls) try self.tls.writer.flush();
        try self.socket_writer.interface.flush();
    }

    /// Ends a completed exchange with `close_notify`. Not used after a
    /// failure, where a peer that stopped reading could hold the write.
    fn finish(self: *Session) void {
        if (self.state != .tls) return;
        self.tls.end() catch return;
        self.socket_writer.interface.flush() catch {};
    }

    fn close(self: *Session, io: std.Io) void {
        if (self.state == .closed) return;
        self.stream.close(io);
        self.state = .closed;
    }
};

fn ms(n: u32) std.Io.Timeout {
    return .{ .duration = .{ .raw = .fromMilliseconds(n), .clock = .awake } };
}

/// Fixed-capacity export queue plus the state of its single delivery worker.
/// Keep at a stable address: `run` and `offer` share it across threads.
pub fn SpanExporter(comptime queue_capacity: u32, comptime batch_max: u32) type {
    return ExporterFor(.json, queue_capacity, batch_max);
}

pub fn ProtoSpanExporter(comptime queue_capacity: u32, comptime batch_max: u32) type {
    return ExporterFor(.traces, queue_capacity, batch_max);
}

/// Stats count data points. Explicit endpoint paths override /v1/metrics.
pub fn MetricExporter(comptime queue_capacity: u32, comptime batch_max: u32) type {
    return ExporterFor(.metrics, queue_capacity, batch_max);
}

fn ExporterFor(comptime encoding: Encoding, comptime queue_capacity: u32, comptime batch_max: u32) type {
    const Record = if (encoding == .metrics) proto.Point else SpanRecord;
    comptime {
        assert(queue_capacity > 0 and std.math.isPowerOfTwo(queue_capacity));
        assert(batch_max > 0 and batch_max <= queue_capacity);
    }

    return struct {
        const Self = @This();
        const mask: u32 = queue_capacity - 1;
        pub const body_bytes_max = batch_frame_bytes_max + service_name_bytes_max + batch_max * span_json_bytes_max;

        // Shared with producers; guarded by `lock`.
        lock: std.atomic.Value(u32) = .init(0),
        items: [queue_capacity]Record = undefined,
        head: u32 = 0,
        tail: u32 = 0,
        stopping: bool = false,
        counts: Stats = .{},
        /// Futex word bumped whenever the worker should re-examine the queue.
        wake: std.atomic.Value(u32) = .init(0),
        finished: std.Io.Event = .unset,

        // Worker-owned after `configure`.
        gpa: std.mem.Allocator,
        endpoint: Endpoint,
        options: Options,
        batch: [batch_max]Record = undefined,
        body: [body_bytes_max]u8 = undefined,
        backoff_ms: u32 = 0,
        /// Collector-requested delay before the next attempt.
        hold_ms: u32 = 0,
        /// The connection of the current attempt, closed when it ends.
        session: Session = undefined,
        /// Loaded by the first `https` attempt and kept until `run` returns.
        roots: Roots = .{},
        scratch: ResponseScratch = undefined,
        resolver: otlp_resolve.Resolver,
        dial: Dial = .{},

        /// `gpa` must be thread-safe. The worker allocates only the `https`
        /// root certificates, which Windows may refresh during a handshake.
        pub fn configure(self: *Self, gpa: std.mem.Allocator, endpoint: Endpoint, options: Options) error{ InvalidServiceName, InvalidResolverCommand }!void {
            const name = options.service_name;
            if (name.len == 0 or name.len > service_name_bytes_max) return error.InvalidServiceName;
            for (name) |ch| if (ch <= 0x20 or ch >= 0x7f or ch == '"' or ch == '\\') return error.InvalidServiceName;
            const command = options.resolver_command;
            if (command.len != 0) {
                try otlp_resolve.validateCommand(command);
            } else if (endpoint.address() == null) {
                return error.InvalidResolverCommand;
            }
            self.* = .{
                .gpa = gpa,
                .endpoint = endpoint,
                .options = options,
                .resolver = .{ .command = command, .environ = options.resolver_environ },
            };
            if (encoding == .metrics and endpoint.default_target) {
                const path = "/v1/metrics";
                @memcpy(self.endpoint.target_buf[0..path.len], path);
                self.endpoint.target_len = path.len;
            }
        }

        fn acquire(self: *Self) void {
            while (self.lock.cmpxchgWeak(0, 1, .acquire, .monotonic) != null) std.atomic.spinLoopHint();
        }

        fn release(self: *Self) void {
            self.lock.store(0, .release);
        }

        fn signal(self: *Self, io: std.Io) void {
            _ = self.wake.fetchAdd(1, .release);
            io.futexWake(u32, &self.wake.raw, 1);
        }

        /// Copies `rec` into the export queue. Never blocks on the worker or the
        /// network. Invalid metric points are rejected before queue admission.
        pub fn offer(self: *Self, io: std.Io, rec: Record) bool {
            if (encoding == .metrics and !rec.valid()) return false;
            self.acquire();
            const depth = self.tail -% self.head;
            if (self.stopping or depth >= queue_capacity) {
                self.counts.dropped_queue_full += 1;
                self.release();
                return false;
            }
            self.items[self.tail & mask] = rec;
            self.tail +%= 1;
            self.counts.accepted += 1;
            self.release();
            // Wake only to start the flush timer or to send a full batch.
            if (depth == 0 or depth + 1 == batch_max) self.signal(io);
            return true;
        }

        pub fn stats(self: *Self) Stats {
            self.acquire();
            defer self.release();
            var out = self.counts;
            if (encoding == .metrics) out.signal = .data_points;
            out.queued = self.tail -% self.head;
            return out;
        }

        /// Trusts exactly the anchors in `bundle` for an `https` collector
        /// instead of the system roots, for example a private test CA. The
        /// system roots are never read, even when `bundle` is empty. Every
        /// certificate check still applies. Call after `configure` and before
        /// `run`; the exporter frees `bundle`, allocated with its `gpa`, when
        /// `run` returns.
        pub fn trustOnly(self: *Self, bundle: Certificate.Bundle) void {
            assert(!self.roots.loaded);
            self.roots = .{ .bundle = bundle, .loaded = true };
        }

        /// Frees what `run` would have, for an exporter whose worker never started.
        pub fn discard(self: *Self) void {
            self.roots.deinit(self.gpa);
        }

        /// Worker body. Returns after `stop` once the queue is flushed or
        /// abandoned, or when canceled; spans it still holds are counted as dropped.
        pub fn run(self: *Self, io: std.Io) void {
            defer self.finished.set(io);
            self.session.state = .closed;
            defer self.roots.deinit(self.gpa);
            self.loop(io) catch |err| switch (err) {
                error.Canceled => {},
            };
            self.acquire();
            defer self.release();
            self.stopping = true;
            const left = (self.tail -% self.head) + self.counts.in_flight;
            self.head = self.tail;
            self.counts.in_flight = 0;
            self.counts.dropped_export_failed += left;
        }

        /// Requests a final flush and refuses further spans.
        pub fn stop(self: *Self, io: std.Io) void {
            self.acquire();
            self.stopping = true;
            self.release();
            self.signal(io);
        }

        /// Stops the worker and waits at most `shutdown_timeout_ms` for its final
        /// flush before canceling any in-flight delivery.
        pub fn shutdown(self: *Self, io: std.Io, worker: *std.Io.Future(void)) void {
            self.stop(io);
            self.finished.waitTimeout(io, ms(self.options.shutdown_timeout_ms)) catch {};
            worker.cancel(io);
        }

        fn loop(self: *Self, io: std.Io) std.Io.Cancelable!void {
            var flush_at: ?std.Io.Clock.Timestamp = null;
            while (true) {
                const seen = self.wake.load(.acquire);
                self.acquire();
                const depth = self.tail -% self.head;
                const stopping = self.stopping;
                self.release();
                if (depth == 0) {
                    if (stopping) return;
                    flush_at = null;
                    try io.futexWait(u32, &self.wake.raw, seen);
                    continue;
                }
                if (depth < batch_max and !stopping) {
                    const deadline = flush_at orelse std.Io.Clock.Timestamp.fromNow(io, ms(self.options.flush_interval_ms).duration);
                    flush_at = deadline;
                    if (deadline.durationFromNow(io).raw.nanoseconds > 0) {
                        try io.futexWaitTimeout(u32, &self.wake.raw, seen, .{ .deadline = deadline });
                        continue;
                    }
                }
                flush_at = null;
                // An unhealthy collector gets no further attempts during shutdown.
                if (stopping and (self.backoff_ms != 0 or self.hold_ms != 0)) return;
                try self.deliver(io, self.take());
            }
        }

        fn take(self: *Self) u32 {
            self.acquire();
            defer self.release();
            const n = @min(self.tail -% self.head, batch_max);
            for (self.batch[0..n]) |*slot| {
                slot.* = self.items[self.head & mask];
                self.head +%= 1;
            }
            self.counts.in_flight = n;
            return n;
        }

        fn settle(self: *Self, n: u32, result: Settlement) void {
            self.acquire();
            defer self.release();
            switch (result) {
                .delivered => |reply| {
                    assert(reply.rejected <= n);
                    self.counts.exported += n - reply.rejected;
                    self.counts.collector_rejected += reply.rejected;
                    if (reply.warning) self.counts.partial_success_warnings += 1;
                },
                .unconfirmed => self.counts.unconfirmed += n,
                .dropped => self.counts.dropped_export_failed += n,
            }
            self.counts.in_flight = 0;
        }

        fn isStopping(self: *Self) bool {
            self.acquire();
            defer self.release();
            return self.stopping;
        }

        fn deliver(self: *Self, io: std.Io, n: u32) std.Io.Cancelable!void {
            const service = self.options.service_name;
            const records = self.batch[0..n];
            const body = switch (encoding) {
                .json => self.body[0..(telemetry.formatOtlpJsonBatch(service, records, &self.body) catch unreachable).len],
                .traces => proto.traces(service, records, &self.body) catch unreachable,
                .metrics => proto.metrics(service, records, &self.body) catch unreachable,
            };
            var attempt: u32 = 0;
            while (true) : (attempt += 1) {
                const delay = @max(self.backoff_ms, self.hold_ms);
                if (delay != 0) {
                    try self.pause(io, delay);
                    self.hold_ms = 0;
                    if (self.isStopping()) return self.settle(n, .dropped);
                }
                switch (try self.post(io, body, n)) {
                    // A 2xx reply ends the batch, including a partial success.
                    .delivered => |reply| {
                        self.backoff_ms = 0;
                        return self.settle(n, .{ .delivered = reply });
                    },
                    .unconfirmed => {
                        self.backoff_ms = 0;
                        return self.settle(n, .unconfirmed);
                    },
                    .rejected => {
                        self.countFailedAttempt();
                        return self.settle(n, .dropped);
                    },
                    .retry => |after_ms| {
                        self.countFailedAttempt();
                        self.backoff_ms = if (self.backoff_ms == 0)
                            self.options.backoff_initial_ms
                        else
                            @min(self.backoff_ms *| 2, self.options.backoff_max_ms);
                        self.hold_ms = @intCast(@min(after_ms, self.options.retry_after_max_ms));
                        if (attempt >= self.options.retry_max or self.isStopping()) return self.settle(n, .dropped);
                    },
                }
            }
        }

        fn countFailedAttempt(self: *Self) void {
            self.acquire();
            defer self.release();
            self.counts.failed_attempts += 1;
        }

        /// Sleeps for `delay_ms` unless `stop` is requested first.
        fn pause(self: *Self, io: std.Io, delay_ms: u32) std.Io.Cancelable!void {
            const deadline = std.Io.Clock.Timestamp.fromNow(io, ms(delay_ms).duration);
            while (deadline.durationFromNow(io).raw.nanoseconds > 0) {
                const seen = self.wake.load(.acquire);
                if (self.isStopping()) return;
                try io.futexWaitTimeout(u32, &self.wake.raw, seen, .{ .deadline = deadline });
            }
        }

        /// One POST bounded by `attempt_timeout_ms`. The exchange runs as a
        /// separate task so a stalled resolution, connect, TLS handshake,
        /// write or read is canceled; an exchange cut short this way is a
        /// failed attempt.
        ///
        /// This worker also bounds each address's share of the attempt: when
        /// a TCP connect outlives its share, the task is canceled and a new
        /// one continues with the next address. A connected address is
        /// committed, so its TLS handshake and HTTP exchange may use the rest
        /// of the attempt. Only one task runs at a time, so an attempt never
        /// needs more than one concurrent task.
        fn post(self: *Self, io: std.Io, body: []u8, sent: u32) std.Io.Cancelable!Outcome {
            const deadline = std.Io.Clock.Timestamp.fromNow(io, ms(self.options.attempt_timeout_ms).duration);
            self.dial = .{};
            while (true) {
                self.dial.word.store(Dial.starting, .release);
                var task = (try startAttempt(self, io, body, sent, deadline)) orelse return .{ .retry = 0 };
                if (try self.watch(io, &task, deadline)) |outcome| return outcome;
            }
        }

        /// Starts the attempt task, waiting until `deadline` for a concurrent
        /// slot; a task that just finished may still hold one briefly.
        fn startAttempt(self: *Self, io: std.Io, body: []u8, sent: u32, deadline: std.Io.Clock.Timestamp) std.Io.Cancelable!?std.Io.Future(Outcome) {
            while (true) {
                if (io.concurrent(attemptTask, .{ self, io, body, sent, deadline })) |task| return task else |_| {}
                if (deadline.durationFromNow(io).raw.nanoseconds <= 0) return null;
                try io.sleep(.fromMilliseconds(2), .awake);
            }
        }

        /// Waits for the attempt task. Returns its outcome, a failed attempt at
        /// `deadline`, or null after abandoning an address whose share ran out.
        fn watch(self: *Self, io: std.Io, task: *std.Io.Future(Outcome), deadline: std.Io.Clock.Timestamp) std.Io.Cancelable!?Outcome {
            while (true) {
                const word = self.dial.word.load(.acquire);
                if (word == Dial.finished) return task.await(io);
                const dialing = Dial.dialingIndex(word);
                const until = if (dialing) |i| self.dial.until[i] else deadline;
                if (until.durationFromNow(io).raw.nanoseconds > 0) {
                    io.futexWaitTimeout(u32, &self.dial.word.raw, word, .{ .deadline = until }) catch |err| {
                        _ = task.cancel(io);
                        return err;
                    };
                    continue;
                }
                // An exchange cut short here ends as a failed attempt; one
                // that completed meanwhile keeps its outcome.
                if (deadline.durationFromNow(io).raw.nanoseconds <= 0) return task.cancel(io);
                // A dial outlived its share. Claiming it first means a
                // connection that completes meanwhile is closed unused.
                const i = dialing.?;
                if (self.dial.word.cmpxchgStrong(word, Dial.abandoned, .acq_rel, .acquire) == null) {
                    _ = task.cancel(io);
                    self.dial.next = @intCast(i + 1);
                    return null;
                }
            }
        }

        fn attemptTask(self: *Self, io: std.Io, body: []u8, sent: u32, deadline: std.Io.Clock.Timestamp) Outcome {
            defer {
                self.dial.word.store(Dial.finished, .release);
                io.futexWake(u32, &self.dial.word.raw, 1);
            }
            return exchange(encoding, io, self.gpa, &self.endpoint, &self.roots, &self.resolver, &self.dial, &self.session, deadline, body, sent, &self.scratch) catch .{ .retry = 0 };
        }
    };
}

/// Sends one request on a fresh connection and reads the complete response.
/// Every error is a resolution, transport, TLS or framing failure of this
/// attempt.
fn exchange(
    encoding: Encoding,
    io: std.Io,
    gpa: std.mem.Allocator,
    endpoint: *const Endpoint,
    roots: *Roots,
    resolver: *otlp_resolve.Resolver,
    dial: *Dial,
    session: *Session,
    deadline: std.Io.Clock.Timestamp,
    body: []u8,
    sent: u32,
    scratch: *ResponseScratch,
) anyerror!Outcome {
    if (endpoint.scheme == .https) try roots.load(gpa, io);
    if (!dial.resolved) {
        dial.addresses = if (endpoint.address()) |a| .one(a) else try resolver.lookup(io, endpoint.host(), deadline);
        dial.resolved = true;
    }
    session.open(io, connectAny(io, endpoint, dial, deadline) catch |err| {
        // The collector may have moved; resolve again on the next attempt.
        // An abandoned address is not a failure of the whole list.
        if (err != error.DialAbandoned) resolver.invalidate();
        return err;
    });
    defer session.close(io);
    if (endpoint.scheme == .https) session.handshake(io, gpa, endpoint, roots) catch |err| {
        resolver.invalidate();
        return err;
    };
    session.startHttp();

    // The target was checked by `Endpoint.parse` and goes on the wire as
    // written. `Host` keeps the URL authority, IPv6 brackets included.
    const w = session.writer();
    try w.print("POST {s} HTTP/1.1\r\nhost: {s}:{d}\r\n", .{ endpoint.path(), endpoint.host_buf[0..endpoint.host_len], endpoint.port });
    try w.print("user-agent: sluice-otlp-exporter\r\nconnection: close\r\naccept-encoding: identity\r\n" ++
        "content-type: {s}\r\ncontent-length: {d}\r\n\r\n", .{ if (encoding == .json) "application/json" else "application/x-protobuf", body.len });
    try w.writeAll(body);
    try session.flush();

    // Heads are parsed by `parseHead`, which hides a Content-Encoding that
    // `std.http` cannot decode, so the status is known for any coding.
    const final = while (true) {
        const parsed = try parseHead(try session.http.receiveHead(), &scratch.head);
        if (parsed.head.status == .switching_protocols) return .unconfirmed;
        if (parsed.head.status.class() != .informational) break parsed;
    };
    const status: u16 = @backingInt(final.head.status);
    if (final.head.status.class() != .success) {
        var retry_after_ms: u64 = 0;
        var it = final.head.iterateHeaders();
        while (it.next()) |header| {
            if (std.ascii.eqlIgnoreCase(header.name, "retry-after")) retry_after_ms = parseRetryAfterMs(header.value) orelse 0;
        }
        return classifyFailure(status, retry_after_ms);
    }
    if (final.head.status == .no_content) {
        session.finish();
        return .{ .delivered = .{} };
    }

    const framed = final.head.content_length != null or final.head.transfer_encoding == .chunked;
    var transfer: [64]u8 = undefined;
    const reader = session.http.bodyReader(&transfer, final.head.transfer_encoding, final.head.content_length);
    // A TLS body without framing ends only at `close_notify`; a bare TCP
    // close is `TlsConnectionTruncated`, reported as `ReadFailed` here.
    const len = (readBody(reader, &scratch.body) catch return session.http.body_err orelse error.ReadFailed) orelse
        return .unconfirmed;
    // A short Content-Length body ends the stream without an error.
    if (framed and session.http.state != .ready) return error.ResponseTruncated;
    session.finish();
    // A complete body that cannot be read here proves nothing about the batch.
    if (final.encoded) return .unconfirmed;
    // Empty protobuf encodes an ExportResponse with no partial success.
    if (encoding == .json and !framed and std.mem.trim(u8, scratch.body[0..len], " \t\r\n").len == 0) return .unconfirmed;
    const reply = if (encoding == .json)
        parseExportResponse(scratch.body[0..len], sent, &scratch.parse) catch return .unconfirmed
    else
        proto.reply(scratch.body[0..len], sent) catch return .unconfirmed;
    return .{ .delivered = reply };
}

/// Reads a body into `buf` and returns its length, or null when the body is
/// longer than `buf`. A body that fills `buf` is complete only at the end of
/// the stream; a read that makes no progress proves neither.
fn readBody(reader: *std.Io.Reader, buf: []u8) std.Io.Reader.ShortError!?usize {
    const len = try reader.readSliceShort(buf);
    if (len < buf.len) return len;
    var extra: [1]u8 = undefined;
    return if (try reader.readSliceShort(&extra) == 0) len else null;
}

const ParsedHead = struct {
    head: HttpClient.Response.Head,
    /// The body has a content or transfer coding other than identity.
    encoded: bool,
};

/// Parses a complete response head with `std.http`. `Content-Encoding` is
/// hidden from that parser, which rejects codings it cannot decode, and is
/// reported as `encoded` instead, so status and framing stay known for any
/// coding. The head is copied into `copy`, which the result refers to.
fn parseHead(raw: []const u8, copy: []u8) error{HttpHeadersInvalid}!ParsedHead {
    if (raw.len > copy.len) return error.HttpHeadersInvalid;
    const bytes = copy[0..raw.len];
    @memcpy(bytes, raw);
    var encoded = false;
    const status_end = std.mem.indexOf(u8, bytes, "\r\n") orelse return error.HttpHeadersInvalid;
    if (status_end < 12 or bytes[9] < '1' or bytes[9] > '5' or
        !std.ascii.isDigit(bytes[10]) or !std.ascii.isDigit(bytes[11]) or
        (status_end > 12 and bytes[12] != ' ')) return error.HttpHeadersInvalid;
    var line_start = status_end + 2;
    while (std.mem.indexOfPos(u8, bytes, line_start, "\r\n")) |line_end| : (line_start = line_end + 2) {
        const line = bytes[line_start..line_end];
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = line[0..colon];
        const value = line[colon + 1 ..];
        if (std.ascii.eqlIgnoreCase(name, "content-encoding")) {
            const coding = std.mem.trim(u8, value, " \t");
            if (coding.len != 0 and !std.ascii.eqlIgnoreCase(coding, "identity")) encoded = true;
            @memcpy(name, "x-content-coding");
        } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
            if (try normalizeChunkedCodings(value)) encoded = true;
        }
    }
    const head = HttpClient.Response.Head.parse(bytes) catch return error.HttpHeadersInvalid;
    return .{ .head = head, .encoded = encoded or head.content_encoding != .identity };
}

// Preserve the final chunk framing so the reader can verify completeness.
// A final `chunked` in any case, alone or after other codings, is rewritten
// as the lowercase token `std.http` expects, keeping status and framing known.
fn normalizeChunkedCodings(value: []u8) error{HttpHeadersInvalid}!bool {
    const comma = std.mem.lastIndexOfScalar(u8, value, ',');
    const last = if (comma) |c| value[c + 1 ..] else value;
    if (!std.ascii.eqlIgnoreCase(std.mem.trim(u8, last, " \t"), "chunked")) return false;
    var encoded = false;
    if (comma) |c| {
        var tokens = std.mem.splitScalar(u8, value[0..c], ',');
        while (tokens.next()) |raw| {
            const token = std.mem.trim(u8, raw, " \t");
            if (token.len == 0 or std.ascii.eqlIgnoreCase(token, "chunked")) return error.HttpHeadersInvalid;
            for (token) |ch| {
                if (!std.ascii.isAlphanumeric(ch) and std.mem.indexOfScalar(u8, "!#$%&'*+-.^_`|~", ch) == null) return error.HttpHeadersInvalid;
            }
            if (!std.ascii.eqlIgnoreCase(token, "identity")) encoded = true;
        }
    }
    @memset(value, ' ');
    value[value.len - "chunked".len ..][0.."chunked".len].* = "chunked".*;
    return encoded;
}

/// Connects to the attempt's addresses in turn from `dial.next`. Each address
/// but the last gets an equal share of the time left before `deadline`,
/// published in `dial` for the worker to enforce, so an unresponsive address
/// cannot use up the attempt before the others are tried. The share ends when
/// the TCP connection is established. Each address is dialed directly, so no
/// lookup happens here; the endpoint host remains the `Host` header, the TLS
/// server name and the certificate identity.
fn connectAny(io: std.Io, endpoint: *const Endpoint, dial: *Dial, deadline: std.Io.Clock.Timestamp) (net.IpAddress.ConnectError || error{DialAbandoned})!net.Stream {
    const addresses = dial.addresses.slice();
    var failure: net.IpAddress.ConnectError = error.ConnectionRefused;
    for (addresses[dial.next..], dial.next..) |resolved, i| {
        var address = resolved;
        address.setPort(endpoint.port);
        const last = i + 1 == addresses.len;
        const word = if (last) Dial.committed else Dial.dialing(i);
        if (!last) {
            const share = @divTrunc(deadline.durationFromNow(io).raw.nanoseconds, addresses.len - i);
            dial.until[i] = .fromNow(io, .{ .raw = .{ .nanoseconds = @max(0, share) }, .clock = .awake });
        }
        dial.word.store(word, .release);
        io.futexWake(u32, &dial.word.raw, 1);
        const result = address.connect(io, .{ .mode = .stream });
        // Settles this address unless the worker already abandoned it.
        if (!last and dial.word.cmpxchgStrong(word, Dial.committed, .acq_rel, .acquire) != null) {
            if (result) |stream| stream.close(io) else |_| {}
            return error.DialAbandoned;
        }
        failure = if (result) |stream| return stream else |err| err;
    }
    return failure;
}

/// OTLP/HTTP retryable statuses. Other failures, including 408 and other 5xx,
/// drop the batch.
fn classifyFailure(status: u16, retry_after_ms: u64) Outcome {
    return switch (status) {
        429, 502, 503, 504 => .{ .retry = retry_after_ms },
        else => .rejected,
    };
}

/// Accepts the delay-seconds form of `Retry-After`; an HTTP date is ignored.
fn parseRetryAfterMs(value: []const u8) ?u64 {
    const v = std.mem.trim(u8, value, " \t");
    if (v.len == 0 or v.len > 9) return null;
    for (v) |ch| if (!std.ascii.isDigit(ch)) return null;
    return (std.fmt.parseInt(u64, v, 10) catch unreachable) * std.time.ms_per_s;
}

const WirePartialSuccess = struct {
    rejectedSpans: ?std.json.Value = null,
    rejected_spans: ?std.json.Value = null,
    errorMessage: ?[]const u8 = null,
    error_message: ?[]const u8 = null,
};

const WireResponse = struct {
    partialSuccess: ?WirePartialSuccess = null,
    partial_success: ?WirePartialSuccess = null,
};

/// Validates a complete 2xx body for a batch of `sent` spans. An empty body
/// or one without `partialSuccess` accepts every span. Both the JSON and the
/// protobuf field names are accepted; `rejectedSpans` is an int64 encoded as
/// a decimal string or a JSON integer.
fn parseExportResponse(body: []const u8, sent: u32, scratch: []u8) error{ MalformedResponse, ImpossibleRejectedCount }!Reply {
    if (std.mem.trim(u8, body, " \t\r\n").len == 0) return .{};
    var fba = std.heap.FixedBufferAllocator.init(scratch);
    const doc = std.json.parseFromSliceLeaky(WireResponse, fba.allocator(), body, .{ .ignore_unknown_fields = true }) catch
        return error.MalformedResponse;
    const partial = try oneOf(WirePartialSuccess, doc.partialSuccess, doc.partial_success) orelse return .{};
    const message = try oneOf([]const u8, partial.errorMessage, partial.error_message) orelse "";
    const rejected: i64 = if (try oneOf(std.json.Value, partial.rejectedSpans, partial.rejected_spans)) |value| switch (value) {
        .integer => |i| i,
        .string => |s| try parseInt64(s),
        // An integer outside int64.
        .number_string => return error.ImpossibleRejectedCount,
        .null => 0,
        else => return error.MalformedResponse,
    } else 0;
    if (rejected < 0 or rejected > sent) return error.ImpossibleRejectedCount;
    return .{ .rejected = @intCast(rejected), .warning = rejected == 0 and message.len != 0 };
}

fn oneOf(comptime T: type, camel: ?T, snake: ?T) error{MalformedResponse}!?T {
    if (camel != null and snake != null) return error.MalformedResponse;
    return camel orelse snake;
}

fn parseInt64(s: []const u8) error{ MalformedResponse, ImpossibleRejectedCount }!i64 {
    const digits = if (s.len != 0 and s[0] == '-') s[1..] else s;
    if (digits.len == 0) return error.MalformedResponse;
    for (digits) |ch| if (!std.ascii.isDigit(ch)) return error.MalformedResponse;
    return std.fmt.parseInt(i64, s, 10) catch error.ImpossibleRejectedCount;
}

test "Endpoint accepts collector URLs with names or literals and rejects unsupported syntax" {
    const e = try Endpoint.parse("http://127.0.0.1:4318/v1/traces");
    try std.testing.expectEqualStrings("127.0.0.1", e.host());
    try std.testing.expectEqualStrings("/v1/traces", e.path());
    try std.testing.expectEqual(@as(u16, 4318), e.port);
    try std.testing.expectEqual(Endpoint.Scheme.http, e.scheme);

    const d = try Endpoint.parse("HTTP://localhost");
    try std.testing.expectEqual(Endpoint.default_port, d.port);
    try std.testing.expectEqualStrings(Endpoint.default_path, d.path());
    try std.testing.expectEqualStrings("localhost", d.host());

    const v6 = try Endpoint.parse("http://[::1]:9000/otlp/v1/traces?tenant=a");
    try std.testing.expectEqualStrings("::1", v6.host());
    try std.testing.expectEqual(@as(u16, 9000), v6.port);
    try std.testing.expectEqualStrings("[::1]", v6.host_buf[0..v6.host_len]);
    try std.testing.expectEqualStrings("/otlp/v1/traces?tenant=a", v6.path());

    const named = try Endpoint.parse("https://otel-collector.observability.svc:4318/v1/traces");
    try std.testing.expectEqual(Endpoint.Scheme.https, named.scheme);
    try std.testing.expectEqualStrings("otel-collector.observability.svc", named.host());
    try std.testing.expectEqual(Endpoint.default_port, (try Endpoint.parse("https://collector.example")).port);
    const absolute = try Endpoint.parse("https://collector.example.:4318");
    try std.testing.expectEqualStrings("collector.example.", absolute.host());
    try std.testing.expectEqualStrings("collector.example", absolute.tlsName());
    // Addresses are verified by their bytes; names by DNS identity.
    var ip: [16]u8 = undefined;
    try std.testing.expectEqualStrings("collector.example", absolute.tlsHost(&ip).explicit);
    try std.testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, (try Endpoint.parse("https://127.0.0.1:4318")).tlsHost(&ip).ip_address);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, (try Endpoint.parse("https://[::1]")).tlsHost(&ip).ip_address);

    for ([_][]const u8{
        "ftp://127.0.0.1:4318/v1/traces",
        "127.0.0.1:4318",
        "http://user@127.0.0.1/v1/traces",
        "http://user@collector/v1/traces",
        "http://127.0.0.1:0/",
        "http://127.0.0.1:65536/",
        "http://::1/v1/traces",
        "http://[::1]x/v1/traces",
        "http://[collector]/v1/traces",
        "http://[fe80::1]/v1/traces",
        "http://[fe80::1%25eth0]:4318/v1/traces",
        "http://[fe80::1%eth0]:4318/v1/traces",
        "http:///v1/traces",
        "http://:4318/v1/traces",
        "http://bad_host!/v1/traces",
        "http://127.0.0.1/v1/traces#frag",
        "http://127.0.0.1/v1 traces",
    }) |bad| {
        try std.testing.expectError(error.InvalidOtlpEndpoint, Endpoint.parse(bad));
    }
}

test "Endpoint takes canonical addresses and names but refuses names a resolver may read as an address" {
    var ip: [16]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &.{ 10, 0, 0, 255 }, (try Endpoint.parse("https://10.0.0.255")).tlsHost(&ip).ip_address);
    try std.testing.expectEqualSlices(u8, &.{ 0x20, 0x01, 0x0d, 0xb8 }, (try Endpoint.parse("https://[2001:db8::1]")).tlsHost(&ip).ip_address[0..4]);
    try std.testing.expectEqualStrings("collector.example", (try Endpoint.parse("https://collector.example")).tlsHost(&ip).explicit);
    try std.testing.expectEqualStrings("collector.example", (try Endpoint.parse("https://collector.example.")).tlsHost(&ip).explicit);
    try std.testing.expectEqualStrings("10.collector.example", (try Endpoint.parse("https://10.collector.example")).tlsHost(&ip).explicit);

    for ([_][]const u8{
        "https://127.1",
        "https://127.0.1",
        "https://2130706433",
        "https://0x7f000001",
        "https://0x7f.0.0.1",
        "https://0177.0.0.1",
        "https://127.000.0.1",
        "https://127.0.0.1.",
        "https://1.2.3.4.5",
        "https://collector.example.0x1",
    }) |bad| {
        try std.testing.expectError(error.InvalidOtlpEndpoint, Endpoint.parse(bad));
    }
}

test "a body that exactly fills the buffer ends only at the end of the stream" {
    const Scripted = struct {
        steps: []const Step,
        interface: std.Io.Reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 },

        const Step = union(enum) { bytes: usize, none, end, fail };

        fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
            const self: *@This() = @fieldParentPtr("interface", r);
            const step = self.steps[0];
            self.steps = self.steps[1..];
            switch (step) {
                .bytes => |n| {
                    assert(limit.minInt(n) == n);
                    try w.splatByteAll(' ', n);
                    return n;
                },
                .none => return 0,
                .end => return error.EndOfStream,
                .fail => return error.ReadFailed,
            }
        }
    };
    // The buffer fills over two reads; the probe for one more byte first
    // makes no progress, then sees the outcome.
    const fill = [_]Scripted.Step{ .{ .bytes = 5 }, .none, .{ .bytes = 3 }, .none };
    var buf: [8]u8 = undefined;

    var longer: Scripted = .{ .steps = &(fill ++ [_]Scripted.Step{.{ .bytes = 1 }}) };
    try std.testing.expectEqual(@as(?usize, null), try readBody(&longer.interface, &buf));
    try std.testing.expectEqual(@as(usize, 0), longer.steps.len);

    var exact: Scripted = .{ .steps = &(fill ++ [_]Scripted.Step{.end}) };
    try std.testing.expectEqual(@as(?usize, 8), try readBody(&exact.interface, &buf));
    try std.testing.expectEqual(@as(usize, 0), exact.steps.len);

    var failed: Scripted = .{ .steps = &(fill ++ [_]Scripted.Step{.fail}) };
    try std.testing.expectError(error.ReadFailed, readBody(&failed.interface, &buf));
    try std.testing.expectEqual(@as(usize, 0), failed.steps.len);

    var short: Scripted = .{ .steps = &[_]Scripted.Step{ .{ .bytes = 5 }, .none, .end } };
    try std.testing.expectEqual(@as(?usize, 5), try readBody(&short.interface, &buf));
}

test "an empty system root scan is not kept, while trusted anchors replace the system roots even when empty" {
    // An empty scan is a failed attempt and leaves the roots unloaded, so the
    // next attempt scans again.
    var roots: Roots = .{};
    defer roots.deinit(std.testing.allocator);
    var empty: Certificate.Bundle = .empty;
    try std.testing.expectError(error.NoTrustAnchors, roots.adopt(&empty));
    try std.testing.expect(!roots.loaded);
    // Whatever the host holds, a scan cannot allocate and cannot be kept.
    try std.testing.expect(std.meta.isError(roots.load(std.testing.failing_allocator, std.testing.io)));
    try std.testing.expect(!roots.loaded);
    try std.testing.expectEqual(@as(u32, 0), roots.bundle.map.count());

    // Anchors given to `trustOnly` are never joined or replaced by a scan.
    const gpa = std.testing.allocator;
    const Exporter = SpanExporter(8, 2);
    const exporter = try gpa.create(Exporter);
    defer gpa.destroy(exporter);
    try exporter.configure(gpa, try Endpoint.parse("https://127.0.0.1:4318"), .{});
    exporter.trustOnly(.empty);
    defer exporter.discard();
    try exporter.roots.load(std.testing.failing_allocator, std.testing.io);
    try std.testing.expect(exporter.roots.loaded);
    try std.testing.expectEqual(@as(u32, 0), exporter.roots.bundle.map.count());
}

test "the largest span fits the reserved batch body" {
    const rec = SpanRecord{
        .trace_id = @splat(0xff),
        .span_id = @splat(0xff),
        .parent_span_id = @splat(0xff),
        .name = .{ .bytes = @splat('n'), .len = telemetry.SpanName.bytes_max },
        .start_ns = std.math.minInt(i64),
        .duration_ns = std.math.maxInt(u64),
        .status_code = std.math.maxInt(u16),
    };
    const name: [service_name_bytes_max]u8 = @splat('s');
    var buf: [4096]u8 = undefined;
    const one = try telemetry.formatOtlpJsonBatch(&name, &.{rec}, &buf);
    const two = try telemetry.formatOtlpJsonBatch(&name, &.{ rec, rec }, &buf);
    try std.testing.expect(one.len <= batch_frame_bytes_max + name.len + span_json_bytes_max);
    try std.testing.expect(two.len - one.len <= span_json_bytes_max);
}

test "offer drops the newest span when the export queue is full" {
    const Exporter = SpanExporter(4, 2);
    const exporter = try std.testing.allocator.create(Exporter);
    defer std.testing.allocator.destroy(exporter);
    try exporter.configure(std.testing.allocator, try Endpoint.parse("http://127.0.0.1:9/"), .{});
    try std.testing.expectError(error.InvalidServiceName, exporter.configure(std.testing.allocator, exporter.endpoint, .{ .service_name = "a\"b" }));

    var rec = SpanRecord{ .trace_id = @splat(1), .span_id = @splat(2), .start_ns = 10, .duration_ns = 5, .status_code = 200 };
    for (0..6) |i| {
        rec.span_id[0] = @intCast(i);
        try std.testing.expectEqual(i < 4, exporter.offer(std.testing.io, rec));
    }
    const s = exporter.stats();
    try std.testing.expectEqual(@as(u64, 4), s.accepted);
    try std.testing.expectEqual(@as(u64, 2), s.dropped_queue_full);
    try std.testing.expectEqual(@as(u32, 4), s.queued);
    // The oldest accepted spans stay queued in order.
    try std.testing.expectEqual(@as(u32, 2), exporter.take());
    try std.testing.expectEqual(@as(u8, 0), exporter.batch[0].span_id[0]);
    try std.testing.expectEqual(@as(u8, 1), exporter.batch[1].span_id[0]);

    exporter.stop(std.testing.io);
    try std.testing.expect(!exporter.offer(std.testing.io, rec));
    try std.testing.expectEqual(@as(u64, 3), exporter.stats().dropped_queue_full);
}

test "failure statuses follow the OTLP retry table and delay-seconds Retry-After" {
    for ([_]u16{ 429, 502, 503, 504 }) |status| {
        try std.testing.expectEqual(Outcome{ .retry = 7_000 }, classifyFailure(status, 7_000));
    }
    for ([_]u16{ 301, 400, 401, 404, 408, 413, 500, 501, 505 }) |status| {
        try std.testing.expectEqual(Outcome.rejected, classifyFailure(status, 0));
    }
    try std.testing.expectEqual(@as(?u64, 2_000), parseRetryAfterMs(" 2 "));
    try std.testing.expectEqual(@as(?u64, 0), parseRetryAfterMs("0"));
    try std.testing.expectEqual(@as(?u64, null), parseRetryAfterMs("Wed, 21 Oct 2015 07:28:00 GMT"));
    try std.testing.expectEqual(@as(?u64, null), parseRetryAfterMs("-1"));
    try std.testing.expectEqual(@as(?u64, null), parseRetryAfterMs("1234567890"));
    try std.testing.expectEqual(@as(?u64, null), parseRetryAfterMs(""));
}

test "collector response status and chunk framing are validated before classification" {
    var scratch: [256]u8 = undefined;
    var input: [256]u8 = undefined;
    for ([_][]const u8{ "000", "099", "20a", "00/", "600", "20", "200oops" }) |status| {
        const line = try std.fmt.bufPrint(&input, "HTTP/1.1 {s} reason\r\n\r\n", .{status});
        try std.testing.expectError(error.HttpHeadersInvalid, parseHead(line, &scratch));
    }
    for ([_][]const u8{ "br, chunked", "identity, br, chunked" }) |coding| {
        const raw = try std.fmt.bufPrint(&input, "HTTP/1.1 200 OK\r\nTransfer-Encoding: {s}\r\n\r\n", .{coding});
        const parsed = try parseHead(raw, &scratch);
        try std.testing.expect(parsed.encoded);
        try std.testing.expectEqual(.chunked, parsed.head.transfer_encoding);
    }
    try std.testing.expectError(error.HttpHeadersInvalid, parseHead("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n", &scratch));
    // A final chunked coding is matched in any case, alone or after others.
    for ([_][]const u8{ "Chunked", "CHUNKED", "\tchunked ", "br, Chunked", "identity,CHUNKED" }) |coding| {
        const raw = try std.fmt.bufPrint(&input, "HTTP/1.1 503 Service Unavailable\r\nTransfer-Encoding: {s}\r\nRetry-After: 2\r\n\r\n", .{coding});
        const parsed = try parseHead(raw, &scratch);
        try std.testing.expectEqual(.chunked, parsed.head.transfer_encoding);
        try std.testing.expectEqual(std.mem.startsWith(u8, coding, "br"), parsed.encoded);
        try std.testing.expectEqual(.service_unavailable, parsed.head.status);
    }
}

test "export responses report accepted, rejected and warned spans" {
    var scratch: [response_parse_bytes_max]u8 = undefined;
    const ok = [_]struct { []const u8, Reply }{
        .{ "", .{} },
        .{ " \r\n", .{} },
        .{ "{}", .{} },
        .{ "{\"partialSuccess\":{}}", .{} },
        .{ "{\"partialSuccess\":null,\"extra\":[1,{\"a\":2}]}", .{} },
        .{ "{\"partialSuccess\":{\"rejectedSpans\":\"3\",\"errorMessage\":\"bad spans\"}}", .{ .rejected = 3 } },
        .{ "{\"partialSuccess\":{\"rejectedSpans\":2}}", .{ .rejected = 2 } },
        .{ "{\"partial_success\":{\"rejected_spans\":\"4\"}}", .{ .rejected = 4 } },
        .{ "{\"partialSuccess\":{\"rejectedSpans\":\"0\",\"errorMessage\":\"deprecated attribute\"}}", .{ .warning = true } },
        .{ "{\"partialSuccess\":{\"errorMessage\":\"slow down\"}}", .{ .warning = true } },
        .{ "{\"partialSuccess\":{\"errorMessage\":\"\"}}", .{} },
    };
    for (ok) |case| try std.testing.expectEqual(case[1], try parseExportResponse(case[0], 4, &scratch));

    for ([_][]const u8{
        "{\"partialSuccess\":{\"rejectedSpans\":\"-1\"}}",
        "{\"partialSuccess\":{\"rejectedSpans\":\"5\"}}",
        "{\"partialSuccess\":{\"rejectedSpans\":5}}",
        "{\"partialSuccess\":{\"rejectedSpans\":\"99999999999999999999\"}}",
        "{\"partialSuccess\":{\"rejectedSpans\":99999999999999999999}}",
    }) |body| try std.testing.expectError(error.ImpossibleRejectedCount, parseExportResponse(body, 4, &scratch));

    for ([_][]const u8{
        "{",
        "[]",
        "\"ok\"",
        "{\"partialSuccess\":{\"rejectedSpans\":\"1x\"}}",
        "{\"partialSuccess\":{\"rejectedSpans\":\"\"}}",
        "{\"partialSuccess\":{\"rejectedSpans\":\"+1\"}}",
        "{\"partialSuccess\":{\"rejectedSpans\":1.5}}",
        "{\"partialSuccess\":{\"rejectedSpans\":true}}",
        "{\"partialSuccess\":{\"errorMessage\":7}}",
        "{\"partialSuccess\":[]}",
        "{\"partialSuccess\":{},\"partial_success\":{}}",
        "{\"partialSuccess\":{\"rejectedSpans\":\"1\",\"rejected_spans\":\"1\"}}",
        "{\"partialSuccess\":{},\"partialSuccess\":{}}",
        "{} {}",
    }) |body| try std.testing.expectError(error.MalformedResponse, parseExportResponse(body, 4, &scratch));

    // A document that exceeds the parse bound is malformed, not an allocation failure.
    var tiny: [16]u8 = undefined;
    try std.testing.expectError(error.MalformedResponse, parseExportResponse("{\"partialSuccess\":{\"errorMessage\":\"\\u0041 escaped messages are copied into scratch memory\"}}", 4, &tiny));
}

/// Loopback collector for the delivery tests. `mode` is read per request.
const Collector = struct {
    const Mode = enum(u8) {
        ok,
        protobuf,
        early_hints,
        encoded_success,
        encoded_failure,
        /// A coding std.http cannot decode, on a success, a failure and a truncated success.
        brotli_success,
        brotli_failure,
        brotli_truncated,
        transfer_success,
        transfer_failure,
        /// A lone `chunked` in other cases, on a success, a failure and a 503
        /// with Retry-After: 1.
        lone_chunked_success,
        lone_chunked_failure,
        lone_chunked_throttled,
        max_body,
        oversized_body,
        /// Chunked partial success written in pieces.
        partial,
        warning,
        impossible,
        /// Status line split across writes, then 503 with Retry-After: 1.
        throttled,
        server_error,
        /// Complete head, then the body never arrives.
        stall_body,
        /// A complete 200 after 400 ms.
        slow_reply,
        /// Partial status line, then nothing.
        stall_status,
        /// Content-Length promises more than is sent before close.
        truncated,
        /// No framing and an empty body before close.
        unframed_empty,
        encoded_empty,
        unavailable,
    };

    server: std.Io.net.Server,
    mode: std.atomic.Value(Mode) = .init(.ok),
    posts: std.atomic.Value(u32) = .init(0),
    accepted: std.atomic.Value(u32) = .init(0),
    last: [8192]u8 = undefined,
    last_len: usize = 0,
    last_ns: [2]i96 = @splat(0),
    last_lock: std.Io.Mutex = .init,

    fn port(self: *const Collector) u16 {
        return self.server.socket.address.getPort();
    }

    fn serve(self: *Collector, io: std.Io) void {
        while (true) {
            const conn = self.server.accept(io) catch return;
            _ = self.accepted.fetchAdd(1, .release);
            self.handle(io, conn) catch |err| switch (err) {
                error.Canceled => {
                    conn.close(io);
                    return;
                },
                else => {},
            };
            conn.close(io);
        }
    }

    fn holdOpen(io: std.Io, conn: std.Io.net.Stream) !void {
        var scratch: [1024]u8 = undefined;
        while (true) {
            var vec = [_][]u8{&scratch};
            if (try conn.read(io, &vec) == 0) return;
        }
    }

    fn handle(self: *Collector, io: std.Io, conn: std.Io.net.Stream) !void {
        const mode = self.mode.load(.acquire);
        if (mode == .unavailable) return;
        var buf: [8192]u8 = undefined;
        var len: usize = 0;
        while (true) {
            var vec = [_][]u8{buf[len..]};
            const got = try conn.read(io, &vec);
            if (got == 0) return error.EndOfStream;
            len += got;
            const end = std.mem.indexOf(u8, buf[0..len], "\r\n\r\n") orelse continue;
            const cl_at = std.ascii.findIgnoreCase(buf[0..end], "content-length: ") orelse return error.MissingLength;
            const cl_end = std.mem.indexOfScalarPos(u8, buf[0..end], cl_at, '\r') orelse end;
            const cl = try std.fmt.parseInt(usize, buf[cl_at + "content-length: ".len .. cl_end], 10);
            if (len >= end + 4 + cl) break;
        }
        try self.last_lock.lock(io);
        @memcpy(self.last[0..len], buf[0..len]);
        self.last_len = len;
        self.last_ns = .{ self.last_ns[1], std.Io.Clock.awake.now(io).nanoseconds };
        self.last_lock.unlock(io);
        _ = self.posts.fetchAdd(1, .release);

        var w = conn.writer(io, &.{});
        const out = &w.interface;
        switch (mode) {
            .unavailable => unreachable,
            .early_hints => try out.writeAll("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"),
            .encoded_success => try out.writeAll("HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\nContent-Length: 1\r\n\r\nx"),
            .encoded_failure => try out.writeAll("HTTP/1.1 400 Bad Request\r\nContent-Encoding: zstd\r\nContent-Length: 0\r\n\r\n"),
            .brotli_success => try out.writeAll("HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n\x0b\x01\r\n0\r\n\r\n"),
            .brotli_failure => try out.writeAll("HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Encoding: br\r\nContent-Length: 2\r\n\r\n\x0b\x01"),
            .brotli_truncated => try out.writeAll("HTTP/1.1 200 OK\r\ncontent-encoding: BR\r\nContent-Length: 9\r\n\r\n\x0b\x01"),
            .transfer_success => try out.writeAll("HTTP/1.1 200 OK\r\nTransfer-Encoding: br, chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n"),
            .transfer_failure => try out.writeAll("HTTP/1.1 400 Bad Request\r\nTransfer-Encoding: br, chunked\r\n\r\n0\r\n\r\n"),
            .lone_chunked_success => try out.writeAll("HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"),
            .lone_chunked_failure => try out.writeAll("HTTP/1.1 400 Bad Request\r\nTransfer-Encoding: CHUNKED\r\n\r\n0\r\n\r\n"),
            .lone_chunked_throttled => try out.writeAll("HTTP/1.1 503 Service Unavailable\r\nTransfer-Encoding: cHuNkEd \r\nRetry-After: 1\r\n\r\n0\r\n\r\n"),
            .max_body, .oversized_body => {
                const n: usize = response_bytes_max + @as(usize, @intFromBool(mode == .oversized_body));
                try out.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n{{}}", .{n});
                try out.splatByteAll(' ', n - 2);
            },
            .protobuf => try out.writeAll("HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\nContent-Length: 4\r\nConnection: close\r\n\r\n\x0a\x02\x08\x01"),
            .ok => try out.writeAll("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"),
            .partial => for ([_][]const u8{
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n",
                "28\r\n{\"partialSuccess\":{\"rejected",
                "Spans\":\"1\",\"\r\n",
                "1e\r\nerrorMessage\":\"one span bad\"}}\r\n",
                "0\r\n\r\n",
            }) |piece| {
                try out.writeAll(piece);
                try io.sleep(.fromMilliseconds(5), .awake);
            },
            .warning => try out.writeAll("HTTP/1.1 202 Accepted\r\nContent-Length: 54\r\n\r\n{\"partialSuccess\":{\"errorMessage\":\"deprecated field\"}}"),
            .impossible => try out.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n{\"partialSuccess\":{\"rejectedSpans\":\"9\"}}"),
            .throttled => {
                try out.writeAll("HTTP/1.1 5");
                try io.sleep(.fromMilliseconds(5), .awake);
                try out.writeAll("03 Service Unavailable\r\nRetry-After: 1\r\nContent-Length: 0\r\n\r\n");
            },
            .server_error => try out.writeAll("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n"),
            .stall_body => {
                try out.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n");
                try holdOpen(io, conn);
            },
            .slow_reply => {
                try io.sleep(.fromMilliseconds(400), .awake);
                try out.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
            },
            .stall_status => {
                try out.writeAll("HTTP/1.1 20");
                try holdOpen(io, conn);
            },
            .truncated => try out.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n{\"partialSuccess\":"),
            .unframed_empty => try out.writeAll("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"),
            .encoded_empty => try out.writeAll("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n"),
        }
    }
};

fn waitFor(io: std.Io, value: *std.atomic.Value(u32), want: u32) !void {
    for (0..500) |_| {
        if (value.load(.acquire) >= want) return;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    return error.Timeout;
}

fn waitStats(io: std.Io, exporter: anytype, comptime field: []const u8, want: u64) !void {
    for (0..500) |_| {
        if (@field(exporter.stats(), field) >= want) return;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    return error.Timeout;
}

fn expectBalanced(s: Stats) !void {
    try std.testing.expectEqual(s.accepted, s.exported + s.collector_rejected + s.unconfirmed + s.dropped_export_failed + s.queued + s.in_flight);
}

const delivery_span = SpanRecord{
    .trace_id = .{ 0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa3, 0xce, 0x92, 0x9d, 0x0e, 0x0e, 0x47, 0x36 },
    .span_id = .{ 0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7 },
    .parent_span_id = .{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 },
    .start_ns = 1_700_000_000_000_000_000,
    .duration_ns = 1_500,
    .status_code = 201,
};

fn startCollector(io: std.Io, gpa: std.mem.Allocator) !*Collector {
    return startCollectorAt(io, gpa, .{ .ip4 = .loopback(0) });
}

fn startCollectorAt(io: std.Io, gpa: std.mem.Allocator, address: std.Io.net.IpAddress) !*Collector {
    const collector = try gpa.create(Collector);
    errdefer gpa.destroy(collector);
    collector.* = .{ .server = try address.listen(io, .{}) };
    return collector;
}

/// Test-only helper executable; see `otlp_resolve_fixture.zig`.
const resolver_fixture = @import("otlp_test_options").resolver_fixture;
/// Runs the real helper code, which resolves with the system lookup.
const system_resolver = [_][]const u8{ resolver_fixture, "system" };

fn expectHeader(collector: *Collector, io: std.Io, line: []const u8) !void {
    try collector.last_lock.lock(io);
    defer collector.last_lock.unlock(io);
    const head = collector.last[0 .. std.mem.indexOf(u8, collector.last[0..collector.last_len], "\r\n\r\n").? + 2];
    if (std.ascii.findIgnoreCase(head, line) == null) {
        std.debug.print("missing {s} in:\n{s}\n", .{ line, head });
        return error.TestExpectedEqual;
    }
}

/// The last helper was reaped and no other child of this process waits to be.
fn expectReaped(exporter: anytype) !void {
    const id = exporter.resolver.last_helper.load(.acquire);
    if (id == 0) return error.NoHelperStarted;
    try std.testing.expect(exporter.resolver.observedRelease(id));
    try std.testing.expect(!otlp_resolve.unreapedChildExists());
}

fn launches(exporter: anytype) u32 {
    return exporter.resolver.launches.load(.acquire);
}

test "OTLP protobuf workers send each signal to its own path and account rejected points" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    const collector = try startCollector(io, gpa);
    defer gpa.destroy(collector);
    defer collector.server.deinit(io);
    var task = try io.concurrent(Collector.serve, .{ collector, io });
    defer task.cancel(io);
    var buf: [80]u8 = undefined;
    const endpoint = try Endpoint.parse(try std.fmt.bufPrint(&buf, "http://127.0.0.1:{d}", .{collector.port()}));
    inline for (.{ ProtoSpanExporter(4, 2), MetricExporter(4, 2) }, 0..) |Exporter, i| {
        collector.mode.store(.protobuf, .release);
        const exporter = try gpa.create(Exporter);
        defer gpa.destroy(exporter);
        try exporter.configure(gpa, endpoint, .{});
        if (i == 0) {
            try std.testing.expect(exporter.offer(io, delivery_span));
            try std.testing.expect(exporter.offer(io, delivery_span));
        } else {
            try std.testing.expect(exporter.offer(io, try proto.Point.gauge("depth", 123, -2)));
            var scrape: [1024]u8 = undefined;
            var writer: std.Io.Writer = .fixed(&scrape);
            try formatMetrics(exporter.stats(), &writer);
            try std.testing.expect(std.mem.indexOf(u8, writer.buffered(), "sluice_otlp_export_queue_data_points 1\n") != null);
            try std.testing.expect(std.mem.indexOf(u8, writer.buffered(), "spans") == null);
            try std.testing.expect(exporter.offer(io, try proto.Point.counter("requests", 10, 123, 7)));
        }
        var worker = try io.concurrent(Exporter.run, .{ exporter, io });
        defer exporter.shutdown(io, &worker);
        try waitStats(io, exporter, "exported", 1);
        try std.testing.expectEqual(1, exporter.stats().collector_rejected);
        try expectHeader(collector, io, if (i == 0) "POST /v1/traces " else "POST /v1/metrics ");
        try expectHeader(collector, io, "content-type: application/x-protobuf");
        collector.mode.store(.unframed_empty, .release);
        for (0..2) |_| {
            const record = if (i == 0) delivery_span else try proto.Point.gauge("depth", 124, 3);
            try std.testing.expect(exporter.offer(io, record));
        }
        try waitStats(io, exporter, "exported", 3);
        try std.testing.expectEqual(0, exporter.stats().unconfirmed);
        collector.mode.store(.encoded_empty, .release);
        for (0..2) |_| {
            const record = if (i == 0) delivery_span else try proto.Point.gauge("depth", 125, 4);
            try std.testing.expect(exporter.offer(io, record));
        }
        try waitStats(io, exporter, "unconfirmed", 2);
        try std.testing.expectEqual(3, exporter.stats().exported);
        try expectBalanced(exporter.stats());
    }
}

test "worker accounts complete, partial, warned and invalid collector replies" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    const collector = try startCollector(io, gpa);
    defer gpa.destroy(collector);
    defer collector.server.deinit(io);
    var collector_task = try io.concurrent(Collector.serve, .{ collector, io });
    defer collector_task.cancel(io);

    const Exporter = SpanExporter(8, 4);
    const exporter = try gpa.create(Exporter);
    defer gpa.destroy(exporter);
    var url_buf: [64]u8 = undefined;
    // A DNS name, resolved once by the system lookup in a helper process.
    const url = try std.fmt.bufPrint(&url_buf, "http://localhost:{d}/v1/traces", .{collector.port()});
    try exporter.configure(gpa, try Endpoint.parse(url), .{
        .service_name = "fixture",
        .flush_interval_ms = 20,
        .attempt_timeout_ms = 1_000,
        .backoff_initial_ms = 20,
        .backoff_max_ms = 40,
        .shutdown_timeout_ms = 300,
        .resolver_command = &system_resolver,
    });
    var worker = try io.concurrent(Exporter.run, .{ exporter, io });
    var worker_live = true;
    defer if (worker_live) exporter.shutdown(io, &worker);

    // A partial batch is sent after the flush interval with caller trace context.
    var named = delivery_span;
    named.name = .init("POST", "/api/jobs/:id");
    try std.testing.expect(exporter.offer(io, named));
    try std.testing.expect(exporter.offer(io, .{ .trace_id = @splat(7), .span_id = @splat(8), .start_ns = 5, .duration_ns = 1, .status_code = 200 }));
    try waitStats(io, exporter, "exported", 2);
    {
        try collector.last_lock.lock(io);
        defer collector.last_lock.unlock(io);
        const req = collector.last[0..collector.last_len];
        try std.testing.expect(std.mem.startsWith(u8, req, "POST /v1/traces HTTP/1.1\r\n"));
        try std.testing.expect(std.ascii.findIgnoreCase(req, "\r\ncontent-type: application/json\r\n") != null);
        try std.testing.expect(std.ascii.findIgnoreCase(req, "\r\naccept-encoding: identity\r\n") != null);
        const body = req[std.mem.indexOf(u8, req, "\r\n\r\n").? + 4 ..];
        const Span = struct { traceId: []const u8, spanId: []const u8, parentSpanId: ?[]const u8 = null, name: []const u8, startTimeUnixNano: []const u8, endTimeUnixNano: []const u8 };
        const Doc = struct { resourceSpans: []const struct { scopeSpans: []const struct { spans: []const Span } } };
        var parsed = try std.json.parseFromSlice(Doc, gpa, body, .{ .ignore_unknown_fields = true });
        defer parsed.deinit();
        const spans = parsed.value.resourceSpans[0].scopeSpans[0].spans;
        try std.testing.expectEqual(@as(usize, 2), spans.len);
        try std.testing.expectEqualStrings("4bf92f3577b34da6a3ce929d0e0e4736", spans[0].traceId);
        try std.testing.expectEqualStrings("00f067aa0ba902b7", spans[0].spanId);
        try std.testing.expectEqualStrings("1122334455667788", spans[0].parentSpanId.?);
        try std.testing.expectEqualStrings("POST /api/jobs/:id", spans[0].name);
        try std.testing.expectEqualStrings("HTTP", spans[1].name);
        try std.testing.expectEqualStrings("1700000000000000000", spans[0].startTimeUnixNano);
        try std.testing.expectEqualStrings("1700000000000001500", spans[0].endTimeUnixNano);
        try std.testing.expect(spans[1].parentSpanId == null);
    }
    var host_buf: [32]u8 = undefined;
    try expectHeader(collector, io, try std.fmt.bufPrint(&host_buf, "\r\nhost: localhost:{d}\r\n", .{collector.port()}));

    // A split, chunked partial success: one span rejected, the rest exported, no retry.
    collector.mode.store(.partial, .release);
    var posts = collector.posts.load(.acquire);
    for (0..3) |_| try std.testing.expect(exporter.offer(io, delivery_span));
    try waitStats(io, exporter, "collector_rejected", 1);
    var s = exporter.stats();
    try std.testing.expectEqual(@as(u64, 4), s.exported);
    try std.testing.expectEqual(@as(u64, 0), s.failed_attempts);
    try std.testing.expectEqual(posts + 1, collector.posts.load(.acquire));

    // A message without rejected spans is a warning; every span is exported.
    collector.mode.store(.warning, .release);
    try std.testing.expect(exporter.offer(io, delivery_span));
    try waitStats(io, exporter, "partial_success_warnings", 1);
    try std.testing.expectEqual(@as(u64, 5), exporter.stats().exported);

    // More rejected spans than were sent cannot be accounted and is not retried.
    collector.mode.store(.impossible, .release);
    posts = collector.posts.load(.acquire);
    for (0..2) |_| try std.testing.expect(exporter.offer(io, delivery_span));
    try waitStats(io, exporter, "unconfirmed", 2);
    s = exporter.stats();
    try std.testing.expectEqual(@as(u64, 5), s.exported);
    try std.testing.expectEqual(@as(u64, 0), s.failed_attempts);
    try std.testing.expectEqual(posts + 1, collector.posts.load(.acquire));

    // An unframed empty body may be a cut-off reply, so it is unconfirmed.
    collector.mode.store(.unframed_empty, .release);
    try std.testing.expect(exporter.offer(io, delivery_span));
    try waitStats(io, exporter, "unconfirmed", 3);

    // 500 is not retryable: one attempt, then the batch is dropped.
    collector.mode.store(.server_error, .release);
    posts = collector.posts.load(.acquire);
    try std.testing.expect(exporter.offer(io, delivery_span));
    try waitStats(io, exporter, "dropped_export_failed", 1);
    try std.testing.expectEqual(posts + 1, collector.posts.load(.acquire));
    try std.testing.expectEqual(@as(u64, 1), exporter.stats().failed_attempts);

    // A truncated 2xx body is a failed attempt, never a delivery.
    collector.mode.store(.truncated, .release);
    try std.testing.expect(exporter.offer(io, delivery_span));
    try waitStats(io, exporter, "dropped_export_failed", 2);
    s = exporter.stats();
    try std.testing.expectEqual(@as(u64, 5), s.exported);
    try std.testing.expectEqual(@as(u64, 4), s.failed_attempts);
    try expectBalanced(s);

    collector.mode.store(.ok, .release);
    try std.testing.expect(exporter.offer(io, delivery_span));
    try waitStats(io, exporter, "exported", 6);
    s = exporter.stats();
    try std.testing.expectEqual(@as(u64, 1), s.collector_rejected);
    try std.testing.expectEqual(@as(u64, 3), s.unconfirmed);
    try std.testing.expectEqual(@as(u64, 1), s.partial_success_warnings);
    try expectBalanced(s);

    // Informational heads and unsupported encodings never cause an accepted POST to be resent.
    posts = collector.posts.load(.acquire);
    collector.mode.store(.early_hints, .release);
    try std.testing.expect(exporter.offer(io, delivery_span));
    try waitStats(io, exporter, "exported", s.exported + 1);
    collector.mode.store(.encoded_success, .release);
    try std.testing.expect(exporter.offer(io, delivery_span));
    try waitStats(io, exporter, "unconfirmed", s.unconfirmed + 1);
    collector.mode.store(.encoded_failure, .release);
    try std.testing.expect(exporter.offer(io, delivery_span));
    try waitStats(io, exporter, "dropped_export_failed", s.dropped_export_failed + 1);
    try std.testing.expectEqual(posts + 3, collector.posts.load(.acquire));
    try expectBalanced(exporter.stats());

    // A coding std.http cannot decode still yields the status: a complete 200
    // is unconfirmed, a 400 is dropped after one POST, and a truncated 200
    // is a failed attempt like any other.
    s = exporter.stats();
    posts = collector.posts.load(.acquire);
    collector.mode.store(.brotli_success, .release);
    try std.testing.expect(exporter.offer(io, delivery_span));
    try waitStats(io, exporter, "unconfirmed", s.unconfirmed + 1);
    try std.testing.expectEqual(posts + 1, collector.posts.load(.acquire));
    collector.mode.store(.brotli_failure, .release);
    try std.testing.expect(exporter.offer(io, delivery_span));
    try waitStats(io, exporter, "dropped_export_failed", s.dropped_export_failed + 1);
    try std.testing.expectEqual(posts + 2, collector.posts.load(.acquire));
    try std.testing.expectEqual(s.failed_attempts + 1, exporter.stats().failed_attempts);
    collector.mode.store(.brotli_truncated, .release);
    try std.testing.expect(exporter.offer(io, delivery_span));
    try waitStats(io, exporter, "dropped_export_failed", s.dropped_export_failed + 2);
    const after = exporter.stats();
    // retry_max is 2: three POSTs, three failed attempts, never a delivery.
    try std.testing.expectEqual(posts + 5, collector.posts.load(.acquire));
    try std.testing.expectEqual(s.failed_attempts + 4, after.failed_attempts);
    try std.testing.expectEqual(s.exported, after.exported);
    try std.testing.expectEqual(s.unconfirmed + 1, after.unconfirmed);
    try expectBalanced(after);

    posts = collector.posts.load(.acquire);
    collector.mode.store(.transfer_success, .release);
    try std.testing.expect(exporter.offer(io, delivery_span));
    try waitStats(io, exporter, "unconfirmed", after.unconfirmed + 1);
    collector.mode.store(.transfer_failure, .release);
    try std.testing.expect(exporter.offer(io, delivery_span));
    try waitStats(io, exporter, "dropped_export_failed", after.dropped_export_failed + 1);
    collector.mode.store(.max_body, .release);
    try std.testing.expect(exporter.offer(io, delivery_span));
    try waitStats(io, exporter, "exported", after.exported + 1);
    collector.mode.store(.oversized_body, .release);
    try std.testing.expect(exporter.offer(io, delivery_span));
    try waitStats(io, exporter, "unconfirmed", after.unconfirmed + 2);
    try std.testing.expectEqual(posts + 4, collector.posts.load(.acquire));
    try expectBalanced(exporter.stats());

    // A lone `chunked` in any case keeps its framing and the status: the
    // success is delivered and the 400 is dropped after one POST.
    s = exporter.stats();
    posts = collector.posts.load(.acquire);
    collector.mode.store(.lone_chunked_success, .release);
    try std.testing.expect(exporter.offer(io, delivery_span));
    try waitStats(io, exporter, "exported", s.exported + 1);
    collector.mode.store(.lone_chunked_failure, .release);
    try std.testing.expect(exporter.offer(io, delivery_span));
    try waitStats(io, exporter, "dropped_export_failed", s.dropped_export_failed + 1);
    try std.testing.expectEqual(posts + 2, collector.posts.load(.acquire));
    try std.testing.expectEqual(s.failed_attempts + 1, exporter.stats().failed_attempts);
    try expectBalanced(exporter.stats());

    worker_live = false;
    exporter.shutdown(io, &worker);
    // Only the first batch started a helper; the cached addresses served the rest.
    try std.testing.expectEqual(@as(u32, 1), launches(exporter));
    try expectReaped(exporter);
}

test "worker honors Retry-After, times out stalled replies, survives an outage, then recovers" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    const collector = try startCollector(io, gpa);
    defer gpa.destroy(collector);
    defer collector.server.deinit(io);
    var collector_task = try io.concurrent(Collector.serve, .{ collector, io });
    defer collector_task.cancel(io);

    const Exporter = SpanExporter(8, 4);
    const exporter = try gpa.create(Exporter);
    defer gpa.destroy(exporter);
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/v1/traces", .{collector.port()});
    try exporter.configure(gpa, try Endpoint.parse(url), .{
        .service_name = "fixture",
        .flush_interval_ms = 20,
        .attempt_timeout_ms = 150,
        .retry_max = 1,
        .backoff_initial_ms = 20,
        .backoff_max_ms = 40,
        .shutdown_timeout_ms = 300,
    });
    var worker = try io.concurrent(Exporter.run, .{ exporter, io });
    var worker_live = true;
    defer if (worker_live) exporter.shutdown(io, &worker);

    // 503 with Retry-After: 1 delays the retry by a second rather than the 20 ms backoff.
    collector.mode.store(.throttled, .release);
    try std.testing.expect(exporter.offer(io, delivery_span));
    try waitStats(io, exporter, "dropped_export_failed", 1);
    try std.testing.expectEqual(@as(u32, 2), collector.posts.load(.acquire));
    try std.testing.expectEqual(@as(u64, 2), exporter.stats().failed_attempts);
    const gap_ns = collector.last_ns[1] - collector.last_ns[0];
    try std.testing.expect(gap_ns >= 900 * std.time.ns_per_ms);

    // The same with a lone chunked coding: the head stays readable, so the
    // status and Retry-After are honored.
    collector.mode.store(.lone_chunked_throttled, .release);
    try std.testing.expect(exporter.offer(io, delivery_span));
    try waitStats(io, exporter, "dropped_export_failed", 2);
    try std.testing.expectEqual(@as(u32, 4), collector.posts.load(.acquire));
    try std.testing.expectEqual(@as(u64, 4), exporter.stats().failed_attempts);
    try std.testing.expect(collector.last_ns[1] - collector.last_ns[0] >= 900 * std.time.ns_per_ms);

    // A complete head with a stalled body, and a partial status line, both time out.
    for ([_]Collector.Mode{ .stall_body, .stall_status }, 3..) |mode, round| {
        collector.mode.store(mode, .release);
        try std.testing.expect(exporter.offer(io, delivery_span));
        try waitStats(io, exporter, "dropped_export_failed", round);
    }
    var s = exporter.stats();
    try std.testing.expectEqual(@as(u64, 8), s.failed_attempts);
    try std.testing.expectEqual(@as(u64, 0), s.exported + s.unconfirmed);

    // An unavailable collector also fails boundedly while the queue overflows.
    collector.mode.store(.unavailable, .release);
    for (0..20) |_| _ = exporter.offer(io, delivery_span);
    try waitStats(io, exporter, "failed_attempts", 10);
    s = exporter.stats();
    try std.testing.expect(s.dropped_queue_full >= 1);
    try expectBalanced(s);

    // Delivery resumes after recovery.
    collector.mode.store(.ok, .release);
    const posts_before = collector.posts.load(.acquire);
    try std.testing.expect(exporter.offer(io, delivery_span));
    try waitFor(io, &collector.posts, posts_before + 1);
    try waitStats(io, exporter, "exported", 1);
    s = exporter.stats();
    try std.testing.expectEqual(@as(u64, 25), s.accepted + s.dropped_queue_full);
    try expectBalanced(s);

    worker_live = false;
    exporter.shutdown(io, &worker);
    // An IP literal is dialed without a helper.
    try std.testing.expectEqual(@as(u32, 0), launches(exporter));
}

test "shutdown cancels a stalled delivery within its budget" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    const collector = try startCollector(io, gpa);
    defer gpa.destroy(collector);
    defer collector.server.deinit(io);
    collector.mode.store(.stall_body, .release);
    var collector_task = try io.concurrent(Collector.serve, .{ collector, io });
    defer collector_task.cancel(io);

    const Exporter = SpanExporter(8, 2);
    const exporter = try gpa.create(Exporter);
    defer gpa.destroy(exporter);
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}", .{collector.port()});
    try exporter.configure(gpa, try Endpoint.parse(url), .{ .attempt_timeout_ms = 30_000, .shutdown_timeout_ms = 200 });
    var worker = try io.concurrent(Exporter.run, .{ exporter, io });

    const rec = SpanRecord{ .trace_id = @splat(1), .span_id = @splat(2), .start_ns = 1, .duration_ns = 1, .status_code = 200 };
    for (0..3) |_| try std.testing.expect(exporter.offer(io, rec));
    try waitStats(io, exporter, "in_flight", 2);
    try waitFor(io, &collector.posts, 1);
    const started = std.Io.Clock.awake.now(io);
    exporter.shutdown(io, &worker);
    const elapsed = started.durationTo(std.Io.Clock.awake.now(io));
    try std.testing.expect(elapsed.toMilliseconds() < 2_000);
    const s = exporter.stats();
    try std.testing.expectEqual(@as(u64, 3), s.dropped_export_failed);
    try std.testing.expectEqual(@as(u32, 0), s.queued + s.in_flight);
    try std.testing.expect(!exporter.offer(io, rec));
}

test "an https collector without a completed TLS handshake is not a delivery" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    // A plain-HTTP listener cannot complete a TLS handshake.
    const collector = try startCollector(io, gpa);
    defer gpa.destroy(collector);
    defer collector.server.deinit(io);
    var collector_task = try io.concurrent(Collector.serve, .{ collector, io });
    defer collector_task.cancel(io);

    const Exporter = SpanExporter(8, 2);
    const exporter = try gpa.create(Exporter);
    defer gpa.destroy(exporter);
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "https://localhost:{d}/v1/traces", .{collector.port()});
    try exporter.configure(gpa, try Endpoint.parse(url), .{ .flush_interval_ms = 10, .attempt_timeout_ms = 500, .retry_max = 0, .shutdown_timeout_ms = 300, .resolver_command = &system_resolver });
    var worker = try io.concurrent(Exporter.run, .{ exporter, io });
    defer exporter.shutdown(io, &worker);

    try std.testing.expect(exporter.offer(io, delivery_span));
    try waitStats(io, exporter, "dropped_export_failed", 1);
    const s = exporter.stats();
    try std.testing.expectEqual(@as(u64, 1), s.failed_attempts);
    try std.testing.expectEqual(@as(u64, 0), s.exported + s.unconfirmed);
    try std.testing.expectEqual(@as(u32, 0), collector.posts.load(.acquire));
}

/// Writes the address file read by the `file` and `linger` fixture modes.
fn writeAddresses(io: std.Io, dir: std.Io.Dir, text: []const u8) !void {
    try dir.writeFile(io, .{ .sub_path = "addresses", .data = text });
}

fn tmpPath(buf: []u8, tmp: *const std.testing.TmpDir, name: []const u8) ![]const u8 {
    return std.fmt.bufPrint(buf, ".zig-cache/tmp/{s}/{s}", .{ tmp.sub_path, name });
}

test "cached addresses serve every batch and a moved collector is found again by its original name" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [96]u8 = undefined;
    const path = try tmpPath(&path_buf, &tmp, "addresses");
    try writeAddresses(io, tmp.dir, "127.0.0.1\nend\n");

    const first = try startCollector(io, gpa);
    defer gpa.destroy(first);
    var first_live = true;
    var first_task = try io.concurrent(Collector.serve, .{ first, io });
    defer if (first_live) {
        first_task.cancel(io);
        first.server.deinit(io);
    };
    const port = first.port();
    // Both addresses are configured loopbacks on Linux, macOS and Windows.
    const second = try startCollectorAt(io, gpa, .{ .ip6 = .loopback(port) });
    defer gpa.destroy(second);
    defer second.server.deinit(io);
    var second_task = try io.concurrent(Collector.serve, .{ second, io });
    defer second_task.cancel(io);

    const Exporter = SpanExporter(8, 4);
    const exporter = try gpa.create(Exporter);
    defer gpa.destroy(exporter);
    var url_buf: [96]u8 = undefined;
    // The name exists only in the fixture's address file.
    const url = try std.fmt.bufPrint(&url_buf, "http://collector.test:{d}/v1/traces?tenant=a", .{port});
    const command = [_][]const u8{ resolver_fixture, "file", path };
    try exporter.configure(gpa, try Endpoint.parse(url), .{
        .flush_interval_ms = 10,
        .attempt_timeout_ms = 2_000,
        .backoff_initial_ms = 20,
        .backoff_max_ms = 40,
        .shutdown_timeout_ms = 300,
        .resolver_command = &command,
    });
    var worker = try io.concurrent(Exporter.run, .{ exporter, io });
    var worker_live = true;
    defer if (worker_live) exporter.shutdown(io, &worker);

    for (1..4) |batch| {
        try std.testing.expect(exporter.offer(io, delivery_span));
        try waitStats(io, exporter, "exported", batch);
    }
    try std.testing.expectEqual(@as(u32, 3), first.posts.load(.acquire));
    try std.testing.expectEqual(@as(u32, 1), launches(exporter));
    var host_buf: [48]u8 = undefined;
    const host_line = try std.fmt.bufPrint(&host_buf, "\r\nhost: collector.test:{d}\r\n", .{port});
    try expectHeader(first, io, host_line);
    try expectHeader(first, io, "POST /v1/traces?tenant=a HTTP/1.1\r\n");

    // The collector moves. The cached address now refuses connections, which
    // fails one attempt and drops the cache. The next lookup returns the old
    // IPv4 address first and the new IPv6 address second.
    try writeAddresses(io, tmp.dir, "127.0.0.1\n::1\nend\n");
    first_live = false;
    first_task.cancel(io);
    first.server.deinit(io);
    try std.testing.expect(exporter.offer(io, delivery_span));
    try waitStats(io, exporter, "exported", 4);
    const s = exporter.stats();
    try std.testing.expectEqual(@as(u64, 1), s.failed_attempts);
    try std.testing.expectEqual(@as(u32, 1), second.posts.load(.acquire));
    try std.testing.expectEqual(@as(u32, 2), launches(exporter));
    try expectHeader(second, io, host_line);
    try expectBalanced(s);

    worker_live = false;
    exporter.shutdown(io, &worker);
    try expectReaped(exporter);
}

test "a stalled lookup is killed at the attempt deadline and on shutdown" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    const Exporter = SpanExporter(8, 2);
    const exporter = try gpa.create(Exporter);
    defer gpa.destroy(exporter);
    // The fixture stalls for 20 s without output.
    const command = [_][]const u8{ resolver_fixture, "stall" };
    const endpoint = try Endpoint.parse("http://collector.test:9/v1/traces");

    try exporter.configure(gpa, endpoint, .{ .flush_interval_ms = 10, .attempt_timeout_ms = 200, .retry_max = 0, .shutdown_timeout_ms = 300, .resolver_command = &command });
    var worker = try io.concurrent(Exporter.run, .{ exporter, io });
    var started = std.Io.Clock.awake.now(io);
    try std.testing.expect(exporter.offer(io, delivery_span));
    try waitStats(io, exporter, "dropped_export_failed", 1);
    try std.testing.expect(started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() < 2_000);
    try std.testing.expectEqual(@as(u64, 1), exporter.stats().failed_attempts);
    try std.testing.expectEqual(@as(u32, 1), launches(exporter));
    try expectReaped(exporter);
    exporter.shutdown(io, &worker);

    // Shutdown cancels a lookup that the attempt deadline would allow to run on.
    try exporter.configure(gpa, endpoint, .{ .flush_interval_ms = 10, .attempt_timeout_ms = 30_000, .shutdown_timeout_ms = 200, .resolver_command = &command });
    worker = try io.concurrent(Exporter.run, .{ exporter, io });
    try std.testing.expect(exporter.offer(io, delivery_span));
    for (0..500) |_| {
        if (launches(exporter) == 1) break;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try io.sleep(.fromMilliseconds(100), .awake);
    started = std.Io.Clock.awake.now(io);
    exporter.shutdown(io, &worker);
    try std.testing.expect(started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() < 2_000);
    try std.testing.expectEqual(@as(u64, 1), exporter.stats().dropped_export_failed);
    try expectReaped(exporter);
}

test "malformed, empty, failed and lingering helpers are reaped" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [96]u8 = undefined;
    const path = try tmpPath(&path_buf, &tmp, "addresses");
    var missing_buf: [96]u8 = undefined;
    const missing = try tmpPath(&missing_buf, &tmp, "no-such-helper");

    const collector = try startCollector(io, gpa);
    defer gpa.destroy(collector);
    defer collector.server.deinit(io);
    var collector_task = try io.concurrent(Collector.serve, .{ collector, io });
    defer collector_task.cancel(io);
    var url_buf: [64]u8 = undefined;
    const endpoint = try Endpoint.parse(try std.fmt.bufPrint(&url_buf, "http://collector.test:{d}/v1/traces", .{collector.port()}));

    const Exporter = SpanExporter(8, 2);
    const exporter = try gpa.create(Exporter);
    defer gpa.destroy(exporter);
    const Case = struct { command: []const []const u8, output: []const u8, delivered: bool };
    for ([_]Case{
        .{ .command = &.{ resolver_fixture, "file", path }, .output = "", .delivered = false },
        .{ .command = &.{ resolver_fixture, "file", path }, .output = "end\n", .delivered = false },
        .{ .command = &.{ resolver_fixture, "file", path }, .output = "collector.test\nend\n", .delivered = false },
        .{ .command = &.{ resolver_fixture, "file", path }, .output = "127.0.0.1\n", .delivered = false },
        .{ .command = &.{missing}, .output = "", .delivered = false },
        // Complete output from a helper that then stays alive is used at once.
        .{ .command = &.{ resolver_fixture, "linger", path }, .output = "127.0.0.1\nend\n", .delivered = true },
    }) |case| {
        try writeAddresses(io, tmp.dir, case.output);
        try exporter.configure(gpa, endpoint, .{ .flush_interval_ms = 10, .attempt_timeout_ms = 3_000, .retry_max = 0, .shutdown_timeout_ms = 300, .resolver_command = case.command });
        var worker = try io.concurrent(Exporter.run, .{ exporter, io });
        defer exporter.shutdown(io, &worker);
        const started = std.Io.Clock.awake.now(io);
        try std.testing.expect(exporter.offer(io, delivery_span));
        if (case.delivered) try waitStats(io, exporter, "exported", 1) else try waitStats(io, exporter, "dropped_export_failed", 1);
        try std.testing.expect(started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() < 2_000);
        // A helper that cannot be executed never starts, and leaves no child.
        const runs = case.command.len > 1;
        try std.testing.expectEqual(@as(u32, @intFromBool(runs)), launches(exporter));
        if (runs) try expectReaped(exporter);
        try std.testing.expect(!otlp_resolve.unreapedChildExists());
    }
    try std.testing.expectEqual(@as(u32, 1), collector.posts.load(.acquire));
}

test "a slow address gets only its share and a later address delivers, also without a spare concurrent task" {
    // Linux drops SYNs to a listener whose accept queue is full, so a connect
    // to it hangs, as it would to an unresponsive host.
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [96]u8 = undefined;
    const path = try tmpPath(&path_buf, &tmp, "addresses");
    try writeAddresses(io, tmp.dir, "127.0.0.2\n127.0.0.1\nend\n");

    const collector = try startCollector(io, gpa);
    defer gpa.destroy(collector);
    defer collector.server.deinit(io);
    var collector_task = try io.concurrent(Collector.serve, .{ collector, io });
    defer collector_task.cancel(io);
    const port = collector.port();
    const slow_address: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 2 }, .port = port } };
    var slow = try slow_address.listen(io, .{ .kernel_backlog = 0 });
    defer slow.deinit(io);
    // Fills the accept queue; it is never accepted.
    const filler = try slow_address.connect(io, .{ .mode = .stream });
    defer filler.close(io);

    // The exporter's worker and its attempt task use every concurrent slot.
    var limited: std.Io.Threaded = .init(gpa, .{ .concurrent_limit = .limited(2) });
    defer limited.deinit();
    const Exporter = SpanExporter(8, 2);
    const exporter = try gpa.create(Exporter);
    defer gpa.destroy(exporter);
    var url_buf: [64]u8 = undefined;
    const endpoint = try Endpoint.parse(try std.fmt.bufPrint(&url_buf, "http://collector.test:{d}/v1/traces", .{port}));
    const command = [_][]const u8{ resolver_fixture, "file", path };
    var host_buf: [48]u8 = undefined;
    const host_line = try std.fmt.bufPrint(&host_buf, "\r\nhost: collector.test:{d}\r\n", .{port});

    for ([_]std.Io{ io, limited.io() }, 1..) |exporter_io, round| {
        try exporter.configure(gpa, endpoint, .{ .flush_interval_ms = 10, .attempt_timeout_ms = 1_000, .retry_max = 0, .shutdown_timeout_ms = 300, .resolver_command = &command });
        var worker = try exporter_io.concurrent(Exporter.run, .{ exporter, exporter_io });
        defer exporter.shutdown(exporter_io, &worker);
        const started = std.Io.Clock.awake.now(io);
        try std.testing.expect(exporter.offer(exporter_io, delivery_span));
        try waitStats(io, exporter, "exported", 1);
        const elapsed = started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds();
        // The first address held about half the attempt, then the second delivered.
        try std.testing.expect(elapsed >= 400 and elapsed < 1_000);
        const s = exporter.stats();
        try std.testing.expectEqual(@as(u64, 0), s.failed_attempts + s.dropped_export_failed);
        try std.testing.expectEqual(@as(u32, @intCast(round)), collector.posts.load(.acquire));
        try std.testing.expectEqual(@as(u32, 1), launches(exporter));
        try expectHeader(collector, io, host_line);
        try expectReaped(exporter);
    }
}

test "a connected address keeps the rest of the attempt for TLS and HTTP" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [96]u8 = undefined;
    const path = try tmpPath(&path_buf, &tmp, "addresses");
    try writeAddresses(io, tmp.dir, "127.0.0.1\n::1\nend\n");

    const first = try startCollector(io, gpa);
    defer gpa.destroy(first);
    defer first.server.deinit(io);
    var first_task = try io.concurrent(Collector.serve, .{ first, io });
    defer first_task.cancel(io);
    const port = first.port();
    const second = try startCollectorAt(io, gpa, .{ .ip6 = .loopback(port) });
    defer gpa.destroy(second);
    defer second.server.deinit(io);
    var second_task = try io.concurrent(Collector.serve, .{ second, io });
    defer second_task.cancel(io);

    const Exporter = SpanExporter(8, 2);
    const exporter = try gpa.create(Exporter);
    defer gpa.destroy(exporter);
    const command = [_][]const u8{ resolver_fixture, "file", path };
    // The deadline here measures connect and exchange, independent of helper process startup.
    const prime = struct {
        fn resolve(e: *Exporter, test_io: std.Io) !void {
            const addresses = try e.resolver.lookup(test_io, e.endpoint.host(), .fromNow(test_io, .{ .raw = .fromMilliseconds(5_000), .clock = .awake }));
            try std.testing.expectEqual(2, addresses.slice().len);
        }
    }.resolve;
    const options: Options = .{ .flush_interval_ms = 10, .attempt_timeout_ms = 700, .retry_max = 0, .shutdown_timeout_ms = 300, .resolver_command = &command };
    var url_buf: [64]u8 = undefined;

    // The reply comes after the first address's share; the attempt still delivers it.
    first.mode.store(.slow_reply, .release);
    try exporter.configure(gpa, try Endpoint.parse(try std.fmt.bufPrint(&url_buf, "http://collector.test:{d}/v1/traces", .{port})), options);
    try prime(exporter, io);
    {
        var worker = try io.concurrent(Exporter.run, .{ exporter, io });
        defer exporter.shutdown(io, &worker);
        try std.testing.expect(exporter.offer(io, delivery_span));
        try waitStats(io, exporter, "exported", 1);
        try std.testing.expectEqual(@as(u64, 0), exporter.stats().failed_attempts);
    }

    // A TLS handshake that never completes is bounded by the whole attempt,
    // not by the connect share, and never moves on to the second address.
    first.mode.store(.ok, .release);
    try exporter.configure(gpa, try Endpoint.parse(try std.fmt.bufPrint(&url_buf, "https://collector.test:{d}/v1/traces", .{port})), options);
    try prime(exporter, io);
    exporter.trustOnly(.empty);
    {
        var worker = try io.concurrent(Exporter.run, .{ exporter, io });
        defer exporter.shutdown(io, &worker);
        const started = std.Io.Clock.awake.now(io);
        try std.testing.expect(exporter.offer(io, delivery_span));
        try waitStats(io, exporter, "dropped_export_failed", 1);
        const elapsed = started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds();
        try std.testing.expect(elapsed >= 600 and elapsed < 2_000);
        try std.testing.expectEqual(@as(u64, 1), exporter.stats().failed_attempts);
    }
    try std.testing.expectEqual(@as(u32, 2), first.accepted.load(.acquire));
    try std.testing.expectEqual(@as(u32, 1), first.posts.load(.acquire));
    try std.testing.expectEqual(@as(u32, 0), second.accepted.load(.acquire));
}
