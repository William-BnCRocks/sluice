//! client: Zero-heap outbound TCP/UDP/HTTP/1.1 & TLS 1.3 client with SSRF filtering, Happy Eyeballs v2, connection pooling, and circuit breaking.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const core_io = @import("core_io");
const tls = @import("tls");
const http_wire = @import("http_wire");

const windows_socket = @import("windows_socket.zig");
const policy = @import("policy.zig");
const budget_mod = @import("budget.zig");
const tls_transport = @import("tls_transport.zig");
const tls_conn = @import("tls_conn.zig");

pub const ChunkedDecoder = http_wire.ChunkedDecoder;
pub const SseDecoder = http_wire.SseDecoder;
pub const SseEvent = http_wire.SseEvent;
pub const OutboundRequest = http_wire.OutboundRequest;
pub const ParsedResponse = http_wire.ParsedResponse;
pub const encodeHttp1Request = http_wire.encodeHttp1Request;
pub const parseHttp1ResponseHead = http_wire.parseHttp1ResponseHead;

pub const pool_capacity_max = policy.pool_capacity_max;
pub const happy_eyeballs_delay_ms = policy.happy_eyeballs_delay_ms;
pub const IpAddr = policy.IpAddr;
pub const Endpoint = policy.Endpoint;
pub const SsrfPolicy = policy.SsrfPolicy;
pub const isSsrfBlocked = policy.isSsrfBlocked;
pub const isSsrfBlockedWithPolicy = policy.isSsrfBlockedWithPolicy;
pub const interleaveHappyEyeballs = policy.interleaveHappyEyeballs;
pub const interleaveHappyEyeballsWithPolicy = policy.interleaveHappyEyeballsWithPolicy;
pub const ClientTlsConfig = policy.ClientTlsConfig;
pub const CircuitState = policy.CircuitState;
pub const CircuitBreaker = policy.CircuitBreaker;
pub const ConnectionPool = policy.ConnectionPool;

pub const TrustMode = tls.ctx.TrustMode;
pub const TlsRequestOptions = tls_transport.TlsRequestOptions;
pub const requestTls13 = tls_transport.requestTls13;
pub const TlsClientContextConfig = tls_conn.TlsClientContextConfig;
pub const TlsClientContext = tls_conn.TlsClientContext;
pub const TlsConnectOptions = tls_conn.TlsConnectOptions;
pub const ExchangeOutcome = tls_conn.ExchangeOutcome;
pub const TlsClientConnection = tls_conn.TlsClientConnection;
/// HTTP framing permits reuse only after the entire exchange has succeeded.
/// This does not check the underlying transport's health.
pub const responseAllowsKeepAlive = tls_conn.responseAllowsKeepAlive;

const TransferBudget = budget_mod.TransferBudget;
const computeDeadlineFromTimeoutMs = budget_mod.computeDeadlineFromTimeoutMs;
const combineDeadlines = budget_mod.combineDeadlines;
const checkDeadline = budget_mod.checkDeadline;
const computeWaitBudgetMs = budget_mod.computeWaitBudgetMs;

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

    pub fn checkActive(self: Transport) !void {
        if (self.checkActiveFn) |check| try check(self.ctx);
    }
};

const fetch_mod = @import("fetch.zig");
pub const Url = fetch_mod.Url;
pub const FetchOptions = fetch_mod.FetchOptions;
pub const FetchRoots = fetch_mod.Roots;
const connection_mod = @import("connection.zig");
/// An authenticated byte stream to a URL's host, for protocols other than the
/// HTTP/1.1 of `fetch`.
pub const Connection = connection_mod.Connection;
pub const ConnectionOptions = connection_mod.Options;
pub const MinTlsVersion = connection_mod.MinTlsVersion;
/// One-call HTTP and HTTPS client for a URL; pure Zig in every profile.
pub const fetch = fetch_mod.fetch;

pub const content_coding = @import("content_coding");
const content_decoding = @import("content_decoding.zig");
pub const ContentDecoding = content_decoding.ContentDecoding;
pub const DecodedBody = content_decoding.DecodedBody;
pub const ContentDecodeError = content_decoding.DecodeError;

pub const Upload = @import("upload.zig").Upload;
pub const ResponseProbe = @import("upload.zig").ResponseProbe;
pub const CancelToken = core_io.CancelToken;

/// Reports whether an exchange failed or was canceled before or after the first
/// request byte was handed to the transport.
pub const AbortReach = enum(u8) {
    /// No request bytes were written to the transport (safe to retry).
    before_request_write,
    /// At least one request byte was handed to the transport.
    after_request_write,
};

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
    /// Optional caller-owned slot initialized to `.before_request_write` on exchange
    /// start and flipped to `.after_request_write` immediately before the first
    /// request byte is written to the transport.
    abort_reach: ?*AbortReach = null,
    /// Optional cap on the number of `transport.readFn` calls allowed across a single response head or body phase
    /// (`0` disables the call-count cap and relies on `max_body_bytes` plus time deadlines; set `> 0` to bound
    /// deterministic in-memory transports that have no wall-clock advancement).
    max_read_calls: u32 = 0,
    max_body_bytes: u64 = 48 * 1024,
    keep_alive: bool = false,
    /// Offers content codings to the server and decodes the response body.
    /// Off by default: the body arrives as sent. `readResponseHead` callers
    /// decode with `ResponseHead.writeDecodedBodyTo`.
    content_decoding: ?ContentDecoding = null,
};

pub const ClientResponse = struct {
    status: u16,
    parsed: ParsedResponse,
    body: []const u8,
    /// Present when a response_sink received the body. In that case body is empty.
    streamed_bytes: ?u64 = null,
    /// True when a streaming upload received an early final response before sending its full body.
    early_upload_response: bool = false,
    /// Set when content codings were removed from the body.
    decoded: ?DecodedBody = null,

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
    early_upload_response: bool = false,
    /// Codings that a complete exchange removes from the body. Set before a
    /// `ResponseSink` is asked for its writer.
    decodes: ?content_coding.Codings = null,

    pub fn getHeader(self: *const ResponseHead, name: []const u8) ?[]const u8 {
        return self.parsed.getHeader(name);
    }

    pub fn isBodyless(self: *const ResponseHead) bool {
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
        var blocks: BodyBlocks = try .init(self, transport, scratch, limit);
        while (try blocks.next()) |payload| {
            if (payload.len == 0) continue;
            try writer.writeAll(payload);
            try transport.checkActive();
        }
        return blocks.written;
    }

    /// `writeBodyTo` with content codings removed, for a request that was sent
    /// with `RequestOptions.content_decoding`. `limit` applies to the received
    /// and to the decoded body. `decoded` is null when the body was passed on
    /// as received.
    pub fn writeDecodedBodyTo(
        self: *ResponseHead,
        transport: Transport,
        writer: *std.Io.Writer,
        scratch: []u8,
        limit: u64,
        decoding: ContentDecoding,
    ) !WrittenBody {
        self.decodes = try content_decoding.codingsToRemove(self);
        return self.writeBodyDecoding(transport, writer, scratch, limit, limit, decoding);
    }

    fn writeBodyDecoding(
        self: *ResponseHead,
        transport: Transport,
        writer: *std.Io.Writer,
        scratch: []u8,
        wire_limit: u64,
        limit: u64,
        decoding: ?ContentDecoding,
    ) !WrittenBody {
        const codings = self.decodes orelse return .{ .written = try self.writeBodyTo(transport, writer, scratch, @min(wire_limit, limit)), .decoded = null };
        var decoded: DecodedBody = undefined;
        const written = try content_decoding.writeDecoded(try .init(self, transport, scratch, wire_limit), writer, limit, &codings, decoding.?, &decoded);
        return .{ .written = written, .decoded = decoded };
    }
};

pub const WrittenBody = struct {
    written: u64,
    /// Set when content codings were removed.
    decoded: ?DecodedBody,
};

/// Reads the payload of a response body block by block.
pub const BodyBlocks = struct {
    transport: Transport,
    raw: []u8,
    payload: []u8,
    limit: u64,
    length: ?u64,
    chunked: bool,
    initial: []const u8,
    max_read_calls: u32,
    decoder: ChunkedDecoder = .{},
    written: u64 = 0,
    reads: u32 = 0,
    done: bool = false,

    /// Takes over the body of `head`. See `ResponseHead.writeBodyTo` for the
    /// rules on buffers.
    fn init(head: *ResponseHead, transport: Transport, scratch: []u8, limit: u64) !BodyBlocks {
        if (head.body_started) return error.BodyAlreadyRead;
        head.body_started = true;
        try transport.checkActive();
        try head.checkInitialFraming();
        const chunked = head.parsed.chunked;
        const raw = if (chunked) scratch[0 .. scratch.len / 2] else scratch;
        var self: BodyBlocks = .{
            .transport = transport,
            .raw = raw,
            .payload = scratch[raw.len..],
            .limit = limit,
            .length = head.parsed.content_length,
            .chunked = chunked,
            .initial = &.{},
            .max_read_calls = head.max_read_calls,
        };
        if (head.isBodyless()) {
            self.done = true;
            return self;
        }
        if (self.length) |size| {
            if (size > limit) return error.PayloadTooLarge;
            if (size == 0) {
                self.done = true;
                return self;
            }
        }
        self.initial = head.initial_body;
        head.initial_body = &.{};
        if (raw.len == 0) return error.BufferTooSmall;
        return self;
    }

    /// Returns the next part of the body, which may be empty, or null after the
    /// last one. It is valid until the next call.
    pub fn next(self: *BodyBlocks) !?[]const u8 {
        if (self.done) return null;
        // One extra byte distinguishes a close-delimited body at its limit from overflow.
        const capacity: usize = @intCast(if (self.length) |size|
            @min(self.raw.len, size - self.written)
        else if (!self.chunked)
            @min(self.raw.len, (self.limit - self.written) +| 1)
        else
            self.raw.len);
        const input = if (self.initial.len != 0) blk: {
            const prefix = self.initial[0..@min(capacity, self.initial.len)];
            self.initial = self.initial[prefix.len..];
            break :blk prefix;
        } else blk: {
            if (self.max_read_calls > 0 and self.reads >= self.max_read_calls) return error.ReadTimeout;
            self.reads +|= 1;
            const n = try self.transport.readFn(self.transport.ctx, self.raw[0..capacity]);
            break :blk self.raw[0..n];
        };
        if (input.len == 0) {
            if (self.chunked or self.length != null) return error.Incomplete;
            self.done = true;
            return null;
        }
        const payload = if (self.chunked) blk: {
            const fed = try self.decoder.feed(input, self.payload);
            if (fed.done and (fed.consumed != input.len or self.initial.len != 0)) return error.UnexpectedResponseBytes;
            assert(fed.consumed == input.len);
            break :blk self.payload[0..fed.written];
        } else input;
        if (payload.len > self.limit - self.written) return error.PayloadTooLarge;
        self.written += payload.len;
        self.done = (self.chunked and self.decoder.isDone()) or self.length == self.written;
        return payload;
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
    if (opts.abort_reach) |reach| reach.* = .before_request_write;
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
    const offered = if (opts.content_decoding) |decoding| try content_decoding.offerCodings(decoding.gpa, opts.headers) else null;
    defer if (offered) |headers| opts.content_decoding.?.gpa.free(headers);
    const req = OutboundRequest{
        .method = opts.method,
        .path = opts.path,
        .host = opts.host,
        .headers = offered orelse opts.headers,
        .body = opts.body,
        .keep_alive = opts.keep_alive,
    };
    if (opts.upload) |upload| {
        if (opts.body.len != 0) return error.ConflictingRequestBody;
        const head = try http_wire.encodeHttp1RequestHead(req, upload.length, wire_scratch);
        try transport.checkActive();
        if (opts.abort_reach) |reach| reach.* = .after_request_write;
        try transport.writeAllFn(transport.ctx, head);
        std.crypto.secureZero(u8, wire_scratch[0..head.len]);
        var response: UploadResponse = .{ .receiver = receiver, .transport = transport, .opts = &opts };
        const probe: ResponseProbe = .{ .ctx = &response, .checkFn = UploadResponse.check };
        const upload_writer = if (transport.readAvailableFn != null) transport.writeUploadFn else null;
        var remaining = upload.length;
        while (remaining != 0) {
            try transport.checkActive();
            if (try response.readAvailable()) |early| {
                var early_resp = early;
                early_resp.early_upload_response = true;
                return early_resp;
            }
            const n: usize = @intCast(@min(remaining, wire_scratch.len));
            const block = wire_scratch[0..n];
            try upload.reader.readSliceAll(block);
            const sent = if (upload_writer) |writeUpload|
                writeUpload(transport.ctx, block, probe)
            else
                transport.writeAllFn(transport.ctx, block);
            sent catch |write_err| {
                if (response.early) |early| {
                    var early_resp = early;
                    early_resp.early_upload_response = true;
                    return early_resp;
                }
                if (write_err == error.Canceled or write_err == error.IncompleteUpload) return write_err;
                if (response.readAvailable() catch |read_err| {
                    if (read_err == error.Canceled) return read_err;
                    return write_err;
                }) |early| {
                    var early_resp = early;
                    early_resp.early_upload_response = true;
                    return early_resp;
                }
                return write_err;
            };
            remaining -= n;
        }
    } else {
        const wire = try encodeHttp1Request(req, wire_scratch);
        try transport.checkActive();
        if (opts.abort_reach) |reach| reach.* = .after_request_write;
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
    if (opts.abort_reach) |reach| reach.* = .before_request_write;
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
    if (opts.content_decoding != null) head.decodes = try content_decoding.codingsToRemove(&head);
    if (opts.response_sink) |sink| {
        const writer = try sink.selectWriter(sink.ctx, &head);
        defer std.crypto.secureZero(u8, wire_scratch);
        const body = try head.writeBodyDecoding(transport, writer, wire_scratch, opts.max_body_bytes, opts.max_body_bytes, opts.content_decoding);
        return .{ .status = head.status, .parsed = head.parsed, .body = "", .streamed_bytes = body.written, .early_upload_response = head.early_upload_response, .decoded = body.decoded };
    }
    const body_offset: usize = head.parsed.body_offset;
    var total = body_offset + head.initial_body.len;
    if (head.isBodyless()) {
        return .{ .status = head.status, .parsed = head.parsed, .body = resp_buf[body_offset..body_offset], .early_upload_response = head.early_upload_response };
    }
    if (head.decodes != null) {
        const gpa = opts.content_decoding.?.gpa;
        // The decoded body replaces these bytes and can be longer.
        const initial = try gpa.dupe(u8, head.initial_body);
        defer gpa.free(initial);
        head.initial_body = initial;
        const body_buf = resp_buf[body_offset..];
        var writer: std.Io.Writer = .fixed(body_buf);
        var scratch: [2 * 4096]u8 = undefined;
        const body = try head.writeBodyDecoding(transport, &writer, &scratch, opts.max_body_bytes, @min(body_buf.len, opts.max_body_bytes), opts.content_decoding);
        return .{ .status = head.status, .parsed = head.parsed, .body = writer.buffered(), .early_upload_response = head.early_upload_response, .decoded = body.decoded };
    }
    if (head.parsed.chunked) {
        const body_buf = resp_buf[body_offset..];
        var writer: std.Io.Writer = .fixed(body_buf);
        var scratch: [2 * 4096]u8 = undefined;
        _ = try head.writeBodyTo(transport, &writer, &scratch, @min(body_buf.len, opts.max_body_bytes));
        return .{ .status = head.status, .parsed = head.parsed, .body = writer.buffered(), .early_upload_response = head.early_upload_response };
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
            .early_upload_response = head.early_upload_response,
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
        .early_upload_response = head.early_upload_response,
    };
}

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

    pub fn writeAll(ctx_raw: *anyopaque, data: []const u8) anyerror!void {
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

    pub fn read(ctx_raw: *anyopaque, buf: []u8) anyerror!usize {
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
    if (opts.abort_reach) |reach| reach.* = .before_request_write;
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
    if (opts.abort_reach) |reach| reach.* = .before_request_write;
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

/// Connects to `127.0.0.1:port` over plaintext HTTP/1.1 for local loopback
/// integration tests, preserving the full bounded client pipeline (timeouts,
/// cooperative cancellation, streaming uploads, response sinks, and `secureZero`
/// credential wiping) without relaxing SSRF policy for non-loopback destinations.
pub fn requestHttp1Loopback(
    io: std.Io,
    port: u16,
    opts: RequestOptions,
    wire_scratch: []u8,
    resp_buf: []u8,
) !ClientResponse {
    if (opts.abort_reach) |reach| reach.* = .before_request_write;
    if (port == 0) return error.InvalidPort;
    var local_opts = opts;
    local_opts.enforce_ssrf = true;
    local_opts.ssrf_policy.allow_loopback = true;
    return requestHttp1(
        io,
        .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port },
        local_opts,
        wire_scratch,
        resp_buf,
    );
}

test {
    _ = windows_socket;
    _ = policy;
    _ = budget_mod;
    _ = tls_transport;
    _ = tls_conn;
    _ = fetch_mod;
    _ = @import("content_decoding_test.zig");
    _ = @import("tls_conn_test.zig");
    _ = @import("fetch_test.zig");
    _ = @import("http_test.zig");
    _ = @import("loopback_test.zig");
    _ = @import("tls_test.zig");
    _ = @import("streaming_test.zig");
    _ = @import("streaming_socket_test.zig");
}
