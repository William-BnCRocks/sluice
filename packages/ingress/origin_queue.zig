//! Cross-platform non-blocking origin scheduler with isolated per-origin lanes,
//! bounded connect/overall deadlines, HTTP/1.1 upstream keep-alive reuse, and
//! unbounded streaming response forwarding with downstream backpressure.
const std = @import("std");
const build_options = @import("build_options");
const core_io = @import("core_io");
const origin_h2c = @import("origin_h2c.zig");
const http = @import("http_server");
const wire = @import("http_wire");
const Admission = @import("request_metrics.zig").Admission;

pub const request_timeout_ns: i64 = 5 * std.time.ns_per_s;
pub const connect_timeout_ns: i64 = 1 * std.time.ns_per_s;
const idle_timeout_ns: i64 = 5 * std.time.ns_per_s;
pub const tunnel_idle_timeout_ns: i64 = 60 * std.time.ns_per_s;
pub const lanes_max: usize = 8;
pub const conns_per_lane: usize = 16;
const ordinary_reserve = 2;
const shared_conns = conns_per_lane - ordinary_reserve;
// Capacity includes active jobs. Request bytes have a separate bounded budget.
pub const queue_depth: usize = 512;
const origin_storage = @import("origin_storage.zig");
const ForwardPool = origin_storage.Pool(lanes_max);
const Slots = std.bit_set.ArrayBitSet(usize, queue_depth);
const Event = http.stream_pump.HttpRequestEvent;
const RequestView = http.stream_pump.RequestView;
const Destination = union(enum) {
    tcp: std.Io.net.IpAddress,
    // A publication fences individual jobs and grants, not lane capacity.
    admitted: [16]u8,

    fn matches(self: Destination, other: Destination) bool {
        return switch (self) {
            .tcp => |ip| other == .tcp and ip.eql(&other.tcp),
            .admitted => |key| other == .admitted and std.meta.eql(key, other.admitted),
        };
    }
};

pub const Result = union(enum) {
    canceled,
    failed: u16,
};

pub const ResponseHead = struct {
    status: u16,
    raw_head: []const u8,
    content_length: ?u64,
    chunked: bool,
    bodyless: bool,
};

pub const FormattedHead = struct {
    head: []const u8,
    chunked: bool,
    bodyless: bool,
    keep_alive: bool = false,
};

pub const Replacement = struct {
    route: http.proxy.ProxyRoute,
    request: RequestView,
};

pub const Job = struct {
    admission: Admission,
    ev: Event,
    generation: [34]u8,
    allow_origin: ?[]const u8,
    vary_origin: bool,
    method: wire.Method,
    downstream_http11: bool = true,
    downstream_keep_alive: bool = false,
    req_body_streaming: bool = false,
    req_body_chunked: bool = false,
    body_remaining: u64 = std.math.maxInt(u64),
    response_status: u16 = 0,
    sequence: u64,
    retry_safe: bool,
    retried: bool = false,
    loan_declined: bool = false,
    streaming: bool = false,
    clock: enum { legacy, queued, dispatched } = .legacy,
    deadline: i64,
    // Progress refreshes the inactivity timer only. The absolute admission
    // deadline also covers pending jobs, nonblocking connects and reuse.
    total_deadline: i64,
    timeouts: http.proxy.ProxyRoute.IoTimeouts,
    ws_upgrade: bool = false,
    upstream_h2c: bool = false,
    ws_key: [64]u8 = @splat(0),
    ws_key_len: u8 = 0,
    forwarded: []const u8,

    fn effectiveDeadline(self: *const Job) i64 {
        return @min(self.deadline, self.total_deadline);
    }

    fn dispatch(self: *Job, now: i64) void {
        // A denied loan or stale keep-alive retry must not restart this clock.
        if (self.clock == .queued) self.deadline = now +| self.timeouts.idle_ns;
        self.clock = .dispatched;
    }

    fn privateOnly(self: *const Job) bool {
        return self.ws_upgrade or self.loan_declined;
    }

    // Charge decoded bytes once when pulling from the pump, before either
    // upstream codec can frame them or report a successful end of stream.
    fn readUpload(self: *Job, handoff: anytype, dst: []u8) error{RequestTooLarge}!http.stream_pump.RequestBodyRead {
        const read = handoff.readRequestBody(self, dst);
        if (read == .bytes) {
            if (read.bytes > self.body_remaining) return error.RequestTooLarge;
            self.body_remaining -= read.bytes;
        }
        return read;
    }

    pub fn wsKey(self: *const Job) []const u8 {
        return self.ws_key[0..self.ws_key_len];
    }
};

const SendOutcome = union(enum) {
    bytes: usize,
    would_block,
    err,
};

const RecvOutcome = union(enum) {
    bytes: usize,
    eof,
    would_block,
    err,
};

pub const Frame = struct {
    start: usize = 0,
    pos: usize = 0,
    interim: u8 = 0,
    mode: enum { head, fixed, chunked, eof, tunnel } = .head,
    remaining: u64 = 0,
    content_length: ?u64 = null,
    bodyless: bool = false,
    decoder: wire.ChunkedDecoder = .{},
    reusable: bool = false,
    status: u16 = 0,

    fn parseHead(self: *Frame, bytes: []const u8, method: wire.Method, allow_101: bool, eof: bool) !bool {
        while (self.mode == .head) {
            const rem = bytes[self.start..];
            const head = wire.parseHttp1ResponseHead(rem[0..@min(rem.len, wire.header_bytes_max)]) catch |err| {
                if (err == error.Incomplete and !eof and rem.len < wire.header_bytes_max) return false;
                return error.InvalidResponse;
            };
            self.pos = self.start + head.body_offset;
            if (head.status == 101) {
                if (!allow_101) return error.InvalidResponse;
                self.status = 101;
                self.reusable = false;
                self.content_length = null;
                self.bodyless = false;
                self.mode = .tunnel;
                return true;
            }
            if (head.status < 200) {
                if (self.interim == 8) return error.InvalidResponse;
                self.interim += 1;
                self.start = self.pos;
                continue;
            }
            self.status = head.status;
            self.reusable = std.mem.startsWith(u8, bytes[self.start..], "HTTP/1.1 ");
            for (head.headers[0..head.header_count]) |h| {
                if (!std.ascii.eqlIgnoreCase(h.name, "connection")) continue;
                var tokens = std.mem.splitScalar(u8, h.value, ',');
                while (tokens.next()) |token| {
                    if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, token, " \t"), "close")) self.reusable = false;
                }
            }
            self.content_length = head.content_length;
            if (method == .HEAD or head.status == 204 or head.status == 304) {
                self.bodyless = true;
                self.mode = .fixed;
                self.remaining = 0;
            } else if (head.chunked) {
                self.bodyless = false;
                self.mode = .chunked;
            } else if (head.content_length) |length| {
                self.bodyless = false;
                self.mode = .fixed;
                self.remaining = length;
            } else {
                self.bodyless = false;
                self.mode = .eof;
                self.reusable = false;
            }
        }
        return true;
    }

    /// Validate a growing response buffer without consuming its wire bytes.
    pub fn bufferedComplete(self: *Frame, bytes: []const u8, method: wire.Method, capacity: usize, eof: bool) !bool {
        _ = try self.parseHead(bytes, method, true, eof);
        switch (self.mode) {
            .head => {},
            .fixed => {
                if (self.remaining > capacity - self.pos) return error.ResponseTooLarge;
                const available = bytes.len - self.pos;
                if (available > self.remaining) return error.InvalidResponse;
                if (available == self.remaining) return true;
            },
            .chunked => {
                var tmp: [4096]u8 = undefined;
                while (self.pos < bytes.len and !self.decoder.isDone()) {
                    const step = self.decoder.feed(bytes[self.pos..], &tmp) catch return error.InvalidResponse;
                    self.pos += step.consumed;
                    if (step.consumed == 0 and step.written == 0) break;
                }
                if (self.decoder.isDone()) {
                    if (self.pos != bytes.len) return error.InvalidResponse;
                    return true;
                }
            },
            .eof => return eof,
            .tunnel => {
                // The buffered relay accepts a bare 101 only after EOF and never tunnels.
                if (bytes.len != self.pos) return error.InvalidResponse;
                return eof;
            },
        }
        if (eof) return error.InvalidResponse;
        if (bytes.len == capacity) return error.ResponseTooLarge;
        return false;
    }
};

pub fn decodeChunkedBodyInPlace(raw: []u8) ![]u8 {
    var dec = wire.ChunkedDecoder{};
    var rpos: usize = 0;
    var wpos: usize = 0;
    var tmp: [4096]u8 = undefined;

    while (!dec.isDone()) {
        if (rpos >= raw.len) return error.MalformedChunked;
        const res = try dec.feed(raw[rpos..], &tmp);
        if (res.consumed == 0 and res.written == 0 and !dec.isDone()) return error.MalformedChunked;
        if (res.written > 0) {
            std.mem.copyForwards(u8, raw[wpos .. wpos + res.written], tmp[0..res.written]);
            wpos += res.written;
        }
        rpos += res.consumed;
    }
    if (rpos != raw.len) return error.MalformedChunked;
    return raw[0..wpos];
}

pub fn varyIncludesOriginOrStar(value: []const u8) bool {
    var tokens = std.mem.splitScalar(u8, value, ',');
    while (tokens.next()) |raw_tok| {
        const tok = std.mem.trim(u8, raw_tok, " \t");
        if (std.mem.eql(u8, tok, "*") or std.ascii.eqlIgnoreCase(tok, "Origin")) return true;
    }
    return false;
}

/// Formats a downstream HTTP/1.1 response head for streaming forwarding without buffering the body.
pub fn formatHttp1ResponseHead(
    raw_head: []const u8,
    method: wire.Method,
    downstream_http11: bool,
    allow_origin: ?[]const u8,
    vary_origin: bool,
    out: []u8,
) !FormattedHead {
    return formatProxyResponseHead(raw_head, method, downstream_http11, false, allow_origin, vary_origin, out);
}

pub fn formatProxyResponseHead(
    raw_head: []const u8,
    method: wire.Method,
    downstream_http11: bool,
    may_reuse: bool,
    allow_origin: ?[]const u8,
    vary_origin: bool,
    out: []u8,
) !FormattedHead {
    const head = try wire.parseHttp1ResponseHead(raw_head[0..@min(raw_head.len, wire.header_bytes_max)]);
    const bodyless = method == .HEAD or head.status < 200 or head.status == 204 or head.status == 304;
    const out_chunked = !bodyless and (head.chunked or head.content_length == null) and downstream_http11;
    const status_end = std.mem.indexOf(u8, raw_head, "\r\n") orelse return error.InvalidResponse;
    var w = std.Io.Writer.fixed(out);
    if (out_chunked and std.mem.startsWith(u8, raw_head[0..status_end], "HTTP/1.0 ")) {
        try w.writeAll("HTTP/1.1 ");
        try w.writeAll(raw_head["HTTP/1.0 ".len .. status_end + 2]);
    } else {
        try w.writeAll(raw_head[0 .. status_end + 2]);
    }
    var has_cors = false;
    var has_vary_origin = false;
    const head_bytes = raw_head[0..head.body_offset];
    for (head.headers[0..head.header_count]) |field| {
        if (http.proxy.isHopByHopHeader(field.name) or http.proxy.isNamedInAnyConnectionHeader(head_bytes, field.name)) continue;
        if (std.ascii.eqlIgnoreCase(field.name, "Content-Length")) continue;
        has_cors = has_cors or std.ascii.eqlIgnoreCase(field.name, "Access-Control-Allow-Origin");
        if (std.ascii.eqlIgnoreCase(field.name, "Vary") and varyIncludesOriginOrStar(field.value)) {
            has_vary_origin = true;
        }
        try w.print("{s}: {s}\r\n", .{ field.name, field.value });
    }
    if (!bodyless) {
        if (!head.chunked and head.content_length != null) {
            try w.print("Content-Length: {d}\r\n", .{head.content_length.?});
        } else if (out_chunked) {
            try w.writeAll("Transfer-Encoding: chunked\r\n");
        }
    } else if (head.status >= 200 and head.status != 204) {
        if (!http.proxy.isNamedInAnyConnectionHeader(head_bytes, "Content-Length")) {
            if (head.content_length) |len| try w.print("Content-Length: {d}\r\n", .{len});
        }
    }
    if (!has_cors) {
        if (allow_origin) |origin| try w.print("Access-Control-Allow-Origin: {s}\r\n", .{origin});
    }
    if (vary_origin and !has_vary_origin) {
        try w.writeAll("Vary: Origin\r\n");
    }
    // Re-chunking an EOF-delimited origin response does not qualify it for reuse.
    const keep_alive = may_reuse and downstream_http11 and
        std.mem.startsWith(u8, head_bytes, "HTTP/1.1 ") and
        head.status >= 200 and head.status < 400 and head.status != 204 and
        (head.content_length != null or out_chunked and head.chunked) and
        !(bodyless and http.proxy.isNamedInAnyConnectionHeader(head_bytes, "content-length"));
    try w.writeAll(if (keep_alive) "Connection: keep-alive\r\n\r\n" else "Connection: close\r\n\r\n");
    return .{
        .head = w.buffered(),
        .chunked = out_chunked,
        .bodyless = bodyless,
        .keep_alive = keep_alive,
    };
}

/// Relay a framed HTTP/1 response without the generated response header limits.
pub fn http1Response(raw: []u8, method: wire.Method, allow_origin: ?[]const u8, vary_origin: bool, out: []u8) ![]const u8 {
    const head = try wire.parseHttp1ResponseHead(raw[0..@min(raw.len, wire.header_bytes_max)]);
    const bodyless = method == .HEAD or head.status < 200 or head.status == 204 or head.status == 304;
    const payload = raw[head.body_offset..];
    const body = if (bodyless) "" else if (head.chunked) try decodeChunkedBodyInPlace(payload) else payload;
    const status_end = std.mem.indexOf(u8, raw, "\r\n") orelse return error.InvalidResponse;
    var w = std.Io.Writer.fixed(out);
    try w.writeAll(raw[0 .. status_end + 2]);
    var has_cors = false;
    var has_vary_origin = false;
    const head_bytes = raw[0..head.body_offset];
    for (head.headers[0..head.header_count]) |field| {
        if (http.proxy.isHopByHopHeader(field.name) or http.proxy.isNamedInAnyConnectionHeader(head_bytes, field.name)) continue;
        if (std.ascii.eqlIgnoreCase(field.name, "Content-Length")) continue;
        has_cors = has_cors or std.ascii.eqlIgnoreCase(field.name, "Access-Control-Allow-Origin");
        if (std.ascii.eqlIgnoreCase(field.name, "Vary") and varyIncludesOriginOrStar(field.value)) {
            has_vary_origin = true;
        }
        try w.print("{s}: {s}\r\n", .{ field.name, field.value });
    }
    if (!bodyless) {
        try w.print("Content-Length: {d}\r\n", .{body.len});
    } else if (head.status >= 200 and head.status != 204) {
        if (!http.proxy.isNamedInAnyConnectionHeader(head_bytes, "Content-Length")) {
            if (head.content_length) |len| try w.print("Content-Length: {d}\r\n", .{len});
        }
    }
    if (!has_cors) {
        if (allow_origin) |origin| try w.print("Access-Control-Allow-Origin: {s}\r\n", .{origin});
    }
    if (vary_origin and !has_vary_origin) {
        try w.writeAll("Vary: Origin\r\n");
    }
    try w.writeAll("Connection: close\r\n\r\n");
    try w.writeAll(body);
    return w.buffered();
}

const UpstreamConn = struct {
    generation: [34]u8 = undefined,
    fd: ?core_io.poller.SocketHandle = null,
    // The exchange owns the grant even while the data socket is idle.
    dial: ?core_io.admission.Dial = null,
    phase: enum { connecting, writing, writing_body, reading, tunneling, h2c } = .connecting,
    phase_since: i64 = 0,
    last_use: i64 = 0,
    active: ?usize = null,
    reused: bool = false,
    read_quiet: bool = false,
    stream_started: bool = false,
    req_eof: bool = false,
    req_aborted_early: bool = false,
    client_eof: bool = false,
    eof_seen: bool = false,
    written: usize = 0,
    raw_off: usize = 0,
    raw_len: usize = 0,
    dec_off: usize = 0,
    dec_len: usize = 0,
    response: [wire.header_bytes_max]u8 = undefined,
    decoded: [8192]u8 = undefined,
    frame: Frame = .{},
    is_h2c: bool = false,
    h2c_submitted: bool = false,
    // One stable client per live h2c connection, never per request.
    h2c: ?*origin_h2c.H2cClient = null,

    fn close(self: *UpstreamConn) void {
        if (self.h2c) |client| {
            client.deinit();
            std.heap.page_allocator.destroy(client);
            self.h2c = null;
        }
        self.is_h2c = false;
        self.h2c_submitted = false;
        if (self.fd) |sock| core_io.nb_connect.closeNonBlockingSocket(sock);
        self.fd = null;
        if (self.dial) |*dial| dial.deinit();
        self.dial = null;
    }

    fn revoked(self: *UpstreamConn) bool {
        // Before grant, readability signals a response for poll() to consume.
        return self.fd != null and self.dial != null and self.dial.?.revoked();
    }

    fn dataInterest(self: *const UpstreamConn, job: *const Job, handoff: anytype) ?http.stream_pump.WakeInterest {
        var wake = http.stream_pump.WakeInterest{ .fd = self.fd orelse return null };
        switch (self.phase) {
            .connecting, .writing => wake.write = true,
            .writing_body => {
                // An early final response can interrupt a blocked upload.
                wake.read = !self.req_eof;
                wake.write = self.dec_off < self.dec_len;
            },
            .reading => {
                wake.read = !self.eof_seen and (!self.stream_started or
                    (self.raw_off == self.raw_len and self.dec_off == self.dec_len and handoff.canPush(job)));
            },
            .tunneling => {
                wake.read = !self.eof_seen and !self.client_eof and self.raw_off == self.raw_len and handoff.canWriteTunnel(job);
                wake.write = self.dec_off < self.dec_len;
            },
            .h2c => {
                const client = self.h2c orelse return null;
                wake.read = !self.eof_seen and client.rxSpace() > 0;
                wake.write = client.txPending().len > 0;
            },
        }
        if (!wake.read and !wake.write) return null;
        return wake;
    }

    // Only skip a read when no buffered work can make progress on this tick.
    // An upload, tunnel or h2c exchange may need to make progress in both directions.
    fn waitsOnlyForRead(self: *const UpstreamConn) bool {
        if (self.phase != .reading or self.eof_seen) return false;
        if (!self.stream_started) return self.raw_len == 0;
        if (self.raw_off != self.raw_len or self.dec_off != self.dec_len) return false;
        return switch (self.frame.mode) {
            .fixed => self.frame.remaining != 0,
            .chunked => !self.frame.decoder.isDone(),
            .eof => true,
            .head, .tunnel => false,
        };
    }

    test "quiet reads never defer buffered output, completion or EOF" {
        var conn = UpstreamConn{ .phase = .reading, .stream_started = true };
        conn.frame.mode = .fixed;
        conn.frame.remaining = 1;
        try std.testing.expect(conn.waitsOnlyForRead());
        conn.raw_len = 1;
        try std.testing.expect(!conn.waitsOnlyForRead());
        conn.raw_off = 1;
        conn.frame.remaining = 0;
        try std.testing.expect(!conn.waitsOnlyForRead());
        conn.frame.mode = .chunked;
        conn.dec_len = 1;
        try std.testing.expect(!conn.waitsOnlyForRead());
        conn.dec_off = 1;
        try std.testing.expect(conn.waitsOnlyForRead());
        conn.frame.mode = .eof;
        conn.eof_seen = true;
        try std.testing.expect(!conn.waitsOnlyForRead());
    }

    test "origin readiness respects upload starvation and downstream backpressure" {
        const Sink = struct {
            ready: bool = false,

            fn canPush(self: @This(), _: *const Job) bool {
                return self.ready;
            }

            fn canWriteTunnel(self: @This(), _: *const Job) bool {
                return self.ready;
            }
        };
        const job: Job = undefined;
        var sink = Sink{};
        var conn = UpstreamConn{ .fd = core_io.poller.invalid_socket, .phase = .writing_body };
        const waiting = conn.dataInterest(&job, sink).?;
        try std.testing.expect(waiting.read and !waiting.write);
        conn.dec_len = 1;
        const uploading = conn.dataInterest(&job, sink).?;
        try std.testing.expect(uploading.read and uploading.write);
        conn.phase = .reading;
        conn.stream_started = true;
        conn.dec_len = 0;
        try std.testing.expect(conn.dataInterest(&job, sink) == null);
        sink.ready = true;
        try std.testing.expect(conn.dataInterest(&job, sink).?.read);
        conn.raw_len = 1;
        try std.testing.expect(conn.dataInterest(&job, sink) == null);
        conn.phase = .tunneling;
        conn.dec_len = 1;
        const tunnel = conn.dataInterest(&job, sink).?;
        try std.testing.expect(!tunnel.read and tunnel.write);
    }

    fn resetTransfer(self: *UpstreamConn, index: usize, now: i64) void {
        self.active = index;
        self.read_quiet = false;
        self.stream_started = false;
        self.req_eof = false;
        self.req_aborted_early = false;
        self.client_eof = false;
        self.eof_seen = false;
        self.written = 0;
        self.raw_off = 0;
        self.raw_len = 0;
        self.dec_off = 0;
        self.dec_len = 0;
        self.frame = .{};
        self.h2c_submitted = false;
        self.phase_since = now;
    }

    fn start(self: *UpstreamConn, driver: SocketDriver, lane: *Lane, index: usize, now: i64) !void {
        const job = &lane.pending[index].?;
        const upstream_h2c = job.upstream_h2c;
        self.resetTransfer(index, now);
        if (self.revoked()) self.close();
        if (self.fd != null and self.is_h2c != upstream_h2c) self.close();
        if (self.fd != null and self.is_h2c and (self.h2c == null or !self.h2c.?.canReuse())) self.close();
        // An idle socket with pending bytes or EOF is never lent to a request.
        if (self.fd) |sock| if (core_io.nb_connect.isSocketReadableOrClosed(sock)) self.close();
        self.reused = self.fd != null;
        self.is_h2c = upstream_h2c;
        if (self.reused) {
            self.phase = if (upstream_h2c) .h2c else .writing;
            return;
        }
        if (lane.destination == .admitted) {
            const dir = driver.admission_dir orelse return error.InvalidUpstream;
            const deadline = @min(now +| job.timeouts.connect_ns, job.effectiveDeadline());
            if (deadline <= now) return error.Timeout;
            driver.attempt.* = try std.math.add(u64, driver.attempt.*, 1);
            self.phase = .connecting;
            self.dial = try core_io.admission.Dial.init(dir, lane.destination.admitted, driver.attempt.*, @intCast(deadline));
            return;
        }
        switch (core_io.nb_connect.startConnectNonBlocking(lane.destination.tcp)) {
            .connected => |sock| {
                self.fd = sock;
                self.phase = if (upstream_h2c) .h2c else .writing;
            },
            .in_progress => |sock| {
                self.fd = sock;
                self.phase = .connecting;
            },
            .err => return error.ConnectFailed,
        }
    }

    /// Polls the origin socket during `.writing_body` to relay interim `100 Continue`
    /// responses or switch immediately to `.reading` if the origin sends an early final
    /// response (such as `413 Payload Too Large`) before the upload completes.
    fn pollEarlyUpstreamResponse(
        self: *UpstreamConn,
        lane: *Lane,
        job: *Job,
        now: i64,
        io_timeout_ns: i64,
        driver: anytype,
        handoff: anytype,
    ) !bool {
        if (self.raw_len < self.response.len and !self.eof_seen) {
            switch (driver.recv(lane, self, self.response[self.raw_len..])) {
                .bytes => |n| {
                    if (n > 0) {
                        self.raw_len += n;
                        job.deadline = now + io_timeout_ns;
                    }
                },
                .eof => {
                    self.eof_seen = true;
                },
                .would_block => {},
                .err => return error.ReadFailed,
            }
        }
        while (self.raw_len > 0) {
            const head = wire.parseHttp1ResponseHead(self.response[0..@min(self.raw_len, wire.header_bytes_max)]) catch |err| {
                if (err == error.Incomplete and !self.eof_seen and self.raw_len < wire.header_bytes_max) return false;
                return error.InvalidResponse;
            };
            if (head.status < 200) {
                if (head.status == 101 or self.frame.interim == 8) return error.InvalidResponse;
                self.frame.interim += 1;
                const HandoffT = if (@typeInfo(@TypeOf(handoff)) == .pointer) std.meta.Child(@TypeOf(handoff)) else @TypeOf(handoff);
                if (head.status == 100 and @hasDecl(HandoffT, "sendContinue")) {
                    handoff.sendContinue(job);
                }
                const rem = self.raw_len - head.body_offset;
                if (rem > 0) std.mem.copyForwards(u8, self.response[0..rem], self.response[head.body_offset..self.raw_len]);
                self.raw_len = rem;
                continue;
            }
            // Early final response: stop pulling downstream upload body and do not reuse this upstream socket.
            const HandoffT = if (@typeInfo(@TypeOf(handoff)) == .pointer) std.meta.Child(@TypeOf(handoff)) else @TypeOf(handoff);
            if (@hasDecl(HandoffT, "abortRequestBody")) {
                handoff.abortRequestBody(job);
            }
            self.dec_off = 0;
            self.dec_len = 0;
            self.req_aborted_early = true;
            self.phase = .reading;
            return true;
        }
        if (self.eof_seen) return error.UpstreamClosed;
        return false;
    }

    fn advanceStreaming(
        self: *UpstreamConn,
        lane: *Lane,
        job: *Job,
        now: i64,
        driver: anytype,
        handoff: anytype,
    ) !bool {
        const io_timeout_ns = job.timeouts.idle_ns;
        if (self.phase == .connecting or self.phase == .writing) {
            const connecting = self.phase == .connecting;
            if (connecting and now - self.phase_since >= job.timeouts.connect_ns) return error.Deadline;
            const written = self.written;
            const ready = try driver.prepareRead(lane, self, job);
            if (job.timeouts.explicit_idle and (self.written > written or (connecting and self.phase != .connecting))) {
                job.deadline = now + io_timeout_ns;
            }
            if (!ready) return false;
            if (job.upstream_h2c) {
                self.phase = .h2c;
            } else if (job.req_body_streaming) {
                self.phase = .writing_body;
                self.dec_off = 0;
                self.dec_len = 0;
                self.req_eof = false;
                job.deadline = now + io_timeout_ns;
            } else {
                self.phase = .reading;
            }
        }

        if (self.phase == .h2c) {
            return self.advanceH2c(lane, job, now, io_timeout_ns, driver, handoff);
        }

        if (self.phase == .writing_body) {
            for (0..8) |_| {
                if (self.dec_off < self.dec_len) {
                    if (!self.req_eof) {
                        if (try self.pollEarlyUpstreamResponse(lane, job, now, io_timeout_ns, driver, handoff)) break;
                    }
                    switch (driver.send(lane, self, self.decoded[self.dec_off..self.dec_len])) {
                        .bytes => |n| {
                            if (n > 0) job.deadline = now + io_timeout_ns;
                            self.dec_off += n;
                            if (self.dec_off < self.dec_len) {
                                if (try self.pollEarlyUpstreamResponse(lane, job, now, io_timeout_ns, driver, handoff)) break;
                                return false;
                            }
                            self.dec_off = 0;
                            self.dec_len = 0;
                        },
                        .would_block => {
                            if (try self.pollEarlyUpstreamResponse(lane, job, now, io_timeout_ns, driver, handoff)) break;
                            return false;
                        },
                        .err => {
                            if (try self.pollEarlyUpstreamResponse(lane, job, now, io_timeout_ns, driver, handoff)) break;
                            if (self.raw_len > 0) {
                                const HandoffT = if (@typeInfo(@TypeOf(handoff)) == .pointer) std.meta.Child(@TypeOf(handoff)) else @TypeOf(handoff);
                                if (@hasDecl(HandoffT, "abortRequestBody")) {
                                    handoff.abortRequestBody(job);
                                }
                                self.dec_off = 0;
                                self.dec_len = 0;
                                self.req_aborted_early = true;
                                self.phase = .reading;
                                break;
                            }
                            return error.WriteFailed;
                        },
                    }
                }
                if (self.req_eof) {
                    self.phase = .reading;
                    break;
                }
                if (job.req_body_chunked) {
                    const payload_start: usize = 20;
                    const payload_end: usize = self.decoded.len - 2;
                    switch (try job.readUpload(handoff, self.decoded[payload_start..payload_end])) {
                        .bytes => |n| {
                            if (n == 0) return false;
                            var hdr_buf: [20]u8 = undefined;
                            const hdr = std.fmt.bufPrint(&hdr_buf, "{x}\r\n", .{n}) catch return error.RequestBodyFailed;
                            const frame_start = payload_start - hdr.len;
                            @memcpy(self.decoded[frame_start..payload_start], hdr);
                            self.decoded[payload_start + n] = '\r';
                            self.decoded[payload_start + n + 1] = '\n';
                            self.dec_off = frame_start;
                            self.dec_len = payload_start + n + 2;
                            job.deadline = now + io_timeout_ns;
                        },
                        .eof => {
                            @memcpy(self.decoded[0..5], "0\r\n\r\n");
                            self.dec_off = 0;
                            self.dec_len = 5;
                            self.req_eof = true;
                            job.deadline = now + io_timeout_ns;
                        },
                        .would_block => {
                            if (try self.pollEarlyUpstreamResponse(lane, job, now, io_timeout_ns, driver, handoff)) break;
                            return false;
                        },
                        .err => return error.RequestBodyFailed,
                    }
                } else {
                    switch (try job.readUpload(handoff, &self.decoded)) {
                        .bytes => |n| {
                            if (n == 0) return false;
                            self.dec_off = 0;
                            self.dec_len = n;
                            job.deadline = now + io_timeout_ns;
                        },
                        .eof => {
                            self.req_eof = true;
                            self.phase = .reading;
                            break;
                        },
                        .would_block => {
                            if (try self.pollEarlyUpstreamResponse(lane, job, now, io_timeout_ns, driver, handoff)) break;
                            return false;
                        },
                        .err => return error.RequestBodyFailed,
                    }
                }
            }
            if (self.phase == .writing_body) return false;
        }

        if (self.phase == .tunneling) {
            return self.advanceTunnel(lane, job, now, tunnel_idle_timeout_ns, driver, handoff);
        }

        if (self.frame.mode == .head) {
            var parsed = if (self.raw_len > 0)
                try self.frame.parseHead(self.response[0..self.raw_len], job.method, job.ws_upgrade, self.eof_seen)
            else
                false;
            if (!parsed) {
                var got_would_block = false;
                if (self.raw_len < self.response.len and !self.eof_seen) {
                    switch (driver.recv(lane, self, self.response[self.raw_len..])) {
                        .bytes => |n| {
                            self.raw_len += n;
                            if (n > 0 and job.timeouts.explicit_idle) job.deadline = now + io_timeout_ns;
                        },
                        .eof => {
                            if (self.raw_len == 0) return error.UpstreamClosed;
                            self.eof_seen = true;
                        },
                        .would_block => got_would_block = true,
                        .err => return error.ReadFailed,
                    }
                }
                if (self.raw_len == 0 and got_would_block) return false;
                parsed = try self.frame.parseHead(self.response[0..self.raw_len], job.method, job.ws_upgrade, self.eof_seen);
            }
            if (!parsed) {
                if (self.frame.start > 0) {
                    const rem = self.raw_len - self.frame.start;
                    if (rem > 0) std.mem.copyForwards(u8, self.response[0..rem], self.response[self.frame.start..self.raw_len]);
                    self.raw_len = rem;
                    self.frame.start = 0;
                    self.frame.pos = 0;
                }
                return false;
            }

            if (self.frame.mode == .tunnel) {
                const raw_head = self.response[self.frame.start..self.frame.pos];
                if (!http.proxy.validateWebSocketUpgradeResponse(raw_head, job.wsKey())) {
                    return error.InvalidResponse;
                }
                const HandoffT = if (@typeInfo(@TypeOf(handoff)) == .pointer) std.meta.Child(@TypeOf(handoff)) else @TypeOf(handoff);
                if (!@hasDecl(HandoffT, "beginTunnel")) return error.InvalidResponse;
                try handoff.beginTunnel(job, raw_head);
                job.response_status = 101;
                // A successful upgrade ends the HTTP request budget.
                job.total_deadline = std.math.maxInt(i64);
                self.stream_started = true;
                self.phase = .tunneling;
                if (self.frame.pos < self.raw_len) {
                    self.raw_off = self.frame.pos;
                } else {
                    self.raw_off = 0;
                    self.raw_len = 0;
                }
                self.dec_off = 0;
                self.dec_len = 0;
                self.client_eof = false;
                job.deadline = now + tunnel_idle_timeout_ns;
                return self.advanceTunnel(lane, job, now, tunnel_idle_timeout_ns, driver, handoff);
            }

            if (self.frame.bodyless and self.raw_len > self.frame.pos) {
                return error.InvalidResponse;
            }
            job.response_status = self.frame.status;
            try handoff.beginStream(job, .{
                .status = self.frame.status,
                .raw_head = self.response[self.frame.start..self.frame.pos],
                .content_length = self.frame.content_length,
                .chunked = self.frame.mode == .chunked,
                .bodyless = self.frame.bodyless,
            });
            self.stream_started = true;
            job.deadline = now + io_timeout_ns;
            self.raw_off = self.frame.pos;
            if (self.frame.bodyless) return true;
        }

        // Bounded per-tick streaming loop: drains staged decoded/raw bytes and reads
        // additional upstream chunks while downstream has headroom.
        for (0..8) |_| {
            if (self.dec_off < self.dec_len) {
                const pushed = try handoff.pushBody(job, self.decoded[self.dec_off..self.dec_len]);
                if (pushed > 0) job.deadline = now + io_timeout_ns;
                self.dec_off += pushed;
                if (self.dec_off < self.dec_len) return false;
                self.dec_off = 0;
                self.dec_len = 0;
            }

            switch (self.frame.mode) {
                .head, .tunnel => unreachable,
                .fixed => {
                    const avail = self.raw_len - self.raw_off;
                    if (avail > self.frame.remaining) return error.InvalidResponse;
                    if (avail > 0) {
                        const pushed = try handoff.pushBody(job, self.response[self.raw_off..self.raw_len]);
                        if (pushed > 0) job.deadline = now + io_timeout_ns;
                        self.raw_off += pushed;
                        self.frame.remaining -= pushed;
                        if (self.raw_off < self.raw_len) return false;
                        self.raw_off = 0;
                        self.raw_len = 0;
                    }
                    if (self.frame.remaining == 0) return true;
                },
                .chunked => {
                    while (self.raw_off < self.raw_len and !self.frame.decoder.isDone() and self.dec_len == 0) {
                        const step = self.frame.decoder.feed(self.response[self.raw_off..self.raw_len], &self.decoded) catch return error.InvalidResponse;
                        self.raw_off += step.consumed;
                        if (step.written > 0) {
                            self.dec_off = 0;
                            self.dec_len = step.written;
                            break;
                        }
                        if (step.consumed == 0) break;
                    }
                    if (self.dec_len > 0) continue;
                    if (self.frame.decoder.isDone()) {
                        if (self.raw_off != self.raw_len) return error.InvalidResponse;
                        return true;
                    }
                },
                .eof => {
                    if (self.raw_off < self.raw_len) {
                        const pushed = try handoff.pushBody(job, self.response[self.raw_off..self.raw_len]);
                        if (pushed > 0) job.deadline = now + io_timeout_ns;
                        self.raw_off += pushed;
                        if (self.raw_off < self.raw_len) return false;
                        self.raw_off = 0;
                        self.raw_len = 0;
                    }
                    if (self.eof_seen) return true;
                },
            }

            if (self.eof_seen) {
                if (self.frame.mode == .fixed and self.frame.remaining == 0) return true;
                if (self.frame.mode == .eof) return true;
                return error.IncompleteResponse;
            }
            if (!handoff.canPush(job)) return false;

            const rem = self.raw_len - self.raw_off;
            if (rem > 0 and self.raw_off > 0) {
                std.mem.copyForwards(u8, self.response[0..rem], self.response[self.raw_off..self.raw_len]);
            }
            self.raw_off = 0;
            self.raw_len = rem;
            if (self.raw_len >= self.response.len) return error.InvalidResponse;

            switch (driver.recv(lane, self, self.response[self.raw_len..])) {
                .bytes => |n| {
                    if (n > 0) job.deadline = now + io_timeout_ns;
                    self.raw_len += n;
                },
                .eof => self.eof_seen = true,
                .would_block => return false,
                .err => return error.ReadFailed,
            }
        }
        return false;
    }

    fn advanceH2c(
        self: *UpstreamConn,
        lane: *Lane,
        job: *Job,
        now: i64,
        io_timeout_ns: i64,
        driver: anytype,
        handoff: anytype,
    ) !bool {
        const client = self.h2c orelse blk: {
            const fresh = try std.heap.page_allocator.create(origin_h2c.H2cClient);
            fresh.* = .{};
            self.h2c = fresh;
            break :blk fresh;
        };
        if (!self.h2c_submitted) {
            if (!self.reused or !client.canReuse()) {
                try client.initSession();
            }
            try client.submitRequest(job.forwarded, job.req_body_streaming, job.req_body_chunked);
            self.h2c_submitted = true;
            job.deadline = now + io_timeout_ns;
        }

        for (0..8) |_| {
            var progressed = false;

            if (job.req_body_streaming and !client.req_eof and client.reqAvailableSpace() > 0) {
                var tmp: [4096]u8 = undefined;
                const want = @min(tmp.len, client.reqAvailableSpace());
                switch (try job.readUpload(handoff, tmp[0..want])) {
                    .bytes => |n| {
                        if (n > 0) {
                            try client.supplyReqBody(tmp[0..n], false);
                            job.deadline = now + io_timeout_ns;
                            progressed = true;
                        }
                    },
                    .eof => {
                        try client.supplyReqBody("", true);
                        job.deadline = now + io_timeout_ns;
                        progressed = true;
                    },
                    .would_block => {},
                    .err => return error.RequestBodyFailed,
                }
            }

            try client.drainTx();
            while (client.txPending().len > 0) {
                switch (driver.send(lane, self, client.txPending())) {
                    .bytes => |n| {
                        if (n == 0) break;
                        client.advanceTx(n);
                        job.deadline = now + io_timeout_ns;
                        progressed = true;
                        try client.drainTx();
                    },
                    .would_block => break,
                    .err => return error.WriteFailed,
                }
            }

            if (!self.eof_seen and client.rxSpace() > 0) {
                var rx_tmp: [4096]u8 = undefined;
                const rx_want = @min(rx_tmp.len, client.rxSpace());
                switch (driver.recv(lane, self, rx_tmp[0..rx_want])) {
                    .bytes => |n| {
                        if (n > 0) {
                            try client.feedRx(rx_tmp[0..n]);
                            job.deadline = now + io_timeout_ns;
                            progressed = true;
                        }
                    },
                    .eof => {
                        self.eof_seen = true;
                        client.session_closed = true;
                        progressed = true;
                    },
                    .would_block => {},
                    .err => return error.ReadFailed,
                }
            }

            if (client.resp_head_err) return error.InvalidResponse;
            if (client.takeContinuePending()) {
                const HandoffT = if (@typeInfo(@TypeOf(handoff)) == .pointer) std.meta.Child(@TypeOf(handoff)) else @TypeOf(handoff);
                if (@hasDecl(HandoffT, "sendContinue")) handoff.sendContinue(job);
                progressed = true;
            }
            if (client.stream_closed and (client.stream_rst_code != 0 or !client.resp_end_stream)) return error.ReadFailed;

            if (client.resp_headers_done and !self.stream_started) {
                const h = client.responseHead(job.method);
                job.response_status = h.status;
                try handoff.beginStream(job, .{
                    .status = h.status,
                    .raw_head = h.raw_head,
                    .content_length = h.content_length,
                    .chunked = h.chunked,
                    .bodyless = h.bodyless,
                });
                self.stream_started = true;
                progressed = true;
            }

            while (self.stream_started and client.rxPending().len > 0 and handoff.canPush(job)) {
                const pushed = try handoff.pushBody(job, client.rxPending());
                if (pushed == 0) break;
                client.consumeRespBody(pushed);
                job.deadline = now + io_timeout_ns;
                progressed = true;
            }

            try client.drainTx();
            while (client.txPending().len > 0) {
                switch (driver.send(lane, self, client.txPending())) {
                    .bytes => |n| {
                        if (n == 0) break;
                        client.advanceTx(n);
                        job.deadline = now + io_timeout_ns;
                        progressed = true;
                        try client.drainTx();
                    },
                    .would_block => break,
                    .err => return error.WriteFailed,
                }
            }

            if (self.stream_started and client.resp_end_stream and client.rxPending().len == 0) {
                if (job.req_body_streaming and !client.req_eof) {
                    const HandoffT = if (@typeInfo(@TypeOf(handoff)) == .pointer) std.meta.Child(@TypeOf(handoff)) else @TypeOf(handoff);
                    if (@hasDecl(HandoffT, "abortRequestBody")) handoff.abortRequestBody(job);
                    self.req_aborted_early = true;
                    client.cancelStream();
                    while (client.txPending().len > 0) {
                        switch (driver.send(lane, self, client.txPending())) {
                            .bytes => |n| {
                                if (n == 0) break;
                                client.advanceTx(n);
                                client.drainTx() catch break;
                            },
                            .would_block, .err => break,
                        }
                    }
                }
                return true;
            }
            if (self.eof_seen and !client.resp_end_stream) return error.ReadFailed;
            if (!progressed) break;
        }
        return false;
    }

    fn advanceTunnel(
        self: *UpstreamConn,
        lane: *Lane,
        job: *Job,
        now: i64,
        idle_ns: i64,
        driver: anytype,
        handoff: anytype,
    ) !bool {
        const HandoffT = if (@typeInfo(@TypeOf(handoff)) == .pointer) std.meta.Child(@TypeOf(handoff)) else @TypeOf(handoff);
        if (!@hasDecl(HandoffT, "readTunnelBytes") or !@hasDecl(HandoffT, "writeTunnelBytes") or !@hasDecl(HandoffT, "canWriteTunnel")) {
            return error.InvalidResponse;
        }

        for (0..8) |_| {
            var progressed = false;

            if (self.raw_off < self.raw_len) {
                const pushed = try handoff.writeTunnelBytes(job, self.response[self.raw_off..self.raw_len]);
                if (pushed > 0) {
                    self.raw_off += pushed;
                    job.deadline = now + idle_ns;
                    progressed = true;
                }
                if (self.raw_off == self.raw_len) {
                    self.raw_off = 0;
                    self.raw_len = 0;
                }
            }
            if (self.raw_off == self.raw_len and !self.eof_seen and !self.client_eof and handoff.canWriteTunnel(job)) {
                self.raw_off = 0;
                self.raw_len = 0;
                switch (driver.recv(lane, self, &self.response)) {
                    .bytes => |n| {
                        if (n > 0) {
                            self.raw_len = n;
                            job.deadline = now + idle_ns;
                            progressed = true;
                        }
                    },
                    .eof => {
                        self.eof_seen = true;
                        progressed = true;
                    },
                    .would_block => {},
                    .err => return error.ReadFailed,
                }
            }

            if (self.dec_off < self.dec_len) {
                switch (driver.send(lane, self, self.decoded[self.dec_off..self.dec_len])) {
                    .bytes => |n| {
                        if (n > 0) {
                            self.dec_off += n;
                            job.deadline = now + idle_ns;
                            progressed = true;
                            if (self.dec_off == self.dec_len) {
                                self.dec_off = 0;
                                self.dec_len = 0;
                            }
                        }
                    },
                    .would_block => {},
                    .err => return error.WriteFailed,
                }
            }
            if (self.dec_off == self.dec_len and !self.client_eof and !self.eof_seen) {
                switch (handoff.readTunnelBytes(job, &self.decoded)) {
                    .bytes => |n| {
                        if (n > 0) {
                            self.dec_len = n;
                            job.deadline = now + idle_ns;
                            progressed = true;
                        }
                    },
                    .eof => {
                        self.client_eof = true;
                        progressed = true;
                    },
                    .would_block => {},
                    .err => return error.ReadFailed,
                }
            }

            if ((self.eof_seen or self.client_eof) and self.raw_off == self.raw_len and self.dec_off == self.dec_len) return true;
            if (!progressed) break;
        }
        return false;
    }
};

const extra_max = 16;
const pump_extra_max = 32;
const borrow_after_ns = 12 * std.time.ns_per_ms;
const hold_ns = 250 * std.time.ns_per_ms;

const Lane = struct {
    // One-based links keep the empty lane zero-initialized.
    const none: u16 = 0;
    const Links = struct { prev: u16 = none, next: u16 = none };
    const Fifo = struct { first: u16 = none, last: u16 = none };

    // Slot numbers are stable until clearJob. Active and free slots have
    // detached links, so cancellation never has to search the FIFO.
    links: [queue_depth]Links = @splat(.{}),
    ordinary: Fifo = .{},
    streams: Fifo = .{},
    stream_count: u16 = 0,

    borrowed: [extra_max]*UpstreamConn = undefined,
    extra: usize = 0,
    pressure_since: ?i64 = null,
    keep_until: i64 = 0,

    assigned: bool = false,
    destination: Destination = undefined,
    last_use: i64 = 0,
    conns: [conns_per_lane]UpstreamConn = @splat(.{}),
    pending: [queue_depth]?Job = @splat(null),
    occupied: Slots = .empty,
    waiting: Slots = .empty,
    pool: *ForwardPool = undefined,

    fn at(self: anytype, i: usize) @TypeOf(&self.conns[0]) {
        if (i < conns_per_lane) return &self.conns[i];
        return self.borrowed[i - conns_per_lane];
    }

    fn releaseExtra(self: *Lane, i: usize) void {
        const conn = self.borrowed[i];
        std.debug.assert(conn.active == null);
        conn.close();
        std.crypto.secureZero(u8, std.mem.asBytes(conn));
        std.heap.page_allocator.destroy(conn);
        self.extra -= 1;
        self.borrowed[i] = self.borrowed[self.extra];
        self.borrowed[self.extra] = undefined;
    }

    fn shrink(self: *Lane, quota: usize) void {
        var i = self.extra;
        while (i > 0 and self.extra > quota) {
            i -= 1;
            if (self.borrowed[i].active == null) self.releaseExtra(i);
        }
    }

    fn demand(self: *Lane, now: i64) usize {
        var busy_count = self.occupied.count();
        // A stream waiting behind 14 occupied shared connections can still
        // borrow, even if neither ordinary connection is busy.
        if (self.streams.first != none) {
            for (self.conns[shared_conns..]) |*conn| busy_count += @intFromBool(conn.active == null);
        }
        if (busy_count <= conns_per_lane) {
            self.pressure_since = null;
            return 0;
        }
        if (self.oldestUnassigned()) |head| {
            const job = &self.pending[head].?;
            if (job.privateOnly() and self.findIdleConn(job) == null) {
                if (!job.streaming or self.ordinary.first == none or self.pending[self.ordinary.first - 1].?.privateOnly()) return 0;
            }
        }
        if (self.pressure_since == null) self.pressure_since = now;
        if (now - self.pressure_since.? < borrow_after_ns and now >= self.keep_until) return 0;
        self.keep_until = now +| hold_ns;
        return @min(extra_max, busy_count - conns_per_lane);
    }

    fn busy(self: *const Lane) bool {
        return self.occupied.findFirstSet() != null;
    }

    fn close(self: *Lane) void {
        for (&self.conns) |*conn| conn.close();
        for (self.borrowed[0..self.extra]) |conn| conn.close();
        self.shrink(0);
        self.pressure_since = null;
        self.keep_until = 0;
    }

    fn canDrain(self: *const Lane, index: usize) bool {
        for (0..conns_per_lane + self.extra) |ci| {
            const conn = self.at(ci);
            if (conn.active == index) return conn.fd != null;
        }
        return false;
    }

    fn findIdleConn(self: *Lane, job: *const Job) ?*UpstreamConn {
        var fresh: ?*UpstreamConn = null;
        if (!job.streaming and self.stream_count != 0) {
            for (self.conns[shared_conns..]) |*conn| {
                if (conn.active != null) continue;
                if (conn.fd != null) return conn;
                if (fresh == null) fresh = conn;
            }
            if (fresh != null) return fresh;
        }
        const end: usize = if (self.stream_count != 0) shared_conns else conns_per_lane;
        for (self.conns[0..end]) |*conn| {
            if (conn.active != null) continue;
            // Prefer an already-open keep-alive socket before opening a new one.
            if (conn.fd != null) return conn;
            if (fresh == null) fresh = conn;
        }
        if (job.privateOnly()) return fresh;
        for (self.borrowed[0..self.extra]) |conn| {
            if (conn.active != null) continue;
            if (conn.fd != null) return conn;
            if (fresh == null) fresh = conn;
        }
        return fresh;
    }

    fn fifo(self: *Lane, index: usize) *Fifo {
        return if (self.pending[index].?.streaming) &self.streams else &self.ordinary;
    }

    fn insertBefore(self: *Lane, index: usize, next: u16) void {
        const queue = self.fifo(index);
        const i: u16 = @intCast(index + 1);
        const prev = if (next == none) queue.last else self.links[next - 1].prev;
        self.links[index] = .{ .prev = prev, .next = next };
        if (prev == none) queue.first = i else self.links[prev - 1].next = i;
        if (next == none) queue.last = i else self.links[next - 1].prev = i;
    }

    fn unlink(self: *Lane, index: usize) void {
        const link = self.links[index];
        const queue = self.fifo(index);
        if (link.prev == none and queue.first != index + 1) return;
        if (link.prev == none) queue.first = link.next else self.links[link.prev - 1].next = link.next;
        if (link.next == none) queue.last = link.prev else self.links[link.next - 1].prev = link.prev;
        self.links[index] = .{};
    }

    fn retry(self: *Lane, index: usize) void {
        // Active jobs predate fresh waiting jobs. Each stale retry frees
        // one link, so only this tick's other retries can precede it.
        var next = self.fifo(index).first;
        while (next != none and self.pending[next - 1].?.sequence < self.pending[index].?.sequence) {
            next = self.links[next - 1].next;
        }
        self.insertBefore(index, next);
    }
    fn oldestUnassigned(self: *const Lane) ?usize {
        const ordinary = self.ordinary.first;
        const stream = self.streams.first;
        if (stream == none) return if (ordinary == none) null else ordinary - 1;
        if (ordinary == none or self.pending[stream - 1].?.sequence < self.pending[ordinary - 1].?.sequence) return stream - 1;
        return ordinary - 1;
    }

    const Assignment = struct { index: usize, conn: *UpstreamConn };

    fn assignment(self: *Lane) ?Assignment {
        const index = self.oldestUnassigned() orelse return null;
        const job = &self.pending[index].?;
        if (self.findIdleConn(job)) |conn| return .{ .index = index, .conn = conn };
        // Only a blocked stream may be bypassed, and only by the oldest
        // ordinary request. Both queues share the original slot links.
        if (!job.streaming or self.ordinary.first == none) return null;
        const ordinary = self.ordinary.first - 1;
        return .{ .index = ordinary, .conn = self.findIdleConn(&self.pending[ordinary].?) orelse return null };
    }

    // A speculative admission dial can hit the provider's capacity. No data
    // stream was granted, so wait in sequence for a private slot exactly once.
    fn deferBusyLoan(self: *Lane, conn: *UpstreamConn, index: usize, err: anyerror) bool {
        if (err != error.Busy or self.destination != .admitted or conn.fd != null or conn.phase != .connecting) return false;
        for (self.borrowed[0..self.extra]) |loan| {
            if (loan != conn) continue;
            self.pending[index].?.loan_declined = true;
            conn.close();
            conn.active = null;
            self.waiting.set(index);
            self.retry(index);
            return true;
        }
        return false;
    }

    fn clearJob(self: *Lane, index: usize) void {
        std.debug.assert(self.occupied.isSet(index));
        const job = &self.pending[index].?;
        self.pool.release(job.forwarded);
        self.unlink(index);
        if (job.streaming) self.stream_count -= 1;
        std.crypto.secureZero(u8, std.mem.asBytes(job));
        self.pending[index] = null;
        self.occupied.unset(index);
        self.waiting.unset(index);
    }

    fn abandon(self: *Lane, index: usize, handoff: anytype, result: Result) void {
        var was_streaming = false;
        var was_tunnel = false;
        for (0..conns_per_lane + self.extra) |ci| {
            const conn = self.at(ci);
            if (conn.active == index) {
                was_streaming = conn.stream_started;
                was_tunnel = conn.phase == .tunneling;
                conn.close();
                conn.active = null;
                conn.stream_started = false;
            }
        }
        if (was_tunnel) {
            const HandoffT = if (@typeInfo(@TypeOf(handoff)) == .pointer) std.meta.Child(@TypeOf(handoff)) else @TypeOf(handoff);
            if (@hasDecl(HandoffT, "abortTunnel")) {
                handoff.abortTunnel(&self.pending[index].?);
            } else {
                handoff.abortStream(&self.pending[index].?);
            }
        } else if (was_streaming) {
            handoff.abortStream(&self.pending[index].?);
        } else {
            handoff.complete(&self.pending[index].?, result);
        }
        self.clearJob(index);
    }
};

const SocketDriver = struct {
    admission_dir: ?[]const u8,
    attempt: *u64,

    fn start(self: @This(), lane: *Lane, conn: *UpstreamConn, index: usize, now: i64) !void {
        try conn.start(self, lane, index, now);
    }

    fn prepareRead(_: @This(), _: *Lane, conn: *UpstreamConn, job: *const Job) !bool {
        if (conn.phase == .connecting) {
            if (conn.dial) |*dial| {
                if (comptime @import("builtin").os.tag != .linux) return error.InvalidUpstream;
                conn.fd = try dial.poll() orelse return false;
                if (conn.revoked()) return error.Revoked;
            } else switch (core_io.nb_connect.pollConnectNonBlocking(conn.fd.?)) {
                .connected => {},
                .in_progress => return false,
                .err => return error.ConnectFailed,
            }
            conn.phase = if (job.upstream_h2c) .h2c else .writing;
        }
        if (conn.phase == .h2c) return true;
        if (conn.phase == .writing) {
            const remaining = job.forwarded[conn.written..];
            switch (core_io.poller.sendNonBlocking(conn.fd.?, remaining)) {
                .bytes => |n| conn.written += n,
                .would_block => return false,
                .err => return error.WriteFailed,
            }
            if (conn.written != job.forwarded.len) return false;
        }
        return true;
    }

    fn send(_: @This(), _: *Lane, conn: *UpstreamConn, data: []const u8) SendOutcome {
        return switch (core_io.poller.sendNonBlocking(conn.fd.?, data)) {
            .bytes => |n| .{ .bytes = n },
            .would_block => .would_block,
            .err => .err,
        };
    }

    fn recv(_: @This(), _: *Lane, conn: *UpstreamConn, dst: []u8) RecvOutcome {
        return switch (core_io.poller.recvNonBlocking(conn.fd.?, dst)) {
            .bytes => |got| .{ .bytes = got },
            .eof => .eof,
            .would_block => .would_block,
            .err => .err,
        };
    }
};

fn staleConnection(err: anyerror) bool {
    return err == error.ReadFailed or err == error.WriteFailed or err == error.UpstreamClosed;
}

fn upstreamStatus(err: anyerror) u16 {
    return switch (err) {
        error.Deadline, error.Timeout => 504,
        error.Busy, error.Unavailable => 503,
        error.RequestBodyFailed => 400,
        error.RequestTooLarge => 413,
        else => 502,
    };
}

/// Keep at a stable address from first submit until deinit. Lanes and queued
/// jobs borrow the scheduler's pool, including while a stale socket is retried.
pub const Scheduler = struct {
    lanes: [lanes_max]Lane = @splat(.{}),
    pool: ForwardPool = .{},
    admission_dir: ?[]const u8 = null,
    dial_attempt: u64 = 0,
    publication: ?[34]u8 = null,
    sequence: u64 = 0,
    timeout_ns: i64 = request_timeout_ns,
    connect_timeout_ns: i64 = connect_timeout_ns,

    // Max-min allocation. No active transfer ever moves or loses its grant.
    fn rebalance(self: *Scheduler, now: i64) void {
        var demand: [lanes_max]usize = @splat(0);
        var active: usize = 0;
        var wanted: usize = 0;
        for (&self.lanes, 0..) |*lane, i| {
            if (!lane.assigned) continue;
            demand[i] = lane.demand(now);
            wanted += demand[i];
            active += lane.extra;
        }
        if (active == 0 and wanted == 0) return;
        var quota: [lanes_max]usize = @splat(0);
        var spare: usize = pump_extra_max;
        for (&self.lanes, 0..) |*lane, i| {
            for (lane.borrowed[0..lane.extra]) |conn| quota[i] += @intFromBool(conn.active != null);
            spare -= quota[i];
        }
        // Fill from the lowest level, counting pinned transfers in each share.
        for (1..extra_max + 1) |level| {
            if (spare == 0 or wanted == 0) break;
            for (demand, 0..) |need, i| {
                if (need < level or quota[i] >= level) continue;
                quota[i] += 1;
                spare -= 1;
                if (spare == 0) break;
            }
        }
        // Warm sockets can use spare capacity, never another lane's quota.
        var free: usize = pump_extra_max;
        for (&self.lanes, quota) |*lane, cap| {
            const warm = if (now < lane.keep_until) @min(spare, lane.extra -| cap) else 0;
            lane.shrink(cap + warm);
            spare -= warm;
            free -= lane.extra;
        }
        for (&self.lanes, quota) |*lane, cap| {
            while (lane.extra < cap and free > 0) {
                const conn = std.heap.page_allocator.create(UpstreamConn) catch return;
                conn.* = .{};
                lane.borrowed[lane.extra] = conn;
                lane.extra += 1;
                free -= 1;
            }
        }
    }

    pub fn deinit(self: *Scheduler, handoff: anytype) void {
        for (&self.lanes) |*lane| {
            lane.close();
            var live = lane.occupied.iterator(.{});
            while (live.next()) |i| lane.abandon(i, handoff, .canceled);
            for (0..conns_per_lane + lane.extra) |ci| {
                const conn = lane.at(ci);
                std.crypto.secureZero(u8, &conn.response);
                std.crypto.secureZero(u8, &conn.decoded);
            }
            lane.shrink(0);
            std.debug.assert(lane.waiting.findFirstSet() == null);
        }
        std.debug.assert(self.pool.empty());
    }

    pub fn busy(self: *const Scheduler) bool {
        for (&self.lanes) |*lane| if (lane.busy()) return true;
        return false;
    }

    // One data socket and at most one admission control socket per connection.
    pub const wake_capacity = (lanes_max * conns_per_lane + pump_extra_max) * 2;

    pub fn wakeInterests(self: *Scheduler, handoff: anytype, out: *[wake_capacity]http.stream_pump.WakeInterest) []const http.stream_pump.WakeInterest {
        var n: usize = 0;
        for (&self.lanes) |*lane| {
            if (!lane.assigned) continue;
            for (0..conns_per_lane + lane.extra) |ci| {
                const conn = lane.at(ci);
                // Idle grants must also wake the scheduler on revocation.
                if (comptime @import("builtin").os.tag == .linux) {
                    if (conn.dial) |*dial| {
                        if (dial.state != .closed) {
                            out[n] = .{ .fd = dial.control, .read = dial.state != .sending, .write = dial.state == .sending };
                            n += 1;
                        }
                    }
                }
                const index = conn.active orelse continue;
                out[n] = conn.dataInterest(&lane.pending[index].?, handoff) orelse continue;
                if (conn.waitsOnlyForRead()) {
                    out[n].quiet = &conn.read_quiet;
                }
                n += 1;
            }
        }
        return out[0..n];
    }

    pub fn latestDeadline(self: *const Scheduler, now: i96) i96 {
        var deadline = now;
        for (&self.lanes) |*lane| {
            var live = lane.occupied.iterator(.{});
            while (live.next()) |i| {
                const job = &lane.pending[i].?;
                const job_deadline: i96 = if (job.ws_upgrade and job.response_status == 101)
                    @min(@as(i96, job.deadline), now + self.timeout_ns)
                else
                    job.effectiveDeadline();
                deadline = @max(deadline, job_deadline);
            }
        }
        return deadline;
    }

    pub fn submit(self: *Scheduler, route: *const http.proxy.ProxyRoute, generation: [34]u8, ev: Event, method: wire.Method, raw: []const u8, allow_origin: ?[]const u8, vary_origin: bool, admission: Admission) !void {
        const request = try RequestView.parse(raw);
        if (request.head.method != method) return error.InvalidRequest;
        return self.submitView(route, generation, ev, &request, allow_origin, vary_origin, admission);
    }

    pub fn submitView(self: *Scheduler, route: *const http.proxy.ProxyRoute, generation: [34]u8, ev: Event, request: *const RequestView, allow_origin: ?[]const u8, vary_origin: bool, admission: Admission) !void {
        return self.enqueue(route, generation, ev, request, allow_origin, vary_origin, admission, null);
    }

    fn enqueue(self: *Scheduler, route: *const http.proxy.ProxyRoute, generation: [34]u8, ev: Event, request: *const RequestView, allow_origin: ?[]const u8, vary_origin: bool, admission: Admission, prior: ?*const Job) !void {
        const head = &request.head;
        const method = head.method;
        // Rematching an unfinished admission dial can tighten the original
        // ceiling, but cannot relax it. No body bytes have been pulled yet.
        var limit: u64 = route.max_body_bytes orelse std.math.maxInt(u64);
        if (prior) |old| limit = @min(limit, old.body_remaining);
        if ((head.content_length orelse 0) > limit or (ev.content_length orelse 0) > limit or
            (!ev.body_streaming and request.body.len > limit)) return error.RequestTooLarge;
        const host = route.upstream_host.slice();
        const destination: Destination = if (route.admission_target) |target| blk: {
            if (self.admission_dir == null) return error.InvalidUpstream;
            break :blk .{ .admitted = target };
        } else .{ .tcp = try http.proxy.parseEndpoint(host, route.upstream_port) };
        var idle: ?usize = null;
        const lane_index = for (&self.lanes, 0..) |*l, idx| {
            if (l.assigned and l.destination.matches(destination)) break idx;
            if (!l.busy() and (idle == null or !l.assigned or (self.lanes[idle.?].assigned and l.last_use < self.lanes[idle.?].last_use))) idle = idx;
        } else blk: {
            const idx = idle orelse return error.QueueFull;
            const l = &self.lanes[idx];
            l.close();
            l.destination = destination;
            l.assigned = true;
            break :blk idx;
        };
        const lane = &self.lanes[lane_index];
        if (route.streaming and lane.stream_count >= queue_depth - ordinary_reserve) return error.QueueFull;
        var free = lane.occupied.iterator(.{ .kind = .unset });
        if (free.next()) |index| {
            const entry = &lane.pending[index];
            entry.* = @as(Job, undefined);
            errdefer {
                std.crypto.secureZero(u8, std.mem.asBytes(&entry.*.?));
                entry.* = null;
            }
            const job = &entry.*.?;
            job.ev = ev;
            job.retried = false;
            job.loan_declined = false;
            job.streaming = route.streaming;
            job.generation = generation;
            job.allow_origin = allow_origin;
            job.vary_origin = vary_origin;
            job.method = method;
            job.downstream_http11 = ev.stream_id > 0 or request.http11;
            job.req_body_streaming = ev.body_streaming;
            job.req_body_chunked = ev.body_streaming and ev.content_length == null;
            job.body_remaining = limit;
            job.response_status = 0;
            // An h2c origin can send the full Content-Length before END_STREAM.
            // A sequential HTTP/1.1 request could then arrive during the active push.
            job.downstream_keep_alive = !route.upstream_h2c and ev.stream_id == 0 and job.downstream_http11 and
                head.getHeader("upgrade") == null and !std.mem.eql(u8, head.methodToken(), "CONNECT") and
                http.proxy.connectionNames(head, "keep-alive") and
                !http.proxy.connectionNames(head, "close") and
                !http.proxy.connectionNames(head, "upgrade");
            job.ws_upgrade = false;
            job.upstream_h2c = false;
            job.ws_key_len = 0;
            const ws_key_opt: ?[]const u8 = if (route.allow_websocket and job.downstream_http11) http.proxy.webSocketKey(head) else null;
            if (ws_key_opt) |ws_key| {
                if (ev.stream_id > 0) return error.InvalidRequest;
                var ws_jobs: usize = 0;
                var live = lane.occupied.iterator(.{});
                while (live.next()) |i| {
                    if (lane.pending[i].?.ws_upgrade) ws_jobs += 1;
                }
                if (ws_jobs >= conns_per_lane - 1) return error.QueueFull;
                job.ws_upgrade = true;
                @memcpy(job.ws_key[0..ws_key.len], ws_key);
                job.ws_key_len = @intCast(ws_key.len);
            }
            if (route.upstream_h2c and !job.ws_upgrade) {
                if (comptime !build_options.enable_h2) return error.H2Disabled;
                job.upstream_h2c = true;
            }
            job.retry_safe = !job.ws_upgrade and !ev.body_streaming and (method == .GET or method == .HEAD) and
                !head.chunked and (head.content_length orelse 0) == 0 and request.body.len == 0;
            const admitted_ns: i64 = if (admission.started.nanoseconds > 0)
                @intCast(admission.started.nanoseconds)
            else
                ev.now_ns;
            job.timeouts = route.ioTimeouts(self.connect_timeout_ns, self.timeout_ns);
            job.clock = if (route.queue_timeout_ms != null) .queued else .legacy;
            const wait_ns = if (route.queue_timeout_ms) |ms| @as(i64, ms) * std.time.ns_per_ms else job.timeouts.idle_ns;
            job.deadline = admitted_ns +| wait_ns;
            job.total_deadline = route.deadlineNs(admitted_ns);
            var ip: core_io.Address.IpBuffer = undefined;
            const peer = ev.peer_addr.formatIp(&ip);
            var scratch: [origin_storage.request_max]u8 = undefined;
            defer std.crypto.secureZero(u8, &scratch);
            const framing: http.proxy.UpstreamFraming = if (job.ws_upgrade)
                .websocket_upgrade
            else if (ev.body_streaming)
                .{ .streamed = .{ .content_length = ev.content_length, .chunked = job.req_body_chunked } }
            else
                .{ .buffered = .{ .body_len = request.body.len } };
            const formatted = http.proxy.formatValidatedHead(head, route, peer, &scratch, true, framing) catch |err| switch (err) {
                error.NoSpaceLeft, error.BufferTooSmall => return error.HeadersTooLarge,
                else => return err,
            };
            const body = if (ev.body_streaming or job.ws_upgrade) "" else request.body;
            if (body.len > scratch.len - formatted.len) return error.RequestTooLarge;
            @memcpy(scratch[formatted.len..][0..body.len], body);
            const forwarded = scratch[0 .. formatted.len + body.len];
            job.forwarded = if (job.streaming)
                try self.pool.storeReserved(lane_index, forwarded, ordinary_reserve * 4096)
            else
                try self.pool.store(lane_index, forwarded);
            lane.pool = &self.pool;
            if (prior) |old| {
                job.sequence = old.sequence;
                // A provider dial can still be rematched after first dispatch.
                // Its queue budget is spent and the existing idle clock runs on.
                if (old.clock == .dispatched) {
                    job.clock = .dispatched;
                    job.deadline = old.deadline;
                } else {
                    if (old.clock == .legacy) job.clock = .legacy;
                    job.deadline = @min(job.deadline, old.deadline);
                }
                job.total_deadline = @min(job.total_deadline, old.total_deadline);
            } else {
                self.sequence += 1;
                job.sequence = self.sequence;
            }
            job.admission = admission;
            if (job.streaming) lane.stream_count += 1;
            lane.occupied.set(index);
            lane.waiting.set(index);
            if (prior != null) lane.retry(index) else lane.insertBefore(index, Lane.none);
            return;
        }
        return error.QueueFull;
    }

    pub fn cancel(self: *Scheduler, conn_id: u32, handoff: anytype) void {
        for (&self.lanes) |*lane| {
            var live = lane.occupied.iterator(.{});
            while (live.next()) |i| {
                if (lane.pending[i].?.ev.conn_id == conn_id) lane.abandon(i, handoff, .canceled);
            }
        }
    }

    /// Either admin listener can publish between ticks. Reclaim stale work
    /// before the first request competes for a lane in the new publication.
    pub fn preparePublication(self: *Scheduler, now: i64, generation: [34]u8, handoff: anytype) void {
        if (self.admission_dir == null) return;
        if (self.publication) |prior| {
            if (std.mem.eql(u8, &prior, &generation)) return;
        }
        self.publication = generation;
        // Retire before rematching. Even if every lane changes targets at
        // once, siblings in the old queues must not block the new allocation.
        // Stage metadata only. Payloads stay in the downstream pump.
        var capacity: usize = 0;
        for (&self.lanes) |*lane| {
            if (lane.assigned and lane.destination == .admitted) capacity += lane.occupied.count();
        }
        var local: [32]Job = undefined;
        const detached: []Job = if (capacity <= local.len) &local else std.heap.page_allocator.alloc(Job, capacity) catch &local;
        var count: usize = 0;
        defer {
            std.crypto.secureZero(u8, std.mem.sliceAsBytes(detached[0..count]));
            if (detached.len > local.len) std.heap.page_allocator.free(detached);
        }
        for (&self.lanes) |*lane| {
            if (!lane.assigned or lane.destination != .admitted) continue;
            var live = lane.occupied.iterator(.{});
            while (live.next()) |i| {
                const job = &lane.pending[i].?;
                if (std.mem.eql(u8, &job.generation, &generation) or lane.canDrain(i)) continue;
                if (!handoff.live(job.ev)) {
                    lane.abandon(i, handoff, .canceled);
                    continue;
                }
                if (now >= job.effectiveDeadline()) {
                    lane.abandon(i, handoff, .{ .failed = 504 });
                    continue;
                }
                // A stale keep-alive retry may already have sent bytes. Never
                // replay it to another publication, even if it is queued again.
                if (job.retried) {
                    lane.abandon(i, handoff, .{ .failed = 502 });
                    continue;
                }
                if (count == detached.len) {
                    lane.abandon(i, handoff, .{ .failed = 503 });
                    continue;
                }
                // Retire any unfinished dial before releasing the lane. No
                // stream was granted, so the downstream body is still intact.
                for (0..conns_per_lane + lane.extra) |ci| {
                    const conn = lane.at(ci);
                    if (conn.active != i) continue;
                    conn.close();
                    conn.active = null;
                }
                detached[count] = job.*;
                detached[count].forwarded = "";
                count += 1;
                lane.clearJob(i);
            }
            for (0..conns_per_lane + lane.extra) |ci| {
                const conn = lane.at(ci);
                if (conn.active == null and conn.fd != null and !std.mem.eql(u8, &conn.generation, &generation)) conn.close();
            }
        }
        const Handoff = if (@typeInfo(@TypeOf(handoff)) == .pointer) std.meta.Child(@TypeOf(handoff)) else @TypeOf(handoff);
        for (detached[0..count]) |*prior| {
            const next = if (@hasDecl(Handoff, "replacement")) handoff.replacement(prior.ev, generation) else @as(?Replacement, null);
            const replacement = next orelse {
                handoff.complete(prior, .{ .failed = 503 });
                continue;
            };
            self.enqueue(&replacement.route, generation, prior.ev, &replacement.request, prior.allow_origin, prior.vary_origin, prior.admission, prior) catch |err| {
                handoff.complete(prior, .{ .failed = if (err == error.RequestTooLarge) 413 else 503 });
            };
        }
    }

    pub fn tick(self: *Scheduler, now: i64, generation: [34]u8, handoff: anytype) void {
        self.tickWith(now, generation, SocketDriver{ .admission_dir = self.admission_dir, .attempt = &self.dial_attempt }, handoff);
    }

    fn tickWith(self: *Scheduler, now: i64, generation: [34]u8, driver: anytype, handoff: anytype) void {
        self.preparePublication(now, generation, handoff);
        self.rebalance(now);
        for (&self.lanes) |*lane| {
            if (!lane.assigned) continue;
            var live = lane.occupied.iterator(.{});
            while (live.next()) |i| {
                const job = &lane.pending[i].?;
                if (!handoff.live(job.ev)) {
                    lane.abandon(i, handoff, .canceled);
                } else if (now >= job.effectiveDeadline()) {
                    lane.abandon(i, handoff, .{ .failed = 504 });
                }
            }
            // A lane may still be serving several generations at one endpoint.
            for (0..conns_per_lane + lane.extra) |ci| {
                const conn = lane.at(ci);
                if (conn.active != null or conn.fd == null) continue;
                if (now - conn.last_use >= idle_timeout_ns or !std.mem.eql(u8, &conn.generation, &generation) or conn.revoked()) conn.close();
            }
            // Assign pending jobs to available upstream connection slots.
            while (lane.assignment()) |next| {
                const index = next.index;
                const conn = next.conn;
                lane.waiting.unset(index);
                lane.unlink(index);
                const pending = &lane.pending[index].?;
                pending.dispatch(now);
                if (conn.fd != null and (pending.ws_upgrade or !std.mem.eql(u8, &conn.generation, &pending.generation))) conn.close();
                conn.generation = pending.generation;
                driver.start(lane, conn, index, now) catch |err| {
                    if (lane.deferBusyLoan(conn, index, err)) break;
                    lane.abandon(index, handoff, .{ .failed = upstreamStatus(err) });
                    continue;
                };
            }
            for (0..conns_per_lane + lane.extra) |ci| {
                const conn = lane.at(ci);
                const i = conn.active orelse continue;
                const job = &lane.pending[i].?;
                // Retirement drains only work already assigned a data stream.
                // Control loss always fences the stream, including during drain.
                const retired = lane.destination == .admitted and !std.mem.eql(u8, &conn.generation, &generation);
                if (conn.revoked()) {
                    lane.abandon(i, handoff, .{ .failed = 502 });
                    continue;
                }
                if (conn.read_quiet) {
                    conn.read_quiet = false;
                    continue;
                }
                const done = conn.advanceStreaming(lane, job, now, driver, handoff) catch |err| {
                    if (lane.deferBusyLoan(conn, i, err)) continue;
                    if (conn.reused and job.retry_safe and !conn.stream_started and conn.raw_len == 0 and staleConnection(err) and !retired and !conn.revoked()) {
                        job.retry_safe = false;
                        job.retried = true;
                        lane.waiting.set(i);
                        lane.retry(i);
                        conn.close();
                        conn.active = null;
                        continue;
                    }
                    lane.abandon(i, handoff, .{ .failed = upstreamStatus(err) });
                    continue;
                };
                if (done) {
                    const HandoffT = if (@typeInfo(@TypeOf(handoff)) == .pointer) std.meta.Child(@TypeOf(handoff)) else @TypeOf(handoff);
                    if (conn.frame.mode == .tunnel) {
                        if (@hasDecl(HandoffT, "finishTunnel")) {
                            handoff.finishTunnel(job);
                        } else {
                            handoff.finishStream(job);
                        }
                        conn.close();
                    } else if (conn.is_h2c) {
                        if (@hasDecl(HandoffT, "finishStreamWithTrailers")) {
                            handoff.finishStreamWithTrailers(job, conn.h2c.?.trailers());
                        } else {
                            handoff.finishStream(job);
                        }
                        if (conn.eof_seen or conn.req_aborted_early or !conn.h2c.?.canReuse()) conn.close();
                    } else {
                        handoff.finishStream(job);
                        if (!conn.frame.reusable or conn.req_aborted_early) conn.close();
                    }
                    if (conn.fd != null and !std.mem.eql(u8, &conn.generation, &generation)) conn.close();
                    lane.clearJob(i);
                    conn.active = null;
                    conn.stream_started = false;
                    conn.last_use = now;
                    lane.last_use = now;
                }
            }
        }
    }
};

const TestReceipts = struct {
    next_route: ?Replacement = null,
    split_targets: bool = false,

    count: [queue_depth + 4]u8 = @splat(0),
    status: [queue_depth + 4]u16 = @splat(0),
    cancellations: [queue_depth + 4]u8 = @splat(0),
    uploaded: usize = 0,
    available: usize = 0,
    reset_stream: i32 = 0,

    pub fn replacement(self: *@This(), ev: Event, _: [34]u8) ?Replacement {
        var next = self.next_route orelse return null;
        if (self.split_targets) next.route.admission_target = @as([16]u8, @splat(@intCast(100 + ev.conn_id / 2)));
        return next;
    }

    fn live(self: *@This(), ev: Event) bool {
        return ev.stream_id == 0 or ev.stream_id != self.reset_stream;
    }

    fn readRequestBody(self: *@This(), _: *const Job, dst: []u8) http.stream_pump.RequestBodyRead {
        if (self.available == 0 or self.uploaded == 2) return .eof;
        if (self.uploaded == self.available) return .would_block;
        dst[0] = "ab"[self.uploaded];
        self.uploaded += 1;
        return .{ .bytes = 1 };
    }

    fn beginStream(self: *@This(), job: *const Job, head: ResponseHead) !void {
        self.status[job.ev.conn_id] = head.status;
    }

    fn canPush(_: *@This(), _: *const Job) bool {
        return true;
    }

    fn pushBody(_: *@This(), _: *const Job, data: []const u8) !usize {
        return data.len;
    }

    fn finishStream(self: *@This(), job: *const Job) void {
        self.count[job.ev.conn_id] += 1;
    }

    fn abortStream(self: *@This(), job: *const Job) void {
        self.cancellations[job.ev.conn_id] += 1;
        self.count[job.ev.conn_id] += 1;
    }

    fn complete(self: *@This(), job: *const Job, result: Result) void {
        const id = job.ev.conn_id;
        switch (result) {
            .canceled => self.cancellations[id] += 1,
            .failed => |status| self.status[id] = status,
        }
        self.count[id] += 1;
    }
};

test "downstream persistence requires explicit framing and a clean HTTP/1.1 exchange" {
    const fixed = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n";
    const chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    const Case = struct {
        raw: []const u8,
        http11: bool = true,
        requested: bool = true,
        keep: bool = false,
    };
    var buf: [1024]u8 = undefined;
    for ([_]Case{
        .{ .raw = fixed, .keep = true },
        .{ .raw = chunked, .keep = true },
        .{ .raw = fixed, .requested = false },
        .{ .raw = fixed, .http11 = false },
        .{ .raw = "HTTP/1.1 200 OK\r\n\r\n" },
        .{ .raw = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n" },
        .{ .raw = "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n" },
    }) |case| {
        const result = try formatProxyResponseHead(case.raw, .GET, case.http11, case.requested, null, false, &buf);
        try std.testing.expectEqual(case.keep, result.keep_alive);
        try std.testing.expect(std.mem.endsWith(u8, result.head, if (case.keep) "Connection: keep-alive\r\n\r\n" else "Connection: close\r\n\r\n"));
    }
}

test "origin capacity stays bounded across HTTP configurations" {
    try std.testing.expect(@sizeOf(Scheduler) <= 6656 * 1024);
    try std.testing.expect(conns_per_lane >= 16 and conns_per_lane <= 32);
    try std.testing.expect(queue_depth >= 512);
}

test "one admitted origin serves 32 concurrent requests warm, cold and across 1000 switches" {
    if (comptime @import("builtin").os.tag != .linux) return error.SkipZigTest;
    const t = std.testing;
    const linux = std.os.linux;
    var server = try core_io.admission.TestProvider.init();
    defer server.deinit();
    try t.expectEqual(0, linux.listen(server.listener, conns_per_lane));
    // Each peer borrows the listener and owns just its grant and data stream.
    const Peer = struct {
        provider: core_io.admission.TestProvider,

        fn close(self: *@This()) void {
            self.provider.revoke();
            if (self.provider.stream >= 0) _ = linux.close(self.provider.stream);
            self.provider.stream = -1;
        }
    };
    var peers: [conns_per_lane]Peer = @splat(.{ .provider = server });
    defer for (&peers) |*peer| peer.close();
    const sched = try t.allocator.create(Scheduler);
    defer t.allocator.destroy(sched);
    sched.* = .{ .admission_dir = server.dir() };
    var h = TestReceipts{};
    defer sched.deinit(&h);
    var route = http.proxy.ProxyRoute{ .upstream_port = 0, .admission_target = server.target };
    try route.path_prefix.set("/");
    const warm = "GET / HTTP/1.1\r\nHost: fixture\r\n\r\n";
    const cold = "GET / HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\n\r\n";
    const reply = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    const closing_reply = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    var buf: [1024]u8 = undefined;
    // Two warm bursts, one cold burst, then a fresh publication per burst.
    var generation: [34]u8 = @splat(0);
    for (0..1003) |burst| {
        const is_cold = burst == 2;
        const raw: []const u8 = if (is_cold) cold else warm;
        const response: []const u8 = if (is_cold) closing_reply else reply;
        if (burst >= 3) std.mem.writeInt(u32, generation[0..4], @intCast(burst), .big);
        sched.preparePublication(@intCast(core_io.admission.nowNs()), generation, &h);
        if (burst >= 3) {
            for (&peers) |*peer| {
                if (peer.provider.stream < 0) continue;
                try t.expect(core_io.poller.recvNonBlocking(peer.provider.stream, &buf) == .eof);
                try t.expect(core_io.poller.recvNonBlocking(peer.provider.control, &buf) == .eof);
                peer.close();
            }
        }
        h = .{};
        const now: i64 = @intCast(core_io.admission.nowNs());
        const admission: Admission = .{ .started = .{ .nanoseconds = now }, .epoch_ns = 0 };
        for (0..32) |id| {
            const ev: Event = .{ .conn_id = @intCast(id), .slot_idx = 0, .raw_len = @intCast(raw.len), .now_ns = now };
            try sched.submit(&route, generation, ev, .GET, raw, null, false, admission);
        }
        const before = sched.dial_attempt;
        for (0..32 / conns_per_lane) |_| {
            sched.tick(now, generation, &h);
            for (&peers) |*peer| {
                if (peer.provider.stream < 0) try peer.provider.grant();
            }
            sched.tick(now, generation, &h);
            for (&peers) |*peer| {
                const fd = peer.provider.stream;
                const read = core_io.poller.recvNonBlocking(fd, &buf);
                try t.expect(read == .bytes);
                try t.expect(std.mem.endsWith(u8, buf[0..read.bytes], "\r\n\r\n"));
                try t.expectEqual(response.len, core_io.poller.sendNonBlocking(fd, response).bytes);
            }
            sched.tick(now, generation, &h);
            if (is_cold) {
                for (&peers) |*peer| {
                    try t.expect(core_io.poller.recvNonBlocking(peer.provider.stream, &buf) == .eof);
                    peer.close();
                }
            }
        }
        try t.expect(!sched.busy());
        for (0..32) |id| {
            try t.expectEqual(1, h.count[id]);
            try t.expectEqual(200, h.status[id]);
        }
        const expected: usize = if (burst == 1) 0 else if (is_cold) 32 - conns_per_lane else conns_per_lane;
        try t.expectEqual(expected, sched.dial_attempt - before);
    }
}

test "repeated publications preserve queue order, original budget and original request path" {
    const t = std.testing;
    const sched = try t.allocator.create(Scheduler);
    defer t.allocator.destroy(sched);
    sched.* = .{ .admission_dir = "/tmp" };
    var h = TestReceipts{};
    defer sched.deinit(&h);
    const raw = "GET /api/item HTTP/1.1\r\nHost: fixture\r\n\r\n";
    const admission: Admission = .{ .started = .{ .nanoseconds = 1 }, .epoch_ns = 0 };
    var route = http.proxy.ProxyRoute{ .admission_target = @as([16]u8, @splat(1)), .strip_prefix = true, .timeout_ms = 100 };
    try route.path_prefix.set("/api");
    for (0..queue_depth) |id| {
        const ev: Event = .{ .conn_id = @intCast(id), .slot_idx = 0, .raw_len = raw.len, .now_ns = 1 };
        try sched.submit(&route, @splat('a'), ev, .GET, raw, null, false, admission);
    }
    const deadline = route.deadlineNs(1);
    route.strip_prefix = false;
    route.timeout_ms = 200;
    for ([_]u8{ 2, 2, 3 }, 0..) |target, n| {
        route.admission_target = @as([16]u8, @splat(target));
        h.next_route = .{ .route = route, .request = try RequestView.parse(raw) };
        const tag: [34]u8 = @splat(@intCast(n + 1));
        sched.preparePublication(1, tag, &h);
        var count: usize = 0;
        for (&sched.lanes) |*lane| {
            var waiting = lane.waiting.iterator(.{});
            while (waiting.next()) |i| {
                const job = &lane.pending[i].?;
                try t.expectEqual(route.admission_target.?, lane.destination.admitted);
                try t.expectEqual(tag, job.generation);
                try t.expectEqual(job.ev.conn_id + 1, job.sequence);
                try t.expectEqual(deadline, job.total_deadline);
                try t.expect(std.mem.startsWith(u8, job.forwarded, "GET /api/item "));
                count += 1;
            }
        }
        try t.expectEqual(queue_depth, count);
    }
}

test "publication vacates all eight lanes before rematching their pending jobs" {
    const t = std.testing;
    const sched = try t.allocator.create(Scheduler);
    defer t.allocator.destroy(sched);
    sched.* = .{ .admission_dir = "/tmp" };
    var h = TestReceipts{ .split_targets = true };
    defer sched.deinit(&h);
    const raw = "GET / HTTP/1.1\r\nHost: fixture\r\n\r\n";
    const admission: Admission = .{ .started = .{ .nanoseconds = 1 }, .epoch_ns = 0 };
    var route = http.proxy.ProxyRoute{ .upstream_port = 0 };
    try route.path_prefix.set("/");
    for (0..2 * lanes_max) |id| {
        route.admission_target = @as([16]u8, @splat(@intCast(id / 2)));
        const ev: Event = .{ .conn_id = @intCast(id), .slot_idx = 0, .raw_len = raw.len, .now_ns = 1 };
        try sched.submit(&route, @splat('a'), ev, .GET, raw, null, false, admission);
    }
    h.next_route = .{ .route = route, .request = try RequestView.parse(raw) };
    sched.preparePublication(1, @splat('b'), &h);
    for (&sched.lanes) |*lane| {
        try t.expectEqual(2, lane.waiting.count());
        var waiting = lane.waiting.iterator(.{});
        while (waiting.next()) |i| {
            const job = &lane.pending[i].?;
            try t.expectEqual(0, h.count[job.ev.conn_id]);
            try t.expectEqual(job.ev.conn_id + 1, job.sequence);
            try t.expectEqual(100 + job.ev.conn_id / 2, lane.destination.admitted[0]);
        }
    }
}

test "publication reclaims all queued lanes before the first new submission" {
    const t = std.testing;
    const sched = try t.allocator.create(Scheduler);
    defer t.allocator.destroy(sched);
    var h = TestReceipts{};
    sched.* = .{ .admission_dir = "/tmp" };
    defer sched.deinit(&h);
    const raw = "GET / HTTP/1.1\r\nHost: fixture\r\n\r\n";
    const admission: Admission = .{ .started = .{ .nanoseconds = 1 }, .epoch_ns = 0 };
    var ev: Event = .{ .conn_id = 0, .slot_idx = 0, .raw_len = raw.len, .now_ns = 1 };
    const old: [34]u8 = @splat('a');
    const new: [34]u8 = @splat('b');
    sched.preparePublication(1, old, &h);
    var route = http.proxy.ProxyRoute{ .upstream_port = 0 };
    try route.path_prefix.set("/");
    for (0..lanes_max) |i| {
        ev.conn_id = @intCast(i);
        // Expiration takes precedence over removal on the same publication.
        route.timeout_ms = if (i == 0) 1 else null;
        route.admission_target = @as([16]u8, @splat(@intCast(i)));
        try sched.submit(&route, old, ev, .GET, raw, null, false, admission);
    }
    var tcp = http.proxy.ProxyRoute{ .upstream_port = 9001 };
    try tcp.upstream_host.set("127.0.0.1");
    try tcp.path_prefix.set("/");
    ev.conn_id = lanes_max;
    try t.expectError(error.QueueFull, sched.submit(&tcp, old, ev, .GET, raw, null, false, admission));
    sched.preparePublication(1 + std.time.ns_per_ms, new, &h);
    try sched.submit(&tcp, new, ev, .GET, raw, null, false, admission);
    sched.preparePublication(1 + std.time.ns_per_ms, new, &h);
    for (0..lanes_max) |i| {
        try t.expectEqual(1, h.count[i]);
        try t.expectEqual(@as(u16, if (i == 0) 504 else 503), h.status[i]);
    }
    try t.expectEqual(0, h.count[lanes_max]);
}

test "admission pool isolates publication and target, drains uploads and fences idle and active grants" {
    if (comptime @import("builtin").os.tag != .linux) return error.SkipZigTest;
    const t = std.testing;
    const Case = enum { idle, active, drain, retired_grant, timeout, cancel, isolation, retry, retired_retry };
    const old: [34]u8 = @splat('a');
    const new: [34]u8 = @splat('b');
    const get = "GET / HTTP/1.1\r\nHost: fixture\r\n\r\n";
    const post = "POST / HTTP/1.1\r\nHost: fixture\r\nContent-Length: 2\r\n\r\n";
    const reply = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    const sched = try t.allocator.create(Scheduler);
    defer t.allocator.destroy(sched);
    for ([_]Case{ .idle, .active, .drain, .retired_grant, .timeout, .cancel, .isolation, .retry, .retired_retry }) |case| {
        var server = try core_io.admission.TestProvider.init();
        defer server.deinit();
        var h = TestReceipts{};
        sched.* = .{};
        defer sched.deinit(&h);
        var route = http.proxy.ProxyRoute{ .upstream_port = 0, .admission_target = server.target };
        try route.path_prefix.set("/");
        const now: i64 = @intCast(core_io.admission.nowNs());
        const admission: Admission = .{ .started = .{ .nanoseconds = now }, .epoch_ns = 0 };
        var ev: Event = .{ .conn_id = 0, .slot_idx = 0, .raw_len = get.len, .now_ns = now };
        try t.expectError(error.InvalidUpstream, sched.submit(&route, old, ev, .GET, get, null, false, admission));
        sched.admission_dir = server.dir();
        if (case == .drain) {
            ev.body_streaming = true;
            ev.content_length = 2;
            ev.raw_len = post.len;
            h.available = 1;
            try sched.submit(&route, old, ev, .POST, post, null, false, admission);
        } else {
            try sched.submit(&route, old, ev, .GET, get, null, false, admission);
        }
        sched.tick(now, old, &h);
        try server.grant();
        var buf: [1024]u8 = undefined;
        if (case == .retired_grant or case == .timeout or case == .cancel) {
            if (case == .cancel) sched.cancel(0, &h);
            const tick_ns = if (case == .timeout) now + connect_timeout_ns else now + 1;
            sched.tick(tick_ns, if (case == .retired_grant) new else old, &h);
            const expected: u16 = switch (case) {
                .retired_grant => 503,
                .timeout => 504,
                else => 0,
            };
            try t.expectEqual(expected, h.status[0]);
            try t.expectEqual(1, h.count[0]);
            try t.expect(!sched.busy());
            try t.expect(core_io.poller.recvNonBlocking(server.stream, &buf) == .eof);
            continue;
        }
        sched.tick(now + 1, old, &h);
        const received = core_io.poller.recvNonBlocking(server.stream, &buf);
        try t.expect(received == .bytes);
        if (case == .drain) {
            try t.expect(std.mem.endsWith(u8, buf[0..received.bytes], "\r\n\r\na"));
            // Fill the remaining slots with pending dials and leave one queued.
            try t.expectEqual(0, std.os.linux.listen(server.listener, conns_per_lane));
            for (1..conns_per_lane + 1) |id| {
                ev.conn_id = @intCast(id);
                try sched.submit(&route, old, ev, .POST, post, null, false, admission);
            }
            sched.tick(now + 2, old, &h);
            try t.expectEqual(conns_per_lane, sched.dial_attempt);
            // Keep the partial upload alive across more publications than
            // there are lanes. Each new job shares its target's lane.
            for (0..lanes_max + 1) |i| {
                const tag: [34]u8 = @splat(@intCast(i));
                sched.preparePublication(now + 2, tag, &h);
                ev.conn_id = @intCast(conns_per_lane + 1 + i);
                try sched.submit(&route, tag, ev, .POST, post, null, false, admission);
                var busy_lanes: usize = 0;
                for (&sched.lanes) |*lane| {
                    if (lane.busy()) busy_lanes += 1;
                }
                try t.expectEqual(1, busy_lanes);
                try t.expectEqual(0, h.count[0]);
            }
            sched.preparePublication(now + 2, new, &h);
            for (conns_per_lane + 1..conns_per_lane + lanes_max + 2) |id| {
                try t.expectEqual(1, h.count[id]);
                try t.expectEqual(503, h.status[id]);
            }
            h.available = 2;
            sched.tick(now + 3, new, &h);
            try t.expectEqual(1, core_io.poller.recvNonBlocking(server.stream, &buf).bytes);
            try t.expectEqual('b', buf[0]);
            for (1..conns_per_lane + 1) |id| {
                try t.expectEqual(503, h.status[id]);
                try t.expectEqual(1, h.count[id]);
            }
        }
        try t.expectEqual(reply.len, core_io.poller.sendNonBlocking(server.stream, reply).bytes);
        sched.tick(now + 4, if (case == .drain) new else old, &h);
        try t.expectEqual(200, h.status[0]);
        try t.expectEqual(1, h.count[0]);
        try t.expect(!sched.busy());
        if (case == .drain) {
            try t.expect(core_io.poller.recvNonBlocking(server.control, &buf) == .eof);
            try t.expect(core_io.poller.recvNonBlocking(server.stream, &buf) == .eof);
            continue;
        }
        try t.expect(core_io.poller.recvNonBlocking(server.control, &buf) == .would_block);
        ev.conn_id = 1;
        if (case == .isolation) {
            var other = route;
            other.admission_target.?[0] ^= 1;
            try sched.submit(&other, old, ev, .GET, get, null, false, admission);
            sched.tick(now + 5, old, &h);
            try t.expectEqual(503, h.status[1]);
            try t.expect(core_io.poller.recvNonBlocking(server.stream, &buf) == .would_block);
            ev.conn_id = 2;
            try sched.submit(&route, new, ev, .GET, get, null, false, admission);
            sched.tick(now + 6, new, &h);
            try t.expectEqual(3, sched.dial_attempt);
            try t.expect(core_io.poller.recvNonBlocking(server.stream, &buf) == .eof);
            sched.cancel(2, &h);
        } else {
            if (case != .idle) {
                try sched.submit(&route, old, ev, .GET, get, null, false, admission);
                sched.tick(now + 5, old, &h);
                try t.expect(core_io.poller.recvNonBlocking(server.stream, &buf) == .bytes);
            }
            if (case == .retry or case == .retired_retry) {
                // Lose the data stream alone after a reused GET. A fresh
                // attempt is allowed only if the publication is still live.
                core_io.nb_connect.closeNonBlockingSocket(server.stream);
                server.stream = -1;
                sched.tick(now + 6, old, &h);
                try t.expectEqual(0, h.count[1]);
                try t.expect(core_io.poller.recvNonBlocking(server.control, &buf) == .eof);
                sched.tick(now + 7, if (case == .retry) old else new, &h);
                if (case == .retry) {
                    try t.expectEqual(2, sched.dial_attempt);
                    try t.expect(sched.busy());
                    sched.cancel(1, &h);
                } else {
                    try t.expectEqual(1, sched.dial_attempt);
                    try t.expectEqual(502, h.status[1]);
                }
                try t.expectEqual(1, h.count[1]);
                try t.expect(!sched.busy());
                continue;
            }
            server.revoke();
            sched.tick(now + 6, old, &h);
            sched.tick(now + 7, old, &h);
            try t.expectEqual(1, sched.dial_attempt);
            try t.expect(core_io.poller.recvNonBlocking(server.stream, &buf) == .eof);
            if (case == .active) {
                try t.expectEqual(502, h.status[1]);
                try t.expectEqual(1, h.count[1]);
            }
        }
        try t.expect(!sched.busy());
    }
}

test "held origin leaves capacity for another origin, supports same-origin concurrency, and expires once across route changes" {
    const Pair = @import("core_io").SimStreamPair;
    const Driver = struct {
        slow: *Pair,
        fast: *Pair,
        started_on: [queue_depth + 4]u16 = @splat(0),

        fn start(self: *@This(), lane: *Lane, conn: *UpstreamConn, index: usize, now: i64) !void {
            conn.resetTransfer(index, now);
            conn.phase = .reading;
            self.started_on[lane.pending[index].?.ev.conn_id] = lane.destination.tcp.getPort();
        }

        fn prepareRead(_: *@This(), _: *Lane, _: *UpstreamConn, _: *const Job) !bool {
            return true;
        }

        fn send(_: *@This(), _: *Lane, _: *UpstreamConn, data: []const u8) SendOutcome {
            return .{ .bytes = data.len };
        }

        fn recv(self: *@This(), lane: *Lane, _: *UpstreamConn, dst: []u8) RecvOutcome {
            const pair = if (lane.destination.tcp.getPort() == 8001) self.slow else self.fast;
            const n = pair.endpoint(.a).read(dst) catch return .would_block;
            if (n == 0) return .eof;
            return .{ .bytes = n };
        }
    };
    const scheduler = try std.testing.allocator.create(Scheduler);
    defer std.testing.allocator.destroy(scheduler);
    scheduler.* = .{};
    var slow_buf: [256]u8 = undefined;
    var fast_buf: [256]u8 = undefined;
    var slow_pair = try Pair.init(&slow_buf);
    var fast_pair = try Pair.init(&fast_buf);
    var driver: Driver = .{ .slow = &slow_pair, .fast = &fast_pair };
    var receipts: TestReceipts = .{};
    defer scheduler.deinit(&receipts);
    const admission: Admission = .{ .started = .{ .nanoseconds = 0 }, .epoch_ns = 0 };
    var slow = http.proxy.ProxyRoute{ .upstream_port = 8001 };
    try slow.upstream_host.set("127.0.0.1");
    try slow.path_prefix.set("/");
    var fast = slow;
    fast.upstream_port = 8002;
    const old: [34]u8 = @splat('a');
    const new: [34]u8 = @splat('b');
    const raw = "GET / HTTP/1.1\r\nHost: fixture\r\n\r\n";
    var ev: Event = .{ .conn_id = 1, .slot_idx = 0, .raw_len = raw.len, .now_ns = 0 };
    for (1..queue_depth + 1) |id| {
        ev.conn_id = @intCast(id);
        ev.stream_id = if (id == 2) 11 else 0;
        if (id == queue_depth) slow.timeout_ms = 1_000;
        try scheduler.submit(&slow, old, ev, .GET, raw, null, false, admission);
    }
    slow.timeout_ms = null;
    const fast_id: u32 = queue_depth + 1;
    const fast2_id: u32 = queue_depth + 2;
    const late_slow_id: u32 = queue_depth + 3;
    ev.conn_id = fast_id;
    ev.stream_id = 0;
    try std.testing.expectError(error.QueueFull, scheduler.submit(&slow, old, ev, .GET, raw, null, false, admission));
    try scheduler.submit(&fast, old, ev, .GET, raw, null, false, admission);
    const reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    _ = try fast_pair.endpoint(.b).write(reply);
    scheduler.tickWith(10, old, &driver, &receipts);
    try std.testing.expectEqual(200, receipts.status[fast_id]);
    try std.testing.expectEqual(0, receipts.count[1]);
    // All `conns_per_lane` concurrent same-origin slots start in parallel, while the next stays queued.
    for (1..conns_per_lane + 1) |id| try std.testing.expectEqual(@as(u16, 8001), driver.started_on[id]);
    try std.testing.expectEqual(@as(u16, 0), driver.started_on[conns_per_lane + 1]);

    receipts.reset_stream = 11;
    scheduler.tickWith(15, old, &driver, &receipts);
    ev.conn_id = late_slow_id;
    ev.now_ns = 16;
    try scheduler.submit(&slow, new, ev, .GET, raw, null, false, admission);
    try std.testing.expectError(error.QueueFull, scheduler.submit(&slow, new, ev, .GET, raw, null, false, admission));
    ev.conn_id = fast2_id;
    ev.now_ns = 20;
    // The replacement route selects the fast endpoint, while the original jobs retain their selection.
    try scheduler.submit(&fast, new, ev, .GET, raw, null, false, admission);
    _ = try fast_pair.endpoint(.b).write(reply);
    scheduler.tickWith(21, new, &driver, &receipts);
    try std.testing.expectEqual(8002, driver.started_on[fast2_id]);
    try std.testing.expectEqual(8001, driver.started_on[1]);
    try std.testing.expectEqual(200, receipts.status[fast2_id]);
    // The last queued request retains its original budget across publication.
    scheduler.tickWith(std.time.ns_per_s, new, &driver, &receipts);
    try std.testing.expectEqual(504, receipts.status[queue_depth]);
    try std.testing.expectEqual(0, driver.started_on[queue_depth]);
    try std.testing.expectEqual(0, receipts.count[1]);
    scheduler.tickWith(request_timeout_ns + 1, new, &driver, &receipts);
    scheduler.tickWith(request_timeout_ns + 2, new, &driver, &receipts);
    for (1..queue_depth + 1) |id| {
        if (id == 2) continue;
        try std.testing.expectEqual(504, receipts.status[id]);
        try std.testing.expectEqual(1, receipts.count[id]);
    }
    try std.testing.expectEqual(1, receipts.cancellations[2]);
    try std.testing.expectEqual(1, receipts.count[2]);
    scheduler.tickWith(request_timeout_ns + 17, new, &driver, &receipts);
    try std.testing.expectEqual(8001, driver.started_on[late_slow_id]);
    try std.testing.expectEqual(1, receipts.count[late_slow_id]);
    try std.testing.expect(!scheduler.busy());

    ev.conn_id = 1;
    ev.now_ns = request_timeout_ns + 20;
    try scheduler.submit(&slow, new, ev, .GET, raw, null, false, admission);
    scheduler.tickWith(ev.now_ns, new, &driver, &receipts);
    try std.testing.expect(scheduler.busy());
    scheduler.cancel(ev.conn_id, &receipts);
    scheduler.cancel(ev.conn_id, &receipts);
    try std.testing.expect(!scheduler.busy());
    try std.testing.expectEqual(2, receipts.count[1]); // earlier 504, then disconnect
    try std.testing.expectEqual(1, receipts.cancellations[1]);
    try std.testing.expect(scheduler.pool.empty());

    try scheduler.submit(&slow, new, ev, .GET, raw, null, false, admission);
    scheduler.deinit(&receipts);
    try std.testing.expect(!scheduler.busy());
    try std.testing.expectEqual(3, receipts.count[1]);
    try std.testing.expectEqual(2, receipts.cancellations[1]);
}

test "short explicit timeout uses fresh admission timestamp instead of stale pre-poll ev.now_ns" {
    const Driver = struct {
        started: bool = false,
        connecting: bool = false,
        fn start(self: *@This(), _: *Lane, conn: *UpstreamConn, index: usize, now: i64) !void {
            conn.resetTransfer(index, now);
            conn.phase = if (self.connecting) .connecting else .reading;
            self.started = true;
        }
        fn prepareRead(_: *@This(), _: *Lane, _: *UpstreamConn, _: *const Job) !bool {
            return false;
        }

        fn send(_: *@This(), _: *Lane, _: *UpstreamConn, data: []const u8) SendOutcome {
            return .{ .bytes = data.len };
        }
        fn recv(_: *@This(), _: *Lane, _: *UpstreamConn, _: []u8) RecvOutcome {
            return .would_block;
        }
    };
    const Handoff = struct {
        failed_status: u16 = 0,
        fn live(_: *@This(), _: Event) bool {
            return true;
        }
        fn beginStream(_: *@This(), _: *const Job, _: ResponseHead) !void {}
        fn readRequestBody(_: *@This(), _: *const Job, _: []u8) http.stream_pump.RequestBodyRead {
            return .eof;
        }

        fn canPush(_: *@This(), _: *const Job) bool {
            return true;
        }
        fn pushBody(_: *@This(), _: *const Job, data: []const u8) !usize {
            return data.len;
        }
        fn finishStream(_: *@This(), _: *const Job) void {}
        fn abortStream(_: *@This(), _: *const Job) void {}
        fn complete(self: *@This(), _: *const Job, result: Result) void {
            if (result == .failed) self.failed_status = result.failed;
        }
    };
    const scheduler = try std.testing.allocator.create(Scheduler);
    defer std.testing.allocator.destroy(scheduler);
    scheduler.* = .{
        .timeout_ns = 10 * std.time.ns_per_ms,
        .connect_timeout_ns = 10 * std.time.ns_per_ms,
    };
    var driver: Driver = .{};
    var handoff: Handoff = .{};
    defer scheduler.deinit(&handoff);

    var route = http.proxy.ProxyRoute{ .upstream_port = 8099 };
    try route.upstream_host.set("127.0.0.1");
    try route.path_prefix.set("/");
    const gen: [34]u8 = @splat(0);
    const raw = "GET /fast HTTP/1.1\r\nHost: fixture\r\n\r\n";

    // Simulate a 20 ms poll sleep: ev.now_ns is 100ms, admission.started is 120ms, tick runs at 121ms.
    const pre_poll_ns: i64 = 100 * std.time.ns_per_ms;
    const admitted_ns: i64 = 120 * std.time.ns_per_ms;
    const admission: Admission = .{ .started = .{ .nanoseconds = admitted_ns }, .epoch_ns = 0 };
    try scheduler.submit(&route, gen, .{ .conn_id = 1, .slot_idx = 0, .raw_len = raw.len, .now_ns = pre_poll_ns }, .GET, raw, null, false, admission);

    // At 121ms (1ms after admission, 21ms after pre-poll), the job must start rather than expiring with 504.
    scheduler.tickWith(121 * std.time.ns_per_ms, gen, &driver, &handoff);
    try std.testing.expect(driver.started);
    try std.testing.expectEqual(@as(u16, 0), handoff.failed_status);

    // At 131ms (11ms after admission), it expires cleanly with 504.
    scheduler.tickWith(131 * std.time.ns_per_ms, gen, &driver, &handoff);
    try std.testing.expectEqual(@as(u16, 504), handoff.failed_status);

    // Route overrides replace both short defaults. Only time spent connecting
    // counts against the 50ms connect limit, even after 100ms in the queue.
    const ms = std.time.ns_per_ms;
    driver.connecting = true;
    handoff.failed_status = 0;
    route.connect_timeout_ms = 50;
    route.idle_timeout_ms = 1_000;
    try scheduler.submit(&route, gen, .{ .conn_id = 2, .slot_idx = 0, .raw_len = raw.len, .now_ns = 200 * ms }, .GET, raw, null, false, .{ .started = .{ .nanoseconds = 200 * ms }, .epoch_ns = 0 });
    scheduler.tickWith(300 * ms, gen, &driver, &handoff);
    scheduler.tickWith(349 * ms, gen, &driver, &handoff);
    try std.testing.expectEqual(0, handoff.failed_status);
    scheduler.tickWith(350 * ms, gen, &driver, &handoff);
    try std.testing.expectEqual(504, handoff.failed_status);
    try std.testing.expect(!scheduler.busy());
}

test "Frame.parseHead handles persistent, chunked, bodyless, interim, and large 16 MiB Content-Length responses" {
    const Case = struct { bytes: []const u8, method: wire.Method = .GET, reusable: bool, remaining: u64 = 0, chunked: bool = false, bodyless: bool = false };
    for ([_]Case{
        .{ .bytes = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", .reusable = true, .remaining = 2 },
        .{ .bytes = "HTTP/1.1 200 OK\r\nContent-Length: 16777216\r\n\r\n", .reusable = true, .remaining = 16 * 1024 * 1024 },
        .{ .bytes = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n", .reusable = true, .bodyless = true },
        .{ .bytes = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n", .method = .HEAD, .reusable = true, .bodyless = true },
        .{ .bytes = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", .reusable = true, .chunked = true },
        .{ .bytes = "HTTP/1.1 200 OK\r\nConnection: keep-alive, close\r\nContent-Length: 2\r\n\r\nok", .reusable = false, .remaining = 2 },
        .{ .bytes = "HTTP/1.0 200 OK\r\n\r\nok", .reusable = false },
    }) |case| {
        var frame: Frame = .{};
        try std.testing.expect(try frame.parseHead(case.bytes, case.method, false, false));
        try std.testing.expectEqual(case.reusable, frame.reusable);
        try std.testing.expectEqual(case.bodyless, frame.bodyless);
        try std.testing.expectEqual(case.chunked, frame.mode == .chunked);
        if (frame.mode == .fixed) try std.testing.expectEqual(case.remaining, frame.remaining);
    }
}

test "buffered responses complete incrementally and reject incomplete or excess bytes" {
    const interim = "HTTP/1.1 103 Early Hints\r\n\r\n";
    const fixed = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n";
    const chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    const chunks = "2\r\nok\r\n0\r\n\r\n";
    for ([_][]const u8{ interim ++ fixed ++ "ok", interim ++ chunked ++ chunks }) |bytes| {
        var frame: Frame = .{};
        for (1..bytes.len) |n| {
            try std.testing.expect(!try frame.bufferedComplete(bytes[0..n], .GET, bytes.len, false));
        }
        try std.testing.expect(try frame.bufferedComplete(bytes, .GET, bytes.len, false));
        try std.testing.expectEqual(interim.len, frame.start);
        try std.testing.expectEqual(200, frame.status);
    }

    for ([_][]const u8{
        interim,
        fixed ++ "o",
        fixed ++ "ok!",
        chunked ++ "2\r\nok\r\n0\r\n",
        chunked ++ "Z\r\n",
        chunked ++ chunks ++ "!",
        "HTTP/1.1 204 No Content\r\n\r\n!",
        "HTTP/1.1 101 Switching Protocols\r\n\r\n!",
    }) |bytes| {
        var frame: Frame = .{};
        try std.testing.expectError(error.InvalidResponse, frame.bufferedComplete(bytes, .GET, 1024, true));
    }
    var head: Frame = .{};
    try std.testing.expectError(error.InvalidResponse, head.bufferedComplete(fixed ++ "!", .HEAD, 1024, false));
    var oversized: Frame = .{};
    try std.testing.expectError(error.ResponseTooLarge, oversized.bufferedComplete(fixed, .GET, fixed.len + 1, false));

    for ([_][]const u8{ "HTTP/1.1 200 OK\r\n\r\nbody", "HTTP/1.1 101 Switching Protocols\r\n\r\n" }) |bytes| {
        var frame: Frame = .{};
        try std.testing.expect(!try frame.bufferedComplete(bytes, .GET, bytes.len, false));
        try std.testing.expect(try frame.bufferedComplete(bytes, .GET, bytes.len, true));
    }
}

test "http1Response and formatHttp1ResponseHead strip hop-by-hop and multi-line Connection-nominated headers" {
    const raw_lit =
        "HTTP/1.1 200 OK\r\n" ++
        "Connection: keep-alive, X-Hop-One\r\n" ++
        "Connection: X-Hop-Two\r\n" ++
        "Keep-Alive: timeout=5\r\n" ++
        "X-Hop-One: secret-a\r\n" ++
        "X-Hop-Two: secret-b\r\n" ++
        "X-Public: visible\r\n" ++
        "Content-Length: 4\r\n\r\n" ++
        "body";
    var raw_buf: [raw_lit.len]u8 = raw_lit.*;
    var out: [512]u8 = undefined;
    const rewritten = try http1Response(&raw_buf, .GET, "https://app.example", true, &out);
    try std.testing.expect(std.mem.indexOf(u8, rewritten, "Keep-Alive:") == null);
    try std.testing.expect(std.mem.indexOf(u8, rewritten, "X-Hop-One") == null);
    try std.testing.expect(std.mem.indexOf(u8, rewritten, "X-Hop-Two") == null);
    try std.testing.expect(std.mem.indexOf(u8, rewritten, "X-Public: visible\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, rewritten, "Access-Control-Allow-Origin: https://app.example\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, rewritten, "Content-Length: 4\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, rewritten, "Vary: Origin\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, rewritten, "Connection: close\r\n\r\nbody"));

    // Streaming head formatter preserves Content-Length for fixed bodies and switches to chunked for chunked bodies.
    const head_only = raw_lit[0 .. raw_lit.len - 4];
    const fmt_fixed = try formatHttp1ResponseHead(head_only, .GET, true, "https://app.example", true, &out);
    try std.testing.expect(!fmt_fixed.chunked);
    try std.testing.expect(!fmt_fixed.bodyless);
    try std.testing.expect(std.mem.indexOf(u8, fmt_fixed.head, "Content-Length: 4\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, fmt_fixed.head, "X-Hop-One") == null);

    const chunked_head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Stream: yes\r\n\r\n";
    const fmt_chunked = try formatHttp1ResponseHead(chunked_head, .GET, true, null, false, &out);
    try std.testing.expect(fmt_chunked.chunked);
    try std.testing.expect(!fmt_chunked.bodyless);
    try std.testing.expect(std.mem.indexOf(u8, fmt_chunked.head, "Transfer-Encoding: chunked\r\n") != null);

    // HTTP/1.0 upstream EOF-delimited reply upgraded to HTTP/1.1 when emitting chunked for an HTTP/1.1 client.
    const h10_eof = "HTTP/1.0 200 OK\r\nX-Old: 1\r\n\r\n";
    const fmt_upgraded = try formatHttp1ResponseHead(h10_eof, .GET, true, null, false, &out);
    try std.testing.expect(fmt_upgraded.chunked);
    try std.testing.expect(std.mem.startsWith(u8, fmt_upgraded.head, "HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, fmt_upgraded.head, "Transfer-Encoding: chunked\r\n") != null);

    // HTTP/1.0 downstream client must NOT receive Transfer-Encoding: chunked (delimit by Connection: close).
    const fmt_h10_client = try formatHttp1ResponseHead(chunked_head, .GET, false, null, false, &out);
    try std.testing.expect(!fmt_h10_client.chunked);
    try std.testing.expect(std.mem.indexOf(u8, fmt_h10_client.head, "Transfer-Encoding:") == null);
    try std.testing.expect(std.mem.endsWith(u8, fmt_h10_client.head, "Connection: close\r\n\r\n"));

    // HEAD response with Connection-nominated Content-Length must not re-emit Content-Length.
    const head_lit = "HTTP/1.1 200 OK\r\nConnection: Content-Length\r\nContent-Length: 42\r\n\r\n";
    var head_buf: [head_lit.len]u8 = head_lit.*;
    const head_out = try http1Response(&head_buf, .HEAD, null, false, &out);
    try std.testing.expect(std.mem.indexOf(u8, head_out, "Content-Length:") == null);
}

test "IPv6 origins isolate address families, ports and peers while coalescing equivalent literals" {
    const t = std.testing;
    const sched = try t.allocator.create(Scheduler);
    defer t.allocator.destroy(sched);
    sched.* = .{};
    var receipts = TestReceipts{};
    defer sched.deinit(&receipts);
    const raw = "GET / HTTP/1.1\r\nHost: test\r\n\r\n";
    const adm: Admission = .{ .started = .{ .nanoseconds = 1 }, .epoch_ns = 0 };
    var route = http.proxy.ProxyRoute{ .upstream_port = 8080 };
    try route.path_prefix.set("/");
    const cases = [_]struct { host: []const u8, port: u16, lanes: usize }{
        .{ .host = "::1", .port = 8080, .lanes = 1 },
        .{ .host = "0:0:0:0:0:0:0:1", .port = 8080, .lanes = 1 },
        .{ .host = "::1", .port = 8081, .lanes = 2 },
        .{ .host = "2001:db8::1", .port = 8080, .lanes = 3 },
        .{ .host = "2001:db8:1::1", .port = 8080, .lanes = 4 },
        .{ .host = "127.0.0.1", .port = 8080, .lanes = 5 },
        .{ .host = "localhost", .port = 8080, .lanes = 5 },
    };
    for (cases, 0..) |case, id| {
        try route.upstream_host.set(case.host);
        route.upstream_port = case.port;
        try sched.submit(&route, @splat(0), .{ .conn_id = @intCast(id), .slot_idx = 0, .raw_len = raw.len, .now_ns = 1 }, .GET, raw, null, false, adm);
        var lanes: usize = 0;
        for (&sched.lanes) |*lane| lanes += @intFromBool(lane.busy());
        try t.expectEqual(case.lanes, lanes);
    }
}

test "Scheduler isolates hung upstream (504) from fast upstream (200) and reuses keep-alive socket over live loopback" {
    var listener = try core_io.os_driver.TcpListener.bind(std.testing.io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(std.testing.io);
    try checkOriginReuse(&listener, "127.0.0.1", "127.0.0.1");
}

test "Scheduler reuses one IPv6 socket across compressed and expanded literals beside a hung IPv4 peer" {
    var listener = core_io.os_driver.TcpListener.bindIp(std.testing.io, .{ .ip6 = std.Io.net.Ip6Address.loopback(0) }, 8) catch |err| switch (@as(anyerror, err)) {
        error.AddressUnavailable, error.AddressNotAvailable, error.NetworkUnreachable, error.AddressFamilyUnsupported => return error.SkipZigTest,
        else => return err,
    };
    defer listener.close(std.testing.io);
    try checkOriginReuse(&listener, "::1", "0:0:0:0:0:0:0:1");
}

fn checkOriginReuse(fast_listener: *core_io.os_driver.TcpListener, first_host: []const u8, next_host: []const u8) !void {
    const io = std.testing.io;
    var hung_listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer hung_listener.close(io);

    var stop_flag = std.atomic.Value(bool).init(false);
    var fast_accepts = std.atomic.Value(u32).init(0);
    const FastArgs = struct {
        io: std.Io,
        listener: *core_io.os_driver.TcpListener,
        stop: *std.atomic.Value(bool),
        accepts: *std.atomic.Value(u32),
    };
    const fast_thread = try std.Thread.spawn(.{}, struct {
        fn run(args: FastArgs) void {
            var srv_opt: ?core_io.os_driver.TcpStream = null;
            while (!args.stop.load(.acquire)) {
                if (args.listener.acceptIfReady() catch null) |s| {
                    srv_opt = s;
                    break;
                }
                args.io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
            }
            var srv = srv_opt orelse return;
            defer srv.close(args.io);
            _ = args.accepts.fetchAdd(1, .acq_rel);
            srv.setTimeouts(2_000, 2_000);
            var buf: [2048]u8 = undefined;
            var served: u32 = 0;
            while (!args.stop.load(.acquire) and served < 2) {
                // The second GET is submitted only after the first response.
                var used: usize = 0;
                while (std.mem.indexOf(u8, buf[0..used], "\r\n\r\n") == null) {
                    if (used == buf.len) return;
                    const n = srv.read(args.io, buf[used..]) catch return;
                    if (n == 0) return;
                    used += n;
                }
                srv.writeAll(args.io, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nfast") catch break;
                served += 1;
            }
        }
    }.run, .{FastArgs{ .io = io, .listener = fast_listener, .stop = &stop_flag, .accepts = &fast_accepts }});
    defer {
        stop_flag.store(true, .release);
        fast_thread.join();
    }

    const Handoff = struct {
        status: [4]u16 = @splat(0),
        done: [4]bool = @splat(false),
        fn live(_: *@This(), _: Event) bool {
            return true;
        }
        fn readRequestBody(_: *@This(), _: *const Job, _: []u8) http.stream_pump.RequestBodyRead {
            return .eof;
        }

        fn beginStream(self: *@This(), job: *const Job, head: ResponseHead) !void {
            self.status[job.ev.conn_id] = head.status;
        }
        fn canPush(_: *@This(), _: *const Job) bool {
            return true;
        }
        fn pushBody(_: *@This(), _: *const Job, data: []const u8) !usize {
            return data.len;
        }
        fn finishStream(self: *@This(), job: *const Job) void {
            self.done[job.ev.conn_id] = true;
        }
        fn abortStream(self: *@This(), job: *const Job) void {
            self.status[job.ev.conn_id] = 499;
            self.done[job.ev.conn_id] = true;
        }
        fn complete(self: *@This(), job: *const Job, result: Result) void {
            const id = job.ev.conn_id;
            self.status[id] = switch (result) {
                .canceled => 499,
                .failed => |st| st,
            };
            self.done[id] = true;
        }
    };

    const sched = try std.testing.allocator.create(Scheduler);
    defer std.testing.allocator.destroy(sched);
    sched.* = .{
        .timeout_ns = 500 * std.time.ns_per_ms,
        .connect_timeout_ns = 500 * std.time.ns_per_ms,
    };
    var handoff: Handoff = .{};
    defer sched.deinit(&handoff);

    var hung_route = http.proxy.ProxyRoute{ .upstream_port = hung_listener.bound_addr.port };
    try hung_route.upstream_host.set("127.0.0.1");
    try hung_route.path_prefix.set("/hung");

    var fast_route = http.proxy.ProxyRoute{ .upstream_port = fast_listener.boundIp().getPort() };
    try fast_route.upstream_host.set(first_host);
    try fast_route.path_prefix.set("/fast");

    const gen: [34]u8 = @splat(0);
    const start_ns: i64 = 0;
    const adm: Admission = .{ .started = .{ .nanoseconds = start_ns }, .epoch_ns = 0 };

    const hung_req = "GET /hung HTTP/1.1\r\nHost: test\r\n\r\n";
    const fast_req = "GET /fast HTTP/1.1\r\nHost: test\r\n\r\n";

    // Submit hung request first, then fast request.
    try sched.submit(&hung_route, gen, .{ .conn_id = 1, .slot_idx = 0, .raw_len = hung_req.len, .now_ns = start_ns }, .GET, hung_req, null, false, adm);
    try sched.submit(&fast_route, gen, .{ .conn_id = 2, .slot_idx = 1, .raw_len = fast_req.len, .now_ns = start_ns }, .GET, fast_req, null, false, adm);

    // Accept the hung connection on the server side without writing any response.
    var hung_accepted: ?core_io.os_driver.TcpStream = null;
    defer if (hung_accepted) |*s| s.close(io);

    // Drive the scheduler clock explicitly so thread scheduling cannot consume the deadline.
    for (0..500) |_| {
        sched.tick(start_ns, gen, &handoff);
        if (hung_accepted == null) {
            if (hung_listener.acceptIfReady() catch null) |s| hung_accepted = s;
        }
        if (handoff.done[2]) break;
        io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    try std.testing.expect(handoff.done[2]);
    try std.testing.expectEqual(@as(u16, 200), handoff.status[2]);
    try std.testing.expect(!handoff.done[1]);

    // Submit a second fast request and verify it reuses the pooled keep-alive socket (accepts == 1).
    try fast_route.upstream_host.set(next_host);
    const now2: i64 = 100 * std.time.ns_per_ms;
    const adm2: Admission = .{ .started = .{ .nanoseconds = now2 }, .epoch_ns = 0 };
    try sched.submit(&fast_route, gen, .{ .conn_id = 3, .slot_idx = 2, .raw_len = fast_req.len, .now_ns = now2 }, .GET, fast_req, null, false, adm2);
    for (0..500) |_| {
        sched.tick(now2, gen, &handoff);
        if (handoff.done[3]) break;
        io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    try std.testing.expect(handoff.done[3]);
    try std.testing.expectEqual(@as(u16, 200), handoff.status[3]);
    try std.testing.expectEqual(@as(u32, 1), fast_accepts.load(.acquire));

    sched.tick(sched.timeout_ns - 1, gen, &handoff);
    try std.testing.expect(!handoff.done[1]);
    sched.tick(sched.timeout_ns, gen, &handoff);
    try std.testing.expect(handoff.done[1]);
    try std.testing.expectEqual(@as(u16, 504), handoff.status[1]);
    try std.testing.expect(!sched.busy());
}

test "Scheduler streams 16 MiB fixed-length and 16 MiB chunked responses over live loopback with backpressure and keep-alive reuse" {
    const io = std.testing.io;
    const total_bytes: usize = 16 * 1024 * 1024;
    const chunk_bytes: usize = 32 * 1024;

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    var stop_flag = std.atomic.Value(bool).init(false);
    var accepts = std.atomic.Value(u32).init(0);
    const OriginArgs = struct {
        io: std.Io,
        listener: *core_io.os_driver.TcpListener,
        stop: *std.atomic.Value(bool),
        accepts: *std.atomic.Value(u32),
    };
    const origin_thread = try std.Thread.spawn(.{}, struct {
        fn run(args: OriginArgs) void {
            var srv_opt: ?core_io.os_driver.TcpStream = null;
            while (!args.stop.load(.acquire)) {
                if (args.listener.acceptIfReady() catch null) |s| {
                    srv_opt = s;
                    break;
                }
                args.io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
            }
            var srv = srv_opt orelse return;
            defer srv.close(args.io);
            _ = args.accepts.fetchAdd(1, .acq_rel);
            srv.setTimeouts(10_000, 10_000);

            var req_buf: [2048]u8 = undefined;
            var block: [chunk_bytes]u8 = undefined;
            for (&block, 0..) |*b, idx| b.* = @truncate((idx * 31 + 7) & 0xff);

            // Request 1: 16 MiB fixed Content-Length.
            const n1 = srv.read(args.io, &req_buf) catch return;
            if (n1 == 0) return;
            var hdr_buf: [128]u8 = undefined;
            const hdr1 = std.fmt.bufPrint(&hdr_buf, "HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n", .{total_bytes}) catch return;
            srv.writeAll(args.io, hdr1) catch return;
            var sent: usize = 0;
            while (sent < total_bytes) : (sent += chunk_bytes) {
                srv.writeAll(args.io, &block) catch return;
            }

            // Request 2 on the same keep-alive socket: 16 MiB chunked.
            const n2 = srv.read(args.io, &req_buf) catch return;
            if (n2 == 0) return;
            srv.writeAll(args.io, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n") catch return;
            const ch_hdr = std.fmt.bufPrint(&hdr_buf, "{x}\r\n", .{chunk_bytes}) catch return;
            sent = 0;
            while (sent < total_bytes) : (sent += chunk_bytes) {
                srv.writeAll(args.io, ch_hdr) catch return;
                srv.writeAll(args.io, &block) catch return;
                srv.writeAll(args.io, "\r\n") catch return;
            }
            srv.writeAll(args.io, "0\r\n\r\n") catch return;
        }
    }.run, .{OriginArgs{ .io = io, .listener = &listener, .stop = &stop_flag, .accepts = &accepts }});
    defer {
        stop_flag.store(true, .release);
        origin_thread.join();
    }

    // Expected Wyhash checksum of the 16 MiB pattern.
    var expected_block: [chunk_bytes]u8 = undefined;
    for (&expected_block, 0..) |*b, idx| b.* = @truncate((idx * 31 + 7) & 0xff);
    var expected_hash = std.hash.Wyhash.init(0);
    var rem: usize = total_bytes;
    while (rem > 0) : (rem -= chunk_bytes) {
        expected_hash.update(&expected_block);
    }
    const want_digest = expected_hash.final();

    // Streaming handoff that exercises periodic backpressure (canPush false every 16th call,
    // partial push capped at 4096 bytes) and verifies exact byte count + hash.
    const StreamVerifier = struct {
        status: u16 = 0,
        bytes: usize = 0,
        done: bool = false,
        aborted: bool = false,
        failed: u16 = 0,
        backpressure_hits: usize = 0,
        ticks: usize = 0,
        hasher: std.hash.Wyhash = std.hash.Wyhash.init(0),

        fn reset(self: *@This()) void {
            self.* = .{};
        }
        fn live(_: *@This(), _: Event) bool {
            return true;
        }
        fn beginStream(self: *@This(), _: *const Job, head: ResponseHead) !void {
            self.status = head.status;
        }
        fn readRequestBody(_: *@This(), _: *const Job, _: []u8) http.stream_pump.RequestBodyRead {
            return .eof;
        }

        fn canPush(self: *@This(), _: *const Job) bool {
            self.ticks += 1;
            if ((self.ticks % 16) == 0) {
                self.backpressure_hits += 1;
                return false;
            }
            return true;
        }
        fn pushBody(self: *@This(), _: *const Job, data: []const u8) !usize {
            const take = @min(data.len, 4096);
            self.hasher.update(data[0..take]);
            self.bytes += take;
            return take;
        }
        fn finishStream(self: *@This(), _: *const Job) void {
            self.done = true;
        }
        fn abortStream(self: *@This(), _: *const Job) void {
            self.aborted = true;
            self.done = true;
        }
        fn complete(self: *@This(), _: *const Job, result: Result) void {
            if (result == .failed) self.failed = result.failed;
            self.done = true;
        }
    };

    const sched = try std.testing.allocator.create(Scheduler);
    defer std.testing.allocator.destroy(sched);
    sched.* = .{
        .timeout_ns = 10 * std.time.ns_per_s,
        .connect_timeout_ns = 2 * std.time.ns_per_s,
    };
    var verifier: StreamVerifier = .{};
    defer sched.deinit(&verifier);

    var route = http.proxy.ProxyRoute{ .upstream_port = listener.bound_addr.port };
    try route.upstream_host.set("127.0.0.1");
    try route.path_prefix.set("/");
    const gen: [34]u8 = @splat(0);
    const req = "GET /large HTTP/1.1\r\nHost: test\r\n\r\n";

    // Run 1: 16 MiB fixed Content-Length.
    const t1: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
    try sched.submit(&route, gen, .{ .conn_id = 1, .slot_idx = 0, .raw_len = req.len, .now_ns = t1 }, .GET, req, null, false, .{ .started = .{ .nanoseconds = t1 }, .epoch_ns = 0 });
    const deadline1 = t1 + 10 * std.time.ns_per_s;
    while (!verifier.done) {
        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
        if (now_ns >= deadline1) break;
        const before = verifier.bytes;
        sched.tick(now_ns, gen, &verifier);
        if (!verifier.done and verifier.bytes == before) {
            io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
        }
    }
    try std.testing.expect(verifier.done);
    try std.testing.expect(!verifier.aborted);
    try std.testing.expectEqual(@as(u16, 0), verifier.failed);
    try std.testing.expectEqual(@as(u16, 200), verifier.status);
    try std.testing.expectEqual(total_bytes, verifier.bytes);
    try std.testing.expectEqual(want_digest, verifier.hasher.final());
    try std.testing.expect(verifier.backpressure_hits > 0);

    // Run 2: 16 MiB Transfer-Encoding: chunked reusing the same keep-alive socket (accepts == 1).
    verifier.reset();
    const t2: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
    try sched.submit(&route, gen, .{ .conn_id = 2, .slot_idx = 0, .raw_len = req.len, .now_ns = t2 }, .GET, req, null, false, .{ .started = .{ .nanoseconds = t2 }, .epoch_ns = 0 });
    const deadline2 = t2 + 10 * std.time.ns_per_s;
    while (!verifier.done) {
        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
        if (now_ns >= deadline2) break;
        const before = verifier.bytes;
        sched.tick(now_ns, gen, &verifier);
        if (!verifier.done and verifier.bytes == before) {
            io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
        }
    }
    try std.testing.expect(verifier.done);
    try std.testing.expect(!verifier.aborted);
    try std.testing.expectEqual(@as(u16, 0), verifier.failed);
    try std.testing.expectEqual(@as(u16, 200), verifier.status);
    try std.testing.expectEqual(total_bytes, verifier.bytes);
    try std.testing.expectEqual(want_digest, verifier.hasher.final());
    try std.testing.expectEqual(@as(u32, 1), accepts.load(.acquire));
}

test "UpstreamConn compacts consumed 1xx interim heads so combined interim+final heads over 16 KiB succeed" {
    const Driver = struct {
        payload: []const u8,
        off: usize = 0,

        fn prepareRead(_: *@This(), _: *Lane, _: *UpstreamConn, _: *const Job) !bool {
            return true;
        }

        fn send(_: *@This(), _: *Lane, _: *UpstreamConn, data: []const u8) SendOutcome {
            return .{ .bytes = data.len };
        }
        fn recv(self: *@This(), _: *Lane, _: *UpstreamConn, dst: []u8) RecvOutcome {
            if (self.off >= self.payload.len) return .eof;
            const n = @min(dst.len, self.payload.len - self.off);
            @memcpy(dst[0..n], self.payload[self.off .. self.off + n]);
            self.off += n;
            return .{ .bytes = n };
        }
    };
    const Handoff = struct {
        status: u16 = 0,
        body_len: usize = 0,
        fn beginStream(self: *@This(), _: *const Job, head: ResponseHead) !void {
            self.status = head.status;
        }
        fn readRequestBody(_: *@This(), _: *const Job, _: []u8) http.stream_pump.RequestBodyRead {
            return .eof;
        }

        fn canPush(_: *@This(), _: *const Job) bool {
            return true;
        }
        fn pushBody(self: *@This(), _: *const Job, data: []const u8) !usize {
            self.body_len += data.len;
            return data.len;
        }
    };

    const alloc = std.testing.allocator;
    // 8.5 KiB 103 Early Hints + 9 KiB 200 OK = 17.5 KiB (> 16 KiB single-head buffer).
    const buf = try alloc.alloc(u8, 20 * 1024);
    defer alloc.free(buf);
    var w = std.Io.Writer.fixed(buf);
    try w.writeAll("HTTP/1.1 103 Early Hints\r\nLink: ");
    for (0..8500) |_| try w.writeByte('a');
    try w.writeAll("\r\n\r\nHTTP/1.1 200 OK\r\nX-Pad: ");
    for (0..9000) |_| try w.writeByte('b');
    try w.writeAll("\r\nContent-Length: 4\r\n\r\ndone");

    var driver = Driver{ .payload = w.buffered() };
    var handoff = Handoff{};
    var lane = try alloc.create(Lane);
    defer alloc.destroy(lane);
    lane.* = .{};
    var conn = &lane.conns[0];
    conn.resetTransfer(0, 0);
    conn.phase = .reading;
    var job: Job = undefined;
    job.timeouts = .{ .connect_ns = 1000, .idle_ns = 1000, .explicit_idle = false };
    job.method = .GET;
    job.downstream_http11 = true;
    job.response_status = 0;
    job.ws_upgrade = false;
    job.ws_key_len = 0;

    var done = false;
    for (0..10) |_| {
        done = try conn.advanceStreaming(lane, &job, 0, &driver, &handoff);
        if (done) break;
    }
    try std.testing.expect(done);
    try std.testing.expectEqual(@as(u16, 200), handoff.status);
    try std.testing.expectEqual(@as(usize, 4), handoff.body_len);
}

test "queue timeout ends on first dispatch and replacement never extends existing clocks" {
    const t = std.testing;
    const ms = std.time.ns_per_ms;
    const s = try t.allocator.create(Scheduler);
    defer t.allocator.destroy(s);
    s.* = .{ .admission_dir = "/tmp" };
    var h = TestReceipts{};
    defer s.deinit(&h);
    const raw = "GET / HTTP/1.1\r\nHost: test\r\n\r\n";
    const admission: Admission = .{ .started = .{ .nanoseconds = 1 }, .epoch_ns = 0 };
    var route = http.proxy.ProxyRoute{
        .admission_target = @as([16]u8, @splat(1)),
        .queue_timeout_ms = 3000,
        .idle_timeout_ms = 1000,
        .timeout_ms = 3500,
    };
    try route.path_prefix.set("/");
    var ev = Event{ .conn_id = 0, .slot_idx = 0, .raw_len = raw.len, .now_ns = 1 };
    try s.submit(&route, @splat(1), ev, .GET, raw, null, false, admission);
    route.queue_timeout_ms = 6000;
    route.timeout_ms = 9000;
    route.streaming = true;
    h.next_route = .{ .route = route, .request = try RequestView.parse(raw) };
    s.preparePublication(2000 * ms, @splat(2), &h);
    const lane = for (&s.lanes) |*l| {
        if (l.busy()) break l;
    } else return error.MissingLane;
    const queued = &lane.pending[lane.oldestUnassigned().?].?;
    try t.expect(queued.streaming);
    try t.expectEqual(1 + 3000 * ms, queued.effectiveDeadline());
    queued.dispatch(2800 * ms);
    try t.expectEqual(3800 * ms, queued.deadline);
    try t.expectEqual(1 + 3500 * ms, queued.effectiveDeadline());
    queued.dispatch(2900 * ms);
    try t.expectEqual(3800 * ms, queued.deadline);
    h.next_route.?.route.queue_timeout_ms = 1000;
    s.preparePublication(2900 * ms, @splat(3), &h);
    const rematched = &lane.pending[lane.oldestUnassigned().?].?;
    rematched.dispatch(3000 * ms);
    try t.expectEqual(3800 * ms, rematched.deadline);
    try t.expectEqual(1 + 3500 * ms, rematched.effectiveDeadline());
    s.cancel(0, &h);
    try t.expectEqual(0, lane.stream_count);

    route.queue_timeout_ms = null;
    ev.conn_id = 1;
    try s.submit(&route, @splat(3), ev, .GET, raw, null, false, admission);
    const legacy = &lane.pending[lane.oldestUnassigned().?].?;
    legacy.dispatch(900 * ms);
    try t.expectEqual(1 + 1000 * ms, legacy.effectiveDeadline());
    route.queue_timeout_ms = 1000;
    route.idle_timeout_ms = 5000;
    ev.conn_id = 2;
    try s.submit(&route, @splat(3), ev, .GET, raw, null, false, admission);
    s.tick(1 + 1000 * ms, @splat(3), &h);
    try t.expectEqual(504, h.status[1]);
    try t.expectEqual(504, h.status[2]);
    try t.expectEqual(0, s.dial_attempt);
    try t.expect(s.pool.empty());

    // An in-flight provider dial owns the idle clock even after the original
    // queue budget has elapsed. Re-applying the same route cannot revive it.
    for ([_]?u32{ 1000, null }, 0..) |wait, id| {
        ev.conn_id = @intCast(id + 3);
        route.queue_timeout_ms = wait;
        try s.submit(&route, @splat(3), ev, .GET, raw, null, false, admission);
        const index = lane.oldestUnassigned().?;
        const job = &lane.pending[index].?;
        job.dispatch(900 * ms);
        const idle_deadline = job.deadline;
        lane.waiting.unset(index);
        lane.unlink(index);
        lane.conns[0].resetTransfer(index, 900 * ms);
        lane.conns[0].phase = .connecting;
        route.queue_timeout_ms = 1000;
        h.next_route = .{ .route = route, .request = try RequestView.parse(raw) };
        s.publication = @splat(3);
        s.preparePublication(1500 * ms, @splat(4), &h);
        const retry = &lane.pending[lane.oldestUnassigned().?].?;
        try t.expectEqual(idle_deadline, retry.effectiveDeadline());
        retry.dispatch(1600 * ms);
        try t.expectEqual(idle_deadline, retry.effectiveDeadline());
        s.cancel(ev.conn_id, &h);
    }
}

test "Scheduler refreshes inactivity deadline during active streaming and aborts stalled streams" {
    const Driver = struct {
        chunks: []const []const u8,
        idx: usize = 0,
        allow_next: bool = true,

        fn start(_: *@This(), _: *Lane, conn: *UpstreamConn, index: usize, now: i64) !void {
            conn.resetTransfer(index, now);
            conn.phase = .reading;
        }
        fn prepareRead(_: *@This(), _: *Lane, _: *UpstreamConn, _: *const Job) !bool {
            return true;
        }

        fn send(_: *@This(), _: *Lane, _: *UpstreamConn, data: []const u8) SendOutcome {
            return .{ .bytes = data.len };
        }
        fn recv(self: *@This(), _: *Lane, _: *UpstreamConn, dst: []u8) RecvOutcome {
            if (!self.allow_next or self.idx >= self.chunks.len) return .would_block;
            const c = self.chunks[self.idx];
            self.idx += 1;
            self.allow_next = false;
            @memcpy(dst[0..c.len], c);
            return .{ .bytes = c.len };
        }
    };
    const Handoff = struct {
        bytes: usize = 0,
        finished: bool = false,
        aborted: bool = false,
        fn live(_: *@This(), _: Event) bool {
            return true;
        }
        fn beginStream(_: *@This(), _: *const Job, _: ResponseHead) !void {}
        fn readRequestBody(_: *@This(), _: *const Job, _: []u8) http.stream_pump.RequestBodyRead {
            return .eof;
        }

        fn canPush(_: *@This(), _: *const Job) bool {
            return true;
        }
        fn pushBody(self: *@This(), _: *const Job, data: []const u8) !usize {
            self.bytes += data.len;
            return data.len;
        }
        fn finishStream(self: *@This(), _: *const Job) void {
            self.finished = true;
        }
        fn abortStream(self: *@This(), _: *const Job) void {
            self.aborted = true;
        }
        fn complete(_: *@This(), _: *const Job, _: Result) void {}
    };

    const alloc = std.testing.allocator;
    const sched = try alloc.create(Scheduler);
    defer alloc.destroy(sched);
    sched.* = .{
        .timeout_ns = 100,
        .connect_timeout_ns = 100,
    };

    var route = http.proxy.ProxyRoute{ .upstream_port = 8099 };
    try route.upstream_host.set("127.0.0.1");
    try route.path_prefix.set("/");
    const gen: [34]u8 = @splat(0);
    const raw = "GET /slow-stream HTTP/1.1\r\nHost: test\r\n\r\n";

    // 1. Steady progress past initial timeout (100ns): chunks at t=10, 80, 150, 220 (> 100ns total) must finish cleanly.
    var driver1 = Driver{ .chunks = &.{
        "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n",
        "aaa",
        "bbb",
        "ccc",
    } };
    var h1 = Handoff{};
    defer sched.deinit(&h1);
    try sched.submit(&route, gen, .{ .conn_id = 1, .slot_idx = 0, .raw_len = raw.len, .now_ns = 0 }, .GET, raw, null, false, .{ .started = .{ .nanoseconds = 0 }, .epoch_ns = 0 });
    for ([_]i64{ 10, 80, 150, 220 }) |t| {
        driver1.allow_next = true;
        sched.tickWith(t, gen, &driver1, &h1);
    }
    try std.testing.expect(h1.finished);
    try std.testing.expect(!h1.aborted);
    try std.testing.expectEqual(@as(usize, 9), h1.bytes);

    // 2. Stalled mid-body stream: head at t=300, one chunk at t=350, then no progress until t=450 -> aborts cleanly.
    var driver2 = Driver{ .chunks = &.{
        "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n",
        "aaa",
    } };
    var h2 = Handoff{};
    try sched.submit(&route, gen, .{ .conn_id = 2, .slot_idx = 0, .raw_len = raw.len, .now_ns = 300 }, .GET, raw, null, false, .{ .started = .{ .nanoseconds = 300 }, .epoch_ns = 0 });
    driver2.allow_next = true;
    sched.tickWith(300, gen, &driver2, &h2);
    driver2.allow_next = true;
    sched.tickWith(350, gen, &driver2, &h2);
    try std.testing.expect(!h2.aborted);
    sched.tickWith(450, gen, &driver2, &h2);
    try std.testing.expect(h2.aborted);
    try std.testing.expect(!h2.finished);

    // Progress every 400ms stays within the 500ms idle timer, but the last
    // chunk at exactly the admission deadline must never reach the client.
    const ms = std.time.ns_per_ms;
    sched.timeout_ns = 500 * ms;
    route.timeout_ms = 1_000;
    var driver3 = Driver{ .chunks = driver1.chunks };
    var h3 = Handoff{};
    try sched.submit(&route, gen, .{ .conn_id = 3, .slot_idx = 0, .raw_len = raw.len, .now_ns = 0 }, .GET, raw, null, false, .{ .started = .{ .nanoseconds = 100 * ms }, .epoch_ns = 0 });
    for ([_]i64{ 100, 500, 900 }) |t| {
        driver3.allow_next = true;
        sched.tickWith(t * ms, gen, &driver3, &h3);
    }
    try std.testing.expectEqual(6, h3.bytes);
    try std.testing.expectEqual(1_100 * ms, sched.latestDeadline(900 * ms));
    driver3.allow_next = true;
    sched.tickWith(1_100 * ms, gen, &driver3, &h3);
    try std.testing.expect(h3.aborted and !h3.finished);
    try std.testing.expectEqual(6, h3.bytes);
    try std.testing.expect(!sched.busy());

    // An explicit idle interval replaces the default, refreshes even on a
    // partial response head, and aborts a stalled body at the exact boundary.
    route.timeout_ms = null;
    route.idle_timeout_ms = 1_000;
    var driver4 = Driver{ .chunks = &.{ "HTTP/1.1 200 ", "OK\r\nContent-Length: 9\r\n\r\naaa", "bbb" } };
    var h4 = Handoff{};
    try sched.submit(&route, gen, .{ .conn_id = 4, .slot_idx = 0, .raw_len = raw.len, .now_ns = 2_000 * ms }, .GET, raw, null, false, .{ .started = .{ .nanoseconds = 2_000 * ms }, .epoch_ns = 0 });
    for ([_]i64{ 2_800, 3_600, 4_400 }) |t| {
        driver4.allow_next = true;
        sched.tickWith(t * ms, gen, &driver4, &h4);
    }
    try std.testing.expectEqual(6, h4.bytes);
    sched.tickWith(5_400 * ms - 1, gen, &driver4, &h4);
    try std.testing.expect(!h4.aborted);
    sched.tickWith(5_400 * ms, gen, &driver4, &h4);
    try std.testing.expect(h4.aborted and !h4.finished);
    try std.testing.expect(!sched.busy());
}

test "route body ceiling checks declared and buffered bytes before dialing and cannot loosen on rematch" {
    const t = std.testing;
    const s = try t.allocator.create(Scheduler);
    defer t.allocator.destroy(s);
    s.* = .{ .admission_dir = "/tmp" };
    var h = TestReceipts{};
    defer s.deinit(&h);
    const raw = "POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 2\r\nExpect: 100-continue\r\n\r\n";
    const admission: Admission = .{ .started = .{ .nanoseconds = 1 }, .epoch_ns = 0 };
    var route = http.proxy.ProxyRoute{ .admission_target = @as([16]u8, @splat(1)), .max_body_bytes = 1 };
    try route.path_prefix.set("/");
    var ev = Event{ .conn_id = 1, .slot_idx = 0, .raw_len = raw.len, .now_ns = 1, .body_streaming = true, .content_length = 2 };
    try t.expectError(error.RequestTooLarge, s.submit(&route, @splat(1), ev, .POST, raw, null, false, admission));
    const buffered = "POST / HTTP/1.1\r\nHost: test\r\n\r\nab";
    try t.expectError(error.RequestTooLarge, s.submit(&route, @splat(1), .{ .conn_id = 2, .slot_idx = 0, .raw_len = buffered.len, .now_ns = 1, .stream_id = 1 }, .POST, buffered, null, false, admission));
    try t.expect(!s.busy() and s.pool.empty());
    try t.expectEqual(0, s.dial_attempt);
    route.max_body_bytes = 2;
    ev.stream_id = 1;
    try s.submit(&route, @splat(1), ev, .POST, raw, null, false, admission);
    route.max_body_bytes = null;
    h.next_route = .{ .route = route, .request = try RequestView.parse(raw) };
    s.preparePublication(2, @splat(2), &h);
    const lane = for (&s.lanes) |*l| {
        if (l.busy()) break l;
    } else return error.MissingLane;
    try t.expectEqual(2, lane.pending[lane.oldestUnassigned().?].?.body_remaining);
    h.next_route.?.route.max_body_bytes = 0;
    s.preparePublication(3, @splat(3), &h);
    try t.expectEqual(413, h.status[1]);
    try t.expect(!s.busy() and s.pool.empty());
    try t.expectEqual(0, s.dial_attempt);
}

test "fragmented uploads stop before forwarding an excess byte or a clean terminator" {
    const Driver = struct {
        sent: [64]u8 = undefined,
        len: usize = 0,

        fn start(_: *@This(), _: *Lane, conn: *UpstreamConn, index: usize, now: i64) !void {
            conn.resetTransfer(index, now);
            conn.phase = .writing;
        }
        fn prepareRead(_: *@This(), _: *Lane, _: *UpstreamConn, _: *const Job) !bool {
            return true;
        }
        fn send(self: *@This(), _: *Lane, _: *UpstreamConn, data: []const u8) SendOutcome {
            @memcpy(self.sent[self.len..][0..data.len], data);
            self.len += data.len;
            return .{ .bytes = data.len };
        }
        fn recv(_: *@This(), _: *Lane, _: *UpstreamConn, _: []u8) RecvOutcome {
            return .would_block;
        }
    };
    const t = std.testing;
    const s = try t.allocator.create(Scheduler);
    defer t.allocator.destroy(s);
    s.* = .{};
    const raw = "POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n";
    const admission: Admission = .{ .started = .{ .nanoseconds = 1 }, .epoch_ns = 0 };
    var route = http.proxy.ProxyRoute{};
    try route.upstream_host.set("127.0.0.1");
    try route.path_prefix.set("/");
    for ([_]u64{ 0, 1, 2 }) |limit| {
        var driver = Driver{};
        var h = TestReceipts{ .available = 1 };
        defer s.deinit(&h);
        route.max_body_bytes = limit;
        try s.submit(&route, @splat(0), .{ .conn_id = 1, .slot_idx = 0, .raw_len = raw.len, .now_ns = 1, .body_streaming = true }, .POST, raw, null, false, admission);
        s.tickWith(1, @splat(0), &driver, &h);
        h.available = 2;
        s.tickWith(2, @splat(0), &driver, &h);
        const expected: []const u8 = switch (limit) {
            0 => "",
            1 => "1\r\na\r\n",
            else => "1\r\na\r\n1\r\nb\r\n0\r\n\r\n",
        };
        try t.expectEqualStrings(expected, driver.sent[0..driver.len]);
        if (limit < 2) {
            try t.expectEqual(413, h.status[1]);
            try t.expectEqual(1, h.count[1]);
            try t.expect(!s.busy() and s.pool.empty());
        } else try t.expect(s.busy() and h.count[1] == 0);
    }
}

test "Scheduler streams 16 MiB fixed-length and 16 MiB chunked request uploads over live loopback with backpressure and keep-alive reuse" {
    const io = std.testing.io;
    const total_bytes: usize = 16 * 1024 * 1024;

    var want_fixed_hasher = std.hash.Wyhash.init(0x1111);
    var want_chunked_hasher = std.hash.Wyhash.init(0x2222);
    {
        var pat: [4096]u8 = undefined;
        var off: usize = 0;
        while (off < total_bytes) : (off += pat.len) {
            for (&pat, 0..) |*b, i| b.* = @truncate(((off + i) *% 37) +% 11);
            want_fixed_hasher.update(&pat);
            for (&pat, 0..) |*b, i| b.* = @truncate(((off + i) *% 53) +% 29);
            want_chunked_hasher.update(&pat);
        }
    }
    const want_fixed_digest = want_fixed_hasher.final();
    const want_chunked_digest = want_chunked_hasher.final();

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
    defer listener.close(io);
    const port = listener.bound_addr.port;

    const UpstreamStats = struct {
        accepts: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
        fixed_bytes: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
        fixed_digest: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
        chunked_bytes: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
        chunked_digest: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    };
    var stats = UpstreamStats{};
    var stop_flag = std.atomic.Value(bool).init(false);

    const ServerArgs = struct {
        io: std.Io,
        listener: *core_io.os_driver.TcpListener,
        stop: *std.atomic.Value(bool),
        stats: *UpstreamStats,
    };
    const serverFn = struct {
        fn run(args: ServerArgs) void {
            var srv_opt: ?core_io.os_driver.TcpStream = null;
            while (!args.stop.load(.acquire)) {
                if (args.listener.acceptIfReady() catch null) |s| {
                    srv_opt = s;
                    break;
                }
                args.io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
            }
            var srv = srv_opt orelse return;
            defer srv.close(args.io);
            srv.setTimeouts(10_000, 10_000);
            _ = args.stats.accepts.fetchAdd(1, .acq_rel);

            // Handle 2 keep-alive requests on the same upstream TCP connection:
            // Request 1: 16 MiB Content-Length upload
            // Request 2: 16 MiB Transfer-Encoding: chunked upload
            var buf: [16384]u8 = undefined;
            var len: usize = 0;
            for (0..2) |req_idx| {
                var head_end: ?usize = null;
                while (head_end == null) {
                    if (std.mem.indexOf(u8, buf[0..len], "\r\n\r\n")) |idx| {
                        head_end = idx + 4;
                        break;
                    }
                    if (len >= buf.len) return;
                    const n = srv.read(args.io, buf[len..]) catch return;
                    if (n == 0) return;
                    len += n;
                }
                const parsed = wire.parseHttp1Head(buf[0..head_end.?]) catch return;
                const body_start = head_end.?;
                var rem_start: usize = body_start;
                var h = std.hash.Wyhash.init(if (req_idx == 0) 0x1111 else 0x2222);
                var got: usize = 0;

                if (parsed.chunked) {
                    var dec = wire.ChunkedDecoder{};
                    var dec_tmp: [8192]u8 = undefined;
                    while (!dec.isDone()) {
                        if (rem_start < len) {
                            const step = dec.feed(buf[rem_start..len], &dec_tmp) catch return;
                            rem_start += step.consumed;
                            if (step.written > 0) {
                                h.update(dec_tmp[0..step.written]);
                                got += step.written;
                            }
                            if (rem_start == len) {
                                rem_start = 0;
                                len = 0;
                            } else if (step.consumed == 0 and step.written == 0) {
                                const rem = len - rem_start;
                                std.mem.copyForwards(u8, buf[0..rem], buf[rem_start..len]);
                                rem_start = 0;
                                len = rem;
                                const n = srv.read(args.io, buf[len..]) catch return;
                                if (n == 0) return;
                                len += n;
                            }
                        } else {
                            rem_start = 0;
                            len = 0;
                            const n = srv.read(args.io, &buf) catch return;
                            if (n == 0) return;
                            len = n;
                        }
                    }
                    args.stats.chunked_bytes.store(got, .release);
                    args.stats.chunked_digest.store(h.final(), .release);
                } else {
                    const cl: usize = @intCast(parsed.content_length orelse 0);
                    while (got < cl) {
                        if (rem_start < len) {
                            const take = @min(len - rem_start, cl - got);
                            h.update(buf[rem_start .. rem_start + take]);
                            got += take;
                            rem_start += take;
                            if (rem_start == len) {
                                rem_start = 0;
                                len = 0;
                            }
                        } else {
                            rem_start = 0;
                            len = 0;
                            const n = srv.read(args.io, &buf) catch return;
                            if (n == 0) return;
                            len = n;
                        }
                    }
                    args.stats.fixed_bytes.store(got, .release);
                    args.stats.fixed_digest.store(h.final(), .release);
                }

                if (rem_start < len) {
                    const rem = len - rem_start;
                    std.mem.copyForwards(u8, buf[0..rem], buf[rem_start..len]);
                    len = rem;
                } else {
                    len = 0;
                }

                srv.writeAll(args.io, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok") catch return;
            }
        }
    }.run;

    var server_thread = try std.Thread.spawn(.{}, serverFn, .{ServerArgs{
        .io = io,
        .listener = &listener,
        .stop = &stop_flag,
        .stats = &stats,
    }});
    defer {
        stop_flag.store(true, .release);
        server_thread.join();
    }

    const UploadSource = struct {
        total: usize,
        sent: usize = 0,
        mul: usize,
        add: usize,
        status: u16 = 0,
        done: bool = false,
        aborted: bool = false,
        failed: u16 = 0,
        backpressure_pauses: u32 = 0,
        tick_count: u32 = 0,

        fn live(_: *@This(), _: Event) bool {
            return true;
        }
        fn readRequestBody(self: *@This(), _: *const Job, dst: []u8) http.stream_pump.RequestBodyRead {
            self.tick_count +|= 1;
            if (self.sent >= self.total) return .eof;
            // Periodically return would_block to exercise non-blocking downstream pacing.
            if ((self.tick_count % 7) == 0) {
                self.backpressure_pauses +|= 1;
                return .would_block;
            }
            const n = @min(dst.len, self.total - self.sent);
            for (0..n) |i| dst[i] = @truncate(((self.sent + i) *% self.mul) +% self.add);
            self.sent += n;
            return .{ .bytes = n };
        }
        fn beginStream(self: *@This(), _: *const Job, head: ResponseHead) !void {
            self.status = head.status;
        }
        fn canPush(_: *@This(), _: *const Job) bool {
            return true;
        }
        fn pushBody(_: *@This(), _: *const Job, data: []const u8) !usize {
            return data.len;
        }
        fn finishStream(self: *@This(), _: *const Job) void {
            self.done = true;
        }
        fn abortStream(self: *@This(), _: *const Job) void {
            self.aborted = true;
        }
        fn complete(self: *@This(), _: *const Job, result: Result) void {
            switch (result) {
                .canceled => self.aborted = true,
                .failed => |st| self.failed = st,
            }
        }
    };

    const sched = try std.testing.allocator.create(Scheduler);
    defer std.testing.allocator.destroy(sched);
    sched.* = .{};

    var route = http.proxy.ProxyRoute{ .upstream_port = port };
    try route.upstream_host.set("127.0.0.1");
    try route.path_prefix.set("/");
    const gen: [34]u8 = @splat(0);

    // 1. 16 MiB fixed Content-Length streamed upload
    var src1 = UploadSource{ .total = total_bytes, .mul = 37, .add = 11 };
    defer sched.deinit(&src1);
    const raw1 = "POST /upload-fixed HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 16777216\r\n\r\n";
    const start1 = std.Io.Clock.awake.now(io);
    try sched.submit(&route, gen, .{
        .conn_id = 1,
        .slot_idx = 0,
        .raw_len = raw1.len,
        .now_ns = @intCast(@max(0, start1.nanoseconds)),
        .body_streaming = true,
        .content_length = total_bytes,
    }, .POST, raw1, null, false, .{ .started = start1, .epoch_ns = 0 });

    const deadline1 = start1.nanoseconds + 10 * std.time.ns_per_s;
    while (!src1.done and !src1.aborted and src1.failed == 0 and std.Io.Clock.awake.now(io).nanoseconds < deadline1) {
        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
        const before = src1.sent;
        sched.tick(now_ns, gen, &src1);
        if (!src1.done and src1.sent == before) {
            io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
        }
    }
    try std.testing.expect(src1.done);
    try std.testing.expect(!src1.aborted);
    try std.testing.expectEqual(@as(u16, 0), src1.failed);
    try std.testing.expectEqual(@as(u16, 200), src1.status);
    try std.testing.expectEqual(total_bytes, stats.fixed_bytes.load(.acquire));
    try std.testing.expectEqual(want_fixed_digest, stats.fixed_digest.load(.acquire));
    try std.testing.expect(src1.backpressure_pauses > 0);

    // 2. 16 MiB chunked streamed upload reusing the same upstream keep-alive connection
    var src2 = UploadSource{ .total = total_bytes, .mul = 53, .add = 29 };
    const raw2 = "POST /upload-chunked HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n";
    const start2 = std.Io.Clock.awake.now(io);
    try sched.submit(&route, gen, .{
        .conn_id = 2,
        .slot_idx = 1,
        .raw_len = raw2.len,
        .now_ns = @intCast(@max(0, start2.nanoseconds)),
        .body_streaming = true,
        .content_length = null,
    }, .POST, raw2, null, false, .{ .started = start2, .epoch_ns = 0 });

    const deadline2 = start2.nanoseconds + 10 * std.time.ns_per_s;
    while (!src2.done and !src2.aborted and src2.failed == 0 and std.Io.Clock.awake.now(io).nanoseconds < deadline2) {
        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
        const before = src2.sent;
        sched.tick(now_ns, gen, &src2);
        if (!src2.done and src2.sent == before) {
            io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
        }
    }
    try std.testing.expect(src2.done);
    try std.testing.expect(!src2.aborted);
    try std.testing.expectEqual(@as(u16, 0), src2.failed);
    try std.testing.expectEqual(@as(u16, 200), src2.status);
    try std.testing.expectEqual(total_bytes, stats.chunked_bytes.load(.acquire));
    try std.testing.expectEqual(want_chunked_digest, stats.chunked_digest.load(.acquire));
    try std.testing.expectEqual(@as(u32, 1), stats.accepts.load(.acquire));
}

test "origin_queue relays 100 Continue during writing_body and handles early 413 final response without socket reuse" {
    const Pair = @import("core_io").SimStreamPair;

    // Part 1: Expect: 100-continue — client holds body until sendContinue fires.
    {
        var storage: [8192]u8 = undefined;
        var pair = try Pair.init(&storage);
        const Driver = struct {
            pair: *Pair,
            fn start(_: *@This(), _: *Lane, conn: *UpstreamConn, index: usize, now: i64) !void {
                conn.resetTransfer(index, now);
                conn.phase = .writing;
            }
            fn prepareRead(self: *@This(), _: *Lane, _: *UpstreamConn, job: *const Job) !bool {
                _ = self.pair.endpoint(.a).write(job.forwarded) catch return false;
                return true;
            }
            fn send(self: *@This(), _: *Lane, _: *UpstreamConn, data: []const u8) SendOutcome {
                const n = self.pair.endpoint(.a).write(data) catch return .would_block;
                return .{ .bytes = n };
            }
            fn recv(self: *@This(), _: *Lane, _: *UpstreamConn, dst: []u8) RecvOutcome {
                const n = self.pair.endpoint(.a).read(dst) catch return .would_block;
                if (n == 0) return .eof;
                return .{ .bytes = n };
            }
        };
        const Handoff = struct {
            got_continue: bool = false,
            sent: usize = 0,
            payload: []const u8 = "hello-after-100",
            status: u16 = 0,
            done: bool = false,
            aborted_req: bool = false,
            failed: u16 = 0,

            fn live(_: *@This(), _: Event) bool {
                return true;
            }
            pub fn sendContinue(self: *@This(), _: *const Job) void {
                self.got_continue = true;
            }
            fn readRequestBody(self: *@This(), _: *const Job, dst: []u8) http.stream_pump.RequestBodyRead {
                if (!self.got_continue) return .would_block;
                if (self.sent >= self.payload.len) return .eof;
                const n = @min(dst.len, self.payload.len - self.sent);
                @memcpy(dst[0..n], self.payload[self.sent .. self.sent + n]);
                self.sent += n;
                return .{ .bytes = n };
            }
            pub fn abortRequestBody(self: *@This(), _: *const Job) void {
                self.aborted_req = true;
            }
            fn beginStream(self: *@This(), _: *const Job, head: ResponseHead) !void {
                self.status = head.status;
            }
            fn canPush(_: *@This(), _: *const Job) bool {
                return true;
            }
            fn pushBody(_: *@This(), _: *const Job, data: []const u8) !usize {
                return data.len;
            }
            fn finishStream(self: *@This(), _: *const Job) void {
                self.done = true;
            }
            fn abortStream(_: *@This(), _: *const Job) void {}
            fn complete(self: *@This(), _: *const Job, result: Result) void {
                if (result == .failed) self.failed = result.failed;
            }
        };

        const sched = try std.testing.allocator.create(Scheduler);
        defer std.testing.allocator.destroy(sched);
        sched.* = .{};
        var route = http.proxy.ProxyRoute{ .upstream_port = 8100 };
        try route.upstream_host.set("127.0.0.1");
        const ev = Event{ .conn_id = 1, .slot_idx = 0, .raw_len = 0, .now_ns = 10, .body_streaming = true, .content_length = 15 };
        try sched.submit(&route, @splat(0), ev, .POST, "POST /up HTTP/1.1\r\nHost: test\r\nExpect: 100-continue\r\nContent-Length: 15\r\n\r\n", null, false, .{ .started = .{ .nanoseconds = 0 }, .epoch_ns = 0 });

        var drv = Driver{ .pair = &pair };
        var h = Handoff{};
        // Tick 1: sends head, client blocks waiting for 100 Continue.
        sched.tickWith(20, @splat(0), &drv, &h);
        try std.testing.expect(!h.got_continue);
        try std.testing.expect(!h.done);

        // Origin reads head and sends 100 Continue.
        var origin_rx: [1024]u8 = undefined;
        const n_head = try pair.endpoint(.b).read(&origin_rx);
        try std.testing.expect(std.mem.indexOf(u8, origin_rx[0..n_head], "Expect: 100-continue") != null);
        _ = try pair.endpoint(.b).write("HTTP/1.1 100 Continue\r\n\r\n");

        // Tick 2: relays 100 Continue; Tick 3: client sends body to origin.
        sched.tickWith(30, @splat(0), &drv, &h);
        try std.testing.expect(h.got_continue);
        sched.tickWith(40, @splat(0), &drv, &h);
        const n_body = try pair.endpoint(.b).read(&origin_rx);
        try std.testing.expectEqualStrings("hello-after-100", origin_rx[0..n_body]);

        // Origin sends 200 OK.
        _ = try pair.endpoint(.b).write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        sched.tickWith(50, @splat(0), &drv, &h);
        try std.testing.expect(h.done);
        try std.testing.expectEqual(@as(u16, 200), h.status);
        try std.testing.expectEqual(@as(u16, 0), h.failed);
        try std.testing.expect(!h.aborted_req);
    }

    // Part 2: Early final 413 response while upload write would block -> abort downstream, relay 413, no reuse.
    {
        var storage: [8192]u8 = undefined;
        var pair = try Pair.init(&storage);
        const Driver = struct {
            pair: *Pair,
            block_sends: bool = true,
            fn start(_: *@This(), _: *Lane, conn: *UpstreamConn, index: usize, now: i64) !void {
                conn.resetTransfer(index, now);
                conn.phase = .writing;
            }
            fn prepareRead(_: *@This(), _: *Lane, _: *UpstreamConn, _: *const Job) !bool {
                return true;
            }
            fn send(self: *@This(), _: *Lane, _: *UpstreamConn, data: []const u8) SendOutcome {
                if (self.block_sends) return .would_block;
                return .{ .bytes = data.len };
            }
            fn recv(self: *@This(), _: *Lane, _: *UpstreamConn, dst: []u8) RecvOutcome {
                const n = self.pair.endpoint(.a).read(dst) catch return .would_block;
                if (n == 0) return .eof;
                return .{ .bytes = n };
            }
        };
        const Handoff = struct {
            status: u16 = 0,
            done: bool = false,
            aborted_req: bool = false,
            failed: u16 = 0,

            fn live(_: *@This(), _: Event) bool {
                return true;
            }
            fn readRequestBody(_: *@This(), _: *const Job, dst: []u8) http.stream_pump.RequestBodyRead {
                @memset(dst[0..64], 'X');
                return .{ .bytes = 64 };
            }
            pub fn abortRequestBody(self: *@This(), _: *const Job) void {
                self.aborted_req = true;
            }
            fn beginStream(self: *@This(), _: *const Job, head: ResponseHead) !void {
                self.status = head.status;
            }
            fn canPush(_: *@This(), _: *const Job) bool {
                return true;
            }
            fn pushBody(_: *@This(), _: *const Job, data: []const u8) !usize {
                return data.len;
            }
            fn finishStream(self: *@This(), _: *const Job) void {
                self.done = true;
            }
            fn abortStream(_: *@This(), _: *const Job) void {}
            fn complete(self: *@This(), _: *const Job, result: Result) void {
                if (result == .failed) self.failed = result.failed;
            }
        };

        const sched = try std.testing.allocator.create(Scheduler);
        defer std.testing.allocator.destroy(sched);
        sched.* = .{};
        var route = http.proxy.ProxyRoute{ .upstream_port = 8101 };
        try route.upstream_host.set("127.0.0.1");
        const ev = Event{ .conn_id = 2, .slot_idx = 0, .raw_len = 0, .now_ns = 10, .body_streaming = true, .content_length = 1024 * 1024 };
        try sched.submit(&route, @splat(0), ev, .POST, "POST /big HTTP/1.1\r\nHost: test\r\nContent-Length: 1048576\r\n\r\n", null, false, .{ .started = .{ .nanoseconds = 0 }, .epoch_ns = 0 });

        // Origin replies 413 immediately even with keep-alive header.
        _ = try pair.endpoint(.b).write("HTTP/1.1 413 Payload Too Large\r\nContent-Length: 8\r\nConnection: keep-alive\r\n\r\ntoo-big!");

        var drv = Driver{ .pair = &pair };
        var h = Handoff{};
        sched.tickWith(20, @splat(0), &drv, &h);
        try std.testing.expect(h.done);
        try std.testing.expect(h.aborted_req);
        try std.testing.expectEqual(@as(u16, 413), h.status);
        try std.testing.expectEqual(@as(u16, 0), h.failed);
        // Upstream socket must have been closed (not reusable) because upload was cut short.
        var saw_aborted_conn = false;
        for (&sched.lanes) |*l| {
            if (!l.assigned) continue;
            for (&l.conns) |*c| {
                if (c.req_aborted_early) {
                    saw_aborted_conn = true;
                    try std.testing.expect(c.fd == null);
                }
            }
        }
        try std.testing.expect(saw_aborted_conn);
    }

    // Part 3: Live loopback verification that early 413 with Connection: keep-alive closes the open socket
    // and forces a fresh TCP accept on the subsequent request (accepts == 2).
    {
        const io = std.testing.io;
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);
        const port = listener.bound_addr.port;

        var stop_flag = std.atomic.Value(bool).init(false);
        var accepts = std.atomic.Value(u32).init(0);
        const Args = struct {
            io: std.Io,
            listener: *core_io.os_driver.TcpListener,
            stop: *std.atomic.Value(bool),
            accepts: *std.atomic.Value(u32),
        };
        const srv_thread = try std.Thread.spawn(.{}, struct {
            fn run(args: Args) void {
                var served: u32 = 0;
                while (!args.stop.load(.acquire) and served < 2) {
                    const s_opt = args.listener.acceptIfReady() catch null;
                    if (s_opt == null) {
                        args.io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
                        continue;
                    }
                    var srv = s_opt.?;
                    defer srv.close(args.io);
                    srv.setTimeouts(2_000, 2_000);
                    const idx = args.accepts.fetchAdd(1, .acq_rel);
                    var buf: [2048]u8 = undefined;
                    _ = srv.read(args.io, &buf) catch continue;
                    if (idx == 0) {
                        // Early 413 with keep-alive while client still has 1 MiB body to send.
                        srv.writeAll(args.io, "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\nfull") catch {};
                        args.io.sleep(std.Io.Duration.fromMilliseconds(20), .awake) catch {};
                    } else {
                        srv.writeAll(args.io, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok") catch {};
                    }
                    served += 1;
                }
            }
        }.run, .{Args{ .io = io, .listener = &listener, .stop = &stop_flag, .accepts = &accepts }});
        defer {
            stop_flag.store(true, .release);
            srv_thread.join();
        }

        const Handoff = struct {
            status: u16 = 0,
            done: bool = false,
            aborted_req: bool = false,
            failed: u16 = 0,
            fn live(_: *@This(), _: Event) bool {
                return true;
            }
            fn readRequestBody(_: *@This(), _: *const Job, _: []u8) http.stream_pump.RequestBodyRead {
                return .would_block;
            }
            pub fn abortRequestBody(self: *@This(), _: *const Job) void {
                self.aborted_req = true;
            }
            fn beginStream(self: *@This(), _: *const Job, head: ResponseHead) !void {
                self.status = head.status;
            }
            fn canPush(_: *@This(), _: *const Job) bool {
                return true;
            }
            fn pushBody(_: *@This(), _: *const Job, data: []const u8) !usize {
                return data.len;
            }
            fn finishStream(self: *@This(), _: *const Job) void {
                self.done = true;
            }
            fn abortStream(_: *@This(), _: *const Job) void {}
            fn complete(self: *@This(), _: *const Job, result: Result) void {
                if (result == .failed) self.failed = result.failed;
            }
        };

        const sched = try std.testing.allocator.create(Scheduler);
        defer std.testing.allocator.destroy(sched);
        sched.* = .{};
        var route = http.proxy.ProxyRoute{ .upstream_port = port };
        try route.upstream_host.set("127.0.0.1");
        const gen: [34]u8 = @splat(0);

        // Request 1: streamed upload that receives early 413 with Connection: keep-alive.
        var h1 = Handoff{};
        defer sched.deinit(&h1);
        const t1 = std.Io.Clock.awake.now(io);
        const raw1 = "POST /big HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 1048576\r\n\r\n";
        try sched.submit(&route, gen, .{ .conn_id = 10, .slot_idx = 0, .raw_len = raw1.len, .now_ns = @intCast(@max(0, t1.nanoseconds)), .body_streaming = true, .content_length = 1048576 }, .POST, raw1, null, false, .{ .started = t1, .epoch_ns = 0 });
        for (0..300) |_| {
            const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
            sched.tick(now_ns, gen, &h1);
            if (h1.done or h1.failed != 0) break;
            io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
        }
        try std.testing.expect(h1.done);
        try std.testing.expect(h1.aborted_req);
        try std.testing.expectEqual(@as(u16, 413), h1.status);

        // Request 2: must open a fresh TCP connection (accepts == 2) rather than reusing the aborted one.
        var h2 = Handoff{};
        const t2 = std.Io.Clock.awake.now(io);
        const raw2 = "GET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        try sched.submit(&route, gen, .{ .conn_id = 11, .slot_idx = 1, .raw_len = raw2.len, .now_ns = @intCast(@max(0, t2.nanoseconds)) }, .GET, raw2, null, false, .{ .started = t2, .epoch_ns = 0 });
        for (0..300) |_| {
            const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
            sched.tick(now_ns, gen, &h2);
            if (h2.done or h2.failed != 0) break;
            io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
        }
        try std.testing.expect(h2.done);
        try std.testing.expectEqual(@as(u16, 200), h2.status);
        try std.testing.expectEqual(@as(u32, 2), accepts.load(.acquire));
    }
}

test "origin_queue upgrades allow_websocket routes on valid 101, relays bidirectional tunnel with coalesced bytes, and rejects bad 101 or h2" {
    const Pair = @import("core_io").SimStreamPair;

    const Driver = struct {
        pair: *Pair,
        captured_req: [1024]u8 = @splat(0),
        captured_len: usize = 0,

        fn start(_: *@This(), _: *Lane, conn: *UpstreamConn, index: usize, now: i64) !void {
            conn.resetTransfer(index, now);
            conn.phase = .writing;
        }

        fn prepareRead(self: *@This(), _: *Lane, conn: *UpstreamConn, job: *const Job) !bool {
            const n = @min(job.forwarded.len, self.captured_req.len);
            @memcpy(self.captured_req[0..n], job.forwarded[0..n]);
            self.captured_len = n;
            conn.written = job.forwarded.len;
            return true;
        }

        fn send(self: *@This(), _: *Lane, _: *UpstreamConn, data: []const u8) SendOutcome {
            const n = self.pair.endpoint(.a).write(data) catch return .would_block;
            return .{ .bytes = n };
        }

        fn recv(self: *@This(), _: *Lane, _: *UpstreamConn, dst: []u8) RecvOutcome {
            const n = self.pair.endpoint(.a).read(dst) catch return .would_block;
            if (n == 0) return .eof;
            return .{ .bytes = n };
        }
    };

    const TunnelHandoff = struct {
        live_flag: bool = true,
        tunnel_started: bool = false,
        tunnel_finished: bool = false,
        tunnel_aborted: bool = false,
        failed_status: u16 = 0,
        http_status: u16 = 0,
        down_head: [512]u8 = @splat(0),
        down_head_len: usize = 0,
        down_bytes: [512]u8 = @splat(0),
        down_len: usize = 0,
        client_in: [256]u8 = @splat(0),
        client_in_off: usize = 0,
        client_in_len: usize = 0,
        client_eof: bool = false,

        pub fn live(self: *@This(), _: Event) bool {
            return self.live_flag;
        }
        pub fn beginStream(self: *@This(), _: *const Job, head: ResponseHead) !void {
            self.http_status = head.status;
        }
        pub fn canPush(_: *@This(), _: *const Job) bool {
            return true;
        }
        pub fn pushBody(_: *@This(), _: *const Job, data: []const u8) !usize {
            return data.len;
        }
        pub fn finishStream(_: *@This(), _: *const Job) void {}
        pub fn abortStream(_: *@This(), _: *const Job) void {}
        pub fn complete(self: *@This(), _: *const Job, res: Result) void {
            if (res == .failed) self.failed_status = res.failed;
        }
        pub fn readRequestBody(_: *@This(), _: *const Job, _: []u8) http.stream_pump.RequestBodyRead {
            return .eof;
        }
        pub fn beginTunnel(self: *@This(), _: *const Job, raw_head: []const u8) !void {
            const n = @min(raw_head.len, self.down_head.len);
            @memcpy(self.down_head[0..n], raw_head[0..n]);
            self.down_head_len = n;
            self.tunnel_started = true;
        }
        pub fn canWriteTunnel(_: *@This(), _: *const Job) bool {
            return true;
        }
        pub fn writeTunnelBytes(self: *@This(), _: *const Job, data: []const u8) !usize {
            const avail = self.down_bytes.len - self.down_len;
            const n = @min(avail, data.len);
            @memcpy(self.down_bytes[self.down_len .. self.down_len + n], data[0..n]);
            self.down_len += n;
            return n;
        }
        pub fn readTunnelBytes(self: *@This(), _: *const Job, dst: []u8) http.stream_pump.RequestBodyRead {
            if (self.client_in_off < self.client_in_len) {
                const n = @min(self.client_in_len - self.client_in_off, dst.len);
                @memcpy(dst[0..n], self.client_in[self.client_in_off .. self.client_in_off + n]);
                self.client_in_off += n;
                return .{ .bytes = n };
            }
            return if (self.client_eof) .eof else .would_block;
        }
        pub fn finishTunnel(self: *@This(), _: *const Job) void {
            self.tunnel_finished = true;
        }
        pub fn abortTunnel(self: *@This(), _: *const Job) void {
            self.tunnel_aborted = true;
        }
    };

    const ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
    const accept: [28]u8 = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=".*;
    const req =
        "GET /ws HTTP/1.1\r\nHost: ws.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ++
        "Sec-WebSocket-Key: " ++ ws_key ++ "\r\nSec-WebSocket-Version: 13\r\n\r\n";

    var route = http.proxy.ProxyRoute{ .upstream_port = 9010, .allow_websocket = true };
    try route.upstream_host.set("127.0.0.1");
    try route.path_prefix.set("/");

    const gen: [34]u8 = @splat('a');

    // 1. HTTP/2 stream_id > 0 cannot perform HTTP/1.1 WebSocket upgrade.
    {
        const sched = try std.testing.allocator.create(Scheduler);
        defer std.testing.allocator.destroy(sched);
        sched.* = .{};
        const h2_ev = Event{ .conn_id = 1, .slot_idx = 0, .stream_id = 1, .raw_len = @intCast(req.len), .now_ns = 1_000 };
        try std.testing.expectError(error.InvalidRequest, sched.submit(&route, gen, h2_ev, .GET, req, null, false, .{ .started = .{ .nanoseconds = 0 }, .epoch_ns = 0 }));
    }

    // 2. Valid 101 + coalesced upstream payload + client-to-upstream payload + clean EOF close.
    {
        var pair_mem: [4096]u8 = undefined;
        var pair = try Pair.init(&pair_mem);
        var driver = Driver{ .pair = &pair };
        var handoff = TunnelHandoff{};
        const sched = try std.testing.allocator.create(Scheduler);
        defer std.testing.allocator.destroy(sched);
        sched.* = .{};
        const peer = core_io.Address.fromPeer(.{ .ip6 = try std.Io.net.Ip6Address.parse("2001:db8::9", 51515) });
        const ev = Event{ .conn_id = 2, .slot_idx = 0, .stream_id = 0, .raw_len = @intCast(req.len), .now_ns = 1_000, .peer_addr = peer };
        try sched.submit(&route, gen, ev, .GET, req, null, false, .{ .started = .{ .nanoseconds = 0 }, .epoch_ns = 0 });

        var up_resp: [256]u8 = undefined;
        const up_101 = try std.fmt.bufPrint(
            &up_resp,
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\n\r\nCOALESCED-UP",
            .{accept},
        );
        _ = try pair.endpoint(.b).write(up_101);
        @memcpy(handoff.client_in[0..10], "FROM-CLI-1");
        handoff.client_in_len = 10;

        sched.tickWith(2_000, gen, &driver, &handoff);
        inline for (.{ "X-Forwarded-For", "X-Real-IP", "Fly-Client-IP" }) |name| {
            try std.testing.expect(std.mem.indexOf(u8, driver.captured_req[0..driver.captured_len], name ++ ": 2001:db8::9\r\n") != null);
        }
        try std.testing.expect(std.mem.indexOf(u8, driver.captured_req[0..driver.captured_len], "Upgrade: websocket\r\n") != null);
        try std.testing.expect(handoff.tunnel_started);
        try std.testing.expectEqualStrings("COALESCED-UP", handoff.down_bytes[0..handoff.down_len]);

        var from_cli: [64]u8 = undefined;
        const cli_n = try pair.endpoint(.b).read(&from_cli);
        try std.testing.expectEqualStrings("FROM-CLI-1", from_cli[0..cli_n]);

        // Upstream sends more bytes then closes cleanly.
        _ = try pair.endpoint(.b).write("-MORE");
        pair.endpoint(.b).shutdownWrite();
        sched.tickWith(3_000, gen, &driver, &handoff);
        try std.testing.expect(handoff.tunnel_finished);
        try std.testing.expectEqualStrings("COALESCED-UP-MORE", handoff.down_bytes[0..handoff.down_len]);
        try std.testing.expect(!sched.busy());
    }

    // 3. Invalid Sec-WebSocket-Accept on 101 -> 502 Bad Gateway.
    {
        var pair_mem: [4096]u8 = undefined;
        var pair = try Pair.init(&pair_mem);
        var driver = Driver{ .pair = &pair };
        var handoff = TunnelHandoff{};
        const sched = try std.testing.allocator.create(Scheduler);
        defer std.testing.allocator.destroy(sched);
        sched.* = .{};
        const ev = Event{ .conn_id = 3, .slot_idx = 0, .stream_id = 0, .raw_len = @intCast(req.len), .now_ns = 1_000 };
        try sched.submit(&route, gen, ev, .GET, req, null, false, .{ .started = .{ .nanoseconds = 0 }, .epoch_ns = 0 });
        _ = try pair.endpoint(.b).write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: invalid-accept-0000000000000\r\n\r\n");
        sched.tickWith(2_000, gen, &driver, &handoff);
        try std.testing.expect(!handoff.tunnel_started);
        try std.testing.expectEqual(@as(u16, 502), handoff.failed_status);
    }

    // 4. Upstream 403 Forbidden on WS upgrade -> normal HTTP response, not tunneled.
    {
        var pair_mem: [4096]u8 = undefined;
        var pair = try Pair.init(&pair_mem);
        var driver = Driver{ .pair = &pair };
        var handoff = TunnelHandoff{};
        const sched = try std.testing.allocator.create(Scheduler);
        defer std.testing.allocator.destroy(sched);
        sched.* = .{};
        const ev = Event{ .conn_id = 4, .slot_idx = 0, .stream_id = 0, .raw_len = @intCast(req.len), .now_ns = 1_000 };
        try sched.submit(&route, gen, ev, .GET, req, null, false, .{ .started = .{ .nanoseconds = 0 }, .epoch_ns = 0 });
        _ = try pair.endpoint(.b).write("HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\ndenied");
        sched.tickWith(2_000, gen, &driver, &handoff);
        try std.testing.expect(!handoff.tunnel_started);
        try std.testing.expectEqual(@as(u16, 403), handoff.http_status);
    }

    // 5. allow_websocket=false strips Upgrade and rejects unexpected 101 with 502.
    {
        var no_ws_route = route;
        no_ws_route.allow_websocket = false;
        var pair_mem: [4096]u8 = undefined;
        var pair = try Pair.init(&pair_mem);
        var driver = Driver{ .pair = &pair };
        var handoff = TunnelHandoff{};
        const sched = try std.testing.allocator.create(Scheduler);
        defer std.testing.allocator.destroy(sched);
        sched.* = .{};
        const peer = core_io.Address.fromPeer(.{ .ip6 = try std.Io.net.Ip6Address.parse("2001:db8::9", 51515) });
        const ev = Event{ .conn_id = 5, .slot_idx = 0, .stream_id = 0, .raw_len = @intCast(req.len), .now_ns = 1_000, .peer_addr = peer };
        try sched.submit(&no_ws_route, gen, ev, .GET, req, null, false, .{ .started = .{ .nanoseconds = 0 }, .epoch_ns = 0 });
        _ = try pair.endpoint(.b).write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n");
        sched.tickWith(2_000, gen, &driver, &handoff);
        inline for (.{ "X-Forwarded-For", "X-Real-IP", "Fly-Client-IP" }) |name| {
            try std.testing.expect(std.mem.indexOf(u8, driver.captured_req[0..driver.captured_len], name ++ ": 2001:db8::9\r\n") != null);
        }
        try std.testing.expect(std.mem.indexOf(u8, driver.captured_req[0..driver.captured_len], "Upgrade:") == null);
        try std.testing.expect(!handoff.tunnel_started);
        try std.testing.expectEqual(@as(u16, 502), handoff.failed_status);
    }
}

test "Scheduler WebSocket tunnel drains staged bytes on half-close, reserves HTTP capacity, and caps shutdown drain deadline" {
    const gen: [34]u8 = @splat('B');
    const cfg = try http.proxy.ProxyConfig.parseJson(
        \\{"routes":[{"host":"ws.example.com","path_prefix":"/","upstream_host":"127.0.0.1","upstream_port":9091,"allow_websocket":true}]}
    );
    var route = cfg.matchRoute("ws.example.com", "/chat").?.*;
    route.timeout_ms = 1_000;
    const ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
    const req =
        "GET /chat HTTP/1.1\r\nHost: ws.example.com\r\nUpgrade: websocket\r\n" ++
        "Connection: Upgrade\r\nSec-WebSocket-Key: " ++ ws_key ++ "\r\nSec-WebSocket-Version: 13\r\n\r\n";

    // 1. Client EOF does not drop staged origin bytes while downstream write is backpressured.
    {
        const BackpressureDriver = struct {
            sent_101: bool = false,
            fn start(_: *@This(), _: *Lane, conn: *UpstreamConn, index: usize, now: i64) !void {
                conn.resetTransfer(index, now);
                conn.phase = .reading;
            }
            fn prepareRead(_: *@This(), _: *Lane, _: *UpstreamConn, _: *const Job) !bool {
                return true;
            }
            fn recv(self: *@This(), _: *Lane, _: *UpstreamConn, dst: []u8) RecvOutcome {
                if (!self.sent_101) {
                    self.sent_101 = true;
                    const msg = std.fmt.bufPrint(
                        dst,
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\nORIGIN-STAGED",
                        .{},
                    ) catch return .err;
                    return .{ .bytes = msg.len };
                }
                return .would_block;
            }
            fn send(_: *@This(), _: *Lane, _: *UpstreamConn, data: []const u8) SendOutcome {
                return .{ .bytes = data.len };
            }
        };
        const BackpressureHandoff = struct {
            allow_down_write: bool = false,
            client_eof: bool = true,
            down_buf: [64]u8 = @splat(0),
            down_len: usize = 0,
            finished: bool = false,
            pub fn live(_: *@This(), _: Event) bool {
                return true;
            }
            pub fn beginStream(_: *@This(), _: *const Job, _: ResponseHead) !void {}
            pub fn canPush(_: *@This(), _: *const Job) bool {
                return true;
            }
            pub fn pushBody(_: *@This(), _: *const Job, data: []const u8) !usize {
                return data.len;
            }
            pub fn finishStream(_: *@This(), _: *const Job) void {}
            pub fn abortStream(_: *@This(), _: *const Job) void {}
            pub fn complete(_: *@This(), _: *const Job, _: Result) void {}
            pub fn readRequestBody(_: *@This(), _: *const Job, _: []u8) http.stream_pump.RequestBodyRead {
                return .eof;
            }
            pub fn beginTunnel(_: *@This(), _: *const Job, _: []const u8) !void {}
            pub fn readTunnelBytes(self: *@This(), _: *const Job, _: []u8) http.stream_pump.RequestBodyRead {
                return if (self.client_eof) .eof else .would_block;
            }
            pub fn canWriteTunnel(self: *@This(), _: *const Job) bool {
                return self.allow_down_write;
            }
            pub fn writeTunnelBytes(self: *@This(), _: *const Job, data: []const u8) !usize {
                if (!self.allow_down_write) return 0;
                @memcpy(self.down_buf[self.down_len .. self.down_len + data.len], data);
                self.down_len += data.len;
                return data.len;
            }
            pub fn finishTunnel(self: *@This(), _: *const Job) void {
                self.finished = true;
            }
            pub fn abortTunnel(_: *@This(), _: *const Job) void {}
        };

        var driver = BackpressureDriver{};
        var handoff = BackpressureHandoff{};
        const sched = try std.testing.allocator.create(Scheduler);
        defer std.testing.allocator.destroy(sched);
        sched.* = .{};
        const ev = Event{ .conn_id = 10, .slot_idx = 0, .stream_id = 0, .raw_len = @intCast(req.len), .now_ns = 1_000 };
        try sched.submit(&route, gen, ev, .GET, req, null, false, .{ .started = .{ .nanoseconds = 0 }, .epoch_ns = 0 });

        // Tick 1: 101 arrives with coalesced "ORIGIN-STAGED", client reports EOF, downstream write returns 0.
        sched.tickWith(2_000, gen, &driver, &handoff);
        try std.testing.expect(!handoff.finished);
        try std.testing.expect(sched.busy());
        try std.testing.expectEqual(@as(usize, 0), handoff.down_len);

        // Shutdown deadline must be capped by timeout_ns (not 60s tunnel idle timeout).
        try std.testing.expect(sched.latestDeadline(2_000) <= 2_000 + sched.timeout_ns);

        // A successful 101 leaves the tunnel alive past the HTTP budget.
        handoff.allow_down_write = true;
        sched.tickWith(2 * std.time.ns_per_s, gen, &driver, &handoff);
        try std.testing.expect(handoff.finished);
        try std.testing.expectEqualStrings("ORIGIN-STAGED", handoff.down_buf[0..handoff.down_len]);
        try std.testing.expect(!sched.busy());
    }

    // 2. Origin EOF does not drop staged client bytes while upstream send returns would_block.
    {
        const UpstreamBackpressureDriver = struct {
            phase_step: u8 = 0,
            allow_up_write: bool = false,
            up_buf: [64]u8 = @splat(0),
            up_len: usize = 0,
            fn start(_: *@This(), _: *Lane, conn: *UpstreamConn, index: usize, now: i64) !void {
                conn.resetTransfer(index, now);
                conn.phase = .reading;
            }
            fn prepareRead(_: *@This(), _: *Lane, _: *UpstreamConn, _: *const Job) !bool {
                return true;
            }
            fn recv(self: *@This(), _: *Lane, _: *UpstreamConn, dst: []u8) RecvOutcome {
                if (self.phase_step == 0) {
                    self.phase_step = 1;
                    const msg = std.fmt.bufPrint(
                        dst,
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
                        .{},
                    ) catch return .err;
                    return .{ .bytes = msg.len };
                }
                if (self.phase_step == 1) return .would_block;
                return .eof;
            }
            fn send(self: *@This(), _: *Lane, _: *UpstreamConn, data: []const u8) SendOutcome {
                if (!self.allow_up_write) return .would_block;
                @memcpy(self.up_buf[self.up_len .. self.up_len + data.len], data);
                self.up_len += data.len;
                return .{ .bytes = data.len };
            }
        };
        const ClientStagedHandoff = struct {
            sent_client: bool = false,
            finished: bool = false,
            pub fn live(_: *@This(), _: Event) bool {
                return true;
            }
            pub fn beginStream(_: *@This(), _: *const Job, _: ResponseHead) !void {}
            pub fn canPush(_: *@This(), _: *const Job) bool {
                return true;
            }
            pub fn pushBody(_: *@This(), _: *const Job, data: []const u8) !usize {
                return data.len;
            }
            pub fn finishStream(_: *@This(), _: *const Job) void {}
            pub fn abortStream(_: *@This(), _: *const Job) void {}
            pub fn complete(_: *@This(), _: *const Job, _: Result) void {}
            pub fn readRequestBody(_: *@This(), _: *const Job, _: []u8) http.stream_pump.RequestBodyRead {
                return .eof;
            }
            pub fn beginTunnel(_: *@This(), _: *const Job, _: []const u8) !void {}
            pub fn readTunnelBytes(self: *@This(), _: *const Job, dst: []u8) http.stream_pump.RequestBodyRead {
                if (!self.sent_client) {
                    self.sent_client = true;
                    @memcpy(dst[0..13], "CLIENT-STAGED");
                    return .{ .bytes = 13 };
                }
                return .would_block;
            }
            pub fn canWriteTunnel(_: *@This(), _: *const Job) bool {
                return true;
            }
            pub fn writeTunnelBytes(_: *@This(), _: *const Job, data: []const u8) !usize {
                return data.len;
            }
            pub fn finishTunnel(self: *@This(), _: *const Job) void {
                self.finished = true;
            }
            pub fn abortTunnel(_: *@This(), _: *const Job) void {}
        };

        var driver = UpstreamBackpressureDriver{};
        var handoff = ClientStagedHandoff{};
        const sched = try std.testing.allocator.create(Scheduler);
        defer std.testing.allocator.destroy(sched);
        sched.* = .{};
        const ev = Event{ .conn_id = 11, .slot_idx = 0, .stream_id = 0, .raw_len = @intCast(req.len), .now_ns = 1_000 };
        try sched.submit(&route, gen, ev, .GET, req, null, false, .{ .started = .{ .nanoseconds = 0 }, .epoch_ns = 0 });

        // Tick 1: 101 arrives and client stages "CLIENT-STAGED" while upstream send returns would_block.
        sched.tickWith(2_000, gen, &driver, &handoff);
        try std.testing.expect(!handoff.finished);
        try std.testing.expectEqual(@as(usize, 0), driver.up_len);

        // Tick 2: origin closes its write half (EOF), but staged client bytes remain -> tunnel must stay open.
        driver.phase_step = 2;
        sched.tickWith(2_500, gen, &driver, &handoff);
        try std.testing.expect(!handoff.finished);
        try std.testing.expect(sched.busy());
        try std.testing.expectEqual(@as(usize, 0), driver.up_len);

        // Tick 3: upstream write becomes writable -> staged client bytes drain and tunnel finishes cleanly.
        driver.allow_up_write = true;
        sched.tickWith(3_000, gen, &driver, &handoff);
        try std.testing.expect(handoff.finished);
        try std.testing.expectEqualStrings("CLIENT-STAGED", driver.up_buf[0..driver.up_len]);
        try std.testing.expect(!sched.busy());
    }

    // 3. Tunnel admission reserves at least 1 connection slot per origin lane for ordinary HTTP requests.
    {
        const sched = try std.testing.allocator.create(Scheduler);
        defer std.testing.allocator.destroy(sched);
        sched.* = .{};
        for (0..conns_per_lane - 1) |i| {
            const ev = Event{ .conn_id = @intCast(20 + i), .slot_idx = 0, .stream_id = 0, .raw_len = @intCast(req.len), .now_ns = 1_000 };
            try sched.submit(&route, gen, ev, .GET, req, null, false, .{ .started = .{ .nanoseconds = 0 }, .epoch_ns = 0 });
        }
        const extra_ws_ev = Event{ .conn_id = 30, .slot_idx = 0, .stream_id = 0, .raw_len = @intCast(req.len), .now_ns = 1_000 };
        try std.testing.expectError(
            error.QueueFull,
            sched.submit(&route, gen, extra_ws_ev, .GET, req, null, false, .{ .started = .{ .nanoseconds = 0 }, .epoch_ns = 0 }),
        );
        const http_req = "GET /health HTTP/1.1\r\nHost: ws.example.com\r\n\r\n";
        const http_ev = Event{ .conn_id = 31, .slot_idx = 0, .stream_id = 0, .raw_len = @intCast(http_req.len), .now_ns = 1_000 };
        try sched.submit(&route, gen, http_ev, .GET, http_req, null, false, .{ .started = .{ .nanoseconds = 0 }, .epoch_ns = 0 });
    }
}

comptime {
    _ = origin_h2c;
}

test "origin_queue upstream_h2c relays 24 KiB body under backpressure with trailers, reuses h2c conn, and aborts on RST_STREAM" {
    if (comptime !build_options.enable_h2) return;
    const c = wire.c_cores.c;
    const Pair = @import("core_io").SimStreamPair;

    const H2Origin = struct {
        mode: enum { big_body_trailers, small_ok, rst_mid_stream } = .big_body_trailers,
        payload: [24 * 1024]u8 = undefined,
        off: usize = 0,
        stream_count: u32 = 0,

        fn dataRead(
            session: ?*c.nghttp2_session,
            stream_id: i32,
            buf: [*c]u8,
            length: usize,
            data_flags: [*c]u32,
            source: [*c]c.nghttp2_data_source,
            _: ?*anyopaque,
        ) callconv(.c) isize {
            const st: *@This() = @ptrCast(@alignCast(source.*.ptr.?));
            const total: usize = switch (st.mode) {
                .big_body_trailers => st.payload.len,
                .small_ok => 5,
                .rst_mid_stream => st.payload.len,
            };
            const rem = total - st.off;
            const n = @min(rem, length);
            if (n > 0) {
                @memcpy(buf[0..n], st.payload[st.off .. st.off + n]);
                st.off += n;
            }
            if (st.mode == .rst_mid_stream and st.off >= 1024) {
                _ = c.nghttp2_submit_rst_stream(session, c.NGHTTP2_FLAG_NONE, stream_id, c.NGHTTP2_INTERNAL_ERROR);
                return c.NGHTTP2_ERR_DEFERRED;
            }
            if (st.off >= total) {
                var tr = [_]c.nghttp2_nv{
                    .{ .name = @constCast("grpc-status"), .value = @constCast("0"), .namelen = 11, .valuelen = 1, .flags = c.NGHTTP2_NV_FLAG_NONE },
                    .{ .name = @constCast("grpc-message"), .value = @constCast("done"), .namelen = 12, .valuelen = 4, .flags = c.NGHTTP2_NV_FLAG_NONE },
                };
                _ = c.nghttp2_submit_trailer(session, stream_id, &tr, tr.len);
                data_flags.* |= c.NGHTTP2_DATA_FLAG_EOF | c.NGHTTP2_DATA_FLAG_NO_END_STREAM;
            }
            return @intCast(n);
        }

        fn onFrameRecv(session: ?*c.nghttp2_session, frame: [*c]const c.nghttp2_frame, ud: ?*anyopaque) callconv(.c) c_int {
            const st: *@This() = @ptrCast(@alignCast(ud.?));
            if ((frame.*.hd.flags & c.NGHTTP2_FLAG_END_STREAM) == 0) return 0;
            if (frame.*.hd.type != c.NGHTTP2_HEADERS and frame.*.hd.type != c.NGHTTP2_DATA) return 0;
            st.stream_count += 1;
            st.off = 0;
            var hdrs = [_]c.nghttp2_nv{
                .{ .name = @constCast(":status"), .value = @constCast("200"), .namelen = 7, .valuelen = 3, .flags = c.NGHTTP2_NV_FLAG_NONE },
                .{ .name = @constCast("content-type"), .value = @constCast("application/grpc"), .namelen = 12, .valuelen = 16, .flags = c.NGHTTP2_NV_FLAG_NONE },
            };
            var prd = c.nghttp2_data_provider2{ .source = .{ .ptr = st }, .read_callback = dataRead };
            _ = c.nghttp2_submit_response2(session, frame.*.hd.stream_id, &hdrs, hdrs.len, &prd);
            return 0;
        }
    };

    var origin = H2Origin{};
    for (&origin.payload, 0..) |*b, idx| b.* = @intCast((idx * 31 + 7) & 0xff);

    var cbs: ?*c.nghttp2_session_callbacks = null;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_callbacks_new(&cbs));
    defer c.nghttp2_session_callbacks_del(cbs);
    c.nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, H2Origin.onFrameRecv);

    var srv: ?*c.nghttp2_session = null;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_server_new(&srv, cbs, &origin));
    defer c.nghttp2_session_del(srv);
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_submit_settings(srv, c.NGHTTP2_FLAG_NONE, null, 0));

    var pair_storage: [65536]u8 = undefined;
    var pair = try Pair.init(&pair_storage);
    const Driver = struct {
        pair: *Pair,
        srv: *c.nghttp2_session,
        starts: u32 = 0,
        fn pumpOrigin(self: *@This()) void {
            var tmp: [8192]u8 = undefined;
            while (true) {
                const rn = self.pair.endpoint(.b).read(&tmp) catch 0;
                if (rn == 0) break;
                _ = c.nghttp2_session_mem_recv2(self.srv, &tmp, rn);
            }
            var out_ptr: [*c]const u8 = null;
            while (true) {
                const sn = c.nghttp2_session_mem_send2(self.srv, &out_ptr);
                if (sn <= 0) break;
                _ = self.pair.endpoint(.b).write(out_ptr[0..@intCast(sn)]) catch break;
            }
        }
        fn start(self: *@This(), lane: *Lane, conn: *UpstreamConn, index: usize, now: i64) !void {
            const job = &lane.pending[index].?;
            const reuse = conn.is_h2c and conn.h2c != null and conn.h2c.?.canReuse();
            conn.resetTransfer(index, now);
            conn.is_h2c = job.upstream_h2c;
            conn.reused = reuse;
            conn.phase = .h2c;
            if (!reuse) self.starts += 1;
        }
        fn prepareRead(_: *@This(), _: *Lane, _: *UpstreamConn, _: *const Job) !bool {
            return true;
        }
        fn send(self: *@This(), _: *Lane, _: *UpstreamConn, data: []const u8) SendOutcome {
            const n = self.pair.endpoint(.a).write(data) catch return .would_block;
            self.pumpOrigin();
            return .{ .bytes = n };
        }
        fn recv(self: *@This(), _: *Lane, _: *UpstreamConn, dst: []u8) RecvOutcome {
            self.pumpOrigin();
            const n = self.pair.endpoint(.a).read(dst) catch return .would_block;
            if (n == 0) return .eof;
            return .{ .bytes = n };
        }
    };

    const Handoff = struct {
        body: [32 * 1024]u8 = undefined,
        body_len: usize = 0,
        trailers: [256]u8 = @splat(0),
        trailers_len: usize = 0,
        finished: u32 = 0,
        aborted: u32 = 0,
        max_push_per_call: usize = 4096,

        fn live(_: *@This(), _: Event) bool {
            return true;
        }
        fn readRequestBody(_: *@This(), _: *const Job, _: []u8) http.stream_pump.RequestBodyRead {
            return .eof;
        }
        fn beginStream(_: *@This(), _: *const Job, head: ResponseHead) !void {
            try std.testing.expectEqual(@as(u16, 200), head.status);
        }
        fn canPush(_: *@This(), _: *const Job) bool {
            return true;
        }
        fn pushBody(self: *@This(), _: *const Job, data: []const u8) !usize {
            const n = @min(data.len, self.max_push_per_call);
            @memcpy(self.body[self.body_len .. self.body_len + n], data[0..n]);
            self.body_len += n;
            return n;
        }
        fn finishStream(self: *@This(), _: *const Job) void {
            self.finished += 1;
        }
        pub fn finishStreamWithTrailers(self: *@This(), _: *const Job, raw_trailers: []const u8) void {
            const n = @min(raw_trailers.len, self.trailers.len);
            @memcpy(self.trailers[0..n], raw_trailers[0..n]);
            self.trailers_len = n;
            self.finished += 1;
        }
        fn abortStream(self: *@This(), _: *const Job) void {
            self.aborted += 1;
        }
        fn complete(self: *@This(), _: *const Job, _: Result) void {
            self.aborted += 1;
        }
    };

    const sched = try std.testing.allocator.create(Scheduler);
    defer std.testing.allocator.destroy(sched);
    sched.* = .{};
    var driver = Driver{ .pair = &pair, .srv = srv.? };
    var handoff = Handoff{};
    defer sched.deinit(&handoff);

    var route = http.proxy.ProxyRoute{ .upstream_port = 9020, .upstream_h2c = true };
    try route.upstream_host.set("127.0.0.1");
    try route.path_prefix.set("/");
    const gen: [34]u8 = @splat('g');
    const req = "POST /svc/Big HTTP/1.1\r\nHost: grpc.test\r\nContent-Type: application/grpc\r\n\r\n";

    // 1. 24 KiB response under 4 KiB push throttling exercises WINDOW_UPDATE flow control + trailers.
    try sched.submit(&route, gen, .{ .conn_id = 1, .slot_idx = 0, .stream_id = 1, .raw_len = @intCast(req.len), .now_ns = 100, .peer_addr = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 1000 } }, .POST, req, null, false, .{ .started = .{ .nanoseconds = 0 }, .epoch_ns = 0 });
    var t: i64 = 100;
    while (sched.busy() and t < 500) : (t += 1) {
        sched.tickWith(t, gen, &driver, &handoff);
    }
    try std.testing.expectEqual(@as(u32, 1), handoff.finished);
    try std.testing.expectEqual(@as(u32, 0), handoff.aborted);
    try std.testing.expectEqual(origin.payload.len, handoff.body_len);
    try std.testing.expectEqualSlices(u8, &origin.payload, handoff.body[0..handoff.body_len]);
    try std.testing.expect(std.mem.indexOf(u8, handoff.trailers[0..handoff.trailers_len], "grpc-status: 0\r\n") != null);
    try std.testing.expectEqual(@as(u32, 1), driver.starts);

    // 2. Second request reuses the exact same h2c connection (driver.starts remains 1).
    origin.mode = .small_ok;
    handoff.body_len = 0;
    handoff.trailers_len = 0;
    try sched.submit(&route, gen, .{ .conn_id = 2, .slot_idx = 1, .stream_id = 3, .raw_len = @intCast(req.len), .now_ns = t, .peer_addr = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 1001 } }, .POST, req, null, false, .{ .started = .{ .nanoseconds = 0 }, .epoch_ns = 0 });
    while (sched.busy() and t < 1000) : (t += 1) {
        sched.tickWith(t, gen, &driver, &handoff);
    }
    try std.testing.expectEqual(@as(u32, 2), handoff.finished);
    try std.testing.expectEqual(@as(usize, 5), handoff.body_len);
    try std.testing.expectEqual(@as(u32, 1), driver.starts);
    try std.testing.expectEqual(@as(u32, 2), origin.stream_count);

    // 3. Upstream RST_STREAM mid-response aborts the downstream stream instead of completing.
    origin.mode = .rst_mid_stream;
    handoff.body_len = 0;
    try sched.submit(&route, gen, .{ .conn_id = 3, .slot_idx = 2, .stream_id = 5, .raw_len = @intCast(req.len), .now_ns = t, .peer_addr = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 1002 } }, .POST, req, null, false, .{ .started = .{ .nanoseconds = 0 }, .epoch_ns = 0 });
    while (sched.busy() and t < 1500) : (t += 1) {
        sched.tickWith(t, gen, &driver, &handoff);
    }
    try std.testing.expectEqual(@as(u32, 2), handoff.finished);
    try std.testing.expectEqual(@as(u32, 1), handoff.aborted);
}

test "origin_queue upstream_h2c handles early response during streaming body, EOF after END_STREAM, and RST_STREAM(NO_ERROR)" {
    if (comptime !build_options.enable_h2) return;
    const c = wire.c_cores.c;
    const Pair = @import("core_io").SimStreamPair;

    const Mode = enum { early_413, eof_after_end_stream, rst_no_error };
    const H2Origin = struct {
        mode: Mode = .early_413,
        saw_cancel: bool = false,

        fn onStreamClose(_: ?*c.nghttp2_session, _: i32, error_code: u32, ud: ?*anyopaque) callconv(.c) c_int {
            const st: *@This() = @ptrCast(@alignCast(ud.?));
            if (error_code == c.NGHTTP2_CANCEL) st.saw_cancel = true;
            return 0;
        }

        fn dataRead(
            session: ?*c.nghttp2_session,
            stream_id: i32,
            buf: [*c]u8,
            length: usize,
            data_flags: [*c]u32,
            source: [*c]c.nghttp2_data_source,
            _: ?*anyopaque,
        ) callconv(.c) isize {
            const st: *@This() = @ptrCast(@alignCast(source.*.ptr.?));
            if (st.mode == .rst_no_error) {
                _ = c.nghttp2_submit_rst_stream(session, c.NGHTTP2_FLAG_NONE, stream_id, c.NGHTTP2_NO_ERROR);
                return c.NGHTTP2_ERR_DEFERRED;
            }
            const msg = "buffered-after-fin";
            const n = @min(msg.len, length);
            @memcpy(buf[0..n], msg[0..n]);
            data_flags.* |= c.NGHTTP2_DATA_FLAG_EOF;
            return @intCast(n);
        }

        fn onFrameRecv(session: ?*c.nghttp2_session, frame: [*c]const c.nghttp2_frame, ud: ?*anyopaque) callconv(.c) c_int {
            const st: *@This() = @ptrCast(@alignCast(ud.?));
            if (frame.*.hd.type != c.NGHTTP2_HEADERS) return 0;
            if (st.mode == .early_413) {
                var hdrs = [_]c.nghttp2_nv{
                    .{ .name = @constCast(":status"), .value = @constCast("413"), .namelen = 7, .valuelen = 3, .flags = c.NGHTTP2_NV_FLAG_NONE },
                };
                _ = c.nghttp2_submit_response2(session, frame.*.hd.stream_id, &hdrs, hdrs.len, null);
                return 0;
            }
            if ((frame.*.hd.flags & c.NGHTTP2_FLAG_END_STREAM) == 0) return 0;
            var hdrs = [_]c.nghttp2_nv{
                .{ .name = @constCast(":status"), .value = @constCast("200"), .namelen = 7, .valuelen = 3, .flags = c.NGHTTP2_NV_FLAG_NONE },
            };
            var prd = c.nghttp2_data_provider2{ .source = .{ .ptr = st }, .read_callback = dataRead };
            _ = c.nghttp2_submit_response2(session, frame.*.hd.stream_id, &hdrs, hdrs.len, &prd);
            return 0;
        }
    };

    const Driver = struct {
        pair: *Pair,
        srv: *c.nghttp2_session,
        starts: u32 = 0,
        emit_eof_when_empty: bool = false,
        fn pumpOrigin(self: *@This()) void {
            var tmp: [4096]u8 = undefined;
            while (true) {
                const rn = self.pair.endpoint(.b).read(&tmp) catch 0;
                if (rn == 0) break;
                _ = c.nghttp2_session_mem_recv2(self.srv, &tmp, rn);
            }
            var out_ptr: [*c]const u8 = null;
            while (true) {
                const sn = c.nghttp2_session_mem_send2(self.srv, &out_ptr);
                if (sn <= 0) break;
                _ = self.pair.endpoint(.b).write(out_ptr[0..@intCast(sn)]) catch break;
            }
        }
        fn start(self: *@This(), lane: *Lane, conn: *UpstreamConn, index: usize, now: i64) !void {
            const job = &lane.pending[index].?;
            const reuse = conn.is_h2c and conn.h2c != null and conn.h2c.?.canReuse();
            conn.resetTransfer(index, now);
            conn.is_h2c = job.upstream_h2c;
            conn.reused = reuse;
            conn.phase = .h2c;
            if (!reuse) self.starts += 1;
        }
        fn prepareRead(_: *@This(), _: *Lane, _: *UpstreamConn, _: *const Job) !bool {
            return true;
        }
        fn send(self: *@This(), _: *Lane, _: *UpstreamConn, data: []const u8) SendOutcome {
            const n = self.pair.endpoint(.a).write(data) catch return .would_block;
            self.pumpOrigin();
            return .{ .bytes = n };
        }
        fn recv(self: *@This(), _: *Lane, _: *UpstreamConn, dst: []u8) RecvOutcome {
            self.pumpOrigin();
            const n = self.pair.endpoint(.a).read(dst) catch return if (self.emit_eof_when_empty) .eof else .would_block;
            if (n == 0) return .eof;
            return .{ .bytes = n };
        }
    };

    const Handoff = struct {
        body: [256]u8 = @splat(0),
        body_len: usize = 0,
        status: u16 = 0,
        finished: u32 = 0,
        aborted: u32 = 0,
        req_body_aborted: u32 = 0,
        allow_push: bool = true,
        stream_req_body: bool = false,

        fn live(_: *@This(), _: Event) bool {
            return true;
        }
        fn readRequestBody(self: *@This(), _: *const Job, _: []u8) http.stream_pump.RequestBodyRead {
            return if (self.stream_req_body) .would_block else .eof;
        }
        pub fn abortRequestBody(self: *@This(), _: *const Job) void {
            self.req_body_aborted += 1;
        }
        fn beginStream(self: *@This(), _: *const Job, head: ResponseHead) !void {
            self.status = head.status;
        }
        fn canPush(self: *@This(), _: *const Job) bool {
            return self.allow_push;
        }
        fn pushBody(self: *@This(), _: *const Job, data: []const u8) !usize {
            const n = @min(data.len, self.body.len - self.body_len);
            @memcpy(self.body[self.body_len .. self.body_len + n], data[0..n]);
            self.body_len += n;
            return n;
        }
        fn finishStream(self: *@This(), _: *const Job) void {
            self.finished += 1;
        }
        fn abortStream(self: *@This(), _: *const Job) void {
            self.aborted += 1;
        }
        fn complete(self: *@This(), _: *const Job, _: Result) void {
            self.aborted += 1;
        }
    };

    var route = http.proxy.ProxyRoute{ .upstream_port = 9021, .upstream_h2c = true };
    try route.upstream_host.set("127.0.0.1");
    try route.path_prefix.set("/");
    const gen: [34]u8 = @splat('h');
    const req = "POST /upload HTTP/1.1\r\nHost: grpc.test\r\nContent-Length: 100\r\n\r\n";

    // Case 1: Early 413 response while streaming request body is still open -> aborts req body, cancels stream, does not reuse.
    {
        var origin = H2Origin{ .mode = .early_413 };
        var cbs: ?*c.nghttp2_session_callbacks = null;
        try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_callbacks_new(&cbs));
        defer c.nghttp2_session_callbacks_del(cbs);
        c.nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, H2Origin.onFrameRecv);
        c.nghttp2_session_callbacks_set_on_stream_close_callback(cbs, H2Origin.onStreamClose);
        var srv: ?*c.nghttp2_session = null;
        try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_server_new(&srv, cbs, &origin));
        defer c.nghttp2_session_del(srv);
        try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_submit_settings(srv, c.NGHTTP2_FLAG_NONE, null, 0));

        var pair_storage: [16384]u8 = undefined;
        var pair = try Pair.init(&pair_storage);
        const sched = try std.testing.allocator.create(Scheduler);
        defer std.testing.allocator.destroy(sched);
        sched.* = .{};
        var driver = Driver{ .pair = &pair, .srv = srv.? };
        var handoff = Handoff{ .stream_req_body = true };
        defer sched.deinit(&handoff);

        try sched.submit(&route, gen, .{ .conn_id = 1, .slot_idx = 0, .stream_id = 1, .raw_len = @intCast(req.len), .now_ns = 10, .peer_addr = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 1000 }, .body_streaming = true }, .POST, req, null, false, .{ .started = .{ .nanoseconds = 0 }, .epoch_ns = 0 });
        var t: i64 = 10;
        while (sched.busy() and t < 200) : (t += 1) sched.tickWith(t, gen, &driver, &handoff);
        try std.testing.expectEqual(@as(u16, 413), handoff.status);
        try std.testing.expectEqual(@as(u32, 1), handoff.finished);
        try std.testing.expectEqual(@as(u32, 1), handoff.req_body_aborted);
        try std.testing.expect(!sched.lanes[0].conns[0].is_h2c);
    }

    // Case 2: Upstream TCP FIN after END_STREAM while downstream push is initially paused -> drains cleanly.
    {
        var origin = H2Origin{ .mode = .eof_after_end_stream };
        var cbs: ?*c.nghttp2_session_callbacks = null;
        try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_callbacks_new(&cbs));
        defer c.nghttp2_session_callbacks_del(cbs);
        c.nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, H2Origin.onFrameRecv);
        var srv: ?*c.nghttp2_session = null;
        try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_server_new(&srv, cbs, &origin));
        defer c.nghttp2_session_del(srv);
        try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_submit_settings(srv, c.NGHTTP2_FLAG_NONE, null, 0));

        var pair_storage: [16384]u8 = undefined;
        var pair = try Pair.init(&pair_storage);
        const sched = try std.testing.allocator.create(Scheduler);
        defer std.testing.allocator.destroy(sched);
        sched.* = .{};
        var driver = Driver{ .pair = &pair, .srv = srv.?, .emit_eof_when_empty = true };
        var handoff = Handoff{ .allow_push = false };
        defer sched.deinit(&handoff);

        const get_req = "GET /fin HTTP/1.1\r\nHost: grpc.test\r\n\r\n";
        try sched.submit(&route, gen, .{ .conn_id = 2, .slot_idx = 0, .stream_id = 1, .raw_len = @intCast(get_req.len), .now_ns = 10, .peer_addr = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 1001 } }, .GET, get_req, null, false, .{ .started = .{ .nanoseconds = 0 }, .epoch_ns = 0 });
        var t: i64 = 10;
        while (t < 30) : (t += 1) sched.tickWith(t, gen, &driver, &handoff);
        handoff.allow_push = true;
        while (sched.busy() and t < 200) : (t += 1) sched.tickWith(t, gen, &driver, &handoff);
        try std.testing.expectEqual(@as(u32, 1), handoff.finished);
        try std.testing.expectEqual(@as(u32, 0), handoff.aborted);
        try std.testing.expectEqualStrings("buffered-after-fin", handoff.body[0..handoff.body_len]);
    }

    // Case 3: Upstream RST_STREAM(NO_ERROR) before END_STREAM -> aborts instead of completing.
    {
        var origin = H2Origin{ .mode = .rst_no_error };
        var cbs: ?*c.nghttp2_session_callbacks = null;
        try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_callbacks_new(&cbs));
        defer c.nghttp2_session_callbacks_del(cbs);
        c.nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, H2Origin.onFrameRecv);
        var srv: ?*c.nghttp2_session = null;
        try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_server_new(&srv, cbs, &origin));
        defer c.nghttp2_session_del(srv);
        try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_submit_settings(srv, c.NGHTTP2_FLAG_NONE, null, 0));

        var pair_storage: [16384]u8 = undefined;
        var pair = try Pair.init(&pair_storage);
        const sched = try std.testing.allocator.create(Scheduler);
        defer std.testing.allocator.destroy(sched);
        sched.* = .{};
        var driver = Driver{ .pair = &pair, .srv = srv.? };
        var handoff = Handoff{};
        defer sched.deinit(&handoff);

        const get_req = "GET /rst0 HTTP/1.1\r\nHost: grpc.test\r\n\r\n";
        try sched.submit(&route, gen, .{ .conn_id = 3, .slot_idx = 0, .stream_id = 1, .raw_len = @intCast(get_req.len), .now_ns = 10, .peer_addr = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 1002 } }, .GET, get_req, null, false, .{ .started = .{ .nanoseconds = 0 }, .epoch_ns = 0 });
        var t: i64 = 10;
        while (sched.busy() and t < 200) : (t += 1) sched.tickWith(t, gen, &driver, &handoff);
        try std.testing.expectEqual(@as(u32, 0), handoff.finished);
        try std.testing.expectEqual(@as(u32, 1), handoff.aborted);
    }
}

test "trusted streaming routes leave two jobs and private connections for ordinary FIFO traffic" {
    const t = std.testing;
    const s = try t.allocator.create(Scheduler);
    defer t.allocator.destroy(s);
    s.* = .{};
    var h = TestReceipts{};
    defer s.deinit(&h);
    const raw = "GET /stream HTTP/1.1\r\nHost: test\r\n\r\n";
    const admission: Admission = .{ .started = .{ .nanoseconds = 1 }, .epoch_ns = 0 };
    var route = http.proxy.ProxyRoute{ .upstream_port = 8000, .streaming = true };
    try route.upstream_host.set("127.0.0.1");
    try route.path_prefix.set("/");
    for (0..queue_depth) |id| {
        const ev: Event = .{ .conn_id = @intCast(id), .slot_idx = 0, .raw_len = raw.len, .now_ns = 1 };
        if (id == queue_depth - 2) {
            try t.expectError(error.QueueFull, s.submit(&route, @splat(0), ev, .GET, raw, null, false, admission));
            route.streaming = false;
        }
        try s.submit(&route, @splat(0), ev, .GET, raw, null, false, admission);
    }
    const lane = for (&s.lanes) |*l| {
        if (l.assigned) break l;
    } else return error.MissingLane;
    s.rebalance(0);
    for (0..conns_per_lane + extra_max) |i| {
        if (i == conns_per_lane) {
            try t.expect(lane.assignment() == null);
            s.rebalance(borrow_after_ns);
            try t.expectEqual(extra_max, lane.extra);
        }
        const next = lane.assignment() orelse return error.NoAssignment;
        const job = &lane.pending[next.index].?;
        const expected = switch (i) {
            0...13 => i,
            14, 15 => queue_depth - 2 + (i - 14),
            else => i - 2,
        };
        try t.expectEqual(expected, job.ev.conn_id);
        try t.expectEqual(expected < queue_depth - 2, job.streaming);
        lane.waiting.unset(next.index);
        lane.unlink(next.index);
        next.conn.active = next.index;
    }
    try t.expect(lane.assignment() == null);
    s.cancel(queue_depth - 2, &h);
    try t.expect(lane.assignment() == null);
    s.cancel(0, &h);
    const next = lane.assignment() orelse return error.NoAssignment;
    try t.expectEqual(30, lane.pending[next.index].?.ev.conn_id);
}

test "thirty streams can borrow before ordinary traffic arrives and a refused loan stays private-only" {
    const t = std.testing;
    const s = try t.allocator.create(Scheduler);
    defer t.allocator.destroy(s);
    s.* = .{ .admission_dir = "/tmp" };
    var h = TestReceipts{};
    defer s.deinit(&h);
    const raw = "GET / HTTP/1.1\r\nHost: test\r\n\r\n";
    const admission: Admission = .{ .started = .{ .nanoseconds = 1 }, .epoch_ns = 0 };
    var route = http.proxy.ProxyRoute{ .admission_target = @as([16]u8, @splat(1)), .streaming = true };
    try route.path_prefix.set("/");
    var ev = Event{ .conn_id = 0, .slot_idx = 0, .raw_len = raw.len, .now_ns = 1 };
    for (0..30) |i| {
        ev.conn_id = @intCast(i);
        try s.submit(&route, @splat(0), ev, .GET, raw, null, false, admission);
    }
    const lane = for (&s.lanes) |*l| {
        if (l.assigned) break l;
    } else return error.MissingLane;
    s.rebalance(0);
    for (0..30) |i| {
        if (i == 14) {
            try t.expect(lane.assignment() == null);
            s.rebalance(borrow_after_ns);
            try t.expectEqual(16, lane.extra);
        }
        const next = lane.assignment() orelse return error.NoAssignment;
        try t.expectEqual(i, lane.pending[next.index].?.ev.conn_id);
        lane.waiting.unset(next.index);
        lane.unlink(next.index);
        next.conn.active = next.index;
    }
    const loan = lane.borrowed[0];
    const denied = loan.active.?;
    loan.phase = .connecting;
    try t.expect(lane.deferBusyLoan(loan, denied, error.Busy));
    try t.expect(lane.assignment() == null);
    try t.expectEqual(0, lane.demand(borrow_after_ns + 1));
    route.streaming = false;
    for (30..33) |i| {
        ev.conn_id = @intCast(i);
        try s.submit(&route, @splat(0), ev, .GET, raw, null, false, admission);
        const next = lane.assignment() orelse return error.NoAssignment;
        try t.expectEqual(i, lane.pending[next.index].?.ev.conn_id);
        try t.expectEqual(i == 32, next.conn == loan);
        lane.waiting.unset(next.index);
        lane.unlink(next.index);
        next.conn.active = next.index;
    }
    s.cancel(0, &h);
    const retry = lane.assignment() orelse return error.NoAssignment;
    try t.expectEqual(denied, retry.index);
    try t.expect(retry.conn == &lane.conns[0]);
}

test "an upgrade blocked on private slots does not compete for loans" {
    const t = std.testing;
    const lane = try t.allocator.create(Lane);
    defer t.allocator.destroy(lane);
    lane.* = .{};
    for (&lane.conns, 0..) |*conn, i| {
        conn.active = i;
        lane.occupied.set(i);
    }
    const head = conns_per_lane;
    lane.occupied.set(head);
    lane.pending[head] = @as(Job, undefined);
    lane.pending[head].?.ws_upgrade = true;
    lane.pending[head].?.streaming = false;
    lane.pending[head].?.loan_declined = false;
    lane.insertBefore(head, Lane.none);
    lane.pressure_since = 0;
    try t.expectEqual(0, lane.demand(borrow_after_ns));
    lane.pending[head].?.ws_upgrade = false;
    try t.expectEqual(1, lane.demand(borrow_after_ns));
}

test "pinned loans leave the remaining capacity evenly split among competitors" {
    const t = std.testing;
    const s = try t.allocator.create(Scheduler);
    defer t.allocator.destroy(s);
    s.* = .{};
    defer for (&s.lanes) |*lane| lane.close();
    const a = &s.lanes[0];
    a.assigned = true;
    for (0..32) |i| a.occupied.set(i);
    s.rebalance(0);
    s.rebalance(borrow_after_ns);
    try t.expectEqual(16, a.extra);
    for (a.borrowed, 0..) |conn, i| conn.active = i;
    defer for (a.borrowed) |conn| {
        conn.active = null;
    };
    for (16..32) |i| a.occupied.unset(i);
    for (s.lanes[1..]) |*lane| {
        lane.assigned = true;
        for (0..32) |i| lane.occupied.set(i);
    }
    s.rebalance(borrow_after_ns + 1);
    s.rebalance(2 * borrow_after_ns + 1);
    var assigned: usize = 0;
    for (s.lanes[1..]) |*lane| {
        try t.expect(lane.extra == 2 or lane.extra == 3);
        assigned += lane.extra;
    }
    try t.expectEqual(16, assigned);
}

test "warm loans yield to current demand when a hot origin cools" {
    const t = std.testing;
    const s = try t.allocator.create(Scheduler);
    defer t.allocator.destroy(s);
    s.* = .{};
    defer for (&s.lanes) |*lane| lane.close();
    const a = &s.lanes[0];
    const b = &s.lanes[1];
    const c = &s.lanes[2];
    for (s.lanes[0..3]) |*lane| lane.assigned = true;
    for (0..32) |i| a.occupied.set(i);
    s.rebalance(0);
    s.rebalance(borrow_after_ns);
    try t.expectEqual(16, a.extra);
    for (17..32) |i| a.occupied.unset(i);
    s.rebalance(borrow_after_ns + 1);
    try t.expectEqual(16, a.extra);
    for (0..32) |i| {
        b.occupied.set(i);
        c.occupied.set(i);
    }
    s.rebalance(borrow_after_ns + 2);
    s.rebalance(2 * borrow_after_ns + 2);
    try t.expectEqual(1, a.extra);
    try t.expectEqual(16, b.extra);
    try t.expectEqual(15, c.extra);
    a.occupied.unset(16);
    s.rebalance(2 * borrow_after_ns + 3);
    try t.expectEqual(0, a.extra);
    try t.expectEqual(16, c.extra);
}

test "borrowed slots obey a pump-wide limit and retire without moving live work" {
    const t = std.testing;
    const s = try t.allocator.create(Scheduler);
    defer t.allocator.destroy(s);
    s.* = .{};
    var h = TestReceipts{};
    defer s.deinit(&h);
    const raw = "GET / HTTP/1.1\r\nHost: test\r\n\r\n";
    const admission: Admission = .{ .started = .{ .nanoseconds = 1 }, .epoch_ns = 0 };
    var route = http.proxy.ProxyRoute{ .upstream_port = 8000 };
    try route.upstream_host.set("127.0.0.1");
    try route.path_prefix.set("/");
    var lanes: [lanes_max]*Lane = undefined;
    for (0..lanes_max) |i| {
        route.upstream_port = @intCast(8000 + i);
        for (0..32) |j| {
            const ev: Event = .{ .conn_id = @intCast(32 * i + j), .slot_idx = 0, .raw_len = raw.len, .now_ns = 1 };
            try s.submit(&route, @splat(0), ev, .GET, raw, null, false, admission);
        }
        lanes[i] = for (&s.lanes) |*lane| {
            if (lane.assigned and lane.destination.tcp.getPort() == route.upstream_port) break lane;
        } else return error.MissingLane;
        const now: i64 = @intCast(1 + 2 * borrow_after_ns * i);
        s.rebalance(now);
        try t.expectEqual(0, lanes[i].extra);
        s.rebalance(now + borrow_after_ns);
        if (i == 0) {
            try t.expectEqual(extra_max, lanes[0].extra);
            for (lanes[0].borrowed, 0..) |conn, j| {
                conn.active = j;
                lanes[0].waiting.unset(j);
                lanes[0].unlink(j);
            }
        } else if (i == 1) {
            try t.expectEqual(extra_max, lanes[0].extra);
            try t.expectEqual(extra_max, lanes[1].extra);
        } else if (i == 2) {
            // Existing live loans stay pinned while the third lane waits.
            try t.expectEqual(extra_max, lanes[0].extra);
            try t.expectEqual(pump_extra_max, lanes[0].extra + lanes[1].extra + lanes[2].extra);
            for (lanes[0].borrowed, 0..) |conn, j| {
                try t.expectEqual(j, conn.active.?);
                conn.active = null;
                lanes[0].waiting.set(j);
                lanes[0].retry(j);
            }
            s.rebalance(now + borrow_after_ns + 1);
            // Lane assignment selects the last free slot. Check max-min fairness
            // independently of physical slot order.
            var shares = [_]usize{ lanes[0].extra, lanes[1].extra, lanes[2].extra };
            std.mem.sort(usize, &shares, {}, std.sort.asc(usize));
            try t.expectEqualSlices(usize, &.{ 10, 11, 11 }, &shares);
        }
    }
    for (&s.lanes) |*lane| {
        try t.expectEqual(4, lane.extra);
        try t.expectEqual(16, lane.conns.len);
    }
    for (0..32 * lanes_max) |id| s.cancel(@intCast(id), &h);
    s.rebalance(std.time.ns_per_s);
    for (&s.lanes) |*lane| try t.expectEqual(0, lane.extra);
    for (0..32 * lanes_max) |id| try t.expectEqual(1, h.cancellations[id]);
}

test "origin FIFO preserves arrival order across cancellation, slot reuse and reverse-order stale retries" {
    const Driver = struct {
        started: [queue_depth + conns_per_lane]u32 = undefined,
        count: usize = 0,
        fail: bool = false,

        fn start(self: *@This(), lane: *Lane, conn: *UpstreamConn, index: usize, now: i64) !void {
            conn.resetTransfer(index, now);
            conn.phase = .reading;
            conn.reused = true;
            const id = lane.pending[index].?.ev.conn_id;
            self.started[self.count] = id;
            self.count += 1;
            if (self.fail and id >= conns_per_lane + 2) return error.ConnectFailed;
        }

        fn prepareRead(_: *@This(), _: *Lane, _: *UpstreamConn, _: *const Job) !bool {
            unreachable;
        }

        fn send(_: *@This(), _: *Lane, _: *UpstreamConn, _: []const u8) SendOutcome {
            unreachable;
        }

        fn recv(self: *@This(), _: *Lane, _: *UpstreamConn, _: []u8) RecvOutcome {
            return if (self.fail) .eof else .would_block;
        }
    };
    const t = std.testing;
    const scheduler = try t.allocator.create(Scheduler);
    defer t.allocator.destroy(scheduler);
    scheduler.* = .{};
    var receipts: TestReceipts = .{};
    defer scheduler.deinit(&receipts);
    var driver = Driver{};
    var route = http.proxy.ProxyRoute{ .upstream_port = 8001 };
    try route.upstream_host.set("127.0.0.1");
    try route.path_prefix.set("/");
    const generation: [34]u8 = @splat('a');
    const admission: Admission = .{ .started = .{ .nanoseconds = 0 }, .epoch_ns = 0 };
    const raw = "GET / HTTP/1.1\r\nHost: fixture\r\n\r\n";
    for (1..queue_depth + 4) |id| {
        if (id == queue_depth + 1) {
            scheduler.cancel(1, &receipts);
            scheduler.cancel(queue_depth / 2, &receipts);
            scheduler.cancel(queue_depth, &receipts);
        }
        const ev = Event{ .conn_id = @intCast(id), .slot_idx = 0, .raw_len = raw.len, .now_ns = 0 };
        try scheduler.submit(&route, generation, ev, .GET, raw, null, false, admission);
    }
    scheduler.tickWith(1, generation, &driver, &receipts);
    try t.expectEqual(conns_per_lane, driver.count);
    for (0..conns_per_lane) |i| try t.expectEqual(i + 2, driver.started[i]);

    // Simulate stale connections discovered in reverse assignment order.
    for (&scheduler.lanes) |*lane| {
        if (!lane.assigned) continue;
        for (0..conns_per_lane / 2) |i| {
            std.mem.swap(?usize, &lane.conns[i].active, &lane.conns[conns_per_lane - i - 1].active);
        }
    }
    driver.fail = true;
    scheduler.tickWith(2, generation, &driver, &receipts);
    scheduler.cancel(3, &receipts);
    // All fresh starts fail synchronously. Stale requests fail on their
    // second EOF and must not be put back on the queue a second time.
    scheduler.tickWith(3, generation, &driver, &receipts);
    try t.expect(!scheduler.busy() and scheduler.pool.empty());
    var pos: usize = conns_per_lane;
    for (1..queue_depth + 4) |id| {
        try t.expectEqual(1, receipts.count[id]);
        if (id == 1 or id == 3 or id == queue_depth / 2 or id == queue_depth) {
            try t.expectEqual(1, receipts.cancellations[id]);
            continue;
        }
        try t.expectEqual(id, driver.started[pos]);
        try t.expectEqual(502, receipts.status[id]);
        pos += 1;
    }
    try t.expectEqual(pos, driver.count);
}
