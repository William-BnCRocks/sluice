//! Streamed exchanges for `BlockingBridge`: a worker thread reads the request body and
//! writes the response body through two fixed rings while the reactor thread moves the
//! bytes to and from the connection. A full or empty ring blocks only the worker, so a
//! body of any length uses the memory of one bridge slot.

const std = @import("std");
const assert = std.debug.assert;
const core_io = @import("core_io");
const http_wire = @import("http_wire");

pub const StreamError = error{
    /// The client disconnected, or the exchange ran past `BridgeConfig.stream_timeout_ns`.
    Disconnected,
    /// The bridge is stopping.
    Stopping,
    /// The request body is malformed or ended early.
    InvalidBody,
    /// The request body is longer than `BridgeConfig.max_stream_body_bytes`.
    BodyTooLarge,
    /// `read` or `respond` after `respond`, or `write` before it.
    OutOfOrder,
    /// More bytes were written than `StreamResponse.content_length`.
    BodyOverrun,
};

pub const StreamResponse = struct {
    status: u16 = 200,
    /// `Connection`, `Content-Length` and `Transfer-Encoding` are set by the bridge and
    /// refused here.
    headers: []const http_wire.Header = &.{},
    /// Null sends the body chunked, or until the connection closes to an HTTP/1.0 client.
    content_length: ?u64 = null,
};

/// Runs on a worker thread and may block. An error, or returning before `respond`, answers
/// with an error status (400 or 413 when the request body is at fault, otherwise 500).
/// Once the response has started, an error or a missing part of `content_length` closes the
/// connection so that the client sees a truncated response.
/// The last byte of a response with a `content_length`, or the whole response when it has no
/// body, is sent after the handler returns.
pub const StreamHandlerFn = *const fn (ctx: ?*anyopaque, exchange: *StreamExchange) anyerror!void;

/// One consumer and one producer copy outside the lock: each only touches its own region
/// until it commits. `off` never moves except by consuming, so a region stays valid.
pub const Ring = struct {
    buf: []u8 = &.{},
    off: usize = 0,
    len: usize = 0,
    /// Extent of `buf` ever written, for wiping.
    high: usize = 0,

    pub fn readable(self: *const Ring) []u8 {
        return self.buf[self.off..][0..@min(self.len, self.buf.len - self.off)];
    }

    pub fn writable(self: *const Ring) []u8 {
        if (self.len == self.buf.len) return &.{};
        const tail = (self.off + self.len) % self.buf.len;
        return self.buf[tail..][0..@min(self.buf.len - self.len, self.buf.len - tail)];
    }

    pub fn consume(self: *Ring, n: usize) void {
        assert(n <= self.len);
        self.off = (self.off + n) % self.buf.len;
        self.len -= n;
    }

    pub fn commit(self: *Ring, n: usize) void {
        assert(n <= self.buf.len - self.len);
        self.len += n;
        self.high = @max(self.high, @min(self.buf.len, self.off + self.len));
    }
};

/// State shared by the worker and the reactor. `mu` guards every field.
pub const Channel = struct {
    changed: std.Io.Condition = .init,
    body: Ring = .{},
    resp: Ring = .{},
    body_state: enum { open, complete, invalid, too_large } = .open,
    /// The worker is waiting for body bytes, so a client expecting `100 Continue` gets it.
    wants_body: bool = false,
    /// The client accepts another response on this connection.
    keep_alive: bool = false,
    /// The response head is the first `len` bytes of `resp`. `body_len` is null when only the
    /// end of the exchange delimits the body.
    head: ?struct { len: usize, chunked: bool, bodyless: bool, keep_alive: bool, body_len: ?u64 } = null,
    /// The connection is gone.
    closed: bool = false,
    /// The handler returned after producing a whole response.
    complete: bool = false,

    // Reactor only.
    body_received: u64 = 0,
    continue_pending: bool = false,
    head_sent: bool = false,
    /// Body bytes not yet sent, when the response declares their number.
    unsent: ?u64 = null,
    deadline_ns: i64 = 0,
};

/// A request whose body has not been buffered. Read the body first, then call `respond`
/// once and `write` the response body. Not usable after the handler returns.
pub const StreamExchange = struct {
    head: []const u8,
    parsed: *const http_wire.ParsedRequest,
    peer_addr: core_io.Address,
    io: std.Io,
    mu: *std.Io.Mutex,
    channel: *Channel,
    stopping: *const std.atomic.Value(bool),
    started: bool = false,
    /// Bytes still owed by `StreamResponse.content_length`.
    owed: ?u64 = null,

    /// Returns true once the bridge has been asked to stop.
    pub fn isStopping(self: *const StreamExchange) bool {
        return self.stopping.load(.acquire);
    }

    /// Blocks for body bytes and returns how many were read. 0 means the end of the body.
    pub fn read(self: *StreamExchange, out: []u8) StreamError!usize {
        if (self.started) return error.OutOfOrder;
        if (out.len == 0) return 0;
        const ch = self.channel;
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        while (ch.body.len == 0) {
            try self.checkOpen();
            switch (ch.body_state) {
                .open => {},
                .complete => return 0,
                .invalid => return error.InvalidBody,
                .too_large => return error.BodyTooLarge,
            }
            ch.wants_body = true;
            ch.changed.waitUncancelable(self.io, self.mu);
        }
        const from = ch.body.readable();
        const n = @min(from.len, out.len);
        self.mu.unlock(self.io);
        @memcpy(out[0..n], from[0..n]);
        self.mu.lockUncancelable(self.io);
        ch.body.consume(n);
        return n;
    }

    /// Starts the response. The rest of the request body, if any, is dropped and the
    /// connection then closes after the response.
    pub fn respond(self: *StreamExchange, resp: StreamResponse) (StreamError || http_wire.ResponseEncodeError)!void {
        if (self.started) return error.OutOfOrder;
        const bodyless = self.parsed.method == .HEAD or http_wire.isBodylessStatus(resp.status);
        const framing: http_wire.ResponseFraming = if (resp.status == 204)
            .none
        else if (resp.content_length) |len|
            .{ .content_length = len }
        else if (resp.status == 304 or self.parsed.minor_version == 0)
            .none
        else
            .chunked;

        const ch = self.channel;
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        try self.checkOpen();
        const keep_alive = ch.keep_alive and ch.body_state == .complete and
            (framing != .none or http_wire.isBodylessStatus(resp.status));
        // The ring is unused so far, so the head is contiguous.
        assert(ch.resp.off == 0 and ch.resp.len == 0);
        const head = try http_wire.encodeHttp1ResponseHead(.{
            .status = resp.status,
            .headers = resp.headers,
            .framing = framing,
            .keep_alive = keep_alive,
        }, ch.resp.buf[0..@min(ch.resp.buf.len, http_wire.header_bytes_max)]);
        ch.resp.commit(head.len);
        ch.head = .{
            .len = head.len,
            .chunked = framing == .chunked,
            .bodyless = bodyless,
            .keep_alive = keep_alive,
            .body_len = if (bodyless) 0 else resp.content_length,
        };
        self.started = true;
        self.owed = if (bodyless) null else resp.content_length;
    }

    /// Queues response body bytes, blocking while the client reads slower than the handler
    /// writes. Bytes for a HEAD request or a status without a body are ignored.
    pub fn write(self: *StreamExchange, bytes: []const u8) StreamError!void {
        if (!self.started) return error.OutOfOrder;
        if (self.owed) |*owed| {
            if (bytes.len > owed.*) return error.BodyOverrun;
            owed.* -= bytes.len;
        }
        const ch = self.channel;
        var rest = bytes;
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (ch.head.?.bodyless) return self.checkOpen();
        while (true) {
            try self.checkOpen();
            if (rest.len == 0) return;
            const to = ch.resp.writable();
            if (to.len == 0) {
                ch.changed.waitUncancelable(self.io, self.mu);
                continue;
            }
            const n = @min(to.len, rest.len);
            self.mu.unlock(self.io);
            @memcpy(to[0..n], rest[0..n]);
            self.mu.lockUncancelable(self.io);
            ch.resp.commit(n);
            rest = rest[n..];
        }
    }

    /// Records how the handler ended.
    pub fn end(self: *StreamExchange, succeeded: bool) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        self.channel.complete = succeeded and self.started and (self.owed orelse 0) == 0;
    }

    fn checkOpen(self: *const StreamExchange) StreamError!void {
        if (self.channel.closed) return error.Disconnected;
        if (self.isStopping()) return error.Stopping;
    }
};
