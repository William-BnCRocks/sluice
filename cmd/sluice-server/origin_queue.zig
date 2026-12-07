//! Cross-platform non-blocking origin scheduler with isolated per-origin lanes,
//! bounded connect/overall deadlines, and HTTP/1.1 upstream keep-alive reuse.
const std = @import("std");
const core_io = @import("core_io");
const http = @import("http_server");
const wire = @import("http_wire");
const Admission = @import("request_metrics.zig").Admission;

pub const request_timeout_ns: i64 = 5 * std.time.ns_per_s;
pub const connect_timeout_ns: i64 = 1 * std.time.ns_per_s;
const idle_timeout_ns: i64 = 5 * std.time.ns_per_s;
pub const lanes_max: usize = 8;
pub const conns_per_lane: usize = 4;
pub const queue_depth: usize = 16;
const Event = http.stream_pump.HttpRequestEvent;
const Endpoint = std.Io.net.Ip4Address;

pub const Result = union(enum) {
    canceled,
    failed: u16,
    response: struct { status: u16, bytes: []u8 },
};

pub const Job = struct {
    admission: Admission,
    ev: Event,
    generation: [34]u8,
    allow_origin: ?[]const u8,
    vary_origin: bool,
    method: wire.Method,
    sequence: u64,
    retry_safe: bool,
    deadline: i64,
    forwarded: [20480]u8,
    forwarded_len: usize,
};

const Frame = struct {
    start: usize = 0,
    pos: usize = 0,
    interim: u8 = 0,
    mode: enum { head, fixed, chunked, eof } = .head,
    end: usize = 0,
    decoder: wire.ChunkedDecoder = .{},
    reusable: bool = false,
    status: u16 = 0,

    fn complete(self: *Frame, bytes: []const u8, method: wire.Method, eof: bool) !bool {
        while (self.mode == .head) {
            const remaining = bytes[self.start..];
            const head = wire.parseHttp1ResponseHead(remaining[0..@min(remaining.len, wire.header_bytes_max)]) catch |err| {
                if (err == error.Incomplete and !eof) return false;
                return error.InvalidResponse;
            };
            self.pos = self.start + head.body_offset;
            if (head.status < 200) {
                if (head.status == 101 or self.interim == 8) return error.InvalidResponse;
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
            if (method == .HEAD or head.status == 204 or head.status == 304) {
                self.mode = .fixed;
                self.end = self.pos;
            } else if (head.chunked) {
                self.mode = .chunked;
            } else if (head.content_length) |length| {
                if (length > 32768 - self.pos) return error.ResponseTooLarge;
                self.mode = .fixed;
                self.end = self.pos + @as(usize, @intCast(length));
            } else {
                self.mode = .eof;
                self.reusable = false;
            }
        }
        switch (self.mode) {
            .head => unreachable,
            .fixed => {
                if (bytes.len > self.end) return error.InvalidResponse;
                if (bytes.len == self.end) return true;
            },
            .chunked => {
                var scratch: [4096]u8 = undefined;
                while (self.pos < bytes.len and !self.decoder.isDone()) {
                    const step = try self.decoder.feed(bytes[self.pos..], &scratch);
                    if (step.consumed == 0 and step.written == 0) break;
                    self.pos += step.consumed;
                }
                if (self.decoder.isDone()) {
                    if (self.pos != bytes.len) return error.InvalidResponse;
                    return true;
                }
            },
            .eof => return eof,
        }
        if (eof) return error.IncompleteResponse;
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
    fd: ?core_io.poller.SocketHandle = null,
    phase: enum { connecting, writing, reading } = .connecting,
    phase_since: i64 = 0,
    last_use: i64 = 0,
    active: ?usize = null,
    reused: bool = false,
    written: usize = 0,
    received: usize = 0,
    response: [32768]u8 = undefined,
    frame: Frame = .{},

    fn close(self: *UpstreamConn) void {
        if (self.fd) |sock| core_io.nb_connect.closeNonBlockingSocket(sock);
        self.fd = null;
    }

    fn start(self: *UpstreamConn, endpoint: Endpoint, index: usize, now: i64) !void {
        self.active = index;
        self.written = 0;
        self.received = 0;
        self.frame = .{};
        self.phase_since = now;
        // An idle socket with pending bytes or EOF is never lent to a request.
        if (self.fd) |sock| if (core_io.nb_connect.isSocketReadableOrClosed(sock)) self.close();
        self.reused = self.fd != null;
        if (self.reused) {
            self.phase = .writing;
            return;
        }
        const ip = std.Io.net.IpAddress{ .ip4 = endpoint };
        switch (core_io.nb_connect.startConnectNonBlocking(ip)) {
            .connected => |sock| {
                self.fd = sock;
                self.phase = .writing;
            },
            .in_progress => |sock| {
                self.fd = sock;
                self.phase = .connecting;
            },
            .err => return error.ConnectFailed,
        }
    }

    fn advance(self: *UpstreamConn, job: *const Job, now: i64, connect_budget_ns: i64) !bool {
        const sock = self.fd.?;
        if (self.phase == .connecting) {
            if (now - self.phase_since >= connect_budget_ns) return error.Deadline;
            switch (core_io.nb_connect.pollConnectNonBlocking(sock)) {
                .connected => self.phase = .writing,
                .in_progress => return false,
                .err => return error.ConnectFailed,
            }
        }
        if (self.phase == .writing) {
            const remaining = job.forwarded[self.written..job.forwarded_len];
            switch (core_io.poller.sendNonBlocking(sock, remaining)) {
                .bytes => |n| self.written += n,
                .would_block => return false,
                .err => return error.WriteFailed,
            }
            if (self.written != job.forwarded_len) return false;
            self.phase = .reading;
        }
        const dst = self.response[self.received..];
        var extra: [1]u8 = undefined;
        const target = if (dst.len == 0) extra[0..] else dst;
        const n: usize = switch (core_io.poller.recvNonBlocking(sock, target)) {
            .bytes => |got| got,
            .eof => 0,
            .would_block => return false,
            .err => return error.ReadFailed,
        };
        if (n > dst.len) return error.ResponseTooLarge;
        if (n == 0 and self.received == 0) return error.UpstreamClosed;
        self.received += n;
        return self.frame.complete(self.response[0..self.received], job.method, n == 0);
    }
};

const Lane = struct {
    assigned: bool = false,
    endpoint: Endpoint = undefined,
    generation: [34]u8 = undefined,
    last_use: i64 = 0,
    conns: [conns_per_lane]UpstreamConn = @splat(.{}),
    pending: [queue_depth]?Job = @splat(null),

    fn busy(self: *const Lane) bool {
        for (&self.pending) |*job| if (job.* != null) return true;
        return false;
    }

    fn close(self: *Lane) void {
        for (&self.conns) |*conn| conn.close();
    }

    fn closeIdle(self: *Lane) void {
        for (&self.conns) |*conn| {
            if (conn.active == null) conn.close();
        }
    }

    fn isAssigned(self: *const Lane, index: usize) bool {
        for (&self.conns) |*conn| {
            if (conn.active == index) return true;
        }
        return false;
    }

    fn findIdleConn(self: *Lane) ?*UpstreamConn {
        var fresh: ?*UpstreamConn = null;
        for (&self.conns) |*conn| {
            if (conn.active != null) continue;
            // Prefer an already-open keep-alive socket before opening a new one.
            if (conn.fd != null) return conn;
            if (fresh == null) fresh = conn;
        }
        return fresh;
    }

    fn oldestUnassigned(self: *const Lane) ?usize {
        var best: ?usize = null;
        for (&self.pending, 0..) |*entry, i| if (entry.*) |*job| {
            if (self.isAssigned(i)) continue;
            if (best == null or job.sequence < self.pending[best.?].?.sequence) best = i;
        };
        return best;
    }

    fn clearJob(self: *Lane, index: usize) void {
        if (self.pending[index]) |*job| std.crypto.secureZero(u8, std.mem.asBytes(job));
        self.pending[index] = null;
    }

    fn abandon(self: *Lane, index: usize, handoff: anytype, result: Result) void {
        handoff.complete(&self.pending[index].?, result);
        for (&self.conns) |*conn| {
            if (conn.active == index) {
                conn.close();
                conn.active = null;
            }
        }
        self.clearJob(index);
    }
};

const SocketDriver = struct {
    fn start(_: @This(), lane: *Lane, conn: *UpstreamConn, index: usize, now: i64) !void {
        try conn.start(lane.endpoint, index, now);
    }

    fn advance(_: @This(), _: *Lane, conn: *UpstreamConn, job: *const Job, now: i64, connect_budget_ns: i64) !bool {
        return conn.advance(job, now, connect_budget_ns);
    }
};

fn staleConnection(err: anyerror) bool {
    return err == error.ReadFailed or err == error.WriteFailed or err == error.UpstreamClosed;
}

pub const Scheduler = struct {
    lanes: [lanes_max]Lane = @splat(.{}),
    sequence: u64 = 0,
    timeout_ns: i64 = request_timeout_ns,
    connect_timeout_ns: i64 = connect_timeout_ns,

    pub fn deinit(self: *Scheduler, handoff: anytype) void {
        for (&self.lanes) |*lane| {
            lane.close();
            for (&lane.pending, 0..) |*entry, i| {
                if (entry.* != null) lane.abandon(i, handoff, .canceled);
            }
            for (&lane.conns) |*conn| std.crypto.secureZero(u8, &conn.response);
        }
    }

    pub fn busy(self: *const Scheduler) bool {
        for (&self.lanes) |*lane| if (lane.busy()) return true;
        return false;
    }

    pub fn latestDeadline(self: *const Scheduler, now: i96) i96 {
        var deadline = now;
        for (&self.lanes) |*lane| {
            for (&lane.pending) |*slot| if (slot.*) |*job| {
                deadline = @max(deadline, job.deadline);
            };
        }
        return deadline;
    }

    pub fn submit(self: *Scheduler, route: *const http.proxy.ProxyRoute, generation: [34]u8, ev: Event, method: wire.Method, raw: []const u8, allow_origin: ?[]const u8, vary_origin: bool, admission: Admission) !void {
        if (raw.len > 20480) return error.RequestTooLarge;
        const host = route.upstream_host.slice();
        const endpoint = Endpoint.parse(if (std.mem.eql(u8, host, "localhost")) "127.0.0.1" else host, route.upstream_port) catch return error.InvalidUpstream;
        var idle: ?*Lane = null;
        const lane = for (&self.lanes) |*l| {
            if (l.assigned and l.endpoint.port == endpoint.port and
                std.mem.eql(u8, &l.endpoint.bytes, &endpoint.bytes)) break l;
            if (!l.busy() and (idle == null or !l.assigned or (idle.?.assigned and l.last_use < idle.?.last_use))) idle = l;
        } else blk: {
            const l = idle orelse return error.QueueFull;
            l.close();
            l.endpoint = endpoint;
            l.generation = generation;
            l.assigned = true;
            break :blk l;
        };
        for (&lane.pending) |*entry| {
            if (entry.* != null) continue;
            entry.* = @as(Job, undefined);
            errdefer {
                std.crypto.secureZero(u8, std.mem.asBytes(&entry.*.?));
                entry.* = null;
            }
            const job = &entry.*.?;
            job.ev = ev;
            job.generation = generation;
            job.allow_origin = allow_origin;
            job.vary_origin = vary_origin;
            job.method = method;
            const head = try wire.parseHttp1Head(raw[0..@min(raw.len, wire.header_bytes_max)]);
            job.retry_safe = (method == .GET or method == .HEAD) and
                !head.chunked and (head.content_length orelse 0) == 0 and head.body_offset == raw.len;
            const admitted_ns: i64 = if (admission.started.nanoseconds > 0)
                @intCast(admission.started.nanoseconds)
            else
                ev.now_ns;
            job.deadline = admitted_ns + self.timeout_ns;
            self.sequence += 1;
            job.sequence = self.sequence;
            var ip: [16]u8 = undefined;
            const bytes = ev.peer_addr.ip_v4;
            const peer = try std.fmt.bufPrint(&ip, "{d}.{d}.{d}.{d}", .{ bytes[0], bytes[1], bytes[2], bytes[3] });
            job.forwarded_len = (try http.proxy.formatUpstreamRequestWithPersistence(raw, route, peer, &job.forwarded, true)).len;
            job.admission = admission;
            return;
        }
        return error.QueueFull;
    }

    pub fn cancel(self: *Scheduler, conn_id: u32, handoff: anytype) void {
        for (&self.lanes) |*lane| {
            for (&lane.pending, 0..) |*entry, i| {
                if (entry.*) |*job| if (job.ev.conn_id == conn_id) lane.abandon(i, handoff, .canceled);
            }
        }
    }

    pub fn tick(self: *Scheduler, now: i64, generation: [34]u8, handoff: anytype) void {
        self.tickWith(now, generation, SocketDriver{}, handoff);
    }

    fn tickWith(self: *Scheduler, now: i64, generation: [34]u8, driver: anytype, handoff: anytype) void {
        const connect_budget_ns = @min(self.timeout_ns, self.connect_timeout_ns);
        for (&self.lanes) |*lane| {
            for (&lane.pending, 0..) |*entry, i| {
                if (entry.*) |*job| {
                    if (!handoff.live(job.ev)) {
                        lane.abandon(i, handoff, .canceled);
                    } else if (now >= job.deadline) {
                        lane.abandon(i, handoff, .{ .failed = 504 });
                    }
                }
            }
            // Assign pending jobs to available upstream connection slots.
            while (lane.findIdleConn()) |conn| {
                const index = lane.oldestUnassigned() orelse break;
                const next_generation = lane.pending[index].?.generation;
                if (!std.mem.eql(u8, &lane.generation, &next_generation)) {
                    lane.closeIdle();
                    lane.generation = next_generation;
                }
                driver.start(lane, conn, index, now) catch {
                    lane.abandon(index, handoff, .{ .failed = 502 });
                    continue;
                };
            }
            // Expire idle upstream sockets and advance active connections.
            for (&lane.conns) |*conn| {
                if (conn.active == null) {
                    if (conn.fd != null and (now - conn.last_use >= idle_timeout_ns or !std.mem.eql(u8, &generation, &lane.generation))) {
                        conn.close();
                    }
                    continue;
                }
                const i = conn.active.?;
                const job = &lane.pending[i].?;
                const done = driver.advance(lane, conn, job, now, connect_budget_ns) catch |err| {
                    if (conn.reused and job.retry_safe and conn.received == 0 and staleConnection(err)) {
                        job.retry_safe = false;
                        conn.close();
                        conn.active = null;
                        continue;
                    }
                    lane.abandon(i, handoff, .{ .failed = if (err == error.Deadline) 504 else 502 });
                    continue;
                };
                if (done) {
                    handoff.complete(job, .{ .response = .{ .status = conn.frame.status, .bytes = conn.response[conn.frame.start..conn.received] } });
                    if (!conn.frame.reusable) conn.close();
                    lane.clearJob(i);
                    conn.active = null;
                    conn.last_use = now;
                    lane.last_use = now;
                }
            }
        }
    }
};

test "held origin leaves capacity for another origin, supports same-origin concurrency, and expires once across route changes" {
    const Pair = @import("core_io").SimStreamPair;
    const Driver = struct {
        slow: *Pair,
        fast: *Pair,
        started_on: [queue_depth + 4]u16 = @splat(0),

        fn start(self: *@This(), lane: *Lane, conn: *UpstreamConn, index: usize, _: i64) !void {
            conn.active = index;
            conn.received = 0;
            conn.frame = .{};
            self.started_on[lane.pending[index].?.ev.conn_id] = lane.endpoint.port;
        }

        fn advance(self: *@This(), lane: *Lane, conn: *UpstreamConn, job: *const Job, _: i64, _: i64) !bool {
            const pair = if (lane.endpoint.port == 8001) self.slow else self.fast;
            const n = pair.endpoint(.a).read(conn.response[conn.received..]) catch return false;
            conn.received += n;
            return conn.frame.complete(conn.response[0..conn.received], job.method, n == 0);
        }
    };
    const Receipts = struct {
        count: [queue_depth + 4]u8 = @splat(0),
        status: [queue_depth + 4]u16 = @splat(0),
        cancellations: [queue_depth + 4]u8 = @splat(0),

        reset_stream: i32 = 0,

        fn live(self: *@This(), ev: Event) bool {
            return ev.stream_id == 0 or ev.stream_id != self.reset_stream;
        }

        fn complete(self: *@This(), job: *const Job, result: Result) void {
            const id = job.ev.conn_id;
            switch (result) {
                .canceled => self.cancellations[id] += 1,
                .failed => |status| self.status[id] = status,
                .response => |resp| self.status[id] = resp.status,
            }
            self.count[id] += 1;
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
    var receipts: Receipts = .{};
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
        try scheduler.submit(&slow, old, ev, .GET, raw, null, false, admission);
    }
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

    try scheduler.submit(&slow, new, ev, .GET, raw, null, false, admission);
    scheduler.deinit(&receipts);
    try std.testing.expect(!scheduler.busy());
    try std.testing.expectEqual(3, receipts.count[1]);
    try std.testing.expectEqual(2, receipts.cancellations[1]);
}

test "short explicit timeout uses fresh admission timestamp instead of stale pre-poll ev.now_ns" {
    const Driver = struct {
        started: bool = false,
        fn start(self: *@This(), _: *Lane, conn: *UpstreamConn, index: usize, _: i64) !void {
            conn.active = index;
            conn.received = 0;
            conn.frame = .{};
            self.started = true;
        }
        fn advance(_: *@This(), _: *Lane, _: *UpstreamConn, _: *const Job, _: i64, _: i64) !bool {
            return false;
        }
    };
    const Handoff = struct {
        failed_status: u16 = 0,
        fn live(_: *@This(), _: Event) bool {
            return true;
        }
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
}

test "complete persistent and close-delimited replies at their HTTP framing boundaries" {
    const Case = struct { bytes: []const u8, method: wire.Method = .GET, eof: bool = false, reusable: bool };
    for ([_]Case{
        .{ .bytes = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", .reusable = true },
        .{ .bytes = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n", .reusable = true },
        .{ .bytes = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n", .method = .HEAD, .reusable = true },
        .{ .bytes = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", .reusable = true },
        .{ .bytes = "HTTP/1.1 200 OK\r\nConnection: keep-alive, close\r\nContent-Length: 2\r\n\r\nok", .reusable = false },
        .{ .bytes = "HTTP/1.0 200 OK\r\n\r\nok", .eof = true, .reusable = false },
    }) |case| {
        var frame: Frame = .{};
        for (0..case.bytes.len) |len| try std.testing.expect(!try frame.complete(case.bytes[0..len], case.method, false));
        if (case.eof) try std.testing.expect(!try frame.complete(case.bytes, case.method, false));
        try std.testing.expect(try frame.complete(case.bytes, case.method, case.eof));
        try std.testing.expectEqual(case.reusable, frame.reusable);
    }
}

test "incomplete fixed length and oversized declarations finish with a framing error" {
    var truncated: Frame = .{};
    const partial = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nok";
    try std.testing.expect(!try truncated.complete(partial, .GET, false));
    try std.testing.expectError(error.IncompleteResponse, truncated.complete(partial, .GET, true));
    var trailing: Frame = .{};
    try std.testing.expectError(error.InvalidResponse, trailing.complete("HTTP/1.1 204 No Content\r\n\r\nx", .GET, true));
    var oversized: Frame = .{};
    try std.testing.expectError(error.ResponseTooLarge, oversized.complete("HTTP/1.1 200 OK\r\nContent-Length: 32768\r\n\r\n", .GET, false));
}

test "http1Response strips hop-by-hop and multi-line Connection-nominated headers" {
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

    // Request without Origin still receives Vary: Origin when CORS is configured.
    var raw_no_origin = raw_lit.*;
    const no_origin = try http1Response(&raw_no_origin, .GET, null, true, &out);
    try std.testing.expect(std.mem.indexOf(u8, no_origin, "Access-Control-Allow-Origin:") == null);
    try std.testing.expect(std.mem.indexOf(u8, no_origin, "Vary: Origin\r\n") != null);

    // HEAD response with Connection-nominated Content-Length must not re-emit Content-Length.
    const head_lit = "HTTP/1.1 200 OK\r\nConnection: Content-Length\r\nContent-Length: 42\r\n\r\n";
    var head_buf: [head_lit.len]u8 = head_lit.*;
    const head_out = try http1Response(&head_buf, .HEAD, null, false, &out);
    try std.testing.expect(std.mem.indexOf(u8, head_out, "Content-Length:") == null);
}

test "Scheduler isolates hung upstream (504) from fast upstream (200) and reuses keep-alive socket over live loopback" {
    const io = std.testing.io;
    var hung_listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer hung_listener.close(io);
    var fast_listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer fast_listener.close(io);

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
                const n = srv.read(args.io, &buf) catch break;
                if (n == 0) break;
                srv.writeAll(args.io, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nfast") catch break;
                served += 1;
            }
        }
    }.run, .{FastArgs{ .io = io, .listener = &fast_listener, .stop = &stop_flag, .accepts = &fast_accepts }});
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
        fn complete(self: *@This(), job: *const Job, result: Result) void {
            const id = job.ev.conn_id;
            self.status[id] = switch (result) {
                .canceled => 499,
                .failed => |st| st,
                .response => |resp| resp.status,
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

    var fast_route = http.proxy.ProxyRoute{ .upstream_port = fast_listener.bound_addr.port };
    try fast_route.upstream_host.set("127.0.0.1");
    try fast_route.path_prefix.set("/fast");

    const gen: [34]u8 = @splat(0);
    const start_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
    const adm: Admission = .{ .started = .{ .nanoseconds = start_ns }, .epoch_ns = 0 };

    const hung_req = "GET /hung HTTP/1.1\r\nHost: test\r\n\r\n";
    const fast_req = "GET /fast HTTP/1.1\r\nHost: test\r\n\r\n";

    // Submit hung request first, then fast request.
    try sched.submit(&hung_route, gen, .{ .conn_id = 1, .slot_idx = 0, .raw_len = hung_req.len, .now_ns = start_ns }, .GET, hung_req, null, false, adm);
    try sched.submit(&fast_route, gen, .{ .conn_id = 2, .slot_idx = 1, .raw_len = fast_req.len, .now_ns = start_ns }, .GET, fast_req, null, false, adm);

    // Accept the hung connection on the server side without writing any response.
    var hung_accepted: ?core_io.os_driver.TcpStream = null;
    defer if (hung_accepted) |*s| s.close(io);

    // Tick until fast request #1 finishes (must finish well before the 500ms hung deadline).
    for (0..120) |_| {
        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
        sched.tick(now_ns, gen, &handoff);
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
    const now2: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
    const adm2: Admission = .{ .started = .{ .nanoseconds = now2 }, .epoch_ns = 0 };
    try sched.submit(&fast_route, gen, .{ .conn_id = 3, .slot_idx = 2, .raw_len = fast_req.len, .now_ns = now2 }, .GET, fast_req, null, false, adm2);
    for (0..120) |_| {
        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
        sched.tick(now_ns, gen, &handoff);
        if (handoff.done[3]) break;
        io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    try std.testing.expect(handoff.done[3]);
    try std.testing.expectEqual(@as(u16, 200), handoff.status[3]);
    try std.testing.expectEqual(@as(u32, 1), fast_accepts.load(.acquire));

    // Wait for hung request to expire at its bounded 500ms deadline -> 504 + clean release.
    for (0..400) |_| {
        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
        sched.tick(now_ns, gen, &handoff);
        if (handoff.done[1]) break;
        io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    try std.testing.expect(handoff.done[1]);
    try std.testing.expectEqual(@as(u16, 504), handoff.status[1]);
    try std.testing.expect(!sched.busy());
}
