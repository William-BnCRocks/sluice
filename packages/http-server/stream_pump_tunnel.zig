//! A TCP origin owned by a single HTTP/1 connection. The upgrade handshake
//! shares the event loop with established tunnels so a slow origin never
//! holds up unrelated clients.
const std = @import("std");
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const wire = @import("stream_pump_wire.zig");
const proxy = @import("proxy.zig");
const poller = core_io.poller;
const connect = core_io.nb_connect;

pub const Options = struct {
    route: *const proxy.ProxyRoute,
    address: std.Io.net.IpAddress,
    connect_timeout_ns: i64,
    io_timeout_ns: i64,
    deadline_ns: i64,
    tunnel_idle_ns: i64,
    completion: Completion,
};

const Completion = struct {
    ctx: *anyopaque,
    // Null means the client disconnected before the response.
    finish: *const fn (*anyopaque, ?u16, bool) void,
};

// Only a live upgrade owns staging space. Ordinary HTTP slots keep a pointer.
const Scratch = struct {
    handshake: proxy.UpgradeHandshake,
    buf: [http_wire.header_bytes_max]u8,
};

pub const Upstream = struct {
    fd: poller.SocketHandle = poller.invalid_socket,
    phase: enum { connecting, sending, head, rejected, open } = .connecting,
    completion: ?Completion = null,
    deadline_ns: i64 = 0,
    io_timeout_ns: i64 = 0,
    total_deadline_ns: i64 = 0,
    tunnel_idle_ns: i64 = 0,
    // After parsing the response this becomes the staging buffer for
    // partial TLS writes. The request buffer stages the opposite direction.
    scratch: ?*Scratch = null,
    len: usize = 0,
    off: usize = 0,
    remaining: ?u64 = null,
    chunked: bool = false,

    fn complete(up: *Upstream, status: ?u16, forwarded: bool) void {
        const cb = up.completion orelse return;
        up.completion = null;
        cb.finish(cb.ctx, status, forwarded);
    }

    pub fn close(up: *Upstream) void {
        std.debug.assert(poller.isValid(up.fd) == (up.scratch != null));
        if (!poller.isValid(up.fd)) return;
        connect.closeNonBlockingSocket(up.fd);
        up.fd = poller.invalid_socket;
        up.complete(null, false);
        const storage = up.scratch.?;
        up.scratch = null;
        std.crypto.secureZero(u8, std.mem.asBytes(storage));
        std.heap.page_allocator.destroy(storage);
    }

    fn progress(up: *Upstream, now_ns: i64) void {
        up.deadline_ns = @min(up.total_deadline_ns, now_ns +| up.io_timeout_ns);
    }
};

// Compact only, so even a full read with coalesced tunnel bytes fits. Decide
// which fields to keep before overwriting any Connection nominations.
fn filterHead(buf: []u8, head: *const http_wire.ParsedResponse) usize {
    const raw = buf[0..head.body_offset];
    const switched = head.status == 101;
    // A 426 advertises the required protocol but remains an HTTP response.
    const advertise = switched or head.status == 426;
    const Action = enum { keep, drop, connection };
    var actions: [http_wire.headers_max]Action = undefined;
    var sent_connection = false;
    for (head.headers[0..head.header_count], 0..) |field, i| {
        const name = field.name;
        const framing = std.ascii.eqlIgnoreCase(name, "transfer-encoding") or std.ascii.eqlIgnoreCase(name, "content-length");
        if (framing) {
            // Rejections still carry the original framed body.
            actions[i] = if (switched) .drop else .keep;
        } else if (advertise and std.ascii.eqlIgnoreCase(name, "upgrade")) {
            actions[i] = .keep;
        } else if (advertise and !sent_connection and std.ascii.eqlIgnoreCase(name, "connection") and
            proxy.headerListContainsToken(field.value, "upgrade"))
        {
            actions[i] = .connection;
            sent_connection = true;
        } else {
            actions[i] = if (proxy.isHopByHopHeader(name) or proxy.isNamedInAnyConnectionHeader(raw, name)) .drop else .keep;
        }
    }
    var lines = std.mem.splitSequence(u8, raw, "\r\n");
    var len = lines.next().?.len + 2;
    for (actions[0..head.header_count]) |action| {
        const original = lines.next().?;
        const line = switch (action) {
            .drop => continue,
            .keep => original,
            .connection => if (original.len >= "Connection: Upgrade".len) "Connection: Upgrade" else "Connection:Upgrade",
        };
        std.debug.assert(line.len <= original.len);
        std.mem.copyForwards(u8, buf[len..][0..line.len], line);
        len += line.len;
        buf[len..][0..2].* = "\r\n".*;
        len += 2;
    }
    std.mem.copyForwards(u8, buf[len..], buf[head.body_offset - 2 ..]);
    return len + 2;
}

test "ordinary HTTP slots do not reserve a WebSocket response buffer" {
    try std.testing.expect(@sizeOf(Upstream) < 256);
    try std.testing.expect((Upstream{}).scratch == null);
}

pub fn Ops(comptime Self: type) type {
    const Slot = Self.ConnSlot;
    return struct {
        pub fn start(self: *Self, ev: wire.HttpRequestEvent, opts: Options, now_ns: i64) !void {
            if (ev.stream_id != 0 or !self.isRequestLive(ev) or ev.body_streaming) return error.InvalidConnMode;
            const slot = &self.slots[ev.slot_idx];
            if (slot.mode != .http1 or !slot.request_dispatched or slot.close_after_flush or poller.isValid(slot.upstream.fd))
                return error.InvalidConnMode;
            const raw = self.requestBytes(ev) orelse return error.InvalidConnMode;
            const storage = try std.heap.page_allocator.create(Scratch);
            errdefer {
                std.crypto.secureZero(u8, std.mem.asBytes(storage));
                std.heap.page_allocator.destroy(storage);
            }
            // Stage the rewritten head separately. The client buffer can
            // already contain frames starting at the original head boundary.
            var ip: core_io.Address.IpBuffer = undefined;
            const peer = ev.peer_addr.formatIp(&ip);
            const prepared = proxy.prepareUpgrade(raw, opts.route, peer, &storage.buf) catch return error.InvalidUpgrade;
            const result = connect.startConnectNonBlocking(opts.address);
            const fd = switch (result) {
                .connected, .in_progress => |fd| fd,
                .err => return error.ConnectFailed,
            };
            storage.handshake = prepared.handshake;
            slot.upstream = .{
                .scratch = storage,
                .len = prepared.head.len,
                .fd = fd,
                .phase = if (result == .connected) .sending else .connecting,
                .completion = opts.completion,
                .io_timeout_ns = opts.io_timeout_ns,
                .total_deadline_ns = opts.deadline_ns,
                .tunnel_idle_ns = opts.tunnel_idle_ns,
            };
            slot.upstream.progress(now_ns);
            if (result == .in_progress) slot.upstream.deadline_ns = @min(slot.upstream.deadline_ns, now_ns +| opts.connect_timeout_ns);
            slot.head_scanner.reset();
            slot.clearReqBodyStream();
            slot.req_body_off = slot.ready_raw_len;
        }

        fn finish(self: *Self, slot: *Slot) void {
            slot.upstream.close();
            slot.close_reason = if (slot.mode == .ws_tunnel) .ws_closed else .response_sent;
            Self.io_ops.finishBodyStream(slot);
            Self.io_ops.drainFilterIntoTx(self, slot);
        }

        pub fn timeout(self: *Self, slot: *Slot) void {
            const up = &slot.upstream;
            if (up.completion == null) return finish(self, slot);
            up.complete(504, false);
            up.close();
            Self.io_ops.sendImmediateError(self, slot, "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 15\r\nConnection: close\r\n\r\ngateway timeout", .response_sent);
        }

        fn fail(self: *Self, slot: *Slot) void {
            const up = &slot.upstream;
            if (up.completion == null) return finish(self, slot);
            up.complete(502, false);
            up.close();
            Self.io_ops.sendImmediateError(self, slot, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad gateway", .response_sent);
        }

        // Only read more plaintext after the last send completed. This also
        // picks up bytes that arrived in the same TLS record as the upgrade.
        fn stageClient(self: *Self, slot: *Slot) void {
            if (slot.req_body_off < slot.req_len) return;
            slot.req_body_off = 0;
            slot.req_len = 0;
            switch (slot.filter.readPlain(&slot.req_buf)) {
                .bytes => |n| slot.req_len = @intCast(n),
                .want_io => {},
                .eof, .err => finish(self, slot),
            }
        }

        fn flushClient(self: *Self, slot: *Slot) !void {
            const up = &slot.upstream;
            std.debug.assert(up.off <= up.len);
            std.debug.assert(up.len <= http_wire.header_bytes_max);
            while (up.off < up.len) {
                if (!canReceive(slot)) return;
                const n = try slot.filter.writePlainPartial(up.scratch.?.buf[up.off..up.len]);
                Self.io_ops.drainFilterIntoTx(self, slot);
                if (n == 0) return;
                up.off += n;
            }
            up.off = 0;
            up.len = 0;
            if (up.phase == .rejected and up.remaining == 0) finish(self, slot);
        }

        fn canReceive(slot: *const Slot) bool {
            return slot.tx_len - slot.tx_off + slot.filter.pendingRawBytes() <= wire.tx_buf_bytes / 2;
        }

        pub fn prepare(self: *Self, slot: *Slot, p: anytype, token: usize, now_ns: i64) void {
            const up = &slot.upstream;
            if (up.phase != .open and now_ns >= up.deadline_ns) {
                slot.last_activity_ns = now_ns;
                return timeout(self, slot);
            }
            if (up.phase == .open or up.phase == .rejected) {
                flushClient(self, slot) catch return fail(self, slot);
                if (slot.close_after_flush) return;
                if (up.phase == .open) stageClient(self, slot);
                if (slot.close_after_flush) return;
            }
            const read = up.phase == .head or ((up.phase == .open or up.phase == .rejected) and up.len == 0 and canReceive(slot));
            const write = up.phase == .connecting or up.phase == .sending or (up.phase == .open and slot.req_body_off < slot.req_len);
            if (read or write) {
                const added = p.add(up.fd, token, read, write);
                std.debug.assert(added);
            }
        }

        pub fn ready(self: *Self, slot: *Slot, event: poller.ReadyEntry, now_ns: i64) void {
            const up = &slot.upstream;
            if (!slot.active or up.fd != event.sock or slot.close_after_flush) return;
            if (event.err) return fail(self, slot);
            if (up.phase == .connecting) {
                switch (connect.pollConnectNonBlocking(up.fd)) {
                    .in_progress => return,
                    .err => return fail(self, slot),
                    .connected => up.phase = .sending,
                }
                up.progress(now_ns);
            }
            if (event.writable and (up.phase == .sending or up.phase == .open)) {
                const pending = if (up.phase == .sending)
                    up.scratch.?.buf[up.off..up.len]
                else
                    slot.req_buf[slot.req_body_off..slot.req_len];
                switch (poller.sendNonBlocking(up.fd, pending)) {
                    .bytes => |n| {
                        slot.last_activity_ns = now_ns;
                        if (up.phase == .sending) {
                            up.off += n;
                            up.progress(now_ns);
                            if (up.off == up.len) {
                                up.off = 0;
                                up.len = 0;
                                up.phase = .head;
                            }
                        } else {
                            slot.req_body_off += @intCast(n);
                        }
                    },
                    .would_block => {},
                    .err => return fail(self, slot),
                }
            }
            if (!event.readable) return;
            if (up.phase == .sending) return fail(self, slot);
            if (up.phase != .head and (up.len != 0 or !canReceive(slot))) return;
            switch (poller.recvNonBlocking(up.fd, up.scratch.?.buf[up.len..])) {
                .bytes => |n| {
                    up.len += n;
                    slot.last_activity_ns = now_ns;
                    up.progress(now_ns);
                },
                .would_block => return,
                .eof, .err => return fail(self, slot),
            }
            receive(self, slot) catch fail(self, slot);
        }

        fn receive(self: *Self, slot: *Slot) !void {
            const up = &slot.upstream;
            const storage = up.scratch.?;
            const buf = &storage.buf;
            var body_start: usize = 0;
            while (up.phase == .head) {
                switch (slot.head_scanner.advance(buf[0..up.len])) {
                    .incomplete => return,
                    .too_large => return error.InvalidResponse,
                    .ready => {},
                }
                const head = try http_wire.parseHttp1ResponseHead(buf[0..up.len]);
                if (head.status == 101) {
                    if (!storage.handshake.validate(buf[0..head.body_offset])) return error.InvalidResponse;
                    up.len -= head.body_offset - filterHead(buf[0..up.len], &head);
                    // Leave the head and any coalesced frame bytes staged
                    // together for the same partial-write path as later reads.
                    Self.io_ops.enterTunnel(slot, .ws_tunnel);
                    up.phase = .open;
                    up.complete(101, true);
                    break;
                }
                body_start = head.body_offset;
                if (head.status < 200) {
                    std.mem.copyForwards(u8, buf[0 .. up.len - body_start], buf[body_start..up.len]);
                    up.len -= body_start;
                    slot.head_scanner.reset();
                    continue;
                }
                body_start = filterHead(buf[0..up.len], &head);
                up.len -= head.body_offset - body_start;
                up.phase = .rejected;
                slot.req_body_decoder = .{};
                up.chunked = head.chunked;
                up.remaining = if (head.status == 204 or head.status == 304) 0 else head.content_length;
                up.complete(head.status, true);
            }
            // A rejection can span multiple reads on a persistent origin.
            // Track framing without changing the response bytes.
            if (up.phase == .rejected) {
                if (up.remaining) |remaining| {
                    const count = @min(remaining, up.len - body_start);
                    up.len = body_start + count;
                    up.remaining = remaining - count;
                } else if (up.chunked) {
                    const step = try slot.req_body_decoder.feed(buf[body_start..up.len], &slot.req_buf);
                    if (step.done) {
                        up.len = body_start + step.consumed;
                        up.remaining = 0;
                    }
                }
            }
            try flushClient(self, slot);
        }
    };
}
