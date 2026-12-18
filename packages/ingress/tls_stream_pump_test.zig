//! Loopback tests for `tls_stream_pump`: real TLS clients over core_io
//! sockets, an in-test origin, and a caller-driven clock so every deadline
//! expiry is deterministic.

const std = @import("std");
const build_options = @import("build_options");
const core_io = @import("core_io");
const tls = @import("tls");
const driver = @import("tls_stream_pump.zig");

const poller = core_io.poller;
const nb_connect = core_io.nb_connect;
const TcpListener = core_io.os_driver.TcpListener;
const SocketHandle = poller.SocketHandle;
const BioPipe = tls.bio_pipe.BioPipe;

const ticks_max: usize = 20_000;

fn pattern(seed: u8, index: usize) u8 {
    return @truncate(index *% 131 +% (index >> 7) *% 7 +% seed);
}

fn acceptAny(_: void, _: *anyopaque) anyerror!void {}

const TestClient = struct {
    sock: SocketHandle,
    pipe: BioPipe,
    wire: [8192]u8 = undefined,
    wire_off: usize = 0,
    wire_len: usize = 0,
    tcp_eof: bool = false,
    failed: bool = false,

    fn init(cli_ctx: *anyopaque, addr: std.Io.net.IpAddress) !TestClient {
        const sock = switch (nb_connect.startConnectNonBlocking(addr)) {
            .connected, .in_progress => |s| s,
            .err => return error.ConnectFailed,
        };
        errdefer nb_connect.closeNonBlockingSocket(sock);
        // Loopback completes in the kernel without the pump accepting.
        var tries: usize = 0;
        while (nb_connect.pollConnectNonBlocking(sock) == .in_progress) : (tries += 1) {
            if (tries > 1000) return error.ConnectTimedOut;
            std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
        }
        return .{ .sock = sock, .pipe = try BioPipe.init(.client, cli_ctx) };
    }

    fn deinit(self: *TestClient) void {
        self.pipe.deinit();
        self.close();
    }

    fn close(self: *TestClient) void {
        nb_connect.closeNonBlockingSocket(self.sock);
        self.sock = poller.invalid_socket;
    }

    fn established(self: *const TestClient) bool {
        return self.pipe.state == .established;
    }

    /// Moves ciphertext both ways without blocking and advances the handshake.
    fn io(self: *TestClient) void {
        if (!poller.isValid(self.sock)) return;
        if (self.pipe.state == .handshaking) _ = self.pipe.stepHandshake({}, acceptAny) catch {
            self.failed = true;
        };
        while (true) {
            if (self.wire_off == self.wire_len) {
                self.wire_off = 0;
                self.wire_len = self.pipe.drainCiphertext(&self.wire);
                if (self.wire_len == 0) break;
            }
            switch (poller.sendNonBlocking(self.sock, self.wire[self.wire_off..self.wire_len])) {
                .bytes => |n| self.wire_off += n,
                .would_block => break,
                .err => {
                    self.failed = true;
                    break;
                },
            }
        }
        var buf: [8192]u8 = undefined;
        var reads: usize = 0;
        while (!self.tcp_eof and reads < 8) : (reads += 1) {
            const room = self.pipe.netWriteGuarantee();
            if (room == 0) break;
            switch (poller.recvNonBlocking(self.sock, buf[0..@min(room, buf.len)])) {
                .bytes => |n| _ = self.pipe.feedCiphertext(buf[0..n]) catch {
                    self.failed = true;
                },
                .would_block => break,
                .eof => {
                    self.tcp_eof = true;
                    self.pipe.eofCiphertext();
                },
                .err => {
                    self.tcp_eof = true;
                    self.failed = true;
                },
            }
        }
        if (self.pipe.state == .handshaking) _ = self.pipe.stepHandshake({}, acceptAny) catch {
            self.failed = true;
        };
    }

    /// Writes at most one record that is guaranteed to fit, so SSL_write never asks for a replay.
    fn write(self: *TestClient, data: []const u8) usize {
        const n = @min(data.len, 4096);
        if (n == 0 or self.pipe.pendingCiphertext() + n + 256 > tls.bio_pipe.bio_buf_bytes) return 0;
        return switch (self.pipe.writePlain(data[0..n])) {
            .wrote => |w| w,
            else => 0,
        };
    }
};

const Origin = struct {
    sock: SocketHandle = poller.invalid_socket,
    eof: bool = false,

    fn accept(self: *Origin, listener: *TcpListener) bool {
        if (poller.isValid(self.sock)) return true;
        switch (poller.acceptPeerNonBlocking(listener.handle())) {
            .accepted => |peer| {
                self.sock = peer.handle;
                return true;
            },
            else => return false,
        }
    }

    fn send(self: *Origin, data: []const u8) usize {
        if (data.len == 0) return 0;
        return switch (poller.sendNonBlocking(self.sock, data)) {
            .bytes => |n| n,
            else => 0,
        };
    }

    fn recv(self: *Origin, out: []u8) usize {
        if (self.eof) return 0;
        return switch (poller.recvNonBlocking(self.sock, out)) {
            .bytes => |n| n,
            .eof, .err => blk: {
                self.eof = true;
                break :blk 0;
            },
            .would_block => 0,
        };
    }

    fn close(self: *Origin) void {
        poller.closeSocket(self.sock);
        self.sock = poller.invalid_socket;
    }
};

const StepClock = struct {
    samples: []const i64,
    reads: usize = 0,
    last_ns: i64,

    fn now(userdata: ?*anyopaque, clock: std.Io.Clock) std.Io.Timestamp {
        std.debug.assert(clock == .awake);
        const self: *StepClock = @ptrCast(@alignCast(userdata.?));
        // Freeze at the last sample so the step can finish before reporting an overrun.
        if (self.reads < self.samples.len) self.last_ns = self.samples[self.reads];
        self.reads += 1;
        return .fromNanoseconds(self.last_ns);
    }
};

fn waitReady(sock: SocketHandle, interest: enum { read, write }) !void {
    var p: poller.Poller(1) = .{};
    try std.testing.expect(p.add(sock, 0, interest == .read, interest == .write));
    for (0..ticks_max) |_| {
        if (p.wait(1) != 0) break;
    } else return error.Stalled;
    try std.testing.expect(if (interest == .read) p.entry(0).readable else p.entry(0).writable);
}

fn Harness(comptime capacity: usize) type {
    return struct {
        const Self = @This();
        const P = driver.Pump(capacity);

        ctx: driver.Context,
        front: TcpListener,
        origin_listener: TcpListener,
        upstream: std.Io.net.IpAddress,
        cli_ctx: *anyopaque,
        pump: *P,
        timeouts: driver.Timeouts = .{},
        now_ns: i64 = 1_000_000_000,
        accepting: bool = true,

        fn init(self: *Self) !void {
            try self.initVersion(.tls1_3);
        }

        fn initVersion(self: *Self, version: tls.ctx.MinVersion) !void {
            const io = std.testing.io;
            self.* = .{
                .ctx = try driver.Context.init(io, .{ .enable_h2 = false, .min_version = version }),
                .front = undefined,
                .origin_listener = undefined,
                .upstream = undefined,
                .cli_ctx = undefined,
                .pump = undefined,
            };
            errdefer self.ctx.deinit();
            if (version == .tls1_2) {
                const c = @import("http_wire").c_cores.c;
                try std.testing.expect(c.SSL_CTX_set_max_proto_version(self.ctx.ssl_ctx.?, c.TLS1_2_VERSION) == 1);
            }
            self.front = try TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
            errdefer self.front.close(io);
            if (!self.front.setListenerNonBlocking()) return error.ListenerSetupFailed;
            self.origin_listener = try TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
            errdefer self.origin_listener.close(io);
            if (!self.origin_listener.setListenerNonBlocking()) return error.ListenerSetupFailed;
            self.upstream = self.origin_listener.boundIp();
            self.cli_ctx = try tls.ctx.createClientCtx(.{
                .min_version = version,
                .verify_peer = false,
                .use_default_verify_paths = false,
                .insecure_skip_verify = true,
            });
            errdefer tls.ctx.freeCtx(self.cli_ctx);
            self.pump = try std.testing.allocator.create(P);
            self.pump.initInPlace();
        }

        fn deinit(self: *Self) void {
            const io = std.testing.io;
            self.pump.deinit();
            std.testing.allocator.destroy(self.pump);
            tls.ctx.freeCtx(self.cli_ctx);
            self.origin_listener.close(io);
            self.front.close(io);
            self.ctx.deinit();
        }

        fn step(self: *Self, wait_ms: i32) !void {
            try self.stepAt(.{ .before_ns = self.now_ns, .after_ns = self.now_ns }, wait_ms);
        }

        fn stepAt(self: *Self, time: driver.StepTime, wait_ms: i32) !void {
            try self.stepIo(std.testing.io, time, wait_ms);
        }

        fn stepWithClock(self: *Self, samples: []const i64, stop: ?i64) !void {
            var clock: StepClock = .{ .samples = samples, .last_ns = self.now_ns };
            var vtable = std.Io.failing.vtable.*;
            vtable.now = StepClock.now;
            const io: std.Io = .{ .userdata = &clock, .vtable = &vtable };
            try self.stepIo(io, .{ .before_ns = self.now_ns, .drain_deadline_ns = stop }, 0);
            if (clock.reads != samples.len) {
                std.debug.print("StepClock expected {d} reads, got {d}. Pump stats {any}\n", .{ samples.len, clock.reads, self.pump.stats() });
                return if (clock.reads > samples.len) error.UnexpectedStepClockRead else error.MissingStepClockRead;
            }
        }

        fn stepIo(self: *Self, io: std.Io, time: driver.StepTime, wait_ms: i32) !void {
            const listener = if (self.accepting) &self.front else null;
            try self.pump.step(io, listener, &self.ctx, self.upstream, self.timeouts, time, wait_ms);
            try self.assertInvariants();
        }

        fn assertInvariants(self: *const Self) !void {
            var live: usize = 0;
            var storage: [capacity * 2]SocketHandle = undefined;
            var owned: std.ArrayList(SocketHandle) = .initBuffer(&storage);
            for (&self.pump.sessions) |*s| {
                const active = s.phase != .free;
                if (active) live += 1;
                const has_client = poller.isValid(s.client);
                try std.testing.expectEqual(has_client, s.tls.pipe.ssl != null);
                try std.testing.expectEqual(has_client, s.tls.pipe.net_bio != null);
                if (has_client) {
                    try std.testing.expect(active);
                    try std.testing.expect(s.tls.pipe.role == .server);
                    const state: tls.bio_pipe.State = if (s.phase == .handshake) .handshaking else .established;
                    try std.testing.expectEqual(state, s.tls.pipe.state);
                    // A TLS 1.2 client-first close must retire the client once output drains.
                    if (s.client_close == .tls12_first and s.down_off == s.down_len)
                        try std.testing.expect(s.tls.pendingRawBytes() > 0);
                } else if (active) {
                    try std.testing.expect(s.client_close != .none and s.down_off == s.down_len);
                    if (s.client_close == .received)
                        try std.testing.expect(s.client_io == .client_failed or s.client_io == .tls_failed);
                    try std.testing.expect(!s.client_rd and !s.client_want_rd and !s.client_wr_blocked);
                }
                try std.testing.expectEqual(s.phase == .connecting or s.phase == .open, poller.isValid(s.origin));
                for ([_]SocketHandle{ s.client, s.origin }) |sock| {
                    if (!poller.isValid(sock)) continue;
                    try std.testing.expect(sock != self.front.handle() and sock != self.origin_listener.handle());
                    try std.testing.expect(std.mem.findScalar(SocketHandle, owned.items, sock) == null);
                    owned.appendAssumeCapacity(sock);
                }
                try std.testing.expect(s.up_off <= s.up_len and s.up_len <= s.up.len);
                try std.testing.expect(s.down_off <= s.down_len and s.down_len <= s.down.len);
                if (s.origin_wr_shut) try std.testing.expect(s.phase == .open and s.client_close != .none and s.up_off == s.up_len);
            }
            try std.testing.expectEqual(live, self.pump.activeCount());
            const t = self.pump.stats();
            const terminal = t.completed + t.tls_failures + t.client_errors + t.origin_errors + t.connect_failures +
                t.handshake_timeouts + t.connect_timeouts + t.idle_timeouts + t.shutdown_timeouts + t.forced_drain;
            try std.testing.expectEqual(t.accepted, terminal + live);
        }

        fn connect(self: *Self) !TestClient {
            return TestClient.init(self.cli_ctx, self.front.boundIp());
        }

        /// Stage the client's TLS 1.3 Finished in the server BIO so the next
        /// round can dial without depending on TCP fragmentation or timing.
        fn stageClientFinished(self: *Self, client: *TestClient) !void {
            for (0..ticks_max) |_| {
                try self.step(1);
                client.io();
                if (client.failed) return error.ClientFailed;
                if (client.established()) break;
            } else return error.Stalled;
            const s = &self.pump.sessions[0];
            try std.testing.expect(s.phase == .handshake);
            const n = client.pipe.drainCiphertext(&client.wire);
            try std.testing.expect(n > 0);
            try std.testing.expectEqual(n, s.tls.feedRaw(client.wire[0..n]));
            s.again = true;
        }

        /// Steps until the client is established and the origin accepted the dial.
        fn establish(self: *Self, client: *TestClient, origin: *Origin) !void {
            for (0..ticks_max) |_| {
                try self.step(1);
                client.io();
                if (client.failed) return error.ClientFailed;
                if (client.established() and origin.accept(&self.origin_listener)) return;
            }
            return error.Stalled;
        }
    };
}

const PlainState = enum { open, eof };

/// Reads all plaintext currently available, verifying it against `seed`.
fn drainPlain(client: *TestClient, seed: u8, received: *usize) !PlainState {
    var buf: [8192]u8 = undefined;
    for (0..64) |_| {
        switch (client.pipe.readPlain(&buf)) {
            .bytes => |n| {
                for (buf[0..n], 0..) |b, i| try std.testing.expectEqual(pattern(seed, received.* + i), b);
                received.* += n;
            },
            .eof => return .eof,
            .want_read, .want_write => return .open,
            .failed => return error.ClientStreamFailed,
        }
    }
    return .open;
}

test "server-first greeting, fragmented duplex transfer, and client close_notify half-close" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    var h: Harness(4) = undefined;
    try h.init();
    defer h.deinit();

    var client = try h.connect();
    defer client.deinit();
    var origin: Origin = .{};
    defer origin.close();

    // The origin speaks first; the client sends nothing until the greeting arrives.
    try h.establish(&client, &origin);
    const greeting = "220 origin ready\r\n";
    try std.testing.expectEqual(greeting.len, origin.send(greeting));
    var got: [64]u8 = undefined;
    var got_len: usize = 0;
    for (0..ticks_max) |_| {
        try h.step(1);
        client.io();
        switch (client.pipe.readPlain(got[got_len..])) {
            .bytes => |n| got_len += n,
            else => {},
        }
        if (got_len >= greeting.len) break;
    }
    try std.testing.expectEqualStrings(greeting, got[0..got_len]);

    // Both directions stream concurrently with irregular write and read sizes.
    const total: usize = 300 * 1024;
    var prng = std.Random.DefaultPrng.init(0x5EED_0001);
    const rand = prng.random();
    var up_sent: usize = 0;
    var up_recv: usize = 0;
    var down_sent: usize = 0;
    var down_recv: usize = 0;
    var chunk: [4096]u8 = undefined;
    var tick: usize = 0;
    while (up_recv < total or down_recv < total) : (tick += 1) {
        if (tick >= ticks_max) return error.Stalled;
        if (up_sent < total) {
            const n = @min(total - up_sent, rand.intRangeAtMost(usize, 1, chunk.len));
            for (chunk[0..n], 0..) |*b, i| b.* = pattern(1, up_sent + i);
            up_sent += client.write(chunk[0..n]);
        }
        if (down_sent < total) {
            const n = @min(total - down_sent, rand.intRangeAtMost(usize, 1, chunk.len));
            for (chunk[0..n], 0..) |*b, i| b.* = pattern(2, down_sent + i);
            down_sent += origin.send(chunk[0..n]);
        }
        try h.step(1);
        client.io();
        try std.testing.expect(!client.failed);
        const want = rand.intRangeAtMost(usize, 1, 777);
        const n = origin.recv(chunk[0..want]);
        for (chunk[0..n], 0..) |b, i| try std.testing.expectEqual(pattern(1, up_recv + i), b);
        up_recv += n;
        try std.testing.expectEqual(PlainState.open, try drainPlain(&client, 2, &down_recv));
    }
    try std.testing.expectEqual(total, up_recv);
    try std.testing.expectEqual(total, down_recv);

    // Client close_notify becomes an origin write shutdown; the reverse direction stays alive.
    client.pipe.shutdownBestEffort();
    for (0..ticks_max) |_| {
        try h.step(1);
        client.io();
        if (origin.recv(&chunk) != 0) return error.UnexpectedBytes;
        if (origin.eof) break;
    }
    try std.testing.expect(origin.eof);
    try std.testing.expectEqual(@as(usize, 1), h.pump.activeCount());
    const reply = "221 bye\r\n";
    try std.testing.expectEqual(reply.len, origin.send(reply));
    origin.close();
    got_len = 0;
    var saw_eof = false;
    for (0..ticks_max) |_| {
        try h.step(1);
        client.io();
        switch (client.pipe.readPlain(got[got_len..])) {
            .bytes => |n| got_len += n,
            .eof => saw_eof = true,
            else => {},
        }
        if (saw_eof and h.pump.activeCount() == 0) break;
    }
    try std.testing.expectEqualStrings(reply, got[0..got_len]);
    try std.testing.expect(saw_eof);
    try std.testing.expectEqual(@as(usize, 0), h.pump.activeCount());
    try std.testing.expectEqualDeep(driver.Stats{ .accepted = 1, .completed = 1 }, h.pump.stats());
}

test "TLS 1.2 answers a client close while the verified upload waits and drains the origin to EOF" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    try checkVerifiedUpload(.tls1_2, .client_first, .none, .eof);
}

test "TLS 1.2 client send failure preserves verified upload and yields to later terminal failures" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    try checkVerifiedUpload(.tls1_2, .client_first, .send, .eof);
    try checkVerifiedUpload(.tls1_2, .client_first, .send, .origin_error);
    try checkVerifiedUpload(.tls1_2, .client_first, .send, .timeout);
}

test "TLS 1.2 poll error on a blocked reciprocal alert preserves the verified upload" {
    if (comptime !build_options.enable_tls or @import("builtin").os.tag != .linux) return error.SkipZigTest;
    try checkVerifiedUpload(.tls1_2, .client_first, .poll, .eof);
}

test "TLS 1.2 failed reciprocal alert generation preserves the verified upload" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    try checkVerifiedUpload(.tls1_2, .client_first, .shutdown, .eof);
}

test "TLS 1.3 client failure after a verified close_notify delivers the upload and discards the response" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    try checkVerifiedUpload(.tls1_3, .client_first, .send, .eof);
    try checkVerifiedUpload(.tls1_3, .client_first, .send, .origin_error);
    try checkVerifiedUpload(.tls1_3, .client_first, .send, .timeout);
    if (@import("builtin").os.tag != .linux) return;
    try checkVerifiedUpload(.tls1_3, .client_first, .poll, .eof);
    try checkVerifiedUpload(.tls1_3, .client_first, .poll, .timeout);
}

test "client failure after origin EOF and a verified client close_notify still delivers the upload" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    for ([_]tls.ctx.MinVersion{ .tls1_2, .tls1_3 }) |version| {
        try checkVerifiedUpload(version, .origin_first, .send, .eof);
        try checkVerifiedUpload(version, .origin_first, .send, .origin_error);
        if (@import("builtin").os.tag == .linux) try checkVerifiedUpload(version, .origin_first, .poll, .eof);
    }
}

/// A verified close_notify obliges delivery of the buffered upload with FIN
/// even when client output fails. Only a TLS 1.2 client-first close is
/// answered at once; otherwise the close is `.received`.
fn checkVerifiedUpload(
    version: tls.ctx.MinVersion,
    close: enum { client_first, origin_first },
    failure: enum { none, send, poll, shutdown },
    end: enum { eof, origin_error, timeout },
) !void {
    const answered = version == .tls1_2 and close == .client_first;
    std.debug.assert(answered or failure == .send or failure == .poll);
    std.debug.assert(close == .client_first or end != .timeout);
    var h: Harness(1) = undefined;
    try h.initVersion(version);
    defer h.deinit();
    h.timeouts.shutdown_ms = 5;
    var client = try h.connect();
    defer client.deinit();
    var origin: Origin = .{};
    defer origin.close();
    try h.establish(&client, &origin);
    const s = &h.pump.sessions[0];
    try waitReady(s.origin, .write);
    try h.step(0);
    try std.testing.expect(s.phase == .open);
    try std.testing.expectEqual(version == .tls1_2, s.tls.mustAnswerCloseNotify());
    if (close == .origin_first) {
        // Hold the pump's close_notify so the client alert arrives with output queued.
        s.client_wr_blocked = true;
        poller.shutdownWrite(origin.sock);
        try waitReady(s.origin, .read);
        try h.step(0);
        try std.testing.expect(s.origin_eof and s.client_close == .none and s.down_off < s.down_len);
    }

    // Stage upload and alert together, with an already readable response or
    // an earlier origin EOF. Replay would_block until the next poll instead
    // of relying on TCP buffer sizes.
    var upload: [15000]u8 = undefined;
    for (&upload, 0..) |*b, i| b.* = pattern(6, i);
    var chunks = std.mem.window(u8, &upload, 4096, 4096);
    while (chunks.next()) |chunk| try std.testing.expectEqual(chunk.len, client.write(chunk));
    client.pipe.shutdownBestEffort();
    while (client.pipe.pendingCiphertext() > 0) {
        const n = client.pipe.drainCiphertext(&client.wire);
        try std.testing.expect(n > 0);
        if (failure == .send and close == .client_first and client.pipe.pendingCiphertext() == 0) {
            // Complete the alert on a readable socket. The same readiness
            // must not drive another read after the failed write releases it.
            try std.testing.expectEqual(n - 1, s.tls.feedRaw(client.wire[0 .. n - 1]));
            try std.testing.expect(poller.sendNonBlocking(client.sock, client.wire[n - 1 .. n]) == .bytes);
            try waitReady(s.client, .read);
        } else {
            try std.testing.expectEqual(n, s.tls.feedRaw(client.wire[0..n]));
        }
    }
    switch (failure) {
        .none => {},
        .poll => s.client_wr_blocked = true,
        .send, .shutdown => {
            // Leave ciphertext in both queues. Break only the output side
            // so the staged upload and close_notify can still be verified.
            // After origin EOF the pump's own close_notify is already queued.
            if (close == .client_first) {
                try std.testing.expect(try s.tls.tryWriteRecord("sealed"));
                s.down_off = 0;
                s.down_len = s.tls.drainRaw(&s.down);
                try std.testing.expect(s.down_len > 0);
                try std.testing.expect(try s.tls.tryWriteRecord("queued"));
            }
            if (failure == .send) {
                try std.testing.expect(poller.shutdownWriteChecked(s.client));
            } else {
                const c = @import("http_wire").c_cores.c;
                const ssl: *c.SSL = @ptrCast(@alignCast(s.tls.pipe.sslPtr().?));
                _ = c.BIO_shutdown_wr(c.SSL_get_wbio(ssl));
            }
        },
    }
    s.origin_wr_blocked = true;
    const reply = "queued response bytes";
    if (close == .client_first) {
        try std.testing.expectEqual(reply.len, origin.send(reply));
        try waitReady(s.origin, .read);
    } else {
        // A writable client takes the pump's close_notify unless output was broken.
        s.again = true;
    }
    try h.step(0);
    const verified: @TypeOf(s.client_close) = if (answered) .tls12_first else .received;
    try std.testing.expectEqual(verified, s.client_close);
    try std.testing.expect(s.origin_eof == (close == .origin_first) and !s.origin_wr_shut);
    try std.testing.expectEqualSlices(u8, &upload, s.up[s.up_off..s.up_len]);
    try std.testing.expectEqualDeep(driver.Stats{ .accepted = 1 }, h.pump.stats());
    if (failure == .poll) {
        if (close == .client_first) {
            // Linux reports a reset as POLLERR even with only write interest.
            try std.testing.expect(s.client_wr_blocked and s.down_off < s.down_len);
        } else {
            // Client output is complete. Only the upload is still pending.
            try std.testing.expect(poller.isValid(s.client) and s.down_off == s.down_len and s.tls.pendingRawBytes() == 0);
        }
        poller.setResetOnClose(client.sock);
        client.close();
        try waitReady(s.client, .read);
    } else {
        try std.testing.expect(!poller.isValid(s.client) and !s.again);
        if (failure == .send) try std.testing.expect(!h.pump.poll.entry(0).err);
        if (failure == .none) {
            for (0..ticks_max) |_| {
                try waitReady(client.sock, .read);
                client.io();
                if (client.tcp_eof) break;
            } else return error.Stalled;
            try std.testing.expect(!client.failed and client.pipe.readPlain(&client.wire) == .eof);
        }
    }

    h.now_ns += 6 * std.time.ns_per_ms;
    try waitReady(s.origin, .write);
    if (end == .origin_error) {
        try std.testing.expect(poller.shutdownWriteChecked(s.origin));
        try h.step(0);
        try std.testing.expectEqualDeep(driver.Stats{ .accepted = 1, .origin_errors = 1 }, h.pump.stats());
        return;
    }
    try h.step(0);
    if (failure == .poll) {
        try std.testing.expect(h.pump.poll.entry(0).err and !poller.isValid(s.client));
        try h.step(0);
    }
    if (close == .origin_first) {
        // The shutdown wait from origin EOF yields to the pending upload,
        // and delivering it with FIN finishes the session.
        try std.testing.expectEqualDeep(driver.Stats{ .accepted = 1, .client_errors = 1 }, h.pump.stats());
    } else {
        try std.testing.expectEqual(@as(usize, 1), h.pump.poll.len);
        try std.testing.expectEqual(s.origin, h.pump.poll.entry(0).sock);
        try std.testing.expect(s.origin_wr_shut and !s.origin_eof);
        try std.testing.expectEqual(h.now_ns, s.shutdown_start_ns);
    }
    var received: usize = 0;
    for (0..ticks_max) |_| {
        try waitReady(origin.sock, .read);
        switch (poller.recvNonBlocking(origin.sock, &client.wire)) {
            .bytes => |n| {
                try std.testing.expect(received + n <= upload.len);
                try std.testing.expectEqualSlices(u8, upload[received..][0..n], client.wire[0..n]);
                received += n;
            },
            .eof => break,
            .err => return error.OriginReset,
            .would_block => continue,
        }
    } else return error.Stalled;
    try std.testing.expectEqual(upload.len, received);
    if (close == .origin_first) return;
    try std.testing.expectEqualDeep(driver.Stats{ .accepted = 1 }, h.pump.stats());
    // The response after a released client is discarded, never sealed.
    try std.testing.expectEqual(reply.len, origin.send(reply));
    if (end == .timeout) {
        const deadline = h.now_ns + 5 * std.time.ns_per_ms;
        h.now_ns = deadline - 1;
        try waitReady(s.origin, .read);
        try h.step(0);
        try std.testing.expect(!s.again and !s.origin_eof);
        h.now_ns = deadline;
        try h.step(0);
        try std.testing.expectEqualDeep(driver.Stats{ .accepted = 1, .shutdown_timeouts = 1 }, h.pump.stats());
        return;
    }
    poller.shutdownWrite(origin.sock);
    for (0..ticks_max) |_| {
        try h.step(1);
        if (h.pump.activeCount() == 0) break;
    } else return error.Stalled;
    const expected: driver.Stats = switch (failure) {
        .none => .{ .accepted = 1, .completed = 1 },
        .send, .poll => .{ .accepted = 1, .client_errors = 1 },
        .shutdown => .{ .accepted = 1, .tls_failures = 1 },
    };
    try std.testing.expectEqualDeep(expected, h.pump.stats());
}

test "client failure before a complete close_notify still aborts the upload" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    for ([_]tls.ctx.MinVersion{ .tls1_2, .tls1_3 }) |version| {
        try checkUnverifiedUpload(version, .send);
        if (@import("builtin").os.tag == .linux) try checkUnverifiedUpload(version, .poll);
    }
}

fn checkUnverifiedUpload(version: tls.ctx.MinVersion, failure: enum { send, poll }) !void {
    var h: Harness(1) = undefined;
    try h.initVersion(version);
    defer h.deinit();
    var client = try h.connect();
    defer client.deinit();
    var origin: Origin = .{};
    defer origin.close();
    try h.establish(&client, &origin);
    const s = &h.pump.sessions[0];
    try waitReady(s.origin, .write);
    try h.step(0);
    try std.testing.expect(s.phase == .open);

    // Withhold the last byte of close_notify. The upload is buffered but unverified.
    const upload = "unverified upload";
    try std.testing.expectEqual(upload.len, client.write(upload));
    client.pipe.shutdownBestEffort();
    const n = client.pipe.drainCiphertext(&client.wire);
    try std.testing.expect(n > 1 and client.pipe.pendingCiphertext() == 0);
    try std.testing.expectEqual(n - 1, s.tls.feedRaw(client.wire[0 .. n - 1]));
    s.origin_wr_blocked = true;
    s.again = true;
    if (failure == .send) {
        try std.testing.expect(try s.tls.tryWriteRecord("sealed"));
        try std.testing.expect(poller.shutdownWriteChecked(s.client));
    }
    try h.step(0);
    if (failure == .poll) {
        try std.testing.expect(s.client_close == .none);
        try std.testing.expectEqualStrings(upload, s.up[s.up_off..s.up_len]);
        poller.setResetOnClose(client.sock);
        client.close();
        try waitReady(s.client, .read);
        try h.step(0);
    }
    try std.testing.expectEqualDeep(driver.Stats{ .accepted = 1, .client_errors = 1 }, h.pump.stats());
    // The origin sees a reset, never the upload or FIN.
    var buf: [64]u8 = undefined;
    for (0..ticks_max) |_| {
        switch (poller.recvNonBlocking(origin.sock, &buf)) {
            .err => break,
            .would_block => try waitReady(origin.sock, .read),
            .eof => return error.UnexpectedEof,
            .bytes => return error.UnexpectedBytes,
        }
    } else return error.Stalled;
}

test "TLS 1.2 reciprocal alert retries after draining a full output BIO" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    var h: Harness(1) = undefined;
    try h.initVersion(.tls1_2);
    defer h.deinit();
    var client = try h.connect();
    defer client.deinit();
    var origin: Origin = .{};
    defer origin.close();
    try h.establish(&client, &origin);
    const s = &h.pump.sessions[0];
    try waitReady(s.origin, .write);
    try h.step(0);

    // Size the second record using the negotiated cipher's actual overhead.
    // Bypass tryWriteRecord's headroom to leave no room for the alert.
    var record: [driver.record_plain_bytes_max]u8 = undefined;
    for (&record, 0..) |*b, i| b.* = pattern(7, i);
    try std.testing.expect(try s.tls.tryWriteRecord(&record));
    const overhead = s.tls.pendingRawBytes() - record.len;
    const tail = tls.bio_pipe.bio_buf_bytes - s.tls.pendingRawBytes() - overhead;
    for (record[0..tail], 0..) |*b, i| b.* = pattern(7, record.len + i);
    const result = s.tls.pipe.writePlain(record[0..tail]);
    try std.testing.expect(result == .wrote and result.wrote == tail);
    try std.testing.expectEqual(tls.bio_pipe.bio_buf_bytes, s.tls.pendingRawBytes());
    client.pipe.shutdownBestEffort();
    const n = client.pipe.drainCiphertext(&client.wire);
    try std.testing.expect(n > 0 and s.tls.feedRaw(client.wire[0..n]) == n);
    s.again = true;

    var received: usize = 0;
    for (0..ticks_max) |_| {
        try h.step(1);
        client.io();
        if (try drainPlain(&client, 7, &received) == .eof) break;
    } else return error.Stalled;
    try std.testing.expectEqual(record.len + tail, received);
    try std.testing.expect(s.origin_wr_shut and !poller.isValid(s.client));
    poller.shutdownWrite(origin.sock);
    try waitReady(s.origin, .read);
    try h.step(0);
    try std.testing.expectEqualDeep(driver.Stats{ .accepted = 1, .completed = 1 }, h.pump.stats());
}

test "TLS 1.2 origin discard ends on shutdown or hard drain even with readable data" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    const Mode = enum { held_open, sending, draining };
    for ([_]Mode{ .held_open, .sending, .draining }) |mode| {
        var h: Harness(1) = undefined;
        try h.initVersion(.tls1_2);
        defer h.deinit();
        h.timeouts.shutdown_ms = 5;
        var client = try h.connect();
        defer client.deinit();
        var origin: Origin = .{};
        defer origin.close();
        try h.establish(&client, &origin);
        h.accepting = false;
        const s = &h.pump.sessions[0];
        if (mode == .held_open) {
            // Replay an empty upload whose alert drained during a slow dial.
            // The origin gets a fresh shutdown wait when the dial completes.
            s.phase = .connecting;
            s.phase_start_ns = h.now_ns;
            s.client_close = .tls12_first;
            s.shutdown_start_ns = h.now_ns;
            poller.closeSocket(s.client);
            s.client = poller.invalid_socket;
            s.tls.deinit();
            try waitReady(s.origin, .write);
            h.now_ns += 6 * std.time.ns_per_ms;
        } else {
            s.client_wr_blocked = mode == .sending;
            client.pipe.shutdownBestEffort();
            client.io();
        }
        for (0..ticks_max) |_| {
            try h.step(1);
            try std.testing.expect(s.phase != .free);
            if (s.origin_wr_shut and !poller.isValid(s.client)) break;
            if (s.client_close == .tls12_first and s.client_wr_blocked) {
                // A blocked reciprocal alert still owns the client socket.
                try std.testing.expect(poller.isValid(s.client) and s.down_off < s.down_len);
                try waitReady(s.client, .write);
                h.now_ns += 6 * std.time.ns_per_ms;
            }
        } else return error.Stalled;
        const start = h.now_ns;
        const deadline = start + 5 * std.time.ns_per_ms;
        h.now_ns = deadline - 1;
        if (mode != .held_open) {
            try std.testing.expectEqual(@as(usize, 1), origin.send("x"));
            try waitReady(s.origin, .read);
        }
        try h.step(0);
        try std.testing.expectEqual(@as(usize, 1), h.pump.poll.len);
        try std.testing.expectEqual(s.origin, h.pump.poll.entry(0).sock);
        try std.testing.expectEqual(start, s.last_activity_ns);
        try std.testing.expectEqual(start, s.shutdown_start_ns);
        try std.testing.expectEqualDeep(driver.Stats{ .accepted = 1 }, h.pump.stats());

        if (mode == .held_open) {
            try h.stepAt(.{ .before_ns = h.now_ns, .after_ns = deadline }, 0);
        } else {
            // Cross the deadline between discard rounds. Hard drain wins a tie.
            try std.testing.expectEqual(@as(usize, 1), origin.send("y"));
            try waitReady(s.origin, .read);
            try h.stepWithClock(&.{ h.now_ns, h.now_ns, deadline }, if (mode == .draining) deadline else null);
        }
        const expected: driver.Stats = if (mode == .draining)
            .{ .accepted = 1, .forced_drain = 1 }
        else
            .{ .accepted = 1, .shutdown_timeouts = 1 };
        try std.testing.expectEqualDeep(expected, h.pump.stats());
        h.pump.forceDrain();
        try std.testing.expectEqualDeep(expected, h.pump.stats());
    }
}

test "seeded fragmented uploads reuse one slot across half-close, expiry and completion" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    var h: Harness(1) = undefined;
    try h.init();
    defer h.deinit();

    var prng = std.Random.DefaultPrng.init(0x5EED_0002);
    const rand = prng.random();
    var expected: driver.Stats = .{};
    for (0..6) |i| {
        h.accepting = false;
        var client = try h.connect();
        defer client.deinit();
        var origin: Origin = .{};
        defer origin.close();
        try h.step(0);
        try std.testing.expectEqualDeep(expected, h.pump.stats());
        h.accepting = true;
        try h.establish(&client, &origin);
        expected.accepted += 1;

        // Draw actions only while writing, independent of how many polls delivery takes.
        const upload = rand.array(u8, 257);
        const size = rand.intRangeAtMost(usize, 8, 64);
        var fragments = std.mem.window(u8, &upload, size, size);
        while (fragments.next()) |fragment| {
            try std.testing.expectEqual(fragment.len, client.write(fragment));
            if (rand.boolean()) client.io();
            if (rand.boolean()) try h.step(0);
        }
        client.pipe.shutdownBestEffort();
        var got: [upload.len + 1]u8 = undefined;
        var received: usize = 0;
        for (0..ticks_max) |_| {
            client.io();
            try h.step(1);
            received += origin.recv(got[received..]);
            try std.testing.expect(received <= upload.len);
            if (origin.eof) break;
        } else return error.Stalled;
        try std.testing.expectEqualSlices(u8, &upload, got[0..received]);
        try std.testing.expect(h.pump.sessions[0].origin_wr_shut);
        try std.testing.expectEqualDeep(expected, h.pump.stats());

        if (i % 2 == 0) {
            h.now_ns += @as(i64, h.timeouts.idle_ms) * std.time.ns_per_ms;
            try h.step(0);
            expected.idle_timeouts += 1;
        } else {
            origin.close();
            for (0..ticks_max) |_| {
                try h.step(1);
                if (h.pump.activeCount() == 0) break;
            } else return error.Stalled;
            expected.completed += 1;
        }
        try std.testing.expectEqualDeep(expected, h.pump.stats());
    }
}

test "stalled origin reader bounds buffering without blocking the reverse direction" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    var h: Harness(4) = undefined;
    try h.init();
    defer h.deinit();

    var client = try h.connect();
    defer client.deinit();
    var origin: Origin = .{};
    defer origin.close();
    try h.establish(&client, &origin);

    // The origin does not read: the client must eventually stop making progress.
    const cap: usize = 64 * 1024 * 1024;
    var up_sent: usize = 0;
    var idle_ticks: usize = 0;
    var chunk: [4096]u8 = undefined;
    var down_sent: usize = 0;
    var down_recv: usize = 0;
    const down_total: usize = 96 * 1024;
    var tick: usize = 0;
    while (idle_ticks < 200 and up_sent < cap) : (tick += 1) {
        if (tick >= 200_000) return error.Stalled;
        for (chunk[0..], 0..) |*b, i| b.* = pattern(3, up_sent + i);
        const n = client.write(&chunk);
        up_sent += n;
        idle_ticks = if (n == 0) idle_ticks + 1 else 0;
        if (down_sent < down_total) {
            const m = @min(down_total - down_sent, chunk.len);
            for (chunk[0..m], 0..) |*b, i| b.* = pattern(4, down_sent + i);
            down_sent += origin.send(chunk[0..m]);
        }
        try h.step(0);
        client.io();
        try std.testing.expect(!client.failed);
        _ = try drainPlain(&client, 4, &down_recv);
    }
    try std.testing.expect(up_sent < cap);
    // Origin-to-client traffic kept flowing while client-to-origin was backpressured.
    for (0..ticks_max) |_| {
        if (down_recv == down_total) break;
        try h.step(1);
        client.io();
        _ = try drainPlain(&client, 4, &down_recv);
    }
    try std.testing.expectEqual(down_total, down_recv);

    // Once the origin reads again, every accepted byte arrives exactly once, in order.
    var up_recv: usize = 0;
    for (0..200_000) |_| {
        if (up_recv == up_sent) break;
        try h.step(0);
        client.io();
        while (true) {
            const n = origin.recv(&chunk);
            if (n == 0) break;
            for (chunk[0..n], 0..) |b, i| try std.testing.expectEqual(pattern(3, up_recv + i), b);
            up_recv += n;
        }
    }
    try std.testing.expectEqual(up_sent, up_recv);
}

test "origin EOF delivers the tail and close_notify while an active upload outlives shutdown_ms" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    var h: Harness(4) = undefined;
    try h.init();
    defer h.deinit();

    var client = try h.connect();
    defer client.deinit();
    var origin: Origin = .{};
    defer origin.close();
    try h.establish(&client, &origin);

    h.timeouts = .{ .idle_ms = 30000, .shutdown_ms = 10000 };
    var tail: [20000]u8 = undefined;
    for (&tail, 0..) |*b, i| b.* = pattern(5, i);
    var sent: usize = 0;
    var received: usize = 0;
    var state: PlainState = .open;
    for (0..ticks_max) |_| {
        if (sent < tail.len) {
            sent += origin.send(tail[sent..]);
            if (sent == tail.len) poller.shutdownWrite(origin.sock);
        }
        try h.step(1);
        client.io();
        state = try drainPlain(&client, 5, &received);
        if (state == .eof) break;
    }
    try std.testing.expectEqual(PlainState.eof, state);
    try std.testing.expectEqual(tail.len, received);

    // Cross the original shutdown deadline with a valid TLS upload.
    var got: [1024]u8 = undefined;
    for (0..24) |i| {
        h.now_ns += 450 * std.time.ns_per_ms;
        const chunk: [got.len]u8 = @splat(@intCast(i));
        try std.testing.expectEqual(chunk.len, client.write(&chunk));
        client.io();
        var got_len: usize = 0;
        for (0..ticks_max) |_| {
            try h.step(1);
            try std.testing.expectEqual(@as(usize, 1), h.pump.activeCount());
            got_len += origin.recv(got[got_len..]);
            if (got_len == got.len) break;
        }
        try std.testing.expectEqualSlices(u8, &chunk, got[0..got_len]);
    }

    // An incomplete record updates idle activity but cannot postpone close_notify.
    h.now_ns += @as(i64, h.timeouts.shutdown_ms) * std.time.ns_per_ms - 1;
    try std.testing.expect(poller.sendNonBlocking(client.sock, "\x17") == .bytes);
    for (0..ticks_max) |_| {
        try h.step(1);
        try std.testing.expectEqual(@as(usize, 1), h.pump.activeCount());
        if (h.pump.sessions[0].last_activity_ns == h.now_ns) break;
    }
    try std.testing.expectEqual(h.now_ns, h.pump.sessions[0].last_activity_ns);
    try std.testing.expectEqual(@as(usize, 1), h.pump.activeCount());
    try h.stepAt(.{
        .before_ns = h.now_ns,
        .after_ns = h.now_ns + 1,
    }, 1);
    try std.testing.expectEqual(@as(usize, 0), h.pump.activeCount());
    for (0..ticks_max) |_| {
        client.io();
        _ = origin.recv(&got);
        if (client.tcp_eof and origin.eof) break;
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(client.tcp_eof);
    try std.testing.expect(origin.eof);
    try std.testing.expectEqualDeep(driver.Stats{ .accepted = 1, .shutdown_timeouts = 1 }, h.pump.stats());
}

test "queued writes in either direction survive shutdown_ms after origin EOF" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    var h: Harness(1) = undefined;
    try h.init();
    defer h.deinit();
    h.timeouts = .{ .idle_ms = 30000, .shutdown_ms = 10000 };
    var client = try h.connect();
    defer client.deinit();
    var origin: Origin = .{};
    defer origin.close();
    try h.establish(&client, &origin);
    try h.step(1);

    // Replay would_block before each queue fills. The next writable poll
    // releases it, so the stall duration is independent of kernel buffers.
    const session = &h.pump.sessions[0];
    session.client_wr_blocked = true;
    poller.shutdownWrite(origin.sock);
    for (0..ticks_max) |_| {
        try h.step(1);
        if (session.origin_eof) break;
    }
    try std.testing.expect(session.origin_eof and session.down_off < session.down_len);
    h.now_ns += 11000 * std.time.ns_per_ms;
    var received: usize = 0;
    for (0..ticks_max) |_| {
        try h.step(1);
        try std.testing.expectEqual(@as(usize, 1), h.pump.activeCount());
        client.io();
        if (try drainPlain(&client, 0, &received) == .eof) break;
    } else return error.Stalled;
    try std.testing.expectEqual(@as(usize, 0), received);

    h.now_ns += 9000 * std.time.ns_per_ms;
    session.origin_wr_blocked = true;
    const upload = "still uploading";
    try std.testing.expectEqual(upload.len, client.write(upload));
    client.io();
    for (0..ticks_max) |_| {
        try h.step(1);
        try std.testing.expectEqual(@as(usize, 1), h.pump.activeCount());
        if (session.up_len > session.up_off) break;
    }
    try std.testing.expectEqualStrings(upload, session.up[session.up_off..session.up_len]);
    h.now_ns += 11000 * std.time.ns_per_ms;
    var got: [64]u8 = undefined;
    var len: usize = 0;
    for (0..ticks_max) |_| {
        try h.step(1);
        try std.testing.expectEqual(@as(usize, 1), h.pump.activeCount());
        len += origin.recv(got[len..]);
        if (len == upload.len) break;
    }
    try std.testing.expectEqualStrings(upload, got[0..len]);

    h.now_ns += 9000 * std.time.ns_per_ms;
    client.pipe.shutdownBestEffort();
    client.io();
    for (0..ticks_max) |_| {
        try h.step(1);
        try std.testing.expectEqual(@as(usize, 0), origin.recv(&got));
        if (origin.eof) break;
    }
    try std.testing.expect(origin.eof);
    try std.testing.expectEqualDeep(driver.Stats{ .accepted = 1, .completed = 1 }, h.pump.stats());
}

test "poll wait precedes a new handshake budget and counts against an existing one" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    var h: Harness(1) = undefined;
    try h.init();
    defer h.deinit();
    h.timeouts.handshake_ms = 200;
    var silent = try h.connect();
    defer silent.deinit();

    const arrival = h.now_ns + 550 * std.time.ns_per_ms;
    try h.stepAt(.{
        .before_ns = h.now_ns,
        .after_ns = arrival,
    }, 1500);
    try std.testing.expectEqual(@as(usize, 1), h.pump.activeCount());
    h.now_ns = arrival + 199 * std.time.ns_per_ms;
    try h.step(0);
    try std.testing.expectEqual(@as(usize, 1), h.pump.activeCount());
    try h.stepAt(.{
        .before_ns = h.now_ns,
        .after_ns = arrival + 200 * std.time.ns_per_ms,
    }, 1500);
    try std.testing.expectEqual(@as(usize, 0), h.pump.activeCount());
}

test "each handshake starts at its own accept within a busy step" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    var h: Harness(2) = undefined;
    try h.init();
    defer h.deinit();
    h.timeouts.handshake_ms = 200;
    var first = try h.connect();
    defer first.deinit();
    var second = try h.connect();
    defer second.deinit();

    const a = h.now_ns + 250 * std.time.ns_per_ms;
    const b = a + 50 * std.time.ns_per_ms;
    try h.stepWithClock(&.{ h.now_ns, a, b }, null);
    try std.testing.expectEqual(a, h.pump.sessions[0].phase_start_ns);
    try std.testing.expectEqual(b, h.pump.sessions[1].phase_start_ns);

    // Sleeping slots need only the wake sample. A continuation adds just
    // one round sample and cannot refresh activity without progress.
    h.now_ns = b;
    try h.stepWithClock(&.{b}, null);
    try std.testing.expectEqual(@as(usize, 2), h.pump.activeCount());
    h.pump.sessions[0].again = true;
    try h.stepWithClock(&.{ b, b + 1 }, null);
    try std.testing.expectEqual(a, h.pump.sessions[0].last_activity_ns);
    try std.testing.expectEqual(@as(usize, 2), h.pump.activeCount());
    h.now_ns = a + 200 * std.time.ns_per_ms;
    try h.step(0);
    try std.testing.expectEqualDeep(driver.Stats{ .accepted = 2, .handshake_timeouts = 1 }, h.pump.stats());
    h.now_ns = b + 200 * std.time.ns_per_ms;
    try h.step(0);
    try std.testing.expectEqualDeep(driver.Stats{ .accepted = 2, .handshake_timeouts = 2 }, h.pump.stats());
}

test "a busy step starts connect at dial and idle at connect completion" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    var h: Harness(1) = undefined;
    try h.init();
    defer h.deinit();
    h.timeouts = .{ .connect_ms = 5, .idle_ms = 5 };
    var client = try h.connect();
    defer client.deinit();
    try h.stageClientFinished(&client);
    const s = &h.pump.sessions[0];

    // Queue a real write alongside handshake completion, even without session
    // tickets. The pump still needs to observe .ready and start the dial.
    try std.testing.expect(s.tls.stepHandshake() == .ready);
    try std.testing.expect(try s.tls.tryWriteRecord("hello"));
    const dial = h.now_ns + 6 * std.time.ns_per_ms;
    try h.stepWithClock(&.{ h.now_ns, h.now_ns + 1, dial, dial + 1 }, null);
    try std.testing.expect(s.phase == .connecting or s.phase == .open);
    if (s.phase == .connecting) try std.testing.expectEqual(dial, s.phase_start_ns);
    try std.testing.expectEqual(dial, s.last_activity_ns);

    // Replay writable completion even on platforms with synchronous loopback
    // connects. A wake-based connect deadline would already have expired.
    try waitReady(s.origin, .write);
    if (s.phase == .open) {
        s.phase = .connecting;
        s.phase_start_ns = dial;
    }
    h.now_ns = dial + 1;
    const opened = dial + 5 * std.time.ns_per_ms - 1;
    try h.stepWithClock(&.{ h.now_ns, opened }, null);
    try std.testing.expect(s.phase == .open);
    try std.testing.expectEqual(opened, s.last_activity_ns);
    h.now_ns = opened + 5 * std.time.ns_per_ms - 1;
    try h.step(0);
    try std.testing.expectEqual(@as(usize, 1), h.pump.activeCount());
    h.now_ns += 1;
    try h.step(0);
    try std.testing.expectEqualDeep(driver.Stats{ .accepted = 1, .idle_timeouts = 1 }, h.pump.stats());
}

test "writable connect expires between poll and service" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    var h: Harness(1) = undefined;
    try h.init();
    defer h.deinit();
    var client = try h.connect();
    defer client.deinit();
    var origin: Origin = .{};
    defer origin.close();
    try h.establish(&client, &origin);

    // Replay a pending dial even if loopback connected synchronously.
    const s = &h.pump.sessions[0];
    try waitReady(s.origin, .write);
    s.phase = .connecting;
    s.phase_start_ns = h.now_ns;
    const deadline = h.now_ns + @as(i64, h.timeouts.connect_ms) * std.time.ns_per_ms;
    try h.stepWithClock(&.{ deadline - 1, deadline }, null);
    try std.testing.expectEqualDeep(driver.Stats{ .accepted = 1, .connect_timeouts = 1 }, h.pump.stats());
}

test "handshake deadline still applies at dial and yields to a simultaneous drain" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    for ([_]enum { before, due, drain }{ .before, .due, .drain }) |when| {
        var h: Harness(1) = undefined;
        try h.init();
        defer h.deinit();
        var client = try h.connect();
        defer client.deinit();
        try h.stageClientFinished(&client);
        h.accepting = false;
        const deadline = h.now_ns + @as(i64, h.timeouts.handshake_ms) * std.time.ns_per_ms;
        if (when == .before) {
            try h.stepWithClock(&.{ h.now_ns, deadline - 2, deadline - 1, deadline }, null);
            const phase = h.pump.sessions[0].phase;
            try std.testing.expect(phase == .connecting or phase == .open);
            continue;
        }

        try h.stepWithClock(&.{ h.now_ns, deadline - 1, deadline }, if (when == .drain) deadline else null);
        const expected: driver.Stats = if (when == .drain)
            .{ .accepted = 1, .forced_drain = 1 }
        else
            .{ .accepted = 1, .handshake_timeouts = 1 };
        try std.testing.expectEqualDeep(expected, h.pump.stats());
        var origin: Origin = .{};
        defer origin.close();
        try std.testing.expect(!origin.accept(&h.origin_listener));
    }
}

test "drain reached during the final handshake round prevents dialing" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    var h: Harness(1) = undefined;
    try h.init();
    defer h.deinit();
    var client = try h.connect();
    defer client.deinit();
    try h.stageClientFinished(&client);
    h.accepting = false;
    const stop = h.now_ns + 2;
    try h.stepWithClock(&.{ h.now_ns, stop - 1, stop }, stop);
    try std.testing.expectEqualDeep(driver.Stats{ .accepted = 1, .forced_drain = 1 }, h.pump.stats());
    switch (poller.acceptPeerNonBlocking(h.origin_listener.handle())) {
        .would_block => {},
        .accepted => |peer| {
            poller.closeSocket(peer.handle);
            return error.UnexpectedDial;
        },
        .err => return error.AcceptFailed,
    }
}

test "FIN and delivered writes start fresh shutdown waits while raw input refreshes only idle" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    var h: Harness(1) = undefined;
    try h.init();
    defer h.deinit();
    h.timeouts.shutdown_ms = 5;
    var client = try h.connect();
    defer client.deinit();
    var origin: Origin = .{};
    defer origin.close();
    try h.establish(&client, &origin);
    const s = &h.pump.sessions[0];
    try waitReady(s.origin, .write);
    try h.step(0);
    try std.testing.expect(s.phase == .open);

    // Separate FIN from delivery of the queued close_notify.
    s.client_wr_blocked = true;
    poller.shutdownWrite(origin.sock);
    try waitReady(s.origin, .read);
    const fin = h.now_ns + 6 * std.time.ns_per_ms;
    try h.stepWithClock(&.{ h.now_ns, fin, fin + 1 }, null);
    try std.testing.expect(s.origin_eof and s.down_off < s.down_len);
    try std.testing.expectEqual(fin, s.shutdown_start_ns);
    try std.testing.expectEqual(h.now_ns, s.last_activity_ns);

    h.now_ns = fin + 1;
    const delivered = h.now_ns + 6 * std.time.ns_per_ms;
    try waitReady(s.client, .write);
    try h.stepWithClock(&.{ h.now_ns, delivered, delivered + 1 }, null);
    try std.testing.expectEqual(s.down_len, s.down_off);
    try std.testing.expectEqual(delivered, s.shutdown_start_ns);
    try std.testing.expectEqual(delivered, s.last_activity_ns);

    h.now_ns = delivered + 1;
    try std.testing.expect(poller.sendNonBlocking(client.sock, "\x17") == .bytes);
    try waitReady(s.client, .read);
    const received = delivered + 4 * std.time.ns_per_ms;
    try h.stepWithClock(&.{ h.now_ns, received, received + 1 }, null);
    try std.testing.expectEqual(received, s.last_activity_ns);
    try std.testing.expectEqual(delivered, s.shutdown_start_ns);
    h.now_ns = delivered + 5 * std.time.ns_per_ms - 1;
    try h.step(0);
    try std.testing.expectEqual(@as(usize, 1), h.pump.activeCount());
    h.now_ns += 1;
    try h.step(0);
    try std.testing.expectEqualDeep(driver.Stats{ .accepted = 1, .shutdown_timeouts = 1 }, h.pump.stats());
}

test "a further round observes the shutdown deadline started by origin EOF" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    for ([_]i64{ -1, 0 }) |offset| {
        var h: Harness(1) = undefined;
        try h.init();
        defer h.deinit();
        var client = try h.connect();
        defer client.deinit();
        var origin: Origin = .{};
        defer origin.close();
        try h.establish(&client, &origin);
        const s = &h.pump.sessions[0];
        try waitReady(s.origin, .write);
        try h.step(0);
        try std.testing.expect(s.phase == .open);

        poller.shutdownWrite(origin.sock);
        try waitReady(s.origin, .read);
        const fin = h.now_ns + 1;
        const deadline = fin + @as(i64, h.timeouts.shutdown_ms) * std.time.ns_per_ms;
        try h.stepWithClock(&.{ h.now_ns, fin, deadline + offset }, null);
        if (offset < 0) {
            try std.testing.expect(s.phase == .open and s.origin_eof);
            try std.testing.expectEqual(fin, s.shutdown_start_ns);
        } else {
            try std.testing.expectEqualDeep(driver.Stats{ .accepted = 1, .shutdown_timeouts = 1 }, h.pump.stats());
        }
    }
}

test "a final close_notify completes before the next shutdown or drain deadline sample" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    for ([_]bool{ false, true }) |draining| {
        var h: Harness(2) = undefined;
        try h.init();
        defer h.deinit();
        var client = try h.connect();
        defer client.deinit();
        var origin: Origin = .{};
        defer origin.close();
        try h.establish(&client, &origin);
        const s = &h.pump.sessions[0];
        try waitReady(s.origin, .write);
        var silent = try h.connect();
        defer silent.deinit();
        h.timeouts.handshake_ms = h.timeouts.shutdown_ms;
        try h.step(0);
        try std.testing.expect(s.phase == .open and h.pump.sessions[1].phase == .handshake);
        h.accepting = false;

        poller.shutdownWrite(origin.sock);
        try waitReady(s.origin, .read);
        try h.step(0);
        try std.testing.expect(s.origin_eof and s.down_off == s.down_len and s.tls.pendingRawBytes() == 0);
        try std.testing.expectEqual(h.now_ns, s.shutdown_start_ns);

        // Stage the full reply so the last viable round can finish both directions.
        client.pipe.shutdownBestEffort();
        const n = client.pipe.drainCiphertext(&client.wire);
        try std.testing.expect(n > 0);
        try std.testing.expectEqual(n, s.tls.feedRaw(client.wire[0..n]));
        s.again = true;

        // The next sample belongs to the second handshake or, if it stays
        // asleep, to the final drain check. Only that slot is still live.
        h.pump.sessions[1].again = !draining;
        const deadline = h.now_ns + @as(i64, h.timeouts.shutdown_ms) * std.time.ns_per_ms;
        try h.stepWithClock(&.{ h.now_ns, deadline - 1, deadline }, if (draining) deadline else null);
        const expected: driver.Stats = if (draining)
            .{ .accepted = 2, .completed = 1, .forced_drain = 1 }
        else
            .{ .accepted = 2, .completed = 1, .handshake_timeouts = 1 };
        try std.testing.expectEqualDeep(expected, h.pump.stats());
        try std.testing.expectEqual(@as(usize, 0), h.pump.activeCount());
    }
}

test "idle deadline between ready sessions permits only the earlier write" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    var h: Harness(2) = undefined;
    try h.init();
    defer h.deinit();
    var first = try h.connect();
    defer first.deinit();
    var first_origin: Origin = .{};
    defer first_origin.close();
    try h.establish(&first, &first_origin);
    var second = try h.connect();
    defer second.deinit();
    var second_origin: Origin = .{};
    defer second_origin.close();
    try h.establish(&second, &second_origin);
    try waitReady(h.pump.sessions[1].origin, .write);
    try h.step(0);

    // Both origins are writable. The first write refreshes only its own idle timer.
    for (&h.pump.sessions) |*s| {
        try std.testing.expect(s.phase == .open);
        s.up[0] = 'x';
        s.up_len = 1;
        try waitReady(s.origin, .write);
    }
    const deadline = h.now_ns + @as(i64, h.timeouts.idle_ms) * std.time.ns_per_ms;
    try h.stepWithClock(&.{ h.now_ns, deadline - 1, deadline, deadline }, null);
    try std.testing.expectEqualDeep(driver.Stats{ .accepted = 2, .idle_timeouts = 1 }, h.pump.stats());
    try std.testing.expectEqual(deadline - 1, h.pump.sessions[0].last_activity_ns);
    try std.testing.expect(h.pump.sessions[1].phase == .free);
    var buf: [1]u8 = undefined;
    try waitReady(first_origin.sock, .read);
    const n = first_origin.recv(&buf);
    try std.testing.expectEqualStrings("x", buf[0..n]);
    for (0..ticks_max) |_| {
        try std.testing.expectEqual(@as(usize, 0), second_origin.recv(&buf));
        if (second_origin.eof) break;
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    } else return error.Stalled;
}

test "idle expiry wins over readable client data on a zero-budget poll" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    for ([_]i32{ 0, 100 }) |wait_ms| {
        var h: Harness(1) = undefined;
        try h.init();
        defer h.deinit();
        var client = try h.connect();
        defer client.deinit();
        var origin: Origin = .{};
        defer origin.close();
        try h.establish(&client, &origin);
        const session = &h.pump.sessions[0];
        for (0..ticks_max) |_| {
            if (session.phase == .open) break;
            try h.step(1);
        } else return error.Stalled;

        try std.testing.expectEqual(@as(usize, 4), client.write("late"));
        client.io();
        try waitReady(session.client, .read);

        // Replay a round-limit continuation to force the positive wait budget to zero.
        session.again = wait_ms != 0;
        const deadline = session.last_activity_ns + @as(i64, h.timeouts.idle_ms) * std.time.ns_per_ms;
        try h.stepAt(.{
            .before_ns = deadline - 1,
            .after_ns = deadline,
        }, wait_ms);
        try std.testing.expectEqual(@as(usize, 0), h.pump.activeCount());
        h.now_ns = deadline;
        try h.step(0);
        try std.testing.expectEqualDeep(driver.Stats{ .accepted = 1, .idle_timeouts = 1 }, h.pump.stats());
        var buf: [8]u8 = undefined;
        for (0..ticks_max) |_| {
            try std.testing.expectEqual(@as(usize, 0), origin.recv(&buf));
            if (origin.eof) break;
            std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
        }
        try std.testing.expect(origin.eof);
    }
}

test "a poll that wakes at the drain deadline forwards no new bytes" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    var h: Harness(1) = undefined;
    try h.init();
    defer h.deinit();
    var client = try h.connect();
    defer client.deinit();
    var origin: Origin = .{};
    defer origin.close();
    try h.establish(&client, &origin);
    try h.step(1);

    try std.testing.expectEqual(@as(usize, 4), client.write("late"));
    client.io();
    const stop = h.now_ns + 150 * std.time.ns_per_ms;
    h.accepting = false;
    try h.stepAt(.{
        .before_ns = h.now_ns,
        .after_ns = stop,
        .drain_deadline_ns = stop,
    }, -1);
    try std.testing.expectEqualDeep(driver.Stats{ .accepted = 1, .forced_drain = 1 }, h.pump.stats());
    var buf: [8]u8 = undefined;
    for (0..ticks_max) |_| {
        try std.testing.expectEqual(@as(usize, 0), origin.recv(&buf));
        if (origin.eof) break;
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(origin.eof);
}

test "drain deadline between ready sessions also closes sleeping slots" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    var h: Harness(3) = undefined;
    try h.init();
    defer h.deinit();
    var first = try h.connect();
    defer first.deinit();
    var second = try h.connect();
    defer second.deinit();
    var silent = try h.connect();
    defer silent.deinit();
    try h.step(0);
    try std.testing.expectEqual(@as(usize, 3), h.pump.activeCount());

    // Both ready handshakes would fail immediately. Only the first may run.
    for (h.pump.sessions[0..2]) |*s| {
        const bad = "EHLO not-tls\r\n\r\n";
        try std.testing.expectEqual(bad.len, s.tls.feedRaw(bad));
        s.again = true;
    }
    h.accepting = false;
    const stop = h.now_ns + 2;
    try h.stepWithClock(&.{ h.now_ns, stop - 1, stop }, stop);
    const expected: driver.Stats = .{ .accepted = 3, .tls_failures = 1, .forced_drain = 2 };
    try std.testing.expectEqualDeep(expected, h.pump.stats());
    h.pump.forceDrain();
    try std.testing.expectEqualDeep(expected, h.pump.stats());
}

test "drain deadline between transfer rounds leaves the next TLS record unsent" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    var h: Harness(1) = undefined;
    try h.init();
    defer h.deinit();
    var client = try h.connect();
    defer client.deinit();
    var origin: Origin = .{};
    defer origin.close();
    try h.establish(&client, &origin);
    const s = &h.pump.sessions[0];

    // The first round sends the staged record. The next would drain the BIO.
    try std.testing.expect(try s.tls.tryWriteRecord("first"));
    s.down_off = 0;
    s.down_len = s.tls.drainRaw(&s.down);
    try std.testing.expect(s.down_len > 0);
    try std.testing.expect(try s.tls.tryWriteRecord("late"));
    s.again = true;
    h.accepting = false;
    const stop = h.now_ns + 2;
    try h.stepWithClock(&.{ h.now_ns, stop - 1, stop }, stop);
    try std.testing.expectEqualDeep(driver.Stats{ .accepted = 1, .forced_drain = 1 }, h.pump.stats());

    for (0..ticks_max) |_| {
        client.io();
        if (client.tcp_eof) break;
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    } else return error.Stalled;
    var got: [16]u8 = undefined;
    switch (client.pipe.readPlain(&got)) {
        .bytes => |n| try std.testing.expectEqualStrings("first", got[0..n]),
        else => return error.MissingFirstRecord,
    }
    try std.testing.expect(client.pipe.readPlain(&got) == .failed);
}

test "handshake and idle deadlines expire only their own sessions" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    var h: Harness(4) = undefined;
    try h.init();
    defer h.deinit();

    var live = try h.connect();
    defer live.deinit();
    var origin: Origin = .{};
    defer origin.close();
    try h.establish(&live, &origin);
    const established_ns = h.now_ns;

    // A TCP client that never starts TLS is accepted, then expires at the handshake deadline.
    var silent = try h.connect();
    defer silent.deinit();
    for (0..ticks_max) |_| {
        try h.step(1);
        if (h.pump.activeCount() == 2) break;
    }
    try std.testing.expectEqual(@as(usize, 2), h.pump.activeCount());
    h.now_ns += @as(i64, h.timeouts.handshake_ms) * std.time.ns_per_ms;
    try h.step(0);
    try std.testing.expectEqual(@as(usize, 1), h.pump.activeCount());
    for (0..ticks_max) |_| {
        if (silent.tcp_eof) break;
        silent.io();
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(silent.tcp_eof);

    // The surviving session still forwards; traffic refreshes its idle deadline.
    try std.testing.expectEqual(@as(usize, 3), live.write("abc"));
    var got: [8]u8 = undefined;
    var got_len: usize = 0;
    for (0..ticks_max) |_| {
        try h.step(1);
        live.io();
        got_len += origin.recv(got[got_len..]);
        if (got_len == 3) break;
    }
    try std.testing.expectEqualStrings("abc", got[0..got_len]);
    const active_ns = h.now_ns;
    try std.testing.expect(active_ns > established_ns);

    h.now_ns = active_ns + @as(i64, h.timeouts.idle_ms) * std.time.ns_per_ms - 1;
    try h.step(0);
    try std.testing.expectEqual(@as(usize, 1), h.pump.activeCount());
    h.now_ns += 1;
    try h.step(0);
    try std.testing.expectEqual(@as(usize, 0), h.pump.activeCount());
    for (0..ticks_max) |_| {
        live.io();
        _ = origin.recv(&got);
        if (live.tcp_eof and origin.eof) break;
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(live.tcp_eof and origin.eof);
    // An idle expiry is an abort, not a clean close_notify.
    var buf: [8]u8 = undefined;
    try std.testing.expect(live.pipe.readPlain(&buf) == .failed);
    try std.testing.expectEqualDeep(driver.Stats{ .accepted = 2, .handshake_timeouts = 1, .idle_timeouts = 1 }, h.pump.stats());
}

test "failed handshakes and refused origins stay isolated; null listener and deinit" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    var h: Harness(2) = undefined;
    try h.init();
    defer h.deinit();

    var live = try h.connect();
    defer live.deinit();
    var origin: Origin = .{};
    defer origin.close();
    try h.establish(&live, &origin);

    // Plaintext garbage fails its own handshake; the established session is unaffected.
    var garbage = try h.connect();
    defer garbage.deinit();
    try std.testing.expect(poller.sendNonBlocking(garbage.sock, "EHLO not-tls\r\n\r\n") != .err);
    var garbage_closed = false;
    for (0..ticks_max) |_| {
        try h.step(1);
        garbage.io();
        if (garbage.tcp_eof) {
            garbage_closed = true;
            break;
        }
    }
    try std.testing.expect(garbage_closed);
    try std.testing.expectEqual(@as(usize, 1), h.pump.activeCount());

    // With no listener, new clients wait in the backlog while live traffic continues.
    h.accepting = false;
    var queued = try h.connect();
    defer queued.deinit();
    try std.testing.expectEqual(@as(usize, 4), live.write("ping"));
    var got: [8]u8 = undefined;
    var got_len: usize = 0;
    for (0..ticks_max) |_| {
        try h.step(1);
        live.io();
        queued.io();
        got_len += origin.recv(got[got_len..]);
        if (got_len == 4) break;
    }
    try std.testing.expectEqualStrings("ping", got[0..got_len]);
    try std.testing.expectEqual(@as(usize, 1), h.pump.activeCount());
    try std.testing.expect(!queued.established());

    // Capacity: once accepting resumes, the second slot fills and a third client waits.
    h.accepting = true;
    var third = try h.connect();
    defer third.deinit();
    for (0..ticks_max) |_| {
        try h.step(1);
        queued.io();
        third.io();
        if (queued.established() or third.established()) break;
    }
    try std.testing.expectEqual(@as(usize, 2), h.pump.activeCount());
    try std.testing.expect(queued.established() != third.established());

    // deinit closes every live socket exactly once: both clients and the origins see EOF.
    h.pump.deinit();
    try h.assertInvariants();
    h.pump.initInPlace();
    for (0..ticks_max) |_| {
        live.io();
        _ = origin.recv(&got);
        if (live.tcp_eof and origin.eof) break;
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(live.tcp_eof and origin.eof);
}

test "refused origin closes the session after the handshake" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    var h: Harness(2) = undefined;
    try h.init();
    defer h.deinit();
    // Choose the replacement before closing the original, so the system
    // cannot immediately give this test its old port back.
    const replacement = try TcpListener.bind(std.testing.io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 1);
    h.origin_listener.close(std.testing.io);
    h.origin_listener = replacement;

    var client = try h.connect();
    defer client.deinit();
    var closed = false;
    for (0..ticks_max) |_| {
        try h.step(1);
        client.io();
        if (client.tcp_eof and h.pump.activeCount() == 0) {
            closed = true;
            break;
        }
    }
    try std.testing.expect(closed);
    try std.testing.expect(client.established());
    try std.testing.expectEqualDeep(driver.Stats{ .accepted = 1, .connect_failures = 1 }, h.pump.stats());
}

test "a connect deadline reached before writable readiness wins exactly once" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    var h: Harness(1) = undefined;
    try h.init();
    defer h.deinit();
    var client = try h.connect();
    defer client.deinit();
    var origin: Origin = .{};
    defer origin.close();
    try h.establish(&client, &origin);

    // Replay an unfinished dial with real owned sockets. Loopback connects
    // can otherwise finish immediately, before a test can advance its clock.
    const session = &h.pump.sessions[0];
    session.phase = .connecting;
    session.phase_start_ns = h.now_ns;
    h.now_ns += @as(i64, h.timeouts.connect_ms) * std.time.ns_per_ms;
    try h.step(0);
    try h.step(0);
    try std.testing.expectEqualDeep(driver.Stats{ .accepted = 1, .connect_timeouts = 1 }, h.pump.stats());
}

test "a missing client close_notify cannot count as a completed stream" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    var h: Harness(1) = undefined;
    try h.init();
    defer h.deinit();
    var client = try h.connect();
    defer client.deinit();
    var origin: Origin = .{};
    defer origin.close();
    try h.establish(&client, &origin);
    poller.shutdownWrite(client.sock);
    var buf: [1]u8 = undefined;
    for (0..ticks_max) |_| {
        try h.step(1);
        if (h.pump.activeCount() != 0) continue;
        switch (poller.recvNonBlocking(origin.sock, &buf)) {
            .would_block => continue,
            .err => break,
            .eof => return error.UnexpectedEof,
            .bytes => return error.UnexpectedBytes,
        }
    } else return error.Stalled;
    try std.testing.expectEqualDeep(driver.Stats{ .accepted = 1, .tls_failures = 1 }, h.pump.stats());
}

test "slow client reader backpressures the origin and resumes on client writability alone" {
    if (comptime !build_options.enable_tls) return error.SkipZigTest;
    var h: Harness(4) = undefined;
    try h.init();
    defer h.deinit();

    var client = try h.connect();
    defer client.deinit();
    var origin: Origin = .{};
    defer origin.close();
    try h.establish(&client, &origin);

    // The client neither reads nor writes until the origin can no longer send.
    const cap: usize = 64 * 1024 * 1024;
    var chunk: [4096]u8 = undefined;
    var sent: usize = 0;
    var idle_ticks: usize = 0;
    var tick: usize = 0;
    while (idle_ticks < 200 and sent < cap) : (tick += 1) {
        if (tick >= 200_000) return error.Stalled;
        for (chunk[0..], 0..) |*b, i| b.* = pattern(6, sent + i);
        const n = origin.send(&chunk);
        sent += n;
        idle_ticks = if (n == 0) idle_ticks + 1 else 0;
        try h.step(0);
    }
    try std.testing.expect(sent < cap);

    // Only the client socket becoming writable can move the queued records now.
    var received: usize = 0;
    for (0..200_000) |_| {
        if (received == sent) break;
        try h.step(1);
        client.io();
        try std.testing.expect(!client.failed);
        _ = try drainPlain(&client, 6, &received);
    }
    try std.testing.expectEqual(sent, received);
    try std.testing.expectEqual(@as(usize, 1), h.pump.activeCount());
}
