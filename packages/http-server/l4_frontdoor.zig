//! l4_frontdoor: Zero-TLS, zero-HTTP non-blocking L4 SNI-passthrough front door
//! driving `ConnPipeline` over `core_io.poller` and `core_io.nb_connect` with
//! bounded connection caps, token-bucket accept rate limiting, PROXY v2 emission,
//! route pinning, and full-duplex backpressured byte splicing.

const std = @import("std");
const assert = std.debug.assert;
const core_io = @import("core_io");
const poller = core_io.poller;
const nb_connect = core_io.nb_connect;
const os_driver = core_io.os_driver;
const snapshot = @import("snapshot.zig");
const conn_pipeline = @import("conn_pipeline.zig");

const ns_per_ms: i64 = std.time.ns_per_ms;
const ns_per_s: u64 = std.time.ns_per_s;
const io_chunk_bytes: usize = 4096;
const stop_check_interval_ms: i32 = 50;
const accept_backoff_ms: i64 = 25;

/// Fixed-point nanosecond token-bucket rate limiter (zero heap, zero float).
pub const TokenBucket = struct {
    rate_per_sec: u32 = 0,
    burst: u32 = 0,
    tokens_scaled: u64 = 0,
    last_refill_ns: i64 = 0,
    initialized: bool = false,

    pub fn init(rate_per_sec: u32, burst: u32) TokenBucket {
        const eff_burst: u32 = if (rate_per_sec == 0) 0 else if (burst == 0) rate_per_sec else burst;
        return .{
            .rate_per_sec = rate_per_sec,
            .burst = eff_burst,
        };
    }

    pub fn allow(self: *TokenBucket, now_ns: i64) bool {
        if (self.rate_per_sec == 0) return true;
        const cap_scaled: u64 = @as(u64, self.burst) *| ns_per_s;
        if (!self.initialized) {
            self.initialized = true;
            self.last_refill_ns = now_ns;
            self.tokens_scaled = cap_scaled;
        } else if (now_ns > self.last_refill_ns) {
            const elapsed_ns: u64 = @intCast(now_ns - self.last_refill_ns);
            const added: u64 = elapsed_ns *| @as(u64, self.rate_per_sec);
            self.tokens_scaled = @min(cap_scaled, self.tokens_scaled +| added);
            self.last_refill_ns = now_ns;
        }
        if (self.tokens_scaled < ns_per_s) return false;
        self.tokens_scaled -= ns_per_s;
        return true;
    }
};

pub const L4FrontDoorConfig = struct {
    max_connections: u32 = 0,
    accept_rate_per_sec: u32 = 0,
    accept_burst: u32 = 0,
    peek_timeout_ms: u32 = 5_000,
    connect_timeout_ms: u32 = 5_000,
    idle_timeout_ms: u32 = 60_000,
    trusted_proxies: conn_pipeline.TrustedProxyList = .{},
    max_accepts: u64 = 0,
    stop_flag: ?*const std.atomic.Value(bool) = null,
};

pub const L4FrontDoorStats = struct {
    accepted: u64 = 0,
    active: u32 = 0,
    rejected_cap: u64 = 0,
    rejected_rate_limit: u64 = 0,
    sni_routed: u64 = 0,
    sni_rejected: u64 = 0,
    non_passthrough_rejected: u64 = 0,
    upstream_connect_failed: u64 = 0,
    upstream_connect_timeout: u64 = 0,
    peek_timeout: u64 = 0,
    idle_timeout: u64 = 0,
    drain_closed: u64 = 0,
    completed: u64 = 0,
    bytes_to_upstream: u64 = 0,
    bytes_to_downstream: u64 = 0,
};

const ConnPhase = enum(u8) {
    free,
    peeking,
    connecting,
    splicing,
};

const OutBuf = struct {
    data: [io_chunk_bytes]u8 = undefined,
    pos: u16 = 0,
    len: u16 = 0,

    fn pending(self: *const OutBuf) []const u8 {
        assert(self.pos <= self.len);
        return self.data[self.pos..self.len];
    }

    fn isEmpty(self: *const OutBuf) bool {
        return self.pos == self.len;
    }

    fn clear(self: *OutBuf) void {
        self.pos = 0;
        self.len = 0;
    }

    fn advance(self: *OutBuf, n: usize) void {
        assert(self.pos + n <= self.len);
        self.pos += @intCast(n);
        if (self.pos == self.len) {
            self.pos = 0;
            self.len = 0;
        }
    }
};

const ConnSlot = struct {
    phase: ConnPhase = .free,
    downstream_sock: poller.SocketHandle = poller.invalid_socket,
    upstream_sock: poller.SocketHandle = poller.invalid_socket,
    pipeline: conn_pipeline.ConnPipeline = .{},
    d2u_out: OutBuf = .{},
    u2d_out: OutBuf = .{},
    downstream_eof: bool = false,
    upstream_eof: bool = false,
    downstream_shut_wr: bool = false,
    upstream_shut_wr: bool = false,
    deadline_ns: i64 = 0,
    last_activity_ns: i64 = 0,
};

const token_listener: usize = 0;

fn tokenDownstream(slot_idx: usize) usize {
    return 1 + slot_idx * 2;
}

fn tokenUpstream(slot_idx: usize) usize {
    return 2 + slot_idx * 2;
}

fn buildPeerEndpoint(peer_ip: std.Io.net.IpAddress, local_ip: std.Io.net.IpAddress) core_io.proxy_v2.Endpoint {
    switch (peer_ip) {
        .ip4 => |src4| {
            const dst4 = switch (local_ip) {
                .ip4 => |d| d,
                .ip6 => std.Io.net.Ip4Address{ .bytes = .{ 0, 0, 0, 0 }, .port = 0 },
            };
            return .{ .inet4 = .{
                .src_ip = src4.bytes,
                .dst_ip = dst4.bytes,
                .src_port = src4.port,
                .dst_port = dst4.port,
            } };
        },
        .ip6 => |src6| {
            const dst6 = switch (local_ip) {
                .ip6 => |d| d,
                .ip4 => std.Io.net.Ip6Address.unspecified(0),
            };
            return .{ .inet6 = .{
                .src_ip = src6.bytes,
                .dst_ip = dst6.bytes,
                .src_port = src6.port,
                .dst_port = dst6.port,
            } };
        },
    }
}

fn parseUpstreamIp(host: []const u8, port: u16) ?std.Io.net.IpAddress {
    if (port == 0 or host.len == 0) return null;
    if (std.mem.eql(u8, host, "localhost")) {
        return .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = port } };
    }
    const clean = if (host.len >= 2 and host[0] == '[' and host[host.len - 1] == ']')
        host[1 .. host.len - 1]
    else
        host;
    return std.Io.net.IpAddress.parse(clean, port) catch null;
}

fn clampDeadlineMs(current_limit: ?i32, now_ns: i64, deadline_ns: i64) ?i32 {
    const rem_ns = deadline_ns - now_ns;
    const rem_ms: i32 = if (rem_ns <= 0)
        0
    else blk: {
        const ceil_ms: i64 = @divTrunc(rem_ns + ns_per_ms - 1, ns_per_ms);
        break :blk @intCast(@min(ceil_ms, @as(i64, std.math.maxInt(i32))));
    };
    return if (current_limit) |cur| @min(cur, rem_ms) else rem_ms;
}

/// Fixed-capacity non-blocking L4 SNI-passthrough front door backed by `ConnPipeline`.
pub fn L4FrontDoor(comptime capacity_max: u32) type {
    comptime {
        assert(capacity_max > 0);
        assert(@as(usize, capacity_max) * 2 + 1 <= poller.max_fds_cap);
    }

    const max_fds: usize = @as(usize, capacity_max) * 2 + 1;

    return struct {
        const Self = @This();

        config: L4FrontDoorConfig = .{},
        rate_limiter: TokenBucket = .{},
        stats: L4FrontDoorStats = .{},
        poll: poller.Poller(max_fds) = .{},
        slots: [capacity_max]ConnSlot = @splat(.{}),
        effective_max_conns: u32 = capacity_max,
        accept_backoff_until_ns: i64 = 0,

        pub fn initInPlace(self: *Self, config: L4FrontDoorConfig) void {
            const eff_max: u32 = if (config.max_connections == 0)
                capacity_max
            else
                @min(config.max_connections, capacity_max);
            self.config = config;
            self.rate_limiter = TokenBucket.init(config.accept_rate_per_sec, config.accept_burst);
            self.stats = .{};
            self.poll.clear();
            self.effective_max_conns = eff_max;
            self.accept_backoff_until_ns = 0;
            for (&self.slots) |*slot| {
                slot.* = .{};
            }
        }

        pub fn deinit(self: *Self, store: *snapshot.SnapshotStore) void {
            for (0..capacity_max) |idx| {
                if (self.slots[idx].phase != .free) {
                    self.closeSlot(idx, store, false);
                }
            }
            assert(self.stats.active == 0);
        }

        /// Runs one bounded poll iteration against `listener` and `store`.
        /// Returns `false` when the listener encounters a fatal accept error.
        pub fn step(
            self: *Self,
            io: std.Io,
            listener: *const os_driver.TcpListener,
            store: *snapshot.SnapshotStore,
            wait_ms: i32,
        ) bool {
            const pre_now_ns: i64 = @intCast(std.Io.Clock.awake.now(io).nanoseconds);
            self.sweepDrainedSlots(store);
            self.sweepTimeouts(store, pre_now_ns);

            if (self.accept_backoff_until_ns > 0 and pre_now_ns >= self.accept_backoff_until_ns) {
                self.accept_backoff_until_ns = 0;
            }

            self.poll.clear();
            const accept_open = (self.config.max_accepts == 0 or self.stats.accepted < self.config.max_accepts) and
                self.accept_backoff_until_ns == 0;
            if (accept_open) {
                _ = self.poll.add(listener.handle(), token_listener, true, false);
            }

            for (0..capacity_max) |idx| {
                const slot = &self.slots[idx];
                switch (slot.phase) {
                    .free => {},
                    .peeking => {
                        _ = self.poll.add(slot.downstream_sock, tokenDownstream(idx), true, false);
                    },
                    .connecting => {
                        _ = self.poll.add(slot.upstream_sock, tokenUpstream(idx), false, true);
                    },
                    .splicing => {
                        const want_d_read = !slot.downstream_eof and
                            !slot.pipeline.pauseDownstreamRead() and
                            slot.pipeline.d2u.availableWrite() > 0;
                        const want_d_write = !slot.downstream_shut_wr and
                            (!slot.u2d_out.isEmpty() or slot.pipeline.u2d.availableRead() > 0);
                        if (want_d_read or want_d_write) {
                            _ = self.poll.add(slot.downstream_sock, tokenDownstream(idx), want_d_read, want_d_write);
                        }

                        const want_u_read = !slot.upstream_eof and
                            !slot.pipeline.pauseUpstreamRead() and
                            slot.pipeline.u2d.availableWrite() > 0;
                        const want_u_write = !slot.upstream_shut_wr and
                            (!slot.d2u_out.isEmpty() or slot.pipeline.d2u.availableRead() > 0);
                        if (want_u_read or want_u_write) {
                            _ = self.poll.add(slot.upstream_sock, tokenUpstream(idx), want_u_read, want_u_write);
                        }
                    },
                }
            }

            const eff_wait_ms = self.computeEffectiveWaitMs(pre_now_ns, wait_ms);
            const ready_count = self.poll.wait(eff_wait_ms);
            const post_now_ns: i64 = @intCast(std.Io.Clock.awake.now(io).nanoseconds);

            self.sweepDrainedSlots(store);

            if (ready_count > 0) {
                var idx: usize = 0;
                while (idx < self.poll.len) : (idx += 1) {
                    const ev = self.poll.entry(idx);
                    if (!ev.readable and !ev.writable and !ev.err) continue;
                    if (ev.token == token_listener) {
                        if (ev.err) return false;
                        if (ev.readable) {
                            if (!self.acceptPending(listener, store, post_now_ns)) return false;
                        }
                        continue;
                    }
                    const rel = ev.token - 1;
                    const slot_idx = rel / 2;
                    const is_upstream = (rel % 2) == 1;
                    if (slot_idx >= capacity_max) continue;
                    if (self.slots[slot_idx].phase == .free) continue;
                    self.handleSocketEvent(slot_idx, is_upstream, ev, store, post_now_ns);
                }
            }

            self.sweepTimeouts(store, post_now_ns);
            return true;
        }

        /// Runs the non-blocking front door loop until `stop_flag` is set,
        /// `max_accepts` connections have been accepted and drained, or the
        /// listener hits a fatal error.
        pub fn runLoop(
            self: *Self,
            io: std.Io,
            listener: *os_driver.TcpListener,
            store: *snapshot.SnapshotStore,
            poll_ms: i32,
        ) void {
            _ = listener.setListenerNonBlocking();
            defer self.deinit(store);

            while (true) {
                if (self.config.stop_flag) |flag| {
                    if (flag.load(.acquire)) break;
                }
                if (self.config.max_accepts > 0 and self.stats.accepted >= self.config.max_accepts and self.stats.active == 0) {
                    break;
                }
                if (!self.step(io, listener, store, poll_ms)) break;
            }
        }

        fn effectiveIdleNs(self: *const Self, slot: *const ConnSlot) i64 {
            const global_ms = self.config.idle_timeout_ms;
            const route_ms: u32 = if (slot.pipeline.matched_route) |r| r.idle_timeout_ms else 0;
            const eff_ms: u32 = if (global_ms > 0 and route_ms > 0)
                @min(global_ms, route_ms)
            else if (route_ms > 0)
                route_ms
            else
                global_ms;
            return @as(i64, eff_ms) * ns_per_ms;
        }

        fn computeEffectiveWaitMs(self: *const Self, now_ns: i64, wait_ms: i32) i32 {
            var limit: ?i32 = if (wait_ms >= 0) wait_ms else null;
            if (self.config.stop_flag != null) {
                limit = if (limit) |cur| @min(cur, stop_check_interval_ms) else stop_check_interval_ms;
            }
            if (self.accept_backoff_until_ns > 0) {
                limit = clampDeadlineMs(limit, now_ns, self.accept_backoff_until_ns);
            }
            for (0..capacity_max) |idx| {
                const slot = &self.slots[idx];
                switch (slot.phase) {
                    .free => {},
                    .peeking => {
                        if (self.config.peek_timeout_ms > 0) {
                            limit = clampDeadlineMs(limit, now_ns, slot.deadline_ns);
                        }
                    },
                    .connecting => {
                        if (self.config.connect_timeout_ms > 0) {
                            limit = clampDeadlineMs(limit, now_ns, slot.deadline_ns);
                        }
                    },
                    .splicing => {
                        const idle_ns = self.effectiveIdleNs(slot);
                        if (idle_ns > 0) {
                            limit = clampDeadlineMs(limit, now_ns, slot.last_activity_ns + idle_ns);
                        }
                    },
                }
            }
            return limit orelse -1;
        }

        fn sweepDrainedSlots(self: *Self, store: *snapshot.SnapshotStore) void {
            for (0..capacity_max) |idx| {
                const slot = &self.slots[idx];
                if (slot.phase == .free) continue;
                const pin_invalid = if (slot.pipeline.route_pin) |pin| !store.isPinValid(pin) else false;
                const handle_invalid = if (slot.pipeline.handle) |h| !store.isHandleValid(h) else false;
                if (pin_invalid or handle_invalid) {
                    self.stats.drain_closed += 1;
                    self.closeSlot(idx, store, false);
                }
            }
        }

        fn acceptPending(
            self: *Self,
            listener: *const os_driver.TcpListener,
            store: *snapshot.SnapshotStore,
            now_ns: i64,
        ) bool {
            var accepted_this_tick: u32 = 0;
            const tick_cap: u32 = @max(16, self.effective_max_conns);
            while (accepted_this_tick < tick_cap) : (accepted_this_tick += 1) {
                if (self.config.max_accepts > 0 and self.stats.accepted >= self.config.max_accepts) break;
                switch (poller.acceptPeerNonBlocking(listener.handle())) {
                    .would_block => break,
                    .err => |kind| {
                        if (kind == .resource_exhausted) {
                            self.accept_backoff_until_ns = now_ns + accept_backoff_ms * ns_per_ms;
                            return true;
                        }
                        return kind.isRecoverable();
                    },
                    .accepted => |peer| {
                        if (self.stats.active >= self.effective_max_conns) {
                            poller.closeSocket(peer.handle);
                            self.stats.rejected_cap += 1;
                            continue;
                        }
                        if (!self.rate_limiter.allow(now_ns)) {
                            poller.closeSocket(peer.handle);
                            self.stats.rejected_rate_limit += 1;
                            continue;
                        }
                        const slot_idx = self.findFreeSlot() orelse {
                            poller.closeSocket(peer.handle);
                            self.stats.rejected_cap += 1;
                            continue;
                        };
                        const local_ip = poller.socketLocalIp(peer.handle) orelse {
                            poller.closeSocket(peer.handle);
                            self.stats.sni_rejected += 1;
                            continue;
                        };
                        const endpoint = buildPeerEndpoint(peer.peer_ip, local_ip);
                        const trusted = self.config.trusted_proxies.isTrusted(endpoint);
                        var pipeline = conn_pipeline.ConnPipeline.initWithTrust(store, endpoint, trusted);
                        if (pipeline.stage == .closed) {
                            pipeline.deinit(store);
                            poller.closeSocket(peer.handle);
                            self.stats.sni_rejected += 1;
                            continue;
                        }
                        const slot = &self.slots[slot_idx];
                        slot.* = .{
                            .phase = .peeking,
                            .downstream_sock = peer.handle,
                            .upstream_sock = poller.invalid_socket,
                            .pipeline = pipeline,
                            .deadline_ns = now_ns + @as(i64, self.config.peek_timeout_ms) * ns_per_ms,
                            .last_activity_ns = now_ns,
                        };
                        self.stats.accepted += 1;
                        self.stats.active += 1;
                    },
                }
            }
            return true;
        }

        fn findFreeSlot(self: *const Self) ?usize {
            for (0..capacity_max) |idx| {
                if (self.slots[idx].phase == .free) return idx;
            }
            return null;
        }

        fn handleSocketEvent(
            self: *Self,
            slot_idx: usize,
            is_upstream: bool,
            ev: poller.ReadyEntry,
            store: *snapshot.SnapshotStore,
            now_ns: i64,
        ) void {
            const slot = &self.slots[slot_idx];
            switch (slot.phase) {
                .free => {},
                .peeking => {
                    if (is_upstream) return;
                    if (ev.err) {
                        self.stats.sni_rejected += 1;
                        self.closeSlot(slot_idx, store, false);
                        return;
                    }
                    if (ev.readable) {
                        self.pumpPeek(slot_idx, store, now_ns);
                    }
                },
                .connecting => {
                    if (!is_upstream) return;
                    switch (nb_connect.pollConnectNonBlocking(slot.upstream_sock)) {
                        .in_progress => {},
                        .err => {
                            self.stats.upstream_connect_failed += 1;
                            self.closeSlot(slot_idx, store, false);
                        },
                        .connected => {
                            slot.phase = .splicing;
                            slot.last_activity_ns = now_ns;
                            self.stats.sni_routed += 1;
                            self.flushToUpstream(slot_idx, store, now_ns);
                        },
                    }
                },
                .splicing => {
                    if (ev.err) {
                        self.closeSlot(slot_idx, store, false);
                        return;
                    }
                    if (!is_upstream) {
                        if (ev.readable and !slot.downstream_eof) {
                            self.readDownstream(slot_idx, store, now_ns);
                            if (self.slots[slot_idx].phase == .free) return;
                        }
                        if (ev.writable and !slot.downstream_shut_wr) {
                            self.flushToDownstream(slot_idx, store, now_ns);
                            if (self.slots[slot_idx].phase == .free) return;
                        }
                    } else {
                        if (ev.readable and !slot.upstream_eof) {
                            self.readUpstream(slot_idx, store, now_ns);
                            if (self.slots[slot_idx].phase == .free) return;
                        }
                        if (ev.writable and !slot.upstream_shut_wr) {
                            self.flushToUpstream(slot_idx, store, now_ns);
                            if (self.slots[slot_idx].phase == .free) return;
                        }
                    }
                    self.maybeFinalizeHalfClose(slot_idx, store);
                },
            }
        }

        fn pumpPeek(self: *Self, slot_idx: usize, store: *snapshot.SnapshotStore, now_ns: i64) void {
            const slot = &self.slots[slot_idx];
            var tmp: [io_chunk_bytes]u8 = undefined;
            switch (poller.recvNonBlocking(slot.downstream_sock, &tmp)) {
                .would_block => return,
                .eof, .err => {
                    self.stats.sni_rejected += 1;
                    self.closeSlot(slot_idx, store, false);
                    return;
                },
                .bytes => |n| {
                    slot.last_activity_ns = now_ns;
                    const accepted = slot.pipeline.feedDownstream(tmp[0..n]);
                    if (accepted < n and (slot.pipeline.stage == .proxy_v2_peek or slot.pipeline.stage == .sni_peek)) {
                        self.stats.sni_rejected += 1;
                        self.closeSlot(slot_idx, store, false);
                        return;
                    }
                },
            }

            switch (slot.pipeline.stage) {
                .proxy_v2_peek, .sni_peek => {},
                .closed => {
                    self.stats.sni_rejected += 1;
                    self.closeSlot(slot_idx, store, false);
                },
                .tls_ready => {
                    self.stats.non_passthrough_rejected += 1;
                    self.closeSlot(slot_idx, store, false);
                },
                .l4_splice => {
                    const route = slot.pipeline.matched_route orelse {
                        self.stats.sni_rejected += 1;
                        self.closeSlot(slot_idx, store, false);
                        return;
                    };
                    const upstream_ip = parseUpstreamIp(route.upstream_host.slice(), route.upstream_port) orelse {
                        self.stats.upstream_connect_failed += 1;
                        self.closeSlot(slot_idx, store, false);
                        return;
                    };
                    const route_timeout = if (route.connect_timeout_ms > 0)
                        @min(self.config.connect_timeout_ms, route.connect_timeout_ms)
                    else
                        self.config.connect_timeout_ms;
                    switch (nb_connect.startConnectNonBlocking(upstream_ip)) {
                        .err => {
                            self.stats.upstream_connect_failed += 1;
                            self.closeSlot(slot_idx, store, false);
                        },
                        .connected => |sock| {
                            slot.upstream_sock = sock;
                            slot.phase = .splicing;
                            slot.last_activity_ns = now_ns;
                            self.stats.sni_routed += 1;
                            self.flushToUpstream(slot_idx, store, now_ns);
                        },
                        .in_progress => |sock| {
                            slot.upstream_sock = sock;
                            slot.phase = .connecting;
                            slot.deadline_ns = now_ns + @as(i64, route_timeout) * ns_per_ms;
                        },
                    }
                },
            }
        }

        fn readDownstream(self: *Self, slot_idx: usize, store: *snapshot.SnapshotStore, now_ns: i64) void {
            const slot = &self.slots[slot_idx];
            const avail = slot.pipeline.d2u.availableWrite();
            if (avail == 0) return;
            var tmp: [io_chunk_bytes]u8 = undefined;
            const want = @min(tmp.len, avail);
            switch (poller.recvNonBlocking(slot.downstream_sock, tmp[0..want])) {
                .would_block => {},
                .eof => {
                    slot.downstream_eof = true;
                },
                .err => {
                    self.closeSlot(slot_idx, store, false);
                },
                .bytes => |n| {
                    slot.last_activity_ns = now_ns;
                    const pushed = slot.pipeline.feedDownstream(tmp[0..n]);
                    assert(pushed == n);
                    self.flushToUpstream(slot_idx, store, now_ns);
                },
            }
        }

        fn readUpstream(self: *Self, slot_idx: usize, store: *snapshot.SnapshotStore, now_ns: i64) void {
            const slot = &self.slots[slot_idx];
            const avail = slot.pipeline.u2d.availableWrite();
            if (avail == 0) return;
            var tmp: [io_chunk_bytes]u8 = undefined;
            const want = @min(tmp.len, avail);
            switch (poller.recvNonBlocking(slot.upstream_sock, tmp[0..want])) {
                .would_block => {},
                .eof => {
                    slot.upstream_eof = true;
                },
                .err => {
                    self.closeSlot(slot_idx, store, false);
                },
                .bytes => |n| {
                    slot.last_activity_ns = now_ns;
                    const pushed = slot.pipeline.feedUpstream(tmp[0..n]);
                    assert(pushed == n);
                    self.flushToDownstream(slot_idx, store, now_ns);
                },
            }
        }

        fn flushToUpstream(self: *Self, slot_idx: usize, store: *snapshot.SnapshotStore, now_ns: i64) void {
            const slot = &self.slots[slot_idx];
            var rounds: u32 = 0;
            while (rounds < 16) : (rounds += 1) {
                if (slot.d2u_out.isEmpty()) {
                    const n = slot.pipeline.drainToUpstream(&slot.d2u_out.data);
                    if (n == 0) break;
                    slot.d2u_out.pos = 0;
                    slot.d2u_out.len = @intCast(n);
                }
                const pending = slot.d2u_out.pending();
                switch (poller.sendNonBlocking(slot.upstream_sock, pending)) {
                    .would_block => break,
                    .err => {
                        self.closeSlot(slot_idx, store, false);
                        return;
                    },
                    .bytes => |written| {
                        slot.d2u_out.advance(written);
                        slot.last_activity_ns = now_ns;
                        self.stats.bytes_to_upstream += written;
                        if (written < pending.len) break;
                    },
                }
            }
        }

        fn flushToDownstream(self: *Self, slot_idx: usize, store: *snapshot.SnapshotStore, now_ns: i64) void {
            const slot = &self.slots[slot_idx];
            var rounds: u32 = 0;
            while (rounds < 16) : (rounds += 1) {
                if (slot.u2d_out.isEmpty()) {
                    const n = slot.pipeline.drainToDownstream(&slot.u2d_out.data);
                    if (n == 0) break;
                    slot.u2d_out.pos = 0;
                    slot.u2d_out.len = @intCast(n);
                }
                const pending = slot.u2d_out.pending();
                switch (poller.sendNonBlocking(slot.downstream_sock, pending)) {
                    .would_block => break,
                    .err => {
                        self.closeSlot(slot_idx, store, false);
                        return;
                    },
                    .bytes => |written| {
                        slot.u2d_out.advance(written);
                        slot.last_activity_ns = now_ns;
                        self.stats.bytes_to_downstream += written;
                        if (written < pending.len) break;
                    },
                }
            }
        }

        fn maybeFinalizeHalfClose(self: *Self, slot_idx: usize, store: *snapshot.SnapshotStore) void {
            const slot = &self.slots[slot_idx];
            if (slot.phase != .splicing) return;

            if (slot.downstream_eof and !slot.upstream_shut_wr and slot.d2u_out.isEmpty() and slot.pipeline.d2u.availableRead() == 0) {
                poller.shutdownWrite(slot.upstream_sock);
                slot.upstream_shut_wr = true;
            }
            if (slot.upstream_eof and !slot.downstream_shut_wr and slot.u2d_out.isEmpty() and slot.pipeline.u2d.availableRead() == 0) {
                poller.shutdownWrite(slot.downstream_sock);
                slot.downstream_shut_wr = true;
            }
            if (slot.downstream_shut_wr and slot.upstream_shut_wr) {
                self.closeSlot(slot_idx, store, true);
            }
        }

        fn sweepTimeouts(self: *Self, store: *snapshot.SnapshotStore, now_ns: i64) void {
            for (0..capacity_max) |idx| {
                const slot = &self.slots[idx];
                switch (slot.phase) {
                    .free => {},
                    .peeking => {
                        if (self.config.peek_timeout_ms > 0 and now_ns >= slot.deadline_ns) {
                            self.stats.peek_timeout += 1;
                            self.closeSlot(idx, store, false);
                        }
                    },
                    .connecting => {
                        if (self.config.connect_timeout_ms > 0 and now_ns >= slot.deadline_ns) {
                            self.stats.upstream_connect_timeout += 1;
                            self.closeSlot(idx, store, false);
                        }
                    },
                    .splicing => {
                        const idle_ns = self.effectiveIdleNs(slot);
                        if (idle_ns > 0 and now_ns - slot.last_activity_ns >= idle_ns) {
                            self.stats.idle_timeout += 1;
                            self.closeSlot(idx, store, false);
                        }
                    },
                }
            }
        }

        fn closeSlot(self: *Self, slot_idx: usize, store: *snapshot.SnapshotStore, clean_complete: bool) void {
            const slot = &self.slots[slot_idx];
            if (slot.phase == .free) return;
            if (poller.isValid(slot.downstream_sock)) {
                poller.closeSocket(slot.downstream_sock);
                slot.downstream_sock = poller.invalid_socket;
            }
            if (poller.isValid(slot.upstream_sock)) {
                nb_connect.closeNonBlockingSocket(slot.upstream_sock);
                slot.upstream_sock = poller.invalid_socket;
            }
            slot.pipeline.deinit(store);
            slot.d2u_out.clear();
            slot.u2d_out.clear();
            slot.phase = .free;
            assert(self.stats.active > 0);
            self.stats.active -= 1;
            if (clean_complete) {
                self.stats.completed += 1;
            }
        }
    };
}

fn buildTestClientHello(sni: []const u8, out: []u8) []const u8 {
    var hs: [512]u8 = @splat(0);
    var p: usize = 4;
    hs[p] = 0x03;
    hs[p + 1] = 0x03;
    p += 2;
    p += 32;
    hs[p] = 0;
    p += 1;
    std.mem.writeInt(u16, hs[p..][0..2], 2, .big);
    p += 2;
    hs[p] = 0x13;
    hs[p + 1] = 0x01;
    p += 2;
    hs[p] = 1;
    hs[p + 1] = 0;
    p += 2;

    const sni_list_len: u16 = @intCast(3 + sni.len);
    const sni_ext_len: u16 = 2 + sni_list_len;
    const total_ext_len: u16 = 4 + sni_ext_len;
    std.mem.writeInt(u16, hs[p..][0..2], total_ext_len, .big);
    p += 2;
    std.mem.writeInt(u16, hs[p..][0..2], 0x0000, .big);
    p += 2;
    std.mem.writeInt(u16, hs[p..][0..2], sni_ext_len, .big);
    p += 2;
    std.mem.writeInt(u16, hs[p..][0..2], sni_list_len, .big);
    p += 2;
    hs[p] = 0;
    p += 1;
    std.mem.writeInt(u16, hs[p..][0..2], @intCast(sni.len), .big);
    p += 2;
    @memcpy(hs[p .. p + sni.len], sni);
    p += sni.len;

    const hs_body_len = p - 4;
    hs[0] = 0x01;
    hs[1] = @intCast((hs_body_len >> 16) & 0xff);
    hs[2] = @intCast((hs_body_len >> 8) & 0xff);
    hs[3] = @intCast(hs_body_len & 0xff);

    out[0] = 0x16;
    out[1] = 0x03;
    out[2] = 0x01;
    std.mem.writeInt(u16, out[3..5], @intCast(p), .big);
    @memcpy(out[5 .. 5 + p], hs[0..p]);
    return out[0 .. 5 + p];
}

test "TokenBucket enforces burst and nanosecond refill without overflow" {
    var disabled = TokenBucket.init(0, 0);
    try std.testing.expect(disabled.allow(0));
    try std.testing.expect(disabled.allow(0));

    var bucket = TokenBucket.init(2, 2);
    try std.testing.expect(bucket.allow(1_000_000_000));
    try std.testing.expect(bucket.allow(1_000_000_000));
    try std.testing.expect(!bucket.allow(1_000_000_000));
    try std.testing.expect(!bucket.allow(1_400_000_000));
    try std.testing.expect(bucket.allow(1_500_000_000));
    try std.testing.expect(!bucket.allow(1_500_000_000));
}

test "L4FrontDoor peeks SNI, writes PROXY v2 header, pins route, and splices full-duplex over loopback" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    var backend_listener = try os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer backend_listener.close(io);
    const backend_port = backend_listener.bound_addr.port;

    var front_listener = try os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer front_listener.close(io);
    const front_port = front_listener.bound_addr.port;

    const store = try alloc.create(snapshot.SnapshotStore);
    defer alloc.destroy(store);
    store.* = .{};

    const specs = [_]snapshot.RouteSpec{
        .{
            .host = "pass.example.com",
            .upstream_host = "127.0.0.1",
            .upstream_port = backend_port,
            .l4_passthrough = true,
            .proxy_v2_write = true,
        },
        .{
            .host = "l7.example.com",
            .upstream_host = "127.0.0.1",
            .upstream_port = backend_port,
            .l4_passthrough = false,
        },
    };
    const apply_res = store.apply(&specs, .off, .overwrite_and_strip);
    try std.testing.expect(apply_res == .applied);

    const fd = try alloc.create(L4FrontDoor(4));
    defer alloc.destroy(fd);
    fd.initInPlace(.{
        .max_connections = 4,
        .peek_timeout_ms = 2_000,
        .connect_timeout_ms = 2_000,
        .idle_timeout_ms = 5_000,
        .max_accepts = 3,
    });

    const BackendArgs = struct {
        io: std.Io,
        listener: *os_driver.TcpListener,
        expected_hello: []const u8,
        ok: *std.atomic.Value(bool),
    };
    const BackendRunner = struct {
        fn run(args: BackendArgs) void {
            var conn = args.listener.accept(args.io) catch return;
            defer conn.close(args.io);
            var recv_buf: [1024]u8 = undefined;
            var total: usize = 0;
            const need = core_io.proxy_v2.inet4_header_bytes + args.expected_hello.len + 5;
            while (total < need) {
                const n = conn.read(args.io, recv_buf[total..]) catch return;
                if (n == 0) break;
                total += n;
            }
            if (total < need) return;
            const hdr = core_io.proxy_v2.parse(recv_buf[0..total]) catch return;
            if (hdr.command != .proxy or hdr.transport != .stream) return;
            if (hdr.endpoint != .inet4) return;
            const after_pv2 = recv_buf[hdr.consumed_bytes..total];
            if (!std.mem.startsWith(u8, after_pv2, args.expected_hello)) return;
            if (!std.mem.eql(u8, after_pv2[args.expected_hello.len..], "hello")) return;
            conn.writeAll(args.io, "world") catch return;
            args.ok.store(true, .release);
        }
    };

    var hello_buf: [256]u8 = undefined;
    const hello = buildTestClientHello("pass.example.com", &hello_buf);
    var backend_ok = std.atomic.Value(bool).init(false);

    const backend_thread = try std.Thread.spawn(.{}, BackendRunner.run, .{BackendArgs{
        .io = io,
        .listener = &backend_listener,
        .expected_hello = hello,
        .ok = &backend_ok,
    }});

    const FrontArgs = struct {
        io: std.Io,
        fd: *L4FrontDoor(4),
        listener: *os_driver.TcpListener,
        store: *snapshot.SnapshotStore,
    };
    const FrontRunner = struct {
        fn run(args: FrontArgs) void {
            args.fd.runLoop(args.io, args.listener, args.store, 10);
        }
    };
    const front_thread = try std.Thread.spawn(.{}, FrontRunner.run, .{FrontArgs{
        .io = io,
        .fd = fd,
        .listener = &front_listener,
        .store = store,
    }});

    {
        var c1 = try os_driver.TcpStream.connect(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = front_port });
        defer c1.close(io);
        try c1.writeAll(io, hello);
        try c1.writeAll(io, "hello");
        poller.shutdownWrite(c1.handle());
        var reply: [32]u8 = undefined;
        var got: usize = 0;
        while (got < 5) {
            const n = try c1.read(io, reply[got..]);
            if (n == 0) break;
            got += n;
        }
        try std.testing.expectEqualStrings("world", reply[0..got]);
    }

    {
        var unknown_buf: [256]u8 = undefined;
        const unknown_hello = buildTestClientHello("unknown.example.com", &unknown_buf);
        var c2 = try os_driver.TcpStream.connect(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = front_port });
        defer c2.close(io);
        try c2.writeAll(io, unknown_hello);
        var drain: [16]u8 = undefined;
        _ = c2.read(io, &drain) catch {};
    }

    {
        var l7_buf: [256]u8 = undefined;
        const l7_hello = buildTestClientHello("l7.example.com", &l7_buf);
        var c3 = try os_driver.TcpStream.connect(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = front_port });
        defer c3.close(io);
        try c3.writeAll(io, l7_hello);
        var drain: [16]u8 = undefined;
        _ = c3.read(io, &drain) catch {};
    }

    front_thread.join();
    backend_thread.join();

    try std.testing.expect(backend_ok.load(.acquire));
    try std.testing.expectEqual(@as(u64, 3), fd.stats.accepted);
    try std.testing.expectEqual(@as(u64, 1), fd.stats.sni_routed);
    try std.testing.expectEqual(@as(u64, 1), fd.stats.completed);
    try std.testing.expectEqual(@as(u64, 1), fd.stats.sni_rejected);
    try std.testing.expectEqual(@as(u64, 1), fd.stats.non_passthrough_rejected);
    try std.testing.expectEqual(@as(u32, 0), fd.stats.active);

    const swap_res = store.apply(&specs, .off, .overwrite_and_strip);
    try std.testing.expect(swap_res == .applied);
}

test "L4FrontDoor enforces max_connections cap and accept rate limit" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    var front_listener = try os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer front_listener.close(io);
    const front_port = front_listener.bound_addr.port;

    const store = try alloc.create(snapshot.SnapshotStore);
    defer alloc.destroy(store);
    store.* = .{};
    const specs = [_]snapshot.RouteSpec{
        .{
            .host = "pass.example.com",
            .upstream_host = "127.0.0.1",
            .upstream_port = 1,
            .l4_passthrough = true,
        },
    };
    try std.testing.expect(store.apply(&specs, .off, .overwrite_and_strip) == .applied);

    const fd = try alloc.create(L4FrontDoor(4));
    defer alloc.destroy(fd);
    var stop_flag = std.atomic.Value(bool).init(false);
    fd.initInPlace(.{
        .max_connections = 1,
        .accept_rate_per_sec = 1,
        .accept_burst = 1,
        .peek_timeout_ms = 5_000,
        .stop_flag = &stop_flag,
    });

    const FrontArgs = struct {
        io: std.Io,
        fd: *L4FrontDoor(4),
        listener: *os_driver.TcpListener,
        store: *snapshot.SnapshotStore,
    };
    const FrontRunner = struct {
        fn run(args: FrontArgs) void {
            args.fd.runLoop(args.io, args.listener, args.store, 5);
        }
    };
    const front_thread = try std.Thread.spawn(.{}, FrontRunner.run, .{FrontArgs{
        .io = io,
        .fd = fd,
        .listener = &front_listener,
        .store = store,
    }});

    var c1 = try os_driver.TcpStream.connect(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = front_port });
    var c2 = try os_driver.TcpStream.connect(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = front_port });
    var drain: [16]u8 = undefined;
    _ = c2.read(io, &drain) catch {};
    c2.close(io);
    c1.close(io);

    var c3 = try os_driver.TcpStream.connect(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = front_port });
    _ = c3.read(io, &drain) catch {};
    c3.close(io);

    io.sleep(std.Io.Duration.fromMilliseconds(40), .awake) catch {};
    stop_flag.store(true, .release);
    front_thread.join();

    try std.testing.expectEqual(@as(u64, 1), fd.stats.accepted);
    try std.testing.expect(fd.stats.rejected_cap + fd.stats.rejected_rate_limit >= 2);
    try std.testing.expectEqual(@as(u32, 0), fd.stats.active);
}

test "L4FrontDoor closes established splice when route pin is invalidated by drainUpstream" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    var backend_listener = try os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer backend_listener.close(io);
    const backend_port = backend_listener.bound_addr.port;

    var front_listener = try os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer front_listener.close(io);
    const front_port = front_listener.bound_addr.port;

    const store = try alloc.create(snapshot.SnapshotStore);
    defer alloc.destroy(store);
    store.* = .{};

    const specs = [_]snapshot.RouteSpec{
        .{
            .host = "drain.example.com",
            .upstream_host = "127.0.0.1",
            .upstream_port = backend_port,
            .l4_passthrough = true,
        },
    };
    try std.testing.expect(store.apply(&specs, .off, .overwrite_and_strip) == .applied);

    const fd = try alloc.create(L4FrontDoor(4));
    defer alloc.destroy(fd);
    var stop_flag = std.atomic.Value(bool).init(false);
    fd.initInPlace(.{
        .max_connections = 4,
        .peek_timeout_ms = 2_000,
        .connect_timeout_ms = 2_000,
        .idle_timeout_ms = 30_000,
        .stop_flag = &stop_flag,
    });

    var backend_connected = std.atomic.Value(bool).init(false);
    var backend_closed = std.atomic.Value(bool).init(false);

    const BackendArgs = struct {
        io: std.Io,
        listener: *os_driver.TcpListener,
        connected: *std.atomic.Value(bool),
        closed: *std.atomic.Value(bool),
    };
    const BackendRunner = struct {
        fn run(args: BackendArgs) void {
            var conn = args.listener.accept(args.io) catch return;
            defer conn.close(args.io);
            var buf: [512]u8 = undefined;
            const n = conn.read(args.io, &buf) catch return;
            if (n == 0) return;
            args.connected.store(true, .release);
            while (true) {
                const r = conn.read(args.io, &buf) catch break;
                if (r == 0) break;
            }
            args.closed.store(true, .release);
        }
    };
    const backend_thread = try std.Thread.spawn(.{}, BackendRunner.run, .{BackendArgs{
        .io = io,
        .listener = &backend_listener,
        .connected = &backend_connected,
        .closed = &backend_closed,
    }});

    const FrontArgs = struct {
        io: std.Io,
        fd: *L4FrontDoor(4),
        listener: *os_driver.TcpListener,
        store: *snapshot.SnapshotStore,
    };
    const FrontRunner = struct {
        fn run(args: FrontArgs) void {
            args.fd.runLoop(args.io, args.listener, args.store, 10);
        }
    };
    const front_thread = try std.Thread.spawn(.{}, FrontRunner.run, .{FrontArgs{
        .io = io,
        .fd = fd,
        .listener = &front_listener,
        .store = store,
    }});

    var hello_buf: [256]u8 = undefined;
    const hello = buildTestClientHello("drain.example.com", &hello_buf);
    var client = try os_driver.TcpStream.connect(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = front_port });
    defer client.close(io);
    try client.writeAll(io, hello);

    var wait_rounds: u32 = 0;
    while (!backend_connected.load(.acquire) and wait_rounds < 100) : (wait_rounds += 1) {
        io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }
    try std.testing.expect(backend_connected.load(.acquire));

    const drain_start = try store.drainUpstream("127.0.0.1", backend_port, 1_000, 1);
    try std.testing.expect(drain_start == .remaining);
    const drain_res = try store.drainUpstream("127.0.0.1", backend_port, 2_000, 1);
    try std.testing.expect(drain_res == .proved_zero);

    wait_rounds = 0;
    while (!backend_closed.load(.acquire) and wait_rounds < 100) : (wait_rounds += 1) {
        io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }
    stop_flag.store(true, .release);
    front_thread.join();
    backend_thread.join();

    try std.testing.expect(backend_closed.load(.acquire));
    try std.testing.expect(fd.stats.drain_closed >= 1);
    try std.testing.expectEqual(@as(u32, 0), fd.stats.active);
}

test "L4FrontDoor emits real local IP in PROXY v2 headers on wildcard IPv4 and IPv6 listeners" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    // 1. IPv4 wildcard listener (0.0.0.0:0)
    {
        var backend_listener = try os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer backend_listener.close(io);
        const backend_port = backend_listener.bound_addr.port;

        var front_listener = try os_driver.TcpListener.bindIp(io, .{ .ip4 = .{ .bytes = .{ 0, 0, 0, 0 }, .port = 0 } }, 8);
        defer front_listener.close(io);
        const front_port = front_listener.boundIp().ip4.port;

        const store = try alloc.create(snapshot.SnapshotStore);
        defer alloc.destroy(store);
        store.* = .{};
        const specs = [_]snapshot.RouteSpec{
            .{
                .host = "wild4.example.com",
                .upstream_host = "127.0.0.1",
                .upstream_port = backend_port,
                .l4_passthrough = true,
                .proxy_v2_write = true,
            },
        };
        try std.testing.expect(store.apply(&specs, .off, .overwrite_and_strip) == .applied);

        const fd = try alloc.create(L4FrontDoor(4));
        defer alloc.destroy(fd);
        fd.initInPlace(.{
            .max_connections = 4,
            .peek_timeout_ms = 2_000,
            .connect_timeout_ms = 2_000,
            .idle_timeout_ms = 5_000,
            .max_accepts = 1,
        });

        var dst_ok = std.atomic.Value(bool).init(false);
        const BackendArgs = struct {
            io: std.Io,
            listener: *os_driver.TcpListener,
            expected_port: u16,
            ok: *std.atomic.Value(bool),
        };
        const BackendRunner = struct {
            fn run(args: BackendArgs) void {
                var conn = args.listener.accept(args.io) catch return;
                defer conn.close(args.io);
                var buf: [512]u8 = undefined;
                var total: usize = 0;
                while (total < core_io.proxy_v2.inet4_header_bytes) {
                    const n = conn.read(args.io, buf[total..]) catch return;
                    if (n == 0) break;
                    total += n;
                }
                const hdr = core_io.proxy_v2.parse(buf[0..total]) catch return;
                if (hdr.endpoint == .inet4) {
                    const ep = hdr.endpoint.inet4;
                    if (std.mem.eql(u8, &ep.dst_ip, &.{ 127, 0, 0, 1 }) and ep.dst_port == args.expected_port) {
                        args.ok.store(true, .release);
                    }
                }
            }
        };
        const backend_thread = try std.Thread.spawn(.{}, BackendRunner.run, .{BackendArgs{
            .io = io,
            .listener = &backend_listener,
            .expected_port = front_port,
            .ok = &dst_ok,
        }});

        const FrontArgs = struct {
            io: std.Io,
            fd: *L4FrontDoor(4),
            listener: *os_driver.TcpListener,
            store: *snapshot.SnapshotStore,
        };
        const FrontRunner = struct {
            fn run(args: FrontArgs) void {
                args.fd.runLoop(args.io, args.listener, args.store, 10);
            }
        };
        const front_thread = try std.Thread.spawn(.{}, FrontRunner.run, .{FrontArgs{
            .io = io,
            .fd = fd,
            .listener = &front_listener,
            .store = store,
        }});

        var hello_buf: [256]u8 = undefined;
        const hello = buildTestClientHello("wild4.example.com", &hello_buf);
        var c = try os_driver.TcpStream.connect(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = front_port });
        try c.writeAll(io, hello);
        poller.shutdownWrite(c.handle());
        var drain: [16]u8 = undefined;
        _ = c.read(io, &drain) catch {};
        c.close(io);

        front_thread.join();
        backend_thread.join();
        try std.testing.expect(dst_ok.load(.acquire));
    }

    // 2. IPv6 wildcard listener ([::]:0), skipped if host lacks IPv6 loopback
    var front6 = os_driver.TcpListener.bindIp(io, .{ .ip6 = std.Io.net.Ip6Address.unspecified(0) }, 8) catch return;
    defer front6.close(io);
    const front6_port = front6.boundIp().ip6.port;

    var backend_listener = try os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer backend_listener.close(io);
    const backend_port = backend_listener.bound_addr.port;

    const store = try alloc.create(snapshot.SnapshotStore);
    defer alloc.destroy(store);
    store.* = .{};
    const specs = [_]snapshot.RouteSpec{
        .{
            .host = "wild6.example.com",
            .upstream_host = "127.0.0.1",
            .upstream_port = backend_port,
            .l4_passthrough = true,
            .proxy_v2_write = true,
        },
    };
    try std.testing.expect(store.apply(&specs, .off, .overwrite_and_strip) == .applied);

    const fd = try alloc.create(L4FrontDoor(4));
    defer alloc.destroy(fd);
    fd.initInPlace(.{
        .max_connections = 4,
        .peek_timeout_ms = 2_000,
        .connect_timeout_ms = 2_000,
        .idle_timeout_ms = 5_000,
        .max_accepts = 1,
    });

    var dst6_ok = std.atomic.Value(bool).init(false);
    const Backend6Args = struct {
        io: std.Io,
        listener: *os_driver.TcpListener,
        expected_port: u16,
        ok: *std.atomic.Value(bool),
    };
    const Backend6Runner = struct {
        fn run(args: Backend6Args) void {
            var conn = args.listener.accept(args.io) catch return;
            defer conn.close(args.io);
            var buf: [512]u8 = undefined;
            var total: usize = 0;
            while (total < core_io.proxy_v2.inet6_header_bytes) {
                const n = conn.read(args.io, buf[total..]) catch return;
                if (n == 0) break;
                total += n;
            }
            const hdr = core_io.proxy_v2.parse(buf[0..total]) catch return;
            if (hdr.endpoint == .inet6) {
                const ep = hdr.endpoint.inet6;
                const zero16: [16]u8 = @splat(0);
                if (!std.mem.eql(u8, &ep.dst_ip, &zero16) and ep.dst_port == args.expected_port) {
                    args.ok.store(true, .release);
                }
            }
        }
    };
    const backend_thread = try std.Thread.spawn(.{}, Backend6Runner.run, .{Backend6Args{
        .io = io,
        .listener = &backend_listener,
        .expected_port = front6_port,
        .ok = &dst6_ok,
    }});

    const Front6Args = struct {
        io: std.Io,
        fd: *L4FrontDoor(4),
        listener: *os_driver.TcpListener,
        store: *snapshot.SnapshotStore,
    };
    const Front6Runner = struct {
        fn run(args: Front6Args) void {
            args.fd.runLoop(args.io, args.listener, args.store, 10);
        }
    };
    const front_thread = try std.Thread.spawn(.{}, Front6Runner.run, .{Front6Args{
        .io = io,
        .fd = fd,
        .listener = &front6,
        .store = store,
    }});

    var hello_buf: [256]u8 = undefined;
    const hello = buildTestClientHello("wild6.example.com", &hello_buf);
    var c6 = os_driver.TcpStream.connectIp(io, .{ .ip6 = std.Io.net.Ip6Address.loopback(front6_port) }) catch {
        // IPv6 loopback connect unavailable in this environment.
        front6.close(io);
        backend_listener.close(io);
        front_thread.join();
        backend_thread.join();
        return;
    };
    try c6.writeAll(io, hello);
    poller.shutdownWrite(c6.handle());
    var drain: [16]u8 = undefined;
    _ = c6.read(io, &drain) catch {};
    c6.close(io);

    front_thread.join();
    backend_thread.join();
    try std.testing.expect(dst6_ok.load(.acquire));
}

test "L4FrontDoor clamps poll_ms=-1 to peek_timeout_ms and stop_flag" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    var front_listener = try os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer front_listener.close(io);
    const front_port = front_listener.bound_addr.port;

    const store = try alloc.create(snapshot.SnapshotStore);
    defer alloc.destroy(store);
    store.* = .{};
    const specs = [_]snapshot.RouteSpec{
        .{
            .host = "silent.example.com",
            .upstream_host = "127.0.0.1",
            .upstream_port = 1,
            .l4_passthrough = true,
        },
    };
    try std.testing.expect(store.apply(&specs, .off, .overwrite_and_strip) == .applied);

    const fd = try alloc.create(L4FrontDoor(4));
    defer alloc.destroy(fd);
    var stop_flag = std.atomic.Value(bool).init(false);
    fd.initInPlace(.{
        .max_connections = 4,
        .peek_timeout_ms = 50,
        .connect_timeout_ms = 2_000,
        .idle_timeout_ms = 5_000,
        .stop_flag = &stop_flag,
    });

    const FrontArgs = struct {
        io: std.Io,
        fd: *L4FrontDoor(4),
        listener: *os_driver.TcpListener,
        store: *snapshot.SnapshotStore,
    };
    const FrontRunner = struct {
        fn run(args: FrontArgs) void {
            args.fd.runLoop(args.io, args.listener, args.store, -1);
        }
    };
    const front_thread = try std.Thread.spawn(.{}, FrontRunner.run, .{FrontArgs{
        .io = io,
        .fd = fd,
        .listener = &front_listener,
        .store = store,
    }});

    // Connect and stay silent; peek_timeout_ms=50 must close the connection even with poll_ms=-1.
    var silent = try os_driver.TcpStream.connect(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = front_port });
    defer silent.close(io);
    var drain: [16]u8 = undefined;
    _ = silent.read(io, &drain) catch {};

    stop_flag.store(true, .release);
    front_thread.join();

    try std.testing.expectEqual(@as(u64, 1), fd.stats.peek_timeout);
    try std.testing.expectEqual(@as(u32, 0), fd.stats.active);
}
