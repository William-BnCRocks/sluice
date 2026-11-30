//! edge_node: Unified sans-IO reverse-proxy state machine
//! (`EdgeNode(comptime FrontendFilter, comptime BackendFilter, max_conns, max_events)`).
//!
//! Composes one inbound `StreamPump(FrontendFilter, ...)` and one outbound
//! `ClientPump(BackendFilter, ...)` with declarative `ProxyConfig` routing,
//! per-route `client.CircuitBreaker` protection, RFC 9112 hop-by-hop header
//! stripping, and strict request conservation invariants — with zero heap
//! allocations on the hot path and zero OS socket dependencies in `SimNet`.

const std = @import("std");
const assert = std.debug.assert;
const client = @import("client");
const http_wire = @import("http_wire");
const http_server = @import("root.zig");
const proxy = @import("proxy.zig");
const stream_pump = @import("stream_pump.zig");
const client_pump = @import("client_pump.zig");
const tls_filter = @import("tls_filter.zig");

pub const ConnId = stream_pump.ConnId;
pub const CloseReason = stream_pump.CloseReason;
pub const ClientCloseReason = client_pump.ClientCloseReason;

pub const EdgeEvent = union(enum) {
    upstream_open: struct {
        backend_conn_id: ConnId,
        frontend_conn_id: ConnId,
        route_idx: u16,
    },
    upstream_close: struct {
        backend_conn_id: ConnId,
        reason: ClientCloseReason,
    },
    frontend_close: struct {
        frontend_conn_id: ConnId,
        reason: CloseReason,
    },
};

pub const EdgeStats = struct {
    requests_received: u64 = 0,
    responses_2xx: u64 = 0,
    responses_3xx: u64 = 0,
    responses_4xx: u64 = 0,
    responses_5xx: u64 = 0,
    circuit_open_rejects: u64 = 0,
    client_aborts: u64 = 0,
    upstream_errors: u64 = 0,
    upstream_timeouts: u64 = 0,
};

pub const CircuitBreakerConfig = struct {
    failure_threshold: u32 = 3,
    cooldown_ns: i64 = 2_000_000_000,
};

pub fn EdgeNode(
    comptime FrontendFilter: type,
    comptime BackendFilter: type,
    comptime max_conns: u32,
    comptime max_events: u32,
) type {
    comptime {
        assert(max_conns > 0 and max_conns <= stream_pump.conns_max_cap);
        assert(max_events > 0 and max_events <= stream_pump.events_max_cap);
    }

    return struct {
        const Self = @This();

        pub const FrontendPump = stream_pump.StreamPump(FrontendFilter, max_conns, max_events);
        pub const BackendPump = client_pump.ClientPump(BackendFilter, max_conns, max_events);

        pub const Config = struct {
            frontend: FrontendFilter.Config = .{},
            backend: BackendFilter.Config = .{},
            proxy_cfg: proxy.ProxyConfig = .{},
            breaker: CircuitBreakerConfig = .{},
            client_ip: []const u8 = "127.0.0.1",
        };

        const Binding = struct {
            active: bool = false,
            frontend_conn_id: ConnId = 0,
            frontend_stream_id: i32 = 0,
            backend_conn_id: ConnId = 0,
            route_idx: u16 = 0,
        };

        frontend: FrontendPump,
        backend: BackendPump,
        proxy_cfg: proxy.ProxyConfig,
        breakers: [proxy.routes_max]client.CircuitBreaker,
        bindings: [max_conns]Binding,
        events: [max_events]EdgeEvent,
        ev_head: u32,
        ev_count: u32,
        events_dropped: u64,
        client_ip_buf: [64]u8,
        client_ip_len: u8,
        rewrite_buf: [client_pump.req_buf_bytes]u8,
        stats: EdgeStats,

        pub fn initInPlace(self: *Self, io: std.Io, cfg: Config) !void {
            try self.frontend.initInPlace(io, cfg.frontend);
            errdefer self.frontend.deinit();
            try self.backend.initInPlace(io, cfg.backend);
            errdefer self.backend.deinit();

            self.proxy_cfg = cfg.proxy_cfg;
            for (&self.breakers) |*cb| {
                cb.* = .{
                    .failure_threshold = cfg.breaker.failure_threshold,
                    .cooldown_ns = cfg.breaker.cooldown_ns,
                };
            }
            for (&self.bindings) |*b| b.* = .{};
            self.ev_head = 0;
            self.ev_count = 0;
            self.events_dropped = 0;
            self.stats = .{};
            @memset(&self.client_ip_buf, 0);
            const ip_len = @min(cfg.client_ip.len, self.client_ip_buf.len);
            @memcpy(self.client_ip_buf[0..ip_len], cfg.client_ip[0..ip_len]);
            self.client_ip_len = @intCast(ip_len);
            @memset(&self.rewrite_buf, 0);
        }

        pub fn init(io: std.Io, cfg: Config) !Self {
            var self: Self = undefined;
            try self.initInPlace(io, cfg);
            return self;
        }

        pub fn deinit(self: *Self) void {
            self.frontend.deinit();
            self.backend.deinit();
            std.crypto.secureZero(u8, &self.rewrite_buf);
            for (&self.bindings) |*b| b.* = .{};
        }

        fn pushEvent(self: *Self, ev: EdgeEvent) void {
            if (self.ev_count >= max_events) {
                self.events_dropped += 1;
                return;
            }
            const idx = (self.ev_head + self.ev_count) % max_events;
            self.events[idx] = ev;
            self.ev_count += 1;
        }

        pub fn pollEvent(self: *Self) ?EdgeEvent {
            if (self.ev_count == 0) return null;
            const ev = self.events[self.ev_head];
            self.ev_head = (self.ev_head + 1) % max_events;
            self.ev_count -= 1;
            return ev;
        }

        pub fn activeBindings(self: *const Self) u32 {
            var n: u32 = 0;
            for (&self.bindings) |*b| {
                if (b.active) n += 1;
            }
            return n;
        }

        pub fn routeCount(self: *const Self) u32 {
            return self.proxy_cfg.route_count;
        }

        pub fn routeAt(self: *const Self, idx: u16) ?*const proxy.ProxyRoute {
            if (idx >= self.proxy_cfg.route_count) return null;
            return &self.proxy_cfg.routes[idx];
        }

        // --- Sans-IO frontend operations ---

        pub fn openClient(self: *Self, now_ns: i64) !ConnId {
            return self.frontend.openConn(now_ns);
        }

        pub fn closeClient(self: *Self, client_conn_id: ConnId) void {
            self.cancelBindingsForFrontend(client_conn_id);
            self.frontend.closeConn(client_conn_id);
        }

        pub fn feedClient(self: *Self, client_conn_id: ConnId, wire_bytes: []const u8, now_ns: i64) !usize {
            return self.frontend.feedRaw(client_conn_id, wire_bytes, now_ns);
        }

        pub fn drainClient(self: *Self, client_conn_id: ConnId, out_buf: []u8) usize {
            return self.frontend.drainRaw(client_conn_id, out_buf);
        }

        // --- Sans-IO backend operations ---

        pub fn feedUpstream(self: *Self, backend_conn_id: ConnId, wire_bytes: []const u8, now_ns: i64) !usize {
            return self.backend.feedRaw(backend_conn_id, wire_bytes, now_ns);
        }

        pub fn notifyUpstreamEof(self: *Self, backend_conn_id: ConnId, now_ns: i64) void {
            self.backend.notifyEof(backend_conn_id, now_ns);
        }

        pub fn drainUpstream(self: *Self, backend_conn_id: ConnId, out_buf: []u8) usize {
            return self.backend.drainRaw(backend_conn_id, out_buf);
        }

        fn recordStatus(self: *Self, status: u16) void {
            if (status >= 200 and status < 300) {
                self.stats.responses_2xx += 1;
            } else if (status >= 300 and status < 400) {
                self.stats.responses_3xx += 1;
            } else if (status >= 400 and status < 500) {
                self.stats.responses_4xx += 1;
            } else {
                self.stats.responses_5xx += 1;
            }
        }

        fn respondFrontend(self: *Self, conn_id: ConnId, stream_id: i32, resp: *const http_server.Response) void {
            if (stream_id > 0) {
                self.frontend.respondStream(conn_id, stream_id, resp) catch {};
            } else {
                self.frontend.respond(conn_id, resp) catch {};
            }
        }

        fn findRouteIndex(self: *const Self, matched: *const proxy.ProxyRoute) u16 {
            for (0..self.proxy_cfg.route_count) |i| {
                if (&self.proxy_cfg.routes[i] == matched) return @intCast(i);
            }
            unreachable;
        }

        fn addBinding(
            self: *Self,
            frontend_conn_id: ConnId,
            frontend_stream_id: i32,
            backend_conn_id: ConnId,
            route_idx: u16,
        ) error{BindingTableFull}!void {
            for (&self.bindings) |*b| {
                if (!b.active) {
                    b.* = .{
                        .active = true,
                        .frontend_conn_id = frontend_conn_id,
                        .frontend_stream_id = frontend_stream_id,
                        .backend_conn_id = backend_conn_id,
                        .route_idx = route_idx,
                    };
                    return;
                }
            }
            return error.BindingTableFull;
        }

        fn takeBindingByBackend(self: *Self, backend_conn_id: ConnId) ?Binding {
            for (&self.bindings) |*b| {
                if (b.active and b.backend_conn_id == backend_conn_id) {
                    const out = b.*;
                    b.* = .{};
                    return out;
                }
            }
            return null;
        }

        fn cancelBindingsForFrontend(self: *Self, frontend_conn_id: ConnId) void {
            for (&self.bindings) |*b| {
                if (b.active and b.frontend_conn_id == frontend_conn_id) {
                    const backend_id = b.backend_conn_id;
                    b.* = .{};
                    self.stats.client_aborts += 1;
                    self.backend.closeConn(backend_id);
                    self.pushEvent(.{ .upstream_close = .{
                        .backend_conn_id = backend_id,
                        .reason = .app_closed,
                    } });
                }
            }
        }

        fn handleFrontendRequest(self: *Self, ev: stream_pump.HttpRequestEvent, now_ns: i64) void {
            self.stats.requests_received += 1;

            const raw_req = self.frontend.requestBytes(ev) orelse {
                self.stats.client_aborts += 1;
                return;
            };

            const parsed = http_wire.parseHttp1Head(raw_req) catch {
                var resp = http_server.Response{ .status = 400, .body = .{ .slice = "bad request" } };
                self.recordStatus(400);
                self.respondFrontend(ev.conn_id, ev.stream_id, &resp);
                return;
            };

            const host = parsed.getHeader("host");
            const matched = self.proxy_cfg.matchRoute(host, parsed.path) orelse {
                var resp = http_server.Response{ .status = 404, .body = .{ .slice = "no matching route" } };
                self.recordStatus(404);
                self.respondFrontend(ev.conn_id, ev.stream_id, &resp);
                return;
            };
            const route_idx = self.findRouteIndex(matched);

            if (!self.breakers[route_idx].allowRequest(now_ns)) {
                self.stats.circuit_open_rejects += 1;
                var resp = http_server.Response{
                    .status = 503,
                    .retry_after_sec = 2,
                    .body = .{ .slice = "upstream circuit open" },
                };
                self.recordStatus(503);
                self.respondFrontend(ev.conn_id, ev.stream_id, &resp);
                return;
            }

            const rewritten = proxy.formatUpstreamRequest(
                raw_req,
                matched,
                self.client_ip_buf[0..self.client_ip_len],
                &self.rewrite_buf,
            ) catch {
                var resp = http_server.Response{ .status = 400, .body = .{ .slice = "invalid proxy request" } };
                self.recordStatus(400);
                self.respondFrontend(ev.conn_id, ev.stream_id, &resp);
                return;
            };

            const backend_id = self.backend.openConn(now_ns) catch {
                self.stats.upstream_errors += 1;
                var resp = http_server.Response{ .status = 503, .body = .{ .slice = "upstream pool saturated" } };
                self.recordStatus(503);
                self.respondFrontend(ev.conn_id, ev.stream_id, &resp);
                return;
            };

            self.backend.sendRequest(backend_id, rewritten, now_ns) catch {
                self.backend.closeConn(backend_id);
                self.stats.upstream_errors += 1;
                var resp = http_server.Response{ .status = 502, .body = .{ .slice = "upstream request failed" } };
                self.recordStatus(502);
                self.respondFrontend(ev.conn_id, ev.stream_id, &resp);
                return;
            };

            self.addBinding(ev.conn_id, ev.stream_id, backend_id, route_idx) catch {
                self.backend.closeConn(backend_id);
                self.stats.upstream_errors += 1;
                var resp = http_server.Response{ .status = 503, .body = .{ .slice = "edge binding table full" } };
                self.recordStatus(503);
                self.respondFrontend(ev.conn_id, ev.stream_id, &resp);
                return;
            };

            self.pushEvent(.{ .upstream_open = .{
                .backend_conn_id = backend_id,
                .frontend_conn_id = ev.conn_id,
                .route_idx = route_idx,
            } });
        }

        fn copyEndToEndResponseHeaders(head_bytes: []const u8, resp: *http_server.Response) void {
            var lines = std.mem.splitSequence(u8, head_bytes, "\r\n");
            _ = lines.next(); // skip status line
            while (lines.next()) |line| {
                if (line.len == 0) break;
                const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
                const name = std.mem.trim(u8, line[0..colon], " \t");
                const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
                if (name.len == 0) continue;
                if (proxy.isHopByHopHeader(name)) continue;
                if (std.ascii.eqlIgnoreCase(name, "content-length")) continue;
                if (std.ascii.eqlIgnoreCase(name, "content-type")) {
                    resp.content_type = val;
                    continue;
                }
                _ = resp.addHeader(name, val);
            }
        }

        /// Advances both pumps' timeout wheels and reconciles all frontend and
        /// backend events in a single deterministic step.
        pub fn tick(self: *Self, now_ns: i64) void {
            assert(now_ns >= 0);

            _ = self.frontend.tick(now_ns);
            _ = self.backend.tick(now_ns);

            // 1. Drain frontend events first so aborted clients cancel upstream work immediately.
            var fe_iters: u32 = 0;
            while (fe_iters < max_events) : (fe_iters += 1) {
                const ev = self.frontend.pollEvent() orelse break;
                switch (ev) {
                    .connected => {},
                    .http_request => |req_ev| self.handleFrontendRequest(req_ev, now_ns),
                    .ws_frame => {},
                    .closed => |cl| {
                        self.cancelBindingsForFrontend(cl.conn_id);
                        self.pushEvent(.{ .frontend_close = .{
                            .frontend_conn_id = cl.conn_id,
                            .reason = cl.reason,
                        } });
                    },
                }
            }

            // 2. Drain backend events and complete or fail bound frontend requests.
            var be_iters: u32 = 0;
            while (be_iters < max_events) : (be_iters += 1) {
                const ev = self.backend.pollEvent() orelse break;
                switch (ev) {
                    .connected => {},
                    .http_response => |resp_ev| {
                        const binding = self.takeBindingByBackend(resp_ev.conn_id) orelse {
                            self.backend.closeConn(resp_ev.conn_id);
                            continue;
                        };
                        self.breakers[binding.route_idx].recordSuccess();

                        const body = self.backend.responseBodyBytes(resp_ev) orelse "";
                        var out_resp = http_server.Response{
                            .status = resp_ev.status,
                            .body = if (body.len > 0) .{ .slice = body } else .empty,
                        };
                        if (self.backend.responseHeadBytes(resp_ev)) |head_bytes| {
                            copyEndToEndResponseHeaders(head_bytes, &out_resp);
                        }
                        self.recordStatus(resp_ev.status);
                        self.respondFrontend(binding.frontend_conn_id, binding.frontend_stream_id, &out_resp);

                        self.backend.closeConn(resp_ev.conn_id);
                        self.pushEvent(.{ .upstream_close = .{
                            .backend_conn_id = resp_ev.conn_id,
                            .reason = .app_closed,
                        } });
                    },
                    .closed => |cl| {
                        if (self.takeBindingByBackend(cl.conn_id)) |binding| {
                            self.breakers[binding.route_idx].recordFailure(now_ns);
                            const status: u16 = if (cl.reason == .idle_timeout) 504 else 502;
                            if (cl.reason == .idle_timeout) {
                                self.stats.upstream_timeouts += 1;
                            } else {
                                self.stats.upstream_errors += 1;
                            }
                            const msg: []const u8 = if (status == 504) "gateway timeout" else "bad gateway";
                            var err_resp = http_server.Response{
                                .status = status,
                                .body = .{ .slice = msg },
                            };
                            self.recordStatus(status);
                            self.respondFrontend(binding.frontend_conn_id, binding.frontend_stream_id, &err_resp);
                        }
                        self.pushEvent(.{ .upstream_close = .{
                            .backend_conn_id = cl.conn_id,
                            .reason = cl.reason,
                        } });
                    },
                }
            }

            self.assertInvariants();
        }

        /// Verifies structural and request-conservation invariants after every tick.
        pub fn assertInvariants(self: *const Self) void {
            const active = self.activeBindings();
            assert(active <= max_conns);
            assert(active <= self.backend.activeCount());

            for (&self.bindings) |*b| {
                if (b.active) {
                    assert(b.frontend_conn_id != 0);
                    assert(b.backend_conn_id != 0);
                    assert(b.route_idx < self.proxy_cfg.route_count);
                }
            }

            const accounted = self.stats.responses_2xx +
                self.stats.responses_3xx +
                self.stats.responses_4xx +
                self.stats.responses_5xx +
                self.stats.client_aborts +
                active;
            assert(self.stats.requests_received == accounted);
        }
    };
}

pub fn HttpEdgeNode(comptime max_conns: u32, comptime max_events: u32) type {
    return EdgeNode(stream_pump.PassThroughFilter, stream_pump.PassThroughFilter, max_conns, max_events);
}

pub fn TlsEdgeNode(comptime max_conns: u32, comptime max_events: u32) type {
    return EdgeNode(tls_filter.Tls13BioFilter, tls_filter.Tls13ClientBioFilter, max_conns, max_events);
}
