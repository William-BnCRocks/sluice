//! Isolated loopback TCP or Unix domain socket HTTP/1.1 admin listener.
//!
//! Runs synchronously in bounded, non-blocking ticks on the main ingress event
//! loop thread so control-plane mutations (`/admin/routes`, `/admin/sni`,
//! `/admin/acme/renew`, `/admin/drain`) share zero locks with the TLS pump
//! and never stall public traffic on slow or silent admin peers.

const std = @import("std");
const builtin = @import("builtin");
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const http_server = @import("http_server");
const state = @import("server_state.zig");
const admin_handlers = @import("admin_handlers.zig");
const endpoints = @import("endpoints.zig");
const handover = @import("handover.zig");

pub const max_accepts_per_tick: usize = 4;
pub const max_peers: usize = 4;
pub const max_io_iters_per_tick: usize = 16;
pub const req_buf_bytes: usize = 65_536;
pub const tx_buf_bytes: usize = 65_536;
pub const max_body_bytes: usize = 49_152;
pub const peer_io_timeout_ms: i64 = 250;

pub const Mode = enum {
    loopback_tcp,
    unix,
};

pub const LoopbackSpec = struct {
    ip: std.Io.net.IpAddress,
};

/// Parses a `host:port` specification and enforces that `host` is a loopback
/// address (`127.0.0.0/8`, `localhost`, or `[::1]`), preserving the IPv4/IPv6
/// address family (`localhost` maps to `127.0.0.1`, `[::1]` binds IPv6 `::1`).
pub fn parseLoopbackListen(spec: []const u8) error{ InvalidAdminListenAddress, AdminListenMustBeLoopback }!LoopbackSpec {
    if (spec.len == 0) return error.InvalidAdminListenAddress;

    var host: []const u8 = undefined;
    var port_str: []const u8 = undefined;

    if (spec[0] == '[') {
        const close = std.mem.indexOfScalar(u8, spec, ']') orelse return error.InvalidAdminListenAddress;
        if (close + 2 > spec.len or spec[close + 1] != ':') return error.InvalidAdminListenAddress;
        host = spec[1..close];
        port_str = spec[close + 2 ..];
    } else {
        const colon = std.mem.lastIndexOfScalar(u8, spec, ':') orelse return error.InvalidAdminListenAddress;
        host = spec[0..colon];
        port_str = spec[colon + 1 ..];
    }

    if (host.len == 0 or port_str.len == 0) return error.InvalidAdminListenAddress;
    const port = std.fmt.parseInt(u16, port_str, 10) catch return error.InvalidAdminListenAddress;

    if (std.ascii.eqlIgnoreCase(host, "localhost")) {
        return .{ .ip = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = port } } };
    }
    if (std.mem.eql(u8, host, "::1")) {
        return .{ .ip = .{ .ip6 = .{
            .bytes = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
            .port = port,
        } } };
    }

    // Parse dotted IPv4 literal and verify 127.0.0.0/8.
    var octets: [4]u8 = undefined;
    var it = std.mem.splitScalar(u8, host, '.');
    var idx: usize = 0;
    while (it.next()) |part| : (idx += 1) {
        if (idx >= 4 or part.len == 0) return error.AdminListenMustBeLoopback;
        octets[idx] = std.fmt.parseInt(u8, part, 10) catch return error.AdminListenMustBeLoopback;
    }
    if (idx != 4 or octets[0] != 127) return error.AdminListenMustBeLoopback;
    return .{ .ip = .{ .ip4 = .{ .bytes = octets, .port = port } } };
}

const PeerPhase = enum {
    reading,
    writing,
};

const PeerSlot = struct {
    active: bool = false,
    phase: PeerPhase = .reading,
    sock: core_io.poller.SocketHandle = core_io.poller.invalid_socket,
    deadline_ns: i96 = 0,
    req_buf: [req_buf_bytes]u8 = undefined,
    req_len: usize = 0,
    header_end: ?usize = null,
    expected_total: ?usize = null,
    tx_buf: [tx_buf_bytes]u8 = undefined,
    tx_len: usize = 0,
    tx_off: usize = 0,
    scrape: ?*state.meters.Scrape = null,

    fn queueMetrics(self: *PeerSlot, scrape: *state.meters.Scrape) void {
        const head = std.fmt.bufPrint(&self.tx_buf, "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{scrape.bytes.written().len}) catch unreachable;
        self.tx_len = head.len;
        self.tx_off = 0;
        self.scrape = scrape;
        self.phase = .writing;
    }

    // One cursor spans the inline response and any retained metrics body.
    fn pendingWrite(self: *PeerSlot) []const u8 {
        if (self.tx_off < self.tx_len) return self.tx_buf[self.tx_off..self.tx_len];
        const scrape = self.scrape orelse return "";
        const remaining = scrape.bytes.written()[self.tx_off - self.tx_len ..];
        return remaining[0..@min(remaining.len, tx_buf_bytes)];
    }

    fn reset(self: *PeerSlot) void {
        if (self.scrape) |scrape| {
            state.meters.Scrape.release(scrape);
            self.scrape = null;
        }
        if (core_io.poller.isValid(self.sock)) {
            core_io.poller.closeSocket(self.sock);
        }
        self.active = false;
        self.phase = .reading;
        self.sock = core_io.poller.invalid_socket;
        self.deadline_ns = 0;
        self.req_len = 0;
        self.header_end = null;
        self.expected_total = null;
        self.tx_len = 0;
        self.tx_off = 0;
    }
};

/// Initialize with `.{}` and keep at a stable address, exclusive to one
/// listener until deinit, including while draining.
pub const Storage = struct {
    slots: [max_peers]PeerSlot = @splat(.{}),

    pub fn closeAll(self: *Storage) void {
        for (&self.slots) |*slot| {
            slot.reset();
        }
    }
};

var default_storage: Storage = .{};
var default_storage_in_use: std.atomic.Value(bool) = .init(false);

fn acquireDefaultStorage() error{DefaultStorageInUse}!void {
    if (default_storage_in_use.cmpxchgStrong(false, true, .acq_rel, .acquire) != null) {
        return error.DefaultStorageInUse;
    }
}

/// Constructors without explicit storage share one pool and return
/// `error.DefaultStorageInUse` until its owner calls `deinit`.
/// Prebound literals retry acquisition on each tick until the pool is free.
pub const AdminListener = struct {
    mode: Mode,
    tcp: ?core_io.os_driver.TcpListener = null,
    unix: ?core_io.unix_listener.UnixListener = null,
    bound_port: u16 = 0,
    storage: *Storage = &default_storage,
    control: *state.Control = &state.default_control,
    traffic: *state.Traffic = &state.default_traffic,
    table: *state.Routing = &state.default_routing,
    owns_default_storage: bool = false,

    pub fn bindLoopback(io: std.Io, spec: []const u8) !AdminListener {
        try acquireDefaultStorage();
        errdefer default_storage_in_use.store(false, .release);
        var listener = try bindLoopbackWithStorage(io, spec, &default_storage);
        listener.owns_default_storage = true;
        return listener;
    }

    pub fn bindLoopbackWithStorage(io: std.Io, spec: []const u8, storage: *Storage) !AdminListener {
        const parsed = try parseLoopbackListen(spec);
        var listener = try core_io.os_driver.TcpListener.bindIp(io, parsed.ip, 32);
        errdefer listener.close(io);
        _ = listener.setListenerNonBlocking();
        storage.closeAll();
        return .{
            .mode = .loopback_tcp,
            .tcp = listener,
            .bound_port = listener.bound_addr.port,
            .storage = storage,
        };
    }

    pub fn bindUnix(io: std.Io, path: []const u8) !AdminListener {
        try acquireDefaultStorage();
        errdefer default_storage_in_use.store(false, .release);
        var listener = try bindUnixWithStorage(io, path, &default_storage);
        listener.owns_default_storage = true;
        return listener;
    }

    pub fn bindUnixWithStorage(io: std.Io, path: []const u8, storage: *Storage) !AdminListener {
        const listener = try core_io.unix_listener.UnixListener.bind(io, path, 32);
        storage.closeAll();
        return .{
            .mode = .unix,
            .unix = listener,
            .storage = storage,
        };
    }

    /// Adopts an inherited admin listener descriptor (from systemd `LISTEN_FDS`
    /// / `LISTEN_FDNAMES`). Supports `AF_UNIX` stream sockets and loopback-only
    /// TCP sockets; rejects non-loopback TCP sockets with
    /// `error.AdminListenMustBeLoopback` and rejects tokenless `AF_UNIX`
    /// adoption unless the socket path is non-abstract, owner-only (`0600`),
    /// and owned by the current effective UID (`error.InsecureAdminUnixSocket`).
    pub fn adoptInheritedFd(fd: i32, has_admin_token: bool) !AdminListener {
        try acquireDefaultStorage();
        errdefer default_storage_in_use.store(false, .release);
        var listener = try adoptInheritedFdWithStorage(fd, has_admin_token, &default_storage);
        listener.owns_default_storage = true;
        return listener;
    }

    pub fn adoptInheritedFdWithStorage(fd: i32, has_admin_token: bool, storage: *Storage) !AdminListener {
        if (comptime builtin.os.tag == .windows) return error.UnixSocketUnsupported;
        const kind = core_io.listen_fds.classifySocketPosix(fd);
        switch (kind) {
            .unix_stream => {
                if (!has_admin_token and !core_io.listen_fds.isOwnerOnlyUnixSocketPosix(fd)) {
                    return error.InsecureAdminUnixSocket;
                }
                const listener = try core_io.unix_listener.UnixListener.fromInheritedFd(@intCast(fd));
                storage.closeAll();
                return .{
                    .mode = .unix,
                    .unix = listener,
                    .storage = storage,
                };
            },
            .tcp_inet, .tcp_inet6 => {
                if (!core_io.listen_fds.isLoopbackSocketPosix(fd)) {
                    return error.AdminListenMustBeLoopback;
                }
                const port = core_io.listen_fds.queryBoundPortPosix(fd, 0);
                var listener = core_io.os_driver.TcpListener.fromInheritedFd(
                    @intCast(fd),
                    .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port },
                );
                _ = listener.setListenerNonBlocking();
                storage.closeAll();
                return .{
                    .mode = .loopback_tcp,
                    .tcp = listener,
                    .bound_port = port,
                    .storage = storage,
                };
            },
            else => return error.InvalidAdminListenAddress,
        }
    }

    /// Stops accepting new admin connections while allowing already-accepted
    /// peers (such as an in-flight `POST /admin/drain` response) to finish.
    pub fn stopAccepting(self: *AdminListener, io: std.Io) void {
        if (self.tcp) |*t| {
            t.close(io);
            self.tcp = null;
        }
        if (self.unix) |*u| {
            u.close(io);
            self.unix = null;
        }
    }

    fn hasStorageAccess(self: *const AdminListener) bool {
        return self.storage != &default_storage or self.owns_default_storage;
    }

    pub fn deinit(self: *AdminListener, io: std.Io) void {
        self.stopAccepting(io);
        if (!self.hasStorageAccess()) return;
        self.storage.closeAll();
        if (self.owns_default_storage) {
            self.owns_default_storage = false;
            default_storage_in_use.store(false, .release);
        }
    }

    pub fn hasActivePeers(self: *const AdminListener) bool {
        if (!self.hasStorageAccess()) return false;
        for (&self.storage.slots) |*slot| {
            if (slot.active) return true;
        }
        return false;
    }

    fn listenHandle(self: *const AdminListener) core_io.poller.SocketHandle {
        if (self.tcp) |*t| return t.handle();
        if (self.unix) |*u| return u.handle();
        return core_io.poller.invalid_socket;
    }

    /// Accepts and advances pending admin peers without blocking the main
    /// ingress event loop. Incomplete reads and backpressured writes are
    /// retained across ticks until completion or `peer_io_timeout_ms`.
    pub fn tick(
        self: *AdminListener,
        io: std.Io,
        pump: *state.ServerPump,
        app: *admin_handlers.AppServer,
        admin_token: ?[]const u8,
    ) void {
        const lfd = self.listenHandle();
        if (!self.hasStorageAccess()) {
            if (!core_io.poller.isValid(lfd)) return;
            if (self.tcp) |*tcp| {
                if (!tcp.non_blocking and !tcp.setListenerNonBlocking()) return;
            }
            acquireDefaultStorage() catch return;
            self.owns_default_storage = true;
        }
        const now_ns = std.Io.Clock.awake.now(io).nanoseconds;

        if (core_io.poller.isValid(lfd)) {
            var accepted: usize = 0;
            while (accepted < max_accepts_per_tick) : (accepted += 1) {
                const peer = switch (core_io.poller.acceptPeerNonBlocking(lfd)) {
                    .accepted => |p| p.handle,
                    .would_block, .err => break,
                };
                const slot = self.allocSlot() orelse {
                    core_io.poller.closeSocket(peer);
                    break;
                };
                slot.active = true;
                slot.phase = .reading;
                slot.sock = peer;
                slot.deadline_ns = now_ns + peer_io_timeout_ms * std.time.ns_per_ms;
                slot.req_len = 0;
                slot.header_end = null;
                slot.expected_total = null;
                slot.tx_len = 0;
                slot.tx_off = 0;
            }
        }

        for (&self.storage.slots) |*slot| {
            if (!slot.active) continue;
            if (now_ns >= slot.deadline_ns) {
                if (slot.phase == .reading) {
                    queueSimpleResponse(slot, 408, "text/plain", "RequestTimeout", &.{});
                    _ = core_io.poller.sendNonBlocking(slot.sock, slot.tx_buf[0..slot.tx_len]);
                }
                slot.reset();
                continue;
            }
            if (slot.phase == .reading) {
                self.advanceRead(io, slot, pump, app, admin_token);
            }
            if (slot.active and slot.phase == .writing) {
                advanceWrite(slot);
            }
        }
    }

    fn allocSlot(self: *AdminListener) ?*PeerSlot {
        for (&self.storage.slots) |*slot| {
            if (!slot.active) return slot;
        }
        return null;
    }

    fn advanceRead(
        self: *const AdminListener,
        io: std.Io,
        slot: *PeerSlot,
        pump: *state.ServerPump,
        app: *admin_handlers.AppServer,
        admin_token: ?[]const u8,
    ) void {
        var iters: usize = 0;
        while (iters < max_io_iters_per_tick) : (iters += 1) {
            if (slot.expected_total) |want| {
                if (slot.req_len >= want) {
                    self.dispatchRequest(io, slot, slot.req_buf[0..want], pump, app, admin_token);
                    return;
                }
            }
            if (slot.req_len >= slot.req_buf.len) {
                queueSimpleResponse(slot, 413, "text/plain", "PayloadTooLarge", &.{});
                return;
            }
            switch (core_io.poller.recvNonBlocking(slot.sock, slot.req_buf[slot.req_len..])) {
                .bytes => |n| {
                    slot.req_len += n;
                    if (slot.header_end == null) {
                        if (std.mem.indexOf(u8, slot.req_buf[0..slot.req_len], "\r\n\r\n")) |idx| {
                            const hend = idx + 4;
                            slot.header_end = hend;
                            const parsed = http_wire.parseHttp1Head(slot.req_buf[0..hend]) catch {
                                queueSimpleResponse(slot, 400, "text/plain", "BadRequest", &.{});
                                return;
                            };
                            if (parsed.getHeader("Transfer-Encoding") != null) {
                                queueSimpleResponse(slot, 400, "text/plain", "BadRequest", &.{});
                                return;
                            }
                            const cl: usize = if (parsed.getHeader("Content-Length")) |cl_str|
                                std.fmt.parseInt(usize, std.mem.trim(u8, cl_str, " \t"), 10) catch {
                                    queueSimpleResponse(slot, 400, "text/plain", "BadRequest", &.{});
                                    return;
                                }
                            else
                                0;
                            if (cl > max_body_bytes or hend + cl > slot.req_buf.len) {
                                queueSimpleResponse(slot, 413, "text/plain", "PayloadTooLarge", &.{});
                                return;
                            }
                            slot.expected_total = hend + cl;
                            if (parsed.getHeader("Expect")) |expect_raw| {
                                const expect_val = std.mem.trim(u8, expect_raw, " \t");
                                if (std.ascii.eqlIgnoreCase(expect_val, "100-continue")) {
                                    if (cl > 0 and slot.req_len < hend + cl) {
                                        _ = core_io.poller.sendNonBlocking(slot.sock, "HTTP/1.1 100 Continue\r\n\r\n");
                                    }
                                } else {
                                    queueSimpleResponse(slot, 417, "text/plain", "ExpectationFailed", &.{});
                                    return;
                                }
                            }
                        } else if (slot.req_len > http_wire.header_bytes_max) {
                            queueSimpleResponse(slot, 413, "text/plain", "PayloadTooLarge", &.{});
                            return;
                        }
                    }
                    if (slot.expected_total) |want| {
                        if (slot.req_len >= want) {
                            self.dispatchRequest(io, slot, slot.req_buf[0..want], pump, app, admin_token);
                            return;
                        }
                    }
                },
                .would_block => return,
                .eof => {
                    if (slot.expected_total) |want| {
                        if (slot.req_len >= want) {
                            self.dispatchRequest(io, slot, slot.req_buf[0..want], pump, app, admin_token);
                            return;
                        }
                    }
                    slot.reset();
                    return;
                },
                .err => {
                    slot.reset();
                    return;
                },
            }
        }
    }

    fn dispatchRequest(
        self: *const AdminListener,
        io: std.Io,
        slot: *PeerSlot,
        req_slice: []const u8,
        pump: *state.ServerPump,
        app: *admin_handlers.AppServer,
        admin_token: ?[]const u8,
    ) void {
        var observation = state.Observation.start(io, self.traffic, self.control);
        defer observation.finish(io);
        _ = self.traffic.requests_total.fetchAdd(1, .acq_rel);

        const head_end = std.mem.indexOf(u8, req_slice, "\r\n\r\n") orelse {
            observation.status = 400;
            queueSimpleResponse(slot, 400, "text/plain", "bad request", &.{});
            return;
        };
        const parsed = http_wire.parseHttp1Head(req_slice[0 .. head_end + 4]) catch {
            observation.status = 400;
            queueSimpleResponse(slot, 400, "text/plain", "bad request", &.{});
            return;
        };
        observation.method = parsed.method;

        const request_path = http_server.route_preview.pathWithoutQuery(parsed.path);
        const operation = state.admin_policy.resolve(parsed.path, .application);
        const is_health = parsed.method == .GET and std.mem.eql(u8, request_path, "/admin/health");
        const activation = std.mem.eql(u8, request_path, "/admin/activate");
        const handover_request = activation or std.mem.eql(u8, request_path, "/admin/handover");

        switch (operation) {
            .admin, .route_control, .sni_control, .metrics => {},
            .application, .upstream => {
                observation.status = 404;
                queueSimpleResponse(slot, 404, "text/plain", "not found", &.{});
                return;
            },
        }

        // Enforce bearer token whenever configured. Without a token, a chmod 0600
        // Unix domain socket authenticates via filesystem permissions, and
        // GET /admin/health remains probeable on loopback TCP; all other
        // loopback TCP admin routes fail closed.
        var authorization: ?[]const u8 = null;
        var auth_count: usize = 0;
        for (parsed.headers[0..parsed.header_count]) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "Authorization")) {
                auth_count += 1;
                authorization = if (auth_count == 1) h.value else null;
            }
        }
        if (admin_token != null) {
            const decision = state.admin_policy.authorize(operation, admin_token, authorization);
            if (decision != .allow) {
                if (decision == .challenge) {
                    const hdrs = [_]HeaderKV{.{ .name = "WWW-Authenticate", .value = "Bearer" }};
                    observation.status = 401;
                    queueSimpleResponse(slot, 401, "text/plain", "unauthorized", &hdrs);
                } else {
                    observation.status = 403;
                    queueSimpleResponse(slot, 403, "text/plain", "forbidden", &.{});
                }
                return;
            }
        } else if (handover_request or (self.mode != .unix and !is_health)) {
            observation.status = 403;
            queueSimpleResponse(slot, 403, "text/plain", "forbidden", &.{});
            return;
        }

        const body_slice = req_slice[parsed.body_offset..];
        // Only this dispatcher owns both publications. Never expose this
        // transition on the public listener or by Unix permissions alone.
        if (handover_request) {
            var scratch: [512]u8 = undefined;
            const snapshot = handover.Snapshot.capture(self.table, pump);
            const reply = snapshot.handle(self.control, activation, parsed.method, body_slice, &scratch);
            observation.status = reply.status;
            queueSimpleResponse(slot, reply.status, "application/json", reply.body, &.{.{ .name = "Cache-Control", .value = "no-store" }});
            return;
        }
        if (operation == .sni_control) {
            var reply_buf: [state.sni.reply_bytes_max]u8 = undefined;
            const reply = state.sni.handle(
                io,
                &pump.filter_ctx,
                parsed.method,
                request_path,
                parsed.getHeader("Content-Type"),
                body_slice,
                &reply_buf,
            );
            var hdrs: [2]HeaderKV = undefined;
            var hdr_len: usize = 0;
            hdrs[hdr_len] = .{ .name = "Cache-Control", .value = "no-store" };
            hdr_len += 1;
            if (reply.allow) |allow_hdr| {
                hdrs[hdr_len] = .{ .name = "Allow", .value = allow_hdr };
                hdr_len += 1;
            }
            observation.status = reply.status;
            queueSimpleResponse(slot, reply.status, "application/json", reply.body, hdrs[0..hdr_len]);
            return;
        }

        if (operation == .route_control) {
            if (self.table.managed_routes) |*control| {
                const prior_tag = control.tag;
                var diagnostic: [192]u8 = undefined;
                const reply = control.handle(io, @tagName(parsed.method), request_path, body_slice, .{
                    .file_digest = endpoints.findHeaderValue(req_slice, "Sluice-Route-File-SHA256"),
                    .base = endpoints.findHeaderValue(req_slice, "If-Match"),
                    .operation_id = endpoints.findHeaderValue(req_slice, "Idempotency-Key"),
                }, &diagnostic);
                if (!std.mem.eql(u8, &prior_tag, &control.tag)) self.table.installRouteMeters(self.traffic);
                var hdrs: [3]HeaderKV = undefined;
                var hdr_len: usize = 0;
                hdrs[hdr_len] = .{ .name = "ETag", .value = &control.tag };
                hdr_len += 1;
                hdrs[hdr_len] = .{ .name = "Cache-Control", .value = "no-store" };
                hdr_len += 1;
                if (control.operation_len != 0) {
                    hdrs[hdr_len] = .{ .name = "Idempotency-Key", .value = control.operation() };
                    hdr_len += 1;
                }
                observation.status = reply.status;
                queueSimpleResponse(slot, reply.status, "application/json", reply.body, hdrs[0..hdr_len]);
            } else {
                observation.status = 404;
                queueSimpleResponse(slot, 404, "text/plain", "managed routes not enabled", &.{});
            }
            return;
        }

        if (operation == .metrics) {
            const scrape = self.traffic.buildMetricsScrape() catch {
                observation.status = 503;
                queueSimpleResponse(slot, 503, "text/plain", "metrics scrape unavailable", &.{});
                return;
            };
            observation.status = 200;
            slot.queueMetrics(scrape);
            return;
        }

        // Dispatch remaining /admin/* endpoints via AppServer.
        var reply_scratch: [8192]u8 = undefined;
        const resp = app.dispatchRawWithContext(req_slice, null, 0, &observation, &reply_scratch);
        const resp_body: []const u8 = switch (resp.body) {
            .slice => |s| s,
            else => "",
        };
        const content_type = resp.content_type orelse "application/json";
        observation.status = resp.status;
        queueSimpleResponse(slot, resp.status, content_type, resp_body, &.{});
    }
};

fn advanceWrite(slot: *PeerSlot) void {
    var iters: usize = 0;
    while (iters < max_io_iters_per_tick) : (iters += 1) {
        const pending = slot.pendingWrite();
        if (pending.len == 0) break;
        switch (core_io.poller.sendNonBlocking(slot.sock, pending)) {
            .bytes => |n| slot.tx_off += n,
            .would_block => return,
            .err => {
                slot.reset();
                return;
            },
        }
    }
    if (slot.pendingWrite().len == 0) slot.reset();
}

const HeaderKV = struct {
    name: []const u8,
    value: []const u8,
};

fn reasonPhrase(status: u16) []const u8 {
    return switch (status) {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        412 => "Precondition Failed",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        417 => "Expectation Failed",
        422 => "Unprocessable Content",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        else => "OK",
    };
}

fn queueSimpleResponse(
    slot: *PeerSlot,
    status: u16,
    content_type: []const u8,
    body: []const u8,
    extra_headers: []const HeaderKV,
) void {
    var w: std.Io.Writer = .fixed(&slot.tx_buf);
    const ok = blk: {
        w.print("HTTP/1.1 {d} {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n", .{
            status,
            reasonPhrase(status),
            content_type,
            body.len,
        }) catch break :blk false;
        for (extra_headers) |kv| {
            w.print("{s}: {s}\r\n", .{ kv.name, kv.value }) catch break :blk false;
        }
        w.writeAll("\r\n") catch break :blk false;
        if (body.len > 0) w.writeAll(body) catch break :blk false;
        break :blk true;
    };
    if (!ok) {
        const fallback = "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\nContent-Length: 17\r\nConnection: close\r\n\r\nresponse too big\n";
        @memcpy(slot.tx_buf[0..fallback.len], fallback);
        slot.tx_len = fallback.len;
    } else {
        slot.tx_len = w.buffered().len;
    }
    slot.tx_off = 0;
    slot.phase = .writing;
}

test "isolated handover requires a unique bearer and reports only published metadata" {
    const t = std.testing;
    var app = admin_handlers.AppServer{};
    var control = state.Control{};
    control.setPaused(true);
    var table = state.Routing{};
    const traffic = try t.allocator.create(state.Traffic);
    defer t.allocator.destroy(traffic);
    traffic.* = .{};
    const pump = try t.allocator.create(state.ServerPump);
    defer t.allocator.destroy(pump);
    pump.filter_ctx = .{ .cert_generation = 9 };
    pump.filter_ctx.sni_entries[0].occupied = true;
    var listener = AdminListener{ .mode = .unix, .control = &control, .table = &table, .traffic = traffic };
    var slot = PeerSlot{};
    const get = "GET /admin/handover HTTP/1.1\r\nHost: localhost\r\n";
    const auth = "Authorization: Bearer secret\r\n";
    const post = "POST /admin/activate HTTP/1.1\r\nHost: localhost\r\n";
    listener.dispatchRequest(t.io, &slot, get ++ "\r\n", pump, &app, null);
    try t.expect(std.mem.startsWith(u8, slot.pendingWrite(), "HTTP/1.1 403 "));
    listener.mode = .loopback_tcp;
    listener.dispatchRequest(t.io, &slot, post ++ "\r\n", pump, &app, "secret");
    try t.expect(std.mem.startsWith(u8, slot.pendingWrite(), "HTTP/1.1 401 "));
    listener.dispatchRequest(t.io, &slot, post ++ auth ++ auth ++ "\r\n", pump, &app, "secret");
    try t.expect(std.mem.startsWith(u8, slot.pendingWrite(), "HTTP/1.1 401 "));
    listener.dispatchRequest(t.io, &slot, get ++ auth ++ "\r\n", pump, &app, "secret");
    try t.expect(std.mem.indexOf(u8, slot.pendingWrite(), "\"routes_generation\":null") != null);
    const seed = "{\"routes\":[{\"host\":\"private.example\",\"upstream_host\":\"127.0.0.1\",\"upstream_port\":8042}]}";
    var why: ?http_server.route_preview.Diagnostic = null;
    table.managed_routes = try state.routes.Control.init(t.allocator, t.io, "", seed, &why);
    const routes = &table.managed_routes.?;
    defer routes.deinit();
    const initial = routes.tag;
    var buf: [512]u8 = undefined;
    const request = try std.fmt.bufPrint(&buf, "POST /admin/routes/apply HTTP/1.1\r\nHost: localhost\r\n" ++ auth ++ "If-Match: {s}\r\nIdempotency-Key: private-key\r\nContent-Length: {d}\r\n\r\n{s}", .{ &initial, seed.len, seed });
    listener.dispatchRequest(t.io, &slot, request, pump, &app, "secret");
    try t.expect(std.mem.startsWith(u8, slot.pendingWrite(), "HTTP/1.1 200 "));
    try t.expect(!std.mem.eql(u8, &initial, &routes.tag));
    listener.dispatchRequest(t.io, &slot, get ++ auth ++ "\r\n", pump, &app, "secret");
    const result = slot.pendingWrite();
    try t.expect(std.mem.indexOf(u8, result, &routes.tag) != null);
    try t.expect(std.mem.indexOf(u8, result, "private") == null);
    try t.expect(std.mem.indexOf(u8, result, "secret") == null);
    try t.expect(std.mem.indexOf(u8, result, "\"routes_applied\":true,\"route_count\":1,\"sni_generation\":9,\"sni_host_count\":1") != null);
    try t.expect(control.isPaused());
    var body_buf: [192]u8 = undefined;
    const body = try std.fmt.bufPrint(&body_buf, "{{\"routes_generation\":{s},\"sni_generation\":9,\"min_sni_hosts\":1}}", .{&routes.tag});
    const activate = try std.fmt.bufPrint(&buf, post ++ auth ++ "Content-Length: {d}\r\n\r\n{s}", .{ body.len, body });
    listener.dispatchRequest(t.io, &slot, activate, pump, &app, "secret");
    try t.expect(std.mem.startsWith(u8, slot.pendingWrite(), "HTTP/1.1 200 "));
    try t.expect(!control.isPaused());
}

test "admin metrics retain the snapshot across short writes and release on completion, disconnect and timeout" {
    const Scrape = state.meters.Scrape;
    const reserve = try Scrape.create();
    defer Scrape.release(reserve);

    var storage: Storage = .{};
    defer storage.closeAll();
    var listener = AdminListener{ .mode = .loopback_tcp, .storage = &storage };
    const slot = &storage.slots[0];
    slot.active = true;
    const scrape = try Scrape.create();
    scrape.bytes.writer.writeAll("first\nsecond\n") catch |err| {
        Scrape.release(scrape);
        return err;
    };
    slot.queueMetrics(scrape);
    try std.testing.expectError(error.ScrapesBusy, Scrape.create());
    slot.tx_off = slot.tx_len - 2;
    try std.testing.expectEqualStrings("\r\n", slot.pendingWrite());
    slot.tx_off += 2;
    try std.testing.expectEqualStrings("first\nsecond\n", slot.pendingWrite());
    slot.tx_off += 6;
    try std.testing.expectEqualStrings("second\n", slot.pendingWrite());
    slot.tx_off += 7;
    advanceWrite(slot);
    try std.testing.expect(!slot.active and slot.scrape == null);

    slot.active = true;
    slot.queueMetrics(try Scrape.create());
    advanceWrite(slot); // Invalid socket exercises the send error.
    try std.testing.expect(!slot.active and slot.scrape == null);

    slot.active = true;
    slot.queueMetrics(try Scrape.create());
    slot.deadline_ns = std.math.minInt(i96);
    var app = admin_handlers.AppServer{};
    const pump = try std.testing.allocator.create(state.ServerPump);
    defer std.testing.allocator.destroy(pump);
    listener.tick(std.testing.io, pump, &app, null);
    try std.testing.expect(!slot.active and slot.scrape == null);
    Scrape.release(try Scrape.create());
}

test "parseLoopbackListen enforces loopback-only addresses and preserves IPv6 family" {
    const t = std.testing;
    const ok1 = try parseLoopbackListen("127.0.0.1:9090");
    try t.expectEqual(@as(u16, 9090), ok1.ip.ip4.port);
    try t.expectEqual([4]u8{ 127, 0, 0, 1 }, ok1.ip.ip4.bytes);

    const ok2 = try parseLoopbackListen("127.0.0.1:0");
    try t.expectEqual(@as(u16, 0), ok2.ip.ip4.port);

    const ok3 = try parseLoopbackListen("localhost:8444");
    try t.expectEqual(@as(u16, 8444), ok3.ip.ip4.port);
    try t.expectEqual([4]u8{ 127, 0, 0, 1 }, ok3.ip.ip4.bytes);

    const ok4 = try parseLoopbackListen("[::1]:9444");
    try t.expectEqual(@as(u16, 9444), ok4.ip.ip6.port);
    try t.expectEqual([16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, ok4.ip.ip6.bytes);

    try t.expectError(error.AdminListenMustBeLoopback, parseLoopbackListen("0.0.0.0:9090"));
    try t.expectError(error.AdminListenMustBeLoopback, parseLoopbackListen("10.0.0.1:9090"));
    try t.expectError(error.AdminListenMustBeLoopback, parseLoopbackListen("example.com:9090"));
    try t.expectError(error.AdminListenMustBeLoopback, parseLoopbackListen("[::]:9090"));
    try t.expectError(error.InvalidAdminListenAddress, parseLoopbackListen("127.0.0.1"));
    try t.expectError(error.InvalidAdminListenAddress, parseLoopbackListen(""));
}

test "AdminListener default storage survives contention and drain, and releases on failure and deinit" {
    if (comptime builtin.os.tag == .windows) return;
    const t = std.testing;
    const io = t.io;
    const spec = "127.0.0.1:0";
    try t.expectError(error.AdminListenMustBeLoopback, AdminListener.bindLoopback(io, "0.0.0.0:0"));
    try t.expectError(error.InvalidUnixSocketPath, AdminListener.bindUnix(io, ""));
    try t.expectError(error.InvalidAdminListenAddress, AdminListener.adoptInheritedFd(-1, false));

    var first = try AdminListener.bindLoopback(io, spec);
    errdefer first.deinit(io);
    var client = try core_io.os_driver.TcpStream.connectIp(io, first.tcp.?.boundIp());
    defer client.close(io);
    // Loopback connect can complete before the listener's accept queue is readable.
    try t.expect(first.tcp.?.waitReadable(1000));
    const peer = first.allocSlot().?;
    peer.sock = switch (core_io.poller.acceptNonBlocking(first.listenHandle())) {
        .accepted => |fd| fd,
        else => return error.AcceptFailed,
    };
    peer.active = true;

    try t.expectError(error.DefaultStorageInUse, AdminListener.bindLoopback(io, spec));
    first.stopAccepting(io);
    try t.expectError(error.DefaultStorageInUse, AdminListener.bindUnix(io, ""));
    try t.expectError(error.DefaultStorageInUse, AdminListener.adoptInheritedFd(-1, false));
    try t.expect(first.hasActivePeers());
    try t.expect(core_io.listen_fds.isLoopbackSocketPosix(peer.sock));

    first.deinit(io);
    try t.expect(!peer.active and !core_io.poller.isValid(peer.sock));
    var next = try AdminListener.bindLoopback(io, spec);
    defer next.deinit(io);
    try t.expect(!next.hasActivePeers());
    next.allocSlot().?.active = true;
    first.deinit(io);
    try t.expect(next.hasActivePeers());
    try t.expectError(error.DefaultStorageInUse, AdminListener.bindLoopback(io, spec));
}

test "prebound admin literals lease storage on tick and isolate peers through drain and reuse" {
    if (comptime builtin.os.tag == .windows) return;
    const t = std.testing;
    const io = t.io;
    const spec = "127.0.0.1:0";
    const ip = (try parseLoopbackListen(spec)).ip;
    var app = admin_handlers.AppServer{};
    const pump = try std.testing.allocator.create(state.ServerPump);
    defer std.testing.allocator.destroy(pump);

    var first = AdminListener{
        .mode = .loopback_tcp,
        .tcp = try core_io.os_driver.TcpListener.bindIp(io, ip, 8),
    };
    defer first.deinit(io);
    var silent = try core_io.os_driver.TcpStream.connectIp(io, first.tcp.?.boundIp());
    defer silent.close(io);
    try t.expect(first.tcp.?.waitReadable(1000));
    first.tick(io, pump, &app, null);
    try t.expect(first.tcp.?.non_blocking and first.hasActivePeers());
    const peer = &first.storage.slots[0];
    const fd = peer.sock;
    try t.expect(core_io.listen_fds.isLoopbackSocketPosix(fd));
    first.stopAccepting(io);
    try t.expectError(error.DefaultStorageInUse, AdminListener.bindLoopback(io, spec));

    var next = AdminListener{
        .mode = .loopback_tcp,
        .tcp = try core_io.os_driver.TcpListener.bindIp(io, ip, 8),
    };
    defer next.deinit(io);
    var queued = try core_io.os_driver.TcpStream.connectIp(io, next.tcp.?.boundIp());
    defer queued.close(io);
    try t.expect(next.tcp.?.waitReadable(1000));
    peer.deadline_ns = std.math.minInt(i96);
    next.tick(io, pump, &app, null);
    try t.expect(!next.hasActivePeers() and peer.active and peer.sock == fd);
    first.deinit(io);
    try t.expect(!peer.active and !core_io.listen_fds.isLoopbackSocketPosix(fd));

    first.tick(io, pump, &app, null);
    next.tick(io, pump, &app, null);
    try t.expect(next.hasActivePeers() and !first.hasActivePeers());
    next.storage.slots[0].deadline_ns = std.math.minInt(i96);
    first.tick(io, pump, &app, null);
    first.deinit(io);
    try t.expect(next.hasActivePeers());
}

test "AdminListener caller storage isolates simultaneous loopback, Unix and inherited listeners" {
    if (comptime builtin.os.tag == .windows) return;
    const t = std.testing;
    const io = t.io;
    const spec = "127.0.0.1:0";
    var tcp_storage: Storage = .{};
    var other_storage: Storage = .{};
    var tcp = try AdminListener.bindLoopbackWithStorage(io, spec, &tcp_storage);
    defer tcp.deinit(io);
    try t.expect(tcp.storage == &tcp_storage);
    const peer = tcp.allocSlot().?;
    peer.active = true;
    peer.req_len = 3;
    @memcpy(peer.req_buf[0..3], "GET");

    var shared = try AdminListener.bindLoopback(io, spec);
    defer shared.deinit(io);
    try t.expect(!shared.hasActivePeers());
    shared.allocSlot().?.active = true;
    {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        var path_buf: [96]u8 = undefined;
        const path = try std.fmt.bufPrint(&path_buf, ".zig-cache/tmp/{s}/admin.sock", .{tmp.sub_path});
        var unix = try AdminListener.bindUnixWithStorage(io, path, &other_storage);
        defer unix.deinit(io);
        try t.expect(unix.storage == &other_storage);
        try t.expect(!unix.hasActivePeers());
        unix.allocSlot().?.active = true;
    }
    try t.expect(!other_storage.slots[0].active);
    {
        var source = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        var adopted = AdminListener.adoptInheritedFdWithStorage(source.handle(), false, &other_storage) catch |err| {
            source.close(io);
            return err;
        };
        defer adopted.deinit(io);
        try t.expect(adopted.storage == &other_storage);
        try t.expectEqual(source.bound_addr.port, adopted.bound_port);
        try t.expect(!adopted.hasActivePeers());
    }
    try t.expectError(error.DefaultStorageInUse, AdminListener.bindLoopback(io, spec));
    try t.expect(shared.hasActivePeers());
    try t.expect(tcp.hasActivePeers());
    try t.expectEqualStrings("GET", peer.req_buf[0..peer.req_len]);
}

test "AdminListener serves GET /admin/health over loopback TCP and respects drain and auth" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;
    state.initGlobalDefaults();
    defer state.initGlobalDefaults();

    var listener = try AdminListener.bindLoopback(io, "127.0.0.1:0");
    defer listener.deinit(io);
    try std.testing.expect(listener.bound_port != 0);

    var app = admin_handlers.AppServer{};
    const dummy_pump = try std.testing.allocator.create(state.ServerPump);
    defer std.testing.allocator.destroy(dummy_pump);

    const exchange = struct {
        fn send(test_io: std.Io, l: *AdminListener, p: *state.ServerPump, a: *admin_handlers.AppServer, token: ?[]const u8, req: []const u8, out: []u8) ![]const u8 {
            const addr = std.Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = l.bound_port } };
            var conn = try core_io.os_driver.TcpStream.connectIp(test_io, addr);
            defer conn.close(test_io);
            try conn.writeAll(test_io, req);
            var spins: usize = 0;
            while (spins < 50) : (spins += 1) {
                l.tick(test_io, p, a, token);
                if (!l.hasActivePeers() and spins > 0) break;
                try test_io.sleep(.fromMilliseconds(1), .awake);
            }
            var n: usize = 0;
            while (n < out.len) {
                const got = conn.read(test_io, out[n..]) catch break;
                if (got == 0) break;
                n += got;
            }
            return out[0..n];
        }
    }.send;

    var buf: [4096]u8 = undefined;
    // 1. Healthy GET /admin/health without token on loopback succeeds (200 OK).
    const r1 = try exchange(io, &listener, dummy_pump, &app, null, "GET /admin/health HTTP/1.1\r\nHost: localhost\r\n\r\n", &buf);
    try std.testing.expect(std.mem.startsWith(u8, r1, "HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(std.mem.endsWith(u8, r1, "{\"status\":\"ok\"}"));

    // 2. Non-health /admin/* without token on loopback fails closed (403).
    const r2 = try exchange(io, &listener, dummy_pump, &app, null, "GET /admin/cluster/status HTTP/1.1\r\nHost: localhost\r\n\r\n", &buf);
    try std.testing.expect(std.mem.startsWith(u8, r2, "HTTP/1.1 403 Forbidden\r\n"));

    // 3. With token configured, missing bearer returns 401; valid bearer returns 200.
    const r3 = try exchange(io, &listener, dummy_pump, &app, "secret-op", "GET /admin/health HTTP/1.1\r\nHost: localhost\r\n\r\n", &buf);
    try std.testing.expect(std.mem.startsWith(u8, r3, "HTTP/1.1 401 Unauthorized\r\n"));

    const r4 = try exchange(io, &listener, dummy_pump, &app, "secret-op", "GET /admin/health HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-op\r\n\r\n", &buf);
    try std.testing.expect(std.mem.startsWith(u8, r4, "HTTP/1.1 200 OK\r\n"));

    // 4. Non-admin path returns 404.
    const r5 = try exchange(io, &listener, dummy_pump, &app, "secret-op", "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n", &buf);
    try std.testing.expect(std.mem.startsWith(u8, r5, "HTTP/1.1 404 Not Found\r\n"));

    // 5. Draining flips GET /admin/health to 503 Service Unavailable.
    state.default_control.draining.store(true, .release);
    const r6 = try exchange(io, &listener, dummy_pump, &app, null, "GET /admin/health HTTP/1.1\r\nHost: localhost\r\n\r\n", &buf);
    try std.testing.expect(std.mem.startsWith(u8, r6, "HTTP/1.1 503 Service Unavailable\r\n"));
    try std.testing.expect(std.mem.endsWith(u8, r6, "{\"status\":\"draining\"}"));
}

test "AdminListener.tick does not block on silent peer and resumes split request across ticks" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;
    state.initGlobalDefaults();
    defer state.initGlobalDefaults();

    var listener = try AdminListener.bindLoopback(io, "127.0.0.1:0");
    defer listener.deinit(io);

    var app = admin_handlers.AppServer{};
    const dummy_pump = try std.testing.allocator.create(state.ServerPump);
    defer std.testing.allocator.destroy(dummy_pump);

    const addr = std.Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = listener.bound_port } };
    var silent = try core_io.os_driver.TcpStream.connectIp(io, addr);
    defer silent.close(io);

    var split = try core_io.os_driver.TcpStream.connectIp(io, addr);
    defer split.close(io);
    try split.writeAll(io, "GET /admin/hea");

    const start_ns = std.Io.Clock.awake.now(io).nanoseconds;
    listener.tick(io, dummy_pump, &app, null);
    const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - start_ns, std.time.ns_per_ms);
    try std.testing.expect(elapsed_ms < 50);
    try std.testing.expect(listener.hasActivePeers());

    // Finish the split request and confirm it completes while the silent peer is still open.
    try split.writeAll(io, "lth HTTP/1.1\r\nHost: localhost\r\n\r\n");
    var spins: usize = 0;
    while (spins < 20) : (spins += 1) {
        listener.tick(io, dummy_pump, &app, null);
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    var buf: [1024]u8 = undefined;
    var n: usize = 0;
    while (n < buf.len) {
        const got = split.read(io, buf[n..]) catch break;
        if (got == 0) break;
        n += got;
    }
    try std.testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(std.mem.endsWith(u8, buf[0..n], "{\"status\":\"ok\"}"));
}

test "AdminListener binds chmod 0600 Unix domain socket, serves /admin/health, and unlinks on deinit" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;
    state.initGlobalDefaults();
    defer state.initGlobalDefaults();

    var rand_bytes: [8]u8 = undefined;
    io.random(&rand_bytes);
    var path_buf: [96]u8 = undefined;
    const sock_path = try std.fmt.bufPrint(&path_buf, "/tmp/sluice-admin-test-{x}.sock", .{&rand_bytes});

    {
        var listener = try AdminListener.bindUnix(io, sock_path);
        defer listener.deinit(io);

        // Verify socket file permissions are 0600.
        const st = try std.Io.Dir.cwd().statFile(io, sock_path, .{ .follow_symlinks = false });
        try std.testing.expectEqual(std.Io.File.Kind.unix_domain_socket, st.kind);
        try std.testing.expectEqual(@as(u32, 0o600), @as(u32, @intCast(st.permissions.toMode() & 0o777)));

        // Connect over AF_UNIX and verify GET /admin/health without token works on chmod 0600 UDS.
        const cfd = try core_io.unix_listener.connectBlocking(sock_path);
        defer core_io.poller.closeSocket(cfd);

        const req = "GET /admin/health HTTP/1.1\r\nHost: localhost\r\n\r\n";
        var sent: usize = 0;
        while (sent < req.len) {
            switch (core_io.poller.sendNonBlocking(cfd, req[sent..])) {
                .bytes => |n| sent += n,
                .would_block => try io.sleep(.fromMilliseconds(1), .awake),
                .err => return error.WriteFailed,
            }
        }

        var app = admin_handlers.AppServer{};
        const dummy_pump = try std.testing.allocator.create(state.ServerPump);
        defer std.testing.allocator.destroy(dummy_pump);
        var tick_spins: usize = 0;
        while (tick_spins < 20) : (tick_spins += 1) {
            listener.tick(io, dummy_pump, &app, null);
            if (!listener.hasActivePeers() and tick_spins > 0) break;
            try io.sleep(.fromMilliseconds(1), .awake);
        }

        var resp_buf: [2048]u8 = undefined;
        var got: usize = 0;
        var spins: u32 = 0;
        while (got < resp_buf.len and spins < 100) : (spins += 1) {
            switch (core_io.poller.recvNonBlocking(cfd, resp_buf[got..])) {
                .bytes => |n| got += n,
                .eof => break,
                .would_block => try io.sleep(.fromMilliseconds(2), .awake),
                .err => break,
            }
        }
        try std.testing.expect(got > 0);
        const resp = resp_buf[0..got];
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.endsWith(u8, resp, "{\"status\":\"ok\"}"));
    }

    // Verify socket file was unlinked on deinit.
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().statFile(io, sock_path, .{ .follow_symlinks = false }));
}

test "AdminListener handles Expect: 100-continue, health query strings, metrics content-type, and request accounting" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;
    state.initGlobalDefaults();
    defer state.initGlobalDefaults();

    var listener = try AdminListener.bindLoopback(io, "127.0.0.1:0");
    defer listener.deinit(io);

    var app = admin_handlers.AppServer{};
    const dummy_pump = try std.testing.allocator.create(state.ServerPump);
    defer std.testing.allocator.destroy(dummy_pump);
    const addr = std.Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = listener.bound_port } };

    // 1. GET /admin/health?probe=1 succeeds and increments the request count.
    {
        var conn = try core_io.os_driver.TcpStream.connectIp(io, addr);
        defer conn.close(io);
        try conn.writeAll(io, "GET /admin/health?probe=1 HTTP/1.1\r\nHost: localhost\r\n\r\n");
        var spins: usize = 0;
        while (spins < 30) : (spins += 1) {
            listener.tick(io, dummy_pump, &app, null);
            if (!listener.hasActivePeers() and spins > 0) break;
            try io.sleep(.fromMilliseconds(1), .awake);
        }
        var buf: [1024]u8 = undefined;
        var n: usize = 0;
        while (n < buf.len) {
            const got = conn.read(io, buf[n..]) catch break;
            if (got == 0) break;
            n += got;
        }
        try std.testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.endsWith(u8, buf[0..n], "{\"status\":\"ok\"}"));
        try std.testing.expectEqual(@as(u64, 1), state.default_traffic.requests_total.load(.acquire));
    }

    // 2. GET /admin/metrics returns text/plain; version=0.0.4 (not application/json).
    {
        var conn = try core_io.os_driver.TcpStream.connectIp(io, addr);
        defer conn.close(io);
        try conn.writeAll(io, "GET /admin/metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok\r\n\r\n");
        var spins: usize = 0;
        while (spins < 30) : (spins += 1) {
            listener.tick(io, dummy_pump, &app, "tok");
            if (!listener.hasActivePeers() and spins > 0) break;
            try io.sleep(.fromMilliseconds(1), .awake);
        }
        var buf: [4096]u8 = undefined;
        var n: usize = 0;
        while (n < buf.len) {
            const got = conn.read(io, buf[n..]) catch break;
            if (got == 0) break;
            n += got;
        }
        try std.testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "Content-Type: text/plain; version=0.0.4\r\n") != null);
    }

    // 3. Expect: 100-continue sends interim 100 Continue so client can transmit body before deadline.
    {
        var conn = try core_io.os_driver.TcpStream.connectIp(io, addr);
        defer conn.close(io);
        try conn.writeAll(io, "POST /admin/drain HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n");
        var spins: usize = 0;
        while (spins < 10) : (spins += 1) {
            listener.tick(io, dummy_pump, &app, "tok");
            try io.sleep(.fromMilliseconds(1), .awake);
        }
        var interim: [64]u8 = undefined;
        const got_interim = try conn.read(io, &interim);
        try std.testing.expect(std.mem.startsWith(u8, interim[0..got_interim], "HTTP/1.1 100 Continue\r\n\r\n"));

        try conn.writeAll(io, "{}");
        spins = 0;
        while (spins < 30) : (spins += 1) {
            listener.tick(io, dummy_pump, &app, "tok");
            if (!listener.hasActivePeers() and spins > 0) break;
            try io.sleep(.fromMilliseconds(1), .awake);
        }
        var buf: [1024]u8 = undefined;
        var n: usize = 0;
        while (n < buf.len) {
            const got = conn.read(io, buf[n..]) catch break;
            if (got == 0) break;
            n += got;
        }
        try std.testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 200 OK\r\n"));
    }
}

test "AdminListener.adoptInheritedFd rejects world-accessible Unix socket without bearer token" {
    if (comptime builtin.os.tag == .windows) return;
    const io = std.testing.io;

    const path = "/tmp/sluice-admin-inherit-0666.sock";
    _ = std.posix.system.unlink(path);
    defer _ = std.posix.system.unlink(path);

    const rc = std.posix.system.socket(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0);
    try std.testing.expectEqual(std.posix.E.SUCCESS, std.posix.errno(rc));
    const fd: i32 = @intCast(rc);
    var fd_owned = true;
    defer if (fd_owned) {
        _ = std.posix.system.close(fd);
    };

    var sun: std.posix.sockaddr.un = std.mem.zeroes(std.posix.sockaddr.un);
    sun.family = std.posix.AF.UNIX;
    @memcpy(sun.path[0..path.len], path);
    const addr_len: std.posix.socklen_t = @intCast(@offsetOf(std.posix.sockaddr.un, "path") + path.len + 1);
    try std.testing.expectEqual(
        std.posix.E.SUCCESS,
        std.posix.errno(std.posix.system.bind(fd, @ptrCast(&sun), addr_len)),
    );
    try std.testing.expectEqual(
        std.posix.E.SUCCESS,
        std.posix.errno(std.posix.system.chmod(path, 0o666)),
    );
    try std.testing.expectEqual(
        std.posix.E.SUCCESS,
        std.posix.errno(std.posix.system.listen(fd, 8)),
    );

    try std.testing.expectError(
        error.InsecureAdminUnixSocket,
        AdminListener.adoptInheritedFd(fd, false),
    );

    var adopted_with_token = try AdminListener.adoptInheritedFd(fd, true);
    fd_owned = false;
    adopted_with_token.deinit(io);
}
