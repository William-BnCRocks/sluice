//! Isolated loopback TCP or Unix domain socket HTTP/1.1 admin listener.
//!
//! Runs synchronously in bounded, non-blocking ticks on the main ingress event
//! loop thread so control-plane mutations (`/admin/routes`, `/admin/sni`,
//! `/admin/acme/renew`, `/admin/drain`) share zero locks with the TLS pump.

const std = @import("std");
const builtin = @import("builtin");
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const http_server = @import("http_server");
const state = @import("server_state.zig");
const admin_handlers = @import("admin_handlers.zig");
const endpoints = @import("endpoints.zig");

pub const max_accepts_per_tick: usize = 4;
pub const req_buf_bytes: usize = 65_536;
pub const max_body_bytes: usize = 49_152;
pub const peer_io_timeout_ms: i64 = 250;

pub const Mode = enum {
    loopback_tcp,
    unix,
};

pub const LoopbackSpec = struct {
    addr: core_io.Address,
};

/// Parses a `host:port` specification and enforces that `host` is a loopback
/// address (`127.0.0.0/8`, `localhost`, or `[::1]`).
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

    if (std.ascii.eqlIgnoreCase(host, "localhost") or std.mem.eql(u8, host, "::1")) {
        return .{ .addr = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port } };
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
    return .{ .addr = .{ .ip_v4 = octets, .port = port } };
}

pub const AdminListener = struct {
    mode: Mode,
    tcp: ?core_io.os_driver.TcpListener = null,
    unix: ?core_io.unix_listener.UnixListener = null,
    bound_port: u16 = 0,

    pub fn bindLoopback(io: std.Io, spec: []const u8) !AdminListener {
        const parsed = try parseLoopbackListen(spec);
        var listener = try core_io.os_driver.TcpListener.bind(io, parsed.addr, 32);
        errdefer listener.close(io);
        _ = listener.setListenerNonBlocking();
        return .{
            .mode = .loopback_tcp,
            .tcp = listener,
            .bound_port = listener.bound_addr.port,
        };
    }

    pub fn bindUnix(io: std.Io, path: []const u8) !AdminListener {
        const listener = try core_io.unix_listener.UnixListener.bind(io, path, 32);
        return .{
            .mode = .unix,
            .unix = listener,
        };
    }

    pub fn deinit(self: *AdminListener, io: std.Io) void {
        if (self.tcp) |*t| {
            t.close(io);
            self.tcp = null;
        }
        if (self.unix) |*u| {
            u.close();
            self.unix = null;
        }
    }

    fn listenHandle(self: *const AdminListener) core_io.poller.SocketHandle {
        if (self.tcp) |*t| return t.handle();
        if (self.unix) |*u| return u.handle();
        return core_io.poller.invalid_socket;
    }

    /// Accepts and serves up to `max_accepts_per_tick` pending admin requests
    /// without blocking the main ingress event loop.
    pub fn tick(
        self: *AdminListener,
        io: std.Io,
        pump: *state.ServerPump,
        app: *admin_handlers.AppServer,
        admin_token: ?[]const u8,
    ) void {
        const lfd = self.listenHandle();
        if (!core_io.poller.isValid(lfd)) return;

        var accepted: usize = 0;
        while (accepted < max_accepts_per_tick) : (accepted += 1) {
            const peer = switch (core_io.poller.acceptPeerNonBlocking(lfd)) {
                .accepted => |p| p.handle,
                .would_block, .err => break,
            };
            defer core_io.poller.closeSocket(peer);
            self.servePeer(io, peer, pump, app, admin_token);
        }
    }

    fn servePeer(
        self: *const AdminListener,
        io: std.Io,
        peer: core_io.poller.SocketHandle,
        pump: *state.ServerPump,
        app: *admin_handlers.AppServer,
        admin_token: ?[]const u8,
    ) void {
        const deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + peer_io_timeout_ms * std.time.ns_per_ms;

        var req_buf: [req_buf_bytes]u8 = undefined;
        const raw_len = readHttp1Request(io, peer, &req_buf, deadline_ns) catch |err| {
            const status: u16 = switch (err) {
                error.PayloadTooLarge => 413,
                error.RequestTimeout => 408,
                else => 400,
            };
            writeSimpleResponse(io, peer, deadline_ns, status, "text/plain", @errorName(err), &.{});
            return;
        };
        if (raw_len == 0) return;

        const req_slice = req_buf[0..raw_len];
        const head_end = std.mem.indexOf(u8, req_slice, "\r\n\r\n") orelse {
            writeSimpleResponse(io, peer, deadline_ns, 400, "text/plain", "bad request", &.{});
            return;
        };
        const parsed = http_wire.parseHttp1Head(req_slice[0 .. head_end + 4]) catch {
            writeSimpleResponse(io, peer, deadline_ns, 400, "text/plain", "bad request", &.{});
            return;
        };

        const request_path = http_server.route_preview.pathWithoutQuery(parsed.path);
        const operation = state.admin_policy.resolve(parsed.path, .application);
        const is_health = parsed.method == .GET and std.mem.eql(u8, request_path, "/admin/health");

        switch (operation) {
            .admin, .route_control, .sni_control, .metrics => {},
            .application, .upstream => {
                writeSimpleResponse(io, peer, deadline_ns, 404, "text/plain", "not found", &.{});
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
                    writeSimpleResponse(io, peer, deadline_ns, 401, "text/plain", "unauthorized", &hdrs);
                } else {
                    writeSimpleResponse(io, peer, deadline_ns, 403, "text/plain", "forbidden", &.{});
                }
                return;
            }
        } else if (self.mode != .unix and !is_health) {
            writeSimpleResponse(io, peer, deadline_ns, 403, "text/plain", "forbidden", &.{});
            return;
        }

        const body_slice = req_slice[parsed.body_offset..];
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
            writeSimpleResponse(io, peer, deadline_ns, reply.status, "application/json", reply.body, hdrs[0..hdr_len]);
            return;
        }

        if (operation == .route_control) {
            if (state.managed_routes) |*control| {
                const prior_tag = control.tag;
                var diagnostic: [192]u8 = undefined;
                const reply = control.handle(io, @tagName(parsed.method), request_path, body_slice, .{
                    .file_digest = endpoints.findHeaderValue(req_slice, "Sluice-Route-File-SHA256"),
                    .base = endpoints.findHeaderValue(req_slice, "If-Match"),
                    .operation_id = endpoints.findHeaderValue(req_slice, "Idempotency-Key"),
                }, &diagnostic);
                if (!std.mem.eql(u8, &prior_tag, &control.tag)) state.installRouteMeters();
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
                writeSimpleResponse(io, peer, deadline_ns, reply.status, "application/json", reply.body, hdrs[0..hdr_len]);
            } else {
                writeSimpleResponse(io, peer, deadline_ns, 404, "text/plain", "managed routes not enabled", &.{});
            }
            return;
        }

        if (operation == .metrics) {
            const scrape = state.buildMetricsScrape() catch {
                writeSimpleResponse(io, peer, deadline_ns, 503, "text/plain", "metrics scrape unavailable", &.{});
                return;
            };
            defer state.meters.Scrape.release(scrape);
            writeSimpleResponse(io, peer, deadline_ns, 200, "text/plain; version=0.0.4", scrape.bytes.written(), &.{});
            return;
        }

        // Dispatch remaining /admin/* endpoints via AppServer.
        var observation = state.Observation.begin(io);
        observation.method = parsed.method;
        var reply_scratch: [8192]u8 = undefined;
        const resp = app.dispatchRawWithContext(req_slice, null, 0, &observation, &reply_scratch);
        const resp_body: []const u8 = switch (resp.body) {
            .slice => |s| s,
            else => "",
        };
        const content_type = resp.content_type orelse "application/json";
        writeSimpleResponse(io, peer, deadline_ns, resp.status, content_type, resp_body, &.{});
    }
};

const HeaderKV = struct {
    name: []const u8,
    value: []const u8,
};

fn readHttp1Request(
    io: std.Io,
    sock: core_io.poller.SocketHandle,
    buf: []u8,
    deadline_ns: i96,
) error{ BadRequest, PayloadTooLarge, RequestTimeout }!usize {
    var poller = core_io.poller.Poller(1){};
    var total: usize = 0;
    var header_end: ?usize = null;
    var expected_total: ?usize = null;

    while (true) {
        if (expected_total) |want| {
            if (total >= want) return want;
        }
        if (total >= buf.len) return error.PayloadTooLarge;

        switch (core_io.poller.recvNonBlocking(sock, buf[total..])) {
            .bytes => |n| {
                total += n;
                if (header_end == null) {
                    if (std.mem.indexOf(u8, buf[0..total], "\r\n\r\n")) |idx| {
                        const hend = idx + 4;
                        header_end = hend;
                        const parsed = http_wire.parseHttp1Head(buf[0..hend]) catch return error.BadRequest;
                        if (parsed.getHeader("Transfer-Encoding") != null) return error.BadRequest;
                        const cl: usize = if (parsed.getHeader("Content-Length")) |cl_str|
                            std.fmt.parseInt(usize, std.mem.trim(u8, cl_str, " \t"), 10) catch return error.BadRequest
                        else
                            0;
                        if (cl > max_body_bytes or hend + cl > buf.len) return error.PayloadTooLarge;
                        expected_total = hend + cl;
                    } else if (total > http_wire.header_bytes_max) {
                        return error.PayloadTooLarge;
                    }
                }
            },
            .eof => {
                if (expected_total) |want| {
                    return if (total >= want) want else error.BadRequest;
                }
                return 0;
            },
            .err => return error.BadRequest,
            .would_block => {
                const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
                if (now_ns >= deadline_ns) return error.RequestTimeout;
                const rem_ms: i32 = @intCast(@max(@as(i96, 1), @divTrunc(deadline_ns - now_ns, std.time.ns_per_ms)));
                poller.clear();
                if (!poller.add(sock, 0, true, false)) return error.BadRequest;
                const count = poller.wait(@min(rem_ms, 50));
                if (count == 0 and std.Io.Clock.awake.now(io).nanoseconds >= deadline_ns) {
                    return error.RequestTimeout;
                }
            },
        }
    }
}

fn writeAllNonBlocking(io: std.Io, sock: core_io.poller.SocketHandle, data: []const u8, deadline_ns: i96) void {
    var poller = core_io.poller.Poller(1){};
    var sent: usize = 0;
    while (sent < data.len) {
        switch (core_io.poller.sendNonBlocking(sock, data[sent..])) {
            .bytes => |n| sent += n,
            .err => return,
            .would_block => {
                const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
                if (now_ns >= deadline_ns) return;
                const rem_ms: i32 = @intCast(@max(@as(i96, 1), @divTrunc(deadline_ns - now_ns, std.time.ns_per_ms)));
                poller.clear();
                if (!poller.add(sock, 0, false, true)) return;
                _ = poller.wait(@min(rem_ms, 50));
            },
        }
    }
}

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
        422 => "Unprocessable Content",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        else => "OK",
    };
}

fn writeSimpleResponse(
    io: std.Io,
    sock: core_io.poller.SocketHandle,
    deadline_ns: i96,
    status: u16,
    content_type: []const u8,
    body: []const u8,
    extra_headers: []const HeaderKV,
) void {
    var head_buf: [2048]u8 = undefined;
    var w: std.Io.Writer = .fixed(&head_buf);
    w.print("HTTP/1.1 {d} {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n", .{
        status,
        reasonPhrase(status),
        content_type,
        body.len,
    }) catch return;
    for (extra_headers) |kv| {
        w.print("{s}: {s}\r\n", .{ kv.name, kv.value }) catch return;
    }
    w.writeAll("\r\n") catch return;
    writeAllNonBlocking(io, sock, w.buffered(), deadline_ns);
    if (body.len > 0) writeAllNonBlocking(io, sock, body, deadline_ns);
}

test "parseLoopbackListen enforces loopback-only addresses" {
    const t = std.testing;
    const ok1 = try parseLoopbackListen("127.0.0.1:9090");
    try t.expectEqual(@as(u16, 9090), ok1.addr.port);
    try t.expectEqual([4]u8{ 127, 0, 0, 1 }, ok1.addr.ip_v4);

    const ok2 = try parseLoopbackListen("127.0.0.1:0");
    try t.expectEqual(@as(u16, 0), ok2.addr.port);

    const ok3 = try parseLoopbackListen("localhost:8444");
    try t.expectEqual(@as(u16, 8444), ok3.addr.port);

    const ok4 = try parseLoopbackListen("[::1]:9444");
    try t.expectEqual(@as(u16, 9444), ok4.addr.port);

    try t.expectError(error.AdminListenMustBeLoopback, parseLoopbackListen("0.0.0.0:9090"));
    try t.expectError(error.AdminListenMustBeLoopback, parseLoopbackListen("10.0.0.1:9090"));
    try t.expectError(error.AdminListenMustBeLoopback, parseLoopbackListen("example.com:9090"));
    try t.expectError(error.AdminListenMustBeLoopback, parseLoopbackListen("[::]:9090"));
    try t.expectError(error.InvalidAdminListenAddress, parseLoopbackListen("127.0.0.1"));
    try t.expectError(error.InvalidAdminListenAddress, parseLoopbackListen(""));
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
    var dummy_pump: state.ServerPump = undefined;

    // Helper to send one raw HTTP/1.1 request over loopback TCP and read response.
    const exchange = struct {
        fn send(test_io: std.Io, l: *AdminListener, p: *state.ServerPump, a: *admin_handlers.AppServer, token: ?[]const u8, req: []const u8, out: []u8) ![]const u8 {
            const addr = std.Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = l.bound_port } };
            var conn = try core_io.os_driver.TcpStream.connectIp(test_io, addr);
            defer conn.close(test_io);
            try conn.writeAll(test_io, req);
            // Pump admin listener tick on this thread so the non-blocking server handles it.
            l.tick(test_io, p, a, token);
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
    const r1 = try exchange(io, &listener, &dummy_pump, &app, null, "GET /admin/health HTTP/1.1\r\nHost: localhost\r\n\r\n", &buf);
    try std.testing.expect(std.mem.startsWith(u8, r1, "HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, r1, "\"status\":\"ok\"") != null);

    // 2. Non-health /admin/* without token on loopback fails closed (403).
    const r2 = try exchange(io, &listener, &dummy_pump, &app, null, "GET /admin/cluster/status HTTP/1.1\r\nHost: localhost\r\n\r\n", &buf);
    try std.testing.expect(std.mem.startsWith(u8, r2, "HTTP/1.1 403 Forbidden\r\n"));

    // 3. With token configured, missing bearer returns 401; valid bearer returns 200.
    const r3 = try exchange(io, &listener, &dummy_pump, &app, "secret-op", "GET /admin/health HTTP/1.1\r\nHost: localhost\r\n\r\n", &buf);
    try std.testing.expect(std.mem.startsWith(u8, r3, "HTTP/1.1 401 Unauthorized\r\n"));

    const r4 = try exchange(io, &listener, &dummy_pump, &app, "secret-op", "GET /admin/health HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-op\r\n\r\n", &buf);
    try std.testing.expect(std.mem.startsWith(u8, r4, "HTTP/1.1 200 OK\r\n"));

    // 4. Non-admin path returns 404.
    const r5 = try exchange(io, &listener, &dummy_pump, &app, "secret-op", "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n", &buf);
    try std.testing.expect(std.mem.startsWith(u8, r5, "HTTP/1.1 404 Not Found\r\n"));

    // 5. Draining flips GET /admin/health to 503 Service Unavailable.
    state.global_draining.store(true, .release);
    const r6 = try exchange(io, &listener, &dummy_pump, &app, null, "GET /admin/health HTTP/1.1\r\nHost: localhost\r\n\r\n", &buf);
    try std.testing.expect(std.mem.startsWith(u8, r6, "HTTP/1.1 503 Service Unavailable\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, r6, "\"status\":\"draining\"") != null);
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
        const deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
        writeAllNonBlocking(io, cfd, req, deadline_ns);

        var app = admin_handlers.AppServer{};
        var dummy_pump: state.ServerPump = undefined;
        listener.tick(io, &dummy_pump, &app, null);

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
        try std.testing.expect(std.mem.indexOf(u8, resp, "\"status\":\"ok\"") != null);
    }

    // Verify socket file was unlinked on deinit.
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().statFile(io, sock_path, .{ .follow_symlinks = false }));
}
