//! Live check of `sluice-server --mtls-provisioned-dir` over loopback TCP and QUIC.
//!
//! The fixture acts as an operator: it issues a CA, a server chain and a client
//! identity, places only `ca.pem`, `server.crt` and `server.key` in the server
//! directory, and keeps the client certificate and key in a separate directory.
//! It also revokes verified clients through the admin API, including one that
//! holds an HTTP/2 connection open across the revocation, and checks that new
//! HTTP/3 connections from revoked clients are refused.
//! Usage: provisioned-mtls-test <sluice-server> (run from the repository root).
const std = @import("std");
const build_options = @import("build_options");
const core_io = @import("core_io");
const pki = @import("pki");
const acme = @import("acme");
const client = @import("client");
const http_wire = @import("http_wire");

const c = http_wire.c_cores.c;
const h3 = http_wire.quic_h3;
const linux = std.os.linux;

const listening_marker = "listening on https://127.0.0.1:";
const reload_refused_marker = "reload refused";
const rotation_token = "rotation-fixture-token";

/// Client-held material, as paths relative to the test process.
const ClientMaterial = struct {
    io: std.Io,
    ca: []const u8,
    cert: ?[]const u8 = null,
    key: ?[]const u8 = null,

    fn configureQuic(ctx: ?*anyopaque, ssl_ctx: *anyopaque) anyerror!void {
        const self: *const ClientMaterial = @ptrCast(@alignCast(ctx.?));
        try pki.x509.loadPemFilesIntoSslCtx(self.io, ssl_ctx, self.ca, self.cert, self.key);
        c.SSL_CTX_set_verify(@ptrCast(@alignCast(ssl_ctx)), c.SSL_VERIFY_PEER, null);
    }

    /// The returned body borrows `response`.
    fn getTcp(self: *const ClientMaterial, port: u16, response: []u8) !client.ClientResponse {
        return self.requestTcp(port, .{ .path = "/healthz", .enforce_ssrf = false }, response);
    }

    fn requestTcp(self: *const ClientMaterial, port: u16, request: client.RequestOptions, response: []u8) !client.ClientResponse {
        var wire: [1024]u8 = undefined;
        return client.requestTls13(self.io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port }, .{
            .request = request,
            .server_name = "localhost",
            .cacert_pem_path = self.ca,
            .cert_pem_path = self.cert,
            .key_pem_path = self.key,
        }, &wire, response);
    }

    /// Queues a certificate rotation and returns the acknowledgment, which
    /// borrows `reply`.
    fn renew(self: *const ClientMaterial, port: u16, reply: *AdminReply) !IdentityStatus {
        return self.admin(port, .POST, "/admin/acme/renew", 202, reply);
    }

    /// Returns the identity the server reports as installed, borrowing `reply`.
    fn status(self: *const ClientMaterial, port: u16, reply: *AdminReply) !IdentityStatus {
        return self.admin(port, .GET, "/admin/acme/status", 200, reply);
    }

    fn admin(self: *const ClientMaterial, port: u16, method: http_wire.Method, path: []const u8, expected: u16, reply: *AdminReply) !IdentityStatus {
        const headers = [_]http_wire.Header{.{ .name = "Authorization", .value = "Bearer " ++ rotation_token }};
        const response = try self.requestTcp(port, .{ .method = method, .path = path, .headers = &headers, .enforce_ssrf = false }, &reply.http);
        if (response.status != expected) {
            std.debug.print("{s} returned {d}: {s}\n", .{ path, response.status, response.body });
            return error.UnexpectedAdminResponse;
        }
        var json_fba = std.heap.FixedBufferAllocator.init(&reply.json);
        const parsed = try std.json.parseFromSliceLeaky(IdentityStatus, json_fba.allocator(), response.body, .{});
        if (!std.mem.eql(u8, parsed.source, "provisioned") or parsed.queued != (expected == 202)) return error.UnexpectedAdminResponse;
        return parsed;
    }

    /// Sends an operator request over a new TCP connection. The returned body
    /// borrows `response`.
    fn operatorTcp(self: *const ClientMaterial, port: u16, method: http_wire.Method, path: []const u8, response: []u8) !client.ClientResponse {
        const headers = [_]http_wire.Header{.{ .name = "Authorization", .value = "Bearer " ++ rotation_token }};
        return self.requestTcp(port, .{ .method = method, .path = path, .headers = &headers, .enforce_ssrf = false }, response);
    }

    fn getQuic(self: *ClientMaterial, port: u16) !h3.H3Response {
        return self.requestQuic(port, "/healthz", null);
    }

    /// Sends one GET over a new QUIC connection.
    fn requestQuic(self: *ClientMaterial, port: u16, path: []const u8, authorization: ?[]const u8) !h3.H3Response {
        return self.requestQuicWithMethod(port, "GET", path, authorization);
    }

    /// Sends one request over a new QUIC connection.
    fn requestQuicWithMethod(self: *ClientMaterial, port: u16, method: []const u8, path: []const u8, authorization: ?[]const u8) !h3.H3Response {
        return h3.h3GetWithOptions(self.io, port, path, .{ .method = method, .configure_tls = configureQuic, .ctx = self, .authorization = authorization });
    }

    /// Returns the status of one GET over a new QUIC connection.
    fn quicStatus(self: *ClientMaterial, port: u16, path: []const u8, authorization: ?[]const u8) !u16 {
        const reply = try self.requestQuic(port, path, authorization);
        return std.fmt.parseInt(u16, reply.status[0..reply.status_len], 10);
    }
};

/// A blocking TLS connection to the loopback server that verifies it as
/// `localhost` and presents the client's certificate, if any.
const VerifiedTls = struct {
    io: std.Io,
    stream: core_io.os_driver.TcpStream,
    ssl_ctx: *c.SSL_CTX,
    ssl: *c.SSL,

    /// Fails unless the server selects `protocol` through ALPN.
    fn connect(material: *const ClientMaterial, port: u16, comptime protocol: []const u8) !VerifiedTls {
        const ssl_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxInitFailed;
        errdefer c.SSL_CTX_free(ssl_ctx);
        try pki.x509.loadPemFilesIntoSslCtx(material.io, ssl_ctx, material.ca, material.cert, material.key);
        c.SSL_CTX_set_verify(ssl_ctx, c.SSL_VERIFY_PEER, null);
        var stream = try core_io.os_driver.TcpStream.connect(material.io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port });
        errdefer stream.close(material.io);
        stream.setTimeouts(5_000, 5_000);
        const ssl = c.SSL_new(ssl_ctx) orelse return error.SslInitFailed;
        errdefer c.SSL_free(ssl);
        const alpn = [_]u8{protocol.len} ++ protocol;
        if (c.SSL_set_alpn_protos(ssl, alpn.ptr, alpn.len) != 0) return error.AlpnConfigFailed;
        if (c.SSL_set1_host(ssl, "localhost") != 1) return error.SslSetHostFailed;
        if (c.SSL_set_tlsext_host_name(ssl, "localhost") != 1) return error.SslSetHostFailed;
        if (c.SSL_set_fd(ssl, @intCast(stream.handle())) != 1) return error.SslSetFdFailed;
        if (c.SSL_connect(ssl) != 1) return error.TlsHandshakeFailed;
        var selected: [*c]const u8 = null;
        var selected_len: c_uint = 0;
        c.SSL_get0_alpn_selected(ssl, &selected, &selected_len);
        if (selected_len != protocol.len or !std.mem.eql(u8, selected[0..protocol.len], protocol)) return error.AlpnNotNegotiated;
        return .{ .io = material.io, .stream = stream, .ssl_ctx = ssl_ctx, .ssl = ssl };
    }

    fn close(self: VerifiedTls) void {
        _ = c.SSL_shutdown(self.ssl);
        c.SSL_free(self.ssl);
        c.SSL_CTX_free(self.ssl_ctx);
        var stream = self.stream;
        stream.close(self.io);
    }
};

/// One verified HTTP/2 connection that carries requests one at a time, so a
/// test can act between them while the connection stays open.
const H2Connection = struct {
    io: std.Io,
    stream: core_io.os_driver.TcpStream,
    ssl_ctx: *c.SSL_CTX,
    ssl: *c.SSL,
    session: *c.nghttp2_session,
    /// Response state of the request in flight; the session reports into it.
    pending: Pending,

    const Pending = struct {
        stream_id: i32 = 0,
        status: u16 = 0,
        end_stream: bool = false,
        closed: bool = false,
    };

    /// Connects and negotiates h2 in place; `self` must not move until `close`.
    fn open(self: *H2Connection, material: *const ClientMaterial, port: u16) !void {
        const tls = try VerifiedTls.connect(material, port, "h2");
        errdefer tls.close();

        var callbacks: ?*c.nghttp2_session_callbacks = null;
        if (c.nghttp2_session_callbacks_new(&callbacks) != 0) return error.H2InitFailed;
        // The session keeps its own copy of the callbacks.
        defer c.nghttp2_session_callbacks_del(callbacks);
        c.nghttp2_session_callbacks_set_on_header_callback(callbacks, onHeader);
        c.nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, onFrameRecv);
        c.nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, onStreamClose);
        self.pending = .{};
        var session: ?*c.nghttp2_session = null;
        if (c.nghttp2_session_client_new(&session, callbacks, &self.pending) != 0) return error.H2InitFailed;
        errdefer c.nghttp2_session_del(session);
        if (c.nghttp2_submit_settings(session, c.NGHTTP2_FLAG_NONE, null, 0) != 0) return error.H2InitFailed;
        self.io = tls.io;
        self.stream = tls.stream;
        self.ssl_ctx = tls.ssl_ctx;
        self.ssl = tls.ssl;
        self.session = session.?;
    }

    fn close(self: *H2Connection) void {
        c.nghttp2_session_del(self.session);
        (VerifiedTls{ .io = self.io, .stream = self.stream, .ssl_ctx = self.ssl_ctx, .ssl = self.ssl }).close();
    }

    /// Sends a GET on a new stream and returns the response status once the
    /// stream closes. Any connection failure is an error.
    fn get(self: *H2Connection, path: []const u8) !u16 {
        var headers = [_]c.nghttp2_nv{
            headerField(":method", "GET"),
            headerField(":scheme", "https"),
            headerField(":authority", "localhost"),
            headerField(":path", path),
        };
        const stream_id = c.nghttp2_submit_request2(self.session, null, &headers, headers.len, null, null);
        if (stream_id < 0) return error.H2SubmitFailed;
        self.pending = .{ .stream_id = stream_id };
        var rx: [16384]u8 = undefined;
        while (!self.pending.closed) {
            while (true) {
                var out: [*c]const u8 = null;
                const n = c.nghttp2_session_mem_send2(self.session, &out);
                if (n < 0) return error.H2SendFailed;
                if (n == 0) break;
                if (c.SSL_write(self.ssl, out, @intCast(n)) != n) return error.TlsWriteFailed;
            }
            const got = c.SSL_read(self.ssl, &rx, rx.len);
            if (got <= 0) return error.TlsReadFailed;
            if (c.nghttp2_session_mem_recv2(self.session, &rx, @intCast(got)) != got) return error.H2ReceiveFailed;
        }
        if (!self.pending.end_stream) return error.IncompleteH2Response;
        return self.pending.status;
    }

    fn headerField(comptime name: []const u8, value: []const u8) c.nghttp2_nv {
        return .{
            .name = @constCast(name.ptr),
            .value = @constCast(value.ptr),
            .namelen = name.len,
            .valuelen = value.len,
            .flags = c.NGHTTP2_NV_FLAG_NONE,
        };
    }

    fn onHeader(
        _: ?*c.nghttp2_session,
        frame: [*c]const c.nghttp2_frame,
        name: [*c]const u8,
        name_len: usize,
        value: [*c]const u8,
        value_len: usize,
        _: u8,
        user_data: ?*anyopaque,
    ) callconv(.c) c_int {
        const pending: *Pending = @ptrCast(@alignCast(user_data.?));
        if (frame.*.hd.stream_id != pending.stream_id) return 0;
        if (!std.mem.eql(u8, name[0..name_len], ":status")) return 0;
        pending.status = std.fmt.parseInt(u16, value[0..value_len], 10) catch return c.NGHTTP2_ERR_CALLBACK_FAILURE;
        return 0;
    }

    fn onFrameRecv(_: ?*c.nghttp2_session, frame: [*c]const c.nghttp2_frame, user_data: ?*anyopaque) callconv(.c) c_int {
        const pending: *Pending = @ptrCast(@alignCast(user_data.?));
        const hd = frame.*.hd;
        if (hd.stream_id == pending.stream_id and (hd.type == c.NGHTTP2_HEADERS or hd.type == c.NGHTTP2_DATA) and
            (hd.flags & c.NGHTTP2_FLAG_END_STREAM) != 0) pending.end_stream = true;
        return 0;
    }

    fn onStreamClose(_: ?*c.nghttp2_session, stream_id: i32, error_code: u32, user_data: ?*anyopaque) callconv(.c) c_int {
        const pending: *Pending = @ptrCast(@alignCast(user_data.?));
        if (stream_id != pending.stream_id) return 0;
        if (error_code != c.NGHTTP2_NO_ERROR) return c.NGHTTP2_ERR_CALLBACK_FAILURE;
        pending.closed = true;
        return 0;
    }
};

fn expectStatus(actual: u16, expected: u16, what: []const u8) !void {
    if (actual == expected) return;
    std.debug.print("{s}: expected status {d}, got {d}\n", .{ what, expected, actual });
    return error.UnexpectedStatus;
}

/// Writes a client directory holding `leaf` chained through `issuer` and
/// returns material whose paths are formatted into `paths`.
fn writeClient(
    io: std.Io,
    scratch: std.Io.Dir,
    scratch_path: []const u8,
    name: []const u8,
    ca: *const Pem,
    leaf: *const pki.x509.KeyCertPair,
    issuer: *const pki.x509.KeyCertPair,
    paths: *[3][512]u8,
) !ClientMaterial {
    var chain: Pem = .{};
    try chain.append(pki.x509.exportCertPem, leaf.cert);
    try chain.append(pki.x509.exportCertPem, issuer.cert);
    var key: Pem = .{};
    defer std.crypto.secureZero(u8, &key.buf);
    try key.append(pki.x509.exportKeyPem, leaf.pkey);
    try writeMaterial(io, scratch, name, ca, "client.crt", &chain, "client.key", &key);
    return .{
        .io = io,
        .ca = try std.fmt.bufPrint(&paths[0], "{s}/{s}/ca.pem", .{ scratch_path, name }),
        .cert = try std.fmt.bufPrint(&paths[1], "{s}/{s}/client.crt", .{ scratch_path, name }),
        .key = try std.fmt.bufPrint(&paths[2], "{s}/{s}/client.key", .{ scratch_path, name }),
    };
}

/// Buffers for one admin reply; parsed strings borrow them.
const AdminReply = struct {
    http: [4096]u8 = undefined,
    json: [1024]u8 = undefined,
};

/// Provisioned identity state from `/admin/acme/status` or a queued renewal.
const IdentityStatus = struct {
    queued: bool = false,
    source: []const u8,
    rotations_requested: u64,
    rotations_completed: u64,
    generation: u64,
    active_cert: []const u8,
    client_ca: []const u8,

    fn expect(self: IdentityStatus, generation: u64, active_cert: []const u8, client_ca: []const u8) !void {
        if (self.generation == generation and std.mem.eql(u8, self.active_cert, active_cert) and std.mem.eql(u8, self.client_ca, client_ca)) return;
        std.debug.print("expected generation {d}, {s}, client CA {s}; got {d}, {s}, {s}\n", .{ generation, active_cert, client_ca, self.generation, self.active_cert, self.client_ca });
        return error.UnexpectedIdentity;
    }
};

/// Formats the identifier the server reports for an installed leaf.
fn certId(cert: *anyopaque, buf: *[71]u8) ![]const u8 {
    return std.fmt.bufPrint(buf, "sha256:{x}", .{&try pki.x509.computeCertSha256(cert)});
}

/// A refused client must be turned away by the server's TLS checks. Any other
/// failure, such as unreadable client material or no server listening, is a
/// fixture error and is returned.
fn expectClientRefused(result: anytype, accepted: anyerror) !void {
    _ = result catch |err| switch (@as(anyerror, err)) {
        error.TlsHandshakeFailed, error.TlsReadFailed, error.TlsWriteFailed, error.QuicReadFailed, error.QuicWriteFailed => return,
        else => {
            std.debug.print("expected a TLS refusal, got {t}\n", .{err});
            return err;
        },
    };
    return accepted;
}

fn expectHealthyQuic(response: *const h3.H3Response) !void {
    if (!std.mem.eql(u8, response.status[0..response.status_len], "200") or
        !std.mem.eql(u8, response.body[0..response.body_len], "ok")) return error.UnexpectedQuicResponse;
}

/// `material` completes a request over both TCP and QUIC.
fn expectServed(material: *ClientMaterial, port: u16, response: []u8) !void {
    const tcp = try material.getTcp(port, response);
    if (tcp.status != 200 or !std.mem.eql(u8, tcp.body, "ok")) return error.UnexpectedTcpResponse;
    const quic = try material.getQuic(port);
    try expectHealthyQuic(&quic);
}

/// A HEAD over a new HTTP/1.1 TLS connection gets a 403 and nothing after
/// its header block. The server closes the connection after a HEAD response,
/// so every plaintext byte up to its close_notify is read, whichever TLS
/// records carry it, and must belong to the header block. The shared client
/// is not used here because it stops reading at the end of a HEAD's headers.
fn expectBodylessDenial(material: *const ClientMaterial, port: u16, what: []const u8) !void {
    const tls = try VerifiedTls.connect(material, port, "http/1.1");
    defer tls.close();
    const request = "HEAD /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    if (c.SSL_write(tls.ssl, request, request.len) != request.len) return error.TlsWriteFailed;
    // TLS may need several records, all within the same read deadline.
    if (!core_io.poller.setNonBlocking(tls.stream.handle())) return error.TlsReadFailed;
    const deadline = std.Io.Clock.awake.now(tls.io).nanoseconds + 10 * std.time.ns_per_s;
    var received: [http_wire.header_bytes_max + 1]u8 = undefined;
    var len: usize = 0;
    while (true) {
        if (std.Io.Clock.awake.now(tls.io).nanoseconds >= deadline) return error.ReadTimeout;
        if (len == received.len) return error.UnexpectedTcpHeadBody;
        const space = received[len..];
        const got = c.SSL_read(tls.ssl, space.ptr, @intCast(space.len));
        if (got > 0) {
            len += @intCast(got);
            continue;
        }
        const ssl_err = c.SSL_get_error(tls.ssl, got);
        const remaining = deadline - std.Io.Clock.awake.now(tls.io).nanoseconds;
        if (remaining <= 0) return error.ReadTimeout;
        if (ssl_err == c.SSL_ERROR_ZERO_RETURN) break;
        if (ssl_err != c.SSL_ERROR_WANT_READ and ssl_err != c.SSL_ERROR_WANT_WRITE) return error.TlsReadFailed;
        var poller = core_io.Poller(1){};
        if (!poller.add(tls.stream.handle(), 0, ssl_err == c.SSL_ERROR_WANT_READ, ssl_err == c.SSL_ERROR_WANT_WRITE)) return error.SocketPollFailed;
        _ = poller.wait(@intCast(@divTrunc(remaining + std.time.ns_per_ms - 1, std.time.ns_per_ms)));
    }
    const head = http_wire.parseHttp1ResponseHead(received[0..len]) catch return error.UnexpectedTcpHeadResponse;
    try expectStatus(head.status, 403, what);
    if (head.body_offset != len) {
        std.debug.print("{s}: {d} bytes after the HEAD response headers\n", .{ what, len - head.body_offset });
        return error.UnexpectedTcpHeadBody;
    }
}

/// The server's TLS checks turn `material` away over both TCP and QUIC.
fn expectRefusedEverywhere(material: *ClientMaterial, port: u16, response: []u8, accepted: anyerror) !void {
    try expectClientRefused(material.getTcp(port, response), accepted);
    try expectClientRefused(material.getQuic(port), accepted);
}

const Fixture = struct {
    io: std.Io,
    dir: std.Io.Dir,
    server: []const u8,

    fn spawn(self: *Fixture, log_name: []const u8, extra: []const []const u8) !std.process.Child {
        var argv_buf: [16][]const u8 = undefined;
        argv_buf[0] = self.server;
        @memcpy(argv_buf[1..][0..extra.len], extra);
        var log = try self.dir.createFile(self.io, log_name, .{});
        defer log.close(self.io);
        return std.process.spawn(self.io, .{
            .argv = argv_buf[0 .. extra.len + 1],
            .cwd = .{ .dir = self.dir },
            .stdin = .ignore,
            .stdout = .ignore,
            .stderr = .{ .file = log },
        });
    }

    fn readLog(self: *Fixture, log_name: []const u8, buf: []u8) []const u8 {
        return self.dir.readFile(self.io, log_name, buf) catch "";
    }

    /// Starts a server and returns the TCP and UDP port it reports.
    fn start(self: *Fixture, log_name: []const u8, extra: []const []const u8) !Server {
        var child = try self.spawn(log_name, extra);
        errdefer _ = stop(self.io, &child) catch {};
        var buf: [4096]u8 = undefined;
        for (0..200) |_| {
            const log = self.readLog(log_name, &buf);
            if (std.mem.indexOf(u8, log, listening_marker)) |at| {
                const rest = log[at + listening_marker.len ..];
                if (std.mem.indexOfScalar(u8, rest, ' ')) |end|
                    return .{ .child = child, .port = try std.fmt.parseInt(u16, rest[0..end], 10) };
            }
            try self.io.sleep(.fromMilliseconds(50), .awake);
        }
        std.debug.print("{s} did not report a listener:\n{s}\n", .{ log_name, self.readLog(log_name, &buf) });
        return error.ServerNotReady;
    }

    /// Runs a start that must exit with an error before listening.
    fn expectRefused(self: *Fixture, log_name: []const u8, extra: []const []const u8, expected: []const u8) !void {
        var child = try self.spawn(log_name, extra);
        const term = try waitBounded(self.io, &child);
        var buf: [4096]u8 = undefined;
        const log = self.readLog(log_name, &buf);
        const exited_with_error = switch (term) {
            .exited => |code| code != 0,
            else => false,
        };
        if (!exited_with_error or std.mem.indexOf(u8, log, expected) == null or std.mem.indexOf(u8, log, listening_marker) != null) {
            std.debug.print("{s}: expected a refused start mentioning {s}, got {f}:\n{s}\n", .{ log_name, expected, term, log });
            return error.UnexpectedStartup;
        }
    }
};

const Server = struct { child: std.process.Child, port: u16 };

fn forceKillAfter(io: std.Io, pidfd: std.posix.fd_t) void {
    io.sleep(.fromSeconds(15), .awake) catch return;
    _ = linux.pidfd_send_signal(pidfd, .KILL, null, 0);
}

/// Waits for `child`, killing it through a pidfd if it outlives the bound.
fn waitBounded(io: std.Io, child: *std.process.Child) !std.process.Child.Term {
    const rc = linux.pidfd_open(child.id.?, 0);
    if (linux.errno(rc) != .SUCCESS) {
        child.kill(io);
        return error.PidfdOpenFailed;
    }
    const pidfd: std.posix.fd_t = @intCast(rc);
    defer _ = linux.close(pidfd);
    var watchdog = try io.concurrent(forceKillAfter, .{ io, pidfd });
    defer watchdog.cancel(io);
    return child.wait(io);
}

fn stop(io: std.Io, child: *std.process.Child) !std.process.Child.Term {
    std.posix.kill(child.id.?, .TERM) catch {};
    return waitBounded(io, child);
}

/// Digest of every entry name, kind, mode and file content directly inside `sub_path`.
fn snapshot(io: std.Io, parent: std.Io.Dir, sub_path: []const u8) ![32]u8 {
    var dir = try parent.openDir(io, sub_path, .{ .iterate = true });
    defer dir.close(io);
    var names: [16][64]u8 = undefined;
    var slices: [16][]const u8 = undefined;
    var count: usize = 0;
    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        if (count == names.len or entry.name.len > names[0].len) return error.SnapshotTooLarge;
        @memcpy(names[count][0..entry.name.len], entry.name);
        slices[count] = names[count][0..entry.name.len];
        count += 1;
    }
    std.mem.sort([]const u8, slices[0..count], {}, struct {
        fn lessThan(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.lessThan(u8, a, b);
        }
    }.lessThan);
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update(std.mem.asBytes(&(try parent.statFile(io, sub_path, .{ .follow_symlinks = false })).permissions.toMode()));
    for (slices[0..count]) |name| {
        const st = try dir.statFile(io, name, .{ .follow_symlinks = false });
        hash.update(name);
        hash.update(@tagName(st.kind));
        hash.update(std.mem.asBytes(&st.permissions.toMode()));
        if (st.kind == .file) {
            var buf: [acme.storage.pem_bytes_max]u8 = undefined;
            hash.update(try dir.readFile(io, name, &buf));
        }
    }
    return hash.finalResult();
}

fn exists(io: std.Io, dir: std.Io.Dir, sub_path: []const u8) bool {
    dir.access(io, sub_path, .{}) catch return false;
    return true;
}

const Pem = struct {
    buf: [16384]u8 = undefined,
    len: usize = 0,

    fn append(self: *Pem, comptime export_fn: anytype, value: anytype) !void {
        self.len += (try export_fn(value, self.buf[self.len..])).len;
    }

    fn slice(self: *const Pem) []const u8 {
        return self.buf[0..self.len];
    }
};

/// Writes certificates owner-writable and world-readable, whatever the umask,
/// and keys owner-only.
fn writeMaterial(io: std.Io, parent: std.Io.Dir, sub_path: []const u8, ca: ?*const Pem, cert_name: []const u8, cert: ?*const Pem, key_name: []const u8, key: ?*const Pem) !void {
    var dir = try parent.createDirPathOpen(io, sub_path, .{});
    defer dir.close(io);
    if (ca) |pem| {
        try acme.storage.writeFileAtomic(io, dir, "ca.pem", pem.slice());
        try setMode(io, dir, "ca.pem", 0o644);
    }
    if (cert) |pem| {
        try acme.storage.writeFileAtomic(io, dir, cert_name, pem.slice());
        try setMode(io, dir, cert_name, 0o644);
    }
    if (key) |pem| try acme.storage.writeKeyFileAtomic(io, dir, key_name, pem.slice());
}

/// Publishes a complete staged directory by replacing the `link` symbolic link
/// in one rename, as an operator rotating a generation directory would.
fn publishGeneration(io: std.Io, parent: std.Io.Dir, generation: []const u8, link: []const u8) !void {
    parent.deleteFile(io, "publish.tmp") catch |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    };
    try parent.symLink(io, generation, "publish.tmp", .{ .is_directory = true });
    try parent.rename("publish.tmp", parent, link, io);
}

/// Exports `pkey` as PKCS#8 encrypted with an empty password, which a reader
/// that supplied an empty password would decrypt.
fn exportEmptyPasswordKeyPem(pkey: *pki.x509.c.EVP_PKEY, out: []u8) ![]const u8 {
    const x = pki.x509.c;
    const bio = x.BIO_new(x.BIO_s_mem()) orelse return error.BioInitFailed;
    defer _ = x.BIO_free(bio);
    if (x.PEM_write_bio_PKCS8PrivateKey(bio, pkey, x.EVP_aes_256_cbc(), "", 0, null, null) != 1) return error.PemEncodeFailed;
    const n = x.BIO_read(bio, out.ptr, @intCast(out.len));
    if (n <= 0) return error.BufferTooSmall;
    return out[0..@intCast(n)];
}

fn setMode(io: std.Io, parent: std.Io.Dir, sub_path: []const u8, mode: std.posix.mode_t) !void {
    var file = try parent.openFile(io, sub_path, .{});
    defer file.close(io);
    try file.setPermissions(io, .fromMode(mode));
}

fn setDirMode(io: std.Io, parent: std.Io.Dir, sub_path: []const u8, mode: std.posix.mode_t) !void {
    // A path-only handle cannot change permissions.
    var dir = try parent.openDir(io, sub_path, .{ .iterate = true });
    defer dir.close(io);
    try dir.setPermissions(io, .fromMode(mode));
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    if (!build_options.enable_c_cores) {
        std.debug.print("provisioned-mtls-test requires -Dprofile=full\n", .{});
        return error.CryptoDisabled;
    }
    var arg_buf: [4096]u8 = undefined;
    var arg_fba = std.heap.FixedBufferAllocator.init(&arg_buf);
    var args = try init.minimal.args.iterateAllocator(arg_fba.allocator());
    _ = args.next();
    const server_rel = args.next() orelse return error.MissingServerBinary;
    const server = try std.Io.Dir.cwd().realPathFileAlloc(io, server_rel, init.gpa);
    defer init.gpa.free(server);

    var random: [8]u8 = undefined;
    io.random(&random);
    var path_buf: [64]u8 = undefined;
    const scratch_path = try std.fmt.bufPrint(&path_buf, ".zig-cache/tmp/provisioned-mtls-{x}", .{random});
    var scratch = try std.Io.Dir.cwd().createDirPathOpen(io, scratch_path, .{ .open_options = .{ .iterate = true } });
    defer {
        setDirMode(io, scratch, "operator", 0o700) catch {};
        scratch.close(io);
        std.Io.Dir.cwd().deleteTree(io, scratch_path) catch {};
    }
    var fx: Fixture = .{ .io = io, .dir = scratch, .server = server };

    // Operator PKI: the server trusts the root for client certificates, and both
    // leaves chain through one intermediate. A second root signs an outsider.
    var root = try pki.x509.generateCa("Operator Root CA", null, 1, 86400);
    defer root.deinit();
    var inter = try pki.x509.generateCa("Operator Intermediate CA", &root, 2, 43200);
    defer inter.deinit();
    var server_leaf = try pki.x509.issueLeaf(&inter, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 100, 3600);
    defer server_leaf.deinit();
    var client_leaf = try pki.x509.issueLeaf(&inter, "operator-client", "URI:spiffe://operator/client", .client_auth, 200, 3600);
    defer client_leaf.deinit();
    var other_root = try pki.x509.generateCa("Outside Root CA", null, 1, 86400);
    defer other_root.deinit();
    var outsider = try pki.x509.issueLeaf(&other_root, "outsider", "URI:spiffe://outside/client", .client_auth, 300, 3600);
    defer outsider.deinit();

    var ca_pem: Pem = .{};
    try ca_pem.append(pki.x509.exportCertPem, root.cert);
    var server_chain: Pem = .{};
    try server_chain.append(pki.x509.exportCertPem, server_leaf.cert);
    try server_chain.append(pki.x509.exportCertPem, inter.cert);
    var server_key: Pem = .{};
    defer std.crypto.secureZero(u8, &server_key.buf);
    try server_key.append(pki.x509.exportKeyPem, server_leaf.pkey);
    var client_chain: Pem = .{};
    try client_chain.append(pki.x509.exportCertPem, client_leaf.cert);
    try client_chain.append(pki.x509.exportCertPem, inter.cert);
    var client_key: Pem = .{};
    defer std.crypto.secureZero(u8, &client_key.buf);
    try client_key.append(pki.x509.exportKeyPem, client_leaf.pkey);
    var outsider_cert: Pem = .{};
    try outsider_cert.append(pki.x509.exportCertPem, outsider.cert);
    var outsider_key: Pem = .{};
    defer std.crypto.secureZero(u8, &outsider_key.buf);
    try outsider_key.append(pki.x509.exportKeyPem, outsider.pkey);
    var garbage: Pem = .{};
    @memcpy(garbage.buf[0..12], "not a PEM CA");
    garbage.len = 12;
    // A valid first certificate followed by a block cut off partway, as from an interrupted copy.
    var issuer_pem: Pem = .{};
    try issuer_pem.append(pki.x509.exportCertPem, inter.cert);
    const cut_issuer = issuer_pem.slice()[0 .. issuer_pem.len / 2];
    var truncated_ca: Pem = .{};
    try truncated_ca.append(pki.x509.exportCertPem, root.cert);
    @memcpy(truncated_ca.buf[truncated_ca.len..][0..cut_issuer.len], cut_issuer);
    truncated_ca.len += cut_issuer.len;
    var truncated_chain: Pem = .{};
    try truncated_chain.append(pki.x509.exportCertPem, server_leaf.cert);
    @memcpy(truncated_chain.buf[truncated_chain.len..][0..cut_issuer.len], cut_issuer);
    truncated_chain.len += cut_issuer.len;
    // A copy cut inside the next opening delimiter, which a PEM reader skips as text.
    var cut_opener_ca: Pem = .{};
    try cut_opener_ca.append(pki.x509.exportCertPem, root.cert);
    cut_opener_ca.len += (try std.fmt.bufPrint(cut_opener_ca.buf[cut_opener_ca.len..], "-----BEGIN CERT", .{})).len;
    var cut_opener_chain: Pem = .{};
    try cut_opener_chain.append(pki.x509.exportCertPem, server_leaf.cert);
    cut_opener_chain.len += (try std.fmt.bufPrint(cut_opener_chain.buf[cut_opener_chain.len..], "\r\n-----BEG", .{})).len;

    // Refused key encodings: encrypted with an empty password, and a second block.
    var empty_password_key: Pem = .{};
    defer std.crypto.secureZero(u8, &empty_password_key.buf);
    try empty_password_key.append(exportEmptyPasswordKeyPem, server_leaf.pkey);
    var two_keys: Pem = .{};
    defer std.crypto.secureZero(u8, &two_keys.buf);
    try two_keys.append(pki.x509.exportKeyPem, server_leaf.pkey);
    try two_keys.append(pki.x509.exportKeyPem, outsider.pkey);
    // The leaf followed by a CA that did not issue it.
    var broken_chain: Pem = .{};
    try broken_chain.append(pki.x509.exportCertPem, server_leaf.cert);
    try broken_chain.append(pki.x509.exportCertPem, other_root.cert);

    try writeMaterial(io, scratch, "operator", &ca_pem, "server.crt", &server_chain, "server.key", &server_key);
    try writeMaterial(io, scratch, "client", &ca_pem, "client.crt", &client_chain, "client.key", &client_key);
    try writeMaterial(io, scratch, "outsider", &ca_pem, "client.crt", &outsider_cert, "client.key", &outsider_key);
    // The server needs no write access to its material.
    try setDirMode(io, scratch, "operator", 0o500);
    const operator_before = try snapshot(io, scratch, "operator");
    const client_before = try snapshot(io, scratch, "client");
    const scratch_before = try snapshot(io, std.Io.Dir.cwd(), scratch_path);

    var trusted_paths: [3][512]u8 = undefined;
    var trusted: ClientMaterial = .{
        .io = io,
        .ca = try std.fmt.bufPrint(&trusted_paths[0], "{s}/client/ca.pem", .{scratch_path}),
        .cert = try std.fmt.bufPrint(&trusted_paths[1], "{s}/client/client.crt", .{scratch_path}),
        .key = try std.fmt.bufPrint(&trusted_paths[2], "{s}/client/client.key", .{scratch_path}),
    };
    var anonymous: ClientMaterial = .{ .io = io, .ca = trusted.ca };
    var outsider_paths: [2][512]u8 = undefined;
    var untrusted: ClientMaterial = .{
        .io = io,
        .ca = trusted.ca,
        .cert = try std.fmt.bufPrint(&outsider_paths[0], "{s}/outsider/client.crt", .{scratch_path}),
        .key = try std.fmt.bufPrint(&outsider_paths[1], "{s}/outsider/client.key", .{scratch_path}),
    };

    const provisioned = [_][]const u8{ "--port", "0", "--h3-max", "8", "--mtls-provisioned-dir", "operator" };
    var response: [4096]u8 = undefined;
    for ([_][]const u8{ "first.log", "second.log" }, [_]*ClientMaterial{ &anonymous, &untrusted }) |log_name, refused_quic| {
        var srv = try fx.start(log_name, &provisioned);
        errdefer if (srv.child.id != null) {
            _ = stop(io, &srv.child) catch {};
        };

        const tcp = try trusted.getTcp(srv.port, &response);
        if (tcp.status != 200 or !std.mem.eql(u8, tcp.body, "ok")) return error.UnexpectedTcpResponse;
        const quic = try trusted.getQuic(srv.port);
        try expectHealthyQuic(&quic);
        try expectClientRefused(anonymous.getTcp(srv.port, &response), error.AnonymousTcpAccepted);
        try expectClientRefused(untrusted.getTcp(srv.port, &response), error.UntrustedTcpAccepted);
        try expectClientRefused(refused_quic.getQuic(srv.port), error.RefusedQuicAccepted);
        const next_quic = try trusted.getQuic(srv.port);
        try expectHealthyQuic(&next_quic);

        const term = try stop(io, &srv.child);
        if (!term.success()) return error.UnexpectedShutdown;
        if (!std.mem.eql(u8, &operator_before, &try snapshot(io, scratch, "operator"))) return error.OperatorMaterialChanged;
    }

    // Nothing was generated or rewritten, including any client private key.
    if (!std.mem.eql(u8, &client_before, &try snapshot(io, scratch, "client"))) return error.ClientMaterialChanged;
    try scratch.deleteFile(io, "first.log");
    try scratch.deleteFile(io, "second.log");
    if (!std.mem.eql(u8, &scratch_before, &try snapshot(io, std.Io.Dir.cwd(), scratch_path))) return error.UnexpectedFilesCreated;

    // Invalid, partial or conflicting configuration fails before listening and
    // leaves every supplied path as it was.
    try fx.expectRefused("missing-value.log", &.{"--mtls-provisioned-dir"}, "MissingMtlsProvisionedDir");
    try fx.expectRefused("option-value.log", &.{ "--mtls-provisioned-dir", "--port", "0" }, "MissingMtlsProvisionedDir");
    try fx.expectRefused("missing-fixture-dir.log", &.{ "--mtls-dir", "--mtls-provisioned-dir", "operator" }, "MissingMtlsDir");
    try fx.expectRefused("missing-cert-dir.log", &.{ "--cert-dir", "--mtls-provisioned-dir", "operator" }, "MissingCertDir");
    try fx.expectRefused("missing-acme.log", &.{ "--acme-server", "--mtls-provisioned-dir", "operator" }, "MissingAcmeServer");
    // No other option takes the identity source as its value.
    try fx.expectRefused("port-value.log", &.{ "--port", "--mtls-provisioned-dir", "operator" }, "--port requires a value");
    try fx.expectRefused("domain-value.log", &.{ "--port", "0", "--acme-domain", "--mtls-provisioned-dir", "operator" }, "--acme-domain requires a value");
    try fx.expectRefused("token-value.log", &.{ "--port", "0", "--admin-token-file", "--mtls-provisioned-dir", "operator" }, "--admin-token-file requires a value");
    try fx.expectRefused("inline-token.log", &.{ "--port", "0", "--admin-token", "fixture-secret", "--mtls-provisioned-dir", "operator" }, "InlineAdminTokenNotSupported");
    try fx.expectRefused("static-value.log", &.{ "--port", "0", "--static-dir", "--mtls-provisioned-dir", "operator" }, "--static-dir requires a value");
    if (exists(io, scratch, "--mtls-provisioned-dir")) return error.FixtureDirectoryCreated;
    if (!std.mem.eql(u8, &operator_before, &try snapshot(io, scratch, "operator"))) return error.OperatorMaterialChanged;
    try fx.expectRefused("missing-dir.log", &.{ "--port", "0", "--mtls-provisioned-dir", "absent" }, "absent: FileNotFound");
    if (exists(io, scratch, "absent")) return error.MissingDirectoryCreated;
    try fx.expectRefused("both-mtls.log", &.{ "--port", "0", "--mtls-dir", "generated", "--mtls-provisioned-dir", "operator" }, "ConflictingMtlsDirectories");
    if (exists(io, scratch, "generated")) return error.FixtureDirectoryCreated;
    try fx.expectRefused("cert-dir.log", &.{ "--port", "0", "--cert-dir", "certs", "--mtls-provisioned-dir", "operator" }, "ConflictingCertificateSources");
    if (exists(io, scratch, "certs")) return error.CertDirectoryCreated;
    try fx.expectRefused("acme.log", &.{ "--port", "0", "--acme-server", "127.0.0.1:9", "--mtls-provisioned-dir", "operator" }, "ConflictingCertificateSources");
    if (exists(io, scratch, ".sluice-acme")) return error.AcmeDirectoryCreated;

    const Case = struct { dir: []const u8, ca: ?*const Pem, cert: ?*const Pem, key: ?*const Pem, expected: []const u8 };
    const cases = [_]Case{
        .{ .dir = "only-ca", .ca = &ca_pem, .cert = null, .key = null, .expected = "only-ca/server.crt: FileNotFound" },
        .{ .dir = "no-key", .ca = &ca_pem, .cert = &server_chain, .key = null, .expected = "no-key/server.key: FileNotFound" },
        .{ .dir = "no-ca", .ca = null, .cert = &server_chain, .key = &server_key, .expected = "no-ca/ca.pem: FileNotFound" },
        .{ .dir = "invalid-ca", .ca = &garbage, .cert = &server_chain, .key = &server_key, .expected = "invalid-ca: CaLoadFailed" },
        .{ .dir = "invalid-chain", .ca = &ca_pem, .cert = &garbage, .key = &server_key, .expected = "invalid-chain: CertLoadFailed" },
        .{ .dir = "truncated-ca", .ca = &truncated_ca, .cert = &server_chain, .key = &server_key, .expected = "truncated-ca: CaBundleMalformed" },
        .{ .dir = "truncated-chain", .ca = &ca_pem, .cert = &truncated_chain, .key = &server_key, .expected = "truncated-chain: CertChainMalformed" },
        .{ .dir = "cut-opener-ca", .ca = &cut_opener_ca, .cert = &server_chain, .key = &server_key, .expected = "cut-opener-ca: CaBundleMalformed" },
        .{ .dir = "cut-opener-chain", .ca = &ca_pem, .cert = &cut_opener_chain, .key = &server_key, .expected = "cut-opener-chain: CertChainMalformed" },
        .{ .dir = "wrong-key", .ca = &ca_pem, .cert = &server_chain, .key = &outsider_key, .expected = "wrong-key: KeyCertMismatch" },
        .{ .dir = "open-key", .ca = &ca_pem, .cert = &server_chain, .key = &server_key, .expected = "open-key/server.key: UnsafePrivateKeyPermissions" },
        .{ .dir = "fifo-key", .ca = &ca_pem, .cert = &server_chain, .key = null, .expected = "fifo-key/server.key: InvalidKeyFile" },
        .{ .dir = "writable-ca", .ca = &ca_pem, .cert = &server_chain, .key = &server_key, .expected = "writable-ca/ca.pem: UnsafeCertificatePermissions" },
        .{ .dir = "writable-chain", .ca = &ca_pem, .cert = &server_chain, .key = &server_key, .expected = "writable-chain/server.crt: UnsafeCertificatePermissions" },
        .{ .dir = "encrypted-key", .ca = &ca_pem, .cert = &server_chain, .key = &empty_password_key, .expected = "encrypted-key: KeyEncrypted" },
        .{ .dir = "two-keys", .ca = &ca_pem, .cert = &server_chain, .key = &two_keys, .expected = "two-keys: KeyLoadFailed" },
        .{ .dir = "leaf-ca", .ca = &client_chain, .cert = &server_chain, .key = &server_key, .expected = "leaf-ca: CaNotCertificateAuthority" },
        .{ .dir = "broken-chain", .ca = &ca_pem, .cert = &broken_chain, .key = &server_key, .expected = "broken-chain: CertChainBroken" },
    };
    for (cases) |case| {
        try writeMaterial(io, scratch, case.dir, case.ca, "server.crt", case.cert, "server.key", case.key);
        if (std.mem.eql(u8, case.dir, "open-key")) try setMode(io, scratch, "open-key/server.key", 0o644);
        if (std.mem.eql(u8, case.dir, "writable-ca")) try setMode(io, scratch, "writable-ca/ca.pem", 0o664);
        if (std.mem.eql(u8, case.dir, "writable-chain")) try setMode(io, scratch, "writable-chain/server.crt", 0o646);
        if (std.mem.eql(u8, case.dir, "fifo-key")) {
            var dir = try scratch.openDir(io, case.dir, .{});
            defer dir.close(io);
            if (linux.errno(linux.mknodat(dir.handle, "server.key", linux.S.IFIFO | 0o600, 0)) != .SUCCESS) return error.MkfifoFailed;
        }
        const before = try snapshot(io, scratch, case.dir);
        var log_buf: [64]u8 = undefined;
        const log_name = try std.fmt.bufPrint(&log_buf, "{s}.log", .{case.dir});
        try fx.expectRefused(log_name, &.{ "--port", "0", "--mtls-provisioned-dir", case.dir }, case.expected);
        if (!std.mem.eql(u8, &before, &try snapshot(io, scratch, case.dir))) return error.RefusedMaterialChanged;
    }

    // Rotations reread the directory with the startup checks. A refused rotation
    // keeps the working certificate on both listeners; an accepted one replaces it.
    var rotated_leaf = try pki.x509.issueLeaf(&other_root, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 400, 3600);
    defer rotated_leaf.deinit();
    var rotated_cert: Pem = .{};
    try rotated_cert.append(pki.x509.exportCertPem, rotated_leaf.cert);
    var rotated_key: Pem = .{};
    defer std.crypto.secureZero(u8, &rotated_key.buf);
    try rotated_key.append(pki.x509.exportKeyPem, rotated_leaf.pkey);
    // Matches the rotated key, so only the cut opening delimiter refuses it.
    var cut_opener_rotated: Pem = .{};
    try cut_opener_rotated.append(pki.x509.exportCertPem, rotated_leaf.cert);
    cut_opener_rotated.len += (try std.fmt.bufPrint(cut_opener_rotated.buf[cut_opener_rotated.len..], "-----BEGIN CERTIFICATE", .{})).len;
    var other_ca_pem: Pem = .{};
    try other_ca_pem.append(pki.x509.exportCertPem, other_root.cert);
    try writeMaterial(io, scratch, "rotating", &ca_pem, "server.crt", &server_chain, "server.key", &server_key);
    try writeMaterial(io, scratch, "rotated-client", &other_ca_pem, "client.crt", &client_chain, "client.key", &client_key);
    var rotated_paths: [3][512]u8 = undefined;
    var rotated_trust: ClientMaterial = .{
        .io = io,
        .ca = try std.fmt.bufPrint(&rotated_paths[0], "{s}/rotated-client/ca.pem", .{scratch_path}),
        .cert = try std.fmt.bufPrint(&rotated_paths[1], "{s}/rotated-client/client.crt", .{scratch_path}),
        .key = try std.fmt.bufPrint(&rotated_paths[2], "{s}/rotated-client/client.key", .{scratch_path}),
    };

    try acme.storage.writeFileAtomic(io, scratch, "admin.token", rotation_token);
    try setMode(io, scratch, "admin.token", 0o600);
    var rotating = try fx.start("rotating.log", &.{ "--port", "0", "--h3-max", "8", "--admin-token-file", "admin.token", "--mtls-provisioned-dir", "rotating" });
    var rotating_running = true;
    defer if (rotating_running) {
        _ = stop(io, &rotating.child) catch {};
    };
    if ((try trusted.getTcp(rotating.port, &response)).status != 200) return error.UnexpectedTcpResponse;
    var admin_reply: AdminReply = .{};
    var id_buf: [71]u8 = undefined;
    const original_id = try certId(server_leaf.cert, &id_buf);
    // A single-anchor client CA bundle is reported as that certificate's SHA-256.
    var ca_id_buf: [71]u8 = undefined;
    const original_ca_id = try certId(root.cert, &ca_id_buf);
    const initial = try trusted.status(rotating.port, &admin_reply);
    if (initial.rotations_requested != 0 or initial.rotations_completed != 0) return error.UnexpectedInitialStatus;
    try initial.expect(initial.generation, original_id, original_ca_id);
    const initial_generation = initial.generation;

    const Rotation = struct { cert: *const Pem, key_mode: std.posix.mode_t, expected: []const u8 };
    const refused_rotations = [_]Rotation{
        .{ .cert = &rotated_cert, .key_mode = 0o644, .expected = "rotating/server.key: UnsafePrivateKeyPermissions" },
        .{ .cert = &truncated_chain, .key_mode = 0o600, .expected = "rotating: CertChainMalformed" },
        .{ .cert = &cut_opener_rotated, .key_mode = 0o600, .expected = "rotating: CertChainMalformed" },
    };
    var log_buf: [8192]u8 = undefined;
    for (refused_rotations, 1..) |rotation, refused_count| {
        try writeMaterial(io, scratch, "rotating", null, "server.crt", rotation.cert, "server.key", &rotated_key);
        try setMode(io, scratch, "rotating/server.key", rotation.key_mode);
        // The acknowledgment only queues the rotation and reports the installed identity.
        const queued = try trusted.renew(rotating.port, &admin_reply);
        if (queued.rotations_requested != refused_count or queued.generation != initial_generation or !std.mem.eql(u8, queued.active_cert, original_id))
            return error.UnexpectedRenewResponse;
        // The server reloads before it handshakes the next connection.
        const refused = try trusted.status(rotating.port, &admin_reply);
        if (refused.rotations_completed != refused_count or refused.generation != initial_generation or !std.mem.eql(u8, refused.active_cert, original_id))
            return error.RefusedRotationReported;
        // The original chain still verifies on both transports.
        const tcp = try trusted.getTcp(rotating.port, &response);
        if (tcp.status != 200 or !std.mem.eql(u8, tcp.body, "ok")) return error.RefusedRotationChangedTcp;
        const quic = try trusted.getQuic(rotating.port);
        if (!std.mem.eql(u8, quic.status[0..quic.status_len], "200")) return error.RefusedRotationChangedQuic;
        const log = fx.readLog("rotating.log", &log_buf);
        var expected_count: usize = 0;
        for (refused_rotations[0..refused_count]) |earlier| {
            if (std.mem.eql(u8, earlier.expected, rotation.expected)) expected_count += 1;
        }
        if (std.mem.count(u8, log, reload_refused_marker) != refused_count or std.mem.count(u8, log, rotation.expected) != expected_count) {
            std.debug.print("rotation {d} expected a refusal mentioning {s}:\n{s}\n", .{ refused_count, rotation.expected, log });
            return error.RotationNotRefused;
        }
    }

    try writeMaterial(io, scratch, "rotating", null, "server.crt", &rotated_cert, "server.key", &rotated_key);
    const queued = try trusted.renew(rotating.port, &admin_reply);
    if (queued.rotations_requested != refused_rotations.len + 1 or queued.generation != initial_generation) return error.UnexpectedRenewResponse;
    var rotated_id_buf: [71]u8 = undefined;
    const rotated_id = try certId(rotated_leaf.cert, &rotated_id_buf);
    const applied = try rotated_trust.status(rotating.port, &admin_reply);
    if (applied.rotations_completed != refused_rotations.len + 1) return error.AppliedRotationReported;
    try applied.expect(initial_generation + 1, rotated_id, original_ca_id);
    try expectClientRefused(trusted.getTcp(rotating.port, &response), error.RetiredCertificateServed);
    if (std.mem.count(u8, fx.readLog("rotating.log", &log_buf), reload_refused_marker) != refused_rotations.len) return error.RotationRefused;
    const rotated_tcp = try rotated_trust.getTcp(rotating.port, &response);
    if (rotated_tcp.status != 200 or !std.mem.eql(u8, rotated_tcp.body, "ok")) return error.UnexpectedTcpResponse;
    const rotated_quic = try rotated_trust.getQuic(rotating.port);
    if (!std.mem.eql(u8, rotated_quic.status[0..rotated_quic.status_len], "200")) return error.UnexpectedQuicResponse;
    // Client certificates are still required after the rotation.
    const rotated_anonymous: ClientMaterial = .{ .io = io, .ca = rotated_trust.ca };
    try expectClientRefused(rotated_anonymous.getTcp(rotating.port, &response), error.AnonymousTcpAccepted);
    // The rotation was applied exactly once.
    const settled = try rotated_trust.status(rotating.port, &admin_reply);
    if (settled.rotations_completed != refused_rotations.len + 1 or settled.generation != initial_generation + 1) return error.AppliedRotationReported;
    rotating_running = false;
    if (!(try stop(io, &rotating.child)).success()) return error.UnexpectedShutdown;

    // Client CA rotation. The operator publishes each complete set as a staged
    // generation directory and swaps the configured symbolic link to it in one
    // rename before requesting the reload.
    var new_client_root = try pki.x509.generateCa("Rotated Client Root CA", null, 7, 86400);
    defer new_client_root.deinit();
    var new_client_leaf = try pki.x509.issueLeaf(&new_client_root, "rotated-client", "URI:spiffe://operator/rotated-client", .client_auth, 500, 3600);
    defer new_client_leaf.deinit();
    var new_ca_pem: Pem = .{};
    try new_ca_pem.append(pki.x509.exportCertPem, new_client_root.cert);
    var new_client_cert: Pem = .{};
    try new_client_cert.append(pki.x509.exportCertPem, new_client_leaf.cert);
    var new_client_key: Pem = .{};
    defer std.crypto.secureZero(u8, &new_client_key.buf);
    try new_client_key.append(pki.x509.exportKeyPem, new_client_leaf.pkey);
    var cut_new_ca: Pem = .{};
    @memcpy(cut_new_ca.buf[0 .. new_ca_pem.len / 2], new_ca_pem.slice()[0 .. new_ca_pem.len / 2]);
    cut_new_ca.len = new_ca_pem.len / 2;
    // The server chain is unchanged, so every client still verifies it with the operator root.
    try writeMaterial(io, scratch, "new-ca-client", &ca_pem, "client.crt", &new_client_cert, "client.key", &new_client_key);
    var new_ca_paths: [3][512]u8 = undefined;
    var new_ca_client: ClientMaterial = .{
        .io = io,
        .ca = try std.fmt.bufPrint(&new_ca_paths[0], "{s}/new-ca-client/ca.pem", .{scratch_path}),
        .cert = try std.fmt.bufPrint(&new_ca_paths[1], "{s}/new-ca-client/client.crt", .{scratch_path}),
        .key = try std.fmt.bufPrint(&new_ca_paths[2], "{s}/new-ca-client/client.key", .{scratch_path}),
    };

    try writeMaterial(io, scratch, "ca-gen-1", &ca_pem, "server.crt", &server_chain, "server.key", &server_key);
    try publishGeneration(io, scratch, "ca-gen-1", "ca-live");
    var ca_server = try fx.start("ca-rotation.log", &.{ "--port", "0", "--h3-max", "64", "--admin-token-file", "admin.token", "--mtls-provisioned-dir", "ca-live" });
    var ca_server_running = true;
    defer if (ca_server_running) {
        _ = stop(io, &ca_server.child) catch {};
    };
    const port = ca_server.port;
    const before_ca = try trusted.status(port, &admin_reply);
    try before_ca.expect(before_ca.generation, original_id, original_ca_id);
    try expectServed(&trusted, port, &response);
    try expectRefusedEverywhere(&new_ca_client, port, &response, error.NewCaClientAcceptedEarly);

    try writeMaterial(io, scratch, "ca-gen-2", &new_ca_pem, "server.crt", &server_chain, "server.key", &server_key);
    try publishGeneration(io, scratch, "ca-gen-2", "ca-live");
    const ca_queued = try trusted.renew(port, &admin_reply);
    try ca_queued.expect(before_ca.generation, original_id, original_ca_id);
    var new_ca_id_buf: [71]u8 = undefined;
    const new_ca_id = try certId(new_client_root.cert, &new_ca_id_buf);
    // Only a client issued by the new CA can still reach the admin API.
    const after_ca = try new_ca_client.status(port, &admin_reply);
    if (after_ca.rotations_completed != 1) return error.AppliedRotationReported;
    try after_ca.expect(before_ca.generation + 1, original_id, new_ca_id);
    try expectServed(&new_ca_client, port, &response);
    try expectRefusedEverywhere(&trusted, port, &response, error.RetiredCaClientAccepted);
    try expectRefusedEverywhere(&anonymous, port, &response, error.AnonymousClientAccepted);
    try expectRefusedEverywhere(&untrusted, port, &response, error.UntrustedClientAccepted);

    // Refused sets keep the applied CA, certificate and generation on both transports.
    const CaRotation = struct { gen: []const u8, ca: *const Pem, key: *const Pem, ca_mode: std.posix.mode_t, expected: []const u8 };
    const refused_ca_rotations = [_]CaRotation{
        .{ .gen = "ca-gen-3", .ca = &cut_new_ca, .key = &server_key, .ca_mode = 0o644, .expected = "ca-live: CaLoadFailed" },
        .{ .gen = "ca-gen-4", .ca = &ca_pem, .key = &outsider_key, .ca_mode = 0o644, .expected = "ca-live: KeyCertMismatch" },
        .{ .gen = "ca-gen-5", .ca = &ca_pem, .key = &empty_password_key, .ca_mode = 0o644, .expected = "ca-live: KeyEncrypted" },
        .{ .gen = "ca-gen-6", .ca = &ca_pem, .key = &server_key, .ca_mode = 0o664, .expected = "ca-live/ca.pem: UnsafeCertificatePermissions" },
    };
    for (refused_ca_rotations, 1..) |rotation, refused_count| {
        try writeMaterial(io, scratch, rotation.gen, rotation.ca, "server.crt", &server_chain, "server.key", rotation.key);
        var mode_path: [64]u8 = undefined;
        try setMode(io, scratch, try std.fmt.bufPrint(&mode_path, "{s}/ca.pem", .{rotation.gen}), rotation.ca_mode);
        try publishGeneration(io, scratch, rotation.gen, "ca-live");
        _ = try new_ca_client.renew(port, &admin_reply);
        const kept = try new_ca_client.status(port, &admin_reply);
        if (kept.rotations_completed != refused_count + 1) return error.RefusedRotationReported;
        try kept.expect(before_ca.generation + 1, original_id, new_ca_id);
        const log = fx.readLog("ca-rotation.log", &log_buf);
        if (std.mem.count(u8, log, reload_refused_marker) != refused_count or std.mem.indexOf(u8, log, rotation.expected) == null) {
            std.debug.print("CA rotation {d} expected a refusal mentioning {s}:\n{s}\n", .{ refused_count, rotation.expected, log });
            return error.RotationNotRefused;
        }
        try expectServed(&new_ca_client, port, &response);
        try expectRefusedEverywhere(&trusted, port, &response, error.RetiredCaClientAccepted);
    }
    try expectRefusedEverywhere(&anonymous, port, &response, error.AnonymousClientAccepted);

    // An issuing intermediate listed alone in ca.pem is the trust anchor:
    // clients it issued are served, and clients of a sibling intermediate under
    // the same root, whose root the server does not hold, are refused.
    var partner_root = try pki.x509.generateCa("Partner Root CA", null, 8, 86400);
    defer partner_root.deinit();
    var issuing = try pki.x509.generateCa("Partner Issuing CA", &partner_root, 9, 43200);
    defer issuing.deinit();
    var sibling = try pki.x509.generateCa("Partner Sibling CA", &partner_root, 10, 43200);
    defer sibling.deinit();
    var issued_leaf = try pki.x509.issueLeaf(&issuing, "issued-client", "URI:spiffe://partner/issued", .client_auth, 600, 3600);
    defer issued_leaf.deinit();
    var sibling_leaf = try pki.x509.issueLeaf(&sibling, "sibling-client", "URI:spiffe://partner/sibling", .client_auth, 601, 3600);
    defer sibling_leaf.deinit();
    var issuing_ca_pem: Pem = .{};
    try issuing_ca_pem.append(pki.x509.exportCertPem, issuing.cert);
    var issued_chain: Pem = .{};
    try issued_chain.append(pki.x509.exportCertPem, issued_leaf.cert);
    try issued_chain.append(pki.x509.exportCertPem, issuing.cert);
    var issued_key: Pem = .{};
    defer std.crypto.secureZero(u8, &issued_key.buf);
    try issued_key.append(pki.x509.exportKeyPem, issued_leaf.pkey);
    var sibling_chain: Pem = .{};
    try sibling_chain.append(pki.x509.exportCertPem, sibling_leaf.cert);
    try sibling_chain.append(pki.x509.exportCertPem, sibling.cert);
    var sibling_key: Pem = .{};
    defer std.crypto.secureZero(u8, &sibling_key.buf);
    try sibling_key.append(pki.x509.exportKeyPem, sibling_leaf.pkey);
    try writeMaterial(io, scratch, "issued-client", &ca_pem, "client.crt", &issued_chain, "client.key", &issued_key);
    try writeMaterial(io, scratch, "sibling-client", &ca_pem, "client.crt", &sibling_chain, "client.key", &sibling_key);
    var issued_paths: [3][512]u8 = undefined;
    var issued_client: ClientMaterial = .{
        .io = io,
        .ca = try std.fmt.bufPrint(&issued_paths[0], "{s}/issued-client/ca.pem", .{scratch_path}),
        .cert = try std.fmt.bufPrint(&issued_paths[1], "{s}/issued-client/client.crt", .{scratch_path}),
        .key = try std.fmt.bufPrint(&issued_paths[2], "{s}/issued-client/client.key", .{scratch_path}),
    };
    var sibling_paths: [3][512]u8 = undefined;
    var sibling_client: ClientMaterial = .{
        .io = io,
        .ca = try std.fmt.bufPrint(&sibling_paths[0], "{s}/sibling-client/ca.pem", .{scratch_path}),
        .cert = try std.fmt.bufPrint(&sibling_paths[1], "{s}/sibling-client/client.crt", .{scratch_path}),
        .key = try std.fmt.bufPrint(&sibling_paths[2], "{s}/sibling-client/client.key", .{scratch_path}),
    };
    try expectRefusedEverywhere(&issued_client, port, &response, error.IntermediateClientAcceptedEarly);

    try writeMaterial(io, scratch, "ca-gen-7", &issuing_ca_pem, "server.crt", &server_chain, "server.key", &server_key);
    try publishGeneration(io, scratch, "ca-gen-7", "ca-live");
    _ = try new_ca_client.renew(port, &admin_reply);
    var issuing_id_buf: [71]u8 = undefined;
    const issuing_id = try certId(issuing.cert, &issuing_id_buf);
    // The admin API stays reachable, now only to clients of the intermediate.
    const reloaded = try issued_client.status(port, &admin_reply);
    if (reloaded.rotations_completed != refused_ca_rotations.len + 2) return error.AppliedRotationReported;
    try reloaded.expect(before_ca.generation + 2, original_id, issuing_id);
    try expectServed(&issued_client, port, &response);
    try expectRefusedEverywhere(&sibling_client, port, &response, error.SiblingClientAccepted);
    try expectRefusedEverywhere(&new_ca_client, port, &response, error.RetiredCaClientAccepted);
    try expectRefusedEverywhere(&anonymous, port, &response, error.AnonymousClientAccepted);
    ca_server_running = false;
    if (!(try stop(io, &ca_server.child)).success()) return error.UnexpectedShutdown;

    // A start from the same set installs the intermediate anchor on both transports.
    var anchored = try fx.start("intermediate-start.log", &.{ "--port", "0", "--h3-max", "8", "--admin-token-file", "admin.token", "--mtls-provisioned-dir", "ca-live" });
    var anchored_running = true;
    defer if (anchored_running) {
        _ = stop(io, &anchored.child) catch {};
    };
    const started = try issued_client.status(anchored.port, &admin_reply);
    try started.expect(started.generation, original_id, issuing_id);
    try expectServed(&issued_client, anchored.port, &response);
    try expectRefusedEverywhere(&sibling_client, anchored.port, &response, error.SiblingClientAccepted);
    try expectRefusedEverywhere(&untrusted, anchored.port, &response, error.UntrustedClientAccepted);
    try expectRefusedEverywhere(&anonymous, anchored.port, &response, error.AnonymousClientAccepted);
    anchored_running = false;
    if (!(try stop(io, &anchored.child)).success()) return error.UnexpectedShutdown;

    // Revocation through the admin API applies to every later request from the
    // revoked client, including on a connection opened before the revocation
    // and on new QUIC connections, and the revoked client's own requests have
    // no effect. Other clients keep working.
    var revoked_leaf = try pki.x509.issueLeaf(&inter, "revoked-client", "URI:spiffe://operator/revoked", .client_auth, 700, 3600);
    defer revoked_leaf.deinit();
    var synced_leaf = try pki.x509.issueLeaf(&inter, "synced-client", "URI:spiffe://operator/synced", .client_auth, 701, 3600);
    defer synced_leaf.deinit();
    // The TLS chain verifies, but its 296-byte URI SAN is longer than the
    // server's 256-byte name buffer. Its verified serial and issuer still
    // identify it, so ordinary routes serve it until serial 702 is revoked.
    var long_name_san: [301]u8 = @splat('x');
    const uri_prefix = "URI:spiffe://operator/";
    @memcpy(long_name_san[0..uri_prefix.len], uri_prefix);
    long_name_san[long_name_san.len - 1] = 0;
    const long_name_san_z: [*:0]const u8 = @ptrCast(&long_name_san);
    var long_name_leaf = try pki.x509.issueLeaf(&inter, "long-name-client", long_name_san_z, .client_auth, 702, 3600);
    defer long_name_leaf.deinit();
    var revoked_paths: [3][512]u8 = undefined;
    var revoked_client = try writeClient(io, scratch, scratch_path, "revoked-client", &ca_pem, &revoked_leaf, &inter, &revoked_paths);
    var synced_paths: [3][512]u8 = undefined;
    var synced_client = try writeClient(io, scratch, scratch_path, "synced-client", &ca_pem, &synced_leaf, &inter, &synced_paths);
    var long_name_paths: [3][512]u8 = undefined;
    var long_name_client = try writeClient(io, scratch, scratch_path, "long-name-client", &ca_pem, &long_name_leaf, &inter, &long_name_paths);

    var revoking = try fx.start("revocation.log", &.{ "--port", "0", "--h3-max", "32", "--admin-token-file", "admin.token", "--mtls-provisioned-dir", "operator" });
    var revoking_running = true;
    defer if (revoking_running) {
        _ = stop(io, &revoking.child) catch {};
    };
    const revoking_port = revoking.port;
    var held: H2Connection = undefined;
    try held.open(&revoked_client, revoking_port);
    var held_open = true;
    defer if (held_open) held.close();
    try expectStatus(try held.get("/api/jobs/1"), 200, "held connection before revocation");
    try expectStatus((try revoked_client.getTcp(revoking_port, &response)).status, 200, "revoked client before revocation");
    try expectStatus((try synced_client.getTcp(revoking_port, &response)).status, 200, "synced client before revocation");
    try expectServed(&long_name_client, revoking_port, &response);
    try expectStatus((try long_name_client.operatorTcp(revoking_port, .GET, "/admin/cluster/status", &response)).status, 200, "long-name operator before revocation");
    try expectStatus(try revoked_client.quicStatus(revoking_port, "/healthz", null), 200, "revoked client over QUIC before revocation");
    try expectStatus(try revoked_client.quicStatus(revoking_port, "/admin/cluster/status", "Bearer " ++ rotation_token), 200, "revoked operator over QUIC before revocation");
    try expectStatus(try synced_client.quicStatus(revoking_port, "/healthz", null), 200, "synced client over QUIC before revocation");
    try expectStatus(try long_name_client.quicStatus(revoking_port, "/admin/cluster/status", "Bearer " ++ rotation_token), 200, "long-name operator over QUIC before revocation");
    try expectServed(&trusted, revoking_port, &response);

    // Serial 700 with leading zero octets, which the server canonicalizes.
    const revoke = try trusted.operatorTcp(revoking_port, .POST, "/admin/revocations/add?serial=0x00000000000002BC", &response);
    try expectStatus(revoke.status, 200, "revocation");
    try expectStatus(try held.get("/api/jobs/2"), 403, "held connection after revocation");
    try expectStatus(try held.get("/healthz"), 403, "held connection probe after revocation");
    try expectStatus((try revoked_client.getTcp(revoking_port, &response)).status, 403, "revoked client on a new connection");
    try expectStatus((try revoked_client.operatorTcp(revoking_port, .GET, "/admin/cluster/status", &response)).status, 403, "revoked operator read");
    // A new QUIC connection from the revoked client is refused the same way.
    try expectStatus(try revoked_client.quicStatus(revoking_port, "/healthz", null), 403, "revoked client on a new QUIC connection");
    const revoked_admin_h3 = try revoked_client.requestQuic(revoking_port, "/admin/cluster/status", "Bearer " ++ rotation_token);
    try expectStatus(try std.fmt.parseInt(u16, revoked_admin_h3.status[0..revoked_admin_h3.status_len], 10), 403, "revoked operator read over QUIC");
    if (!std.mem.eql(u8, revoked_admin_h3.body[0..revoked_admin_h3.body_len], "client certificate revoked")) return error.UnexpectedQuicRevocationBody;
    const revoked_head_h3 = try revoked_client.requestQuicWithMethod(revoking_port, "HEAD", "/healthz", null);
    try expectStatus(try std.fmt.parseInt(u16, revoked_head_h3.status[0..revoked_head_h3.status_len], 10), 403, "revoked HEAD over QUIC");
    if (revoked_head_h3.body_len != 0) return error.UnexpectedQuicHeadBody;
    try expectBodylessDenial(&revoked_client, revoking_port, "revoked HEAD over TCP");
    // Writes from the revoked client must not reach the list: trusted stays served.
    try expectStatus((try revoked_client.operatorTcp(revoking_port, .POST, "/admin/revocations/add?serial=200", &response)).status, 403, "revoked operator revocation");
    try expectStatus((try revoked_client.operatorTcp(revoking_port, .POST, "/admin/cluster/revoke-sync/5/200", &response)).status, 403, "revoked operator sync");
    try expectServed(&trusted, revoking_port, &response);
    try expectStatus((try synced_client.getTcp(revoking_port, &response)).status, 200, "synced client after another revocation");

    // Version two must not revoke the long-name client or hide version one.
    const gap = try trusted.operatorTcp(revoking_port, .POST, "/admin/cluster/revoke-sync/2/0x02BE", &response);
    try expectStatus(gap.status, 409, "out-of-order revocation sync");
    if (!std.mem.eql(u8, gap.body, "{\"applied_version\":0,\"expected_version\":1}")) return error.UnexpectedRevocationGap;
    try expectServed(&long_name_client, revoking_port, &response);
    try expectServed(&synced_client, revoking_port, &response);

    // The cluster delta path writes the same list.
    try expectStatus((try trusted.operatorTcp(revoking_port, .POST, "/admin/cluster/revoke-sync/1/701", &response)).status, 200, "revocation sync");
    try expectStatus((try synced_client.getTcp(revoking_port, &response)).status, 403, "synced client after revocation sync");
    try expectStatus(try synced_client.quicStatus(revoking_port, "/healthz", null), 403, "synced client over QUIC after revocation sync");
    try expectServed(&long_name_client, revoking_port, &response);

    // Sync takes the same serial forms as the admin route; invalid serials
    // change nothing. Hex 0x2BE is serial 702 of the long-name client.
    try expectStatus((try trusted.operatorTcp(revoking_port, .POST, "/admin/cluster/revoke-sync/2/0", &response)).status, 400, "zero sync serial");
    try expectStatus((try trusted.operatorTcp(revoking_port, .POST, "/admin/cluster/revoke-sync/2/0x", &response)).status, 400, "empty hex sync serial");
    try expectServed(&long_name_client, revoking_port, &response);
    try expectStatus((try trusted.operatorTcp(revoking_port, .POST, "/admin/cluster/revoke-sync/2/0x02BE", &response)).status, 200, "hex revocation sync");
    try expectStatus((try long_name_client.getTcp(revoking_port, &response)).status, 403, "long-name client after revocation sync");
    try expectStatus(try long_name_client.quicStatus(revoking_port, "/healthz", null), 403, "long-name client over QUIC after revocation sync");
    const long_name_head_h3 = try long_name_client.requestQuicWithMethod(revoking_port, "HEAD", "/healthz", null);
    try expectStatus(try std.fmt.parseInt(u16, long_name_head_h3.status[0..long_name_head_h3.status_len], 10), 403, "long-name HEAD over QUIC");
    if (long_name_head_h3.body_len != 0) return error.UnexpectedQuicHeadBody;
    try expectBodylessDenial(&long_name_client, revoking_port, "long-name HEAD over TCP");
    try expectStatus(try trusted.quicStatus(revoking_port, "/admin/cluster/status", "Bearer " ++ rotation_token), 200, "unrevoked operator over QUIC after revocation");
    const cluster = try trusted.operatorTcp(revoking_port, .GET, "/admin/cluster/status", &response);
    try expectStatus(cluster.status, 200, "cluster status");
    if (std.mem.indexOf(u8, cluster.body, "\"revocation_version\":2,\"revoked_count\":3,") == null) {
        std.debug.print("unexpected cluster status: {s}\n", .{cluster.body});
        return error.UnexpectedRevocationState;
    }
    try expectStatus(try held.get("/api/jobs/3"), 403, "held connection after revocation sync");
    try expectServed(&trusted, revoking_port, &response);
    held_open = false;
    held.close();
    revoking_running = false;
    if (!(try stop(io, &revoking.child)).success()) return error.UnexpectedShutdown;

    // The generated loopback fixture mode still issues its own client identity.
    var fixture = try fx.start("fixture.log", &.{ "--port", "0", "--mtls-dir", "fixture" });
    var fixture_running = true;
    defer if (fixture_running) {
        _ = stop(io, &fixture.child) catch {};
    };
    var fixture_paths: [3][512]u8 = undefined;
    const generated: ClientMaterial = .{
        .io = io,
        .ca = try std.fmt.bufPrint(&fixture_paths[0], "{s}/fixture/ca.pem", .{scratch_path}),
        .cert = try std.fmt.bufPrint(&fixture_paths[1], "{s}/fixture/client.crt", .{scratch_path}),
        .key = try std.fmt.bufPrint(&fixture_paths[2], "{s}/fixture/client.key", .{scratch_path}),
    };
    if ((try generated.getTcp(fixture.port, &response)).status != 200) return error.UnexpectedTcpResponse;
    fixture_running = false;
    _ = try stop(io, &fixture.child);
    for ([_][]const u8{ "ca.pem", "server.crt", "server.key", "client.crt", "client.key" }) |name| {
        var buf: [64]u8 = undefined;
        if (!exists(io, scratch, try std.fmt.bufPrint(&buf, "fixture/{s}", .{name}))) return error.FixtureFileMissing;
    }

    std.debug.print("Provisioned mTLS: two read-only starts over verified TCP and QUIC, refused clients, refused starts, checked leaf and client CA rotations, an intermediate client CA after a reload and a start, admin revocations on open and new TCP connections and new QUIC connections, and fixture mode passed.\n", .{});
}
