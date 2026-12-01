//! serve: Reusable bounded HTTP/1.1 wire formatter and live TCP / TLS 1.3
//! listener runners for downstream `sluice.Server(...)` applications. Zero
//! heap allocation on the request dispatch path, with socket timeouts, body
//! caps, header CRLF validation, TLS 1.3 minimum enforcement, and `secureZero`
//! wiping of per-request scratch RAM.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const build_options = @import("build_options");
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const pki = @import("pki");
const http_server = @import("root.zig");

const c = http_wire.c_cores.c;

pub const ServeConfig = struct {
    bind_addr: core_io.Address = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 8080 },
    backlog: u31 = 128,
    max_requests: u32 = 0,
    read_buf_bytes: u32 = 64 * 1024,
    write_buf_bytes: u32 = 64 * 1024,
    scratch_buf_bytes: u32 = 16 * 1024,
    max_body_bytes: u32 = 48 * 1024,
    read_timeout_ms: u32 = 5_000,
    write_timeout_ms: u32 = 15_000,
    /// Optional graceful-stop signal for `serveHttp1Listener`. When set, the
    /// listener is polled in `stop_poll_ms` slices instead of blocking in
    /// `accept`, and the server returns once the flag reads `true`.
    stop_flag: ?*const std.atomic.Value(bool) = null,
    /// Budget for finishing the in-flight request (and connections already
    /// queued in the kernel backlog) after `stop_flag` flips.
    drain_timeout_ms: u32 = 5_000,
};

const stop_poll_ms: i32 = 50;

pub const TlsServeConfig = struct {
    serve: ServeConfig = .{ .bind_addr = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 8443 } },
    cacert_pem_path: ?[]const u8 = null,
    cert_pem_path: ?[]const u8 = null,
    key_pem_path: ?[]const u8 = null,
    ephemeral_cn: [:0]const u8 = "localhost",
    ephemeral_san: [:0]const u8 = "DNS:localhost,IP:127.0.0.1",
};

pub const FormatError = error{
    BufferTooSmall,
    UnsupportedBodySource,
    InvalidHeader,
};

fn statusReason(status: u16) []const u8 {
    return switch (status) {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        425 => "Too Early",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        else => "OK",
    };
}

fn appendBytes(out_buf: []u8, pos: *usize, bytes: []const u8) FormatError!void {
    if (bytes.len > out_buf.len - pos.*) return error.BufferTooSmall;
    @memcpy(out_buf[pos.* .. pos.* + bytes.len], bytes);
    pos.* += bytes.len;
}

/// Formats an HTTP/1.1 response into caller-owned `out_buf` with zero heap allocation.
/// Rejects CR/LF/NUL bytes in `content_type` and custom headers to prevent response splitting.
pub fn formatHttp1Response(resp: *const http_server.Response, out_buf: []u8) FormatError![]const u8 {
    assert(resp.header_count <= http_server.response_headers_max);

    const body_bytes: []const u8 = switch (resp.body) {
        .empty => "",
        .slice => |s| s,
        .file_region, .stream => return error.UnsupportedBodySource,
    };

    var pos: usize = 0;
    const head = std.fmt.bufPrint(
        out_buf[pos..],
        "HTTP/1.1 {d} {s}\r\nContent-Length: {d}\r\nConnection: close\r\n",
        .{ resp.status, statusReason(resp.status), body_bytes.len },
    ) catch return error.BufferTooSmall;
    pos += head.len;

    if (resp.content_type) |ct| {
        if (!http_server.isCleanHeaderValue(ct)) return error.InvalidHeader;
        const ct_line = std.fmt.bufPrint(out_buf[pos..], "Content-Type: {s}\r\n", .{ct}) catch return error.BufferTooSmall;
        pos += ct_line.len;
    }

    if (resp.retry_after_sec) |sec| {
        const ra_line = std.fmt.bufPrint(out_buf[pos..], "Retry-After: {d}\r\n", .{sec}) catch return error.BufferTooSmall;
        pos += ra_line.len;
    }

    for (resp.headerSlice()) |hdr| {
        if (!http_server.isCleanHeaderToken(hdr.name) or !http_server.isCleanHeaderValue(hdr.value)) {
            return error.InvalidHeader;
        }
        try appendBytes(out_buf, &pos, hdr.name);
        try appendBytes(out_buf, &pos, ": ");
        try appendBytes(out_buf, &pos, hdr.value);
        try appendBytes(out_buf, &pos, "\r\n");
    }

    try appendBytes(out_buf, &pos, "\r\n");
    try appendBytes(out_buf, &pos, body_bytes);
    return out_buf[0..pos];
}

const ReadOutcome = union(enum) {
    ok: []const u8,
    payload_too_large,
    bad_request,
};

fn readHttp1Request(
    io: std.Io,
    stream: *const core_io.os_driver.TcpStream,
    read_buf: []u8,
    max_body_bytes: u32,
) ReadOutcome {
    assert(read_buf.len >= http_wire.header_bytes_max);

    var total: usize = 0;
    var expected_total: ?usize = null;

    var iterations: u32 = 0;
    const iterations_max: u32 = 4096;
    while (iterations < iterations_max) : (iterations += 1) {
        if (total >= read_buf.len) break;
        const n = stream.read(io, read_buf[total..]) catch return .bad_request;
        if (n == 0) break;
        total += n;

        if (expected_total == null) {
            const head_slice = read_buf[0..@min(total, http_wire.header_bytes_max)];
            const parsed = http_wire.parseHttp1Head(head_slice) catch |err| switch (err) {
                error.Incomplete => continue,
                else => return .{ .ok = read_buf[0..total] },
            };
            const cl = parsed.content_length orelse 0;
            if (cl > max_body_bytes or @as(u64, parsed.body_offset) + cl > read_buf.len) {
                return .payload_too_large;
            }
            expected_total = @as(usize, parsed.body_offset) + @as(usize, @intCast(cl));
        }

        if (expected_total) |exp| {
            if (total >= exp) break;
        }
    }

    if (total == 0) return .bad_request;
    return .{ .ok = read_buf[0..total] };
}

fn readTlsHttp1Request(
    ssl: *c.SSL,
    read_buf: []u8,
    max_body_bytes: u32,
) ReadOutcome {
    assert(read_buf.len >= http_wire.header_bytes_max);

    var total: usize = 0;
    var expected_total: ?usize = null;

    var iterations: u32 = 0;
    const iterations_max: u32 = 4096;
    while (iterations < iterations_max) : (iterations += 1) {
        if (total >= read_buf.len) break;
        const rem = read_buf.len - total;
        const n = c.SSL_read(ssl, read_buf.ptr + total, @intCast(rem));
        if (n <= 0) break;
        total += @intCast(n);

        if (expected_total == null) {
            const head_slice = read_buf[0..@min(total, http_wire.header_bytes_max)];
            const parsed = http_wire.parseHttp1Head(head_slice) catch |err| switch (err) {
                error.Incomplete => continue,
                else => return .{ .ok = read_buf[0..total] },
            };
            const cl = parsed.content_length orelse 0;
            if (cl > max_body_bytes or @as(u64, parsed.body_offset) + cl > read_buf.len) {
                return .payload_too_large;
            }
            expected_total = @as(usize, parsed.body_offset) + @as(usize, @intCast(cl));
        }

        if (expected_total) |exp| {
            if (total >= exp) break;
        }
    }

    if (total == 0) return .bad_request;
    return .{ .ok = read_buf[0..total] };
}

fn writeTlsAll(ssl: *c.SSL, data: []const u8) void {
    var written: usize = 0;
    var iterations: u32 = 0;
    const iterations_max: u32 = 4096;
    while (written < data.len and iterations < iterations_max) : (iterations += 1) {
        const rem = data.len - written;
        const n = c.SSL_write(ssl, data.ptr + written, @intCast(rem));
        if (n <= 0) break;
        written += @intCast(n);
    }
}

/// Runs a bounded HTTP/1.1 TCP listener loop over `sluice.Server(...)`.
pub fn serveHttp1(
    io: std.Io,
    comptime AppType: type,
    app: *AppType,
    app_ctx: ?*anyopaque,
    cfg: ServeConfig,
) !void {
    assert(cfg.read_buf_bytes >= http_wire.header_bytes_max);
    assert(cfg.write_buf_bytes >= 1024);
    assert(cfg.scratch_buf_bytes >= 256);

    var listener = try core_io.os_driver.TcpListener.bind(io, cfg.bind_addr, cfg.backlog);
    defer listener.close(io);

    try serveHttp1Listener(io, AppType, app, app_ctx, &listener, cfg);
}

/// Runs the HTTP/1.1 accept/dispatch loop on an already-bound `TcpListener`.
/// Applies socket read/write timeouts and `secureZero` wipes scratch + request buffers after each request.
/// With `cfg.stop_flag` set, returns cleanly once the flag is `true`, after
/// draining the in-flight request within `cfg.drain_timeout_ms`.
pub fn serveHttp1Listener(
    io: std.Io,
    comptime AppType: type,
    app: *AppType,
    app_ctx: ?*anyopaque,
    listener: *core_io.os_driver.TcpListener,
    cfg: ServeConfig,
) !void {
    assert(cfg.read_buf_bytes <= 1024 * 1024);
    assert(cfg.write_buf_bytes <= 1024 * 1024);
    assert(cfg.scratch_buf_bytes <= 256 * 1024);

    var read_buf: [64 * 1024]u8 = undefined;
    var write_buf: [64 * 1024]u8 = undefined;
    var scratch_buf: [16 * 1024]u8 = undefined;

    const read_slice = read_buf[0..@min(read_buf.len, cfg.read_buf_bytes)];
    const write_slice = write_buf[0..@min(write_buf.len, cfg.write_buf_bytes)];
    const scratch_slice = scratch_buf[0..@min(scratch_buf.len, cfg.scratch_buf_bytes)];

    if (cfg.stop_flag) |stop_flag| {
        return serveHttp1UntilStopped(io, AppType, app, app_ctx, listener, cfg, stop_flag, read_slice, write_slice, scratch_slice);
    }

    var handled: u32 = 0;
    while (cfg.max_requests == 0 or handled < cfg.max_requests) : (handled += 1) {
        if (app.draining.load(.acquire)) break;

        var stream = try listener.accept(io);
        defer stream.close(io);
        stream.setTimeouts(cfg.read_timeout_ms, cfg.write_timeout_ms);

        // Zero request and per-request scratch memory after every connection so
        // OIDC tokens, cookies, and signing material never leak across requests.
        defer {
            std.crypto.secureZero(u8, scratch_slice);
            std.crypto.secureZero(u8, read_slice);
        }

        const outcome = readHttp1Request(io, &stream, read_slice, cfg.max_body_bytes);
        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));

        const resp: http_server.Response = switch (outcome) {
            .payload_too_large => .{ .status = 413, .body = .{ .slice = "payload too large" } },
            .bad_request => .{ .status = 400, .body = .{ .slice = "bad request" } },
            .ok => |req_bytes| app.dispatchRawWithContext(req_bytes, null, now_ns, app_ctx, scratch_slice),
        };

        const wire = formatHttp1Response(&resp, write_slice) catch
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\ninternal error";
        stream.writeAll(io, wire) catch {};
    }
}

fn monotonicNs(io: std.Io) i64 {
    const ns = std.Io.Clock.awake.now(io).nanoseconds;
    return @intCast(@max(0, @min(ns, std.math.maxInt(i64))));
}

/// Shared stop/drain bookkeeping for the `stop_flag` serving mode.
const StopState = struct {
    flag: *const std.atomic.Value(bool),
    drain_timeout_ns: i64,
    drain_deadline_ns: ?i64 = null,

    /// Latches the drain deadline the first time the flag is observed `true`.
    fn observe(self: *StopState, now_ns: i64) void {
        if (self.drain_deadline_ns == null and self.flag.load(.acquire)) {
            self.drain_deadline_ns = now_ns + self.drain_timeout_ns;
        }
    }

    fn expired(self: *const StopState, now_ns: i64) bool {
        const deadline = self.drain_deadline_ns orelse return false;
        return now_ns >= deadline;
    }
};

fn waitReadable(sock: core_io.poller.SocketHandle, timeout_ms: i32) bool {
    var p: core_io.poller.Poller(1) = .{};
    if (!p.add(sock, 0, true, false)) return false;
    if (p.wait(timeout_ms) == 0) return false;
    const e = p.entry(0);
    return e.readable or e.err;
}

const StoppableReadOutcome = union(enum) {
    ok: []const u8,
    payload_too_large,
    bad_request,
    drain_expired,
};

/// Like `readHttp1Request`, but waits for data in `stop_poll_ms` slices so a
/// stop request bounds the remaining read time to `drain_timeout_ms`.
fn readHttp1RequestStoppable(
    io: std.Io,
    stream: *const core_io.os_driver.TcpStream,
    read_buf: []u8,
    max_body_bytes: u32,
    read_timeout_ms: u32,
    stop: *StopState,
) StoppableReadOutcome {
    assert(read_buf.len >= http_wire.header_bytes_max);

    const read_timeout_ns: i64 = @as(i64, @max(1, read_timeout_ms)) * std.time.ns_per_ms;
    var last_progress_ns = monotonicNs(io);
    var total: usize = 0;
    var expected_total: ?usize = null;

    var iterations: u32 = 0;
    const iterations_max: u32 = 1 << 20;
    while (iterations < iterations_max) : (iterations += 1) {
        if (total >= read_buf.len) break;

        const now_ns = monotonicNs(io);
        stop.observe(now_ns);
        if (stop.expired(now_ns)) return .drain_expired;
        if (now_ns - last_progress_ns >= read_timeout_ns) return .bad_request;
        if (!waitReadable(stream.handle(), stop_poll_ms)) continue;

        const n = stream.read(io, read_buf[total..]) catch return .bad_request;
        if (n == 0) break;
        total += n;
        last_progress_ns = monotonicNs(io);

        if (expected_total == null) {
            const head_slice = read_buf[0..@min(total, http_wire.header_bytes_max)];
            const parsed = http_wire.parseHttp1Head(head_slice) catch |err| switch (err) {
                error.Incomplete => continue,
                else => return .{ .ok = read_buf[0..total] },
            };
            const cl = parsed.content_length orelse 0;
            if (cl > max_body_bytes or @as(u64, parsed.body_offset) + cl > read_buf.len) {
                return .payload_too_large;
            }
            expected_total = @as(usize, parsed.body_offset) + @as(usize, @intCast(cl));
        }

        if (expected_total) |exp| {
            if (total >= exp) break;
        }
    }

    if (total == 0) return .bad_request;
    return .{ .ok = read_buf[0..total] };
}

/// `stop_flag` mode of `serveHttp1Listener`: polls the listener, accepts
/// without blocking, and once the flag flips finishes the in-flight request
/// plus any already-queued connections within `drain_timeout_ms`.
fn serveHttp1UntilStopped(
    io: std.Io,
    comptime AppType: type,
    app: *AppType,
    app_ctx: ?*anyopaque,
    listener: *core_io.os_driver.TcpListener,
    cfg: ServeConfig,
    stop_flag: *const std.atomic.Value(bool),
    read_slice: []u8,
    write_slice: []u8,
    scratch_slice: []u8,
) !void {
    const poller = core_io.poller;
    const listen_sock = listener.handle();
    // `acceptNonBlocking` switches the listener to non-blocking; restore it so
    // callers can keep using blocking `accept` on the same listener afterwards.
    defer _ = poller.setBlocking(listen_sock);

    var stop = StopState{
        .flag = stop_flag,
        .drain_timeout_ns = @as(i64, cfg.drain_timeout_ms) * std.time.ns_per_ms,
    };

    var handled: u32 = 0;
    while (cfg.max_requests == 0 or handled < cfg.max_requests) {
        if (app.draining.load(.acquire)) break;
        const now_ns = monotonicNs(io);
        stop.observe(now_ns);
        if (stop.expired(now_ns)) break;

        // While draining, only pick up connections that are already queued.
        const stopping = stop.drain_deadline_ns != null;
        if (!waitReadable(listen_sock, if (stopping) 0 else stop_poll_ms)) {
            if (stopping) break;
            continue;
        }

        const sock = switch (poller.acceptNonBlocking(listen_sock)) {
            .accepted => |accepted| accepted,
            .would_block => continue,
            .err => return error.AcceptFailed,
        };
        if (!poller.setBlocking(sock)) {
            poller.closeSocket(sock);
            continue;
        }
        var stream = core_io.os_driver.TcpStream{
            .stream = .{ .socket = .{
                .handle = sock,
                .address = .{ .ip4 = .{ .bytes = .{ 0, 0, 0, 0 }, .port = 0 } },
            } },
            .peer_addr = .{ .ip_v4 = .{ 0, 0, 0, 0 }, .port = 0 },
        };
        defer stream.close(io);
        stream.setTimeouts(cfg.read_timeout_ms, cfg.write_timeout_ms);
        handled += 1;

        defer {
            std.crypto.secureZero(u8, scratch_slice);
            std.crypto.secureZero(u8, read_slice);
        }

        const outcome = readHttp1RequestStoppable(io, &stream, read_slice, cfg.max_body_bytes, cfg.read_timeout_ms, &stop);
        const dispatch_ns: i64 = monotonicNs(io);

        const resp: http_server.Response = switch (outcome) {
            .payload_too_large => .{ .status = 413, .body = .{ .slice = "payload too large" } },
            .bad_request => .{ .status = 400, .body = .{ .slice = "bad request" } },
            .drain_expired => .{ .status = 503, .body = .{ .slice = "shutting down" }, .retry_after_sec = 1 },
            .ok => |req_bytes| app.dispatchRawWithContext(req_bytes, null, dispatch_ns, app_ctx, scratch_slice),
        };

        const wire = formatHttp1Response(&resp, write_slice) catch
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\ninternal error";
        stream.writeAll(io, wire) catch {};
    }
}

/// Runs a bounded in-process TLS 1.3 HTTP/1.1 listener loop over `sluice.Server(...)`.
/// Pins TLS 1.3 minimum, disables TLS compression, applies socket timeouts,
/// and `secureZero` wipes request and scratch buffers after every connection.
pub fn serveTls(
    io: std.Io,
    comptime AppType: type,
    app: *AppType,
    app_ctx: ?*anyopaque,
    cfg: TlsServeConfig,
) !void {
    assert(cfg.serve.read_buf_bytes >= http_wire.header_bytes_max);
    assert(cfg.serve.write_buf_bytes >= 1024);
    assert(cfg.serve.scratch_buf_bytes >= 256);

    var listener = try core_io.os_driver.TcpListener.bind(io, cfg.serve.bind_addr, cfg.serve.backlog);
    defer listener.close(io);

    try serveTlsListener(io, AppType, app, app_ctx, &listener, cfg);
}

/// Runs the TLS 1.3 accept/dispatch loop on an already-bound `TcpListener`.
/// Uses `cert_pem_path` + `key_pem_path` when provided, or generates an ephemeral
/// self-signed server certificate in memory.
pub fn serveTlsListener(
    io: std.Io,
    comptime AppType: type,
    app: *AppType,
    app_ctx: ?*anyopaque,
    listener: *core_io.os_driver.TcpListener,
    cfg: TlsServeConfig,
) !void {
    if (!build_options.enable_tls) return error.TlsCoresDisabled;
    assert(cfg.serve.read_buf_bytes <= 1024 * 1024);
    assert(cfg.serve.write_buf_bytes <= 1024 * 1024);
    assert(cfg.serve.scratch_buf_bytes <= 256 * 1024);

    const ssl_ctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.SslCtxInitFailed;
    defer c.SSL_CTX_free(ssl_ctx);
    _ = c.SSL_CTX_set_min_proto_version(ssl_ctx, c.TLS1_3_VERSION);
    _ = c.SSL_CTX_set_options(ssl_ctx, c.SSL_OP_NO_COMPRESSION);

    var ephemeral_leaf: ?pki.x509.KeyCertPair = null;
    defer if (ephemeral_leaf) |*leaf| leaf.deinit();

    if (cfg.cert_pem_path != null and cfg.key_pem_path != null) {
        try pki.x509.loadPemFilesIntoSslCtx(io, ssl_ctx, cfg.cacert_pem_path, cfg.cert_pem_path, cfg.key_pem_path);
    } else {
        ephemeral_leaf = try pki.x509.issueLeaf(null, cfg.ephemeral_cn.ptr, cfg.ephemeral_san.ptr, .server_auth, 1, 86400);
        if (c.SSL_CTX_use_certificate(ssl_ctx, @ptrCast(ephemeral_leaf.?.cert)) != 1) return error.CertLoadFailed;
        if (c.SSL_CTX_use_PrivateKey(ssl_ctx, @ptrCast(ephemeral_leaf.?.pkey)) != 1) return error.KeyLoadFailed;
    }

    var read_buf: [64 * 1024]u8 = undefined;
    var write_buf: [64 * 1024]u8 = undefined;
    var scratch_buf: [16 * 1024]u8 = undefined;

    const read_slice = read_buf[0..@min(read_buf.len, cfg.serve.read_buf_bytes)];
    const write_slice = write_buf[0..@min(write_buf.len, cfg.serve.write_buf_bytes)];
    const scratch_slice = scratch_buf[0..@min(scratch_buf.len, cfg.serve.scratch_buf_bytes)];

    var handled: u32 = 0;
    while (cfg.serve.max_requests == 0 or handled < cfg.serve.max_requests) : (handled += 1) {
        if (app.draining.load(.acquire)) break;

        var stream = try listener.accept(io);
        defer stream.close(io);
        stream.setTimeouts(cfg.serve.read_timeout_ms, cfg.serve.write_timeout_ms);

        defer {
            std.crypto.secureZero(u8, scratch_slice);
            std.crypto.secureZero(u8, read_slice);
        }

        const ssl = c.SSL_new(ssl_ctx) orelse continue;
        defer c.SSL_free(ssl);
        if (c.SSL_set_fd(ssl, stream.handle()) != 1) continue;
        if (c.SSL_accept(ssl) != 1) continue;
        defer _ = c.SSL_shutdown(ssl);

        const outcome = readTlsHttp1Request(ssl, read_slice, cfg.serve.max_body_bytes);
        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));

        const resp: http_server.Response = switch (outcome) {
            .payload_too_large => .{ .status = 413, .body = .{ .slice = "payload too large" } },
            .bad_request => .{ .status = 400, .body = .{ .slice = "bad request" } },
            .ok => |req_bytes| app.dispatchRawWithContext(req_bytes, null, now_ns, app_ctx, scratch_slice),
        };

        const wire = formatHttp1Response(&resp, write_slice) catch
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\ninternal error";
        writeTlsAll(ssl, wire);
    }
}

/// Runs a single-threaded, non-blocking, pure-Zig `HttpPump` (`StreamPump(PassThroughFilter)`)
/// server with zero C dependencies over `sluice.Server(...)`.
pub fn serveHttpPump(
    io: std.Io,
    comptime AppType: type,
    app: *AppType,
    app_ctx: ?*anyopaque,
    cfg: ServeConfig,
) !void {
    assert(cfg.scratch_buf_bytes >= 256);
    var listener = try core_io.os_driver.TcpListener.bind(io, cfg.bind_addr, cfg.backlog);
    defer listener.close(io);
    try serveHttpPumpListener(io, AppType, app, app_ctx, &listener, cfg);
}

/// Runs the non-blocking pure-Zig `HttpPump` loop on an already-bound `TcpListener` (0 C deps).
pub fn serveHttpPumpListener(
    io: std.Io,
    comptime AppType: type,
    app: *AppType,
    app_ctx: ?*anyopaque,
    listener: *core_io.os_driver.TcpListener,
    cfg: ServeConfig,
) !void {
    assert(cfg.scratch_buf_bytes <= 256 * 1024);
    const idle_ns: i64 = @as(i64, @max(1000, cfg.read_timeout_ms)) * 1_000_000;
    const max_body: u32 = @min(cfg.max_body_bytes, http_server.stream_pump.req_buf_bytes);

    var pump = try http_server.HttpPump(32, 64).init(io, .{
        .idle_timeout_ns = idle_ns,
        .max_body_bytes = max_body,
    });
    defer pump.deinit();

    var scratch_buf: [16 * 1024]u8 = undefined;
    const scratch_slice = scratch_buf[0..@min(scratch_buf.len, cfg.scratch_buf_bytes)];

    var handled: u32 = 0;
    while (true) {
        if (app.draining.load(.acquire)) break;
        if (cfg.max_requests > 0 and handled >= cfg.max_requests and pump.activeCount() == 0) break;

        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
        pump.stepPoll(io, listener, 10, now_ns);
        while (pump.pollEvent()) |ev| {
            switch (ev) {
                .http_request => |req_ev| {
                    pump.dispatchApp(AppType, app, app_ctx, req_ev, scratch_slice) catch {};
                    handled += 1;
                },
                else => {},
            }
        }
    }
}

/// Runs a single-threaded, non-blocking Memory-BIO `TlsPump` server (TLS 1.3,
/// ALPN `h2` + `http/1.1`, streaming `BodySource`, anti-slowloris idle eviction)
/// over `sluice.Server(...)`.
pub fn serveTlsPump(
    io: std.Io,
    comptime AppType: type,
    app: *AppType,
    app_ctx: ?*anyopaque,
    cfg: TlsServeConfig,
) !void {
    assert(cfg.serve.scratch_buf_bytes >= 256);

    var listener = try core_io.os_driver.TcpListener.bind(io, cfg.serve.bind_addr, cfg.serve.backlog);
    defer listener.close(io);

    try serveTlsPumpListener(io, AppType, app, app_ctx, &listener, cfg);
}

/// Runs the non-blocking `TlsPump` event loop on an already-bound `TcpListener`.
/// Handles up to 32 concurrent TLS 1.3 connections on a single thread with zero mutexes.
pub fn serveTlsPumpListener(
    io: std.Io,
    comptime AppType: type,
    app: *AppType,
    app_ctx: ?*anyopaque,
    listener: *core_io.os_driver.TcpListener,
    cfg: TlsServeConfig,
) !void {
    if (!build_options.enable_tls) return error.TlsCoresDisabled;
    assert(cfg.serve.scratch_buf_bytes <= 256 * 1024);

    const idle_ns: i64 = @as(i64, @max(1000, cfg.serve.read_timeout_ms)) * 1_000_000;
    const max_body: u32 = @min(cfg.serve.max_body_bytes, http_server.tls_pump.req_buf_bytes);

    var pump = try http_server.TlsPump(32, 64).init(io, .{
        .cacert_pem_path = cfg.cacert_pem_path,
        .cert_pem_path = cfg.cert_pem_path,
        .key_pem_path = cfg.key_pem_path,
        .ephemeral_cn = cfg.ephemeral_cn,
        .ephemeral_san = cfg.ephemeral_san,
        .idle_timeout_ns = idle_ns,
        .max_body_bytes = max_body,
    });
    defer pump.deinit();

    var scratch_buf: [16 * 1024]u8 = undefined;
    const scratch_slice = scratch_buf[0..@min(scratch_buf.len, cfg.serve.scratch_buf_bytes)];

    var handled: u32 = 0;
    while (true) {
        if (app.draining.load(.acquire)) break;
        if (cfg.serve.max_requests > 0 and handled >= cfg.serve.max_requests and pump.activeCount() == 0) break;

        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
        pump.stepPoll(io, listener, 10, now_ns);
        while (pump.pollEvent()) |ev| {
            switch (ev) {
                .http_request => |req_ev| {
                    pump.dispatchApp(AppType, app, app_ctx, req_ev, scratch_slice) catch {};
                    handled += 1;
                },
                else => {},
            }
        }
    }
}

test "formatHttp1Response writes status, content-type, custom headers, and rejects CRLF content-type" {
    var resp = http_server.Response{
        .status = 200,
        .body = .{ .slice = "{\"ok\":true}" },
        .content_type = "application/json",
    };
    assert(resp.addHeader("Content-Security-Policy", "default-src 'none'"));

    var out: [512]u8 = undefined;
    const wire = try formatHttp1Response(&resp, &out);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\n" ++
            "Content-Length: 11\r\n" ++
            "Connection: close\r\n" ++
            "Content-Type: application/json\r\n" ++
            "Content-Security-Policy: default-src 'none'\r\n" ++
            "\r\n" ++
            "{\"ok\":true}",
        wire,
    );

    const bad_resp = http_server.Response{
        .status = 200,
        .body = .{ .slice = "x" },
        .content_type = "text/plain\r\nSet-Cookie: pwn=1",
    };
    try std.testing.expectError(error.InvalidHeader, formatHttp1Response(&bad_resp, &out));
}

test "serveHttp1Listener handles live TCP loopback with app_ctx, scratch, CSP, and 413 body cap" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;

    const AppCtx = struct {
        tag: []const u8,
    };

    const surfaceHandler = struct {
        fn handle(ctx: *const http_server.RequestContext) http_server.Response {
            const state = ctx.appState(AppCtx) orelse return .{ .status = 500, .body = .{ .slice = "missing ctx" } };
            const id = ctx.param("id") orelse "none";
            const msg = std.fmt.bufPrint(ctx.scratch, "{s}:{s}:{s}", .{ state.tag, id, ctx.body }) catch {
                return .{ .status = 500, .body = .{ .slice = "scratch overflow" } };
            };
            var resp = http_server.Response{
                .status = 200,
                .body = .{ .slice = msg },
                .content_type = "text/plain",
            };
            assert(resp.addHeader("Content-Security-Policy", "default-src 'none'; connect-src 'none'"));
            return resp;
        }
    }.handle;

    const TestApp = http_server.Server(.{
        .routes = &.{
            .{ .method = .POST, .path = "/surfaces/:id", .handler = surfaceHandler },
        },
    });

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    var app: TestApp = .{};
    var app_ctx = AppCtx{ .tag = "surface" };

    const ServerArgs = struct {
        io: std.Io,
        app: *TestApp,
        app_ctx: *AppCtx,
        listener: *core_io.os_driver.TcpListener,
    };

    const serverFn = struct {
        fn run(args: ServerArgs) void {
            serveHttp1Listener(args.io, TestApp, args.app, args.app_ctx, args.listener, .{
                .max_requests = 3,
                .max_body_bytes = 128,
            }) catch {};
        }
    }.run;

    const srv_thread = try std.Thread.spawn(.{}, serverFn, .{ServerArgs{
        .io = io,
        .app = &app,
        .app_ctx = &app_ctx,
        .listener = &listener,
    }});
    defer srv_thread.join();

    // Request 1: /healthz built-in
    {
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        try cli.writeAll(io, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        var buf: [512]u8 = undefined;
        const n = try cli.read(io, &buf);
        try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "200 OK") != null);
        try std.testing.expect(std.mem.endsWith(u8, buf[0..n], "\r\n\r\nok"));
    }

    // Request 2: POST /surfaces/s42 with body + app_ctx + CSP header
    {
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        try cli.writeAll(io, "POST /surfaces/s42 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\npins");
        var buf: [512]u8 = undefined;
        const n = try cli.read(io, &buf);
        const resp_wire = buf[0..n];
        try std.testing.expect(std.mem.indexOf(u8, resp_wire, "Content-Type: text/plain\r\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp_wire, "Content-Security-Policy: default-src 'none'; connect-src 'none'\r\n") != null);
        try std.testing.expect(std.mem.endsWith(u8, resp_wire, "\r\n\r\nsurface:s42:pins"));
    }

    // Request 3: Oversized Content-Length -> 413 Payload Too Large
    {
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        try cli.writeAll(io, "POST /surfaces/s42 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 99999\r\n\r\nhi");
        var buf: [512]u8 = undefined;
        const n = try cli.read(io, &buf);
        try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "413 Payload Too Large") != null);
    }
}

const StopTestArgs = struct {
    io: std.Io,
    listener: *core_io.os_driver.TcpListener,
    stop: *const std.atomic.Value(bool),
    drain_timeout_ms: u32,
    done: *std.atomic.Value(bool),
};

const StopTestApp = http_server.Server(.{
    .routes = &.{
        .{
            .method = .GET,
            .path = "/ping",
            .handler = struct {
                fn handle(_: *const http_server.RequestContext) http_server.Response {
                    return .{ .status = 200, .body = .{ .slice = "pong" } };
                }
            }.handle,
        },
    },
});

fn runStoppableServer(args: StopTestArgs) void {
    var app: StopTestApp = .{};
    serveHttp1Listener(args.io, StopTestApp, &app, null, args.listener, .{
        .stop_flag = args.stop,
        .drain_timeout_ms = args.drain_timeout_ms,
        .read_timeout_ms = 3_000,
    }) catch {};
    args.done.store(true, .release);
}

fn sleepMs(io: std.Io, ms: i64) void {
    io.sleep(.fromMilliseconds(ms), .awake) catch {};
}

fn readAllResponse(io: std.Io, cli: *core_io.os_driver.TcpStream, buf: []u8) []const u8 {
    var got: usize = 0;
    while (got < buf.len) {
        const n = cli.read(io, buf[got..]) catch break;
        if (n == 0) break;
        got += n;
    }
    return buf[0..got];
}

test "serveHttp1Listener stop_flag drains the in-flight request and exits cleanly" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    var stop = std.atomic.Value(bool).init(false);
    var done = std.atomic.Value(bool).init(false);
    const srv = try std.Thread.spawn(.{}, runStoppableServer, .{StopTestArgs{
        .io = io,
        .listener = &listener,
        .stop = &stop,
        .drain_timeout_ms = 2_000,
        .done = &done,
    }});
    var joined = false;
    defer if (!joined) {
        stop.store(true, .release);
        srv.join();
    };

    // A normal request is served while running.
    {
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        cli.setTimeouts(3_000, 3_000);
        try cli.writeAll(io, "GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n");
        var buf: [512]u8 = undefined;
        const wire = readAllResponse(io, &cli, &buf);
        try std.testing.expect(std.mem.startsWith(u8, wire, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.endsWith(u8, wire, "\r\n\r\npong"));
    }

    // In-flight request: half the head is sent, then stop flips, then the rest arrives.
    {
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        cli.setTimeouts(3_000, 3_000);
        try cli.writeAll(io, "GET /ping HTTP/1.1\r\n");
        sleepMs(io, 150);
        stop.store(true, .release);
        sleepMs(io, 100);
        try std.testing.expect(!done.load(.acquire));
        try cli.writeAll(io, "Host: localhost\r\n\r\n");
        var buf: [512]u8 = undefined;
        const wire = readAllResponse(io, &cli, &buf);
        try std.testing.expect(std.mem.startsWith(u8, wire, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.endsWith(u8, wire, "\r\n\r\npong"));
    }

    const stop_seen_ns = monotonicNs(io);
    srv.join();
    joined = true;
    try std.testing.expect(done.load(.acquire));
    try std.testing.expect(monotonicNs(io) - stop_seen_ns < 1_000 * std.time.ns_per_ms);

    // The listener is handed back in blocking mode: the classic path still serves.
    var app: StopTestApp = .{};
    const Args = struct { io: std.Io, app: *StopTestApp, listener: *core_io.os_driver.TcpListener };
    const again = try std.Thread.spawn(.{}, struct {
        fn run(a: Args) void {
            serveHttp1Listener(a.io, StopTestApp, a.app, null, a.listener, .{ .max_requests = 1 }) catch {};
        }
    }.run, .{Args{ .io = io, .app = &app, .listener = &listener }});
    defer again.join();
    var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    defer cli.close(io);
    cli.setTimeouts(3_000, 3_000);
    try cli.writeAll(io, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
    var buf: [512]u8 = undefined;
    try std.testing.expect(std.mem.endsWith(u8, readAllResponse(io, &cli, &buf), "\r\n\r\nok"));
}

test "serveHttp1Listener stop_flag bounds a stalled in-flight request by drain_timeout_ms" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    var stop = std.atomic.Value(bool).init(false);
    var done = std.atomic.Value(bool).init(false);
    const srv = try std.Thread.spawn(.{}, runStoppableServer, .{StopTestArgs{
        .io = io,
        .listener = &listener,
        .stop = &stop,
        .drain_timeout_ms = 200,
        .done = &done,
    }});

    var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    defer cli.close(io);
    cli.setTimeouts(3_000, 3_000);
    try cli.writeAll(io, "GET /ping HTTP/1.1\r\nHost: local");
    sleepMs(io, 150);

    const stop_ns = monotonicNs(io);
    stop.store(true, .release);
    var buf: [512]u8 = undefined;
    const wire = readAllResponse(io, &cli, &buf);
    srv.join();
    const elapsed_ns = monotonicNs(io) - stop_ns;

    try std.testing.expect(done.load(.acquire));
    try std.testing.expect(std.mem.startsWith(u8, wire, "HTTP/1.1 503 Service Unavailable\r\n"));
    try std.testing.expect(elapsed_ns >= 150 * std.time.ns_per_ms);
    try std.testing.expect(elapsed_ns < 1_500 * std.time.ns_per_ms);
}

test "serveTlsListener serves TLS 1.3 sandboxedHtml, rejects TLS 1.2 downgrade, and enforces 413" {
    if (builtin.os.tag == .windows or !build_options.enable_tls) return;
    const io = std.testing.io;

    const AppCtx = struct {
        label: []const u8,
    };

    const pageHandler = struct {
        fn handle(ctx: *const http_server.RequestContext) http_server.Response {
            const st = ctx.appState(AppCtx) orelse return .{ .status = 500, .body = .{ .slice = "missing" } };
            const html = std.fmt.bufPrint(ctx.scratch, "<h1>{s}</h1>", .{st.label}) catch {
                return .{ .status = 500, .body = .{ .slice = "overflow" } };
            };
            return http_server.Response.sandboxedHtml(html, "default-src 'none'") catch .{ .status = 500, .body = .{ .slice = "hdr" } };
        }
    }.handle;

    const TestApp = http_server.Server(.{
        .routes = &.{
            .{ .method = .GET, .path = "/page", .handler = pageHandler },
        },
    });

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    var app: TestApp = .{};
    var app_ctx = AppCtx{ .label = "tls13-ok" };

    const ServerArgs = struct {
        io: std.Io,
        app: *TestApp,
        app_ctx: *AppCtx,
        listener: *core_io.os_driver.TcpListener,
    };

    const serverFn = struct {
        fn run(args: ServerArgs) void {
            serveTlsListener(args.io, TestApp, args.app, args.app_ctx, args.listener, .{
                .serve = .{
                    .max_requests = 3,
                    .max_body_bytes = 64,
                },
            }) catch {};
        }
    }.run;

    const srv_thread = try std.Thread.spawn(.{}, serverFn, .{ServerArgs{
        .io = io,
        .app = &app,
        .app_ctx = &app_ctx,
        .listener = &listener,
    }});
    defer srv_thread.join();

    // 1. TLS 1.3 request succeeds and returns sandboxedHtml headers.
    {
        const ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
        defer c.SSL_CTX_free(ctx);
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        const ssl = c.SSL_new(ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(ssl);
        try std.testing.expectEqual(@as(c_int, 1), c.SSL_set_fd(ssl, cli.handle()));
        try std.testing.expectEqual(@as(c_int, 1), c.SSL_connect(ssl));
        const req = "GET /page HTTP/1.1\r\nHost: localhost\r\n\r\n";
        try std.testing.expect(c.SSL_write(ssl, req.ptr, @intCast(req.len)) > 0);
        var buf: [1024]u8 = undefined;
        const n = c.SSL_read(ssl, &buf, @intCast(buf.len));
        try std.testing.expect(n > 0);
        const resp_wire = buf[0..@intCast(n)];
        try std.testing.expect(std.mem.indexOf(u8, resp_wire, "200 OK") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp_wire, "X-Content-Type-Options: nosniff\r\n") != null);
        try std.testing.expect(std.mem.endsWith(u8, resp_wire, "\r\n\r\n<h1>tls13-ok</h1>"));
    }

    // 2. TLS 1.2 downgrade attempt is rejected.
    {
        const ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
        defer c.SSL_CTX_free(ctx);
        _ = c.SSL_CTX_set_max_proto_version(ctx, c.TLS1_2_VERSION);
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        const ssl = c.SSL_new(ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(ssl);
        try std.testing.expectEqual(@as(c_int, 1), c.SSL_set_fd(ssl, cli.handle()));
        try std.testing.expect(c.SSL_connect(ssl) != 1);
    }

    // 3. Oversized Content-Length over TLS 1.3 -> 413 Payload Too Large.
    {
        const ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
        defer c.SSL_CTX_free(ctx);
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        const ssl = c.SSL_new(ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(ssl);
        try std.testing.expectEqual(@as(c_int, 1), c.SSL_set_fd(ssl, cli.handle()));
        try std.testing.expectEqual(@as(c_int, 1), c.SSL_connect(ssl));
        const req = "POST /page HTTP/1.1\r\nHost: localhost\r\nContent-Length: 99999\r\n\r\nhi";
        try std.testing.expect(c.SSL_write(ssl, req.ptr, @intCast(req.len)) > 0);
        var buf: [512]u8 = undefined;
        const n = c.SSL_read(ssl, &buf, @intCast(buf.len));
        try std.testing.expect(n > 0);
        try std.testing.expect(std.mem.indexOf(u8, buf[0..@intCast(n)], "413 Payload Too Large") != null);
    }
}

test "serveTlsPumpListener serves concurrent TLS 1.3 requests without blocking on slowloris peer" {
    if (builtin.os.tag == .windows or !build_options.enable_tls) return;
    const io = std.testing.io;

    const TestApp = http_server.Server(.{
        .routes = &.{
            .{
                .method = .GET,
                .path = "/pump",
                .handler = struct {
                    fn handle(_: *const http_server.RequestContext) http_server.Response {
                        return .{ .status = 200, .content_type = "text/plain", .body = .{ .slice = "serve-tls-pump-ok" } };
                    }
                }.handle,
            },
        },
    });

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    var app: TestApp = .{};
    const Args = struct {
        io: std.Io,
        app: *TestApp,
        listener: *core_io.os_driver.TcpListener,
    };
    const srv_thread = try std.Thread.spawn(.{}, struct {
        fn run(args: Args) void {
            serveTlsPumpListener(args.io, TestApp, args.app, null, args.listener, .{
                .serve = .{ .max_requests = 1, .read_timeout_ms = 2_000 },
            }) catch {};
        }
    }.run, .{Args{ .io = io, .app = &app, .listener = &listener }});
    defer {
        app.beginDrain();
        srv_thread.join();
    }

    // Open a stalled slowloris peer that sends nothing.
    var slow = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    defer slow.close(io);

    const ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
    defer c.SSL_CTX_free(ctx);
    var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    defer cli.close(io);
    cli.setTimeouts(3_000, 3_000);
    const ssl = c.SSL_new(ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(ssl);
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_set_fd(ssl, cli.handle()));
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_connect(ssl));
    const req = "GET /pump HTTP/1.1\r\nHost: localhost\r\n\r\n";
    try std.testing.expect(c.SSL_write(ssl, req.ptr, @intCast(req.len)) > 0);
    var buf: [512]u8 = undefined;
    const n = c.SSL_read(ssl, &buf, @intCast(buf.len));
    try std.testing.expect(n > 0);
    try std.testing.expect(std.mem.endsWith(u8, buf[0..@intCast(n)], "\r\n\r\nserve-tls-pump-ok"));
}
