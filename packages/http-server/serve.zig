//! serve: Reusable HTTP/1.1 and direct-TLS 1.3 listener runners with bounded body/header caps and graceful drain.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const build_options = @import("build_options");
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const pki = @import("pki");
const tls = @import("tls");
const http_server = @import("root.zig");

const c = http_wire.c_cores.c;

var global_serve_signal_draining: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);
var global_signal_reg_lock: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
var global_signal_active_listeners: u32 = 0;
var global_prev_sigterm: if (builtin.os.tag == .windows) void else std.posix.Sigaction = undefined;
var global_prev_sigint: if (builtin.os.tag == .windows) void else std.posix.Sigaction = undefined;
var test_spurious_poll_wakeups: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);

fn lockSignalReg() void {
    while (global_signal_reg_lock.cmpxchgWeak(0, 1, .acquire, .monotonic) != null) {
        std.atomic.spinLoopHint();
    }
}

fn unlockSignalReg() void {
    global_signal_reg_lock.store(0, .release);
}

fn handleServeShutdownSignal(_: std.posix.SIG) callconv(.c) void {
    global_serve_signal_draining.store(true, .release);
}

fn acquireServeShutdownSignals() void {
    lockSignalReg();
    defer unlockSignalReg();

    if (global_signal_active_listeners == 0) {
        global_serve_signal_draining.store(false, .release);
        if (comptime builtin.os.tag != .windows) {
            const act = std.posix.Sigaction{
                .handler = .{ .handler = handleServeShutdownSignal },
                .mask = std.posix.sigemptyset(),
                .flags = std.posix.SA.RESTART,
            };
            std.posix.sigaction(std.posix.SIG.TERM, &act, &global_prev_sigterm);
            std.posix.sigaction(std.posix.SIG.INT, &act, &global_prev_sigint);
        }
    }
    global_signal_active_listeners += 1;
}

fn releaseServeShutdownSignals() void {
    lockSignalReg();
    defer unlockSignalReg();

    assert(global_signal_active_listeners > 0);
    global_signal_active_listeners -= 1;
    if (global_signal_active_listeners == 0) {
        if (comptime builtin.os.tag != .windows) {
            std.posix.sigaction(std.posix.SIG.TERM, &global_prev_sigterm, null);
            std.posix.sigaction(std.posix.SIG.INT, &global_prev_sigint, null);
        }
    }
}

pub fn activeSignalListenerCount() u32 {
    lockSignalReg();
    defer unlockSignalReg();
    return global_signal_active_listeners;
}

/// Triggers the global `serveHttpPump` / `serveTlsPump` signal-drain flag (for tests or signal hooks).
pub fn triggerSignalDrain() void {
    global_serve_signal_draining.store(true, .release);
}

/// Waits up to `poll_ms` for `listener` to become readable so accept loops
/// can periodically re-check `app.draining` and `global_serve_signal_draining`.
fn waitListenerReadable(listener: *const core_io.os_driver.TcpListener, poll_ms: i32) bool {
    while (true) {
        const cur = test_spurious_poll_wakeups.load(.acquire);
        if (cur == 0) break;
        if (test_spurious_poll_wakeups.cmpxchgWeak(cur, cur - 1, .acq_rel, .acquire) == null) {
            return true;
        }
    }
    return listener.waitReadable(poll_ms);
}

/// Parses an IPv4 dotted-quad (`"0.0.0.0"`, `"127.0.0.1"`, `"localhost"`, `"*"`, `"::"`)
/// and port into a `core_io.Address`.
pub fn parseBindAddress(host: []const u8, port: u16) error{InvalidBindHost}!core_io.Address {
    const trimmed = std.mem.trim(u8, host, " \t[]");
    if (std.mem.eql(u8, trimmed, "0.0.0.0") or
        std.mem.eql(u8, trimmed, "*") or
        std.mem.eql(u8, trimmed, "::") or
        std.mem.eql(u8, trimmed, "0:0:0:0:0:0:0:0"))
    {
        return .{ .ip_v4 = .{ 0, 0, 0, 0 }, .port = port };
    }
    if (std.ascii.eqlIgnoreCase(trimmed, "localhost") or std.mem.eql(u8, trimmed, "::1")) {
        return .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port };
    }
    var octets: [4]u8 = undefined;
    var it = std.mem.splitScalar(u8, trimmed, '.');
    var idx: usize = 0;
    while (it.next()) |part| : (idx += 1) {
        if (idx >= 4 or part.len == 0) return error.InvalidBindHost;
        octets[idx] = std.fmt.parseInt(u8, part, 10) catch return error.InvalidBindHost;
    }
    if (idx != 4) return error.InvalidBindHost;
    return .{ .ip_v4 = octets, .port = port };
}

pub const ServeConfig = struct {
    bind_addr: core_io.Address = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 8080 },
    bind_host: ?[]const u8 = null,
    backlog: u31 = 128,
    max_requests: u32 = 0,
    read_buf_bytes: u32 = 64 * 1024,
    write_buf_bytes: u32 = 64 * 1024,
    scratch_buf_bytes: u32 = 16 * 1024,
    max_body_bytes: u32 = 48 * 1024,
    /// Per-read idle timeout in milliseconds (`0` disables the per-read timeout on
    /// `serveHttp1*` / `serveTls*`; pump listeners `serveHttpPump*` / `serveTlsPump*`
    /// clamp `read_timeout_ms` to at least `1_000` ms as a sliding idle timeout).
    read_timeout_ms: u32 = 5_000,
    /// Per-write idle timeout in milliseconds (`0` disables the per-write timeout on
    /// `serveHttp1*` / `serveTls*`).
    write_timeout_ms: u32 = 15_000,
    /// Overall wall-clock deadline in milliseconds for reading a request head and body.
    /// When `null` (default): disabled on single-connection listeners (`serveHttp1*` / `serveTls*`),
    /// and defaults to `30_000` ms on pump listeners (`serveHttpPump*` / `serveTlsPump*`).
    /// When `0`: explicitly disables the overall read/request deadline on all listeners.
    /// When positive: bounds the TLS handshake + HTTP/1.1 read on single-connection listeners,
    /// and sets `request_timeout_ns` (per-phase handshake and request read budgets) on pump listeners.
    total_read_timeout_ms: ?u32 = null,
    /// Optional overall socket-write deadline in milliseconds for writing an entire HTTP/1.1
    /// response (excluding `.stream` producer `nextFn` wait time). `0` (default) disables the
    /// overall deadline and enforces only per-write `write_timeout_ms`. Applies to
    /// `serveHttp1*` / `serveTls*`; ignored by pump listeners.
    total_write_timeout_ms: u32 = 0,
    handle_signals: bool = false,
    drain_grace_ms: u32 = 5_000,
    /// Optional caller-supplied buffers for >64 KiB request bodies or responses
    /// (e.g. multimodal/vision base64 payloads up to 32 MiB).
    external_read_buf: ?[]u8 = null,
    external_write_buf: ?[]u8 = null,
    external_scratch_buf: ?[]u8 = null,

    pub fn resolveBindAddress(self: ServeConfig) error{InvalidBindHost}!core_io.Address {
        if (self.bind_host) |h| {
            return parseBindAddress(h, self.bind_addr.port);
        }
        return self.bind_addr;
    }
};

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

fn isBodylessStatus(status: u16) bool {
    return (status >= 100 and status < 200) or status == 204 or status == 304;
}

fn forbidsContentLengthHeader(status: u16) bool {
    return (status >= 100 and status < 200) or status == 204;
}

fn hasExplicitContentLength(resp: *const http_server.Response) bool {
    for (resp.headerSlice()) |hdr| {
        if (std.ascii.eqlIgnoreCase(hdr.name, "Content-Length")) return true;
    }
    return false;
}

fn releaseResponseBodyIfStream(resp: *const http_server.Response) void {
    if (resp.body == .stream) {
        if (resp.body.stream.releaseFn) |rel| rel(resp.body.stream.ctx);
    }
}

fn isHeadRequestBytes(raw_req: []const u8) bool {
    return raw_req.len >= 5 and std.mem.eql(u8, raw_req[0..5], "HEAD ");
}

fn slicesOverlap(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const a_end = a_start + a.len;
    const b_start = @intFromPtr(b.ptr);
    const b_end = b_start + b.len;
    return a_start < b_end and b_start < a_end;
}

/// Formats an HTTP/1.1 response head (for `.empty`, `.slice`, `.file_region`, or chunked `.stream`).
/// Per RFC 9110 §8.6 and RFC 9112 §6.1, omits `Content-Length` and `Transfer-Encoding` on `1xx`, `204`,
/// and empty `304` responses, and allows `304` with a positive `.slice` or `.file_region` (or explicit
/// `Content-Length` header) to advertise the selected representation's `Content-Length` without sending a body.
pub fn formatHttp1ResponseHead(resp: *const http_server.Response, out_buf: []u8) FormatError![]const u8 {
    assert(resp.header_count <= http_server.response_headers_max);
    var pos: usize = 0;
    const explicit_cl = !forbidsContentLengthHeader(resp.status) and hasExplicitContentLength(resp);

    const head = if (forbidsContentLengthHeader(resp.status))
        std.fmt.bufPrint(
            out_buf[pos..],
            "HTTP/1.1 {d} {s}\r\nConnection: close\r\n",
            .{ resp.status, statusReason(resp.status) },
        ) catch return error.BufferTooSmall
    else if (resp.status == 304) switch (resp.body) {
        .empty, .stream => std.fmt.bufPrint(
            out_buf[pos..],
            "HTTP/1.1 {d} {s}\r\nConnection: close\r\n",
            .{ resp.status, statusReason(resp.status) },
        ) catch return error.BufferTooSmall,
        .slice => |s| if (s.len == 0 or explicit_cl)
            std.fmt.bufPrint(
                out_buf[pos..],
                "HTTP/1.1 {d} {s}\r\nConnection: close\r\n",
                .{ resp.status, statusReason(resp.status) },
            ) catch return error.BufferTooSmall
        else
            std.fmt.bufPrint(
                out_buf[pos..],
                "HTTP/1.1 {d} {s}\r\nContent-Length: {d}\r\nConnection: close\r\n",
                .{ resp.status, statusReason(resp.status), s.len },
            ) catch return error.BufferTooSmall,
        .file_region => |fr| if (fr.len == 0 or explicit_cl)
            std.fmt.bufPrint(
                out_buf[pos..],
                "HTTP/1.1 {d} {s}\r\nConnection: close\r\n",
                .{ resp.status, statusReason(resp.status) },
            ) catch return error.BufferTooSmall
        else
            std.fmt.bufPrint(
                out_buf[pos..],
                "HTTP/1.1 {d} {s}\r\nContent-Length: {d}\r\nConnection: close\r\n",
                .{ resp.status, statusReason(resp.status), fr.len },
            ) catch return error.BufferTooSmall,
    } else switch (resp.body) {
        .empty => std.fmt.bufPrint(
            out_buf[pos..],
            "HTTP/1.1 {d} {s}\r\nContent-Length: 0\r\nConnection: close\r\n",
            .{ resp.status, statusReason(resp.status) },
        ) catch return error.BufferTooSmall,
        .slice => |s| std.fmt.bufPrint(
            out_buf[pos..],
            "HTTP/1.1 {d} {s}\r\nContent-Length: {d}\r\nConnection: close\r\n",
            .{ resp.status, statusReason(resp.status), s.len },
        ) catch return error.BufferTooSmall,
        .file_region => |fr| std.fmt.bufPrint(
            out_buf[pos..],
            "HTTP/1.1 {d} {s}\r\nContent-Length: {d}\r\nConnection: close\r\n",
            .{ resp.status, statusReason(resp.status), fr.len },
        ) catch return error.BufferTooSmall,
        .stream => std.fmt.bufPrint(
            out_buf[pos..],
            "HTTP/1.1 {d} {s}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n",
            .{ resp.status, statusReason(resp.status) },
        ) catch return error.BufferTooSmall,
    };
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
        if (std.ascii.eqlIgnoreCase(hdr.name, "Transfer-Encoding")) continue;
        if (std.ascii.eqlIgnoreCase(hdr.name, "Content-Length") and resp.status != 304) continue;
        try appendBytes(out_buf, &pos, hdr.name);
        try appendBytes(out_buf, &pos, ": ");
        try appendBytes(out_buf, &pos, hdr.value);
        try appendBytes(out_buf, &pos, "\r\n");
    }

    try appendBytes(out_buf, &pos, "\r\n");
    return out_buf[0..pos];
}

/// Formats an HTTP/1.1 response into caller-owned `out_buf` with zero heap allocation.
/// Rejects CR/LF/NUL bytes in `content_type` and custom headers to prevent response splitting.
pub fn formatHttp1Response(resp: *const http_server.Response, out_buf: []u8) FormatError![]const u8 {
    const body_bytes: []const u8 = if (isBodylessStatus(resp.status))
        ""
    else switch (resp.body) {
        .empty => "",
        .slice => |s| s,
        .file_region, .stream => return error.UnsupportedBodySource,
    };

    const head = try formatHttp1ResponseHead(resp, out_buf);
    var pos: usize = head.len;
    try appendBytes(out_buf, &pos, body_bytes);
    return out_buf[0..pos];
}

fn writePlainAll(
    io: std.Io,
    stream: *const core_io.os_driver.TcpStream,
    data: []const u8,
    write_timeout_ms: u32,
    total_deadline_ns: ?i96,
) bool {
    if (data.len == 0) return true;
    if (!stream.setNonBlocking()) return false;

    var written: usize = 0;
    var per_op_dl = computeDeadlineFromTimeoutMs(io, write_timeout_ms);
    while (written < data.len) {
        if (total_deadline_ns) |dl| {
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return false;
        }
        switch (stream.sendNonBlocking(data[written..])) {
            .bytes => |n| {
                if (total_deadline_ns) |dl| {
                    if (std.Io.Clock.awake.now(io).nanoseconds > dl) return false;
                }
                written += n;
                per_op_dl = computeDeadlineFromTimeoutMs(io, write_timeout_ms);
            },
            .would_block => {
                const eff_dl = combineDeadlines(total_deadline_ns, per_op_dl);
                if (!waitStreamReady(io, stream, false, true, eff_dl)) return false;
            },
            .err => return false,
        }
    }
    if (total_deadline_ns) |dl| {
        if (std.Io.Clock.awake.now(io).nanoseconds > dl) return false;
    }
    return written == data.len;
}

fn writePlainStreamSlice(
    io: std.Io,
    stream: *const core_io.os_driver.TcpStream,
    data: []const u8,
    write_timeout_ms: u32,
    write_budget_ns: *?i96,
) bool {
    const start_ns: i96 = if (write_budget_ns.* != null) std.Io.Clock.awake.now(io).nanoseconds else 0;
    const burst_dl: ?i96 = if (write_budget_ns.*) |rem| blk: {
        if (rem <= 0) return false;
        break :blk start_ns + rem;
    } else null;
    const ok = writePlainAll(io, stream, data, write_timeout_ms, burst_dl);
    if (write_budget_ns.*) |*rem| {
        const elapsed = @max(@as(i96, 0), std.Io.Clock.awake.now(io).nanoseconds - start_ns);
        rem.* = @max(@as(i96, 0), rem.* - elapsed);
    }
    return ok;
}

fn writeTlsStreamSlice(
    io: std.Io,
    tls_sess: *TlsBioSession,
    data: []const u8,
    write_timeout_ms: u32,
    write_budget_ns: *?i96,
) bool {
    const start_ns: i96 = if (write_budget_ns.* != null) std.Io.Clock.awake.now(io).nanoseconds else 0;
    const burst_dl: ?i96 = if (write_budget_ns.*) |rem| blk: {
        if (rem <= 0) return false;
        break :blk start_ns + rem;
    } else null;
    const ok = writeTlsAll(io, tls_sess, data, write_timeout_ms, burst_dl);
    if (write_budget_ns.*) |*rem| {
        const elapsed = @max(@as(i96, 0), std.Io.Clock.awake.now(io).nanoseconds - start_ns);
        rem.* = @max(@as(i96, 0), rem.* - elapsed);
    }
    return ok;
}

fn writeHttp1Response(
    io: std.Io,
    stream: *const core_io.os_driver.TcpStream,
    resp_in: *const http_server.Response,
    suppress_body: bool,
    write_slice: []u8,
    write_timeout_ms: u32,
    total_write_timeout_ms: u32,
) void {
    const total_deadline_ns = computeDeadlineFromTimeoutMs(io, total_write_timeout_ms);
    if (resp_in.status >= 100 and resp_in.status < 200) {
        releaseResponseBodyIfStream(resp_in);
        const err_wire = if (suppress_body)
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\n"
        else
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\ninternal error";
        _ = writePlainAll(io, stream, err_wire, write_timeout_ms, total_deadline_ns);
        return;
    }
    const resp = resp_in;
    if (suppress_body or isBodylessStatus(resp.status)) {
        defer releaseResponseBodyIfStream(resp);
        const head = formatHttp1ResponseHead(resp, write_slice) catch {
            const err_wire = if (suppress_body)
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\n"
            else
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\ninternal error";
            _ = writePlainAll(io, stream, err_wire, write_timeout_ms, total_deadline_ns);
            return;
        };
        _ = writePlainAll(io, stream, head, write_timeout_ms, total_deadline_ns);
        return;
    }
    switch (resp.body) {
        .empty => {
            const head = formatHttp1ResponseHead(resp, write_slice) catch {
                _ = writePlainAll(io, stream, "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\ninternal error", write_timeout_ms, total_deadline_ns);
                return;
            };
            _ = writePlainAll(io, stream, head, write_timeout_ms, total_deadline_ns);
        },
        .slice => |s| {
            var overlap_head_buf: [12 * 1024]u8 = undefined;
            const head_dst = if (slicesOverlap(s, write_slice)) &overlap_head_buf else write_slice;
            const head = formatHttp1ResponseHead(resp, head_dst) catch {
                _ = writePlainAll(io, stream, "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\ninternal error", write_timeout_ms, total_deadline_ns);
                return;
            };
            if (s.len > 0 and head.len + s.len <= head_dst.len and !slicesOverlap(s, head_dst)) {
                @memcpy(head_dst[head.len .. head.len + s.len], s);
                _ = writePlainAll(io, stream, head_dst[0 .. head.len + s.len], write_timeout_ms, total_deadline_ns);
            } else {
                if (!writePlainAll(io, stream, head, write_timeout_ms, total_deadline_ns)) return;
                if (s.len > 0) {
                    _ = writePlainAll(io, stream, s, write_timeout_ms, total_deadline_ns);
                }
            }
        },
        .file_region => |fr| {
            if (comptime builtin.os.tag == .windows) {
                if (fr.len > 0) {
                    _ = writePlainAll(io, stream, "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\ninternal error", write_timeout_ms, total_deadline_ns);
                    return;
                }
            }
            const head = formatHttp1ResponseHead(resp, write_slice) catch {
                _ = writePlainAll(io, stream, "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\ninternal error", write_timeout_ms, total_deadline_ns);
                return;
            };
            if (!writePlainAll(io, stream, head, write_timeout_ms, total_deadline_ns)) return;
            if (comptime builtin.os.tag != .windows) {
                var off: u64 = fr.offset;
                var rem: u64 = fr.len;
                var fbuf: [8192]u8 = undefined;
                while (rem > 0) {
                    const to_read: usize = @intCast(@min(rem, fbuf.len));
                    const rc = std.posix.system.pread(fr.fd, &fbuf, to_read, @intCast(off));
                    const r: isize = @bitCast(rc);
                    if (r < 0 and std.posix.errno(rc) == .INTR) continue;
                    if (r <= 0) break;
                    const n: usize = @intCast(r);
                    if (!writePlainAll(io, stream, fbuf[0..n], write_timeout_ms, total_deadline_ns)) break;
                    off += n;
                    rem -= n;
                }
            }
        },
        .stream => |st| {
            defer if (st.releaseFn) |rel| rel(st.ctx);
            var write_budget_ns: ?i96 = if (total_write_timeout_ms > 0)
                @as(i96, total_write_timeout_ms) * 1_000_000
            else
                null;
            const head = formatHttp1ResponseHead(resp, write_slice) catch {
                _ = writePlainStreamSlice(io, stream, "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\ninternal error", write_timeout_ms, &write_budget_ns);
                return;
            };
            if (!writePlainStreamSlice(io, stream, head, write_timeout_ms, &write_budget_ns)) return;

            var chunk_payload: [4096]u8 = undefined;
            var chunk_hdr: [32]u8 = undefined;
            var finished_cleanly = false;
            while (true) {
                const maybe_n = st.nextFn(st.ctx, &chunk_payload) catch break;
                const n = maybe_n orelse {
                    finished_cleanly = true;
                    break;
                };
                if (n == 0) {
                    finished_cleanly = true;
                    break;
                }
                if (n > chunk_payload.len) break;
                const hdr = std.fmt.bufPrint(&chunk_hdr, "{x}\r\n", .{n}) catch break;
                if (!writePlainStreamSlice(io, stream, hdr, write_timeout_ms, &write_budget_ns)) break;
                if (!writePlainStreamSlice(io, stream, chunk_payload[0..n], write_timeout_ms, &write_budget_ns)) break;
                if (!writePlainStreamSlice(io, stream, "\r\n", write_timeout_ms, &write_budget_ns)) break;
            }
            if (finished_cleanly) {
                _ = writePlainStreamSlice(io, stream, "0\r\n\r\n", write_timeout_ms, &write_budget_ns);
            }
        },
    }
}

fn writeTlsHttp1Response(
    io: std.Io,
    tls_sess: *TlsBioSession,
    resp_in: *const http_server.Response,
    suppress_body: bool,
    write_slice: []u8,
    write_timeout_ms: u32,
    total_write_timeout_ms: u32,
) void {
    const total_deadline_ns = computeDeadlineFromTimeoutMs(io, total_write_timeout_ms);
    if (resp_in.status >= 100 and resp_in.status < 200) {
        releaseResponseBodyIfStream(resp_in);
        const err_wire = if (suppress_body)
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\n"
        else
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\ninternal error";
        _ = writeTlsAll(io, tls_sess, err_wire, write_timeout_ms, total_deadline_ns);
        return;
    }
    const resp = resp_in;
    if (suppress_body or isBodylessStatus(resp.status)) {
        defer releaseResponseBodyIfStream(resp);
        const head = formatHttp1ResponseHead(resp, write_slice) catch {
            const err_wire = if (suppress_body)
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\n"
            else
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\ninternal error";
            _ = writeTlsAll(io, tls_sess, err_wire, write_timeout_ms, total_deadline_ns);
            return;
        };
        _ = writeTlsAll(io, tls_sess, head, write_timeout_ms, total_deadline_ns);
        return;
    }
    switch (resp.body) {
        .empty => {
            const head = formatHttp1ResponseHead(resp, write_slice) catch {
                _ = writeTlsAll(io, tls_sess, "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\ninternal error", write_timeout_ms, total_deadline_ns);
                return;
            };
            _ = writeTlsAll(io, tls_sess, head, write_timeout_ms, total_deadline_ns);
        },
        .slice => |s| {
            var overlap_head_buf: [12 * 1024]u8 = undefined;
            const head_dst = if (slicesOverlap(s, write_slice)) &overlap_head_buf else write_slice;
            const head = formatHttp1ResponseHead(resp, head_dst) catch {
                _ = writeTlsAll(io, tls_sess, "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\ninternal error", write_timeout_ms, total_deadline_ns);
                return;
            };
            if (s.len > 0 and head.len + s.len <= head_dst.len and !slicesOverlap(s, head_dst)) {
                @memcpy(head_dst[head.len .. head.len + s.len], s);
                _ = writeTlsAll(io, tls_sess, head_dst[0 .. head.len + s.len], write_timeout_ms, total_deadline_ns);
            } else {
                if (!writeTlsAll(io, tls_sess, head, write_timeout_ms, total_deadline_ns)) return;
                if (s.len > 0) {
                    _ = writeTlsAll(io, tls_sess, s, write_timeout_ms, total_deadline_ns);
                }
            }
        },
        .file_region => |fr| {
            if (comptime builtin.os.tag == .windows) {
                if (fr.len > 0) {
                    _ = writeTlsAll(io, tls_sess, "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\ninternal error", write_timeout_ms, total_deadline_ns);
                    return;
                }
            }
            const head = formatHttp1ResponseHead(resp, write_slice) catch {
                _ = writeTlsAll(io, tls_sess, "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\ninternal error", write_timeout_ms, total_deadline_ns);
                return;
            };
            if (!writeTlsAll(io, tls_sess, head, write_timeout_ms, total_deadline_ns)) return;
            if (comptime builtin.os.tag != .windows) {
                var off: u64 = fr.offset;
                var rem: u64 = fr.len;
                var fbuf: [8192]u8 = undefined;
                while (rem > 0) {
                    const to_read: usize = @intCast(@min(rem, fbuf.len));
                    const rc = std.posix.system.pread(fr.fd, &fbuf, to_read, @intCast(off));
                    const r: isize = @bitCast(rc);
                    if (r < 0 and std.posix.errno(rc) == .INTR) continue;
                    if (r <= 0) break;
                    const n: usize = @intCast(r);
                    if (!writeTlsAll(io, tls_sess, fbuf[0..n], write_timeout_ms, total_deadline_ns)) break;
                    off += n;
                    rem -= n;
                }
            }
        },
        .stream => |st| {
            defer if (st.releaseFn) |rel| rel(st.ctx);
            var write_budget_ns: ?i96 = if (total_write_timeout_ms > 0)
                @as(i96, total_write_timeout_ms) * 1_000_000
            else
                null;
            const head = formatHttp1ResponseHead(resp, write_slice) catch {
                _ = writeTlsStreamSlice(io, tls_sess, "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\ninternal error", write_timeout_ms, &write_budget_ns);
                return;
            };
            if (!writeTlsStreamSlice(io, tls_sess, head, write_timeout_ms, &write_budget_ns)) return;

            var chunk_payload: [4096]u8 = undefined;
            var chunk_hdr: [32]u8 = undefined;
            var finished_cleanly = false;
            while (true) {
                const maybe_n = st.nextFn(st.ctx, &chunk_payload) catch break;
                const n = maybe_n orelse {
                    finished_cleanly = true;
                    break;
                };
                if (n == 0) {
                    finished_cleanly = true;
                    break;
                }
                if (n > chunk_payload.len) break;
                const hdr = std.fmt.bufPrint(&chunk_hdr, "{x}\r\n", .{n}) catch break;
                if (!writeTlsStreamSlice(io, tls_sess, hdr, write_timeout_ms, &write_budget_ns)) break;
                if (!writeTlsStreamSlice(io, tls_sess, chunk_payload[0..n], write_timeout_ms, &write_budget_ns)) break;
                if (!writeTlsStreamSlice(io, tls_sess, "\r\n", write_timeout_ms, &write_budget_ns)) break;
            }
            if (finished_cleanly) {
                _ = writeTlsStreamSlice(io, tls_sess, "0\r\n\r\n", write_timeout_ms, &write_budget_ns);
            }
        },
    }
}

const ReadOutcome = union(enum) {
    ok: []const u8,
    payload_too_large,
    bad_request,
};

fn stepChunkedInPlace(
    dec: *http_wire.ChunkedDecoder,
    read_buf: []u8,
    body_offset: usize,
    total: usize,
    raw_offset: *usize,
    write_len: *usize,
    max_body_bytes: u32,
) union(enum) { incomplete, ok: usize, payload_too_large, bad_request } {
    const encoded = read_buf[body_offset..total];
    var tmp: [4096]u8 = undefined;

    while (!dec.isDone()) {
        if (raw_offset.* >= encoded.len) {
            return if (total >= read_buf.len) .payload_too_large else .incomplete;
        }
        const avail_out = @min(tmp.len, @as(usize, max_body_bytes) + 1 -| write_len.*);
        const res = dec.feed(encoded[raw_offset.*..], tmp[0..avail_out]) catch return .bad_request;
        if (res.consumed == 0 and res.written == 0 and !dec.isDone()) {
            return if (total >= read_buf.len) .payload_too_large else .incomplete;
        }
        if (write_len.* + res.written > max_body_bytes) return .payload_too_large;
        raw_offset.* += res.consumed;
        if (res.written > 0) {
            assert(write_len.* + res.written <= raw_offset.*);
            std.mem.copyForwards(
                u8,
                read_buf[body_offset + write_len.* .. body_offset + write_len.* + res.written],
                tmp[0..res.written],
            );
            write_len.* += res.written;
        }
    }

    if (raw_offset.* != encoded.len) return .bad_request;
    // Copy decoded payload into a temporary slice if header length shrinks/grows slightly,
    // or shift payload cleanly after normalizing Transfer-Encoding -> Content-Length.
    if (body_offset >= 4 and body_offset <= http_wire.header_bytes_max) {
        const raw_head = read_buf[0 .. body_offset - 4];
        var head_tmp: [http_wire.header_bytes_max]u8 = undefined;
        var pos: usize = 0;
        var lines = std.mem.splitSequence(u8, raw_head, "\r\n");
        if (lines.next()) |req_line| {
            if (pos + req_line.len + 2 <= head_tmp.len) {
                @memcpy(head_tmp[pos .. pos + req_line.len], req_line);
                pos += req_line.len;
                @memcpy(head_tmp[pos .. pos + 2], "\r\n");
                pos += 2;
                var ok_hdr = true;
                while (lines.next()) |line| {
                    if (line.len == 0) continue;
                    if (std.mem.indexOfScalar(u8, line, ':')) |colon| {
                        const hname = std.mem.trim(u8, line[0..colon], " \t");
                        if (std.ascii.eqlIgnoreCase(hname, "transfer-encoding") or
                            std.ascii.eqlIgnoreCase(hname, "content-length"))
                        {
                            continue;
                        }
                    }
                    if (pos + line.len + 2 > head_tmp.len) {
                        ok_hdr = false;
                        break;
                    }
                    @memcpy(head_tmp[pos .. pos + line.len], line);
                    pos += line.len;
                    @memcpy(head_tmp[pos .. pos + 2], "\r\n");
                    pos += 2;
                }
                if (ok_hdr) {
                    if (std.fmt.bufPrint(head_tmp[pos..], "Content-Length: {d}\r\n\r\n", .{write_len.*})) |cl_line| {
                        pos += cl_line.len;
                        if (pos + write_len.* <= read_buf.len) {
                            if (pos < body_offset) {
                                std.mem.copyForwards(u8, read_buf[pos .. pos + write_len.*], read_buf[body_offset .. body_offset + write_len.*]);
                            } else if (pos > body_offset) {
                                std.mem.copyBackwards(u8, read_buf[pos .. pos + write_len.*], read_buf[body_offset .. body_offset + write_len.*]);
                            }
                            @memcpy(read_buf[0..pos], head_tmp[0..pos]);
                            return .{ .ok = pos + write_len.* };
                        }
                    } else |_| {}
                }
            }
        }
    }
    return .{ .ok = body_offset + write_len.* };
}

fn computeDeadlineFromTimeoutMs(io: std.Io, timeout_ms: u32) ?i96 {
    if (timeout_ms == 0) return null;
    const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
    return now_ns + (@as(i96, timeout_ms) * std.time.ns_per_ms);
}

fn combineDeadlines(a: ?i96, b: ?i96) ?i96 {
    if (a) |da| {
        if (b) |db| return @min(da, db);
        return da;
    }
    return b;
}

fn waitStreamReady(
    io: std.Io,
    stream: *const core_io.os_driver.TcpStream,
    want_read: bool,
    want_write: bool,
    step_deadline_ns: ?i96,
) bool {
    stream.waitReady(io, want_read, want_write, step_deadline_ns, null) catch return false;
    return true;
}

const TlsBioSession = if (build_options.enable_tls) struct {
    stream: *const core_io.os_driver.TcpStream,
    ssl: *c.SSL,
    net_bio: *c.BIO,
    peer_eof: bool = false,
    rx_err: bool = false,
    tx_stash: [4096]u8 = undefined,
    tx_stash_off: usize = 0,
    tx_stash_len: usize = 0,

    const bio_buf_bytes: usize = 32 * 1024;

    fn init(stream: *const core_io.os_driver.TcpStream, ssl: *c.SSL) ?@This() {
        var int_bio: ?*c.BIO = null;
        var net_bio_opt: ?*c.BIO = null;
        if (c.BIO_new_bio_pair(&int_bio, bio_buf_bytes, &net_bio_opt, bio_buf_bytes) != 1) {
            return null;
        }
        const net_bio = net_bio_opt orelse return null;
        c.SSL_set_bio(ssl, int_bio, int_bio);
        return .{
            .stream = stream,
            .ssl = ssl,
            .net_bio = net_bio,
        };
    }

    fn deinit(self: *@This()) void {
        _ = c.BIO_free(self.net_bio);
    }

    fn pullAvailableCiphertext(self: *@This()) ?bool {
        var moved = false;
        var raw_buf: [16 * 1024]u8 = undefined;
        while (!self.peer_eof and !self.rx_err) {
            const space = c.BIO_ctrl_get_write_guarantee(self.net_bio);
            if (space == 0) break;
            const cap = @min(raw_buf.len, space);
            switch (self.stream.recvNonBlocking(raw_buf[0..cap])) {
                .bytes => |n| {
                    if (n == 0) break;
                    const w = c.BIO_write(self.net_bio, &raw_buf, @intCast(n));
                    if (w <= 0 or @as(usize, @intCast(w)) != n) return null;
                    moved = true;
                },
                .would_block => break,
                .eof => {
                    self.peer_eof = true;
                    _ = c.BIO_shutdown_wr(self.net_bio);
                    break;
                },
                .err => {
                    // Defer surfacing ECONNRESET/socket errors until any ciphertext already
                    // buffered in net_bio has been decrypted by SSL_read (critical on BSD/macOS
                    // when a peer closes with unread bytes after sending an early error response).
                    self.rx_err = true;
                    _ = c.BIO_shutdown_wr(self.net_bio);
                    break;
                },
            }
        }
        return moved;
    }

    fn tryFlushNetBioNonBlocking(self: *@This()) void {
        while (self.tx_stash_off < self.tx_stash_len) {
            switch (self.stream.sendNonBlocking(self.tx_stash[self.tx_stash_off..self.tx_stash_len])) {
                .bytes => |sent| self.tx_stash_off += sent,
                .would_block, .err => return,
            }
        }
        self.tx_stash_off = 0;
        self.tx_stash_len = 0;

        while (c.BIO_ctrl_pending(self.net_bio) > 0) {
            const n = c.BIO_read(self.net_bio, &self.tx_stash, self.tx_stash.len);
            if (n <= 0) break;
            self.tx_stash_off = 0;
            self.tx_stash_len = @intCast(n);
            while (self.tx_stash_off < self.tx_stash_len) {
                switch (self.stream.sendNonBlocking(self.tx_stash[self.tx_stash_off..self.tx_stash_len])) {
                    .bytes => |sent| self.tx_stash_off += sent,
                    .would_block, .err => return,
                }
            }
            self.tx_stash_off = 0;
            self.tx_stash_len = 0;
        }
    }

    fn flushNetBio(
        self: *@This(),
        io: std.Io,
        write_timeout_ms: u32,
        total_deadline_ns: ?i96,
    ) bool {
        if (self.tx_stash_off < self.tx_stash_len) {
            if (!writePlainAll(io, self.stream, self.tx_stash[self.tx_stash_off..self.tx_stash_len], write_timeout_ms, total_deadline_ns)) return false;
            self.tx_stash_off = 0;
            self.tx_stash_len = 0;
        }
        var out_buf: [16 * 1024]u8 = undefined;
        while (c.BIO_ctrl_pending(self.net_bio) > 0) {
            const n = c.BIO_read(self.net_bio, &out_buf, out_buf.len);
            if (n <= 0) break;
            if (!writePlainAll(io, self.stream, out_buf[0..@intCast(n)], write_timeout_ms, total_deadline_ns)) return false;
        }
        return true;
    }

    fn acceptHandshake(
        self: *@This(),
        io: std.Io,
        read_timeout_ms: u32,
        write_timeout_ms: u32,
        total_deadline_ns: ?i96,
    ) bool {
        if (!self.stream.setNonBlocking()) return false;
        var per_read_dl = computeDeadlineFromTimeoutMs(io, read_timeout_ms);
        while (true) {
            if (total_deadline_ns) |dl| {
                if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return false;
            }
            const rc = c.SSL_accept(self.ssl);
            if (!self.flushNetBio(io, write_timeout_ms, total_deadline_ns)) return false;
            if (rc == 1) return true;
            const ssl_err = c.SSL_get_error(self.ssl, rc);
            if (ssl_err == c.SSL_ERROR_WANT_WRITE) continue;
            if (ssl_err == c.SSL_ERROR_WANT_READ) {
                const pulled = self.pullAvailableCiphertext() orelse return false;
                if (pulled) {
                    per_read_dl = computeDeadlineFromTimeoutMs(io, read_timeout_ms);
                    continue;
                }
                if (self.peer_eof or self.rx_err) return false;
                const step_dl = combineDeadlines(total_deadline_ns, per_read_dl);
                if (!waitStreamReady(io, self.stream, true, false, step_dl)) return false;
                const pulled_after = self.pullAvailableCiphertext() orelse return false;
                if (pulled_after) {
                    per_read_dl = computeDeadlineFromTimeoutMs(io, read_timeout_ms);
                }
                continue;
            }
            return false;
        }
    }

    fn shutdownBestEffort(self: *@This()) void {
        _ = c.SSL_shutdown(self.ssl);
        while (self.tx_stash_off < self.tx_stash_len) {
            switch (self.stream.sendNonBlocking(self.tx_stash[self.tx_stash_off..self.tx_stash_len])) {
                .bytes => |sent| self.tx_stash_off += sent,
                .would_block, .err => return,
            }
        }
        self.tx_stash_off = 0;
        self.tx_stash_len = 0;
        var out_buf: [4096]u8 = undefined;
        while (c.BIO_ctrl_pending(self.net_bio) > 0) {
            const n = c.BIO_read(self.net_bio, &out_buf, out_buf.len);
            if (n <= 0) break;
            var off: usize = 0;
            const total_n: usize = @intCast(n);
            while (off < total_n) {
                switch (self.stream.sendNonBlocking(out_buf[off..total_n])) {
                    .bytes => |sent| off += sent,
                    .would_block, .err => return,
                }
            }
        }
    }
} else struct {};

fn readHttp1Request(
    io: std.Io,
    stream: *const core_io.os_driver.TcpStream,
    read_buf: []u8,
    max_body_bytes: u32,
    read_timeout_ms: u32,
    total_read_timeout_ms: u32,
) ReadOutcome {
    assert(read_buf.len >= http_wire.header_bytes_max);

    if (!stream.setNonBlocking()) return .bad_request;
    const total_deadline_ns = computeDeadlineFromTimeoutMs(io, total_read_timeout_ms);

    var total: usize = 0;
    var expected_total: ?usize = null;
    var is_chunked = false;
    var body_offset: usize = 0;
    var chunk_dec = http_wire.ChunkedDecoder{};
    var chunk_raw_offset: usize = 0;
    var chunk_write_len: usize = 0;
    var per_op_dl = computeDeadlineFromTimeoutMs(io, read_timeout_ms);

    while (true) {
        if (total_deadline_ns) |dl| {
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) break;
        }
        if (total >= read_buf.len) break;

        const n: usize = switch (stream.recvNonBlocking(read_buf[total..])) {
            .bytes => |got| got,
            .would_block => {
                const eff_dl = combineDeadlines(total_deadline_ns, per_op_dl);
                if (!waitStreamReady(io, stream, true, false, eff_dl)) return .bad_request;
                continue;
            },
            .eof => break,
            .err => return .bad_request,
        };
        if (total_deadline_ns) |dl| {
            if (std.Io.Clock.awake.now(io).nanoseconds > dl) return .bad_request;
        }
        total += n;
        per_op_dl = computeDeadlineFromTimeoutMs(io, read_timeout_ms);

        if (expected_total == null and !is_chunked) {
            const head_slice = read_buf[0..@min(total, http_wire.header_bytes_max)];
            const parsed = http_wire.parseHttp1Head(head_slice) catch |err| switch (err) {
                error.Incomplete => continue,
                else => return .{ .ok = read_buf[0..total] },
            };
            body_offset = parsed.body_offset;
            if (parsed.chunked) {
                is_chunked = true;
            } else {
                const cl = parsed.content_length orelse 0;
                if (cl > max_body_bytes or @as(u64, parsed.body_offset) + cl > read_buf.len) {
                    return .payload_too_large;
                }
                expected_total = @as(usize, parsed.body_offset) + @as(usize, @intCast(cl));
            }
        }

        if (is_chunked) {
            switch (stepChunkedInPlace(
                &chunk_dec,
                read_buf,
                body_offset,
                total,
                &chunk_raw_offset,
                &chunk_write_len,
                max_body_bytes,
            )) {
                .incomplete => continue,
                .ok => |final_len| return .{ .ok = read_buf[0..final_len] },
                .payload_too_large => return .payload_too_large,
                .bad_request => return .bad_request,
            }
        }

        if (expected_total) |exp| {
            if (total >= exp) return .{ .ok = read_buf[0..exp] };
        }
    }

    if (total == 0) return .bad_request;
    if (total_deadline_ns) |dl| {
        if (std.Io.Clock.awake.now(io).nanoseconds > dl) return .bad_request;
    }
    if (is_chunked) {
        return switch (stepChunkedInPlace(
            &chunk_dec,
            read_buf,
            body_offset,
            total,
            &chunk_raw_offset,
            &chunk_write_len,
            max_body_bytes,
        )) {
            .ok => |final_len| .{ .ok = read_buf[0..final_len] },
            .payload_too_large => .payload_too_large,
            .incomplete, .bad_request => .bad_request,
        };
    }
    if (expected_total) |exp| {
        if (total < exp) return .bad_request;
        return .{ .ok = read_buf[0..exp] };
    }
    return .bad_request;
}

fn readTlsHttp1Request(
    io: std.Io,
    tls_sess: *TlsBioSession,
    read_buf: []u8,
    max_body_bytes: u32,
    read_timeout_ms: u32,
    total_deadline_ns: ?i96,
) ReadOutcome {
    assert(read_buf.len >= http_wire.header_bytes_max);

    if (!tls_sess.stream.setNonBlocking()) return .bad_request;

    var total: usize = 0;
    var expected_total: ?usize = null;
    var is_chunked = false;
    var body_offset: usize = 0;
    var chunk_dec = http_wire.ChunkedDecoder{};
    var chunk_raw_offset: usize = 0;
    var chunk_write_len: usize = 0;
    var per_op_dl = computeDeadlineFromTimeoutMs(io, read_timeout_ms);

    while (true) {
        if (total_deadline_ns) |dl| {
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) break;
        }
        if (total >= read_buf.len) break;
        _ = tls_sess.pullAvailableCiphertext() orelse return .bad_request;
        const eff_dl = combineDeadlines(total_deadline_ns, per_op_dl);
        const rem = @min(read_buf.len - total, 16384);
        const n = c.SSL_read(tls_sess.ssl, read_buf.ptr + total, @intCast(rem));
        tls_sess.tryFlushNetBioNonBlocking();
        if (total_deadline_ns) |dl| {
            if (std.Io.Clock.awake.now(io).nanoseconds > dl) return .bad_request;
        }
        if (n <= 0) {
            const ssl_err = c.SSL_get_error(tls_sess.ssl, n);
            if (ssl_err == c.SSL_ERROR_WANT_WRITE) {
                if (!tls_sess.flushNetBio(io, read_timeout_ms, total_deadline_ns)) return .bad_request;
                if (eff_dl) |dl| {
                    if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return .bad_request;
                }
                continue;
            }
            if (ssl_err == c.SSL_ERROR_WANT_READ) {
                const pulled = tls_sess.pullAvailableCiphertext() orelse return .bad_request;
                if (pulled) continue;
                if (tls_sess.peer_eof or tls_sess.rx_err) break;
                if (!waitStreamReady(io, tls_sess.stream, true, false, eff_dl)) return .bad_request;
                _ = tls_sess.pullAvailableCiphertext() orelse return .bad_request;
                continue;
            }
            break;
        }
        total += @intCast(n);
        per_op_dl = computeDeadlineFromTimeoutMs(io, read_timeout_ms);

        if (expected_total == null and !is_chunked) {
            const head_slice = read_buf[0..@min(total, http_wire.header_bytes_max)];
            const parsed = http_wire.parseHttp1Head(head_slice) catch |err| switch (err) {
                error.Incomplete => continue,
                else => return .{ .ok = read_buf[0..total] },
            };
            body_offset = parsed.body_offset;
            if (parsed.chunked) {
                is_chunked = true;
            } else {
                const cl = parsed.content_length orelse 0;
                if (cl > max_body_bytes or @as(u64, parsed.body_offset) + cl > read_buf.len) {
                    return .payload_too_large;
                }
                expected_total = @as(usize, parsed.body_offset) + @as(usize, @intCast(cl));
            }
        }

        if (is_chunked) {
            switch (stepChunkedInPlace(
                &chunk_dec,
                read_buf,
                body_offset,
                total,
                &chunk_raw_offset,
                &chunk_write_len,
                max_body_bytes,
            )) {
                .incomplete => continue,
                .ok => |final_len| return .{ .ok = read_buf[0..final_len] },
                .payload_too_large => return .payload_too_large,
                .bad_request => return .bad_request,
            }
        }

        if (expected_total) |exp| {
            if (total >= exp) return .{ .ok = read_buf[0..exp] };
        }
    }

    if (total == 0) return .bad_request;
    if (total_deadline_ns) |dl| {
        if (std.Io.Clock.awake.now(io).nanoseconds > dl) return .bad_request;
    }
    if (is_chunked) {
        return switch (stepChunkedInPlace(
            &chunk_dec,
            read_buf,
            body_offset,
            total,
            &chunk_raw_offset,
            &chunk_write_len,
            max_body_bytes,
        )) {
            .ok => |final_len| .{ .ok = read_buf[0..final_len] },
            .payload_too_large => .payload_too_large,
            .incomplete, .bad_request => .bad_request,
        };
    }
    if (expected_total) |exp| {
        if (total < exp) return .bad_request;
        return .{ .ok = read_buf[0..exp] };
    }
    return .bad_request;
}

fn writeTlsAll(
    io: std.Io,
    tls_sess: *TlsBioSession,
    data: []const u8,
    write_timeout_ms: u32,
    total_deadline_ns: ?i96,
) bool {
    if (!tls_sess.stream.setNonBlocking()) return false;

    var written: usize = 0;
    var per_op_dl = computeDeadlineFromTimeoutMs(io, write_timeout_ms);
    while (written < data.len) {
        if (total_deadline_ns) |dl| {
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return false;
        }
        const step_dl = combineDeadlines(total_deadline_ns, per_op_dl);
        const rem = @min(data.len - written, 16384);
        while (true) {
            const n = c.SSL_write(tls_sess.ssl, data.ptr + written, @intCast(rem));
            if (!tls_sess.flushNetBio(io, write_timeout_ms, total_deadline_ns)) return false;
            if (total_deadline_ns) |dl| {
                if (std.Io.Clock.awake.now(io).nanoseconds > dl) return false;
            }
            if (n > 0) {
                written += @intCast(n);
                per_op_dl = computeDeadlineFromTimeoutMs(io, write_timeout_ms);
                break;
            }
            const ssl_err = c.SSL_get_error(tls_sess.ssl, n);
            if (ssl_err == c.SSL_ERROR_WANT_WRITE) {
                if (step_dl) |dl| {
                    if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return false;
                }
                continue;
            }
            if (ssl_err == c.SSL_ERROR_WANT_READ) {
                const pulled = tls_sess.pullAvailableCiphertext() orelse return false;
                if (pulled) continue;
                if (tls_sess.peer_eof or tls_sess.rx_err) return false;
                if (!waitStreamReady(io, tls_sess.stream, true, false, step_dl)) return false;
                _ = tls_sess.pullAvailableCiphertext() orelse return false;
                continue;
            }
            return false;
        }
    }
    if (!tls_sess.flushNetBio(io, write_timeout_ms, total_deadline_ns)) return false;
    if (total_deadline_ns) |dl| {
        if (std.Io.Clock.awake.now(io).nanoseconds > dl) return false;
    }
    return written == data.len;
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

    const addr = try cfg.resolveBindAddress();
    var listener = try core_io.os_driver.TcpListener.bind(io, addr, cfg.backlog);
    defer listener.close(io);

    try serveHttp1Listener(io, AppType, app, app_ctx, &listener, cfg);
}

/// Runs the HTTP/1.1 accept/dispatch loop on an already-bound `TcpListener`.
/// Uses non-blocking listener `acceptIfReady()` (restoring blocking mode on exit)
/// so shutdown never hangs if a connection disappears between `poll` and `accept`,
/// applies socket timeouts, supports `BodySource.stream` and `external_read_buf`
/// (`>64 KiB`), and `secureZero` wipes scratch + request buffers after each request.
pub fn serveHttp1Listener(
    io: std.Io,
    comptime AppType: type,
    app: *AppType,
    app_ctx: ?*anyopaque,
    listener: *core_io.os_driver.TcpListener,
    cfg: ServeConfig,
) !void {
    assert(cfg.read_buf_bytes <= 64 * 1024 * 1024);
    assert(cfg.write_buf_bytes <= 64 * 1024 * 1024);
    assert(cfg.scratch_buf_bytes <= 16 * 1024 * 1024);

    if (cfg.handle_signals) {
        acquireServeShutdownSignals();
    }
    defer if (cfg.handle_signals) {
        releaseServeShutdownSignals();
    };
    var listener_mode_changed = false;
    defer if (listener_mode_changed and comptime builtin.os.tag != .windows) {
        _ = listener.setListenerBlocking();
    };

    var read_buf: [64 * 1024]u8 = undefined;
    var write_buf: [64 * 1024]u8 = undefined;
    var scratch_buf: [16 * 1024]u8 = undefined;

    const read_slice = if (cfg.external_read_buf) |ext|
        ext
    else
        read_buf[0..@min(read_buf.len, cfg.read_buf_bytes)];
    if (read_slice.len < http_wire.header_bytes_max) return error.InvalidConfig;
    const write_slice = if (cfg.external_write_buf) |ext|
        ext
    else
        write_buf[0..@min(write_buf.len, cfg.write_buf_bytes)];
    if (write_slice.len < 1024) return error.InvalidConfig;
    const scratch_slice = if (cfg.external_scratch_buf) |ext|
        ext
    else
        scratch_buf[0..@min(scratch_buf.len, cfg.scratch_buf_bytes)];
    if (scratch_slice.len < 256) return error.InvalidConfig;

    var handled: u32 = 0;
    while (cfg.max_requests == 0 or handled < cfg.max_requests) {
        if (cfg.handle_signals and global_serve_signal_draining.load(.acquire)) {
            app.beginDrain();
        }
        if (app.draining.load(.acquire)) break;

        if (!waitListenerReadable(listener, 25)) continue;
        if (cfg.handle_signals and global_serve_signal_draining.load(.acquire)) {
            app.beginDrain();
        }
        if (app.draining.load(.acquire)) break;

        listener_mode_changed = true;
        var stream = (listener.acceptIfReady() catch |err| switch (err) {
            error.SystemResources => {
                io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch {};
                continue;
            },
            error.AcceptFailed => return error.AcceptFailed,
        }) orelse continue;
        defer stream.close(io);
        handled += 1;
        stream.setTimeouts(cfg.read_timeout_ms, cfg.write_timeout_ms);

        // Zero request and per-request scratch memory after every connection so
        // OIDC tokens, cookies, and signing material never leak across requests.
        defer {
            std.crypto.secureZero(u8, scratch_slice);
            std.crypto.secureZero(u8, read_slice);
        }

        const outcome = readHttp1Request(io, &stream, read_slice, cfg.max_body_bytes, cfg.read_timeout_ms, cfg.total_read_timeout_ms orelse 0);
        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));

        const is_head_req = switch (outcome) {
            .ok => |req_bytes| isHeadRequestBytes(req_bytes),
            .payload_too_large => isHeadRequestBytes(read_slice),
            else => false,
        };
        const resp: http_server.Response = switch (outcome) {
            .payload_too_large => .{ .status = 413, .body = .{ .slice = "payload too large" } },
            .bad_request => .{ .status = 400, .body = .{ .slice = "bad request" } },
            .ok => |req_bytes| app.dispatchRawWithContext(req_bytes, null, now_ns, app_ctx, scratch_slice),
        };

        writeHttp1Response(io, &stream, &resp, is_head_req, write_slice, cfg.write_timeout_ms, cfg.total_write_timeout_ms);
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

    const addr = try cfg.serve.resolveBindAddress();
    var listener = try core_io.os_driver.TcpListener.bind(io, addr, cfg.serve.backlog);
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
    assert(cfg.serve.read_buf_bytes <= 64 * 1024 * 1024);
    assert(cfg.serve.write_buf_bytes <= 64 * 1024 * 1024);
    assert(cfg.serve.scratch_buf_bytes <= 16 * 1024 * 1024);

    if (cfg.serve.handle_signals) {
        acquireServeShutdownSignals();
    }
    defer if (cfg.serve.handle_signals) {
        releaseServeShutdownSignals();
    };
    var listener_mode_changed = false;
    defer if (listener_mode_changed and comptime builtin.os.tag != .windows) {
        _ = listener.setListenerBlocking();
    };

    var read_buf: [64 * 1024]u8 = undefined;
    var write_buf: [64 * 1024]u8 = undefined;
    var scratch_buf: [16 * 1024]u8 = undefined;

    const read_slice = if (cfg.serve.external_read_buf) |ext|
        ext
    else
        read_buf[0..@min(read_buf.len, cfg.serve.read_buf_bytes)];
    if (read_slice.len < http_wire.header_bytes_max) return error.InvalidConfig;
    const write_slice = if (cfg.serve.external_write_buf) |ext|
        ext
    else
        write_buf[0..@min(write_buf.len, cfg.serve.write_buf_bytes)];
    if (write_slice.len < 1024) return error.InvalidConfig;
    const scratch_slice = if (cfg.serve.external_scratch_buf) |ext|
        ext
    else
        scratch_buf[0..@min(scratch_buf.len, cfg.serve.scratch_buf_bytes)];
    if (scratch_slice.len < 256) return error.InvalidConfig;

    const ssl_ctx_raw = tls.ctx.createServerCtx(.{}) catch return error.SslCtxInitFailed;
    defer tls.ctx.freeCtx(ssl_ctx_raw);
    const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(ssl_ctx_raw));

    var ephemeral_leaf: ?pki.x509.KeyCertPair = null;
    defer if (ephemeral_leaf) |*leaf| leaf.deinit();

    if (cfg.cert_pem_path != null and cfg.key_pem_path != null) {
        try pki.x509.loadPemFilesIntoSslCtx(io, ssl_ctx, cfg.cacert_pem_path, cfg.cert_pem_path, cfg.key_pem_path);
        if (cfg.cacert_pem_path != null) {
            c.SSL_CTX_set_verify(ssl_ctx, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
        }
    } else {
        ephemeral_leaf = try pki.x509.issueLeaf(null, cfg.ephemeral_cn.ptr, cfg.ephemeral_san.ptr, .server_auth, 1, 86400);
        if (c.SSL_CTX_use_certificate(ssl_ctx, @ptrCast(ephemeral_leaf.?.cert)) != 1) return error.CertLoadFailed;
        if (c.SSL_CTX_use_PrivateKey(ssl_ctx, @ptrCast(ephemeral_leaf.?.pkey)) != 1) return error.KeyLoadFailed;
    }

    var handled: u32 = 0;
    while (cfg.serve.max_requests == 0 or handled < cfg.serve.max_requests) {
        if (cfg.serve.handle_signals and global_serve_signal_draining.load(.acquire)) {
            app.beginDrain();
        }
        if (app.draining.load(.acquire)) break;

        if (!waitListenerReadable(listener, 25)) continue;
        if (cfg.serve.handle_signals and global_serve_signal_draining.load(.acquire)) {
            app.beginDrain();
        }
        if (app.draining.load(.acquire)) break;

        listener_mode_changed = true;
        var stream = (listener.acceptIfReady() catch |err| switch (err) {
            error.SystemResources => {
                io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch {};
                continue;
            },
            error.AcceptFailed => return error.AcceptFailed,
        }) orelse continue;
        defer stream.close(io);
        handled += 1;
        stream.setTimeouts(cfg.serve.read_timeout_ms, cfg.serve.write_timeout_ms);

        defer {
            std.crypto.secureZero(u8, scratch_slice);
            std.crypto.secureZero(u8, read_slice);
        }

        const ssl = c.SSL_new(ssl_ctx) orelse continue;
        defer c.SSL_free(ssl);
        var tls_sess = TlsBioSession.init(&stream, ssl) orelse continue;
        defer tls_sess.deinit();

        const total_read_deadline_ns = computeDeadlineFromTimeoutMs(io, cfg.serve.total_read_timeout_ms orelse 0);
        if (!tls_sess.acceptHandshake(io, cfg.serve.read_timeout_ms, cfg.serve.write_timeout_ms, total_read_deadline_ns)) continue;
        defer tls_sess.shutdownBestEffort();

        var peer_cn_buf: [128]u8 = undefined;
        var peer_san_buf: [256]u8 = undefined;
        const maybe_peer_cert = http_server.tls_filter.extractPeerCertFromSsl(ssl, &peer_cn_buf, &peer_san_buf);
        const peer_cert_ptr: ?*const tls.PeerCert = if (maybe_peer_cert) |*pc| pc else null;

        const outcome = readTlsHttp1Request(io, &tls_sess, read_slice, cfg.serve.max_body_bytes, cfg.serve.read_timeout_ms, total_read_deadline_ns);
        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));

        const is_head_req = switch (outcome) {
            .ok => |req_bytes| isHeadRequestBytes(req_bytes),
            .payload_too_large => isHeadRequestBytes(read_slice),
            else => false,
        };
        const resp: http_server.Response = switch (outcome) {
            .payload_too_large => .{ .status = 413, .body = .{ .slice = "payload too large" } },
            .bad_request => .{ .status = 400, .body = .{ .slice = "bad request" } },
            .ok => |req_bytes| app.dispatchRawWithContext(req_bytes, peer_cert_ptr, now_ns, app_ctx, scratch_slice),
        };

        writeTlsHttp1Response(io, &tls_sess, &resp, is_head_req, write_slice, cfg.serve.write_timeout_ms, cfg.serve.total_write_timeout_ms);
    }
}

fn resolvePumpRequestTimeoutNs(total_read_timeout_ms: ?u32) i64 {
    return if (total_read_timeout_ms) |ms| @as(i64, ms) * 1_000_000 else 30_000_000_000;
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
    const addr = try cfg.resolveBindAddress();
    var listener = try core_io.os_driver.TcpListener.bind(io, addr, cfg.backlog);
    defer listener.close(io);
    try serveHttpPumpListener(io, AppType, app, app_ctx, &listener, cfg);
}

/// Runs the non-blocking pure-Zig `HttpPump` loop on an already-bound `TcpListener` (0 C deps).
/// When `app.beginDrain()` or `SIGINT`/`SIGTERM` (with `handle_signals = true`) triggers,
/// stops accepting new connections and drains in-flight requests up to `drain_grace_ms`.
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
    const grace_ns: i64 = @as(i64, cfg.drain_grace_ms) * 1_000_000;

    if (cfg.handle_signals) {
        acquireServeShutdownSignals();
    }
    defer if (cfg.handle_signals) {
        releaseServeShutdownSignals();
    };

    const pump = try std.heap.page_allocator.create(http_server.HttpPump(32, 64));
    defer std.heap.page_allocator.destroy(pump);
    try pump.initInPlace(io, .{
        .idle_timeout_ns = idle_ns,
        .request_timeout_ns = resolvePumpRequestTimeoutNs(cfg.total_read_timeout_ms),
        .max_body_bytes = max_body,
    });
    defer pump.deinit();

    var scratch_buf: [16 * 1024]u8 = undefined;
    const scratch_slice = scratch_buf[0..@min(scratch_buf.len, cfg.scratch_buf_bytes)];

    var handled: u32 = 0;
    var drain_deadline_ns: ?i64 = null;
    var listener_invalid_draining = false;
    while (true) {
        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
        if (cfg.handle_signals and global_serve_signal_draining.load(.acquire)) {
            app.beginDrain();
        }
        const is_draining = app.draining.load(.acquire);
        const hit_max = (cfg.max_requests > 0 and handled >= cfg.max_requests);

        if (is_draining or hit_max or listener_invalid_draining) {
            pump.beginDrain();
            if (drain_deadline_ns == null) {
                drain_deadline_ns = now_ns + grace_ns;
            }
            if (pump.activeCount() == 0 or now_ns >= drain_deadline_ns.?) {
                if (listener_invalid_draining and !is_draining and !hit_max) {
                    return error.AcceptFailed;
                }
                break;
            }
        }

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
        if (!is_draining and !hit_max and !listener_invalid_draining and pump.isListenerInvalid()) {
            listener_invalid_draining = true;
            pump.beginDrain();
            if (drain_deadline_ns == null) {
                drain_deadline_ns = now_ns + grace_ns;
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

    const addr = try cfg.serve.resolveBindAddress();
    var listener = try core_io.os_driver.TcpListener.bind(io, addr, cfg.serve.backlog);
    defer listener.close(io);

    try serveTlsPumpListener(io, AppType, app, app_ctx, &listener, cfg);
}

/// Runs the non-blocking `TlsPump` event loop on an already-bound `TcpListener`.
/// Handles up to 32 concurrent TLS 1.3 connections on a single thread with zero mutexes,
/// and drains in-flight requests up to `drain_grace_ms` on `app.beginDrain()` or signal.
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
    const grace_ns: i64 = @as(i64, cfg.serve.drain_grace_ms) * 1_000_000;

    if (cfg.serve.handle_signals) {
        acquireServeShutdownSignals();
    }
    defer if (cfg.serve.handle_signals) {
        releaseServeShutdownSignals();
    };

    const pump = try std.heap.page_allocator.create(http_server.TlsPump(32, 64));
    defer std.heap.page_allocator.destroy(pump);
    try pump.initInPlace(io, .{
        .cacert_pem_path = cfg.cacert_pem_path,
        .cert_pem_path = cfg.cert_pem_path,
        .key_pem_path = cfg.key_pem_path,
        .ephemeral_cn = cfg.ephemeral_cn,
        .ephemeral_san = cfg.ephemeral_san,
        .idle_timeout_ns = idle_ns,
        .request_timeout_ns = resolvePumpRequestTimeoutNs(cfg.serve.total_read_timeout_ms),
        .max_body_bytes = max_body,
    });
    defer pump.deinit();

    var scratch_buf: [16 * 1024]u8 = undefined;
    const scratch_slice = scratch_buf[0..@min(scratch_buf.len, cfg.serve.scratch_buf_bytes)];

    var handled: u32 = 0;
    var drain_deadline_ns: ?i64 = null;
    var listener_invalid_draining = false;
    while (true) {
        const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(io).nanoseconds));
        if (cfg.serve.handle_signals and global_serve_signal_draining.load(.acquire)) {
            app.beginDrain();
        }
        const is_draining = app.draining.load(.acquire);
        const hit_max = (cfg.serve.max_requests > 0 and handled >= cfg.serve.max_requests);

        if (is_draining or hit_max or listener_invalid_draining) {
            pump.beginDrain();
            if (drain_deadline_ns == null) {
                drain_deadline_ns = now_ns + grace_ns;
            }
            if (pump.activeCount() == 0 or now_ns >= drain_deadline_ns.?) {
                if (listener_invalid_draining and !is_draining and !hit_max) {
                    return error.AcceptFailed;
                }
                break;
            }
        }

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
        if (!is_draining and !hit_max and !listener_invalid_draining and pump.isListenerInvalid()) {
            listener_invalid_draining = true;
            pump.beginDrain();
            if (drain_deadline_ns == null) {
                drain_deadline_ns = now_ns + grace_ns;
            }
        }
    }
}

const TestBioClient = if (build_options.enable_tls) struct {
    io: std.Io,
    sess: TlsBioSession,

    fn init(io: std.Io, stream: *const core_io.os_driver.TcpStream, ssl: *c.SSL) !@This() {
        return .{
            .io = io,
            .sess = TlsBioSession.init(stream, ssl) orelse return error.BioPairFailed,
        };
    }

    fn deinit(self: *@This()) void {
        self.sess.deinit();
    }

    fn connect(self: *@This()) bool {
        if (!self.sess.stream.setNonBlocking()) return false;
        const dl = computeDeadlineFromTimeoutMs(self.io, 3_000);
        while (true) {
            const rc = c.SSL_connect(self.sess.ssl);
            if (!self.sess.flushNetBio(self.io, 3_000, dl)) return false;
            if (rc == 1) return true;
            const ssl_err = c.SSL_get_error(self.sess.ssl, rc);
            if (ssl_err == c.SSL_ERROR_WANT_WRITE) continue;
            if (ssl_err == c.SSL_ERROR_WANT_READ) {
                const pulled = self.sess.pullAvailableCiphertext() orelse return false;
                if (pulled) continue;
                if (self.sess.peer_eof or self.sess.rx_err) return false;
                if (!waitStreamReady(self.io, self.sess.stream, true, false, dl)) return false;
                _ = self.sess.pullAvailableCiphertext() orelse return false;
                continue;
            }
            return false;
        }
    }

    fn write(self: *@This(), data: []const u8) bool {
        return writeTlsAll(self.io, &self.sess, data, 3_000, computeDeadlineFromTimeoutMs(self.io, 3_000));
    }

    fn read(self: *@This(), buf: []u8) isize {
        if (!self.sess.stream.setNonBlocking()) return -1;
        const dl = computeDeadlineFromTimeoutMs(self.io, 3_000);
        while (true) {
            _ = self.sess.pullAvailableCiphertext() orelse return -1;
            const n = c.SSL_read(self.sess.ssl, buf.ptr, @intCast(buf.len));
            if (n > 0) return n;
            const ssl_err = c.SSL_get_error(self.sess.ssl, n);
            if (ssl_err == c.SSL_ERROR_ZERO_RETURN) return 0;
            if (ssl_err == c.SSL_ERROR_WANT_WRITE) {
                if (!self.sess.flushNetBio(self.io, 3_000, dl)) return -1;
                continue;
            }
            if (ssl_err == c.SSL_ERROR_WANT_READ) {
                const pulled = self.sess.pullAvailableCiphertext() orelse return -1;
                if (pulled) continue;
                if (self.sess.peer_eof) return 0;
                if (self.sess.rx_err) return -1;
                if (!waitStreamReady(self.io, self.sess.stream, true, false, dl)) return -1;
                _ = self.sess.pullAvailableCiphertext() orelse return -1;
                continue;
            }
            return -1;
        }
    }
} else struct {};

test "parseBindAddress resolves 0.0.0.0, ::, localhost, and dotted-quad IPv4" {
    const any_v4 = try parseBindAddress("0.0.0.0", 8080);
    try std.testing.expectEqual([4]u8{ 0, 0, 0, 0 }, any_v4.ip_v4);
    try std.testing.expectEqual(@as(u16, 8080), any_v4.port);

    const any_v6 = try parseBindAddress("::", 9090);
    try std.testing.expectEqual([4]u8{ 0, 0, 0, 0 }, any_v6.ip_v4);

    const lo = try parseBindAddress("localhost", 3000);
    try std.testing.expectEqual([4]u8{ 127, 0, 0, 1 }, lo.ip_v4);

    const custom = try parseBindAddress("10.20.30.40", 4000);
    try std.testing.expectEqual([4]u8{ 10, 20, 30, 40 }, custom.ip_v4);

    try std.testing.expectError(error.InvalidBindHost, parseBindAddress("999.1.1.1", 80));
}

test "resolvePumpRequestTimeoutNs defaults null to 30s and preserves explicit 0 as disabled" {
    try std.testing.expectEqual(@as(i64, 30_000_000_000), resolvePumpRequestTimeoutNs(null));
    try std.testing.expectEqual(@as(i64, 0), resolvePumpRequestTimeoutNs(0));
    try std.testing.expectEqual(@as(i64, 55_000_000), resolvePumpRequestTimeoutNs(55));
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

test "serveHttp1Listener handles live TCP loopback with app_ctx, scratch, CSP, chunked request body, and 413 body cap" {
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
                .max_requests = 4,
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
    defer app.beginDrain();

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

    // Request 3: POST /surfaces/s99 with chunked Transfer-Encoding body
    {
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        try cli.writeAll(io, "POST /surfaces/s99 HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nchun\r\n3\r\nked\r\n0\r\n\r\n");
        var buf: [512]u8 = undefined;
        const n = try cli.read(io, &buf);
        try std.testing.expect(std.mem.endsWith(u8, buf[0..n], "\r\n\r\nsurface:s99:chunked"));
    }

    // Request 4: Oversized Content-Length -> 413 Payload Too Large
    {
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        try cli.writeAll(io, "POST /surfaces/s42 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 99999\r\n\r\nhi");
        var buf: [512]u8 = undefined;
        const n = try cli.read(io, &buf);
        try std.testing.expect(std.mem.indexOf(u8, buf[0..n], "413 Payload Too Large") != null);
    }
}

test "serveHttp1Listener supports BodySource.stream chunked responses and >64 KiB external_read_buf" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;

    const StreamGen = struct {
        step: u8 = 0,
        fn next(ctx_raw: *anyopaque, out: []u8) anyerror!?u32 {
            const self: *@This() = @ptrCast(@alignCast(ctx_raw));
            self.step += 1;
            const part: []const u8 = switch (self.step) {
                1 => "data: chunk-1\n\n",
                2 => "data: [DONE]\n\n",
                else => return null,
            };
            @memcpy(out[0..part.len], part);
            return @intCast(part.len);
        }
    };

    var global_gen = StreamGen{};
    const TestApp = http_server.Server(.{
        .routes = &.{
            .{
                .method = .POST,
                .path = "/big",
                .handler = struct {
                    fn handle(ctx: *const http_server.RequestContext) http_server.Response {
                        const gen_ptr = ctx.appState(StreamGen) orelse return .{ .status = 500 };
                        if (ctx.body.len != 80 * 1024) return .{ .status = 400 };
                        gen_ptr.step = 0;
                        return .{
                            .status = 200,
                            .content_type = "text/event-stream",
                            .body = .{ .stream = .{ .ctx = gen_ptr, .nextFn = StreamGen.next } },
                        };
                    }
                }.handle,
            },
        },
    });

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    var app: TestApp = .{};
    var big_read_buf: [128 * 1024]u8 = undefined;

    const ServerArgs = struct {
        io: std.Io,
        app: *TestApp,
        gen: *StreamGen,
        listener: *core_io.os_driver.TcpListener,
        ext_read: []u8,
    };

    const srv_thread = try std.Thread.spawn(.{}, struct {
        fn run(args: ServerArgs) void {
            serveHttp1Listener(args.io, TestApp, args.app, args.gen, args.listener, .{
                .max_requests = 1,
                .max_body_bytes = 96 * 1024,
                .external_read_buf = args.ext_read,
            }) catch {};
        }
    }.run, .{ServerArgs{
        .io = io,
        .app = &app,
        .gen = &global_gen,
        .listener = &listener,
        .ext_read = &big_read_buf,
    }});
    defer {
        app.beginDrain();
        srv_thread.join();
    }

    var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    defer cli.close(io);
    try cli.writeAll(io, "POST /big HTTP/1.1\r\nHost: localhost\r\nContent-Length: 81920\r\n\r\n");
    const chunk_8k: [8192]u8 = @splat('A');
    for (0..10) |_| {
        try cli.writeAll(io, &chunk_8k);
    }

    var rx_buf: [1024]u8 = undefined;
    var rx_len: usize = 0;
    while (rx_len < rx_buf.len) {
        const n = try cli.read(io, rx_buf[rx_len..]);
        if (n == 0) break;
        rx_len += n;
    }
    const wire = rx_buf[0..rx_len];
    try std.testing.expect(std.mem.indexOf(u8, wire, "Transfer-Encoding: chunked\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "data: chunk-1\n\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "data: [DONE]\n\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, wire, "\r\n0\r\n\r\n"));
}

test "serveHttp1Listener and serveTlsListener exit cleanly on shutdown when readiness disappears before accept" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;

    const TestApp = http_server.Server(.{
        .routes = &.{
            .{
                .method = .GET,
                .path = "/noop",
                .handler = struct {
                    fn handle(_: *const http_server.RequestContext) http_server.Response {
                        return .{ .status = 200, .body = .{ .slice = "ok" } };
                    }
                }.handle,
            },
        },
    });

    // 1. Test serveHttp1Listener when waitListenerReadable reports readiness but no pending
    // connection remains when acceptIfReady() runs (WouldBlock), followed by signal drain.
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);
        var app: TestApp = .{};
        test_spurious_poll_wakeups.store(2, .release);

        const Args = struct {
            io: std.Io,
            app: *TestApp,
            listener: *core_io.os_driver.TcpListener,
        };
        const srv_thread = try std.Thread.spawn(.{}, struct {
            fn run(args: Args) void {
                serveHttp1Listener(args.io, TestApp, args.app, null, args.listener, .{
                    .max_requests = 0,
                    .handle_signals = true,
                }) catch {};
            }
        }.run, .{Args{ .io = io, .app = &app, .listener = &listener }});

        var spins: u32 = 0;
        while ((activeSignalListenerCount() == 0 or test_spurious_poll_wakeups.load(.acquire) > 0) and spins < 5_000_000) : (spins += 1) {
            std.atomic.spinLoopHint();
        }
        triggerSignalDrain();
        app.beginDrain();
        srv_thread.join();
        try std.testing.expectEqual(@as(u32, 0), test_spurious_poll_wakeups.load(.acquire));
        try std.testing.expect(app.draining.load(.acquire));
    }

    // 2. Test serveTlsListener under the exact same disappeared-readiness + signal-drain sequence.
    if (build_options.enable_tls) {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);
        var app: TestApp = .{};
        test_spurious_poll_wakeups.store(2, .release);

        const Args = struct {
            io: std.Io,
            app: *TestApp,
            listener: *core_io.os_driver.TcpListener,
        };
        const srv_thread = try std.Thread.spawn(.{}, struct {
            fn run(args: Args) void {
                serveTlsListener(args.io, TestApp, args.app, null, args.listener, .{
                    .serve = .{
                        .max_requests = 0,
                        .handle_signals = true,
                    },
                }) catch {};
            }
        }.run, .{Args{ .io = io, .app = &app, .listener = &listener }});

        var spins: u32 = 0;
        while ((activeSignalListenerCount() == 0 or test_spurious_poll_wakeups.load(.acquire) > 0) and spins < 5_000_000) : (spins += 1) {
            std.atomic.spinLoopHint();
        }
        triggerSignalDrain();
        app.beginDrain();
        srv_thread.join();
        try std.testing.expectEqual(@as(u32, 0), test_spurious_poll_wakeups.load(.acquire));
        try std.testing.expect(app.draining.load(.acquire));
    }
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
    defer app.beginDrain();

    // 1. TLS 1.3 request succeeds and returns sandboxedHtml headers.
    {
        const ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
        defer c.SSL_CTX_free(ctx);
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        const ssl = c.SSL_new(ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(ssl);
        var bio_cli = try TestBioClient.init(io, &cli, ssl);
        defer bio_cli.deinit();
        try std.testing.expect(bio_cli.connect());
        const req = "GET /page HTTP/1.1\r\nHost: localhost\r\n\r\n";
        try std.testing.expect(bio_cli.write(req));
        var buf: [1024]u8 = undefined;
        const n = bio_cli.read(&buf);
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
        var bio_cli = try TestBioClient.init(io, &cli, ssl);
        defer bio_cli.deinit();
        try std.testing.expect(!bio_cli.connect());
    }

    // 3. Oversized Content-Length over TLS 1.3 -> 413 Payload Too Large.
    {
        const ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
        defer c.SSL_CTX_free(ctx);
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        const ssl = c.SSL_new(ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(ssl);
        var bio_cli = try TestBioClient.init(io, &cli, ssl);
        defer bio_cli.deinit();
        try std.testing.expect(bio_cli.connect());
        const req = "POST /page HTTP/1.1\r\nHost: localhost\r\nContent-Length: 99999\r\n\r\nhi";
        try std.testing.expect(bio_cli.write(req));
        var buf: [512]u8 = undefined;
        const n = bio_cli.read(&buf);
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
                .serve = .{ .max_requests = 1, .read_timeout_ms = 2_000, .drain_grace_ms = 50 },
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
    var bio_cli = try TestBioClient.init(io, &cli, ssl);
    defer bio_cli.deinit();
    try std.testing.expect(bio_cli.connect());
    const req = "GET /pump HTTP/1.1\r\nHost: localhost\r\n\r\n";
    try std.testing.expect(bio_cli.write(req));
    var buf: [512]u8 = undefined;
    const n = bio_cli.read(&buf);
    try std.testing.expect(n > 0);
    try std.testing.expect(std.mem.endsWith(u8, buf[0..@intCast(n)], "\r\n\r\nserve-tls-pump-ok"));
}

test "stepChunkedInPlace preserves decoder progress across multi-read chunk boundaries without corrupting read_buf" {
    const head = "POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n";
    const part1 = "4\r\nWiki\r\n";
    const part2 = "5\r\npedia\r\n0\r\n\r\n";

    var buf: [512]u8 = undefined;
    @memcpy(buf[0..head.len], head);
    @memcpy(buf[head.len .. head.len + part1.len], part1);
    var total: usize = head.len + part1.len;

    var dec = http_wire.ChunkedDecoder{};
    var raw_offset: usize = 0;
    var write_len: usize = 0;

    const s1 = stepChunkedInPlace(&dec, &buf, head.len, total, &raw_offset, &write_len, 1024);
    try std.testing.expect(s1 == .incomplete);
    try std.testing.expectEqual(@as(usize, part1.len), raw_offset);
    try std.testing.expectEqual(@as(usize, 4), write_len);

    @memcpy(buf[total .. total + part2.len], part2);
    total += part2.len;
    const s2 = stepChunkedInPlace(&dec, &buf, head.len, total, &raw_offset, &write_len, 1024);
    const expected_wire = "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 9\r\n\r\nWikipedia";
    try std.testing.expectEqual(expected_wire.len, s2.ok);
    try std.testing.expectEqualStrings(expected_wire, buf[0..s2.ok]);
}

test "serveHttp1Listener decodes split-read Transfer-Encoding: chunked request bodies and normalizes Content-Length" {
    const io = std.testing.io;

    const Handler = struct {
        fn echoChunked(ctx: *const http_server.RequestContext) http_server.Response {
            if (ctx.parsed.chunked) return .{ .status = 400, .body = .{ .slice = "stale chunked flag" } };
            if ((ctx.parsed.content_length orelse 0) != ctx.body.len) {
                return .{ .status = 400, .body = .{ .slice = "mismatched content-length" } };
            }
            return .{ .status = 200, .body = .{ .slice = ctx.body } };
        }
    };

    const App = http_server.Server(.{
        .routes = &.{
            .{ .method = .POST, .path = "/chunked", .handler = Handler.echoChunked },
        },
    });

    var app = App{};
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);
    const port = listener.bound_addr.port;

    const ClientCtx = struct {
        io: std.Io,
        port: u16,
        fn run(cctx: *@This()) void {
            var cli = core_io.os_driver.TcpStream.connect(cctx.io, .{
                .ip_v4 = .{ 127, 0, 0, 1 },
                .port = cctx.port,
            }) catch return;
            defer cli.close(cctx.io);
            cli.writeAll(cctx.io, "POST /chunked HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n") catch return;
            cctx.io.sleep(std.Io.Duration.fromMilliseconds(15), .awake) catch {};
            cli.writeAll(cctx.io, "5\r\npedia\r\n0\r\nX-Trailer: ok\r\n\r\n") catch return;
            var rx: [512]u8 = undefined;
            const n = cli.read(cctx.io, &rx) catch return;
            std.debug.assert(std.mem.indexOf(u8, rx[0..n], "200 OK") != null);
            std.debug.assert(std.mem.endsWith(u8, rx[0..n], "Wikipedia"));
        }
    };

    var cctx = ClientCtx{ .io = io, .port = port };
    var th = try std.Thread.spawn(.{}, ClientCtx.run, .{&cctx});
    try serveHttp1Listener(io, App, &app, null, &listener, .{
        .max_requests = 1,
        .handle_signals = false,
    });
    th.join();
}

test "serveTlsListener decodes split-read Transfer-Encoding: chunked request bodies over TLS 1.3" {
    if (builtin.os.tag == .windows or !build_options.enable_tls) return;
    const io = std.testing.io;

    const Handler = struct {
        fn echoChunked(ctx: *const http_server.RequestContext) http_server.Response {
            if (ctx.parsed.chunked) return .{ .status = 400, .body = .{ .slice = "stale chunked flag" } };
            if ((ctx.parsed.content_length orelse 0) != ctx.body.len) {
                return .{ .status = 400, .body = .{ .slice = "mismatched content-length" } };
            }
            return .{ .status = 200, .body = .{ .slice = ctx.body } };
        }
    };

    const App = http_server.Server(.{
        .routes = &.{
            .{ .method = .POST, .path = "/chunked", .handler = Handler.echoChunked },
        },
    });

    var app = App{};
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    const Args = struct {
        io: std.Io,
        app: *App,
        listener: *core_io.os_driver.TcpListener,
    };
    const srv_thread = try std.Thread.spawn(.{}, struct {
        fn run(args: Args) void {
            serveTlsListener(args.io, App, args.app, null, args.listener, .{
                .serve = .{ .max_requests = 1, .handle_signals = false, .read_timeout_ms = 2_000 },
            }) catch {};
        }
    }.run, .{Args{ .io = io, .app = &app, .listener = &listener }});
    defer srv_thread.join();
    defer app.beginDrain();

    const ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
    defer c.SSL_CTX_free(ctx);
    var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    defer cli.close(io);
    cli.setTimeouts(3_000, 3_000);
    const ssl = c.SSL_new(ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(ssl);
    var bio_cli = try TestBioClient.init(io, &cli, ssl);
    defer bio_cli.deinit();
    try std.testing.expect(bio_cli.connect());

    const part1 = "POST /chunked HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n";
    const part2 = "5\r\npedia\r\n0\r\nX-Trailer: ok\r\n\r\n";
    try std.testing.expect(bio_cli.write(part1));
    io.sleep(std.Io.Duration.fromMilliseconds(15), .awake) catch {};
    try std.testing.expect(bio_cli.write(part2));

    var buf: [512]u8 = undefined;
    const n = bio_cli.read(&buf);
    try std.testing.expect(n > 0);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..@intCast(n)], "200 OK") != null);
    try std.testing.expect(std.mem.endsWith(u8, buf[0..@intCast(n)], "Wikipedia"));
}

test "serveHttp1Listener and serveTlsListener treat read_timeout_ms=0 as disabled and separate per-read from total_read_timeout_ms" {
    if (builtin.os.tag == .windows) return;
    const io = std.testing.io;

    const EchoApp = http_server.Server(.{
        .routes = &.{
            .{
                .method = .POST,
                .path = "/upload",
                .handler = struct {
                    fn handle(ctx: *const http_server.RequestContext) http_server.Response {
                        return .{ .status = 200, .body = .{ .slice = ctx.body } };
                    }
                }.handle,
            },
        },
    });

    // 1. Plain HTTP/1.1 listener:
    //    - Request 1 with read_timeout_ms = 0, total_read_timeout_ms = 0 succeeds even when split across >130 ms (previously clamped to 100 ms -> 400).
    //    - Request 2 with read_timeout_ms = 80, total_read_timeout_ms = 400 succeeds across 3 chunks spaced 35 ms apart (~105 ms total > 80 ms per-read).
    //    - Request 3 with read_timeout_ms = 200, total_read_timeout_ms = 55 aborts with 400 Bad Request when total duration exceeds 55 ms.
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);
        var app = EchoApp{};

        const SrvArgs = struct {
            io: std.Io,
            app: *EchoApp,
            listener: *core_io.os_driver.TcpListener,
        };
        const srv = try std.Thread.spawn(.{}, struct {
            fn run(args: SrvArgs) void {
                serveHttp1Listener(args.io, EchoApp, args.app, null, args.listener, .{
                    .max_requests = 1,
                    .read_timeout_ms = 0,
                    .total_read_timeout_ms = 0,
                }) catch {};
                serveHttp1Listener(args.io, EchoApp, args.app, null, args.listener, .{
                    .max_requests = 1,
                    .read_timeout_ms = 80,
                    .total_read_timeout_ms = 400,
                }) catch {};
                serveHttp1Listener(args.io, EchoApp, args.app, null, args.listener, .{
                    .max_requests = 1,
                    .read_timeout_ms = 200,
                    .total_read_timeout_ms = 55,
                }) catch {};
            }
        }.run, .{SrvArgs{ .io = io, .app = &app, .listener = &listener }});
        defer srv.join();
        defer app.beginDrain();

        // Request 1: read_timeout_ms = 0, total_read_timeout_ms = 0 over 135 ms
        {
            var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
            defer cli.close(io);
            cli.setTimeouts(3_000, 3_000);
            try cli.writeAll(io, "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 6\r\n\r\nabc");
            io.sleep(std.Io.Duration.fromMilliseconds(135), .awake) catch {};
            try cli.writeAll(io, "def");
            var rx: [256]u8 = undefined;
            const n = try cli.read(io, &rx);
            try std.testing.expect(std.mem.indexOf(u8, rx[0..n], "200 OK") != null);
            try std.testing.expect(std.mem.endsWith(u8, rx[0..n], "abcdef"));
        }

        // Request 2: read_timeout_ms = 80, total_read_timeout_ms = 400 with 35 ms intervals (total ~105 ms > 80 ms)
        {
            var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
            defer cli.close(io);
            cli.setTimeouts(3_000, 3_000);
            try cli.writeAll(io, "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\n");
            for (0..3) |_| {
                io.sleep(std.Io.Duration.fromMilliseconds(35), .awake) catch {};
                try cli.writeAll(io, "x");
            }
            var rx: [256]u8 = undefined;
            const n = try cli.read(io, &rx);
            try std.testing.expect(std.mem.indexOf(u8, rx[0..n], "200 OK") != null);
            try std.testing.expect(std.mem.endsWith(u8, rx[0..n], "xxx"));
        }

        // Request 3: read_timeout_ms = 200, total_read_timeout_ms = 55 with all 4 bytes sent at 25 ms intervals (~100 ms > 55 ms) -> 400 Bad Request
        {
            var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
            defer cli.close(io);
            cli.setTimeouts(3_000, 3_000);
            try cli.writeAll(io, "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\n");
            for (0..4) |_| {
                io.sleep(std.Io.Duration.fromMilliseconds(25), .awake) catch {};
                cli.writeAll(io, "y") catch break;
            }
            var rx: [256]u8 = undefined;
            const n = try cli.read(io, &rx);
            try std.testing.expect(std.mem.indexOf(u8, rx[0..n], "400 Bad Request") != null);
        }
    }

    // 2. TLS 1.3 listener (when TLS is enabled):
    //    - Request 1: read_timeout_ms = 0, total_read_timeout_ms = 0 succeeds over >135 ms split body.
    //    - Request 2: read_timeout_ms = 80, total_read_timeout_ms = 400 succeeds across 3 chunks spaced 35 ms apart.
    //    - Request 3: read_timeout_ms = 200, total_read_timeout_ms = 55 aborts with 400 Bad Request when 4 body bytes arrive at 25 ms intervals.
    //    - Request 4: stalled TLS handshake (no ClientHello) times out under total_read_timeout_ms = 55 without hanging the listener.
    if (build_options.enable_tls) {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);
        var app = EchoApp{};

        const TlsSrvArgs = struct {
            io: std.Io,
            app: *EchoApp,
            listener: *core_io.os_driver.TcpListener,
        };
        const srv = try std.Thread.spawn(.{}, struct {
            fn run(args: TlsSrvArgs) void {
                serveTlsListener(args.io, EchoApp, args.app, null, args.listener, .{
                    .serve = .{
                        .max_requests = 1,
                        .read_timeout_ms = 0,
                        .total_read_timeout_ms = 0,
                    },
                }) catch {};
                serveTlsListener(args.io, EchoApp, args.app, null, args.listener, .{
                    .serve = .{
                        .max_requests = 1,
                        .read_timeout_ms = 80,
                        .total_read_timeout_ms = 400,
                    },
                }) catch {};
                serveTlsListener(args.io, EchoApp, args.app, null, args.listener, .{
                    .serve = .{
                        .max_requests = 1,
                        .read_timeout_ms = 200,
                        .total_read_timeout_ms = 55,
                    },
                }) catch {};
                serveTlsListener(args.io, EchoApp, args.app, null, args.listener, .{
                    .serve = .{
                        .max_requests = 1,
                        .read_timeout_ms = 200,
                        .total_read_timeout_ms = 55,
                    },
                }) catch {};
            }
        }.run, .{TlsSrvArgs{ .io = io, .app = &app, .listener = &listener }});
        defer srv.join();
        defer app.beginDrain();

        const ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
        defer c.SSL_CTX_free(ctx);

        // TLS Request 1: read_timeout_ms = 0, total_read_timeout_ms = 0 over 135 ms
        {
            var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
            defer cli.close(io);
            cli.setTimeouts(3_000, 3_000);
            const ssl = c.SSL_new(ctx) orelse return error.SslInitFailed;
            defer c.SSL_free(ssl);
            var bio_cli = try TestBioClient.init(io, &cli, ssl);
            defer bio_cli.deinit();
            try std.testing.expect(bio_cli.connect());

            const p1 = "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 6\r\n\r\nabc";
            const p2 = "def";
            try std.testing.expect(bio_cli.write(p1));
            io.sleep(std.Io.Duration.fromMilliseconds(135), .awake) catch {};
            try std.testing.expect(bio_cli.write(p2));
            var rx: [256]u8 = undefined;
            const n = bio_cli.read(&rx);
            try std.testing.expect(n > 0);
            try std.testing.expect(std.mem.indexOf(u8, rx[0..@intCast(n)], "200 OK") != null);
            try std.testing.expect(std.mem.endsWith(u8, rx[0..@intCast(n)], "abcdef"));
        }

        // TLS Request 2: read_timeout_ms = 80, total_read_timeout_ms = 400 across 35 ms intervals
        {
            var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
            defer cli.close(io);
            cli.setTimeouts(3_000, 3_000);
            const ssl = c.SSL_new(ctx) orelse return error.SslInitFailed;
            defer c.SSL_free(ssl);
            var bio_cli = try TestBioClient.init(io, &cli, ssl);
            defer bio_cli.deinit();
            try std.testing.expect(bio_cli.connect());

            const hdr = "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\n";
            try std.testing.expect(bio_cli.write(hdr));
            for (0..3) |_| {
                io.sleep(std.Io.Duration.fromMilliseconds(35), .awake) catch {};
                try std.testing.expect(bio_cli.write("x"));
            }
            var rx: [256]u8 = undefined;
            const n = bio_cli.read(&rx);
            try std.testing.expect(n > 0);
            try std.testing.expect(std.mem.indexOf(u8, rx[0..@intCast(n)], "200 OK") != null);
            try std.testing.expect(std.mem.endsWith(u8, rx[0..@intCast(n)], "xxx"));
        }

        // TLS Request 3: read_timeout_ms = 200, total_read_timeout_ms = 55 with all 4 bytes at 25 ms intervals -> 400 Bad Request
        {
            var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
            defer cli.close(io);
            cli.setTimeouts(3_000, 3_000);
            const ssl = c.SSL_new(ctx) orelse return error.SslInitFailed;
            defer c.SSL_free(ssl);
            var bio_cli = try TestBioClient.init(io, &cli, ssl);
            defer bio_cli.deinit();
            try std.testing.expect(bio_cli.connect());

            const hdr = "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\n";
            try std.testing.expect(bio_cli.write(hdr));
            for (0..4) |_| {
                io.sleep(std.Io.Duration.fromMilliseconds(25), .awake) catch {};
                if (!bio_cli.write("y")) break;
            }
            var rx: [256]u8 = undefined;
            const n = bio_cli.read(&rx);
            try std.testing.expect(n > 0);
            try std.testing.expect(std.mem.indexOf(u8, rx[0..@intCast(n)], "400 Bad Request") != null);
        }

        // TLS Request 4: stalled handshake times out under total_read_timeout_ms = 55
        {
            var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
            defer cli.close(io);
            cli.setTimeouts(500, 500);
            var rx: [64]u8 = undefined;
            const n = cli.read(io, &rx) catch 0;
            try std.testing.expectEqual(@as(usize, 0), n);
        }
    }
}

test "formatHttp1ResponseHead and serveHttp1Listener omit Content-Length on 304 and 204 for nonempty representations and suppress HEAD/204/304/1xx bodies" {
    var buf: [512]u8 = undefined;

    // 1. Direct formatter checks: 304 and 204 omit Content-Length: 0, while 200 emits Content-Length.
    const payload = "nonempty static file";
    var resp_200 = http_server.Response{ .status = 200, .body = .{ .slice = payload } };
    _ = resp_200.addHeader("ETag", "\"abc-20\"");
    const head_200 = try formatHttp1ResponseHead(&resp_200, &buf);
    try std.testing.expect(std.mem.indexOf(u8, head_200, "Content-Length: 20\r\n") != null);

    var resp_304 = http_server.Response{ .status = 304 };
    _ = resp_304.addHeader("ETag", "\"abc-20\"");
    const head_304 = try formatHttp1ResponseHead(&resp_304, &buf);
    try std.testing.expect(std.mem.startsWith(u8, head_304, "HTTP/1.1 304 Not Modified\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, head_304, "Content-Length:") == null);
    try std.testing.expect(std.mem.indexOf(u8, head_304, "ETag: \"abc-20\"\r\n") != null);

    // 304 with an empty slice body also omits Content-Length rather than advertising Content-Length: 0.
    const resp_304_empty_slice = http_server.Response{ .status = 304, .body = .{ .slice = "" } };
    const head_304_slice = try formatHttp1ResponseHead(&resp_304_empty_slice, &buf);
    try std.testing.expect(std.mem.indexOf(u8, head_304_slice, "Content-Length:") == null);

    // 304 with a positive slice or explicit Content-Length header preserves the representation Content-Length
    // in the head while formatHttp1Response omits the body bytes.
    const resp_304_rep_slice = http_server.Response{ .status = 304, .body = .{ .slice = payload } };
    const wire_304_rep = try formatHttp1Response(&resp_304_rep_slice, &buf);
    try std.testing.expect(std.mem.indexOf(u8, wire_304_rep, "Content-Length: 20\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, wire_304_rep, "\r\n\r\n"));

    var resp_304_explicit_cl = http_server.Response{ .status = 304 };
    resp_304_explicit_cl.headers[0] = .{ .name = "Content-Length", .value = "42" };
    resp_304_explicit_cl.header_count = 1;
    const head_304_explicit = try formatHttp1ResponseHead(&resp_304_explicit_cl, &buf);
    try std.testing.expect(std.mem.indexOf(u8, head_304_explicit, "Content-Length: 42\r\n") != null);

    // 204 No Content omits Content-Length and Transfer-Encoding even with a nonempty slice or direct headers.
    var resp_204 = http_server.Response{ .status = 204, .body = .{ .slice = "discarded" } };
    resp_204.headers[0] = .{ .name = "Content-Length", .value = "9" };
    resp_204.headers[1] = .{ .name = "Transfer-Encoding", .value = "chunked" };
    resp_204.header_count = 2;
    const wire_204 = try formatHttp1Response(&resp_204, &buf);
    try std.testing.expect(std.mem.startsWith(u8, wire_204, "HTTP/1.1 204 No Content\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, wire_204, "Content-Length:") == null);
    try std.testing.expect(std.mem.indexOf(u8, wire_204, "Transfer-Encoding:") == null);
    try std.testing.expect(std.mem.endsWith(u8, wire_204, "\r\n\r\n"));

    // 2. Live loopback 200 -> 304 conditional GET, HEAD body suppression, and 1xx coercion regression.
    if (comptime builtin.os.tag != .windows) {
        const io = std.testing.io;
        const StaticCondApp = http_server.Server(.{
            .routes = &.{
                .{
                    .method = .GET,
                    .path = "/asset.txt",
                    .handler = struct {
                        fn handle(ctx: *const http_server.RequestContext) http_server.Response {
                            const body = "nonempty static file";
                            const etag = "\"v1-20\"";
                            if (ctx.header("If-None-Match")) |inm| {
                                if (std.mem.eql(u8, inm, etag)) {
                                    var r304 = http_server.Response{ .status = 304 };
                                    _ = r304.addHeader("ETag", etag);
                                    return r304;
                                }
                            }
                            var r200 = http_server.Response{ .status = 200, .body = .{ .slice = body } };
                            _ = r200.addHeader("ETag", etag);
                            return r200;
                        }
                    }.handle,
                },
                .{
                    .method = .HEAD,
                    .path = "/asset.txt",
                    .handler = struct {
                        fn handle(_: *const http_server.RequestContext) http_server.Response {
                            var r200 = http_server.Response{ .status = 200, .body = .{ .slice = "nonempty static file" } };
                            _ = r200.addHeader("ETag", "\"v1-20\"");
                            return r200;
                        }
                    }.handle,
                },
                .{
                    .method = .GET,
                    .path = "/interim",
                    .handler = struct {
                        fn handle(_: *const http_server.RequestContext) http_server.Response {
                            return .{ .status = 103 };
                        }
                    }.handle,
                },
            },
        });
        var app = StaticCondApp{};
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);

        const srv = try std.Thread.spawn(.{}, struct {
            fn run(l: *core_io.os_driver.TcpListener, a: *StaticCondApp, t_io: std.Io) void {
                _ = serveHttp1Listener(t_io, StaticCondApp, a, null, l, .{ .max_requests = 4 }) catch {};
            }
        }.run, .{ &listener, &app, io });
        defer {
            app.beginDrain();
            srv.join();
        }

        // First request: 200 OK with Content-Length: 20 and full body.
        {
            var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
            defer cli.close(io);
            cli.setTimeouts(2_000, 2_000);
            try cli.writeAll(io, "GET /asset.txt HTTP/1.1\r\nHost: localhost\r\n\r\n");
            var rx: [512]u8 = undefined;
            var total: usize = 0;
            while (total < rx.len) {
                const n = cli.read(io, rx[total..]) catch break;
                if (n == 0) break;
                total += n;
            }
            const resp = rx[0..total];
            try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
            try std.testing.expect(std.mem.indexOf(u8, resp, "Content-Length: 20\r\n") != null);
            try std.testing.expect(std.mem.endsWith(u8, resp, "\r\n\r\nnonempty static file"));
        }

        // Second request: conditional GET -> 304 Not Modified without Content-Length and empty body.
        {
            var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
            defer cli.close(io);
            cli.setTimeouts(2_000, 2_000);
            try cli.writeAll(io, "GET /asset.txt HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: \"v1-20\"\r\n\r\n");
            var rx: [512]u8 = undefined;
            var total: usize = 0;
            while (total < rx.len) {
                const n = cli.read(io, rx[total..]) catch break;
                if (n == 0) break;
                total += n;
            }
            const resp = rx[0..total];
            try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 304 Not Modified\r\n"));
            try std.testing.expect(std.mem.indexOf(u8, resp, "Content-Length:") == null);
            try std.testing.expect(std.mem.indexOf(u8, resp, "ETag: \"v1-20\"\r\n") != null);
            try std.testing.expect(std.mem.endsWith(u8, resp, "\r\n\r\n"));
        }

        // Third request: HEAD /asset.txt preserves Content-Length: 20 and omits body payload.
        {
            var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
            defer cli.close(io);
            cli.setTimeouts(2_000, 2_000);
            try cli.writeAll(io, "HEAD /asset.txt HTTP/1.1\r\nHost: localhost\r\n\r\n");
            var rx: [512]u8 = undefined;
            var total: usize = 0;
            while (total < rx.len) {
                const n = cli.read(io, rx[total..]) catch break;
                if (n == 0) break;
                total += n;
            }
            const resp = rx[0..total];
            try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
            try std.testing.expect(std.mem.indexOf(u8, resp, "Content-Length: 20\r\n") != null);
            try std.testing.expect(std.mem.endsWith(u8, resp, "\r\n\r\n"));
        }

        // Fourth request: handler returning 1xx in a single-response terminal send path is coerced to 500.
        {
            var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
            defer cli.close(io);
            cli.setTimeouts(2_000, 2_000);
            try cli.writeAll(io, "GET /interim HTTP/1.1\r\nHost: localhost\r\n\r\n");
            var rx: [512]u8 = undefined;
            var total: usize = 0;
            while (total < rx.len) {
                const n = cli.read(io, rx[total..]) catch break;
                if (n == 0) break;
                total += n;
            }
            const resp = rx[0..total];
            try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 500 Internal Server Error\r\n"));
        }
    }
}

test "serveHttp1Listener and serveTlsListener stream 160 KiB slice responses larger than the default 64 KiB write buffer to slow readers and enforce write timeouts" {
    if (comptime builtin.os.tag == .windows) return;
    const io = std.testing.io;
    const large_len: usize = 160 * 1024; // 163,840 bytes (> 144 KiB and > 64 KiB default write_buf)

    const LargeSliceApp = http_server.Server(.{
        .routes = &[_]http_server.RouteDef{
            .{
                .method = .GET,
                .path = "/large-meta",
                .handler = struct {
                    fn handle(ctx: *const http_server.RequestContext) http_server.Response {
                        assert(ctx.scratch.len >= large_len);
                        const out = ctx.scratch[0..large_len];
                        for (out, 0..) |*b, idx| {
                            b.* = 'A' + @as(u8, @intCast((idx *% 31 + 17) % 26));
                        }
                        var resp = http_server.Response{
                            .status = 201,
                            .content_type = "application/json",
                            .body = .{ .slice = out },
                        };
                        _ = resp.addHeader("X-Meta-Version", "7");
                        _ = resp.addHeader("Cache-Control", "no-store");
                        return resp;
                    }
                }.handle,
            },
        },
    });

    // 1. Plain HTTP/1.1 with default 64 KiB write buffer, 192 KiB scratch storage, and a slow reader.
    {
        var app = LargeSliceApp{};
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);

        const scratch_mem = try std.testing.allocator.alloc(u8, 192 * 1024);
        defer std.testing.allocator.free(scratch_mem);
        @memset(scratch_mem, 0);

        const srv = try std.Thread.spawn(.{}, struct {
            fn run(l: *core_io.os_driver.TcpListener, a: *LargeSliceApp, t_io: std.Io, ext_scratch: []u8) void {
                if (comptime builtin.os.tag == .linux) {
                    const sndbuf: c_int = 4096;
                    std.posix.setsockopt(l.handle(), std.posix.SOL.SOCKET, std.posix.SO.SNDBUF, std.mem.asBytes(&sndbuf)) catch {};
                }
                _ = serveHttp1Listener(t_io, LargeSliceApp, a, null, l, .{
                    .max_requests = 1,
                    .external_scratch_buf = ext_scratch,
                    .write_timeout_ms = 2_000,
                    .total_write_timeout_ms = 5_000,
                }) catch {};
            }
        }.run, .{ &listener, &app, io, scratch_mem });

        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        if (comptime builtin.os.tag == .linux) {
            const rcvbuf: c_int = 4096;
            std.posix.setsockopt(cli.handle(), std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, std.mem.asBytes(&rcvbuf)) catch {};
        }
        cli.setTimeouts(3_000, 3_000);
        try cli.writeAll(io, "GET /large-meta HTTP/1.1\r\nHost: localhost\r\n\r\n");

        const rx_buf = try std.testing.allocator.alloc(u8, large_len + 4096);
        defer std.testing.allocator.free(rx_buf);
        var total: usize = 0;
        var reads: usize = 0;
        while (total < rx_buf.len) {
            const chunk_cap = @min(@as(usize, 4096), rx_buf.len - total);
            const n = cli.read(io, rx_buf[total .. total + chunk_cap]) catch break;
            if (n == 0) break;
            total += n;
            reads += 1;
            if (reads <= 6) {
                std.Io.sleep(io, .fromMilliseconds(3), .awake) catch {};
            }
        }
        srv.join();

        const raw_resp = rx_buf[0..total];
        const parsed = try http_wire.parseHttp1ResponseHead(raw_resp[0..@min(raw_resp.len, http_wire.header_bytes_max)]);
        try std.testing.expectEqual(@as(u16, 201), parsed.status);
        try std.testing.expectEqual(@as(?u64, large_len), parsed.content_length);
        try std.testing.expectEqualStrings("application/json", parsed.getHeader("Content-Type").?);
        try std.testing.expectEqualStrings("7", parsed.getHeader("X-Meta-Version").?);
        try std.testing.expectEqualStrings("no-store", parsed.getHeader("Cache-Control").?);

        const body = raw_resp[parsed.body_offset..];
        try std.testing.expectEqual(large_len, body.len);
        for (body, 0..) |b, idx| {
            const expected: u8 = 'A' + @as(u8, @intCast((idx *% 31 + 17) % 26));
            if (b != expected) return error.TestUnexpectedResult;
        }
        // Verify scratch storage was zeroed only after the response write finished.
        for (scratch_mem[0..64]) |b| {
            try std.testing.expectEqual(@as(u8, 0), b);
        }
    }

    // 2. Stalled reader on a large slice response triggers write timeout within bounded time.
    if (comptime builtin.os.tag == .linux) {
        var app = LargeSliceApp{};
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);

        const scratch_mem = try std.testing.allocator.alloc(u8, 192 * 1024);
        defer std.testing.allocator.free(scratch_mem);

        const srv = try std.Thread.spawn(.{}, struct {
            fn run(l: *core_io.os_driver.TcpListener, a: *LargeSliceApp, t_io: std.Io, ext_scratch: []u8) void {
                _ = serveHttp1Listener(t_io, LargeSliceApp, a, null, l, .{
                    .max_requests = 1,
                    .external_scratch_buf = ext_scratch,
                    .write_timeout_ms = 50,
                    .total_write_timeout_ms = 120,
                }) catch {};
            }
        }.run, .{ &listener, &app, io, scratch_mem });

        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        const rcvbuf: c_int = 2048;
        std.posix.setsockopt(cli.handle(), std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, std.mem.asBytes(&rcvbuf)) catch {};
        const start_ns = std.Io.Clock.awake.now(io).nanoseconds;
        try cli.writeAll(io, "GET /large-meta HTTP/1.1\r\nHost: localhost\r\n\r\n");
        // Do not read from cli; wait for server thread to time out the backpressured 160 KiB write and exit.
        srv.join();
        const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - start_ns, std.time.ns_per_ms);
        try std.testing.expect(elapsed_ms < 2_500);
    }

    // 3. TLS 1.3 (serveTlsListener) with a 160 KiB slice response, default 64 KiB write buffer, and slow reader.
    if (comptime build_options.enable_tls) {
        var app = LargeSliceApp{};
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);

        const scratch_mem = try std.testing.allocator.alloc(u8, 192 * 1024);
        defer std.testing.allocator.free(scratch_mem);

        const srv = try std.Thread.spawn(.{}, struct {
            fn run(l: *core_io.os_driver.TcpListener, a: *LargeSliceApp, t_io: std.Io, ext_scratch: []u8) void {
                _ = serveTlsListener(t_io, LargeSliceApp, a, null, l, .{
                    .serve = .{
                        .max_requests = 1,
                        .external_scratch_buf = ext_scratch,
                        .write_timeout_ms = 2_000,
                        .total_write_timeout_ms = 5_000,
                    },
                }) catch {};
            }
        }.run, .{ &listener, &app, io, scratch_mem });

        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        cli.setTimeouts(3_000, 3_000);

        const method = c.TLS_client_method() orelse return error.TlsInitFailed;
        const ctx = c.SSL_CTX_new(method) orelse return error.TlsInitFailed;
        defer c.SSL_CTX_free(ctx);
        _ = c.SSL_CTX_set_min_proto_version(ctx, c.TLS1_3_VERSION);
        c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_NONE, null);

        const ssl = c.SSL_new(ctx) orelse return error.TlsInitFailed;
        defer c.SSL_free(ssl);
        var bio_cli = try TestBioClient.init(io, &cli, ssl);
        defer bio_cli.deinit();
        try std.testing.expect(bio_cli.connect());

        const req = "GET /large-meta HTTP/1.1\r\nHost: localhost\r\n\r\n";
        try std.testing.expect(bio_cli.write(req));

        const rx_buf = try std.testing.allocator.alloc(u8, large_len + 4096);
        defer std.testing.allocator.free(rx_buf);
        var total: usize = 0;
        var reads: usize = 0;
        while (total < rx_buf.len) {
            const chunk_cap = @min(@as(usize, 4096), rx_buf.len - total);
            const n = bio_cli.read(rx_buf[total .. total + chunk_cap]);
            if (n <= 0) break;
            total += @intCast(n);
            reads += 1;
            if (reads <= 6) {
                std.Io.sleep(io, .fromMilliseconds(3), .awake) catch {};
            }
        }
        srv.join();

        const raw_resp = rx_buf[0..total];
        const parsed = try http_wire.parseHttp1ResponseHead(raw_resp[0..@min(raw_resp.len, http_wire.header_bytes_max)]);
        try std.testing.expectEqual(@as(u16, 201), parsed.status);
        try std.testing.expectEqual(@as(?u64, large_len), parsed.content_length);
        try std.testing.expectEqualStrings("application/json", parsed.getHeader("Content-Type").?);
        try std.testing.expectEqualStrings("7", parsed.getHeader("X-Meta-Version").?);
        try std.testing.expectEqualStrings("no-store", parsed.getHeader("Cache-Control").?);

        const body = raw_resp[parsed.body_offset..];
        try std.testing.expectEqual(large_len, body.len);
        for (body, 0..) |b, idx| {
            const expected: u8 = 'A' + @as(u8, @intCast((idx *% 31 + 17) % 26));
            if (b != expected) return error.TestUnexpectedResult;
        }
    }
}

test "serveHttpPumpListener and serveTlsPumpListener bound drain past drain_grace_ms and return AcceptFailed when listener becomes invalid" {
    const io = std.testing.io;
    const App = http_server.Server(.{
        .routes = &.{
            .{ .method = .GET, .path = "/ping", .handler = struct {
                fn handle(_: *const http_server.RequestContext) http_server.Response {
                    return .{ .status = 200, .body = .{ .slice = "pong" } };
                }
            }.handle },
        },
    });
    var app = App{};

    // Case 1: Invalid listener with zero active connections returns AcceptFailed immediately.
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(io);
        var invalid_immediate = listener;
        invalid_immediate.server.socket.handle = core_io.poller.invalid_socket;
        try std.testing.expectError(error.AcceptFailed, serveHttpPumpListener(io, App, &app, null, &invalid_immediate, .{
            .handle_signals = false,
            .drain_grace_ms = 40,
        }));
        if (comptime build_options.enable_tls) {
            try std.testing.expectError(error.AcceptFailed, serveTlsPumpListener(io, App, &app, null, &invalid_immediate, .{
                .serve = .{
                    .handle_signals = false,
                    .drain_grace_ms = 40,
                },
            }));
        }
    }

    // Case 2: Listener invalidated while an in-flight partial request is retained for drain
    // waits up to drain_grace_ms, then exits with error.AcceptFailed instead of hanging until read_timeout_ms.
    if (comptime @import("builtin").os.tag != .windows) {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        const listen_fd = listener.handle();
        var listener_closed_raw = false;
        defer if (!listener_closed_raw) listener.close(io);

        var serve_err: ?anyerror = null;
        const srv = try std.Thread.spawn(.{}, struct {
            fn run(l: *core_io.os_driver.TcpListener, a: *App, server_io: std.Io, out_err: *?anyerror) void {
                serveHttpPumpListener(server_io, App, a, null, l, .{
                    .handle_signals = false,
                    .read_timeout_ms = 5_000,
                    .drain_grace_ms = 60,
                }) catch |err| {
                    out_err.* = err;
                };
            }
        }.run, .{ &listener, &app, io, &serve_err });
        var srv_joined = false;
        defer if (!srv_joined) {
            app.beginDrain();
            srv.join();
        };

        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        cli.setTimeouts(2_000, 2_000);
        try cli.writeAll(io, "GET /ping HTTP/1.1\r\nHost: local");
        std.Io.sleep(io, .fromMilliseconds(20), .awake) catch {};

        const start_ns = std.Io.Clock.awake.now(io).nanoseconds;
        core_io.poller.closeSocket(listen_fd);
        listener_closed_raw = true;

        srv.join();
        srv_joined = true;
        const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - start_ns, std.time.ns_per_ms);
        try std.testing.expectEqual(@as(?anyerror, error.AcceptFailed), serve_err);
        try std.testing.expect(elapsed_ms >= 40 and elapsed_ms < 2_000);
    }

    // Case 3: Same bounded drain verification for serveTlsPumpListener when TLS is enabled.
    if (comptime build_options.enable_tls and @import("builtin").os.tag != .windows) {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        const listen_fd = listener.handle();
        var listener_closed_raw = false;
        defer if (!listener_closed_raw) listener.close(io);

        var serve_err: ?anyerror = null;
        const srv = try std.Thread.spawn(.{}, struct {
            fn run(l: *core_io.os_driver.TcpListener, a: *App, server_io: std.Io, out_err: *?anyerror) void {
                serveTlsPumpListener(server_io, App, a, null, l, .{
                    .serve = .{
                        .handle_signals = false,
                        .read_timeout_ms = 5_000,
                        .drain_grace_ms = 60,
                    },
                }) catch |err| {
                    out_err.* = err;
                };
            }
        }.run, .{ &listener, &app, io, &serve_err });
        var srv_joined = false;
        defer if (!srv_joined) {
            app.beginDrain();
            srv.join();
        };

        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        cli.setTimeouts(2_000, 2_000);
        const method = c.TLS_client_method() orelse return error.TlsInitFailed;
        const ctx = c.SSL_CTX_new(method) orelse return error.TlsInitFailed;
        defer c.SSL_CTX_free(ctx);
        _ = c.SSL_CTX_set_min_proto_version(ctx, c.TLS1_3_VERSION);
        c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_NONE, null);
        const ssl = c.SSL_new(ctx) orelse return error.TlsInitFailed;
        defer c.SSL_free(ssl);
        var bio_cli = try TestBioClient.init(io, &cli, ssl);
        defer bio_cli.deinit();
        try std.testing.expect(bio_cli.connect());
        const partial = "GET /ping HTTP/1.1\r\nHost: local";
        try std.testing.expect(bio_cli.write(partial));
        std.Io.sleep(io, .fromMilliseconds(20), .awake) catch {};

        const start_ns = std.Io.Clock.awake.now(io).nanoseconds;
        core_io.poller.closeSocket(listen_fd);
        listener_closed_raw = true;

        srv.join();
        srv_joined = true;
        const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - start_ns, std.time.ns_per_ms);
        try std.testing.expectEqual(@as(?anyerror, error.AcceptFailed), serve_err);
        try std.testing.expect(elapsed_ms >= 40 and elapsed_ms < 2_000);
    }
}

test "serveTlsListener prefers hybrid X25519MLKEM768 over classical-first client and rejects unpinned P-384" {
    if (comptime !build_options.enable_tls or builtin.os.tag == .windows) return;
    const io = std.testing.io;

    const App = http_server.Server(.{
        .routes = &.{
            .{ .method = .GET, .path = "/pq", .handler = struct {
                fn handle(_: *const http_server.RequestContext) http_server.Response {
                    return .{ .status = 200, .body = .{ .slice = "pq-ok" } };
                }
            }.handle },
        },
    });
    var app = App{};
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);

    const srv = try std.Thread.spawn(.{}, struct {
        fn run(l: *core_io.os_driver.TcpListener, a: *App, server_io: std.Io) void {
            serveTlsListener(server_io, App, a, null, l, .{
                .serve = .{
                    .max_requests = 2,
                    .handle_signals = false,
                },
            }) catch {};
        }
    }.run, .{ &listener, &app, io });
    defer srv.join();

    // 1. Unpinned P-384-only client is rejected by serveTlsListener.
    {
        const cli_raw = try tls.ctx.createClientCtx(.{
            .groups = "P-384",
            .verify_peer = false,
            .insecure_skip_verify = true,
        });
        defer tls.ctx.freeCtx(cli_raw);
        const cli_ctx: *c.SSL_CTX = @ptrCast(@alignCast(cli_raw));
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        cli.setTimeouts(2_000, 2_000);
        const ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(ssl);
        try std.testing.expectEqual(@as(c_int, 1), c.SSL_set_fd(ssl, @intCast(cli.handle())));
        try std.testing.expect(c.SSL_connect(ssl) != 1);
    }

    // 2. Classical-first client (X25519:X25519MLKEM768) negotiates hybrid X25519MLKEM768 (0x11EC) via server preference.
    {
        const cli_raw = try tls.ctx.createClientCtx(.{
            .groups = "X25519:X25519MLKEM768",
            .verify_peer = false,
            .insecure_skip_verify = true,
        });
        defer tls.ctx.freeCtx(cli_raw);
        const cli_ctx: *c.SSL_CTX = @ptrCast(@alignCast(cli_raw));
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        cli.setTimeouts(2_000, 2_000);
        const ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(ssl);
        try std.testing.expectEqual(@as(c_int, 1), c.SSL_set_fd(ssl, @intCast(cli.handle())));
        try std.testing.expectEqual(@as(c_int, 1), c.SSL_connect(ssl));
        try std.testing.expectEqual(tls.ctx.hybrid_x25519_mlkem768_id, tls.ctx.negotiatedGroupId(ssl));
        const req = "GET /pq HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        try std.testing.expect(c.SSL_write(ssl, req.ptr, @intCast(req.len)) > 0);
        var buf: [256]u8 = undefined;
        const n = c.SSL_read(ssl, &buf, @intCast(buf.len));
        try std.testing.expect(n > 0);
        try std.testing.expect(std.mem.indexOf(u8, buf[0..@intCast(n)], "pq-ok") != null);
        _ = c.SSL_shutdown(ssl);
    }
}
