//! TLS 1.3 memory-BIO session and HTTP/1.1 request/response I/O
//! for `http_server.serve`.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const build_options = @import("build_options");
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const tls = @import("tls");
const http_server = @import("root.zig");
const serve = @import("serve.zig");
const serve_wire = @import("serve_wire.zig");
const ServeConfig = serve.ServeConfig;
const FormatError = serve_wire.FormatError;
const ReadOutcome = serve_wire.ReadOutcome;
const isBodylessStatus = serve_wire.isBodylessStatus;
const hasExplicitContentLength = serve_wire.hasExplicitContentLength;
const releaseResponseBodyIfStream = serve_wire.releaseResponseBodyIfStream;
const formatHttp1ResponseHead = serve_wire.formatHttp1ResponseHead;
const stepChunkedInPlace = serve_wire.stepChunkedInPlace;
const computeDeadlineFromTimeoutMs = serve_wire.computeDeadlineFromTimeoutMs;
const combineDeadlines = serve_wire.combineDeadlines;
const waitStreamReady = serve_wire.waitStreamReady;
const writePlainAll = serve_wire.writePlainAll;
const slicesOverlap = serve_wire.slicesOverlap;

pub const TlsBioSession = if (build_options.enable_tls) struct {
    stream: *const core_io.os_driver.TcpStream,
    pipe: tls.bio_pipe.BioPipe,
    peer_eof: bool = false,
    rx_err: bool = false,
    tx_stash: [4096]u8 = undefined,
    tx_stash_off: usize = 0,
    tx_stash_len: usize = 0,

    fn verifyServerAlpn(required_alpn: ?*const tls.ctx.AlpnWire, ssl_raw: *anyopaque) !void {
        const alpn = required_alpn orelse return;
        if (!std.mem.eql(u8, tls.ctx.selectedAlpn(ssl_raw), alpn.protocol())) {
            return error.AlpnMismatch;
        }
    }

    fn noVerify(_: void, _: *anyopaque) !void {}

    pub fn init(
        stream: *const core_io.os_driver.TcpStream,
        role: tls.bio_pipe.Role,
        ssl_ctx_raw: *anyopaque,
    ) ?@This() {
        const pipe = tls.bio_pipe.BioPipe.init(role, ssl_ctx_raw) catch return null;
        return .{
            .stream = stream,
            .pipe = pipe,
        };
    }

    pub fn deinit(self: *@This()) void {
        self.pipe.deinit();
    }

    pub fn sslPtr(self: *const @This()) ?*anyopaque {
        return self.pipe.sslPtr();
    }

    pub fn pullAvailableCiphertext(self: *@This()) ?bool {
        var moved = false;
        var raw_buf: [16 * 1024]u8 = undefined;
        while (!self.peer_eof and !self.rx_err) {
            const space = self.pipe.netWriteGuarantee();
            if (space == 0) break;
            const cap = @min(raw_buf.len, space);
            switch (self.stream.recvNonBlocking(raw_buf[0..cap])) {
                .bytes => |n| {
                    if (n == 0) break;
                    const w = self.pipe.feedCiphertext(raw_buf[0..n]) catch return null;
                    if (w != n) return null;
                    moved = true;
                },
                .would_block => break,
                .eof => {
                    self.peer_eof = true;
                    self.pipe.eofCiphertext();
                    break;
                },
                .err => {
                    // Defer surfacing ECONNRESET/socket errors until any ciphertext already
                    // buffered in net_bio has been decrypted by SSL_read (critical on BSD/macOS
                    // when a peer closes with unread bytes after sending an early error response).
                    self.rx_err = true;
                    self.pipe.eofCiphertext();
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

        while (self.pipe.pendingCiphertext() > 0) {
            const n = self.pipe.drainCiphertext(&self.tx_stash);
            if (n == 0) break;
            self.tx_stash_off = 0;
            self.tx_stash_len = n;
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

    pub fn flushNetBio(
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
        while (self.pipe.pendingCiphertext() > 0) {
            const n = self.pipe.drainCiphertext(&out_buf);
            if (n == 0) break;
            if (!writePlainAll(io, self.stream, out_buf[0..n], write_timeout_ms, total_deadline_ns)) return false;
        }
        return true;
    }

    fn driveHandshake(
        self: *@This(),
        io: std.Io,
        read_timeout_ms: u32,
        write_timeout_ms: u32,
        total_deadline_ns: ?i96,
        verify_ctx: anytype,
        comptime verifyFn: fn (@TypeOf(verify_ctx), *anyopaque) anyerror!void,
    ) bool {
        if (!self.stream.setNonBlocking()) return false;
        var per_read_dl = computeDeadlineFromTimeoutMs(io, read_timeout_ms);
        while (true) {
            if (total_deadline_ns) |dl| {
                if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return false;
            }
            const step = self.pipe.stepHandshake(verify_ctx, verifyFn) catch {
                _ = self.flushNetBio(io, write_timeout_ms, total_deadline_ns);
                return false;
            };
            if (!self.flushNetBio(io, write_timeout_ms, total_deadline_ns)) return false;
            switch (step) {
                .established => return true,
                .want_write => continue,
                .want_read => {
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
                },
            }
        }
    }

    pub fn acceptHandshake(
        self: *@This(),
        io: std.Io,
        read_timeout_ms: u32,
        write_timeout_ms: u32,
        total_deadline_ns: ?i96,
        required_alpn: ?*const tls.ctx.AlpnWire,
    ) bool {
        return self.driveHandshake(io, read_timeout_ms, write_timeout_ms, total_deadline_ns, required_alpn, verifyServerAlpn);
    }

    pub fn connectHandshake(
        self: *@This(),
        io: std.Io,
        read_timeout_ms: u32,
        write_timeout_ms: u32,
        total_deadline_ns: ?i96,
    ) bool {
        return self.driveHandshake(io, read_timeout_ms, write_timeout_ms, total_deadline_ns, {}, noVerify);
    }

    pub fn shutdownBestEffort(self: *@This()) void {
        self.pipe.shutdownBestEffort();
        while (self.tx_stash_off < self.tx_stash_len) {
            switch (self.stream.sendNonBlocking(self.tx_stash[self.tx_stash_off..self.tx_stash_len])) {
                .bytes => |sent| self.tx_stash_off += sent,
                .would_block, .err => return,
            }
        }
        self.tx_stash_off = 0;
        self.tx_stash_len = 0;
        var out_buf: [4096]u8 = undefined;
        while (self.pipe.pendingCiphertext() > 0) {
            const n = self.pipe.drainCiphertext(&out_buf);
            if (n == 0) break;
            var off: usize = 0;
            while (off < n) {
                switch (self.stream.sendNonBlocking(out_buf[off..n])) {
                    .bytes => |sent| off += sent,
                    .would_block, .err => return,
                }
            }
        }
    }
} else struct {};

pub fn writeTlsStreamSlice(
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

pub fn writeTlsHttp1Response(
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

pub fn readTlsHttp1Request(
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
        const rd = tls_sess.pipe.readPlain(read_buf[total .. total + rem]);
        tls_sess.tryFlushNetBioNonBlocking();
        if (total_deadline_ns) |dl| {
            if (std.Io.Clock.awake.now(io).nanoseconds > dl) return .bad_request;
        }
        switch (rd) {
            .bytes => |n| {
                total += n;
            },
            .want_write => {
                if (!tls_sess.flushNetBio(io, read_timeout_ms, total_deadline_ns)) return .bad_request;
                if (eff_dl) |dl| {
                    if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return .bad_request;
                }
                continue;
            },
            .want_read => {
                const pulled = tls_sess.pullAvailableCiphertext() orelse return .bad_request;
                if (pulled) continue;
                if (tls_sess.peer_eof or tls_sess.rx_err) break;
                if (!waitStreamReady(io, tls_sess.stream, true, false, eff_dl)) return .bad_request;
                _ = tls_sess.pullAvailableCiphertext() orelse return .bad_request;
                continue;
            },
            .eof, .failed => break,
        }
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

pub fn writeTlsAll(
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
            const wr = tls_sess.pipe.writePlain(data[written .. written + rem]);
            if (!tls_sess.flushNetBio(io, write_timeout_ms, total_deadline_ns)) return false;
            if (total_deadline_ns) |dl| {
                if (std.Io.Clock.awake.now(io).nanoseconds > dl) return false;
            }
            switch (wr) {
                .wrote => |n| {
                    written += n;
                    per_op_dl = computeDeadlineFromTimeoutMs(io, write_timeout_ms);
                    break;
                },
                .want_write => {
                    if (step_dl) |dl| {
                        if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return false;
                    }
                    continue;
                },
                .want_read => {
                    const pulled = tls_sess.pullAvailableCiphertext() orelse return false;
                    if (pulled) continue;
                    if (tls_sess.peer_eof or tls_sess.rx_err) return false;
                    if (!waitStreamReady(io, tls_sess.stream, true, false, step_dl)) return false;
                    _ = tls_sess.pullAvailableCiphertext() orelse return false;
                    continue;
                },
                .failed => return false,
            }
        }
    }
    if (!tls_sess.flushNetBio(io, write_timeout_ms, total_deadline_ns)) return false;
    if (total_deadline_ns) |dl| {
        if (std.Io.Clock.awake.now(io).nanoseconds > dl) return false;
    }
    return written == data.len;
}
