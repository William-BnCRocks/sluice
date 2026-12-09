//! HTTP/1.1 response formatting, framing helpers, chunked body decoding,
//! and plain TCP request/response I/O for `http_server.serve`.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const http_server = @import("root.zig");
const serve = @import("serve.zig");

const ServeConfig = serve.ServeConfig;

pub const FormatError = error{
    BufferTooSmall,
    UnsupportedBodySource,
    InvalidHeader,
};

pub fn statusReason(status: u16) []const u8 {
    return switch (status) {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        206 => "Partial Content",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        412 => "Precondition Failed",
        413 => "Payload Too Large",
        416 => "Range Not Satisfiable",
        425 => "Too Early",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        else => "OK",
    };
}

pub fn appendBytes(out_buf: []u8, pos: *usize, bytes: []const u8) FormatError!void {
    if (bytes.len > out_buf.len - pos.*) return error.BufferTooSmall;
    @memcpy(out_buf[pos.* .. pos.* + bytes.len], bytes);
    pos.* += bytes.len;
}

pub fn isBodylessStatus(status: u16) bool {
    return (status >= 100 and status < 200) or status == 204 or status == 304;
}

pub fn forbidsContentLengthHeader(status: u16) bool {
    return (status >= 100 and status < 200) or status == 204;
}

pub fn hasExplicitContentLength(resp: *const http_server.Response) bool {
    for (resp.headerSlice()) |hdr| {
        if (std.ascii.eqlIgnoreCase(hdr.name, "Content-Length")) return true;
    }
    return false;
}

pub fn releaseResponseBodyIfStream(resp: *const http_server.Response) void {
    if (resp.body == .stream) {
        if (resp.body.stream.releaseFn) |rel| rel(resp.body.stream.ctx);
    }
}

pub fn isHeadRequestBytes(raw_req: []const u8) bool {
    return raw_req.len >= 5 and std.mem.eql(u8, raw_req[0..5], "HEAD ");
}

pub fn slicesOverlap(a: []const u8, b: []const u8) bool {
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

pub fn writePlainAll(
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

pub fn writePlainStreamSlice(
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

pub fn writeHttp1Response(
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

pub const ReadOutcome = union(enum) {
    ok: []const u8,
    payload_too_large,
    bad_request,
};

pub fn stepChunkedInPlace(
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

pub fn computeDeadlineFromTimeoutMs(io: std.Io, timeout_ms: u32) ?i96 {
    if (timeout_ms == 0) return null;
    const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
    return now_ns + (@as(i96, timeout_ms) * std.time.ns_per_ms);
}

pub fn combineDeadlines(a: ?i96, b: ?i96) ?i96 {
    if (a) |da| {
        if (b) |db| return @min(da, db);
        return da;
    }
    return b;
}

pub fn waitStreamReady(
    io: std.Io,
    stream: *const core_io.os_driver.TcpStream,
    want_read: bool,
    want_write: bool,
    step_deadline_ns: ?i96,
) bool {
    stream.waitReady(io, want_read, want_write, step_deadline_ns, null) catch return false;
    return true;
}

pub fn readHttp1Request(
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
