//! HTTP endpoint handlers (CORS, multipart upload, WHIP signaling, static files) for sluice-server.

const std = @import("std");
const build_options = @import("build_options");
const realtime = @import("realtime");
const http_wire = @import("http_wire");
const http_middleware = @import("http_middleware");
const http_server = @import("http_server");
const state = @import("server_state.zig");

// The HTTP/1 request can carry the origin twice, in Origin and Referer.
// Reserve 1 KiB for the request line, field names and other preflight fields.
// The response echoes it once and needs room for its other fields.
pub const h1_cors_origin_bytes_max = @min(
    (http_wire.header_bytes_max - 1024) / 2,
    http_server.stream_pump.h1_resp_head_bytes - 4096,
);
pub const cors_origin_bytes_max: usize = if (build_options.enable_h2)
    @min(
        h1_cors_origin_bytes_max,
        (http_server.stream_pump.h2_extra_header_bytes - http_server.stream_pump.h2_extra_header_reserve_bytes) / 2,
    )
else
    h1_cors_origin_bytes_max;

pub const CorsOriginError = error{ EmptyCorsOrigin, InvalidCorsOrigin, CorsOriginTooLong };

/// Rejects an origin that could never be echoed whole, before any traffic is accepted.
pub fn validateCorsOrigin(origin: []const u8) CorsOriginError!void {
    if (origin.len == 0) return error.EmptyCorsOrigin;
    if (origin.len > cors_origin_bytes_max) return error.CorsOriginTooLong;
    // A serialized origin has no whitespace or controls, and inbound Origin values are trimmed.
    for (origin) |ch| if (ch <= 0x20 or ch >= 0x7f) return error.InvalidCorsOrigin;
}

pub fn checkConfiguredCorsOrigin(origin: []const u8) CorsOriginError!void {
    validateCorsOrigin(origin) catch |err| {
        switch (err) {
            error.CorsOriginTooLong => std.debug.print("--cors-origin is {d} bytes; the limit is {d} bytes for this build\n", .{ origin.len, cors_origin_bytes_max }),
            error.EmptyCorsOrigin, error.InvalidCorsOrigin => std.debug.print("--cors-origin must be one origin or *, using printable ASCII without spaces\n", .{}),
        }
        return err;
    };
}

pub fn requestCors(allowed: ?[]const u8, method: http_wire.Method, origin: ?[]const u8, preflight: bool) http_middleware.CorsDecision {
    const origins = [_][]const u8{allowed orelse return .{ .allowed = true }};
    return http_middleware.evaluateCors(.{ .allowed_origins = &origins }, method, origin, preflight);
}

pub fn findHeaderValue(raw_req: []const u8, name: []const u8) ?[]const u8 {
    var it = std.mem.splitSequence(u8, raw_req, "\r\n");
    _ = it.next();
    while (it.next()) |line| {
        if (line.len == 0) break;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const k = std.mem.trim(u8, line[0..colon], " \t");
        if (std.ascii.eqlIgnoreCase(k, name)) {
            return std.mem.trim(u8, line[colon + 1 ..], " \t");
        }
    }
    return null;
}

pub fn extractMultipartBoundary(ct_raw: ?[]const u8) ?[]const u8 {
    const ct = ct_raw orelse return null;
    const key = "boundary=";
    const idx = std.mem.indexOf(u8, ct, key) orelse return null;
    var b = std.mem.trim(u8, ct[idx + key.len ..], " \t");
    if (std.mem.indexOfScalar(u8, b, ';')) |semi| b = std.mem.trim(u8, b[0..semi], " \t");
    if (b.len >= 2 and b[0] == '"' and b[b.len - 1] == '"') {
        b = b[1 .. b.len - 1];
    }
    if (b.len == 0 or b.len > http_wire.multipart.boundary_bytes_max) return null;
    return b;
}

/// /upload echoes two raw metadata strings: the first part's name and the last filename.
/// Their combined raw length is capped; larger summaries are refused with 413 rather than
/// failing JSON formatting with a 500.
pub const upload_metadata_bytes_max: usize = 512;
/// std.json escapes a raw byte to at most 6 bytes (`\u00XX` for control bytes).
pub const upload_json_escape_bytes_max: usize = 6;
/// Keys, quotes, punctuation and both decimal counts (u32 + usize ≤ 30 digits) fit in this.
pub const upload_json_envelope_bytes_max: usize = 128;
/// Production /upload response buffer: worst-case escaped metadata plus the envelope.
pub const upload_json_bytes_max: usize =
    upload_metadata_bytes_max * upload_json_escape_bytes_max + upload_json_envelope_bytes_max;

pub fn handleMultipartUpload(req_slice: []const u8, out_buf: []u8) http_server.Response {
    const boundary = extractMultipartBoundary(findHeaderValue(req_slice, "Content-Type")) orelse
        return .{ .status = 400, .body = .{ .slice = "missing boundary" } };

    const head_end = std.mem.indexOf(u8, req_slice, "\r\n\r\n") orelse
        return .{ .status = 400, .body = .{ .slice = "malformed request" } };
    const body = req_slice[head_end + 4 ..];

    var it = http_wire.multipart.Iterator.init(boundary, body) catch
        return .{ .status = 400, .body = .{ .slice = "invalid boundary" } };

    var parts_count: u32 = 0;
    var total_bytes: usize = 0;
    var first_name: []const u8 = "";
    var last_filename: []const u8 = "";

    while (true) {
        const maybe_part = it.next() catch
            return .{ .status = 400, .body = .{ .slice = "malformed part" } };
        const part = maybe_part orelse break;
        if (parts_count == 0) first_name = part.name;
        if (part.filename) |fn_val| last_filename = fn_val;
        parts_count += 1;
        total_bytes += part.body.len;
    }

    // Both lengths are slices of req_slice, so this sum cannot overflow; the first comparison
    // also keeps the subtraction from underflowing.
    if (first_name.len > upload_metadata_bytes_max or
        last_filename.len > upload_metadata_bytes_max - first_name.len)
    {
        return .{ .status = 413, .body = .{ .slice = "upload metadata too large" } };
    }
    // The values are raw form bytes; std.json would write invalid UTF-8 as a number array.
    if (!std.unicode.utf8ValidateSlice(first_name) or !std.unicode.utf8ValidateSlice(last_filename)) {
        return .{ .status = 400, .body = .{ .slice = "field is not utf-8" } };
    }
    // Only a caller buffer smaller than upload_json_bytes_max can make this fail (500).
    var json: std.Io.Writer = .fixed(out_buf);
    std.json.Stringify.value(.{
        .parts = parts_count,
        .total_bytes = total_bytes,
        .first_field = first_name,
        .last_filename = last_filename,
    }, .{}, &json) catch return .{ .status = 500, .body = .{ .slice = "format error" } };
    return .{ .status = 200, .content_type = "application/json", .body = .{ .slice = json.buffered() } };
}

pub fn handleWhipEndpoint(
    req_slice: []const u8,
    loc_buf: *[64]u8,
    etag_buf: *[32]u8,
    sdp_buf: *[512]u8,
) http_server.Response {
    const ct = findHeaderValue(req_slice, "Content-Type");
    if (!realtime.isSdpContentType(ct)) {
        return .{ .status = 415, .content_type = "text/plain", .body = .{ .slice = "expected sdp offer\n" } };
    }
    state.lockState();
    state.global_whip_sessions += 1;
    const sess_id = state.global_whip_sessions;
    const media_port = state.global_webrtc_session.local_port;
    state.unlockState();

    const loc = std.fmt.bufPrint(loc_buf, "/whip/session-{d}", .{sess_id}) catch "/whip/session-1";
    const etag = std.fmt.bufPrint(etag_buf, "\"whip-{d}\"", .{sess_id}) catch "\"whip-1\"";
    const answer_sdp = std.fmt.bufPrint(
        sdp_buf,
        "v=0\r\n" ++
            "o=sluice 1 1 IN IP4 127.0.0.1\r\n" ++
            "s=sluice-webrtc\r\n" ++
            "t=0 0\r\n" ++
            "a=ice-ufrag:sluice\r\n" ++
            "a=ice-pwd:sluice-ice-secret-password\r\n" ++
            "m=application {d} UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
            "c=IN IP4 127.0.0.1\r\n",
        .{media_port},
    ) catch return .{ .status = 500, .body = .{ .slice = "error" } };

    var resp = http_server.Response{
        .status = 201,
        .content_type = "application/sdp",
        .body = .{ .slice = answer_sdp },
    };
    _ = resp.addHeader("Location", loc);
    _ = resp.addHeader("ETag", etag);
    _ = resp.addHeader("Link", "<stun:127.0.0.1:3478>; rel=\"ice-server\"");
    return resp;
}

pub fn addCorsResponseHeaders(resp: *http_server.Response, allow_origin: ?[]const u8, vary_origin: bool) void {
    // Vary also belongs on the ordinary GET which can warm a browser's cache.
    if (vary_origin) _ = resp.addHeader("Vary", "Origin");
    if (allow_origin) |origin| _ = resp.addHeader("Access-Control-Allow-Origin", origin);
}

pub fn inlineResponseLimit(stream_id: i32, allow_origin: ?[]const u8) usize {
    if (stream_id > 0) return http_server.stream_pump.h2_resp_buf_bytes;
    // The H1 pump copies small bodies only when headers and body fit together.
    if (allow_origin) |origin| if (origin.len > 2048) return 0;
    return 8192;
}

pub fn handleStaticFile(
    io: std.Io,
    static_dir_path: []const u8,
    req_slice: []const u8,
    file_buf: []u8,
    etag_buf: *[64]u8,
    range_buf: *[64]u8,
) http_server.Response {
    const line_end = std.mem.indexOf(u8, req_slice, "\r\n") orelse
        return .{ .status = 400, .body = .{ .slice = "bad request" } };
    const req_line = req_slice[0..line_end];
    if (!std.mem.startsWith(u8, req_line, "GET /static/"))
        return .{ .status = 404, .body = .{ .slice = "not found" } };
    const after_prefix = req_line["GET /static/".len..];
    const sp = std.mem.indexOfScalar(u8, after_prefix, ' ') orelse
        return .{ .status = 400, .body = .{ .slice = "bad request" } };
    const raw_sub = after_prefix[0..sp];

    var clean_buf: [512]u8 = undefined;
    const rel_path = http_middleware.sanitizeStaticPath(raw_sub, &clean_buf) catch
        return .{ .status = 400, .body = .{ .slice = "invalid static" } };

    var dir = std.Io.Dir.cwd().openDir(io, static_dir_path, .{}) catch
        return .{ .status = 404, .body = .{ .slice = "not found" } };
    defer dir.close(io);

    const file = dir.openFile(io, rel_path, .{}) catch
        return .{ .status = 404, .body = .{ .slice = "not found" } };
    defer file.close(io);
    const len = file.readPositionalAll(io, file_buf, 0) catch
        return .{ .status = 404, .body = .{ .slice = "not found" } };
    if (len == file_buf.len) {
        var extra: [1]u8 = undefined;
        const extra_len = file.readPositionalAll(io, &extra, len) catch
            return .{ .status = 404, .body = .{ .slice = "not found" } };
        if (extra_len != 0) return .{ .status = 413, .body = .{ .slice = "static file too large" } };
    }
    const data = file_buf[0..len];

    var h: u64 = 14695981039346656037;
    for (data) |b| {
        h ^= b;
        h *%= 1099511628211;
    }
    const etag = std.fmt.bufPrint(etag_buf, "W/\"{x}-{d}\"", .{ h, data.len }) catch "\"0\"";

    if (findHeaderValue(req_slice, "If-None-Match")) |inm| {
        if (http_middleware.etagMatches(inm, etag)) {
            var resp = http_server.Response{ .status = 304 };
            _ = resp.addHeader("ETag", etag);
            return resp;
        }
    }

    if (findHeaderValue(req_slice, "Range")) |rng_hdr| {
        if (http_middleware.parseByteRange(rng_hdr, data.len)) |br| {
            const part = data[@intCast(br.start)..@intCast(br.end_inclusive + 1)];
            const cr = std.fmt.bufPrint(range_buf, "bytes {d}-{d}/{d}", .{ br.start, br.end_inclusive, data.len }) catch "";
            var resp = http_server.Response{ .status = 206, .body = .{ .slice = part } };
            _ = resp.addHeader("ETag", etag);
            _ = resp.addHeader("Accept-Ranges", "bytes");
            if (cr.len > 0) _ = resp.addHeader("Content-Range", cr);
            return resp;
        } else |_| {}
    }

    var resp = http_server.Response{ .status = 200, .body = .{ .slice = data } };
    _ = resp.addHeader("ETag", etag);
    _ = resp.addHeader("Accept-Ranges", "bytes");
    return resp;
}
