//! HTTP endpoint handlers (CORS, multipart upload, WHIP signaling, static files) for sluice-server.

const std = @import("std");
const builtin = @import("builtin");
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
    return handleWhipFor(&state.default_control, req_slice, loc_buf, etag_buf, sdp_buf);
}

pub fn handleWhipFor(
    control: *state.Control,
    req_slice: []const u8,
    loc_buf: *[64]u8,
    etag_buf: *[32]u8,
    sdp_buf: *[512]u8,
) http_server.Response {
    const ct = findHeaderValue(req_slice, "Content-Type");
    if (!realtime.isSdpContentType(ct)) {
        return .{ .status = 415, .content_type = "text/plain", .body = .{ .slice = "expected sdp offer\n" } };
    }
    control.lockState();
    control.whip_sessions += 1;
    const sess_id = control.whip_sessions;
    const media_port = control.webrtc_session.local_port;
    control.unlockState();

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

pub fn routeControlInlineLimit(stream_id: i32, allow_origin: ?[]const u8) usize {
    if (stream_id > 0) return http_server.stream_pump.h2_resp_buf_bytes;
    const origin_len: usize = if (allow_origin) |origin| origin.len else 0;
    const reserved = 1024 + origin_len;
    if (reserved >= http_server.stream_pump.h1_resp_head_bytes) return 0;
    return @min(8192, http_server.stream_pump.h1_resp_head_bytes - reserved);
}

const JailedOpenError = error{
    NotFound,
    IsDir,
    SymlinkRejected,
    NotRegularFile,
    InvalidPath,
};

fn mapDirOpenErr(io: std.Io, parent: std.Io.Dir, seg: []const u8, err: anyerror) JailedOpenError {
    return switch (err) {
        error.SymLinkLoop => error.SymlinkRejected,
        error.NotDir => {
            // Linux returns ENOTDIR (not ELOOP) for O_DIRECTORY | O_NOFOLLOW on a symlink.
            if (parent.statFile(io, seg, .{ .follow_symlinks = false })) |st| {
                if (st.kind == .sym_link) return error.SymlinkRejected;
            } else |_| {}
            return error.NotFound;
        },
        error.FileNotFound => error.NotFound,
        else => error.NotFound,
    };
}

fn mapFileOpenErr(err: anyerror) JailedOpenError {
    return switch (err) {
        error.SymLinkLoop => error.SymlinkRejected,
        error.IsDir => error.IsDir,
        error.FileNotFound, error.NotDir => error.NotFound,
        else => error.NotFound,
    };
}

/// Opens `rel_file` under `static_root/route_static_dir` using component-by-component
/// `follow_symlinks = false` (`O_NOFOLLOW`) traversal so no intermediate directory or
/// leaf symlink can escape the operator's `static_root` jail.
fn openFileJailed(
    io: std.Io,
    static_root: []const u8,
    route_static_dir: []const u8,
    rel_file: []const u8,
) JailedOpenError!std.Io.File {
    if (!http_server.snapshot.isValidRelativeStaticDir(route_static_dir)) return error.InvalidPath;
    if (rel_file.len == 0) return error.InvalidPath;

    var root_dir = std.Io.Dir.cwd().openDir(io, static_root, .{}) catch return error.NotFound;
    defer root_dir.close(io);

    var cur_dir = root_dir;
    var owns_cur = false;
    defer if (owns_cur) cur_dir.close(io);

    // Step 1: traverse `route_static_dir` under `static_root` without following symlinks.
    if (!std.mem.eql(u8, route_static_dir, ".")) {
        var dir_it = std.mem.splitScalar(u8, route_static_dir, '/');
        while (dir_it.next()) |seg| {
            if (seg.len == 0 or std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) {
                return error.InvalidPath;
            }
            const next = cur_dir.openDir(io, seg, .{ .follow_symlinks = false }) catch |err| {
                return mapDirOpenErr(io, cur_dir, seg, err);
            };
            if (owns_cur) cur_dir.close(io);
            cur_dir = next;
            owns_cur = true;
        }
    }

    // Step 2: traverse intermediate directories of `rel_file` without following symlinks.
    var seg_it = std.mem.splitScalar(u8, rel_file, '/');
    var prev_seg = seg_it.next() orelse return error.InvalidPath;
    while (seg_it.next()) |next_seg| {
        if (prev_seg.len == 0 or std.mem.eql(u8, prev_seg, ".") or std.mem.eql(u8, prev_seg, "..")) {
            return error.InvalidPath;
        }
        const next_dir = cur_dir.openDir(io, prev_seg, .{ .follow_symlinks = false }) catch |err| {
            return mapDirOpenErr(io, cur_dir, prev_seg, err);
        };
        if (owns_cur) cur_dir.close(io);
        cur_dir = next_dir;
        owns_cur = true;
        prev_seg = next_seg;
    }

    if (prev_seg.len == 0 or std.mem.eql(u8, prev_seg, ".") or std.mem.eql(u8, prev_seg, "..")) {
        return error.InvalidPath;
    }

    // Step 3: open leaf without following symlinks or blocking on FIFOs, then verify regular file.
    const file: std.Io.File = if (builtin.os.tag == .windows)
        cur_dir.openFile(io, prev_seg, .{ .follow_symlinks = false }) catch |err| {
            return mapFileOpenErr(err);
        }
    else blk_posix: {
        const fd = std.posix.openat(
            cur_dir.handle,
            prev_seg,
            .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .NONBLOCK = true, .CLOEXEC = true },
            0,
        ) catch |err| return mapFileOpenErr(err);
        break :blk_posix .{ .handle = fd, .flags = .{ .nonblocking = true } };
    };
    errdefer file.close(io);
    const st = file.stat(io) catch return error.NotFound;
    if (st.kind == .directory) return error.IsDir;
    if (st.kind != .file) return error.NotRegularFile;
    return file;
}

pub fn contentTypeForPath(path: []const u8) []const u8 {
    const dot = std.mem.lastIndexOfScalar(u8, path, '.') orelse return "application/octet-stream";
    const slash = std.mem.lastIndexOfScalar(u8, path, '/');
    if (slash) |s| if (dot < s) return "application/octet-stream";
    const ext = path[dot + 1 ..];
    if (std.ascii.eqlIgnoreCase(ext, "html") or std.ascii.eqlIgnoreCase(ext, "htm")) return "text/html; charset=utf-8";
    if (std.ascii.eqlIgnoreCase(ext, "css")) return "text/css; charset=utf-8";
    if (std.ascii.eqlIgnoreCase(ext, "js") or std.ascii.eqlIgnoreCase(ext, "mjs")) return "application/javascript; charset=utf-8";
    if (std.ascii.eqlIgnoreCase(ext, "json")) return "application/json; charset=utf-8";
    if (std.ascii.eqlIgnoreCase(ext, "svg")) return "image/svg+xml";
    if (std.ascii.eqlIgnoreCase(ext, "png")) return "image/png";
    if (std.ascii.eqlIgnoreCase(ext, "jpg") or std.ascii.eqlIgnoreCase(ext, "jpeg")) return "image/jpeg";
    if (std.ascii.eqlIgnoreCase(ext, "webp")) return "image/webp";
    if (std.ascii.eqlIgnoreCase(ext, "gif")) return "image/gif";
    if (std.ascii.eqlIgnoreCase(ext, "ico")) return "image/x-icon";
    if (std.ascii.eqlIgnoreCase(ext, "woff2")) return "font/woff2";
    if (std.ascii.eqlIgnoreCase(ext, "woff")) return "font/woff";
    if (std.ascii.eqlIgnoreCase(ext, "wasm")) return "application/wasm";
    if (std.ascii.eqlIgnoreCase(ext, "txt")) return "text/plain; charset=utf-8";
    if (std.ascii.eqlIgnoreCase(ext, "xml")) return "application/xml; charset=utf-8";
    return "application/octet-stream";
}

fn serveOpenedStaticFile(
    io: std.Io,
    file: std.Io.File,
    method: http_wire.Method,
    req_slice: []const u8,
    content_type: ?[]const u8,
    file_buf: []u8,
    etag_buf: *[64]u8,
    range_buf: *[64]u8,
) http_server.Response {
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
            if (content_type) |ct| resp.content_type = ct;
            _ = resp.addHeader("ETag", etag);
            return resp;
        }
    }

    // This handler only emits weak ETags. If-Range requires a strong validator.
    if (method == .GET and findHeaderValue(req_slice, "If-Range") == null) {
        if (findHeaderValue(req_slice, "Range")) |rng_hdr| {
            if (http_middleware.parseByteRange(rng_hdr, data.len)) |br| {
                const part = data[@intCast(br.start)..@intCast(br.end_inclusive + 1)];
                const cr = std.fmt.bufPrint(range_buf, "bytes {d}-{d}/{d}", .{ br.start, br.end_inclusive, data.len }) catch "";
                var resp = http_server.Response{ .status = 206, .body = .{ .slice = part } };
                if (content_type) |ct| resp.content_type = ct;
                _ = resp.addHeader("ETag", etag);
                _ = resp.addHeader("Accept-Ranges", "bytes");
                if (cr.len > 0) _ = resp.addHeader("Content-Range", cr);
                return resp;
            } else |err| switch (err) {
                error.RangeNotSatisfiable => {
                    const cr = std.fmt.bufPrint(range_buf, "bytes */{d}", .{data.len}) catch "";
                    var resp = http_server.Response{ .status = 416, .body = .{ .slice = "range not satisfiable" } };
                    if (cr.len > 0) _ = resp.addHeader("Content-Range", cr);
                    return resp;
                },
                error.InvalidRange => {},
            }
        }
    }

    var resp = http_server.Response{ .status = 200, .body = .{ .slice = data } };
    if (content_type) |ct| resp.content_type = ct;
    _ = resp.addHeader("ETag", etag);
    _ = resp.addHeader("Accept-Ranges", "bytes");
    return resp;
}

/// Serves a per-route `static_dir` target jailed under `static_root`.
/// Supports `GET` and `HEAD`, strips `path_prefix`, enforces `O_NOFOLLOW` traversal,
/// resolves `/` and directory paths to `index.html`, supports optional `spa_fallback`,
/// and preserves `ETag`/`304` and `Range`/`206`.
pub fn handleStaticRoute(
    io: std.Io,
    static_root: []const u8,
    route_static_dir: []const u8,
    path_prefix: []const u8,
    spa_fallback: bool,
    method: http_wire.Method,
    raw_target: []const u8,
    req_slice: []const u8,
    file_buf: []u8,
    etag_buf: *[64]u8,
    range_buf: *[64]u8,
) http_server.Response {
    if (method != .GET and method != .HEAD) {
        var resp = http_server.Response{ .status = 405, .body = .{ .slice = "method not allowed" } };
        _ = resp.addHeader("Allow", "GET, HEAD");
        return resp;
    }

    const abs_target = http_wire.parseAbsoluteRequestTarget(raw_target) catch
        return .{ .status = 400, .body = .{ .slice = "bad request" } };
    const norm_target = if (abs_target) |abs|
        (if (abs.origin_path.len == 0 or abs.origin_path[0] == '?') "/" else abs.origin_path)
    else
        raw_target;
    const clean_end = std.mem.indexOfAny(u8, norm_target, "?#") orelse norm_target.len;
    const clean_path = norm_target[0..clean_end];

    if (!http_server.snapshot.matchesPathPrefix(clean_path, path_prefix)) {
        return .{ .status = 404, .body = .{ .slice = "not found" } };
    }
    const sub = if (std.mem.eql(u8, path_prefix, "/")) clean_path else clean_path[path_prefix.len..];

    var clean_buf: [512]u8 = undefined;
    var index_buf: [544]u8 = undefined;
    var dir_index_buf: [560]u8 = undefined;
    var target_rel: []const u8 = "index.html";
    var explicit_index = false;

    if (sub.len == 0 or std.mem.eql(u8, sub, "/")) {
        target_rel = "index.html";
        explicit_index = true;
    } else {
        const had_trailing_slash = sub[sub.len - 1] == '/';
        const rel = blk_rel: {
            break :blk_rel http_middleware.sanitizeStaticPath(sub, &clean_buf) catch |err| switch (err) {
                error.EmptyPath => {
                    target_rel = "index.html";
                    explicit_index = true;
                    break :blk_rel "";
                },
                else => return .{ .status = 400, .body = .{ .slice = "invalid static" } },
            };
        };
        if (!explicit_index) {
            if (had_trailing_slash) {
                target_rel = std.fmt.bufPrint(&index_buf, "{s}/index.html", .{rel}) catch
                    return .{ .status = 400, .body = .{ .slice = "invalid static" } };
                explicit_index = true;
            } else {
                target_rel = rel;
            }
        }
    }

    var served_path = target_rel;
    const file = openFileJailed(io, static_root, route_static_dir, target_rel) catch |err| switch (err) {
        error.IsDir => blk: {
            const dir_idx = std.fmt.bufPrint(&dir_index_buf, "{s}/index.html", .{target_rel}) catch
                return .{ .status = 400, .body = .{ .slice = "invalid static" } };
            served_path = dir_idx;
            break :blk openFileJailed(io, static_root, route_static_dir, dir_idx) catch |idx_err| switch (idx_err) {
                error.NotFound => if (spa_fallback) blk_spa: {
                    served_path = "index.html";
                    break :blk_spa openFileJailed(io, static_root, route_static_dir, "index.html") catch
                        return .{ .status = 404, .body = .{ .slice = "not found" } };
                } else return .{ .status = 404, .body = .{ .slice = "not found" } },
                else => return .{ .status = 404, .body = .{ .slice = "not found" } },
            };
        },
        error.NotFound => blk: {
            if (spa_fallback and !std.mem.eql(u8, target_rel, "index.html")) {
                served_path = "index.html";
                break :blk openFileJailed(io, static_root, route_static_dir, "index.html") catch
                    return .{ .status = 404, .body = .{ .slice = "not found" } };
            }
            return .{ .status = 404, .body = .{ .slice = "not found" } };
        },
        // Never SPA-fallback on symlink rejection, non-regular files, or invalid paths.
        error.SymlinkRejected, error.NotRegularFile, error.InvalidPath => return .{ .status = 404, .body = .{ .slice = "not found" } },
    };
    defer file.close(io);

    return serveOpenedStaticFile(io, file, method, req_slice, contentTypeForPath(served_path), file_buf, etag_buf, range_buf);
}

/// Standalone entry point for callers with a raw HTTP/1 request.
pub fn handleStaticFile(
    io: std.Io,
    static_dir_path: []const u8,
    req_slice: []const u8,
    file_buf: []u8,
    etag_buf: *[64]u8,
    range_buf: *[64]u8,
) http_server.Response {
    const head = http_wire.parseHttp1Head(req_slice) catch
        return .{ .status = 400, .body = .{ .slice = "bad request" } };
    const path = http_server.route_preview.pathWithoutQuery(head.path);
    return handleStaticFileParsed(io, static_dir_path, head.method, path, req_slice, file_buf, etag_buf, range_buf);
}

/// Dispatch already parsed the request and removed the query from the path.
pub fn handleStaticFileParsed(
    io: std.Io,
    static_dir_path: []const u8,
    method: http_wire.Method,
    path: []const u8,
    req_slice: []const u8,
    file_buf: []u8,
    etag_buf: *[64]u8,
    range_buf: *[64]u8,
) http_server.Response {
    if (!std.mem.startsWith(u8, path, "/static/"))
        return .{ .status = 404, .body = .{ .slice = "not found" } };
    if (method != .GET and method != .HEAD) {
        var resp = http_server.Response{ .status = 405, .body = .{ .slice = "method not allowed" } };
        _ = resp.addHeader("Allow", "GET, HEAD");
        return resp;
    }
    const raw_sub = path["/static/".len..];

    var clean_buf: [512]u8 = undefined;
    const rel_path = http_middleware.sanitizeStaticPath(raw_sub, &clean_buf) catch
        return .{ .status = 400, .body = .{ .slice = "invalid static" } };

    const file = openFileJailed(io, static_dir_path, ".", rel_path) catch
        return .{ .status = 404, .body = .{ .slice = "not found" } };
    defer file.close(io);

    return serveOpenedStaticFile(io, file, method, req_slice, null, file_buf, etag_buf, range_buf);
}

test "handleStaticFile accepts the six-argument raw request API and shares dispatch semantics" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "asset.txt", .data = "asset" });
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPathFile(io, ".", &root_buf);
    const root = root_buf[0..root_len];
    var file: [64]u8 = undefined;
    var etag: [64]u8 = undefined;
    var range: [64]u8 = undefined;

    const get = "GET /static/asset.txt?v=2 HTTP/1.1\r\nHost: example.test\r\n\r\n";
    const response = handleStaticFile(io, root, get, &file, &etag, &range);
    try std.testing.expectEqual(@as(u16, 200), response.status);
    try std.testing.expectEqualStrings("asset", response.body.slice);
    const post = "POST /static/asset.txt HTTP/1.1\r\nHost: example.test\r\n\r\n";
    try std.testing.expectEqual(@as(u16, 405), handleStaticFile(io, root, post, &file, &etag, &range).status);
    try std.testing.expectEqual(@as(u16, 400), handleStaticFile(io, root, "GET /static/", &file, &etag, &range).status);
}

test "handleStaticRoute serves prefix-stripped files, index.html, SPA fallback, ETag, Range, HEAD, and rejects symlinks" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Create static root layout + outside secret file.
    try tmp.dir.createDirPath(io, "root/sites/app/guide");
    try tmp.dir.writeFile(io, .{ .sub_path = "outside.txt", .data = "TOP_SECRET" });
    try tmp.dir.writeFile(io, .{ .sub_path = "root/sites/app/index.html", .data = "<html>root-index</html>" });
    try tmp.dir.writeFile(io, .{ .sub_path = "root/sites/app/app.js", .data = "console.log('hi');" });
    try tmp.dir.writeFile(io, .{ .sub_path = "root/sites/app/guide/index.html", .data = "<html>guide-index</html>" });

    var root_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPathFile(io, "root", &root_path_buf);
    const static_root = root_path_buf[0..root_len];

    var file_buf: [4096]u8 = undefined;
    var etag_buf: [64]u8 = undefined;
    var range_buf: [64]u8 = undefined;

    // 1. Prefix stripped GET /docs/app.js -> sites/app/app.js
    const req_js = "GET /docs/app.js HTTP/1.1\r\nHost: docs.test\r\n\r\n";
    const r_js = handleStaticRoute(io, static_root, "sites/app", "/docs", false, .GET, "/docs/app.js", req_js, &file_buf, &etag_buf, &range_buf);
    try std.testing.expectEqual(@as(u16, 200), r_js.status);
    try std.testing.expectEqualStrings("application/javascript; charset=utf-8", r_js.content_type.?);
    try std.testing.expectEqualStrings("console.log('hi');", r_js.body.slice);
    var saved_etag: [64]u8 = undefined;
    var etag_val: []const u8 = "";
    for (r_js.headers[0..r_js.header_count]) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "ETag")) {
            @memcpy(saved_etag[0..h.value.len], h.value);
            etag_val = saved_etag[0..h.value.len];
        }
    }
    try std.testing.expect(etag_val.len > 0);

    // 2. HEAD is allowed and returns 200 with matching Content-Type/length.
    const req_head = "HEAD /docs/app.js HTTP/1.1\r\nHost: docs.test\r\n\r\n";
    const r_head = handleStaticRoute(io, static_root, "sites/app", "/docs", false, .HEAD, "/docs/app.js", req_head, &file_buf, &etag_buf, &range_buf);
    try std.testing.expectEqual(@as(u16, 200), r_head.status);
    try std.testing.expectEqualStrings("console.log('hi');", r_head.body.slice);

    // 3. POST returns 405 Method Not Allowed.
    const req_post = "POST /docs/app.js HTTP/1.1\r\nHost: docs.test\r\n\r\n";
    const r_post = handleStaticRoute(io, static_root, "sites/app", "/docs", false, .POST, "/docs/app.js", req_post, &file_buf, &etag_buf, &range_buf);
    try std.testing.expectEqual(@as(u16, 405), r_post.status);

    // 4. Directory index resolution: /docs, /docs/, /docs/guide, /docs/guide/
    const r_root_no_slash = handleStaticRoute(io, static_root, "sites/app", "/docs", false, .GET, "/docs", "GET /docs HTTP/1.1\r\nHost: docs.test\r\n\r\n", &file_buf, &etag_buf, &range_buf);
    try std.testing.expectEqual(@as(u16, 200), r_root_no_slash.status);
    try std.testing.expectEqualStrings("text/html; charset=utf-8", r_root_no_slash.content_type.?);
    try std.testing.expectEqualStrings("<html>root-index</html>", r_root_no_slash.body.slice);

    const r_guide_dir = handleStaticRoute(io, static_root, "sites/app", "/docs", false, .GET, "/docs/guide", "GET /docs/guide HTTP/1.1\r\nHost: docs.test\r\n\r\n", &file_buf, &etag_buf, &range_buf);
    try std.testing.expectEqual(@as(u16, 200), r_guide_dir.status);
    try std.testing.expectEqualStrings("<html>guide-index</html>", r_guide_dir.body.slice);

    const r_guide_slash = handleStaticRoute(io, static_root, "sites/app", "/docs", false, .GET, "/docs/guide/", "GET /docs/guide/ HTTP/1.1\r\nHost: docs.test\r\n\r\n", &file_buf, &etag_buf, &range_buf);
    try std.testing.expectEqual(@as(u16, 200), r_guide_slash.status);
    try std.testing.expectEqualStrings("<html>guide-index</html>", r_guide_slash.body.slice);

    // 5. Missing file: 404 when spa_fallback=false, index.html when spa_fallback=true.
    const r_miss = handleStaticRoute(io, static_root, "sites/app", "/docs", false, .GET, "/docs/settings/profile", "GET /docs/settings/profile HTTP/1.1\r\nHost: docs.test\r\n\r\n", &file_buf, &etag_buf, &range_buf);
    try std.testing.expectEqual(@as(u16, 404), r_miss.status);

    const r_spa = handleStaticRoute(io, static_root, "sites/app", "/docs", true, .GET, "/docs/settings/profile", "GET /docs/settings/profile HTTP/1.1\r\nHost: docs.test\r\n\r\n", &file_buf, &etag_buf, &range_buf);
    try std.testing.expectEqual(@as(u16, 200), r_spa.status);
    try std.testing.expectEqualStrings("text/html; charset=utf-8", r_spa.content_type.?);
    try std.testing.expectEqualStrings("<html>root-index</html>", r_spa.body.slice);

    // 6. ETag / If-None-Match -> 304 and Range -> 206 / 416.
    var inm_req_buf: [256]u8 = undefined;
    const inm_req = try std.fmt.bufPrint(&inm_req_buf, "GET /docs/app.js HTTP/1.1\r\nHost: docs.test\r\nIf-None-Match: {s}\r\n\r\n", .{etag_val});
    const r_304 = handleStaticRoute(io, static_root, "sites/app", "/docs", false, .GET, "/docs/app.js", inm_req, &file_buf, &etag_buf, &range_buf);
    try std.testing.expectEqual(@as(u16, 304), r_304.status);

    const rng_req = "GET /docs/app.js HTTP/1.1\r\nHost: docs.test\r\nRange: bytes=0-6\r\n\r\n";
    const r_206 = handleStaticRoute(io, static_root, "sites/app", "/docs", false, .GET, "/docs/app.js", rng_req, &file_buf, &etag_buf, &range_buf);
    try std.testing.expectEqual(@as(u16, 206), r_206.status);
    try std.testing.expectEqualStrings("console", r_206.body.slice);

    const resume_req = "GET /docs/app.js HTTP/1.1\r\nHost: docs.test\r\nRange: bytes=0-6\r\nIf-Range: \"previous\"\r\n\r\n";
    const resumed = handleStaticRoute(io, static_root, "sites/app", "/docs", false, .GET, "/docs/app.js", resume_req, &file_buf, &etag_buf, &range_buf);
    try std.testing.expectEqual(@as(u16, 200), resumed.status);
    try std.testing.expectEqualStrings("console.log('hi');", resumed.body.slice);

    const bad_rng_req = "GET /docs/app.js HTTP/1.1\r\nHost: docs.test\r\nRange: bytes=999-1000\r\n\r\n";
    const r_416 = handleStaticRoute(io, static_root, "sites/app", "/docs", false, .GET, "/docs/app.js", bad_rng_req, &file_buf, &etag_buf, &range_buf);
    try std.testing.expectEqual(@as(u16, 416), r_416.status);

    // 7. Path traversal rejected with 400 even when spa_fallback=true.
    const r_trav = handleStaticRoute(io, static_root, "sites/app", "/docs", true, .GET, "/docs/../../outside.txt", "GET /docs/../../outside.txt HTTP/1.1\r\nHost: docs.test\r\n\r\n", &file_buf, &etag_buf, &range_buf);
    try std.testing.expectEqual(@as(u16, 400), r_trav.status);

    // 8. O_NOFOLLOW symlink escape rejected on POSIX (file symlink, subdir symlink, and static_dir symlink).
    if (builtin.os.tag != .windows) {
        var outside_path_buf: [std.fs.max_path_bytes]u8 = undefined;
        const out_len = try tmp.dir.realPathFile(io, "outside.txt", &outside_path_buf);
        const outside_file = outside_path_buf[0..out_len];

        var parent_path_buf: [std.fs.max_path_bytes]u8 = undefined;
        const parent_len = try tmp.dir.realPathFile(io, ".", &parent_path_buf);
        const parent_dir = parent_path_buf[0..parent_len];

        try tmp.dir.symLink(io, outside_file, "root/sites/app/leak.txt", .{});
        try tmp.dir.symLink(io, parent_dir, "root/sites/app/escape_dir", .{ .is_directory = true });
        try tmp.dir.symLink(io, parent_dir, "root/sites/escape_site", .{ .is_directory = true });

        // Leaf symlink rejected even with spa_fallback=true.
        const r_sym_file = handleStaticRoute(io, static_root, "sites/app", "/docs", true, .GET, "/docs/leak.txt", "GET /docs/leak.txt HTTP/1.1\r\nHost: docs.test\r\n\r\n", &file_buf, &etag_buf, &range_buf);
        try std.testing.expectEqual(@as(u16, 404), r_sym_file.status);

        // Intermediate directory symlink rejected even with spa_fallback=true.
        const r_sym_dir = handleStaticRoute(io, static_root, "sites/app", "/docs", true, .GET, "/docs/escape_dir/outside.txt", "GET /docs/escape_dir/outside.txt HTTP/1.1\r\nHost: docs.test\r\n\r\n", &file_buf, &etag_buf, &range_buf);
        try std.testing.expectEqual(@as(u16, 404), r_sym_dir.status);

        // Route static_dir symlink rejected.
        const r_sym_site = handleStaticRoute(io, static_root, "sites/escape_site", "/docs", true, .GET, "/docs/outside.txt", "GET /docs/outside.txt HTTP/1.1\r\nHost: docs.test\r\n\r\n", &file_buf, &etag_buf, &range_buf);
        try std.testing.expectEqual(@as(u16, 404), r_sym_site.status);
    }
}

test "handleStaticRoute handles index.html directory, HEAD Range, empty-file Range, and FIFO without blocking" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "root/sites/app/diridx/index.html");
    try tmp.dir.writeFile(io, .{ .sub_path = "root/sites/app/diridx/index.html/index.html", .data = "nested-index" });
    try tmp.dir.writeFile(io, .{ .sub_path = "root/sites/app/sample.txt", .data = "abcdef" });
    try tmp.dir.writeFile(io, .{ .sub_path = "root/sites/app/empty.txt", .data = "" });

    var root_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPathFile(io, "root", &root_path_buf);
    const static_root = root_path_buf[0..root_len];

    var file_buf: [4096]u8 = undefined;
    var etag_buf: [64]u8 = undefined;
    var range_buf: [64]u8 = undefined;

    // Trailing-slash directory containing a subdirectory named index.html must not alias buffers or crash.
    const r_diridx = handleStaticRoute(io, static_root, "sites/app", "/", false, .GET, "/diridx/", "GET /diridx/ HTTP/1.1\r\nHost: a\r\n\r\n", &file_buf, &etag_buf, &range_buf);
    try std.testing.expectEqual(@as(u16, 200), r_diridx.status);
    try std.testing.expectEqualStrings("nested-index", r_diridx.body.slice);

    // HEAD ignores Range per RFC 9110 §14.2 (returns 200 for both valid and out-of-bounds ranges).
    const r_head_rng = handleStaticRoute(io, static_root, "sites/app", "/", false, .HEAD, "/sample.txt", "HEAD /sample.txt HTTP/1.1\r\nHost: a\r\nRange: bytes=0-1\r\n\r\n", &file_buf, &etag_buf, &range_buf);
    try std.testing.expectEqual(@as(u16, 200), r_head_rng.status);
    const r_head_oob = handleStaticRoute(io, static_root, "sites/app", "/", false, .HEAD, "/sample.txt", "HEAD /sample.txt HTTP/1.1\r\nHost: a\r\nRange: bytes=999-1000\r\n\r\n", &file_buf, &etag_buf, &range_buf);
    try std.testing.expectEqual(@as(u16, 200), r_head_oob.status);

    // Empty file: unknown Range unit returns 200; valid bytes= range returns 416.
    const r_empty_unit = handleStaticRoute(io, static_root, "sites/app", "/", false, .GET, "/empty.txt", "GET /empty.txt HTTP/1.1\r\nHost: a\r\nRange: widgets=0-1\r\n\r\n", &file_buf, &etag_buf, &range_buf);
    try std.testing.expectEqual(@as(u16, 200), r_empty_unit.status);
    const r_empty_bytes = handleStaticRoute(io, static_root, "sites/app", "/", false, .GET, "/empty.txt", "GET /empty.txt HTTP/1.1\r\nHost: a\r\nRange: bytes=0-1\r\n\r\n", &file_buf, &etag_buf, &range_buf);
    try std.testing.expectEqual(@as(u16, 416), r_empty_bytes.status);

    // POSIX: FIFO without writer must not block openFileJailed; returns 404 immediately.
    if (builtin.os.tag == .linux) {
        var fifo_path_buf: [std.fs.max_path_bytes]u8 = undefined;
        const fifo_path = try std.fmt.bufPrint(fifo_path_buf[0 .. fifo_path_buf.len - 1], "{s}/sites/app/pipe", .{static_root});
        fifo_path_buf[fifo_path.len] = 0;
        const fifo_z: [*:0]const u8 = fifo_path_buf[0..fifo_path.len :0];
        const rc = std.os.linux.mknodat(std.os.linux.AT.FDCWD, fifo_z, std.os.linux.S.IFIFO | 0o600, 0);
        try std.testing.expectEqual(@as(usize, 0), rc);
        const r_fifo = handleStaticRoute(io, static_root, "sites/app", "/", false, .GET, "/pipe", "GET /pipe HTTP/1.1\r\nHost: a\r\n\r\n", &file_buf, &etag_buf, &range_buf);
        try std.testing.expectEqual(@as(u16, 404), r_fifo.status);
    }
}
