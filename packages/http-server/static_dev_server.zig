//! static_dev_server: Zero-C-dependency HTTP/1.1 static asset dev server built on
//! `core_io`, `http_wire`, and `http_middleware`.
//!
//! Designed for local web and WebAssembly development workflows (`zig build serve`):
//! - Ordered multi-root directory lookup (e.g., overlay source assets before build output).
//! - Extension-based MIME table covering HTML, JS/MJS, WASM, glTF/GLB, video/audio, CSS, JSON, and images.
//! - `Cache-Control: no-store` by default so rebuilt bundles are never cached stale.
//! - O(1) stat-based weak `ETag` (`If-None-Match` -> `304 Not Modified`) and RFC 9110 single-range
//!   `Range: bytes=...` (`206 Partial Content`, `Accept-Ranges: bytes`, `416 Range Not Satisfiable`).
//! - Strict path canonicalization (`..`, `\`, `:`, NUL, control bytes, percent-encoded traversal)
//!   and `O_NOFOLLOW` / `O_NONBLOCK` regular-file enforcement.
//! - Bounded fixed-buffer streaming so large `.wasm` / `.glb` / `.mp4` files serve without heap allocation.

const std = @import("std");
const builtin = @import("builtin");
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const http_middleware = @import("http_middleware");
const serve = @import("serve.zig");
const serve_wire = @import("serve_wire.zig");

pub const roots_max: usize = 8;
const stream_chunk_bytes: usize = 16 * 1024;
const path_buf_bytes: usize = http_middleware.static_path_bytes_max + 128;

pub const Config = struct {
    host: []const u8 = "127.0.0.1",
    port: u16 = 8080,
    roots: []const []const u8 = &.{"."},
    index_file: []const u8 = "index.html",
    cache_control: []const u8 = "no-store",
    backlog: u31 = 128,
    read_timeout_ms: u32 = 5_000,
    write_timeout_ms: u32 = 10_000,
    max_requests: u32 = 0,
    stop_flag: ?*const std.atomic.Value(bool) = null,
};

pub const ResolveError = http_middleware.PathError || error{InvalidIndexFile};

/// Formats the actual bound listener address as an HTTP origin URL.
pub fn formatListenUrl(addr: core_io.Address, out: []u8) std.fmt.BufPrintError![]const u8 {
    return std.fmt.bufPrint(
        out,
        "http://{d}.{d}.{d}.{d}:{d}/",
        .{ addr.ip_v4[0], addr.ip_v4[1], addr.ip_v4[2], addr.ip_v4[3], addr.port },
    );
}

/// Maps a file path's extension (ASCII case-insensitive) to its HTTP `Content-Type`.
pub fn contentTypeForPath(path: []const u8) []const u8 {
    const dot = std.mem.lastIndexOfScalar(u8, path, '.') orelse return "application/octet-stream";
    const slash = std.mem.lastIndexOfScalar(u8, path, '/');
    if (slash) |s| {
        if (dot < s) return "application/octet-stream";
    }
    const ext = path[dot + 1 ..];
    if (std.ascii.eqlIgnoreCase(ext, "html") or std.ascii.eqlIgnoreCase(ext, "htm")) return "text/html; charset=utf-8";
    if (std.ascii.eqlIgnoreCase(ext, "js") or std.ascii.eqlIgnoreCase(ext, "mjs")) return "text/javascript; charset=utf-8";
    if (std.ascii.eqlIgnoreCase(ext, "wasm")) return "application/wasm";
    if (std.ascii.eqlIgnoreCase(ext, "glb")) return "model/gltf-binary";
    if (std.ascii.eqlIgnoreCase(ext, "gltf")) return "model/gltf+json";
    if (std.ascii.eqlIgnoreCase(ext, "css")) return "text/css; charset=utf-8";
    if (std.ascii.eqlIgnoreCase(ext, "json") or std.ascii.eqlIgnoreCase(ext, "map")) return "application/json; charset=utf-8";
    if (std.ascii.eqlIgnoreCase(ext, "png")) return "image/png";
    if (std.ascii.eqlIgnoreCase(ext, "jpg") or std.ascii.eqlIgnoreCase(ext, "jpeg")) return "image/jpeg";
    if (std.ascii.eqlIgnoreCase(ext, "webp")) return "image/webp";
    if (std.ascii.eqlIgnoreCase(ext, "svg")) return "image/svg+xml";
    if (std.ascii.eqlIgnoreCase(ext, "gif")) return "image/gif";
    if (std.ascii.eqlIgnoreCase(ext, "ico")) return "image/x-icon";
    if (std.ascii.eqlIgnoreCase(ext, "mp4") or std.ascii.eqlIgnoreCase(ext, "m4v")) return "video/mp4";
    if (std.ascii.eqlIgnoreCase(ext, "webm")) return "video/webm";
    if (std.ascii.eqlIgnoreCase(ext, "mov")) return "video/quicktime";
    if (std.ascii.eqlIgnoreCase(ext, "mp3")) return "audio/mpeg";
    if (std.ascii.eqlIgnoreCase(ext, "ogg")) return "audio/ogg";
    if (std.ascii.eqlIgnoreCase(ext, "wav")) return "audio/wav";
    if (std.ascii.eqlIgnoreCase(ext, "woff2")) return "font/woff2";
    if (std.ascii.eqlIgnoreCase(ext, "woff")) return "font/woff";
    if (std.ascii.eqlIgnoreCase(ext, "txt")) return "text/plain; charset=utf-8";
    if (std.ascii.eqlIgnoreCase(ext, "xml")) return "application/xml; charset=utf-8";
    return "application/octet-stream";
}

/// Formats an O(1) stat-based weak entity tag (`W/"<size_hex>-<mtime_hex>-<ctime_hex>-<inode_hex>"`) without reading file bytes.
pub fn formatWeakEtag(size: u64, mtime_ns: i96, ctime_ns: i96, inode: u64, out: []u8) std.fmt.BufPrintError![]const u8 {
    const mtime_bits: u96 = @bitCast(mtime_ns);
    const ctime_bits: u96 = @bitCast(ctime_ns);
    return std.fmt.bufPrint(out, "W/\"{x}-{x}-{x}-{x}\"", .{ size, mtime_bits, ctime_bits, inode });
}

pub const cache_control_bytes_max: usize = 256;
pub const index_file_bytes_max: usize = 128;

pub fn isValidIndexFile(name: []const u8) bool {
    if (name.len == 0 or name.len > index_file_bytes_max) return false;
    if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return false;
    for (name) |ch| {
        if (ch == '/' or ch == '\\' or ch == '%' or ch == ':' or ch < 0x20 or ch == 0x7f) return false;
    }
    return true;
}

pub fn validateConfig(cfg: Config) error{InvalidConfig}!void {
    if (cfg.roots.len == 0 or cfg.roots.len > roots_max) return error.InvalidConfig;
    for (cfg.roots) |r| {
        if (r.len == 0) return error.InvalidConfig;
    }
    if (!isValidIndexFile(cfg.index_file)) return error.InvalidConfig;
    if (cfg.cache_control.len > cache_control_bytes_max) return error.InvalidConfig;
    for (cfg.cache_control) |ch| {
        if ((ch < 0x20 and ch != '\t') or ch == 0x7f) return error.InvalidConfig;
    }
}

fn hexVal(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => null,
    };
}

/// Canonicalizes an HTTP request target into a safe, percent-decoded relative filesystem path.
/// `/` and directory-trailing paths (`/dir/`) resolve to `index_file` (default `index.html`).
/// Rejects `..`, `\`, `:`, NUL, control bytes, malformed `%` escapes, and percent-encoded
/// path separators, dots, NULs, colons, or control bytes.
pub fn resolvePath(raw_target: []const u8, index_file: []const u8, out: []u8) ResolveError![]const u8 {
    if (!isValidIndexFile(index_file)) return error.InvalidIndexFile;
    const clean_index = index_file;

    if (raw_target.len == 0) return error.EmptyPath;

    var end = raw_target.len;
    if (std.mem.indexOfAny(u8, raw_target, "?#")) |q| {
        end = q;
    }
    const clean_target = raw_target[0..end];
    if (clean_target.len == 0 or clean_target[0] != '/') return error.InvalidByte;
    if (clean_target.len > http_middleware.static_path_bytes_max) return error.PathTooLong;

    const trailing_slash = clean_target[clean_target.len - 1] == '/';

    var written: usize = 0;
    var seg_buf: [http_middleware.static_path_bytes_max]u8 = undefined;
    var seg_it = std.mem.splitScalar(u8, clean_target, '/');
    while (seg_it.next()) |seg| {
        if (seg.len == 0) continue;

        var seg_len: usize = 0;
        var i: usize = 0;
        while (i < seg.len) : (i += 1) {
            const ch = seg[i];
            if (ch == 0 or ch == '\\' or ch == ':' or ch < 0x20 or ch == 0x7f) {
                return error.InvalidByte;
            }
            if (ch == '%') {
                if (i + 2 >= seg.len) return error.InvalidByte;
                const hi = hexVal(seg[i + 1]) orelse return error.InvalidByte;
                const lo = hexVal(seg[i + 2]) orelse return error.InvalidByte;
                const decoded: u8 = (hi << 4) | lo;
                if (decoded == 0 or decoded == '/' or decoded == '\\' or decoded == '.') {
                    return error.PathTraversal;
                }
                if (decoded == ':' or decoded < 0x20 or decoded == 0x7f) {
                    return error.InvalidByte;
                }
                seg_buf[seg_len] = decoded;
                seg_len += 1;
                i += 2;
            } else {
                seg_buf[seg_len] = ch;
                seg_len += 1;
            }
        }

        const decoded_seg = seg_buf[0..seg_len];
        if (std.mem.eql(u8, decoded_seg, ".")) continue;
        if (std.mem.eql(u8, decoded_seg, "..")) return error.PathTraversal;

        if (written > 0) {
            if (written >= out.len) return error.BufferTooSmall;
            out[written] = '/';
            written += 1;
        }
        if (written + decoded_seg.len > out.len) return error.BufferTooSmall;
        @memcpy(out[written .. written + decoded_seg.len], decoded_seg);
        written += decoded_seg.len;
    }

    if (written == 0) {
        if (clean_index.len > out.len) return error.BufferTooSmall;
        @memcpy(out[0..clean_index.len], clean_index);
        return out[0..clean_index.len];
    }

    if (trailing_slash) {
        if (written + 1 + clean_index.len > out.len) return error.BufferTooSmall;
        out[written] = '/';
        @memcpy(out[written + 1 .. written + 1 + clean_index.len], clean_index);
        return out[0 .. written + 1 + clean_index.len];
    }

    return out[0..written];
}

const OpenError = error{
    NotFound,
    IsDir,
    SymlinkRejected,
    NotRegularFile,
    InvalidPath,
};

fn mapOpenErr(err: anyerror) OpenError {
    return switch (err) {
        error.SymLinkLoop => error.SymlinkRejected,
        error.IsDir => error.IsDir,
        error.FileNotFound, error.NotDir => error.NotFound,
        else => error.NotFound,
    };
}

fn isValidPathSegment(seg: []const u8) bool {
    if (seg.len == 0 or std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) {
        return false;
    }
    if (std.mem.indexOfAny(u8, seg, ":\\") != null) return false;
    return true;
}

fn openRegularUnderRoot(io: std.Io, root_path: []const u8, rel_path: []const u8) OpenError!struct {
    file: std.Io.File,
    size: u64,
    mtime_ns: i96,
    ctime_ns: i96,
    inode: u64,
} {
    if (rel_path.len == 0) return error.InvalidPath;

    var root_dir = std.Io.Dir.cwd().openDir(io, root_path, .{}) catch return error.NotFound;
    defer root_dir.close(io);

    var cur_dir = root_dir;
    var owns_cur = false;
    defer if (owns_cur) cur_dir.close(io);

    var seg_it = std.mem.splitScalar(u8, rel_path, '/');
    var prev_seg = seg_it.next() orelse return error.InvalidPath;
    while (seg_it.next()) |next_seg| {
        if (!isValidPathSegment(prev_seg)) return error.InvalidPath;
        const next_dir = cur_dir.openDir(io, prev_seg, .{ .follow_symlinks = false }) catch |err| {
            return mapOpenErr(err);
        };
        if (owns_cur) cur_dir.close(io);
        cur_dir = next_dir;
        owns_cur = true;
        prev_seg = next_seg;
    }

    if (!isValidPathSegment(prev_seg)) return error.InvalidPath;

    const file: std.Io.File = if (builtin.os.tag == .windows)
        cur_dir.openFile(io, prev_seg, .{ .follow_symlinks = false }) catch |err| return mapOpenErr(err)
    else blk_posix: {
        const fd = std.posix.openat(
            cur_dir.handle,
            prev_seg,
            .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .NONBLOCK = true, .CLOEXEC = true },
            0,
        ) catch |err| return mapOpenErr(err);
        break :blk_posix .{ .handle = fd, .flags = .{ .nonblocking = true } };
    };
    errdefer file.close(io);

    const st = file.stat(io) catch return error.NotFound;
    if (st.kind == .directory) return error.IsDir;
    if (st.kind != .file) return error.NotRegularFile;
    const inode_u64: u64 = if (@typeInfo(@TypeOf(st.inode)).int.signedness == .signed)
        @bitCast(st.inode)
    else
        st.inode;
    return .{ .file = file, .size = st.size, .mtime_ns = st.mtime.nanoseconds, .ctime_ns = st.ctime.nanoseconds, .inode = inode_u64 };
}

const ResolvedAsset = struct {
    file: std.Io.File,
    size: u64,
    mtime_ns: i96,
    ctime_ns: i96,
    inode: u64,
    served_path_len: usize,
};

fn openFromOrderedRoots(
    io: std.Io,
    roots: []const []const u8,
    rel_path: []const u8,
    index_file: []const u8,
    served_path_buf: *[path_buf_bytes]u8,
) OpenError!ResolvedAsset {
    for (roots) |root_path| {
        if (root_path.len == 0) continue;
        if (openRegularUnderRoot(io, root_path, rel_path)) |opened| {
            @memcpy(served_path_buf[0..rel_path.len], rel_path);
            return .{ .file = opened.file, .size = opened.size, .mtime_ns = opened.mtime_ns, .ctime_ns = opened.ctime_ns, .inode = opened.inode, .served_path_len = rel_path.len };
        } else |err| switch (err) {
            error.SymlinkRejected, error.NotRegularFile, error.InvalidPath => return err,
            error.IsDir => {
                if (rel_path.len + 1 + index_file.len <= served_path_buf.len) {
                    @memcpy(served_path_buf[0..rel_path.len], rel_path);
                    served_path_buf[rel_path.len] = '/';
                    @memcpy(served_path_buf[rel_path.len + 1 .. rel_path.len + 1 + index_file.len], index_file);
                    const sub = served_path_buf[0 .. rel_path.len + 1 + index_file.len];
                    if (openRegularUnderRoot(io, root_path, sub)) |opened_idx| {
                        return .{ .file = opened_idx.file, .size = opened_idx.size, .mtime_ns = opened_idx.mtime_ns, .ctime_ns = opened_idx.ctime_ns, .inode = opened_idx.inode, .served_path_len = sub.len };
                    } else |idx_err| switch (idx_err) {
                        error.SymlinkRejected, error.NotRegularFile, error.InvalidPath => return idx_err,
                        error.NotFound, error.IsDir => {},
                    }
                }
            },
            error.NotFound => {},
        }
    }
    return error.NotFound;
}

fn sendSimpleResponse(
    io: std.Io,
    stream: *const core_io.os_driver.TcpStream,
    status: u16,
    body: []const u8,
    extra_header: ?[]const u8,
    cache_control: []const u8,
    is_head: bool,
    write_timeout_ms: u32,
) void {
    var hdr_buf: [1024]u8 = undefined;
    const reason = serve_wire.statusReason(status);
    const head = if (extra_header) |eh|
        std.fmt.bufPrint(
            &hdr_buf,
            "HTTP/1.1 {d} {s}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {d}\r\nCache-Control: {s}\r\nX-Content-Type-Options: nosniff\r\n{s}\r\nConnection: close\r\n\r\n",
            .{ status, reason, body.len, cache_control, eh },
        ) catch return
    else
        std.fmt.bufPrint(
            &hdr_buf,
            "HTTP/1.1 {d} {s}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {d}\r\nCache-Control: {s}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
            .{ status, reason, body.len, cache_control },
        ) catch return;

    if (!serve_wire.writePlainAll(io, stream, head, write_timeout_ms, null)) return;
    if (!is_head and body.len > 0) {
        _ = serve_wire.writePlainAll(io, stream, body, write_timeout_ms, null);
    }
}

fn sendNotModifiedResponse(
    io: std.Io,
    stream: *const core_io.os_driver.TcpStream,
    etag: []const u8,
    cache_control: []const u8,
    write_timeout_ms: u32,
) void {
    var hdr_buf: [1024]u8 = undefined;
    const head = std.fmt.bufPrint(
        &hdr_buf,
        "HTTP/1.1 304 Not Modified\r\nETag: {s}\r\nCache-Control: {s}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        .{ etag, cache_control },
    ) catch return;
    _ = serve_wire.writePlainAll(io, stream, head, write_timeout_ms, null);
}

fn sendRangeNotSatisfiableResponse(
    io: std.Io,
    stream: *const core_io.os_driver.TcpStream,
    total_size: u64,
    cache_control: []const u8,
    write_timeout_ms: u32,
) void {
    const body = "range not satisfiable";
    var hdr_buf: [1024]u8 = undefined;
    const head = std.fmt.bufPrint(
        &hdr_buf,
        "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {d}\r\nContent-Range: bytes */{d}\r\nAccept-Ranges: bytes\r\nCache-Control: {s}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        .{ body.len, total_size, cache_control },
    ) catch return;
    if (!serve_wire.writePlainAll(io, stream, head, write_timeout_ms, null)) return;
    _ = serve_wire.writePlainAll(io, stream, body, write_timeout_ms, null);
}

fn streamFileSlice(
    io: std.Io,
    stream: *const core_io.os_driver.TcpStream,
    file: std.Io.File,
    start_offset: u64,
    total_len: u64,
    chunk_buf: *[stream_chunk_bytes]u8,
    write_timeout_ms: u32,
) void {
    var offset = start_offset;
    var remaining = total_len;
    while (remaining > 0) {
        const want: usize = @intCast(@min(remaining, chunk_buf.len));
        const got = file.readPositionalAll(io, chunk_buf[0..want], offset) catch return;
        if (got == 0) return;
        if (!serve_wire.writePlainAll(io, stream, chunk_buf[0..got], write_timeout_ms, null)) return;
        offset += got;
        remaining -= got;
    }
}

/// RFC 9110 §13.1.1: If-Match requires strong comparison. Since static_dev_server emits a
/// weak ETag, only `*` matches an existing file; any explicit tag fails with 412.
fn ifMatchSatisfied(parsed: *const http_wire.ParsedRequest) bool {
    var saw_if_match = false;
    for (parsed.headers[0..parsed.header_count]) |hdr| {
        if (!std.ascii.eqlIgnoreCase(hdr.name, "if-match")) continue;
        saw_if_match = true;
        var it = std.mem.splitScalar(u8, hdr.value, ',');
        while (it.next()) |raw_item| {
            const item = std.mem.trim(u8, raw_item, " \t");
            if (std.mem.eql(u8, item, "*")) return true;
        }
    }
    return !saw_if_match;
}

/// Evaluates all `If-None-Match` header lines in the request (RFC 9110 §5.3).
fn ifNoneMatchMatches(parsed: *const http_wire.ParsedRequest, etag: []const u8) bool {
    for (parsed.headers[0..parsed.header_count]) |hdr| {
        if (!std.ascii.eqlIgnoreCase(hdr.name, "if-none-match")) continue;
        if (http_middleware.etagMatches(hdr.value, etag)) return true;
    }
    return false;
}

fn handleConnection(
    io: std.Io,
    stream: *const core_io.os_driver.TcpStream,
    cfg: Config,
    read_buf: *[http_wire.header_bytes_max]u8,
    chunk_buf: *[stream_chunk_bytes]u8,
) void {
    defer std.crypto.secureZero(u8, read_buf);

    stream.setTimeouts(cfg.read_timeout_ms, cfg.write_timeout_ms);

    const outcome = serve_wire.readHttp1Request(io, stream, read_buf, 0, cfg.read_timeout_ms, cfg.read_timeout_ms);
    const raw_req = switch (outcome) {
        .ok => |bytes| bytes,
        .payload_too_large => {
            const is_head_raw = serve_wire.isHeadRequestBytes(read_buf);
            sendSimpleResponse(io, stream, 413, "payload too large", null, cfg.cache_control, is_head_raw, cfg.write_timeout_ms);
            return;
        },
        .bad_request => {
            const is_head_raw = serve_wire.isHeadRequestBytes(read_buf);
            sendSimpleResponse(io, stream, 400, "bad request", null, cfg.cache_control, is_head_raw, cfg.write_timeout_ms);
            return;
        },
    };

    const parsed = http_wire.parseHttp1Head(raw_req) catch {
        const is_head_raw = serve_wire.isHeadRequestBytes(raw_req);
        sendSimpleResponse(io, stream, 400, "bad request", null, cfg.cache_control, is_head_raw, cfg.write_timeout_ms);
        return;
    };

    const is_head = parsed.method == .HEAD;
    if (parsed.method != .GET and !is_head) {
        sendSimpleResponse(io, stream, 405, "method not allowed", "Allow: GET, HEAD", cfg.cache_control, false, cfg.write_timeout_ms);
        return;
    }

    var rel_buf: [path_buf_bytes]u8 = undefined;
    const rel_path = resolvePath(parsed.originPath(), cfg.index_file, &rel_buf) catch {
        sendSimpleResponse(io, stream, 400, "invalid path", null, cfg.cache_control, is_head, cfg.write_timeout_ms);
        return;
    };

    var served_path_buf: [path_buf_bytes]u8 = undefined;
    const asset = openFromOrderedRoots(io, cfg.roots, rel_path, cfg.index_file, &served_path_buf) catch {
        sendSimpleResponse(io, stream, 404, "not found", null, cfg.cache_control, is_head, cfg.write_timeout_ms);
        return;
    };
    defer asset.file.close(io);

    const content_type = contentTypeForPath(served_path_buf[0..asset.served_path_len]);
    var etag_buf: [128]u8 = undefined;
    const etag = formatWeakEtag(asset.size, asset.mtime_ns, asset.ctime_ns, asset.inode, &etag_buf) catch {
        sendSimpleResponse(io, stream, 500, "header format error", null, cfg.cache_control, is_head, cfg.write_timeout_ms);
        return;
    };

    if (!ifMatchSatisfied(&parsed)) {
        sendSimpleResponse(io, stream, 412, "precondition failed", null, cfg.cache_control, is_head, cfg.write_timeout_ms);
        return;
    }

    if (ifNoneMatchMatches(&parsed, etag)) {
        sendNotModifiedResponse(io, stream, etag, cfg.cache_control, cfg.write_timeout_ms);
        return;
    }

    var hdr_buf: [1024]u8 = undefined;

    // RFC 9110 §13.1.5: If-Range requires strong comparison, which a weak ETag can never satisfy;
    // when If-Range is present we ignore Range and return the full 200 OK representation.
    if (!is_head and parsed.getHeader("if-range") == null) {
        if (parsed.getHeader("range")) |range_hdr| {
            if (http_middleware.parseByteRange(range_hdr, asset.size)) |br| {
                const range_len = br.length();
                const head_206 = std.fmt.bufPrint(
                    &hdr_buf,
                    "HTTP/1.1 206 Partial Content\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nContent-Range: bytes {d}-{d}/{d}\r\nAccept-Ranges: bytes\r\nETag: {s}\r\nCache-Control: {s}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
                    .{ content_type, range_len, br.start, br.end_inclusive, asset.size, etag, cfg.cache_control },
                ) catch {
                    sendSimpleResponse(io, stream, 500, "header format error", null, cfg.cache_control, false, cfg.write_timeout_ms);
                    return;
                };
                if (!serve_wire.writePlainAll(io, stream, head_206, cfg.write_timeout_ms, null)) return;
                streamFileSlice(io, stream, asset.file, br.start, range_len, chunk_buf, cfg.write_timeout_ms);
                return;
            } else |err| switch (err) {
                error.RangeNotSatisfiable => {
                    sendRangeNotSatisfiableResponse(io, stream, asset.size, cfg.cache_control, cfg.write_timeout_ms);
                    return;
                },
                error.InvalidRange => {},
            }
        }
    }

    const head = std.fmt.bufPrint(
        &hdr_buf,
        "HTTP/1.1 200 OK\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nAccept-Ranges: bytes\r\nETag: {s}\r\nCache-Control: {s}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        .{ content_type, asset.size, etag, cfg.cache_control },
    ) catch {
        sendSimpleResponse(io, stream, 500, "header format error", null, cfg.cache_control, is_head, cfg.write_timeout_ms);
        return;
    };

    if (!serve_wire.writePlainAll(io, stream, head, cfg.write_timeout_ms, null)) return;
    if (is_head) return;

    streamFileSlice(io, stream, asset.file, 0, asset.size, chunk_buf, cfg.write_timeout_ms);
}

/// Validates `cfg` and binds a `TcpListener` on `cfg.host:cfg.port`.
pub fn bindListener(io: std.Io, cfg: Config) !core_io.os_driver.TcpListener {
    try validateConfig(cfg);
    const addr = try serve.parseBindAddress(cfg.host, cfg.port);
    return core_io.os_driver.TcpListener.bind(io, addr, cfg.backlog);
}

/// Serves static files over an already-bound `TcpListener` until `cfg.max_requests`
/// is reached or `cfg.stop_flag` becomes true.
pub fn runListener(io: std.Io, listener: *core_io.os_driver.TcpListener, cfg: Config) !void {
    try validateConfig(cfg);

    var listener_mode_changed = false;
    defer if (comptime builtin.os.tag != .windows) {
        if (listener_mode_changed) _ = listener.setListenerBlocking();
    };

    var read_buf: [http_wire.header_bytes_max]u8 = @splat(0);
    var chunk_buf: [stream_chunk_bytes]u8 = undefined;

    var handled: u32 = 0;
    while (cfg.max_requests == 0 or handled < cfg.max_requests) {
        if (cfg.stop_flag) |sf| {
            if (sf.load(.acquire)) break;
        }
        if (!listener.waitReadable(25)) continue;
        if (cfg.stop_flag) |sf| {
            if (sf.load(.acquire)) break;
        }

        listener_mode_changed = true;
        var stream = (listener.acceptIfReady() catch |err| switch (err) {
            error.SystemResources => {
                io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch {};
                continue;
            },
            error.AcceptFailed => return error.AcceptFailed,
        }) orelse continue;
        defer stream.close(io);

        if (cfg.max_requests != 0) handled += 1;
        handleConnection(io, &stream, cfg, &read_buf, &chunk_buf);
    }
}

/// Binds a TCP listener on `cfg.host:cfg.port` and serves static files from `cfg.roots`.
pub fn run(io: std.Io, cfg: Config) !void {
    var listener = try bindListener(io, cfg);
    defer listener.close(io);
    try runListener(io, &listener, cfg);
}

test "formatListenUrl formats bound IPv4 address and port" {
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings(
        "http://127.0.0.1:8080/",
        try formatListenUrl(.{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 8080 }, &buf),
    );
    try std.testing.expectEqualStrings(
        "http://0.0.0.0:9090/",
        try formatListenUrl(.{ .ip_v4 = .{ 0, 0, 0, 0 }, .port = 9090 }, &buf),
    );
}

test "contentTypeForPath covers web, WASM, and 3D asset MIME types" {
    try std.testing.expectEqualStrings("text/html; charset=utf-8", contentTypeForPath("index.html"));
    try std.testing.expectEqualStrings("text/javascript; charset=utf-8", contentTypeForPath("app.mjs"));
    try std.testing.expectEqualStrings("text/javascript; charset=utf-8", contentTypeForPath("dir/main.JS"));
    try std.testing.expectEqualStrings("application/wasm", contentTypeForPath("pkg/engine.wasm"));
    try std.testing.expectEqualStrings("model/gltf-binary", contentTypeForPath("assets/rig.glb"));
    try std.testing.expectEqualStrings("model/gltf+json", contentTypeForPath("assets/rig.gltf"));
    try std.testing.expectEqualStrings("text/css; charset=utf-8", contentTypeForPath("style.css"));
    try std.testing.expectEqualStrings("application/json; charset=utf-8", contentTypeForPath("manifest.json"));
    try std.testing.expectEqualStrings("image/png", contentTypeForPath("tex/albedo.png"));
    try std.testing.expectEqualStrings("image/jpeg", contentTypeForPath("photos/hero.JPG"));
    try std.testing.expectEqualStrings("video/mp4", contentTypeForPath("media/clip.mp4"));
    try std.testing.expectEqualStrings("video/mp4", contentTypeForPath("media/clip.m4v"));
    try std.testing.expectEqualStrings("video/webm", contentTypeForPath("media/clip.webm"));
    try std.testing.expectEqualStrings("video/quicktime", contentTypeForPath("media/clip.mov"));
    try std.testing.expectEqualStrings("audio/mpeg", contentTypeForPath("audio/theme.mp3"));
    try std.testing.expectEqualStrings("audio/ogg", contentTypeForPath("audio/theme.ogg"));
    try std.testing.expectEqualStrings("audio/wav", contentTypeForPath("audio/sfx.wav"));
    try std.testing.expectEqualStrings("application/octet-stream", contentTypeForPath("assets/README"));
    try std.testing.expectEqualStrings("application/octet-stream", contentTypeForPath("dir.v1/noext"));
}

test "formatWeakEtag formats O(1) stat-based weak ETags deterministically and reflects ctime/inode changes" {
    var buf1: [128]u8 = undefined;
    var buf2: [128]u8 = undefined;
    try std.testing.expectEqualStrings("W/\"100-2a-3b-7\"", try formatWeakEtag(256, 42, 59, 7, &buf1));
    try std.testing.expectEqualStrings("W/\"0-0-0-0\"", try formatWeakEtag(0, 0, 0, 0, &buf1));
    const a = try formatWeakEtag(256, 42, 59, 7, &buf1);
    const b = try formatWeakEtag(256, 42, 60, 7, &buf2);
    try std.testing.expect(!std.mem.eql(u8, a, b));
    const c = try formatWeakEtag(256, 42, 59, 8, &buf2);
    try std.testing.expect(!std.mem.eql(u8, a, c));
    var neg_buf: [128]u8 = undefined;
    const neg = try formatWeakEtag(10, -1, -2, 3, &neg_buf);
    try std.testing.expect(std.mem.startsWith(u8, neg, "W/\"a-"));
    try std.testing.expect(std.mem.endsWith(u8, neg, "-3\""));
}

test "resolvePath decodes safe percent escapes, maps index files, and rejects traversal, drive prefixes, and control bytes" {
    var buf: [path_buf_bytes]u8 = undefined;
    try std.testing.expectEqualStrings("index.html", try resolvePath("/", "index.html", &buf));
    try std.testing.expectEqualStrings("index.html", try resolvePath("/?v=2#top", "index.html", &buf));
    try std.testing.expectEqualStrings("sub/index.html", try resolvePath("/sub/", "index.html", &buf));
    try std.testing.expectEqualStrings("pkg/app.wasm", try resolvePath("/pkg/app.wasm?t=123", "index.html", &buf));
    try std.testing.expectEqualStrings("hello world.txt", try resolvePath("/hello%20world.txt", "index.html", &buf));
    try std.testing.expectEqualStrings("100%.txt", try resolvePath("/100%25.txt", "index.html", &buf));

    try std.testing.expectError(error.PathTraversal, resolvePath("/../secret.txt", "index.html", &buf));
    try std.testing.expectError(error.PathTraversal, resolvePath("/a/../../secret.txt", "index.html", &buf));
    try std.testing.expectError(error.PathTraversal, resolvePath("/%2e%2e/secret.txt", "index.html", &buf));
    try std.testing.expectError(error.PathTraversal, resolvePath("/a%2fb.txt", "index.html", &buf));
    try std.testing.expectError(error.PathTraversal, resolvePath("/a%5cb.txt", "index.html", &buf));
    try std.testing.expectError(error.PathTraversal, resolvePath("/a%00b.txt", "index.html", &buf));
    try std.testing.expectError(error.InvalidByte, resolvePath("/C:/Windows/win.ini", "index.html", &buf));
    try std.testing.expectError(error.InvalidByte, resolvePath("/sub/C:/Windows/win.ini", "index.html", &buf));
    try std.testing.expectError(error.InvalidByte, resolvePath("/C%3A/Windows/win.ini", "index.html", &buf));
    try std.testing.expectError(error.InvalidByte, resolvePath("/a%0ab.txt", "index.html", &buf));
    try std.testing.expectError(error.InvalidByte, resolvePath("/a%2", "index.html", &buf));
    try std.testing.expectError(error.InvalidByte, resolvePath("/a\\b.txt", "index.html", &buf));
    try std.testing.expectError(error.InvalidByte, resolvePath("/a\x00b.txt", "index.html", &buf));
    try std.testing.expectError(error.InvalidByte, resolvePath("relative.txt", "index.html", &buf));
}

fn sendRawHttp1ForTest(
    io: std.Io,
    addr: core_io.Address,
    raw_req: []const u8,
    out_buf: []u8,
) ![]const u8 {
    var cli = try core_io.os_driver.TcpStream.connect(io, addr);
    defer cli.close(io);
    cli.setTimeouts(3_000, 3_000);
    try cli.writeAll(io, raw_req);
    var total: usize = 0;
    while (total < out_buf.len) {
        const n = cli.read(io, out_buf[total..]) catch 0;
        if (n == 0) break;
        total += n;
    }
    return out_buf[0..total];
}

test "static_dev_server serves ordered roots, percent-encoded names, absolute-form targets, WASM/GLB assets, HEAD, 404, 405, and rejects traversal/symlinks over loopback TCP" {
    if (comptime builtin.os.tag == .windows) return;

    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "overlay/sub");
    try tmp.dir.createDirPath(io, "base");
    try tmp.dir.writeFile(io, .{ .sub_path = "secret.txt", .data = "OUTSIDE_ROOT" });
    try tmp.dir.writeFile(io, .{ .sub_path = "overlay/index.html", .data = "<!doctype html><h1>overlay</h1>" });
    try tmp.dir.writeFile(io, .{ .sub_path = "overlay/sub/index.html", .data = "<h1>sub-index</h1>" });
    try tmp.dir.writeFile(io, .{ .sub_path = "overlay/hello world.txt", .data = "spaced-asset-ok" });
    try tmp.dir.writeFile(io, .{ .sub_path = "base/index.html", .data = "<h1>base-should-be-shadowed</h1>" });
    const wasm_magic = [_]u8{ 0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00 };
    try tmp.dir.writeFile(io, .{ .sub_path = "base/app.wasm", .data = &wasm_magic });

    // Large .glb file (>16 KiB stream chunk buffer) to verify multi-chunk streaming.
    var glb_bytes: [20 * 1024 + 17]u8 = undefined;
    for (&glb_bytes, 0..) |*b, i| b.* = @truncate((i *% 31) +% 7);
    @memcpy(glb_bytes[0..4], "glTF");
    try tmp.dir.writeFile(io, .{ .sub_path = "base/scene.glb", .data = &glb_bytes });

    // Symlink inside overlay pointing outside root.
    try tmp.dir.symLink(io, "../secret.txt", "overlay/leak.txt", .{});

    var overlay_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    var base_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const overlay_path = overlay_path_buf[0..try tmp.dir.realPathFile(io, "overlay", &overlay_path_buf)];
    const base_path = base_path_buf[0..try tmp.dir.realPathFile(io, "base", &base_path_buf)];

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
    defer listener.close(io);
    const addr = listener.bound_addr;

    var stop_flag = std.atomic.Value(bool).init(false);
    const roots = [_][]const u8{ overlay_path, base_path };

    const ServerThread = struct {
        io: std.Io,
        listener: *core_io.os_driver.TcpListener,
        roots: []const []const u8,
        stop_flag: *const std.atomic.Value(bool),

        fn main(self: @This()) void {
            runListener(self.io, self.listener, .{
                .roots = self.roots,
                .read_timeout_ms = 2_000,
                .write_timeout_ms = 2_000,
                .stop_flag = self.stop_flag,
            }) catch {};
        }
    };

    const thread = try std.Thread.spawn(.{}, ServerThread.main, .{ServerThread{
        .io = io,
        .listener = &listener,
        .roots = &roots,
        .stop_flag = &stop_flag,
    }});
    defer {
        stop_flag.store(true, .release);
        thread.join();
    }

    var resp_buf: [32 * 1024]u8 = undefined;

    // 1. GET / resolves index.html from first ordered root (overlay shadows base).
    {
        const raw = try sendRawHttp1ForTest(io, addr, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, raw, "Content-Type: text/html; charset=utf-8\r\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, raw, "Cache-Control: no-store\r\n") != null);
        try std.testing.expect(std.mem.endsWith(u8, raw, "\r\n\r\n<!doctype html><h1>overlay</h1>"));
    }

    // 2. GET /sub resolves directory index.html.
    {
        const raw = try sendRawHttp1ForTest(io, addr, "GET /sub HTTP/1.1\r\nHost: localhost\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.endsWith(u8, raw, "\r\n\r\n<h1>sub-index</h1>"));
    }

    // 3. GET /app.wasm falls through to second ordered root with application/wasm and exact WASM magic bytes.
    {
        const raw = try sendRawHttp1ForTest(io, addr, "GET /app.wasm HTTP/1.1\r\nHost: localhost\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, raw, "Content-Type: application/wasm\r\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, raw, "Content-Length: 8\r\n") != null);
        const body_start = (std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return error.TestUnexpectedResult) + 4;
        try std.testing.expectEqualSlices(u8, &wasm_magic, raw[body_start..]);
    }

    // 4. HEAD /app.wasm returns headers + Content-Length: 8 and 0 body bytes.
    {
        const raw = try sendRawHttp1ForTest(io, addr, "HEAD /app.wasm HTTP/1.1\r\nHost: localhost\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, raw, "Content-Type: application/wasm\r\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, raw, "Content-Length: 8\r\n") != null);
        try std.testing.expect(std.mem.endsWith(u8, raw, "\r\n\r\n"));
    }

    // 5. GET /scene.glb streams >16 KiB payload intact with model/gltf-binary.
    {
        const raw = try sendRawHttp1ForTest(io, addr, "GET /scene.glb HTTP/1.1\r\nHost: localhost\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, raw, "Content-Type: model/gltf-binary\r\n") != null);
        const body_start = (std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return error.TestUnexpectedResult) + 4;
        try std.testing.expectEqualSlices(u8, &glb_bytes, raw[body_start..]);
    }

    // 6. Percent-encoded filename resolves cleanly.
    {
        const raw = try sendRawHttp1ForTest(io, addr, "GET /hello%20world.txt HTTP/1.1\r\nHost: localhost\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.endsWith(u8, raw, "\r\n\r\nspaced-asset-ok"));
    }

    // 7. Absolute-form HTTP/1.1 request target resolves cleanly via originPath().
    {
        const raw = try sendRawHttp1ForTest(io, addr, "GET http://127.0.0.1/app.wasm HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 200 OK\r\n"));
        const body_start = (std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return error.TestUnexpectedResult) + 4;
        try std.testing.expectEqualSlices(u8, &wasm_magic, raw[body_start..]);
    }

    // 8. Missing asset returns 404 Not Found.
    {
        const raw = try sendRawHttp1ForTest(io, addr, "GET /does-not-exist.mjs HTTP/1.1\r\nHost: localhost\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 404 Not Found\r\n"));
    }

    // 9. Traversal, percent-encoded traversal, and drive-prefixed paths return 400 Bad Request.
    {
        const raw1 = try sendRawHttp1ForTest(io, addr, "GET /../secret.txt HTTP/1.1\r\nHost: localhost\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw1, "HTTP/1.1 400 Bad Request\r\n"));
        const raw2 = try sendRawHttp1ForTest(io, addr, "GET /%2e%2e/secret.txt HTTP/1.1\r\nHost: localhost\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw2, "HTTP/1.1 400 Bad Request\r\n"));
        const raw3 = try sendRawHttp1ForTest(io, addr, "GET /C:/Windows/win.ini HTTP/1.1\r\nHost: localhost\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw3, "HTTP/1.1 400 Bad Request\r\n"));
    }

    // 10. Malformed HEAD request returns 400 with zero body bytes.
    {
        const raw = try sendRawHttp1ForTest(io, addr, "HEAD / HTTP/1.1\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 400 Bad Request\r\n"));
        try std.testing.expect(std.mem.endsWith(u8, raw, "\r\n\r\n"));
    }

    // 11. Symlink escape is refused (404, never leaks OUTSIDE_ROOT).
    {
        const raw = try sendRawHttp1ForTest(io, addr, "GET /leak.txt HTTP/1.1\r\nHost: localhost\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 404 Not Found\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, raw, "OUTSIDE_ROOT") == null);
    }

    // 12. POST returns 405 Method Not Allowed with Allow: GET, HEAD.
    {
        const raw = try sendRawHttp1ForTest(io, addr, "POST /index.html HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 405 Method Not Allowed\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, raw, "Allow: GET, HEAD\r\n") != null);
    }
}

fn extractHeaderValueForTest(raw_resp: []const u8, name: []const u8) ?[]const u8 {
    const head_end = std.mem.indexOf(u8, raw_resp, "\r\n\r\n") orelse return null;
    const head = raw_resp[0..head_end];
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        if (std.ascii.eqlIgnoreCase(line[0..colon], name)) {
            return std.mem.trim(u8, line[colon + 1 ..], " \t");
        }
    }
    return null;
}

test "static_dev_server serves byte-range 206, 304 ETag, 416 unsatisfiable, and multi-chunk binary media over loopback TCP" {
    if (comptime builtin.os.tag == .windows) return;

    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "media");

    // 40 KiB binary .mp4 fixture (>2x the 16 KiB stream chunk buffer) to verify multi-chunk 206 streaming.
    var mp4_bytes: [40 * 1024 + 37]u8 = undefined;
    for (&mp4_bytes, 0..) |*b, i| b.* = @truncate((i *% 53) +% 19);
    @memcpy(mp4_bytes[4..8], "ftyp");
    try tmp.dir.writeFile(io, .{ .sub_path = "media/clip.mp4", .data = &mp4_bytes });
    try tmp.dir.writeFile(io, .{ .sub_path = "media/empty.bin", .data = "" });

    var media_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const media_path = media_path_buf[0..try tmp.dir.realPathFile(io, "media", &media_path_buf)];

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
    defer listener.close(io);
    const addr = listener.bound_addr;

    var stop_flag = std.atomic.Value(bool).init(false);
    const roots = [_][]const u8{media_path};

    const ServerThread = struct {
        io: std.Io,
        listener: *core_io.os_driver.TcpListener,
        roots: []const []const u8,
        stop_flag: *const std.atomic.Value(bool),

        fn main(self: @This()) void {
            runListener(self.io, self.listener, .{
                .roots = self.roots,
                .read_timeout_ms = 2_000,
                .write_timeout_ms = 2_000,
                .stop_flag = self.stop_flag,
            }) catch {};
        }
    };

    const thread = try std.Thread.spawn(.{}, ServerThread.main, .{ServerThread{
        .io = io,
        .listener = &listener,
        .roots = &roots,
        .stop_flag = &stop_flag,
    }});
    defer {
        stop_flag.store(true, .release);
        thread.join();
    }

    var resp_buf: [48 * 1024]u8 = undefined;
    var etag_copy_buf: [128]u8 = undefined;
    var etag_slice: []const u8 = "";

    // 1. HEAD /clip.mp4 advertises video/mp4, Accept-Ranges: bytes, ETag, and full Content-Length with 0 body bytes.
    {
        const raw = try sendRawHttp1ForTest(io, addr, "HEAD /clip.mp4 HTTP/1.1\r\nHost: localhost\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expectEqualStrings("video/mp4", extractHeaderValueForTest(raw, "Content-Type") orelse "");
        try std.testing.expectEqualStrings("bytes", extractHeaderValueForTest(raw, "Accept-Ranges") orelse "");
        const etag = extractHeaderValueForTest(raw, "ETag") orelse return error.TestUnexpectedResult;
        try std.testing.expect(std.mem.startsWith(u8, etag, "W/\""));
        @memcpy(etag_copy_buf[0..etag.len], etag);
        etag_slice = etag_copy_buf[0..etag.len];
        try std.testing.expect(std.mem.endsWith(u8, raw, "\r\n\r\n"));
    }

    // 2. GET with Range: bytes=0-1023 returns 206 Partial Content and exact initial 1024 bytes.
    {
        const raw = try sendRawHttp1ForTest(io, addr, "GET /clip.mp4 HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-1023\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 206 Partial Content\r\n"));
        try std.testing.expectEqualStrings("video/mp4", extractHeaderValueForTest(raw, "Content-Type") orelse "");
        try std.testing.expectEqualStrings("1024", extractHeaderValueForTest(raw, "Content-Length") orelse "");
        try std.testing.expectEqualStrings("bytes 0-1023/40997", extractHeaderValueForTest(raw, "Content-Range") orelse "");
        try std.testing.expectEqualStrings("bytes", extractHeaderValueForTest(raw, "Accept-Ranges") orelse "");
        try std.testing.expectEqualStrings(etag_slice, extractHeaderValueForTest(raw, "ETag") orelse "");
        const body_start = (std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return error.TestUnexpectedResult) + 4;
        try std.testing.expectEqualSlices(u8, mp4_bytes[0..1024], raw[body_start..]);
    }

    // 3. Mid-file multi-chunk Range (>16 KiB) streams exact byte slice across chunk boundaries.
    {
        const raw = try sendRawHttp1ForTest(io, addr, "GET /clip.mp4 HTTP/1.1\r\nHost: localhost\r\nRange: bytes=10000-29999\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 206 Partial Content\r\n"));
        try std.testing.expectEqualStrings("20000", extractHeaderValueForTest(raw, "Content-Length") orelse "");
        try std.testing.expectEqualStrings("bytes 10000-29999/40997", extractHeaderValueForTest(raw, "Content-Range") orelse "");
        const body_start = (std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return error.TestUnexpectedResult) + 4;
        try std.testing.expectEqualSlices(u8, mp4_bytes[10000..30000], raw[body_start..]);
    }

    // 4. Suffix Range: bytes=-256 returns the exact final 256 bytes.
    {
        const raw = try sendRawHttp1ForTest(io, addr, "GET /clip.mp4 HTTP/1.1\r\nHost: localhost\r\nRange: bytes=-256\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 206 Partial Content\r\n"));
        try std.testing.expectEqualStrings("256", extractHeaderValueForTest(raw, "Content-Length") orelse "");
        try std.testing.expectEqualStrings("bytes 40741-40996/40997", extractHeaderValueForTest(raw, "Content-Range") orelse "");
        const body_start = (std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return error.TestUnexpectedResult) + 4;
        try std.testing.expectEqualSlices(u8, mp4_bytes[mp4_bytes.len - 256 ..], raw[body_start..]);
    }

    // 5. Out-of-bounds Range returns 416 Range Not Satisfiable with Content-Range: bytes */<total>.
    {
        const raw = try sendRawHttp1ForTest(io, addr, "GET /clip.mp4 HTTP/1.1\r\nHost: localhost\r\nRange: bytes=999999-\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 416 Range Not Satisfiable\r\n"));
        try std.testing.expectEqualStrings("bytes */40997", extractHeaderValueForTest(raw, "Content-Range") orelse "");
        try std.testing.expectEqualStrings("bytes", extractHeaderValueForTest(raw, "Accept-Ranges") orelse "");
    }

    // 6. Range on 0-byte file returns 416 Range Not Satisfiable with Content-Range: bytes */0.
    {
        const raw = try sendRawHttp1ForTest(io, addr, "GET /empty.bin HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-0\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 416 Range Not Satisfiable\r\n"));
        try std.testing.expectEqualStrings("bytes */0", extractHeaderValueForTest(raw, "Content-Range") orelse "");
    }

    // 7. If-None-Match matching ETag returns 304 Not Modified with 0 body bytes (precedence over Range).
    {
        var req_buf: [256]u8 = undefined;
        const req = try std.fmt.bufPrint(
            &req_buf,
            "GET /clip.mp4 HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: {s}\r\nRange: bytes=0-15\r\n\r\n",
            .{etag_slice},
        );
        const raw = try sendRawHttp1ForTest(io, addr, req, &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 304 Not Modified\r\n"));
        try std.testing.expectEqualStrings(etag_slice, extractHeaderValueForTest(raw, "ETag") orelse "");
        try std.testing.expect(std.mem.endsWith(u8, raw, "\r\n\r\n"));
    }

    // 8. Malformed or multi-range Range header ignores Range and serves full 200 OK.
    {
        const raw = try sendRawHttp1ForTest(io, addr, "GET /clip.mp4 HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-10, 20-30\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 200 OK\r\n"));
        const body_start = (std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return error.TestUnexpectedResult) + 4;
        try std.testing.expectEqualSlices(u8, &mp4_bytes, raw[body_start..]);
    }

    // 9. If-Range with weak ETag falls back to full 200 OK per RFC 9110 §13.1.5.
    {
        var req_buf: [256]u8 = undefined;
        const req = try std.fmt.bufPrint(
            &req_buf,
            "GET /clip.mp4 HTTP/1.1\r\nHost: localhost\r\nIf-Range: {s}\r\nRange: bytes=0-15\r\n\r\n",
            .{etag_slice},
        );
        const raw = try sendRawHttp1ForTest(io, addr, req, &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 200 OK\r\n"));
        const body_start = (std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return error.TestUnexpectedResult) + 4;
        try std.testing.expectEqualSlices(u8, &mp4_bytes, raw[body_start..]);
    }

    // 10. Multiple If-None-Match header lines: match on second line still returns 304 Not Modified.
    {
        var req_buf: [320]u8 = undefined;
        const req = try std.fmt.bufPrint(
            &req_buf,
            "GET /clip.mp4 HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: \"other\"\r\nIf-None-Match: {s}\r\n\r\n",
            .{etag_slice},
        );
        const raw = try sendRawHttp1ForTest(io, addr, req, &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 304 Not Modified\r\n"));
        try std.testing.expectEqualStrings(etag_slice, extractHeaderValueForTest(raw, "ETag") orelse "");
        try std.testing.expect(std.mem.endsWith(u8, raw, "\r\n\r\n"));
    }

    // 11. Failed If-Match precondition returns 412 Precondition Failed before If-None-Match or Range.
    {
        const raw1 = try sendRawHttp1ForTest(
            io,
            addr,
            "GET /clip.mp4 HTTP/1.1\r\nHost: localhost\r\nIf-Match: \"obsolete\"\r\nIf-None-Match: *\r\n\r\n",
            &resp_buf,
        );
        try std.testing.expect(std.mem.startsWith(u8, raw1, "HTTP/1.1 412 Precondition Failed\r\n"));

        const raw2 = try sendRawHttp1ForTest(
            io,
            addr,
            "GET /clip.mp4 HTTP/1.1\r\nHost: localhost\r\nIf-Match: \"obsolete\"\r\nRange: bytes=0-15\r\n\r\n",
            &resp_buf,
        );
        try std.testing.expect(std.mem.startsWith(u8, raw2, "HTTP/1.1 412 Precondition Failed\r\n"));
    }

    // 12. If-Match: * succeeds on an existing file and proceeds to Range (206).
    {
        const raw = try sendRawHttp1ForTest(
            io,
            addr,
            "GET /clip.mp4 HTTP/1.1\r\nHost: localhost\r\nIf-Match: *\r\nRange: bytes=0-15\r\n\r\n",
            &resp_buf,
        );
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 206 Partial Content\r\n"));
        try std.testing.expectEqualStrings("16", extractHeaderValueForTest(raw, "Content-Length") orelse "");
    }
}
