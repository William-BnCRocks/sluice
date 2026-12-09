//! static_dev_server: Zero-C-dependency HTTP/1.1 static asset dev server built on
//! `core_io`, `http_wire`, and `http_middleware`.
//!
//! Designed for local web and WebAssembly development workflows (`zig build serve`):
//! - Ordered multi-root directory lookup (e.g., overlay source assets before build output).
//! - Extension-based MIME table covering HTML, JS/MJS, WASM, glTF/GLB, CSS, JSON, and images.
//! - `Cache-Control: no-store` by default so rebuilt bundles are never cached stale.
//! - Strict path canonicalization (`..`, `\`, NUL, control bytes, percent-encoded traversal)
//!   and `O_NOFOLLOW` / `O_NONBLOCK` regular-file enforcement.
//! - Bounded fixed-buffer streaming so large `.wasm` / `.glb` files serve without heap allocation.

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
    if (std.ascii.eqlIgnoreCase(ext, "woff2")) return "font/woff2";
    if (std.ascii.eqlIgnoreCase(ext, "woff")) return "font/woff";
    if (std.ascii.eqlIgnoreCase(ext, "txt")) return "text/plain; charset=utf-8";
    if (std.ascii.eqlIgnoreCase(ext, "xml")) return "application/xml; charset=utf-8";
    return "application/octet-stream";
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

/// Canonicalizes an HTTP request target into a safe relative filesystem path.
/// `/` and directory-trailing paths (`/dir/`) resolve to `index_file` (default `index.html`).
/// Rejects `..`, `\`, NUL, control bytes, and percent-encoded path traversal.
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

    const trailing_slash = clean_target[clean_target.len - 1] == '/';
    const sanitized = http_middleware.sanitizeStaticPath(clean_target, out) catch |err| switch (err) {
        error.EmptyPath => {
            if (clean_index.len > out.len) return error.BufferTooSmall;
            @memcpy(out[0..clean_index.len], clean_index);
            return out[0..clean_index.len];
        },
        else => return err,
    };

    if (trailing_slash) {
        if (sanitized.len + 1 + clean_index.len > out.len) return error.BufferTooSmall;
        out[sanitized.len] = '/';
        @memcpy(out[sanitized.len + 1 .. sanitized.len + 1 + clean_index.len], clean_index);
        return out[0 .. sanitized.len + 1 + clean_index.len];
    }

    return sanitized;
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

fn openRegularUnderRoot(io: std.Io, root_path: []const u8, rel_path: []const u8) OpenError!struct {
    file: std.Io.File,
    size: u64,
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
        if (prev_seg.len == 0 or std.mem.eql(u8, prev_seg, ".") or std.mem.eql(u8, prev_seg, "..")) {
            return error.InvalidPath;
        }
        const next_dir = cur_dir.openDir(io, prev_seg, .{ .follow_symlinks = false }) catch |err| {
            return mapOpenErr(err);
        };
        if (owns_cur) cur_dir.close(io);
        cur_dir = next_dir;
        owns_cur = true;
        prev_seg = next_seg;
    }

    if (prev_seg.len == 0 or std.mem.eql(u8, prev_seg, ".") or std.mem.eql(u8, prev_seg, "..")) {
        return error.InvalidPath;
    }
    if (builtin.os.tag == .windows and std.mem.indexOfScalar(u8, prev_seg, ':') != null) {
        return error.InvalidPath;
    }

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
    return .{ .file = file, .size = st.size };
}

const ResolvedAsset = struct {
    file: std.Io.File,
    size: u64,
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
            return .{ .file = opened.file, .size = opened.size, .served_path_len = rel_path.len };
        } else |err| switch (err) {
            error.SymlinkRejected, error.NotRegularFile, error.InvalidPath => return err,
            error.IsDir => {
                if (rel_path.len + 1 + index_file.len <= served_path_buf.len) {
                    @memcpy(served_path_buf[0..rel_path.len], rel_path);
                    served_path_buf[rel_path.len] = '/';
                    @memcpy(served_path_buf[rel_path.len + 1 .. rel_path.len + 1 + index_file.len], index_file);
                    const sub = served_path_buf[0 .. rel_path.len + 1 + index_file.len];
                    if (openRegularUnderRoot(io, root_path, sub)) |opened_idx| {
                        return .{ .file = opened_idx.file, .size = opened_idx.size, .served_path_len = sub.len };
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
    var hdr_buf: [512]u8 = undefined;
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

fn handleConnection(
    io: std.Io,
    stream: *const core_io.os_driver.TcpStream,
    cfg: Config,
    read_buf: *[http_wire.header_bytes_max]u8,
    chunk_buf: *[stream_chunk_bytes]u8,
) void {
    stream.setTimeouts(cfg.read_timeout_ms, cfg.write_timeout_ms);

    const outcome = serve_wire.readHttp1Request(io, stream, read_buf, 0, cfg.read_timeout_ms, cfg.read_timeout_ms);
    const raw_req = switch (outcome) {
        .ok => |bytes| bytes,
        .payload_too_large => {
            sendSimpleResponse(io, stream, 413, "payload too large", null, cfg.cache_control, false, cfg.write_timeout_ms);
            return;
        },
        .bad_request => {
            sendSimpleResponse(io, stream, 400, "bad request", null, cfg.cache_control, false, cfg.write_timeout_ms);
            return;
        },
    };

    const parsed = http_wire.parseHttp1Head(raw_req) catch {
        sendSimpleResponse(io, stream, 400, "bad request", null, cfg.cache_control, false, cfg.write_timeout_ms);
        return;
    };

    const is_head = parsed.method == .HEAD;
    if (parsed.method != .GET and !is_head) {
        sendSimpleResponse(io, stream, 405, "method not allowed", "Allow: GET, HEAD", cfg.cache_control, false, cfg.write_timeout_ms);
        return;
    }

    var rel_buf: [path_buf_bytes]u8 = undefined;
    const rel_path = resolvePath(parsed.path, cfg.index_file, &rel_buf) catch {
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
    var hdr_buf: [512]u8 = undefined;
    const head = std.fmt.bufPrint(
        &hdr_buf,
        "HTTP/1.1 200 OK\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nCache-Control: {s}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        .{ content_type, asset.size, cfg.cache_control },
    ) catch {
        sendSimpleResponse(io, stream, 500, "header format error", null, cfg.cache_control, is_head, cfg.write_timeout_ms);
        return;
    };

    if (!serve_wire.writePlainAll(io, stream, head, cfg.write_timeout_ms, null)) return;
    if (is_head) return;

    var offset: u64 = 0;
    while (offset < asset.size) {
        const remaining = asset.size - offset;
        const want: usize = @intCast(@min(remaining, chunk_buf.len));
        const got = asset.file.readPositionalAll(io, chunk_buf[0..want], offset) catch return;
        if (got == 0) return;
        if (!serve_wire.writePlainAll(io, stream, chunk_buf[0..got], cfg.write_timeout_ms, null)) return;
        offset += got;
    }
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

    var read_buf: [http_wire.header_bytes_max]u8 = undefined;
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
    try std.testing.expectEqualStrings("application/octet-stream", contentTypeForPath("assets/README"));
    try std.testing.expectEqualStrings("application/octet-stream", contentTypeForPath("dir.v1/noext"));
}

test "resolvePath maps index files and rejects traversal, backslashes, and NUL" {
    var buf: [path_buf_bytes]u8 = undefined;
    try std.testing.expectEqualStrings("index.html", try resolvePath("/", "index.html", &buf));
    try std.testing.expectEqualStrings("index.html", try resolvePath("/?v=2#top", "index.html", &buf));
    try std.testing.expectEqualStrings("sub/index.html", try resolvePath("/sub/", "index.html", &buf));
    try std.testing.expectEqualStrings("pkg/app.wasm", try resolvePath("/pkg/app.wasm?t=123", "index.html", &buf));

    try std.testing.expectError(error.PathTraversal, resolvePath("/../secret.txt", "index.html", &buf));
    try std.testing.expectError(error.PathTraversal, resolvePath("/a/../../secret.txt", "index.html", &buf));
    try std.testing.expectError(error.PathTraversal, resolvePath("/%2e%2e/secret.txt", "index.html", &buf));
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

test "static_dev_server serves ordered roots, WASM/GLB assets, HEAD, 404, 405, and rejects traversal/symlinks over loopback TCP" {
    if (comptime builtin.os.tag == .windows) return;

    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "overlay/sub");
    try tmp.dir.createDirPath(io, "base");
    try tmp.dir.writeFile(io, .{ .sub_path = "secret.txt", .data = "OUTSIDE_ROOT" });
    try tmp.dir.writeFile(io, .{ .sub_path = "overlay/index.html", .data = "<!doctype html><h1>overlay</h1>" });
    try tmp.dir.writeFile(io, .{ .sub_path = "overlay/sub/index.html", .data = "<h1>sub-index</h1>" });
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

    // 6. Missing asset returns 404 Not Found.
    {
        const raw = try sendRawHttp1ForTest(io, addr, "GET /does-not-exist.mjs HTTP/1.1\r\nHost: localhost\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 404 Not Found\r\n"));
    }

    // 7. Traversal and percent-encoded traversal return 400 Bad Request.
    {
        const raw1 = try sendRawHttp1ForTest(io, addr, "GET /../secret.txt HTTP/1.1\r\nHost: localhost\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw1, "HTTP/1.1 400 Bad Request\r\n"));
        const raw2 = try sendRawHttp1ForTest(io, addr, "GET /%2e%2e/secret.txt HTTP/1.1\r\nHost: localhost\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw2, "HTTP/1.1 400 Bad Request\r\n"));
    }

    // 8. Symlink escape is refused (404, never leaks OUTSIDE_ROOT).
    {
        const raw = try sendRawHttp1ForTest(io, addr, "GET /leak.txt HTTP/1.1\r\nHost: localhost\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 404 Not Found\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, raw, "OUTSIDE_ROOT") == null);
    }

    // 9. POST returns 405 Method Not Allowed with Allow: GET, HEAD.
    {
        const raw = try sendRawHttp1ForTest(io, addr, "POST /index.html HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n", &resp_buf);
        try std.testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 405 Method Not Allowed\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, raw, "Allow: GET, HEAD\r\n") != null);
    }
}
