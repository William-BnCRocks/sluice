const std = @import("std");
const client = @import("root.zig");
const core_io = @import("core_io");
const pki = @import("pki");
const enable_tls = @import("build_options").enable_tls;
const c = if (enable_tls) @import("http_wire").c_cores.c else struct {};

fn rejectUpload(comptime use_tls: bool, io: std.Io, listener: *core_io.os_driver.TcpListener, done: *std.Io.Event, ssl_ctx: if (use_tls) *c.SSL_CTX else void) !void {
    var peer = try listener.accept(io);
    defer peer.close(io);
    peer.setTimeouts(3000, 3000);
    const ssl = if (use_tls) c.SSL_new(ssl_ctx) orelse return error.TlsInitFailed else {};
    defer if (use_tls) c.SSL_free(ssl);
    if (use_tls) {
        if (c.SSL_set_fd(ssl, peer.handle()) != 1 or c.SSL_accept(ssl) != 1) return error.TlsHandshakeFailed;
    }

    var head: [512]u8 = undefined;
    var used: usize = 0;
    while (std.mem.indexOf(u8, head[0..used], "\r\n\r\n") == null) {
        if (used == head.len) return error.HeadersTooLarge;
        const n = if (use_tls) blk: {
            const count = c.SSL_read(ssl, head[used..].ptr, @intCast(head.len - used));
            if (count <= 0) return error.TlsReadFailed;
            break :blk @as(usize, @intCast(count));
        } else try peer.read(io, head[used..]);
        if (n == 0) return error.Incomplete;
        used += n;
    }

    // Keep the connection open and stop draining the upload while its send buffer fills.
    try io.sleep(.fromMilliseconds(150), .awake);
    for ([_][]const u8{ "HTTP/1.1 100 Continue\r\n\r\n", "HTTP/1.1 413 Too Large\r\n", "Content-Length: 3\r\n\r\nbad" }) |part| {
        if (use_tls) {
            if (c.SSL_write(ssl, part.ptr, @intCast(part.len)) != part.len) return error.TlsWriteFailed;
        } else try peer.writeAll(io, part);
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    try done.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(4) } });
}

fn checkEarlyRejection(comptime use_tls: bool) !void {
    const io = std.testing.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 1);
    defer listener.close(io);
    if (comptime @import("builtin").os.tag != .windows) {
        const size: c_int = 32 * 1024;
        try std.posix.setsockopt(listener.handle(), std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, &std.mem.toBytes(size));
    }
    const ssl_ctx = if (use_tls) c.SSL_CTX_new(c.TLS_server_method()) orelse return error.TlsInitFailed else {};
    defer if (use_tls) c.SSL_CTX_free(ssl_ctx);
    if (use_tls) {
        var leaf = try pki.x509.issueLeaf(null, "localhost", "DNS:localhost", .server_auth, 7, 3600);
        defer leaf.deinit();
        if (c.SSL_CTX_use_certificate(ssl_ctx, @ptrCast(@alignCast(leaf.cert))) != 1 or
            c.SSL_CTX_use_PrivateKey(ssl_ctx, @ptrCast(@alignCast(leaf.pkey))) != 1) return error.TlsInitFailed;
    }

    const Source = struct {
        fn stream(_: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
            const bytes: [4096]u8 = @splat('x');
            const n = limit.minInt(bytes.len);
            try w.writeAll(bytes[0..n]);
            return n;
        }
    };
    var reader: std.Io.Reader = .{ .vtable = &.{ .stream = Source.stream }, .buffer = &.{}, .seek = 0, .end = 0 };
    const wire = try std.testing.allocator.alloc(u8, 4 * 1024 * 1024);
    defer std.testing.allocator.free(wire);
    const opts: client.RequestOptions = .{
        .method = .PUT,
        .ssrf_policy = .{ .allow_loopback = true },
        .upload = .{ .reader = &reader, .length = 64 * 1024 * 1024 },
        .write_timeout_ms = 0,
        .total_timeout_ms = 0,
    };
    var done: std.Io.Event = .unset;
    var task = try io.concurrent(struct {
        fn run(thread_io: std.Io, l: *core_io.os_driver.TcpListener, event: *std.Io.Event, ctx: @TypeOf(ssl_ctx)) !void {
            return rejectUpload(use_tls, thread_io, l, event, ctx);
        }
    }.run, .{ io, &listener, &done, ssl_ctx });
    defer _ = task.cancel(io) catch {};
    defer done.set(io);
    var head: [256]u8 = undefined;
    const response = if (use_tls)
        try client.requestTls13(io, listener.bound_addr, .{ .request = opts, .verify_peer = false }, wire, &head)
    else
        try client.requestHttp1(io, listener.bound_addr, opts, wire, &head);
    try std.testing.expectEqual(413, response.status);
    try std.testing.expectEqualStrings("bad", response.body);
    done.set(io);
    try task.await(io);
}

test "TCP upload receives a split early rejection while the server stops reading" {
    try checkEarlyRejection(false);
}

test "TLS upload receives a split early rejection while the server stops reading" {
    if (comptime !enable_tls or @import("builtin").os.tag == .windows) return error.SkipZigTest;
    try checkEarlyRejection(true);
}
