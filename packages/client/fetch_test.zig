//! URL, loopback HTTP, timeout and trust tests for the one-call client.

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const http_wire = @import("http_wire");
const pki = @import("pki");
const tls = @import("tls");
const root = @import("root.zig");
const fetch_mod = @import("fetch.zig");

const Io = std.Io;
const net = Io.net;
const testing = std.testing;
const Url = fetch_mod.Url;
const c = if (build_options.enable_tls) http_wire.c_cores.c else struct {};

const local: root.FetchOptions = .{
    .ssrf_policy = .{ .allow_loopback = true },
    .connect_timeout_ms = 5_000,
    .read_timeout_ms = 5_000,
    .total_timeout_ms = 10_000,
};

fn with(comptime overrides: anytype) root.FetchOptions {
    var options = local;
    inline for (@typeInfo(@TypeOf(overrides)).@"struct".field_names) |name| @field(options, name) = @field(overrides, name);
    return options;
}

/// One-connection loopback server running `serve` on a second task.
const Peer = struct {
    server: net.Server,
    task: Io.Future(anyerror!void) = undefined,

    fn start(self: *Peer, comptime serve: fn (Io, net.Stream) anyerror!void) !void {
        const io = testing.io;
        const any: net.IpAddress = .{ .ip4 = .loopback(0) };
        self.server = try any.listen(io, .{});
        errdefer self.server.deinit(io);
        self.task = try io.concurrent(struct {
            fn run(task_io: Io, server: *net.Server) anyerror!void {
                const stream = try server.accept(task_io);
                defer stream.close(task_io);
                try serve(task_io, stream);
            }
        }.run, .{ io, &self.server });
    }

    /// Reports the server's own failure, such as an unexpected request.
    fn finish(self: *Peer) !void {
        defer self.server.deinit(testing.io);
        try self.task.await(testing.io);
    }

    fn stop(self: *Peer) void {
        self.task.cancel(testing.io) catch {};
        self.server.deinit(testing.io);
    }

    fn url(self: *const Peer, buf: []u8, comptime scheme: []const u8, path: []const u8) []const u8 {
        return std.fmt.bufPrint(buf, scheme ++ "://127.0.0.1:{d}{s}", .{ self.server.socket.address.getPort(), path }) catch unreachable;
    }
};

fn readHead(reader: *Io.Reader) ![]const u8 {
    var seen: usize = 1;
    while (true) {
        const bytes = try reader.peekGreedy(seen);
        if (std.mem.indexOf(u8, bytes, "\r\n\r\n")) |end| {
            reader.toss(end + 4);
            return bytes[0 .. end + 4];
        }
        seen = bytes.len + 1;
    }
}

fn stall(io: Io, _: net.Stream) anyerror!void {
    try io.sleep(.fromSeconds(60), .awake);
}

test "Url.parse splits scheme, host, port and request target" {
    var buf: [64]u8 = undefined;
    const Case = struct { []const u8, fetch_mod.Scheme, []const u8, u16, []const u8 };
    for ([_]Case{
        .{ "http://example.test", .http, "example.test", 80, "/" },
        .{ "https://example.test", .https, "example.test", 443, "/" },
        .{ "HTTPS://example.test:8443/v1/items?limit=2#frag", .https, "example.test", 8443, "/v1/items?limit=2" },
        .{ "https://example.test?x=%2F#f", .https, "example.test", 443, "/?x=%2F" },
        .{ "https://example.test#frag", .https, "example.test", 443, "/" },
        .{ "http://example.test./a%20b", .http, "example.test.", 80, "/a%20b" },
        .{ "http://127.0.0.1:8080/a//b?c=/d", .http, "127.0.0.1", 8080, "/a//b?c=/d" },
        .{ "http://[::1]:8080/", .http, "[::1]", 8080, "/" },
        .{ "https://[2001:db8::1]", .https, "[2001:db8::1]", 443, "/" },
        .{ "http://node42.example/x@y", .http, "node42.example", 80, "/x@y" },
    }) |case| {
        const url = try Url.parse(case[0], &buf);
        try testing.expectEqual(case[1], url.scheme);
        try testing.expectEqualStrings(case[2], url.host);
        try testing.expectEqual(case[3], url.port);
        try testing.expectEqualStrings(case[4], url.target);
    }
    try testing.expect((try Url.parse("http://example.test/", &buf)).address() == null);
    try testing.expectEqual(@as(u16, 8080), (try Url.parse("http://127.0.0.1:8080/", &buf)).address().?.getPort());
    try testing.expect((try Url.parse("http://[::1]/", &buf)).address().? == .ip6);
}

test "Url.parse rejects other schemes, ambiguous hosts, oversized and malformed URLs" {
    var buf: [16]u8 = undefined;
    for ([_][]const u8{ "ftp://example.test/", "file:///etc/hosts", "ws://example.test/", "h2c+x://example.test/" }) |url|
        try testing.expectError(error.UnsupportedScheme, Url.parse(url, &buf));
    for ([_][]const u8{
        "",                              "example.test/",                "http:/example.test",
        "://example.test",               "1http://example.test",         "http://",
        "http:///path",                  "http://user@example.test/",    "http://user:pw@example.test/",
        "http://example.test:/",         "http://example.test:0/",       "http://example.test:65536/",
        "http://example.test:+80/",      "http://example.test:8 0/",     "http://127.1/",
        "http://2130706433/",            "http://0x7f000001/",           "http://0177.0.0.1/",
        "http://[::1/",                  "http://[::1]80/",              "http://[fe80::1%25eth0]/",
        "http://::1/",                   "http://exa mple.test/",        "http://example.test/a b",
        "http://example.test/\r\nX: y",  "http://example.test/a\x00",    "http://example.test/\xc3\xa9",
        "http://example.test\r\n.test/", "http://example.test/a?b=\x7f", "http://-example.test\\@evil.test/",
        "http://.",
    }) |url| {
        testing.expectError(error.InvalidUrl, Url.parse(url, &buf)) catch |err| {
            std.debug.print("accepted: {s}\n", .{url});
            return err;
        };
    }
    try testing.expectError(error.UrlTooLong, Url.parse("http://example.test?longer-than-the-buffer", &buf));
    const long = "http://example.test/" ++ @as([fetch_mod.url_bytes_max]u8, @splat('a'));
    try testing.expectError(error.UrlTooLong, Url.parse(long, &buf));
    _ = try Url.parse(long[0..fetch_mod.url_bytes_max], &buf);
}

test "fetch refuses bad URLs and blocked addresses before any connection" {
    var response: [1024]u8 = undefined;
    const io = testing.io;
    const gpa = testing.allocator;
    try testing.expectError(error.UnsupportedScheme, root.fetch(io, gpa, "ftp://example.test/", .{}, &response));
    try testing.expectError(error.InvalidUrl, root.fetch(io, gpa, "example.test", .{}, &response));
    const long = "http://example.test/" ++ @as([fetch_mod.url_bytes_max]u8, @splat('a'));
    try testing.expectError(error.UrlTooLong, root.fetch(io, gpa, long, .{}, &response));
    for ([_][]const u8{
        "http://127.0.0.1:9/",    "https://127.0.0.1:9/",   "http://[::1]:9/", "http://10.0.0.1/",
        "http://169.254.169.254", "http://[::ffff:7f00:1]", "http://0.0.0.0/",
    }) |url| try testing.expectError(error.SsrfBlocked, root.fetch(io, gpa, url, .{}, &response));
}

test "pins are refused for a URL without TLS and when the set cannot be checked" {
    var response: [1024]u8 = undefined;
    const pins = [_][32]u8{@splat(1)};
    const io = testing.io;
    const gpa = testing.allocator;
    var options = local;
    options.spki_pins = &pins;
    // Port 9 has no listener; the pins are refused before any connection.
    try testing.expectError(error.SpkiPinsNeedHttps, root.fetch(io, gpa, "http://127.0.0.1:9/", options, &response));
    var peer: Peer = undefined;
    try peer.start(stall);
    defer peer.stop();
    var roots = testRoots();
    options.trust = .{ .roots = &roots };
    options.spki_pins = &.{};
    var url_buf: [96]u8 = undefined;
    try testing.expectError(error.EmptySpkiPinSet, root.fetch(io, gpa, peer.url(&url_buf, "https", "/"), options, &response));
}

test "fetch runs a loopback GET with the URL's target, host and headers" {
    var peer: Peer = undefined;
    try peer.start(struct {
        fn serve(io: Io, stream: net.Stream) anyerror!void {
            var in: [2048]u8 = undefined;
            var out: [256]u8 = undefined;
            var reader = stream.reader(io, &in);
            var writer = stream.writer(io, &out);
            const head = try readHead(&reader.interface);
            const ok = std.mem.startsWith(u8, head, "GET /items?limit=2 HTTP/1.1\r\nHost: 127.0.0.1:") and
                std.mem.indexOf(u8, head, "Connection: close\r\n") != null and
                std.mem.indexOf(u8, head, "Authorization: Bearer token\r\n") != null and
                std.mem.indexOf(u8, head, "frag") == null;
            try writer.interface.writeAll(if (ok)
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Test: yes\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
            else
                "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
            try writer.interface.flush();
        }
    }.serve);
    var url_buf: [96]u8 = undefined;
    var response: [2048]u8 = undefined;
    const got = root.fetch(testing.io, testing.allocator, peer.url(&url_buf, "http", "/items?limit=2#frag"), with(.{
        .headers = &[_]http_wire.Header{.{ .name = "Authorization", .value = "Bearer token" }},
    }), &response);
    try peer.finish();
    const reply = try got;
    try testing.expectEqual(@as(u16, 200), reply.status);
    try testing.expectEqualStrings("hello world", reply.body);
    try testing.expectEqualStrings("yes", reply.getHeader("x-test").?);
}

test "fetch resolves a host name and returns redirects without following them" {
    var peer: Peer = undefined;
    try peer.start(struct {
        fn serve(io: Io, stream: net.Stream) anyerror!void {
            var in: [2048]u8 = undefined;
            var reader = stream.reader(io, &in);
            _ = try readHead(&reader.interface);
            var writer = stream.writer(io, &.{});
            try writer.interface.writeAll("HTTP/1.1 302 Found\r\nLocation: http://example.test/\r\nContent-Length: 0\r\n\r\n");
        }
    }.serve);
    var url_buf: [96]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://localhost:{d}", .{peer.server.socket.address.getPort()});
    var response: [2048]u8 = undefined;
    const reply = root.fetch(testing.io, testing.allocator, url, local, &response) catch |err| {
        peer.stop();
        return err;
    };
    try peer.finish();
    try testing.expectEqual(@as(u16, 302), reply.status);
    try testing.expectEqualStrings("http://example.test/", reply.getHeader("location").?);
}

test "fetch sends a body larger than its buffers and bounds the response" {
    const Server = struct {
        const body: [100_000]u8 = @splat('u');

        fn serve(io: Io, stream: net.Stream) anyerror!void {
            var in: [4096]u8 = undefined;
            var reader = stream.reader(io, &in);
            const head = try readHead(&reader.interface);
            try testing.expect(std.mem.indexOf(u8, head, "Content-Length: 100000\r\n") != null);
            try reader.interface.discardAll(body.len);
            var writer = stream.writer(io, &.{});
            try writer.interface.writeAll("HTTP/1.1 201 Created\r\nContent-Length: 600\r\n\r\n" ++ @as([600]u8, @splat('d')));
        }
    };
    const options = with(.{ .method = http_wire.Method.POST, .body = &Server.body });
    var url_buf: [96]u8 = undefined;
    var response: [1024]u8 = undefined;
    for ([_]usize{ response.len, 512 }) |room| {
        var peer: Peer = undefined;
        try peer.start(Server.serve);
        const got = root.fetch(testing.io, testing.allocator, peer.url(&url_buf, "http", "/"), options, response[0..room]);
        if (room == response.len) {
            try peer.finish();
            const reply = try got;
            try testing.expectEqual(@as(u16, 201), reply.status);
            try testing.expectEqual(@as(usize, 600), reply.body.len);
        } else {
            peer.stop();
            try testing.expectError(error.PayloadTooLarge, got);
        }
    }
}

/// More than the socket buffers of both ends hold, so an unread upload stalls.
const unread_body_bytes = 32 * 1024 * 1024;

test "fetch returns an early rejection while the server leaves the upload unread" {
    var peer: Peer = undefined;
    try peer.start(struct {
        fn serve(io: Io, stream: net.Stream) anyerror!void {
            var in: [2048]u8 = undefined;
            var reader = stream.reader(io, &in);
            _ = try readHead(&reader.interface);
            // Let the upload fill the socket buffers first.
            try io.sleep(.fromMilliseconds(100), .awake);
            var writer = stream.writer(io, &.{});
            try writer.interface.writeAll("HTTP/1.1 413 Payload Too Large\r\nContent-Length: 9\r\n\r\ntoo large");
            try io.sleep(.fromSeconds(60), .awake);
        }
    }.serve);
    defer peer.stop();
    const body = try testing.allocator.alloc(u8, unread_body_bytes);
    defer testing.allocator.free(body);
    @memset(body, 'u');
    var url_buf: [96]u8 = undefined;
    var response: [1024]u8 = undefined;
    var options = with(.{ .method = http_wire.Method.POST });
    options.body = body;
    const reply = try root.fetch(testing.io, testing.allocator, peer.url(&url_buf, "http", "/"), options, &response);
    try testing.expectEqual(@as(u16, 413), reply.status);
    try testing.expectEqualStrings("too large", reply.body);
    try testing.expect(reply.early_upload_response);
}

test "fetch dials a permitted address that follows more refused ones than it dials" {
    const Resolver = struct {
        fn lookup(_: ?*anyopaque, _: net.HostName, results: *Io.Queue(net.HostName.LookupResult), options: net.HostName.LookupOptions) net.HostName.LookupError!void {
            defer results.close(testing.io);
            for (0..fetch_mod.addresses_max + 1) |i| {
                const bytes: [4]u8 = if (i == fetch_mod.addresses_max) .{ 127, 0, 0, 1 } else .{ 10, 0, 0, @intCast(i + 1) };
                results.putOneUncancelable(testing.io, .{ .address = .{ .ip4 = .{ .bytes = bytes, .port = options.port } } }) catch unreachable;
            }
        }
    };
    var vtable = testing.io.vtable.*;
    vtable.netLookup = Resolver.lookup;
    const io: Io = .{ .userdata = testing.io.userdata, .vtable = &vtable };

    var peer: Peer = undefined;
    try peer.start(struct {
        fn serve(task_io: Io, stream: net.Stream) anyerror!void {
            var in: [2048]u8 = undefined;
            var reader = stream.reader(task_io, &in);
            _ = try readHead(&reader.interface);
            var writer = stream.writer(task_io, &.{});
            try writer.interface.writeAll("HTTP/1.1 204 No Content\r\n\r\n");
        }
    }.serve);
    var url_buf: [96]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://many.test:{d}/", .{peer.server.socket.address.getPort()});
    var response: [1024]u8 = undefined;
    const reply = root.fetch(io, testing.allocator, url, local, &response) catch |err| {
        peer.stop();
        return err;
    };
    try peer.finish();
    try testing.expectEqual(@as(u16, 204), reply.status);

    // Without the loopback permission every result is refused.
    try testing.expectError(error.SsrfBlocked, root.fetch(io, testing.allocator, url, .{}, &response));
}

test "fetch enforces connect, read and total timeouts on a stalled server" {
    const Case = struct { scheme: enum { http, https }, options: root.FetchOptions, expected: anyerror };
    var empty_roots = testRoots();
    for ([_]Case{
        .{ .scheme = .http, .options = with(.{ .read_timeout_ms = 60 }), .expected = error.ReadTimeout },
        .{ .scheme = .http, .options = with(.{ .total_timeout_ms = 60 }), .expected = error.TotalTimeout },
        .{ .scheme = .http, .options = with(.{ .total_timeout_ms = 60, .read_timeout_ms = 0, .connect_timeout_ms = 0 }), .expected = error.TotalTimeout },
        // The server accepts but never answers the TLS handshake.
        .{ .scheme = .https, .options = with(.{ .connect_timeout_ms = 60 }), .expected = error.ConnectTimeout },
    }) |case| {
        var peer: Peer = undefined;
        try peer.start(stall);
        defer peer.stop();
        var url_buf: [96]u8 = undefined;
        var response: [1024]u8 = undefined;
        var options = case.options;
        options.trust = .{ .roots = &empty_roots };
        const url = switch (case.scheme) {
            .http => peer.url(&url_buf, "http", "/"),
            .https => peer.url(&url_buf, "https", "/"),
        };
        const started = Io.Clock.awake.now(testing.io);
        try testing.expectError(case.expected, root.fetch(testing.io, testing.allocator, url, options, &response));
        const elapsed = started.durationTo(Io.Clock.awake.now(testing.io)).toMilliseconds();
        try testing.expect(elapsed >= 55 and elapsed < 4_000);
    }
}

test "a slow response within the read timeout is not cut short" {
    var peer: Peer = undefined;
    try peer.start(struct {
        fn serve(io: Io, stream: net.Stream) anyerror!void {
            var in: [2048]u8 = undefined;
            var reader = stream.reader(io, &in);
            _ = try readHead(&reader.interface);
            var writer = stream.writer(io, &.{});
            try writer.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n");
            for (0..8) |_| {
                try io.sleep(.fromMilliseconds(100), .awake);
                try writer.interface.writeAll("x");
            }
        }
    }.serve);
    var url_buf: [96]u8 = undefined;
    var response: [1024]u8 = undefined;
    // The body takes about 800 ms, longer than one read may take.
    const got = root.fetch(testing.io, testing.allocator, peer.url(&url_buf, "http", "/"), with(.{ .read_timeout_ms = 600 }), &response);
    if (got) |_| try peer.finish() else |_| peer.stop();
    try testing.expectEqualStrings("xxxxxxxx", (try got).body);
}

test "canceling the caller ends a fetch in progress" {
    const io = testing.io;
    var peer: Peer = undefined;
    try peer.start(stall);
    defer peer.stop();
    var url_buf: [96]u8 = undefined;
    var response: [1024]u8 = undefined;
    var task = try io.concurrent(root.fetch, .{ io, testing.allocator, peer.url(&url_buf, "http", "/"), local, &response });
    try io.sleep(.fromMilliseconds(30), .awake);
    try testing.expectError(error.Canceled, task.cancel(io));
}

/// Anchors that authorize nothing, for handshakes that must not get that far.
fn testRoots() root.FetchRoots {
    return .{ .gpa = testing.allocator, .bundle = .empty };
}

test "an https fetch fails closed without trust anchors or a TLS peer" {
    try testing.expectError(error.EmptyTrustStore, root.FetchRoots.only(testing.allocator, .empty));

    var peer: Peer = undefined;
    try peer.start(struct {
        fn serve(io: Io, stream: net.Stream) anyerror!void {
            var writer = stream.writer(io, &.{});
            try writer.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            try io.sleep(.fromSeconds(60), .awake);
        }
    }.serve);
    defer peer.stop();
    var url_buf: [96]u8 = undefined;
    var response: [1024]u8 = undefined;
    var roots = testRoots();
    var options = local;
    options.trust = .{ .roots = &roots };
    if (root.fetch(testing.io, testing.allocator, peer.url(&url_buf, "https", "/"), options, &response)) |_|
        return error.PlaintextAccepted
    else |err|
        try testing.expect(err != error.ConnectTimeout and err != error.TotalTimeout);
}

test "an https fetch verifies the chain and the URL host" {
    if (comptime !build_options.enable_tls or builtin.os.tag == .windows) return;
    const io = testing.io;
    const gpa = testing.allocator;

    const Server = struct {
        fn run(task_io: Io, server: *net.Server, ssl_ctx: *c.SSL_CTX, refused: *Io.Event) void {
            while (true) {
                const stream = server.accept(task_io) catch return;
                defer stream.close(task_io);
                const ssl = c.SSL_new(ssl_ctx) orelse return;
                defer c.SSL_free(ssl);
                if (c.SSL_set_fd(ssl, @intCast(stream.socket.handle)) != 1) return;
                if (c.SSL_accept(ssl) != 1) {
                    c.ERR_clear_error();
                    continue;
                }
                var request: [1024]u8 = undefined;
                if (c.SSL_read(ssl, &request, request.len) <= 0) continue;
                if (std.mem.startsWith(u8, &request, "POST ")) {
                    // Refuses the upload and leaves it unread until the client is done.
                    task_io.sleep(.fromMilliseconds(100), .awake) catch return;
                    const refusal = "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 9\r\n\r\ntoo large";
                    _ = c.SSL_write(ssl, refusal, refusal.len);
                    refused.wait(task_io) catch return;
                    continue;
                }
                const reply = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecure";
                _ = c.SSL_write(ssl, reply, reply.len);
                _ = c.SSL_shutdown(ssl);
            }
        }

        fn anchors(cert: *c.X509) !root.FetchRoots {
            var der: ?[*]u8 = null;
            const len = c.i2d_X509(cert, &der);
            if (len <= 0) return error.CertEncodeFailed;
            defer c.OPENSSL_free(der);
            var bundle: std.crypto.Certificate.Bundle = .empty;
            errdefer bundle.deinit(gpa);
            try bundle.bytes.appendSlice(gpa, der.?[0..@intCast(len)]);
            try bundle.parseCert(gpa, 0, Io.Clock.real.now(io).toSeconds());
            return .only(gpa, bundle);
        }
    };

    var ca = try pki.x509.generateCa("fetch-ca", null, 1, 3600);
    defer ca.deinit();
    var other_ca = try pki.x509.generateCa("fetch-other-ca", null, 1, 3600);
    defer other_ca.deinit();
    var leaf = try pki.x509.issueLeaf(&ca, "localhost", "DNS:localhost", .server_auth, 100, 3600);
    defer leaf.deinit();
    const ssl_ctx_raw = try tls.ctx.createServerCtx(.{});
    defer tls.ctx.freeCtx(ssl_ctx_raw);
    const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(ssl_ctx_raw));
    try testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(ssl_ctx, @ptrCast(@alignCast(leaf.cert))));
    try testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_PrivateKey(ssl_ctx, @ptrCast(@alignCast(leaf.pkey))));

    const any: net.IpAddress = .{ .ip4 = .loopback(0) };
    var server = try any.listen(io, .{});
    defer server.deinit(io);
    var refused: Io.Event = .unset;
    var task = try io.concurrent(Server.run, .{ io, &server, ssl_ctx, &refused });
    defer task.cancel(io);

    var trusted = try Server.anchors(@ptrCast(@alignCast(ca.cert)));
    defer trusted.deinit();
    var untrusted = try Server.anchors(@ptrCast(@alignCast(other_ca.cert)));
    defer untrusted.deinit();
    const port = server.socket.address.getPort();
    var url_buf: [96]u8 = undefined;
    var response: [1024]u8 = undefined;
    var options = local;

    options.trust = .{ .roots = &trusted };
    const by_name = try std.fmt.bufPrint(&url_buf, "https://localhost:{d}/", .{port});
    const reply = try root.fetch(io, gpa, by_name, options, &response);
    try testing.expectEqual(@as(u16, 200), reply.status);
    try testing.expectEqualStrings("secure", reply.body);

    const body = try gpa.alloc(u8, unread_body_bytes);
    defer gpa.free(body);
    @memset(body, 'u');
    options.method = .POST;
    options.body = body;
    const refusal = root.fetch(io, gpa, by_name, options, &response);
    refused.set(io);
    try testing.expectEqual(@as(u16, 413), (try refusal).status);
    try testing.expectEqualStrings("too large", (try refusal).body);
    try testing.expect((try refusal).early_upload_response);
    options.method = .GET;
    options.body = "";

    options.trust = .{ .roots = &untrusted };
    try testing.expectError(error.TlsCertificateNotVerified, root.fetch(io, gpa, by_name, options, &response));

    // The certificate names only `localhost`, not the address.
    options.trust = .{ .roots = &trusted };
    const by_address = try std.fmt.bufPrint(&url_buf, "https://127.0.0.1:{d}/", .{port});
    try testing.expectError(error.CertificateHostMismatch, root.fetch(io, gpa, by_address, options, &response));
}
