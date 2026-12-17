//! tls_pump: `TlsPump` — `StreamPump(Tls13BioFilter, max_conns, max_events)`
//! driving AWS-LC TLS 1.3 over in-memory `BIO_new_bio_pair` with optional
//! ALPN HTTP/2 (`nghttp2`), RFC 6455 WebSocket (`wss://`), SSE, streaming
//! `BodySource`, zero-downtime certificate hot-swap, deterministic `SimNet`,
//! and live non-blocking POSIX `poll()`.

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const http_server = @import("root.zig");
const stream_pump = @import("stream_pump.zig");
const tls_filter = @import("tls_filter.zig");

const c = if (build_options.enable_tls) http_wire.c_cores.c else struct {};

pub const ConnId = stream_pump.ConnId;
pub const conns_max_cap = stream_pump.conns_max_cap;
pub const events_max_cap = stream_pump.events_max_cap;
pub const req_buf_bytes = stream_pump.req_buf_bytes;
pub const bio_buf_bytes = tls_filter.bio_buf_bytes;
pub const tx_buf_bytes = stream_pump.tx_buf_bytes;
pub const ws_payload_bytes_max = stream_pump.ws_payload_bytes_max;
pub const h2_streams_max = stream_pump.h2_streams_max;

pub const ConnMode = stream_pump.ConnMode;
pub const CloseReason = stream_pump.CloseReason;
pub const HttpRequestEvent = stream_pump.HttpRequestEvent;
pub const WsFrameEvent = stream_pump.WsFrameEvent;
pub const TlsPumpEvent = stream_pump.StreamPumpEvent;
pub const TlsPumpConfig = tls_filter.TlsPumpConfig;

pub fn TlsPump(comptime max_conns: u32, comptime max_events: u32) type {
    return stream_pump.StreamPump(tls_filter.Tls13BioFilter, max_conns, max_events);
}

// ============================================================================
// Tests: SimNet (HTTP + WS + SSE) & Live OS poll() (Slowloris + 128 KB Stream)
// ============================================================================

test "TlsPump completes real TLS 1.3 HTTP/1.1 exchange deterministically inside SimNet (zero OS sockets)" {
    if (!build_options.enable_tls) return;
    const io = std.testing.io;

    const TestApp = http_server.Server(.{
        .routes = &.{
            .{
                .method = .GET,
                .path = "/ping",
                .handler = struct {
                    fn handle(_: *const http_server.RequestContext) http_server.Response {
                        return http_server.Response.sandboxedHtml("<p>sim-tls13</p>", "default-src 'none'") catch .{ .status = 500 };
                    }
                }.handle,
            },
        },
    });

    var app: TestApp = .{};
    var pump = try TlsPump(4, 16).init(io, .{
        .idle_timeout_ns = 10_000_000_000,
        .groups = "X25519",
        .enable_h2 = false,
        .alpn_protocol = "http/1.1",
    });
    defer pump.deinit();
    _ = try pump.rotateEphemeralLeaf("localhost", "DNS:localhost", 2);

    var sim = core_io.SimNet(128).init(0x51C3_0037, .{
        .drop_pct = 0,
        .min_delay_ns = 1_000_000,
        .max_jitter_ns = 0,
    });
    const cli_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 2 }, .port = 50000 };
    const srv_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 1 }, .port = 443 };

    const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
    defer c.SSL_CTX_free(cli_ctx);
    const cli_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(cli_ssl);
    try @import("tls").ctx.setClientAlpn(cli_ssl, "http/1.1");
    var cli_int: ?*c.BIO = null;
    var cli_net: ?*c.BIO = null;
    try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&cli_int, bio_buf_bytes, &cli_net, bio_buf_bytes));
    defer _ = c.BIO_free(cli_net);
    c.SSL_set_bio(cli_ssl, cli_int, cli_int);
    c.SSL_set_connect_state(cli_ssl);

    const conn_id = try pump.openConn(0);
    try std.testing.expect(pump.negotiatedGroupId(conn_id) == null);
    var req_sent = false;
    var resp_buf: [2048]u8 = undefined;
    var resp_len: usize = 0;
    var scratch: [1024]u8 = undefined;
    var pkt_buf: [core_io.datagram_bytes_max]u8 = undefined;
    var chunk_buf: [1024]u8 = undefined;

    for (0..64) |_| {
        if (!req_sent) {
            if (c.SSL_do_handshake(cli_ssl) == 1) {
                const req = "GET /ping HTTP/1.1\r\nHost: sim.local\r\n\r\n";
                if (c.SSL_write(cli_ssl, req.ptr, @intCast(req.len)) > 0) req_sent = true;
            }
        } else {
            const rn = c.SSL_read(cli_ssl, &resp_buf[resp_len], @intCast(resp_buf.len - resp_len));
            if (rn > 0) resp_len += @intCast(rn);
        }

        while (true) {
            const n = c.BIO_read(cli_net.?, &chunk_buf, chunk_buf.len);
            if (n <= 0) break;
            try sim.send(cli_addr, srv_addr, chunk_buf[0..@intCast(n)]);
        }

        sim.advanceClock(3_000_000);
        const now = sim.now_ns;

        while (sim.recvFor(srv_addr, &pkt_buf)) |pkt| {
            _ = try pump.feedCiphertext(conn_id, pkt_buf[0..pkt.len], now);
        }
        while (pump.pollEvent()) |ev| {
            switch (ev) {
                .http_request => |req_ev| {
                    try std.testing.expectEqualStrings("http/1.1", @import("tls").ctx.selectedAlpn(cli_ssl));
                    try std.testing.expectEqual(0x001d, pump.negotiatedGroupId(req_ev.conn_id).?);
                    try pump.dispatchApp(TestApp, &app, null, req_ev, &scratch);
                },
                else => {},
            }
        }

        while (true) {
            const n = pump.drainCiphertext(conn_id, &chunk_buf);
            if (n == 0) break;
            try sim.send(srv_addr, cli_addr, chunk_buf[0..n]);
        }

        sim.advanceClock(3_000_000);
        while (sim.recvFor(cli_addr, &pkt_buf)) |pkt| {
            _ = c.BIO_write(cli_net.?, &pkt_buf, @intCast(pkt.len));
        }

        if (resp_len > 0 and std.mem.indexOf(u8, resp_buf[0..resp_len], "<p>sim-tls13</p>") != null) break;
    }

    const resp = resp_buf[0..resp_len];
    try std.testing.expect(std.mem.indexOf(u8, resp, "200 OK") != null);
    try std.testing.expect(std.mem.indexOf(u8, resp, "X-Content-Type-Options: nosniff\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, resp, "\r\n\r\n<p>sim-tls13</p>"));
}

test "TlsPump supports deterministic SimNet TLS 1.3 WebSocket echo and SSE events (zero OS sockets)" {
    if (!build_options.enable_tls) return;
    const io = std.testing.io;

    var pump = try TlsPump(4, 32).init(io, .{ .idle_timeout_ns = 10_000_000_000 });
    defer pump.deinit();

    var sim = core_io.SimNet(128).init(0x51C3_0050, .{
        .drop_pct = 0,
        .min_delay_ns = 1_000_000,
        .max_jitter_ns = 0,
    });
    const ws_cli_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 2 }, .port = 50001 };
    const sse_cli_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 3 }, .port = 50002 };
    const srv_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 1 }, .port = 443 };

    const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
    defer c.SSL_CTX_free(cli_ctx);

    // WebSocket client BIO pair
    const ws_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(ws_ssl);
    var ws_int: ?*c.BIO = null;
    var ws_net: ?*c.BIO = null;
    try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&ws_int, bio_buf_bytes, &ws_net, bio_buf_bytes));
    defer _ = c.BIO_free(ws_net);
    c.SSL_set_bio(ws_ssl, ws_int, ws_int);
    c.SSL_set_connect_state(ws_ssl);

    // SSE client BIO pair
    const sse_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(sse_ssl);
    var sse_int: ?*c.BIO = null;
    var sse_net: ?*c.BIO = null;
    try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&sse_int, bio_buf_bytes, &sse_net, bio_buf_bytes));
    defer _ = c.BIO_free(sse_net);
    c.SSL_set_bio(sse_ssl, sse_int, sse_int);
    c.SSL_set_connect_state(sse_ssl);

    const ws_cid = try pump.openConn(0);
    const sse_cid = try pump.openConn(0);

    var ws_req_sent = false;
    var ws_frame_sent = false;
    var sse_req_sent = false;
    var ws_rx: [2048]u8 = undefined;
    var ws_rx_len: usize = 0;
    var sse_rx: [2048]u8 = undefined;
    var sse_rx_len: usize = 0;

    var pkt_buf: [core_io.datagram_bytes_max]u8 = undefined;
    var chunk_buf: [1024]u8 = undefined;

    for (0..80) |_| {
        // Advance WS client
        if (!ws_req_sent) {
            if (c.SSL_do_handshake(ws_ssl) == 1) {
                const req = "GET /ws HTTP/1.1\r\nHost: sim.local\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
                if (c.SSL_write(ws_ssl, req.ptr, @intCast(req.len)) > 0) ws_req_sent = true;
            }
        } else {
            const rn = c.SSL_read(ws_ssl, &ws_rx[ws_rx_len], @intCast(ws_rx.len - ws_rx_len));
            if (rn > 0) ws_rx_len += @intCast(rn);
            if (!ws_frame_sent and std.mem.indexOf(u8, ws_rx[0..ws_rx_len], "101 Switching Protocols") != null) {
                // Masked client text frame: "Hi"
                const frame = [_]u8{ 0x81, 0x82, 0x37, 0xFA, 0x21, 0x3D, 'H' ^ 0x37, 'i' ^ 0xFA };
                if (c.SSL_write(ws_ssl, &frame, frame.len) > 0) ws_frame_sent = true;
            }
        }

        // Advance SSE client
        if (!sse_req_sent) {
            if (c.SSL_do_handshake(sse_ssl) == 1) {
                const req = "GET /events HTTP/1.1\r\nHost: sim.local\r\n\r\n";
                if (c.SSL_write(sse_ssl, req.ptr, @intCast(req.len)) > 0) sse_req_sent = true;
            }
        } else {
            const rn = c.SSL_read(sse_ssl, &sse_rx[sse_rx_len], @intCast(sse_rx.len - sse_rx_len));
            if (rn > 0) sse_rx_len += @intCast(rn);
        }

        // Ship client -> server
        while (true) {
            const n = c.BIO_read(ws_net.?, &chunk_buf, chunk_buf.len);
            if (n <= 0) break;
            try sim.send(ws_cli_addr, srv_addr, chunk_buf[0..@intCast(n)]);
        }
        while (true) {
            const n = c.BIO_read(sse_net.?, &chunk_buf, chunk_buf.len);
            if (n <= 0) break;
            try sim.send(sse_cli_addr, srv_addr, chunk_buf[0..@intCast(n)]);
        }

        sim.advanceClock(2_000_000);
        while (sim.recvFor(srv_addr, &pkt_buf)) |pkt| {
            const cid = if (pkt.from.port == ws_cli_addr.port) ws_cid else sse_cid;
            _ = try pump.feedCiphertext(cid, pkt_buf[0..pkt.len], sim.now_ns);
        }

        while (pump.pollEvent()) |ev| {
            switch (ev) {
                .http_request => |req_ev| {
                    const raw = pump.requestBytes(req_ev).?;
                    if (std.mem.startsWith(u8, raw, "GET /ws ")) {
                        try pump.upgradeWebSocket(req_ev.conn_id, "dGhlIHNhbXBsZSBub25jZQ==");
                    } else if (std.mem.startsWith(u8, raw, "GET /events ")) {
                        try pump.beginSse(req_ev.conn_id);
                        try pump.sendSseEvent(req_ev.conn_id, "1", "ping", "sse-ok", null);
                    }
                },
                .ws_frame => |wf| {
                    try std.testing.expectEqualStrings("Hi", wf.slice());
                    try pump.sendWsFrame(wf.conn_id, .text, "echo:Hi");
                },
                else => {},
            }
        }

        // Ship server -> clients
        while (true) {
            const n = pump.drainCiphertext(ws_cid, &chunk_buf);
            if (n == 0) break;
            try sim.send(srv_addr, ws_cli_addr, chunk_buf[0..n]);
        }
        while (true) {
            const n = pump.drainCiphertext(sse_cid, &chunk_buf);
            if (n == 0) break;
            try sim.send(srv_addr, sse_cli_addr, chunk_buf[0..n]);
        }

        sim.advanceClock(2_000_000);
        while (sim.recvFor(ws_cli_addr, &pkt_buf)) |pkt| {
            _ = c.BIO_write(ws_net.?, &pkt_buf, @intCast(pkt.len));
        }
        while (sim.recvFor(sse_cli_addr, &pkt_buf)) |pkt| {
            _ = c.BIO_write(sse_net.?, &pkt_buf, @intCast(pkt.len));
        }

        if (std.mem.indexOf(u8, ws_rx[0..ws_rx_len], "echo:Hi") != null and
            std.mem.indexOf(u8, sse_rx[0..sse_rx_len], "data: sse-ok\n\n") != null)
        {
            break;
        }
    }

    try std.testing.expect(std.mem.indexOf(u8, ws_rx[0..ws_rx_len], "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") != null);
    try std.testing.expect(std.mem.indexOf(u8, ws_rx[0..ws_rx_len], "echo:Hi") != null);
    try std.testing.expect(std.mem.indexOf(u8, sse_rx[0..sse_rx_len], "text/event-stream") != null);
    try std.testing.expect(std.mem.indexOf(u8, sse_rx[0..sse_rx_len], "data: sse-ok\n\n") != null);
}

test "TlsPump stepPoll serves live TLS 1.3 under slowloris peers, enforces 413, and streams 128 KB BodySource" {
    if (builtin.os.tag == .windows or !build_options.enable_tls) return;
    const io = std.testing.io;

    const StreamCtx = struct {
        chunks_left: u32 = 32, // 32 * 4096 = 131,072 bytes (128 KB > 32 KB tx_buf)
        fn next(raw: *anyopaque, buf: []u8) anyerror!?u32 {
            const self: *@This() = @ptrCast(@alignCast(raw));
            if (self.chunks_left == 0) return null;
            self.chunks_left -= 1;
            const n = @min(buf.len, 4096);
            @memset(buf[0..n], 'Z');
            return @intCast(n);
        }
    };

    const AppCtx = struct {
        name: []const u8,
        stream_ctx: StreamCtx = .{},
    };

    const helloHandler = struct {
        fn handle(ctx: *const http_server.RequestContext) http_server.Response {
            const st = ctx.appState(AppCtx) orelse return .{ .status = 500 };
            const body = std.fmt.bufPrint(ctx.scratch, "pump:{s}", .{st.name}) catch return .{ .status = 500 };
            return .{ .status = 200, .body = .{ .slice = body }, .content_type = "text/plain" };
        }
    }.handle;

    const streamHandler = struct {
        fn handle(ctx: *const http_server.RequestContext) http_server.Response {
            const st = ctx.appState(AppCtx) orelse return .{ .status = 500 };
            st.stream_ctx = .{ .chunks_left = 32 };
            return .{
                .status = 200,
                .content_type = "application/octet-stream",
                .body = .{ .stream = .{ .ctx = &st.stream_ctx, .nextFn = StreamCtx.next } },
            };
        }
    }.handle;

    const TestApp = http_server.Server(.{
        .routes = &.{
            .{ .method = .GET, .path = "/hello", .handler = helloHandler },
            .{ .method = .GET, .path = "/big", .handler = streamHandler },
        },
    });

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
    defer listener.close(io);

    var done = std.atomic.Value(bool).init(false);
    const ServerArgs = struct {
        io: std.Io,
        listener: *core_io.os_driver.TcpListener,
        done: *std.atomic.Value(bool),
    };

    const srvFn = struct {
        fn run(args: ServerArgs) void {
            var app: TestApp = .{};
            var ctx = AppCtx{ .name = "lockfree" };
            const pump = std.testing.allocator.create(TlsPump(16, 64)) catch return;
            defer std.testing.allocator.destroy(pump);
            pump.initInPlace(args.io, .{
                .idle_timeout_ns = 3_000_000_000,
                .max_body_bytes = 64,
            }) catch return;
            defer pump.deinit();

            var scratch: [2048]u8 = undefined;
            var iters: u32 = 0;
            while (!args.done.load(.acquire) and iters < 600) : (iters += 1) {
                const now_ns: i64 = @intCast(@max(0, std.Io.Clock.awake.now(args.io).nanoseconds));
                pump.stepPoll(args.io, args.listener, 10, now_ns);
                while (pump.pollEvent()) |ev| {
                    switch (ev) {
                        .http_request => |req_ev| {
                            pump.dispatchApp(TestApp, &app, &ctx, req_ev, &scratch) catch {};
                        },
                        else => {},
                    }
                }
            }
        }
    }.run;

    const srv_thread = try std.Thread.spawn(.{}, srvFn, .{ServerArgs{
        .io = io,
        .listener = &listener,
        .done = &done,
    }});
    defer {
        done.store(true, .release);
        srv_thread.join();
    }

    // 2 stalled slowloris TCP sockets.
    var slow1 = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    defer slow1.close(io);
    var slow2 = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
    defer slow2.close(io);

    // 1. Healthy GET /hello under slowloris.
    {
        const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
        defer c.SSL_CTX_free(cli_ctx);
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        cli.setTimeouts(3_000, 3_000);
        const ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(ssl);
        try std.testing.expectEqual(@as(c_int, 1), c.SSL_set_fd(ssl, cli.handle()));
        try std.testing.expectEqual(@as(c_int, 1), c.SSL_connect(ssl));
        const req = "GET /hello HTTP/1.1\r\nHost: localhost\r\n\r\n";
        try std.testing.expect(c.SSL_write(ssl, req.ptr, @intCast(req.len)) > 0);
        var buf: [512]u8 = undefined;
        const n = c.SSL_read(ssl, &buf, @intCast(buf.len));
        try std.testing.expect(n > 0);
        try std.testing.expect(std.mem.endsWith(u8, buf[0..@intCast(n)], "\r\n\r\npump:lockfree"));
    }

    // 2. Oversized Content-Length -> 413.
    {
        const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
        defer c.SSL_CTX_free(cli_ctx);
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        cli.setTimeouts(3_000, 3_000);
        const ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(ssl);
        try std.testing.expectEqual(@as(c_int, 1), c.SSL_set_fd(ssl, cli.handle()));
        try std.testing.expectEqual(@as(c_int, 1), c.SSL_connect(ssl));
        const req = "POST /hello HTTP/1.1\r\nHost: localhost\r\nContent-Length: 99999\r\n\r\nhi";
        try std.testing.expect(c.SSL_write(ssl, req.ptr, @intCast(req.len)) > 0);
        var buf: [512]u8 = undefined;
        const n = c.SSL_read(ssl, &buf, @intCast(buf.len));
        try std.testing.expect(n > 0);
        try std.testing.expect(std.mem.indexOf(u8, buf[0..@intCast(n)], "413 Payload Too Large") != null);
    }

    // 3. 128 KB chunked BodySource.stream (4x larger than per-slot tx_buf).
    {
        const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
        defer c.SSL_CTX_free(cli_ctx);
        var cli = try core_io.os_driver.TcpStream.connect(io, listener.bound_addr);
        defer cli.close(io);
        cli.setTimeouts(5_000, 5_000);
        const ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(ssl);
        try std.testing.expectEqual(@as(c_int, 1), c.SSL_set_fd(ssl, cli.handle()));
        try std.testing.expectEqual(@as(c_int, 1), c.SSL_connect(ssl));
        const req = "GET /big HTTP/1.1\r\nHost: localhost\r\n\r\n";
        try std.testing.expect(c.SSL_write(ssl, req.ptr, @intCast(req.len)) > 0);

        var total_z: usize = 0;
        var saw_chunked = false;
        var chunk_rx: [8192]u8 = undefined;
        while (true) {
            const n = c.SSL_read(ssl, &chunk_rx, @intCast(chunk_rx.len));
            if (n <= 0) break;
            const sl = chunk_rx[0..@intCast(n)];
            if (!saw_chunked and std.mem.indexOf(u8, sl, "Transfer-Encoding: chunked") != null) {
                saw_chunked = true;
            }
            for (sl) |b| {
                if (b == 'Z') total_z += 1;
            }
        }
        try std.testing.expect(saw_chunked);
        try std.testing.expectEqual(@as(usize, 131_072), total_z);
    }
}

fn testMakeNv(name: []const u8, value: []const u8) c.nghttp2_nv {
    return .{
        .name = @constCast(name.ptr),
        .value = @constCast(value.ptr),
        .namelen = name.len,
        .valuelen = value.len,
        .flags = c.NGHTTP2_NV_FLAG_NONE,
    };
}

test "TlsPump negotiates ALPN h2, multiplexes concurrent HTTP/2 streams and refuses overlong targets inside SimNet (zero OS sockets)" {
    if (!build_options.enable_tls or !build_options.enable_h2) return;
    const io = std.testing.io;

    // The max-length route is the exact prefix of the overlong target, so truncation would reach it.
    const full_path: []const u8 = &("/".* ++ @as([stream_pump.h2_path_bytes - 1]u8, @splat('t')));
    const long_path: []const u8 = &(full_path[0..stream_pump.h2_path_bytes].* ++ "x".*);
    const FullTarget = struct {
        var hits: u32 = 0;
        fn handle(_: *const http_server.RequestContext) http_server.Response {
            hits += 1;
            return .{ .status = 200, .content_type = "text/plain", .body = .{ .slice = "resp-full" } };
        }
    };
    FullTarget.hits = 0;

    const H2App = http_server.Server(.{
        .routes = &.{
            .{
                .method = .GET,
                .path = "/alpha",
                .handler = struct {
                    fn handle(_: *const http_server.RequestContext) http_server.Response {
                        return .{ .status = 200, .content_type = "text/plain", .body = .{ .slice = "resp-alpha" } };
                    }
                }.handle,
            },
            .{
                .method = .GET,
                .path = "/beta",
                .handler = struct {
                    fn handle(_: *const http_server.RequestContext) http_server.Response {
                        return .{ .status = 200, .content_type = "text/plain", .body = .{ .slice = "resp-beta" } };
                    }
                }.handle,
            },
            .{ .method = .GET, .path = full_path, .handler = FullTarget.handle },
        },
    });

    var app: H2App = .{};
    var pump = try TlsPump(4, 32).init(io, .{ .idle_timeout_ns = 10_000_000_000, .enable_h2 = true });
    defer pump.deinit();

    var sim = core_io.SimNet(256).init(0x51C3_0051, .{
        .drop_pct = 0,
        .min_delay_ns = 1_000_000,
        .max_jitter_ns = 0,
    });
    const cli_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 2 }, .port = 50051 };
    const srv_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 1 }, .port = 443 };

    const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
    defer c.SSL_CTX_free(cli_ctx);
    const cli_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(cli_ssl);
    const h2_alpn = "\x02h2";
    try std.testing.expectEqual(@as(c_int, 0), c.SSL_set_alpn_protos(cli_ssl, h2_alpn.ptr, h2_alpn.len));
    var cli_int: ?*c.BIO = null;
    var cli_net: ?*c.BIO = null;
    try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&cli_int, bio_buf_bytes, &cli_net, bio_buf_bytes));
    defer _ = c.BIO_free(cli_net);
    c.SSL_set_bio(cli_ssl, cli_int, cli_int);
    c.SSL_set_connect_state(cli_ssl);

    const CliH2 = struct {
        s1_body: [64]u8 = @splat(0),
        s1_len: usize = 0,
        s3_body: [64]u8 = @splat(0),
        s3_len: usize = 0,
        s5_status: [3]u8 = @splat(0),
        s7_status: [3]u8 = @splat(0),
        s7_body: [64]u8 = @splat(0),
        s7_len: usize = 0,
        closed_count: u32 = 0,

        fn onData(_: ?*c.nghttp2_session, _: u8, sid: i32, data: [*c]const u8, len: usize, ud: ?*anyopaque) callconv(.c) c_int {
            const st: *@This() = @ptrCast(@alignCast(ud.?));
            if (sid == 1) {
                const n = @min(len, st.s1_body.len - st.s1_len);
                @memcpy(st.s1_body[st.s1_len .. st.s1_len + n], data[0..n]);
                st.s1_len += n;
            } else if (sid == 3) {
                const n = @min(len, st.s3_body.len - st.s3_len);
                @memcpy(st.s3_body[st.s3_len .. st.s3_len + n], data[0..n]);
                st.s3_len += n;
            } else if (sid == 7) {
                const n = @min(len, st.s7_body.len - st.s7_len);
                @memcpy(st.s7_body[st.s7_len .. st.s7_len + n], data[0..n]);
                st.s7_len += n;
            }
            return 0;
        }

        fn onHeader(_: ?*c.nghttp2_session, frame: [*c]const c.nghttp2_frame, name: [*c]const u8, namelen: usize, value: [*c]const u8, valuelen: usize, _: u8, ud: ?*anyopaque) callconv(.c) c_int {
            const st: *@This() = @ptrCast(@alignCast(ud.?));
            if (!std.mem.eql(u8, name[0..namelen], ":status") or valuelen != 3) return 0;
            const dest = switch (frame.*.hd.stream_id) {
                5 => &st.s5_status,
                7 => &st.s7_status,
                else => return 0,
            };
            @memcpy(dest, value[0..3]);
            return 0;
        }

        fn onClose(_: ?*c.nghttp2_session, _: i32, _: u32, ud: ?*anyopaque) callconv(.c) c_int {
            const st: *@This() = @ptrCast(@alignCast(ud.?));
            st.closed_count += 1;
            return 0;
        }
    };

    var cli_h2_state = CliH2{};
    var cli_cbs: ?*c.nghttp2_session_callbacks = null;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_callbacks_new(&cli_cbs));
    defer c.nghttp2_session_callbacks_del(cli_cbs);
    c.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cli_cbs, CliH2.onData);
    c.nghttp2_session_callbacks_set_on_stream_close_callback(cli_cbs, CliH2.onClose);
    c.nghttp2_session_callbacks_set_on_header_callback(cli_cbs, CliH2.onHeader);

    var cli_sess: ?*c.nghttp2_session = null;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_client_new(&cli_sess, cli_cbs, &cli_h2_state));
    defer c.nghttp2_session_del(cli_sess);

    const conn_id = try pump.openConn(0);
    var h2_started = false;
    var scratch: [1024]u8 = undefined;
    var pkt_buf: [core_io.datagram_bytes_max]u8 = undefined;
    var chunk_buf: [1024]u8 = undefined;
    var ssl_rx: [4096]u8 = undefined;

    for (0..80) |_| {
        if (!h2_started) {
            if (c.SSL_do_handshake(cli_ssl) == 1) {
                var sel_ptr: [*c]const u8 = null;
                var sel_len: c_uint = 0;
                c.SSL_get0_alpn_selected(cli_ssl, &sel_ptr, &sel_len);
                try std.testing.expectEqualStrings("h2", sel_ptr[0..sel_len]);

                const iv = [_]c.nghttp2_settings_entry{
                    .{ .settings_id = c.NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, .value = 16 },
                };
                try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_submit_settings(cli_sess, c.NGHTTP2_FLAG_NONE, &iv, iv.len));

                var req1 = [_]c.nghttp2_nv{
                    testMakeNv(":method", "GET"),
                    testMakeNv(":scheme", "https"),
                    testMakeNv(":authority", "sim.local"),
                    testMakeNv(":path", "/alpha"),
                };
                var req2 = [_]c.nghttp2_nv{
                    testMakeNv(":method", "GET"),
                    testMakeNv(":scheme", "https"),
                    testMakeNv(":authority", "sim.local"),
                    testMakeNv(":path", "/beta"),
                };
                try std.testing.expectEqual(@as(i32, 1), c.nghttp2_submit_request2(cli_sess, null, &req1, req1.len, null, null));
                var req3 = [_]c.nghttp2_nv{
                    testMakeNv(":method", "GET"),
                    testMakeNv(":scheme", "https"),
                    testMakeNv(":authority", "x"),
                    testMakeNv(":path", long_path),
                };
                var req4 = [_]c.nghttp2_nv{
                    testMakeNv(":method", "GET"),
                    testMakeNv(":scheme", "https"),
                    testMakeNv(":authority", "x"),
                    testMakeNv(":path", full_path),
                };
                try std.testing.expectEqual(@as(i32, 3), c.nghttp2_submit_request2(cli_sess, null, &req2, req2.len, null, null));
                try std.testing.expectEqual(@as(i32, 5), c.nghttp2_submit_request2(cli_sess, null, &req3, req3.len, null, null));
                try std.testing.expectEqual(@as(i32, 7), c.nghttp2_submit_request2(cli_sess, null, &req4, req4.len, null, null));
                h2_started = true;
            }
        }

        if (h2_started) {
            for (0..16) |_| {
                var out_ptr: [*c]const u8 = null;
                const n = c.nghttp2_session_mem_send2(cli_sess, &out_ptr);
                if (n <= 0) break;
                _ = c.SSL_write(cli_ssl, out_ptr, @intCast(n));
            }
            const rn = c.SSL_read(cli_ssl, &ssl_rx, @intCast(ssl_rx.len));
            if (rn > 0) {
                _ = c.nghttp2_session_mem_recv2(cli_sess, &ssl_rx, @intCast(rn));
            }
        }

        while (true) {
            const n = c.BIO_read(cli_net.?, &chunk_buf, chunk_buf.len);
            if (n <= 0) break;
            try sim.send(cli_addr, srv_addr, chunk_buf[0..@intCast(n)]);
        }

        sim.advanceClock(2_000_000);
        while (sim.recvFor(srv_addr, &pkt_buf)) |pkt| {
            _ = try pump.feedCiphertext(conn_id, pkt_buf[0..pkt.len], sim.now_ns);
        }

        while (pump.pollEvent()) |ev| {
            switch (ev) {
                .http_request => |req_ev| try pump.dispatchApp(H2App, &app, null, req_ev, &scratch),
                else => {},
            }
        }

        for (0..8) |_| {
            const n = pump.drainCiphertext(conn_id, &chunk_buf);
            if (n == 0) break;
            try sim.send(srv_addr, cli_addr, chunk_buf[0..n]);
        }

        sim.advanceClock(2_000_000);
        while (sim.recvFor(cli_addr, &pkt_buf)) |pkt| {
            var off: usize = 0;
            while (off < pkt.len) {
                const w = c.BIO_write(cli_net.?, pkt_buf[off..pkt.len].ptr, @intCast(pkt.len - off));
                if (w > 0) {
                    off += @intCast(w);
                } else {
                    const rn = c.SSL_read(cli_ssl, &ssl_rx, @intCast(ssl_rx.len));
                    if (rn > 0 and h2_started) {
                        _ = c.nghttp2_session_mem_recv2(cli_sess, &ssl_rx, @intCast(rn));
                    } else if (rn <= 0) {
                        break;
                    }
                }
            }
        }

        if (cli_h2_state.closed_count >= 4) break;
    }

    try std.testing.expectEqual(@as(u32, 4), cli_h2_state.closed_count);
    try std.testing.expectEqualStrings("resp-alpha", cli_h2_state.s1_body[0..cli_h2_state.s1_len]);
    try std.testing.expectEqualStrings("resp-beta", cli_h2_state.s3_body[0..cli_h2_state.s3_len]);
    try std.testing.expectEqualStrings("414", &cli_h2_state.s5_status);
    try std.testing.expectEqualStrings("200", &cli_h2_state.s7_status);
    try std.testing.expectEqualStrings("resp-full", cli_h2_state.s7_body[0..cli_h2_state.s7_len]);
    try std.testing.expectEqual(@as(u32, 1), FullTarget.hits);
}

test "TlsPump hot-swaps SSL_CTX certificate without disrupting in-flight TLS 1.3 connections" {
    if (!build_options.enable_tls) return;
    const io = std.testing.io;

    var pump = try TlsPump(4, 16).init(io, .{ .idle_timeout_ns = 10_000_000_000 });
    defer pump.deinit();
    try std.testing.expectEqual(@as(u64, 1), pump.certGeneration());

    // Open connection 1 under generation 1 cert.
    const c1 = try pump.openConn(0);

    // Rotate cert while connection 1 is active.
    const gen2 = try pump.rotateEphemeralLeaf("rotated.local", "DNS:rotated.local,IP:127.0.0.1", 2);
    try std.testing.expectEqual(@as(u64, 2), gen2);

    // Open connection 2 under generation 2 cert and complete handshake on both.
    const c2 = try pump.openConn(1000);
    try std.testing.expectEqual(@as(u32, 2), pump.activeCount());

    const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
    defer c.SSL_CTX_free(cli_ctx);

    const cids = [_]ConnId{ c1, c2 };
    for (cids) |cid| {
        const cli_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
        defer c.SSL_free(cli_ssl);
        var cli_int: ?*c.BIO = null;
        var cli_net: ?*c.BIO = null;
        try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&cli_int, bio_buf_bytes, &cli_net, bio_buf_bytes));
        defer _ = c.BIO_free(cli_net);
        c.SSL_set_bio(cli_ssl, cli_int, cli_int);
        c.SSL_set_connect_state(cli_ssl);

        var buf: [2048]u8 = undefined;
        var done = false;
        for (0..32) |_| {
            if (c.SSL_do_handshake(cli_ssl) == 1) {
                done = true;
                break;
            }
            while (true) {
                const n = c.BIO_read(cli_net.?, &buf, buf.len);
                if (n <= 0) break;
                _ = try pump.feedCiphertext(cid, buf[0..@intCast(n)], 2000);
            }
            while (true) {
                const n = pump.drainCiphertext(cid, &buf);
                if (n == 0) break;
                _ = c.BIO_write(cli_net.?, &buf, @intCast(n));
            }
        }
        try std.testing.expect(done);
    }
}

test "TlsPump streams 128 KB BodySource.stream over ALPN HTTP/2 inside SimNet (zero OS sockets)" {
    if (!build_options.enable_tls or !build_options.enable_h2) return;
    const io = std.testing.io;

    const H2StreamCtx = struct {
        remaining: usize = 131_072, // 128 KB > 32 KB tx_buf & > 64 KB H2 window
        fn next(raw: *anyopaque, buf: []u8) anyerror!?u32 {
            const self: *@This() = @ptrCast(@alignCast(raw));
            if (self.remaining == 0) return null;
            const n = @min(buf.len, @min(self.remaining, 4096));
            @memset(buf[0..n], 'Q');
            self.remaining -= n;
            return @intCast(n);
        }
    };

    const H2App = http_server.Server(.{
        .routes = &.{
            .{
                .method = .GET,
                .path = "/big-h2",
                .handler = struct {
                    fn handle(ctx: *const http_server.RequestContext) http_server.Response {
                        const st = ctx.appState(H2StreamCtx) orelse return .{ .status = 500 };
                        st.remaining = 131_072;
                        return .{
                            .status = 200,
                            .content_type = "application/octet-stream",
                            .body = .{ .stream = .{ .ctx = st, .nextFn = H2StreamCtx.next } },
                        };
                    }
                }.handle,
            },
        },
    });

    var app: H2App = .{};
    var stream_ctx: H2StreamCtx = .{};
    var pump = try TlsPump(4, 32).init(io, .{ .idle_timeout_ns = 10_000_000_000, .enable_h2 = true });
    defer pump.deinit();

    var sim = core_io.SimNet(512).init(0x51C3_0055, .{
        .drop_pct = 0,
        .min_delay_ns = 1_000_000,
        .max_jitter_ns = 0,
    });
    const cli_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 2 }, .port = 50055 };
    const srv_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 1 }, .port = 443 };

    const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
    defer c.SSL_CTX_free(cli_ctx);
    const cli_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(cli_ssl);
    const h2_alpn = "\x02h2";
    try std.testing.expectEqual(@as(c_int, 0), c.SSL_set_alpn_protos(cli_ssl, h2_alpn.ptr, h2_alpn.len));
    var cli_int: ?*c.BIO = null;
    var cli_net: ?*c.BIO = null;
    try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&cli_int, bio_buf_bytes, &cli_net, bio_buf_bytes));
    defer _ = c.BIO_free(cli_net);
    c.SSL_set_bio(cli_ssl, cli_int, cli_int);
    c.SSL_set_connect_state(cli_ssl);

    const CliState = struct {
        total_bytes: usize = 0,
        total_q: usize = 0,
        close_error_code: u32 = 0,
        closed: bool = false,
        fn onData(_: ?*c.nghttp2_session, _: u8, _: i32, data: [*c]const u8, len: usize, ud: ?*anyopaque) callconv(.c) c_int {
            const st: *@This() = @ptrCast(@alignCast(ud.?));
            st.total_bytes += len;
            for (data[0..len]) |b| {
                if (b == 'Q') st.total_q += 1;
            }
            return 0;
        }
        fn onClose(_: ?*c.nghttp2_session, _: i32, err_code: u32, ud: ?*anyopaque) callconv(.c) c_int {
            const st: *@This() = @ptrCast(@alignCast(ud.?));
            st.close_error_code = err_code;
            st.closed = true;
            return 0;
        }
    };

    var cli_state = CliState{};
    var cli_cbs: ?*c.nghttp2_session_callbacks = null;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_callbacks_new(&cli_cbs));
    defer c.nghttp2_session_callbacks_del(cli_cbs);
    c.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cli_cbs, CliState.onData);
    c.nghttp2_session_callbacks_set_on_stream_close_callback(cli_cbs, CliState.onClose);

    var cli_sess: ?*c.nghttp2_session = null;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_client_new(&cli_sess, cli_cbs, &cli_state));
    defer c.nghttp2_session_del(cli_sess);

    const conn_id = try pump.openConn(0);
    var h2_started = false;
    var scratch: [1024]u8 = undefined;
    var pkt_buf: [core_io.datagram_bytes_max]u8 = undefined;
    var chunk_buf: [1024]u8 = undefined;
    var ssl_rx: [8192]u8 = undefined;

    for (0..400) |_| {
        if (!h2_started) {
            if (c.SSL_do_handshake(cli_ssl) == 1) {
                const iv = [_]c.nghttp2_settings_entry{
                    .{ .settings_id = c.NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, .value = 256 * 1024 },
                };
                try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_submit_settings(cli_sess, c.NGHTTP2_FLAG_NONE, &iv, iv.len));
                var req = [_]c.nghttp2_nv{
                    testMakeNv(":method", "GET"),
                    testMakeNv(":scheme", "https"),
                    testMakeNv(":authority", "sim.local"),
                    testMakeNv(":path", "/big-h2"),
                };
                try std.testing.expectEqual(@as(i32, 1), c.nghttp2_submit_request2(cli_sess, null, &req, req.len, null, null));
                h2_started = true;
            }
        }

        if (h2_started) {
            for (0..16) |_| {
                var out_ptr: [*c]const u8 = null;
                const n = c.nghttp2_session_mem_send2(cli_sess, &out_ptr);
                if (n <= 0) break;
                _ = c.SSL_write(cli_ssl, out_ptr, @intCast(n));
            }
            for (0..16) |_| {
                const rn = c.SSL_read(cli_ssl, &ssl_rx, @intCast(ssl_rx.len));
                if (rn <= 0) break;
                _ = c.nghttp2_session_mem_recv2(cli_sess, &ssl_rx, @intCast(rn));
            }
        }

        while (true) {
            const n = c.BIO_read(cli_net.?, &chunk_buf, chunk_buf.len);
            if (n <= 0) break;
            try sim.send(cli_addr, srv_addr, chunk_buf[0..@intCast(n)]);
        }

        sim.advanceClock(2_000_000);
        while (sim.recvFor(srv_addr, &pkt_buf)) |pkt| {
            _ = try pump.feedCiphertext(conn_id, pkt_buf[0..pkt.len], sim.now_ns);
        }

        while (pump.pollEvent()) |ev| {
            switch (ev) {
                .http_request => |req_ev| try pump.dispatchApp(H2App, &app, &stream_ctx, req_ev, &scratch),
                else => {},
            }
        }

        for (0..8) |_| {
            const n = pump.drainCiphertext(conn_id, &chunk_buf);
            if (n == 0) break;
            try sim.send(srv_addr, cli_addr, chunk_buf[0..n]);
        }

        sim.advanceClock(2_000_000);
        while (sim.recvFor(cli_addr, &pkt_buf)) |pkt| {
            var off: usize = 0;
            while (off < pkt.len) {
                const w = c.BIO_write(cli_net.?, pkt_buf[off..pkt.len].ptr, @intCast(pkt.len - off));
                if (w > 0) {
                    off += @intCast(w);
                } else {
                    const rn = c.SSL_read(cli_ssl, &ssl_rx, @intCast(ssl_rx.len));
                    if (rn > 0 and h2_started) {
                        _ = c.nghttp2_session_mem_recv2(cli_sess, &ssl_rx, @intCast(rn));
                    } else if (rn <= 0) {
                        break;
                    }
                }
            }
        }

        if (cli_state.closed) break;
    }

    try std.testing.expect(cli_state.closed);
    try std.testing.expectEqual(@as(u32, c.NGHTTP2_NO_ERROR), cli_state.close_error_code);
    try std.testing.expectEqual(@as(usize, 131_072), cli_state.total_bytes);
    try std.testing.expectEqual(@as(usize, 131_072), cli_state.total_q);
}

test "TlsPump beginDrain refuses new HTTP/2 streams while flushing in-flight stream responses" {
    if (!build_options.enable_tls or !build_options.enable_h2) return;
    const io = std.testing.io;

    const H2DrainApp = http_server.Server(.{
        .routes = &.{
            .{
                .method = .GET,
                .path = "/alpha",
                .handler = struct {
                    fn handle(_: *const http_server.RequestContext) http_server.Response {
                        return .{ .status = 200, .content_type = "text/plain", .body = .{ .slice = "alpha-ok" } };
                    }
                }.handle,
            },
            .{
                .method = .GET,
                .path = "/beta",
                .handler = struct {
                    fn handle(_: *const http_server.RequestContext) http_server.Response {
                        return .{ .status = 200, .content_type = "text/plain", .body = .{ .slice = "beta-ok" } };
                    }
                }.handle,
            },
        },
    });

    var app: H2DrainApp = .{};
    var pump = try TlsPump(4, 32).init(io, .{ .idle_timeout_ns = 10_000_000_000, .enable_h2 = true });
    defer pump.deinit();

    var sim = core_io.SimNet(256).init(0x51C3_0077, .{
        .drop_pct = 0,
        .min_delay_ns = 1_000_000,
        .max_jitter_ns = 0,
    });
    const cli_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 2 }, .port = 50077 };
    const srv_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 1 }, .port = 443 };

    const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
    defer c.SSL_CTX_free(cli_ctx);
    const cli_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(cli_ssl);
    const h2_alpn = "\x02h2";
    try std.testing.expectEqual(@as(c_int, 0), c.SSL_set_alpn_protos(cli_ssl, h2_alpn.ptr, h2_alpn.len));
    var cli_int: ?*c.BIO = null;
    var cli_net: ?*c.BIO = null;
    try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&cli_int, bio_buf_bytes, &cli_net, bio_buf_bytes));
    defer _ = c.BIO_free(cli_net);
    c.SSL_set_bio(cli_ssl, cli_int, cli_int);
    c.SSL_set_connect_state(cli_ssl);

    const CliDrainState = struct {
        s1_body: [64]u8 = @splat(0),
        s1_len: usize = 0,
        s1_closed: bool = false,
        s1_err: u32 = 0,
        s3_len: usize = 0,
        s3_closed: bool = false,
        s3_err: u32 = 0,
        fn onData(_: ?*c.nghttp2_session, _: u8, stream_id: i32, data: [*c]const u8, len: usize, ud: ?*anyopaque) callconv(.c) c_int {
            const st: *@This() = @ptrCast(@alignCast(ud.?));
            if (stream_id == 1 and st.s1_len + len <= st.s1_body.len) {
                @memcpy(st.s1_body[st.s1_len .. st.s1_len + len], data[0..len]);
                st.s1_len += len;
            } else if (stream_id == 3) {
                st.s3_len += len;
            }
            return 0;
        }
        fn onClose(_: ?*c.nghttp2_session, stream_id: i32, err_code: u32, ud: ?*anyopaque) callconv(.c) c_int {
            const st: *@This() = @ptrCast(@alignCast(ud.?));
            if (stream_id == 1) {
                st.s1_closed = true;
                st.s1_err = err_code;
            } else if (stream_id == 3) {
                st.s3_closed = true;
                st.s3_err = err_code;
            }
            return 0;
        }
    };

    var cli_state = CliDrainState{};
    var cli_cbs: ?*c.nghttp2_session_callbacks = null;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_callbacks_new(&cli_cbs));
    defer c.nghttp2_session_callbacks_del(cli_cbs);
    c.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cli_cbs, CliDrainState.onData);
    c.nghttp2_session_callbacks_set_on_stream_close_callback(cli_cbs, CliDrainState.onClose);

    var cli_sess: ?*c.nghttp2_session = null;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_client_new(&cli_sess, cli_cbs, &cli_state));
    defer c.nghttp2_session_del(cli_sess);

    const conn_id = try pump.openConn(0);
    var h2_started = false;
    var pending_s1: ?HttpRequestEvent = null;
    var drain_started = false;
    var s1_dispatched = false;
    var dispatched_requests: u32 = 0;
    var scratch: [1024]u8 = undefined;
    var pkt_buf: [core_io.datagram_bytes_max]u8 = undefined;
    var chunk_buf: [1024]u8 = undefined;
    var ssl_rx: [8192]u8 = undefined;

    for (0..120) |_| {
        if (!h2_started) {
            if (c.SSL_do_handshake(cli_ssl) == 1) {
                try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_submit_settings(cli_sess, c.NGHTTP2_FLAG_NONE, null, 0));
                var req1 = [_]c.nghttp2_nv{
                    testMakeNv(":method", "GET"),
                    testMakeNv(":scheme", "https"),
                    testMakeNv(":authority", "sim.local"),
                    testMakeNv(":path", "/alpha"),
                };
                try std.testing.expectEqual(@as(i32, 1), c.nghttp2_submit_request2(cli_sess, null, &req1, req1.len, null, null));
                h2_started = true;
            }
        }

        if (h2_started) {
            for (0..16) |_| {
                var out_ptr: [*c]const u8 = null;
                const n = c.nghttp2_session_mem_send2(cli_sess, &out_ptr);
                if (n <= 0) break;
                _ = c.SSL_write(cli_ssl, out_ptr, @intCast(n));
            }
            for (0..16) |_| {
                const rn = c.SSL_read(cli_ssl, &ssl_rx, @intCast(ssl_rx.len));
                if (rn <= 0) break;
                _ = c.nghttp2_session_mem_recv2(cli_sess, &ssl_rx, @intCast(rn));
            }
        }

        while (true) {
            const n = c.BIO_read(cli_net.?, &chunk_buf, chunk_buf.len);
            if (n <= 0) break;
            try sim.send(cli_addr, srv_addr, chunk_buf[0..@intCast(n)]);
        }

        sim.advanceClock(2_000_000);
        while (sim.recvFor(srv_addr, &pkt_buf)) |pkt| {
            if (pump.activeCount() > 0) {
                _ = try pump.feedCiphertext(conn_id, pkt_buf[0..pkt.len], sim.now_ns);
            }
        }

        while (pump.pollEvent()) |ev| {
            switch (ev) {
                .http_request => |req_ev| {
                    dispatched_requests += 1;
                    pending_s1 = req_ev;
                },
                else => {},
            }
        }

        // Once stream 1 is queued in-flight, beginDrain() and immediately send stream 3 from client
        // before dispatching stream 1's response.
        if (pending_s1 != null and !drain_started) {
            pump.beginDrain();
            drain_started = true;
            var req3 = [_]c.nghttp2_nv{
                testMakeNv(":method", "GET"),
                testMakeNv(":scheme", "https"),
                testMakeNv(":authority", "sim.local"),
                testMakeNv(":path", "/beta"),
            };
            try std.testing.expectEqual(@as(i32, 3), c.nghttp2_submit_request2(cli_sess, null, &req3, req3.len, null, null));
            continue;
        }

        // After stream 3 has been refused during drain, dispatch the in-flight response for stream 1.
        if (drain_started and cli_state.s3_closed and !s1_dispatched) {
            try pump.dispatchApp(H2DrainApp, &app, null, pending_s1.?, &scratch);
            s1_dispatched = true;
        }

        for (0..8) |_| {
            const n = pump.drainCiphertext(conn_id, &chunk_buf);
            if (n == 0) break;
            try sim.send(srv_addr, cli_addr, chunk_buf[0..n]);
        }

        sim.advanceClock(2_000_000);
        while (sim.recvFor(cli_addr, &pkt_buf)) |pkt| {
            var off: usize = 0;
            while (off < pkt.len) {
                const w = c.BIO_write(cli_net.?, pkt_buf[off..pkt.len].ptr, @intCast(pkt.len - off));
                if (w > 0) {
                    off += @intCast(w);
                } else {
                    const rn = c.SSL_read(cli_ssl, &ssl_rx, @intCast(ssl_rx.len));
                    if (rn > 0 and h2_started) {
                        _ = c.nghttp2_session_mem_recv2(cli_sess, &ssl_rx, @intCast(rn));
                    } else if (rn <= 0) {
                        break;
                    }
                }
            }
        }

        if (cli_state.s1_closed and cli_state.s3_closed and pump.activeCount() == 0) break;
    }

    try std.testing.expectEqual(@as(u32, 1), dispatched_requests);
    try std.testing.expect(cli_state.s3_closed);
    try std.testing.expectEqual(@as(u32, c.NGHTTP2_REFUSED_STREAM), cli_state.s3_err);
    try std.testing.expectEqual(@as(usize, 0), cli_state.s3_len);
    try std.testing.expect(cli_state.s1_closed);
    try std.testing.expectEqual(@as(u32, c.NGHTTP2_NO_ERROR), cli_state.s1_err);
    try std.testing.expectEqualStrings("alpha-ok", cli_state.s1_body[0..cli_state.s1_len]);
    try std.testing.expectEqual(@as(u32, 0), pump.activeCount());
}

test "TlsPump delivers multiplexed HTTP/2 streams under a 1-slot event ring and refuses overflow streams with REFUSED_STREAM" {
    if (!build_options.enable_tls or !build_options.enable_h2) return;
    const io = std.testing.io;

    const H2BackpressureApp = http_server.Server(.{
        .routes = &.{
            .{
                .method = .GET,
                .path = "/ok",
                .handler = struct {
                    fn handle(_: *const http_server.RequestContext) http_server.Response {
                        return .{ .status = 200, .body = .{ .slice = "ok" } };
                    }
                }.handle,
            },
        },
    });

    var app: H2BackpressureApp = .{};
    // 1-slot event ring (max_events = 1) to force event-queue saturation on concurrent H2 streams.
    var pump = try TlsPump(4, 1).init(io, .{ .idle_timeout_ns = 10_000_000_000, .enable_h2 = true });
    defer pump.deinit();

    var sim = core_io.SimNet(256).init(0x51C3_0099, .{
        .drop_pct = 0,
        .min_delay_ns = 1_000_000,
        .max_jitter_ns = 0,
    });
    const cli_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 2 }, .port = 50099 };
    const srv_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 1 }, .port = 443 };

    const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
    defer c.SSL_CTX_free(cli_ctx);
    const cli_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(cli_ssl);
    const h2_alpn = "\x02h2";
    try std.testing.expectEqual(@as(c_int, 0), c.SSL_set_alpn_protos(cli_ssl, h2_alpn.ptr, h2_alpn.len));
    var cli_int: ?*c.BIO = null;
    var cli_net: ?*c.BIO = null;
    try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&cli_int, bio_buf_bytes, &cli_net, bio_buf_bytes));
    defer _ = c.BIO_free(cli_net);
    c.SSL_set_bio(cli_ssl, cli_int, cli_int);
    c.SSL_set_connect_state(cli_ssl);

    const total_streams: usize = 10;
    const CliH2 = struct {
        ok_count: u32 = 0,
        refused_count: u32 = 0,
        closed_count: u32 = 0,
        bytes_total: usize = 0,

        fn onData(_: ?*c.nghttp2_session, _: u8, _: i32, _: [*c]const u8, len: usize, ud: ?*anyopaque) callconv(.c) c_int {
            const st: *@This() = @ptrCast(@alignCast(ud.?));
            st.bytes_total += len;
            return 0;
        }

        fn onClose(_: ?*c.nghttp2_session, _: i32, err_code: u32, ud: ?*anyopaque) callconv(.c) c_int {
            const st: *@This() = @ptrCast(@alignCast(ud.?));
            st.closed_count += 1;
            if (err_code == c.NGHTTP2_NO_ERROR) {
                st.ok_count += 1;
            } else if (err_code == c.NGHTTP2_REFUSED_STREAM) {
                st.refused_count += 1;
            }
            return 0;
        }
    };

    var cli_h2_state = CliH2{};
    var cli_cbs: ?*c.nghttp2_session_callbacks = null;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_callbacks_new(&cli_cbs));
    defer c.nghttp2_session_callbacks_del(cli_cbs);
    c.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cli_cbs, CliH2.onData);
    c.nghttp2_session_callbacks_set_on_stream_close_callback(cli_cbs, CliH2.onClose);

    var cli_sess: ?*c.nghttp2_session = null;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_client_new(&cli_sess, cli_cbs, &cli_h2_state));
    defer c.nghttp2_session_del(cli_sess);

    // openConn fills the 1-slot event ring with .connected; submit 10 concurrent streams (> h2_streams_max = 8)
    // before receiving the server SETTINGS frame so streams 9 & 10 hit the server-side overflow refusal path.
    const conn_id = try pump.openConn(0);
    var h2_started = false;
    var requests_fed = false;
    var scratch: [1024]u8 = undefined;
    var pkt_buf: [core_io.datagram_bytes_max]u8 = undefined;
    var chunk_buf: [1024]u8 = undefined;
    var ssl_rx: [4096]u8 = undefined;

    for (0..120) |_| {
        if (!h2_started) {
            if (c.SSL_do_handshake(cli_ssl) == 1) {
                try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_submit_settings(cli_sess, c.NGHTTP2_FLAG_NONE, null, 0));
                var hdrs = [_]c.nghttp2_nv{
                    testMakeNv(":method", "GET"),
                    testMakeNv(":scheme", "https"),
                    testMakeNv(":authority", "sim.local"),
                    testMakeNv(":path", "/ok"),
                };
                for (0..total_streams) |si| {
                    const expected_sid: i32 = @intCast(si * 2 + 1);
                    try std.testing.expectEqual(expected_sid, c.nghttp2_submit_request2(cli_sess, null, &hdrs, hdrs.len, null, null));
                }
                h2_started = true;
            }
        }

        if (h2_started) {
            // Coalesce client preface + all 10 HEADERS frames into a single TLS record
            // so the server receives the full concurrent burst in one nghttp2_session_mem_recv2 call.
            var burst_buf: [4096]u8 = undefined;
            var burst_len: usize = 0;
            for (0..32) |_| {
                var out_ptr: [*c]const u8 = null;
                const n = c.nghttp2_session_mem_send2(cli_sess, &out_ptr);
                if (n <= 0) break;
                const un: usize = @intCast(n);
                if (burst_len + un <= burst_buf.len) {
                    @memcpy(burst_buf[burst_len .. burst_len + un], out_ptr[0..un]);
                    burst_len += un;
                }
            }
            if (burst_len > 0) {
                _ = c.SSL_write(cli_ssl, &burst_buf, @intCast(burst_len));
            }
            const rn = c.SSL_read(cli_ssl, &ssl_rx, @intCast(ssl_rx.len));
            if (rn > 0) {
                _ = c.nghttp2_session_mem_recv2(cli_sess, &ssl_rx, @intCast(rn));
            }
        }

        while (true) {
            const n = c.BIO_read(cli_net.?, &chunk_buf, chunk_buf.len);
            if (n <= 0) break;
            try sim.send(cli_addr, srv_addr, chunk_buf[0..@intCast(n)]);
        }

        sim.advanceClock(2_000_000);
        while (sim.recvFor(srv_addr, &pkt_buf)) |pkt| {
            _ = try pump.feedCiphertext(conn_id, pkt_buf[0..pkt.len], sim.now_ns);
            if (h2_started) requests_fed = true;
        }

        if (requests_fed and sim.now_ns >= 30_000_000) {
            while (pump.pollEvent()) |ev| {
                switch (ev) {
                    .http_request => |req_ev| try pump.dispatchApp(H2BackpressureApp, &app, null, req_ev, &scratch),
                    else => {},
                }
            }
        }

        for (0..16) |_| {
            const n = pump.drainCiphertext(conn_id, &chunk_buf);
            if (n == 0) break;
            try sim.send(srv_addr, cli_addr, chunk_buf[0..n]);
        }

        sim.advanceClock(2_000_000);
        while (sim.recvFor(cli_addr, &pkt_buf)) |pkt| {
            var off: usize = 0;
            while (off < pkt.len) {
                const w = c.BIO_write(cli_net.?, pkt_buf[off..pkt.len].ptr, @intCast(pkt.len - off));
                if (w > 0) {
                    off += @intCast(w);
                } else {
                    const rn = c.SSL_read(cli_ssl, &ssl_rx, @intCast(ssl_rx.len));
                    if (rn > 0 and h2_started) {
                        _ = c.nghttp2_session_mem_recv2(cli_sess, &ssl_rx, @intCast(rn));
                    } else if (rn <= 0) {
                        break;
                    }
                }
            }
        }

        if (cli_h2_state.closed_count >= total_streams) break;
    }

    try std.testing.expectEqual(@as(u32, total_streams), cli_h2_state.closed_count);
    try std.testing.expectEqual(@as(u32, 8), cli_h2_state.ok_count);
    try std.testing.expectEqual(@as(u32, 2), cli_h2_state.refused_count);
    try std.testing.expectEqual(@as(usize, 8 * 2), cli_h2_state.bytes_total);
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);
}

test "TlsPump keeps reading HTTP/2 WINDOW_UPDATE while all 8 stream slots are dispatched with large responses" {
    if (!build_options.enable_tls or !build_options.enable_h2) return;
    const io = std.testing.io;

    const body_size: usize = 70 * 1024;
    const large_payload: [body_size]u8 = @splat('Z');

    const LargeH2App = http_server.Server(.{
        .routes = &.{
            .{
                .method = .GET,
                .path = "/big",
                .handler = struct {
                    fn handle(_: *const http_server.RequestContext) http_server.Response {
                        return .{ .status = 200, .body = .{ .slice = &large_payload } };
                    }
                }.handle,
            },
        },
    });

    var app: LargeH2App = .{};
    var pump = try TlsPump(4, 32).init(io, .{ .idle_timeout_ns = 10_000_000_000, .enable_h2 = true });
    defer pump.deinit();

    var sim = core_io.SimNet(512).init(0x51C3_00AA, .{
        .drop_pct = 0,
        .min_delay_ns = 1_000_000,
        .max_jitter_ns = 0,
    });
    const cli_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 2 }, .port = 50100 };
    const srv_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 1 }, .port = 443 };

    const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
    defer c.SSL_CTX_free(cli_ctx);
    const cli_ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(cli_ssl);
    const h2_alpn = "\x02h2";
    try std.testing.expectEqual(@as(c_int, 0), c.SSL_set_alpn_protos(cli_ssl, h2_alpn.ptr, h2_alpn.len));
    var cli_int: ?*c.BIO = null;
    var cli_net: ?*c.BIO = null;
    try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&cli_int, bio_buf_bytes, &cli_net, bio_buf_bytes));
    defer _ = c.BIO_free(cli_net);
    c.SSL_set_bio(cli_ssl, cli_int, cli_int);
    c.SSL_set_connect_state(cli_ssl);

    const CliH2Large = struct {
        ok_count: u32 = 0,
        bytes_total: usize = 0,

        fn onData(_: ?*c.nghttp2_session, _: u8, _: i32, _: [*c]const u8, len: usize, ud: ?*anyopaque) callconv(.c) c_int {
            const st: *@This() = @ptrCast(@alignCast(ud.?));
            st.bytes_total += len;
            return 0;
        }

        fn onClose(_: ?*c.nghttp2_session, _: i32, err_code: u32, ud: ?*anyopaque) callconv(.c) c_int {
            const st: *@This() = @ptrCast(@alignCast(ud.?));
            if (err_code == c.NGHTTP2_NO_ERROR) st.ok_count += 1;
            return 0;
        }
    };

    var cli_h2_state = CliH2Large{};
    var cli_cbs: ?*c.nghttp2_session_callbacks = null;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_callbacks_new(&cli_cbs));
    defer c.nghttp2_session_callbacks_del(cli_cbs);
    c.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cli_cbs, CliH2Large.onData);
    c.nghttp2_session_callbacks_set_on_stream_close_callback(cli_cbs, CliH2Large.onClose);

    var cli_sess: ?*c.nghttp2_session = null;
    try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_session_client_new(&cli_sess, cli_cbs, &cli_h2_state));
    defer c.nghttp2_session_del(cli_sess);

    const conn_id = try pump.openConn(0);
    var h2_started = false;
    var scratch: [1024]u8 = undefined;
    var pkt_buf: [core_io.datagram_bytes_max]u8 = undefined;
    var chunk_buf: [1024]u8 = undefined;
    var ssl_rx: [4096]u8 = undefined;

    // Each of the 8 concurrent 70 KiB responses exceeds the 65,535-byte default H2 stream and
    // connection window (560 KiB total), so no single stream can finish before the server reads
    // client WINDOW_UPDATE frames while all 8 stream slots remain dispatched.
    for (0..1500) |_| {
        if (!h2_started) {
            if (c.SSL_do_handshake(cli_ssl) == 1) {
                try std.testing.expectEqual(@as(c_int, 0), c.nghttp2_submit_settings(cli_sess, c.NGHTTP2_FLAG_NONE, null, 0));
                var hdrs = [_]c.nghttp2_nv{
                    testMakeNv(":method", "GET"),
                    testMakeNv(":scheme", "https"),
                    testMakeNv(":authority", "sim.local"),
                    testMakeNv(":path", "/big"),
                };
                for (0..8) |_| {
                    _ = c.nghttp2_submit_request2(cli_sess, null, &hdrs, hdrs.len, null, null);
                }
                h2_started = true;
            }
        }

        if (h2_started) {
            for (0..32) |_| {
                var out_ptr: [*c]const u8 = null;
                const n = c.nghttp2_session_mem_send2(cli_sess, &out_ptr);
                if (n <= 0) break;
                _ = c.SSL_write(cli_ssl, out_ptr, @intCast(n));
            }
            for (0..16) |_| {
                const rn = c.SSL_read(cli_ssl, &ssl_rx, @intCast(ssl_rx.len));
                if (rn <= 0) break;
                _ = c.nghttp2_session_mem_recv2(cli_sess, &ssl_rx, @intCast(rn));
            }
        }

        while (true) {
            const n = c.BIO_read(cli_net.?, &chunk_buf, chunk_buf.len);
            if (n <= 0) break;
            try sim.send(cli_addr, srv_addr, chunk_buf[0..@intCast(n)]);
        }

        sim.advanceClock(2_000_000);
        while (sim.recvFor(srv_addr, &pkt_buf)) |pkt| {
            _ = try pump.feedCiphertext(conn_id, pkt_buf[0..pkt.len], sim.now_ns);
        }

        while (pump.pollEvent()) |ev| {
            switch (ev) {
                .http_request => |req_ev| try pump.dispatchApp(LargeH2App, &app, null, req_ev, &scratch),
                else => {},
            }
        }

        for (0..32) |_| {
            const n = pump.drainCiphertext(conn_id, &chunk_buf);
            if (n == 0) break;
            try sim.send(srv_addr, cli_addr, chunk_buf[0..n]);
        }

        sim.advanceClock(2_000_000);
        while (sim.recvFor(cli_addr, &pkt_buf)) |pkt| {
            var off: usize = 0;
            while (off < pkt.len) {
                const w = c.BIO_write(cli_net.?, pkt_buf[off..pkt.len].ptr, @intCast(pkt.len - off));
                if (w > 0) {
                    off += @intCast(w);
                } else {
                    const rn = c.SSL_read(cli_ssl, &ssl_rx, @intCast(ssl_rx.len));
                    if (rn > 0 and h2_started) {
                        _ = c.nghttp2_session_mem_recv2(cli_sess, &ssl_rx, @intCast(rn));
                    } else if (rn <= 0) {
                        break;
                    }
                }
            }
        }

        if (cli_h2_state.ok_count >= 8) break;
    }

    try std.testing.expectEqual(@as(u32, 8), cli_h2_state.ok_count);
    try std.testing.expectEqual(@as(usize, 8 * body_size), cli_h2_state.bytes_total);
    try std.testing.expectEqual(@as(u64, 0), pump.events_dropped);
}

test "TlsPump enforces absolute request deadline on slow-drip TLS handshake and TLS HTTP/1 request with fake clock" {
    if (!build_options.enable_tls) return;
    const io = std.testing.io;

    var pump = try TlsPump(2, 16).init(io, .{
        .idle_timeout_ns = 100,
        .request_timeout_ns = 250,
        .enable_h2 = false,
    });
    defer pump.deinit();

    // Part A: Slow-drip incomplete TLS handshake cannot outlive request_timeout_ns.
    const hs_id = try pump.openConn(0);
    _ = pump.pollEvent(); // .connected
    for ([_]i64{ 50, 100, 150, 200 }) |t| {
        _ = try pump.feedRaw(hs_id, "\x16", t);
        try std.testing.expectEqual(@as(u32, 0), pump.tick(t));
    }
    try std.testing.expectEqual(@as(u32, 1), pump.tick(250));
    try std.testing.expectEqual(@as(u32, 0), pump.activeCount());
    const hs_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(hs_ev == .closed);
    try std.testing.expectEqual(hs_id, hs_ev.closed.conn_id);
    try std.testing.expectEqual(stream_pump.CloseReason.request_timeout, hs_ev.closed.reason);

    // Part B: Post-handshake slow-drip TLS HTTP/1.1 request is evicted while a healthy TLS peer completes.
    const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
    defer c.SSL_CTX_free(cli_ctx);

    const makePeer = struct {
        fn handshake(p: anytype, ctx: *c.SSL_CTX, start_ns: i64) !struct { cid: u32, ssl: *c.SSL, net: *c.BIO } {
            const cid = try p.openConn(start_ns);
            _ = p.pollEvent(); // .connected
            const ssl = c.SSL_new(ctx) orelse return error.SslInitFailed;
            errdefer c.SSL_free(ssl);
            var int_bio: ?*c.BIO = null;
            var net_bio: ?*c.BIO = null;
            if (c.BIO_new_bio_pair(&int_bio, 16384, &net_bio, 16384) != 1) return error.BioPairFailed;
            errdefer _ = c.BIO_free(net_bio);
            c.SSL_set_bio(ssl, int_bio, int_bio);
            c.SSL_set_connect_state(ssl);
            var wire: [16384]u8 = undefined;
            var done = false;
            for (0..32) |_| {
                if (!done) {
                    const rc = c.SSL_do_handshake(ssl);
                    if (rc == 1) done = true;
                }
                const cn = c.BIO_read(net_bio, &wire, wire.len);
                if (cn > 0) _ = try p.feedRaw(cid, wire[0..@intCast(cn)], start_ns);
                const sn = p.drainRaw(cid, &wire);
                if (sn > 0) _ = c.BIO_write(net_bio, &wire, @intCast(sn));
                if (done and sn == 0) break;
            }
            if (!done) return error.TlsHandshakeFailed;
            return .{ .cid = cid, .ssl = ssl, .net = net_bio.? };
        }
    };

    const slow_peer = try makePeer.handshake(&pump, cli_ctx, 300);
    defer _ = c.BIO_free(slow_peer.net);
    defer c.SSL_free(slow_peer.ssl);

    const ok_peer = try makePeer.handshake(&pump, cli_ctx, 400);
    defer _ = c.BIO_free(ok_peer.net);
    defer c.SSL_free(ok_peer.ssl);
    try std.testing.expectEqual(@as(u32, 2), pump.activeCount());

    var wire: [16384]u8 = undefined;
    for ([_]struct { t: i64, chunk: []const u8 }{
        .{ .t = 310, .chunk = "GET /slow " },
        .{ .t = 360, .chunk = "HTTP/1.1\r\n" },
        .{ .t = 410, .chunk = "Host: slow.tls\r\n" },
        .{ .t = 460, .chunk = "X-Drip: 1\r\n" },
        .{ .t = 510, .chunk = "X-Drip: 2\r\n" },
    }) |step| {
        _ = c.SSL_write(slow_peer.ssl, step.chunk.ptr, @intCast(step.chunk.len));
        const cn = c.BIO_read(slow_peer.net, &wire, wire.len);
        if (cn > 0) _ = try pump.feedRaw(slow_peer.cid, wire[0..@intCast(cn)], step.t);
        if (step.t == 460) {
            const req = "GET /ok HTTP/1.1\r\nHost: ok.tls\r\n\r\n";
            _ = c.SSL_write(ok_peer.ssl, req.ptr, @intCast(req.len));
            const ocn = c.BIO_read(ok_peer.net, &wire, wire.len);
            if (ocn > 0) _ = try pump.feedRaw(ok_peer.cid, wire[0..@intCast(ocn)], 470);
        }
        try std.testing.expectEqual(@as(u32, 0), pump.tick(step.t));
    }

    const ok_req = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(ok_req == .http_request);
    try std.testing.expectEqual(ok_peer.cid, ok_req.http_request.conn_id);
    const ok_resp = http_server.Response{ .status = 200, .body = .{ .slice = "tls-ok" } };
    try pump.respond(ok_peer.cid, &ok_resp);
    const sn = pump.drainRaw(ok_peer.cid, &wire);
    try std.testing.expect(sn > 0);
    _ = c.BIO_write(ok_peer.net, &wire, @intCast(sn));
    var plain: [512]u8 = undefined;
    const pn = c.SSL_read(ok_peer.ssl, &plain, plain.len);
    try std.testing.expect(pn > 0);
    try std.testing.expect(std.mem.indexOf(u8, plain[0..@intCast(pn)], "tls-ok") != null);

    // ok_peer closed cleanly with .response_sent after flushing its 200 OK reply.
    const ok_close = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(ok_close == .closed);
    try std.testing.expectEqual(ok_peer.cid, ok_close.closed.conn_id);
    try std.testing.expectEqual(stream_pump.CloseReason.response_sent, ok_close.closed.reason);

    // First HTTP/1 byte at t = 310 must not extend the handshake-completion deadline (300 + 250 = 550).
    try std.testing.expectEqual(@as(u32, 0), pump.tick(549));
    try std.testing.expectEqual(@as(u32, 1), pump.tick(550));
    try std.testing.expectEqual(@as(u32, 0), pump.activeCount());
    const slow_close = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(slow_close == .closed);
    try std.testing.expectEqual(slow_peer.cid, slow_close.closed.conn_id);
    try std.testing.expectEqual(stream_pump.CloseReason.request_timeout, slow_close.closed.reason);
}

test "TlsPump evicts HTTP/2 connection dripping incomplete HEADERS frame past request_timeout_ns" {
    if (!build_options.enable_tls or !build_options.enable_h2) return;
    const io = std.testing.io;

    var pump = try TlsPump(2, 16).init(io, .{
        .idle_timeout_ns = 100,
        .request_timeout_ns = 250,
        .enable_h2 = true,
    });
    defer pump.deinit();

    const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
    defer c.SSL_CTX_free(cli_ctx);
    const ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(ssl);
    const h2_alpn = "\x02h2";
    try std.testing.expectEqual(@as(c_int, 0), c.SSL_set_alpn_protos(ssl, h2_alpn.ptr, h2_alpn.len));

    var int_bio: ?*c.BIO = null;
    var net_bio: ?*c.BIO = null;
    try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&int_bio, 16384, &net_bio, 16384));
    defer _ = c.BIO_free(net_bio);
    c.SSL_set_bio(ssl, int_bio, int_bio);
    c.SSL_set_connect_state(ssl);

    const cid = try pump.openConn(0);
    _ = pump.pollEvent(); // .connected

    var wire: [16384]u8 = undefined;
    var done = false;
    for (0..32) |_| {
        if (!done and c.SSL_do_handshake(ssl) == 1) done = true;
        const cn = c.BIO_read(net_bio, &wire, wire.len);
        if (cn > 0) _ = try pump.feedRaw(cid, wire[0..@intCast(cn)], 10);
        const sn = pump.drainRaw(cid, &wire);
        if (sn > 0) _ = c.BIO_write(net_bio, &wire, @intCast(sn));
        if (done and sn == 0) break;
    }
    try std.testing.expect(done);

    // Send HTTP/2 client connection preface + empty SETTINGS frame + 9-byte HEADERS frame header
    // declaring a 32-byte payload for stream 1, then drip 1 payload byte every 50ns without completing the first header.
    const h2_preface_and_hdr =
        "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" ++
        "\x00\x00\x00\x04\x00\x00\x00\x00\x00" ++ // SETTINGS frame (len=0)
        "\x00\x00\x20\x01\x04\x00\x00\x00\x01"; // HEADERS frame (len=32, END_HEADERS, stream=1)
    _ = c.SSL_write(ssl, h2_preface_and_hdr.ptr, @intCast(h2_preface_and_hdr.len));
    const init_cn = c.BIO_read(net_bio, &wire, wire.len);
    if (init_cn > 0) _ = try pump.feedRaw(cid, wire[0..@intCast(init_cn)], 20);

    for ([_]i64{ 70, 120, 170, 220 }) |t| {
        const one_byte = "\x40";
        _ = c.SSL_write(ssl, one_byte.ptr, 1);
        const cn = c.BIO_read(net_bio, &wire, wire.len);
        if (cn > 0) _ = try pump.feedRaw(cid, wire[0..@intCast(cn)], t);
        try std.testing.expectEqual(@as(u32, 0), pump.tick(t));
    }

    // At t = 270 (270 - 20 = 250 >= request_timeout_ns), tick evicts the stalled H2 header block with .request_timeout.
    try std.testing.expectEqual(@as(u32, 1), pump.tick(270));
    try std.testing.expectEqual(@as(u32, 0), pump.activeCount());
    const close_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(close_ev == .closed);
    try std.testing.expectEqual(cid, close_ev.closed.conn_id);
    try std.testing.expectEqual(stream_pump.CloseReason.request_timeout, close_ev.closed.reason);
}

test "TlsPump evicts HTTP/2 peer sending only PING control frames past request_timeout_ns" {
    if (!build_options.enable_tls or !build_options.enable_h2) return;
    const io = std.testing.io;

    var pump = try TlsPump(2, 16).init(io, .{
        .idle_timeout_ns = 100,
        .request_timeout_ns = 250,
        .enable_h2 = true,
    });
    defer pump.deinit();

    const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
    defer c.SSL_CTX_free(cli_ctx);
    const ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(ssl);
    const h2_alpn = "\x02h2";
    try std.testing.expectEqual(@as(c_int, 0), c.SSL_set_alpn_protos(ssl, h2_alpn.ptr, h2_alpn.len));

    var int_bio: ?*c.BIO = null;
    var net_bio: ?*c.BIO = null;
    try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&int_bio, 16384, &net_bio, 16384));
    defer _ = c.BIO_free(net_bio);
    c.SSL_set_bio(ssl, int_bio, int_bio);
    c.SSL_set_connect_state(ssl);

    const cid = try pump.openConn(0);
    _ = pump.pollEvent(); // .connected

    var wire: [16384]u8 = undefined;
    var done = false;
    for (0..32) |_| {
        if (!done and c.SSL_do_handshake(ssl) == 1) done = true;
        const cn = c.BIO_read(net_bio, &wire, wire.len);
        if (cn > 0) _ = try pump.feedRaw(cid, wire[0..@intCast(cn)], 10);
        const sn = pump.drainRaw(cid, &wire);
        if (sn > 0) _ = c.BIO_write(net_bio, &wire, @intCast(sn));
        if (done and sn == 0) break;
    }
    try std.testing.expect(done);

    // Send HTTP/2 client connection preface + empty SETTINGS frame, then keep sending PING frames
    // every 50ns (< idle_timeout_ns = 100) without ever opening a request stream.
    const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    _ = c.SSL_write(ssl, preface.ptr, @intCast(preface.len));
    const init_cn = c.BIO_read(net_bio, &wire, wire.len);
    if (init_cn > 0) _ = try pump.feedRaw(cid, wire[0..@intCast(init_cn)], 20);
    _ = pump.drainRaw(cid, &wire);

    const ping_frame = "\x00\x00\x08\x06\x00\x00\x00\x00\x00PING1234";
    for ([_]i64{ 70, 120, 170, 220 }) |t| {
        _ = c.SSL_write(ssl, ping_frame.ptr, @intCast(ping_frame.len));
        const cn = c.BIO_read(net_bio, &wire, wire.len);
        if (cn > 0) _ = try pump.feedRaw(cid, wire[0..@intCast(cn)], t);
        _ = pump.drainRaw(cid, &wire);
        try std.testing.expectEqual(@as(u32, 0), pump.tick(t));
    }

    // At t = 260 (260 - 10 = 250 >= request_timeout_ns), the PING-only peer is evicted with .request_timeout.
    try std.testing.expectEqual(@as(u32, 1), pump.tick(260));
    try std.testing.expectEqual(@as(u32, 0), pump.activeCount());
    const close_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(close_ev == .closed);
    try std.testing.expectEqual(cid, close_ev.closed.conn_id);
    try std.testing.expectEqual(stream_pump.CloseReason.request_timeout, close_ev.closed.reason);
}

test "TlsPump evicts HTTP/2 peer after repeated DATA-trickle stream timeouts" {
    if (!build_options.enable_tls or !build_options.enable_h2) return;
    const io = std.testing.io;

    var pump = try TlsPump(2, 16).init(io, .{
        .idle_timeout_ns = 100,
        .request_timeout_ns = 250,
        .enable_h2 = true,
    });
    defer pump.deinit();

    const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
    defer c.SSL_CTX_free(cli_ctx);
    const ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(ssl);
    const h2_alpn = "\x02h2";
    try std.testing.expectEqual(@as(c_int, 0), c.SSL_set_alpn_protos(ssl, h2_alpn.ptr, h2_alpn.len));

    var int_bio: ?*c.BIO = null;
    var net_bio: ?*c.BIO = null;
    try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&int_bio, 16384, &net_bio, 16384));
    defer _ = c.BIO_free(net_bio);
    c.SSL_set_bio(ssl, int_bio, int_bio);
    c.SSL_set_connect_state(ssl);

    const cid = try pump.openConn(0);
    _ = pump.pollEvent(); // .connected

    var wire: [16384]u8 = undefined;
    var done = false;
    for (0..32) |_| {
        if (!done and c.SSL_do_handshake(ssl) == 1) done = true;
        const cn = c.BIO_read(net_bio, &wire, wire.len);
        if (cn > 0) _ = try pump.feedRaw(cid, wire[0..@intCast(cn)], 10);
        const sn = pump.drainRaw(cid, &wire);
        if (sn > 0) _ = c.BIO_write(net_bio, &wire, @intCast(sn));
        if (done and sn == 0) break;
    }
    try std.testing.expect(done);

    // Send preface + empty SETTINGS + complete HEADERS (END_HEADERS, no END_STREAM) for stream 1:
    // HPACK indexed: :method=POST (0x83), :scheme=https (0x87), :path=/ (0x84).
    const h2_stream1 =
        "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" ++
        "\x00\x00\x00\x04\x00\x00\x00\x00\x00" ++ // SETTINGS
        "\x00\x00\x0e\x01\x04\x00\x00\x00\x01\x83\x87\x84\x01\x09localhost"; // HEADERS stream 1 (END_HEADERS)
    _ = c.SSL_write(ssl, h2_stream1.ptr, @intCast(h2_stream1.len));
    const init_cn = c.BIO_read(net_bio, &wire, wire.len);
    if (init_cn > 0) _ = try pump.feedRaw(cid, wire[0..@intCast(init_cn)], 20);
    _ = pump.drainRaw(cid, &wire);

    // Trickle 1-byte DATA frames on stream 1 past request_timeout_ns (20 + 250 = 270).
    const data_s1 = "\x00\x00\x01\x00\x00\x00\x00\x00\x01a";
    for ([_]i64{ 70, 120, 170, 220 }) |t| {
        _ = c.SSL_write(ssl, data_s1.ptr, @intCast(data_s1.len));
        const cn = c.BIO_read(net_bio, &wire, wire.len);
        if (cn > 0) _ = try pump.feedRaw(cid, wire[0..@intCast(cn)], t);
        _ = pump.drainRaw(cid, &wire);
        try std.testing.expectEqual(@as(u32, 0), pump.tick(t));
    }
    // First stream timeout resets stream 1 with RST_STREAM(CANCEL) while keeping connection alive.
    try std.testing.expectEqual(@as(u32, 0), pump.tick(270));
    try std.testing.expectEqual(@as(u32, 1), pump.activeCount());
    _ = pump.drainRaw(cid, &wire);

    // Open stream 3 (HEADERS without END_STREAM) and trickle DATA again past request_timeout_ns (280 + 250 = 530).
    const h2_stream3 = "\x00\x00\x0e\x01\x04\x00\x00\x00\x03\x83\x87\x84\x01\x09localhost";
    _ = c.SSL_write(ssl, h2_stream3.ptr, @intCast(h2_stream3.len));
    const s3_cn = c.BIO_read(net_bio, &wire, wire.len);
    if (s3_cn > 0) _ = try pump.feedRaw(cid, wire[0..@intCast(s3_cn)], 280);
    _ = pump.drainRaw(cid, &wire);

    const data_s3 = "\x00\x00\x01\x00\x00\x00\x00\x00\x03b";
    for ([_]i64{ 330, 380, 430, 480 }) |t| {
        _ = c.SSL_write(ssl, data_s3.ptr, @intCast(data_s3.len));
        const cn = c.BIO_read(net_bio, &wire, wire.len);
        if (cn > 0) _ = try pump.feedRaw(cid, wire[0..@intCast(cn)], t);
        _ = pump.drainRaw(cid, &wire);
        try std.testing.expectEqual(@as(u32, 0), pump.tick(t));
    }
    // Second stream timeout hits h2_stream_timeouts_max and evicts the connection with .request_timeout.
    try std.testing.expectEqual(@as(u32, 1), pump.tick(530));
    try std.testing.expectEqual(@as(u32, 0), pump.activeCount());
    const close_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(close_ev == .closed);
    try std.testing.expectEqual(cid, close_ev.closed.conn_id);
    try std.testing.expectEqual(stream_pump.CloseReason.request_timeout, close_ev.closed.reason);
}

test "TlsPump evicts HTTP/2 peer after repeated client RST_STREAM on incomplete requests" {
    if (!build_options.enable_tls or !build_options.enable_h2) return;
    const io = std.testing.io;

    var pump = try TlsPump(2, 16).init(io, .{
        .idle_timeout_ns = 100,
        .request_timeout_ns = 250,
        .enable_h2 = true,
    });
    defer pump.deinit();

    const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
    defer c.SSL_CTX_free(cli_ctx);
    const ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(ssl);
    const h2_alpn = "\x02h2";
    try std.testing.expectEqual(@as(c_int, 0), c.SSL_set_alpn_protos(ssl, h2_alpn.ptr, h2_alpn.len));

    var int_bio: ?*c.BIO = null;
    var net_bio: ?*c.BIO = null;
    try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&int_bio, 16384, &net_bio, 16384));
    defer _ = c.BIO_free(net_bio);
    c.SSL_set_bio(ssl, int_bio, int_bio);
    c.SSL_set_connect_state(ssl);

    const cid = try pump.openConn(0);
    _ = pump.pollEvent(); // .connected

    var wire: [16384]u8 = undefined;
    var done = false;
    for (0..32) |_| {
        if (!done and c.SSL_do_handshake(ssl) == 1) done = true;
        const cn = c.BIO_read(net_bio, &wire, wire.len);
        if (cn > 0) _ = try pump.feedRaw(cid, wire[0..@intCast(cn)], 10);
        const sn = pump.drainRaw(cid, &wire);
        if (sn > 0) _ = c.BIO_write(net_bio, &wire, @intCast(sn));
        if (done and sn == 0) break;
    }
    try std.testing.expect(done);

    // Stream 1: complete HEADERS without END_STREAM, trickle DATA, then client RST_STREAM(CANCEL) before timeout.
    const h2_stream1 =
        "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" ++
        "\x00\x00\x00\x04\x00\x00\x00\x00\x00" ++ // SETTINGS
        "\x00\x00\x0e\x01\x04\x00\x00\x00\x01\x83\x87\x84\x01\x09localhost";
    _ = c.SSL_write(ssl, h2_stream1.ptr, @intCast(h2_stream1.len));
    const init_cn = c.BIO_read(net_bio, &wire, wire.len);
    if (init_cn > 0) _ = try pump.feedRaw(cid, wire[0..@intCast(init_cn)], 20);
    _ = pump.drainRaw(cid, &wire);

    const data_s1 = "\x00\x00\x01\x00\x00\x00\x00\x00\x01a";
    for ([_]i64{ 70, 120, 170, 220 }) |t| {
        _ = c.SSL_write(ssl, data_s1.ptr, @intCast(data_s1.len));
        const cn = c.BIO_read(net_bio, &wire, wire.len);
        if (cn > 0) _ = try pump.feedRaw(cid, wire[0..@intCast(cn)], t);
        _ = pump.drainRaw(cid, &wire);
        try std.testing.expectEqual(@as(u32, 0), pump.tick(t));
    }
    // Client sends RST_STREAM(CANCEL) on stream 1 at t=240 (before 20+250=270).
    const rst_s1 = "\x00\x00\x04\x03\x00\x00\x00\x00\x01\x00\x00\x00\x08";
    _ = c.SSL_write(ssl, rst_s1.ptr, @intCast(rst_s1.len));
    const rst1_cn = c.BIO_read(net_bio, &wire, wire.len);
    if (rst1_cn > 0) _ = try pump.feedRaw(cid, wire[0..@intCast(rst1_cn)], 240);
    _ = pump.drainRaw(cid, &wire);
    try std.testing.expectEqual(@as(u32, 1), pump.activeCount());

    // Stream 3: repeat incomplete HEADERS + client RST_STREAM(CANCEL) -> hits cap and evicts connection.
    const h2_stream3 = "\x00\x00\x0e\x01\x04\x00\x00\x00\x03\x83\x87\x84\x01\x09localhost";
    _ = c.SSL_write(ssl, h2_stream3.ptr, @intCast(h2_stream3.len));
    const s3_cn = c.BIO_read(net_bio, &wire, wire.len);
    if (s3_cn > 0) _ = try pump.feedRaw(cid, wire[0..@intCast(s3_cn)], 260);
    _ = pump.drainRaw(cid, &wire);

    const rst_s3 = "\x00\x00\x04\x03\x00\x00\x00\x00\x03\x00\x00\x00\x08";
    _ = c.SSL_write(ssl, rst_s3.ptr, @intCast(rst_s3.len));
    const rst3_cn = c.BIO_read(net_bio, &wire, wire.len);
    if (rst3_cn > 0) _ = try pump.feedRaw(cid, wire[0..@intCast(rst3_cn)], 460);

    try std.testing.expectEqual(@as(u32, 0), pump.activeCount());
    const close_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(close_ev == .closed);
    try std.testing.expectEqual(cid, close_ev.closed.conn_id);
    try std.testing.expectEqual(stream_pump.CloseReason.request_timeout, close_ev.closed.reason);
}

test "TlsPump evicts HTTP/2 peer when backed-up writes block RST_STREAM flush" {
    if (!build_options.enable_tls or !build_options.enable_h2) return;
    const io = std.testing.io;

    var pump = try TlsPump(2, 16).init(io, .{
        .idle_timeout_ns = 100,
        .request_timeout_ns = 250,
        .enable_h2 = true,
    });
    defer pump.deinit();

    const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
    defer c.SSL_CTX_free(cli_ctx);
    const ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(ssl);
    const h2_alpn = "\x02h2";
    try std.testing.expectEqual(@as(c_int, 0), c.SSL_set_alpn_protos(ssl, h2_alpn.ptr, h2_alpn.len));

    var int_bio: ?*c.BIO = null;
    var net_bio: ?*c.BIO = null;
    try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&int_bio, 16384, &net_bio, 16384));
    defer _ = c.BIO_free(net_bio);
    c.SSL_set_bio(ssl, int_bio, int_bio);
    c.SSL_set_connect_state(ssl);

    const cid = try pump.openConn(0);
    _ = pump.pollEvent(); // .connected

    var wire: [16384]u8 = undefined;
    var done = false;
    for (0..32) |_| {
        if (!done and c.SSL_do_handshake(ssl) == 1) done = true;
        const cn = c.BIO_read(net_bio, &wire, wire.len);
        if (cn > 0) _ = try pump.feedRaw(cid, wire[0..@intCast(cn)], 10);
        const sn = pump.drainRaw(cid, &wire);
        if (sn > 0) _ = c.BIO_write(net_bio, &wire, @intCast(sn));
        if (done and sn == 0) break;
    }
    try std.testing.expect(done);

    // Open stream 1 (HEADERS without END_STREAM) and stop draining server writes so tx_buf backs up.
    const h2_stream1 =
        "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" ++
        "\x00\x00\x00\x04\x00\x00\x00\x00\x00" ++ // SETTINGS
        "\x00\x00\x0e\x01\x04\x00\x00\x00\x01\x83\x87\x84\x01\x09localhost";
    _ = c.SSL_write(ssl, h2_stream1.ptr, @intCast(h2_stream1.len));
    const init_cn = c.BIO_read(net_bio, &wire, wire.len);
    if (init_cn > 0) _ = try pump.feedRaw(cid, wire[0..@intCast(init_cn)], 20);
    _ = pump.drainRaw(cid, &wire);

    // Simulate a peer that stops reading so server tx_buf stays above half capacity (blocking h2SendCb).
    const ping_frame = "\x00\x00\x08\x06\x00\x00\x00\x00\x00PING1234";
    for (0..500) |_| {
        _ = c.SSL_write(ssl, ping_frame.ptr, @intCast(ping_frame.len));
        const cn = c.BIO_read(net_bio, &wire, wire.len);
        if (cn > 0) _ = try pump.feedRaw(cid, wire[0..@intCast(cn)], 220);
    }

    // At t=270 (20 + 250), tick submits RST_STREAM(CANCEL), but backed-up tx_buf prevents flushing it.
    try std.testing.expectEqual(@as(u32, 0), pump.tick(270));
    try std.testing.expectEqual(@as(u32, 1), pump.activeCount());

    // Peer keeps sending stream-0 WINDOW_UPDATE frames to refresh last_activity_ns without reading.
    const wu_frame = "\x00\x00\x04\x08\x00\x00\x00\x00\x00\x00\x00\x00\x01";
    for ([_]i64{ 320, 370, 420, 470 }) |t| {
        _ = c.SSL_write(ssl, wu_frame.ptr, @intCast(wu_frame.len));
        const cn = c.BIO_read(net_bio, &wire, wire.len);
        if (cn > 0) _ = try pump.feedRaw(cid, wire[0..@intCast(cn)], t);
        try std.testing.expectEqual(@as(u32, 0), pump.tick(t));
    }

    // Once the unsent RST_STREAM exceeds request_timeout_ns (270 + 250 = 520), connection is evicted.
    try std.testing.expectEqual(@as(u32, 1), pump.tick(520));
    try std.testing.expectEqual(@as(u32, 0), pump.activeCount());
    const close_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(close_ev == .closed);
    try std.testing.expectEqual(cid, close_ev.closed.conn_id);
    try std.testing.expectEqual(stream_pump.CloseReason.request_timeout, close_ev.closed.reason);
}

test "TlsPump evicts reused HTTP/2 connection trickling partial TLS ciphertext past request_timeout_ns" {
    if (!build_options.enable_tls or !build_options.enable_h2) return;
    const io = std.testing.io;

    var pump = try TlsPump(2, 16).init(io, .{
        .idle_timeout_ns = 100,
        .request_timeout_ns = 250,
        .enable_h2 = true,
    });
    defer pump.deinit();

    const cli_ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.SslCtxFailed;
    defer c.SSL_CTX_free(cli_ctx);
    const ssl = c.SSL_new(cli_ctx) orelse return error.SslInitFailed;
    defer c.SSL_free(ssl);
    const h2_alpn = "\x02h2";
    try std.testing.expectEqual(@as(c_int, 0), c.SSL_set_alpn_protos(ssl, h2_alpn.ptr, h2_alpn.len));

    var int_bio: ?*c.BIO = null;
    var net_bio: ?*c.BIO = null;
    try std.testing.expectEqual(@as(c_int, 1), c.BIO_new_bio_pair(&int_bio, 16384, &net_bio, 16384));
    defer _ = c.BIO_free(net_bio);
    c.SSL_set_bio(ssl, int_bio, int_bio);
    c.SSL_set_connect_state(ssl);

    const cid = try pump.openConn(0);
    _ = pump.pollEvent(); // .connected

    var wire: [16384]u8 = undefined;
    var done = false;
    for (0..32) |_| {
        if (!done and c.SSL_do_handshake(ssl) == 1) done = true;
        const cn = c.BIO_read(net_bio, &wire, wire.len);
        if (cn > 0) _ = try pump.feedRaw(cid, wire[0..@intCast(cn)], 10);
        const sn = pump.drainRaw(cid, &wire);
        if (sn > 0) _ = c.BIO_write(net_bio, &wire, @intCast(sn));
        if (done and sn == 0) break;
    }
    try std.testing.expect(done);

    // Complete one normal GET / request on stream 1 so stream 1 closes and the H2 connection becomes idle/reused.
    const h2_get1 =
        "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" ++
        "\x00\x00\x00\x04\x00\x00\x00\x00\x00" ++ // SETTINGS
        "\x00\x00\x0e\x01\x05\x00\x00\x00\x01\x82\x87\x84\x01\x09localhost"; // HEADERS GET / (END_STREAM | END_HEADERS)
    _ = c.SSL_write(ssl, h2_get1.ptr, @intCast(h2_get1.len));
    const init_cn = c.BIO_read(net_bio, &wire, wire.len);
    if (init_cn > 0) _ = try pump.feedRaw(cid, wire[0..@intCast(init_cn)], 20);
    const req_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(req_ev == .http_request);
    const resp = http_server.Response{ .status = 200, .body = .{ .slice = "ok" } };
    try pump.respondStream(cid, req_ev.http_request.stream_id, &resp);
    while (pump.drainRaw(cid, &wire) > 0) {}
    try std.testing.expectEqual(@as(u32, 1), pump.activeCount());

    // Now trickle 1-byte fragments of a valid TLS 1.3 application-data record header (len = 32)
    // every 50ns (< idle_timeout_ns = 100). readPlain returns .want_io, yet the reused H2 connection
    // must still be evicted at 100 + 250 = 350 with .request_timeout.
    const partial_tls_hdr = [_]u8{ 0x17, 0x03, 0x03, 0x00, 0x20 };
    for ([_]i64{ 100, 150, 200, 250, 300 }, 0..) |t, i| {
        _ = try pump.feedRaw(cid, partial_tls_hdr[i .. i + 1], t);
        try std.testing.expectEqual(@as(u32, 0), pump.tick(t));
        try std.testing.expectEqual(@as(u32, 1), pump.activeCount());
    }
    try std.testing.expectEqual(@as(u32, 1), pump.tick(350));
    try std.testing.expectEqual(@as(u32, 0), pump.activeCount());
    const close_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(close_ev == .closed);
    try std.testing.expectEqual(cid, close_ev.closed.conn_id);
    try std.testing.expectEqual(stream_pump.CloseReason.request_timeout, close_ev.closed.reason);
}
