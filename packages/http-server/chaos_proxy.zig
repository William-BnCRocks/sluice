//! chaos_proxy: 10,000-seed deterministic chaos proxy harness in `SimNet`
//! verifying `EdgeNode` + `StreamPump` + `ClientPump` under random TCP
//! fragmentation, upstream resets, timeouts, circuit-breaker trip/recovery,
//! mid-flight client aborts, smuggling attempts, and full TLS 1.3 termination +
//! origination.

const std = @import("std");
const build_options = @import("build_options");
const core_io = @import("core_io");
const http_server = @import("root.zig");
const proxy = @import("proxy.zig");
const stream_pump = @import("stream_pump.zig");
const client_pump = @import("client_pump.zig");
const edge_node = @import("edge_node.zig");
const tls_pump = @import("tls_pump.zig");

const ChaosEdge = edge_node.HttpEdgeNode(4, 16);
const ChaosUpstream = stream_pump.HttpPump(4, 16);

fn nextUpstreamOpen(edge: *ChaosEdge) ?edge_node.ConnId {
    while (edge.pollEvent()) |ev| {
        if (ev == .upstream_open) return ev.upstream_open.backend_conn_id;
    }
    return null;
}

fn runChaosSeed(io: std.Io, seed: u64, edge: *ChaosEdge, upstream: *ChaosUpstream) !u64 {
    var prng = std.Random.DefaultPrng.init(seed);
    const rand = prng.random();

    var pcfg = proxy.ProxyConfig{};
    try pcfg.addRoute("edge.test", "/api", "10.0.0.2", 8080, true);

    try edge.initInPlace(io, .{
        .frontend = .{ .idle_timeout_ns = 1_000_000_000, .max_body_bytes = 8192 },
        .backend = .{ .idle_timeout_ns = 500_000_000, .max_body_bytes = 8192 },
        .proxy_cfg = pcfg,
        .breaker = .{ .failure_threshold = 2, .cooldown_ns = 1_000_000_000 },
        .client_ip = "203.0.113.42",
    });
    defer edge.deinit();

    try upstream.initInPlace(io, .{ .idle_timeout_ns = 1_000_000_000, .max_body_bytes = 8192 });
    defer upstream.deinit();

    var now_ns: i64 = 1_000_000;
    var wire_buf: [4096]u8 = undefined;
    var resp_acc: [4096]u8 = undefined;

    // --- Phase 1: Healthy fragmented proxy round-trip through SimNet ---
    var sim = core_io.SimNet(16).init(seed, .{
        .drop_pct = 0,
        .min_delay_ns = 1_000,
        .max_jitter_ns = 5_000,
    });
    const cli_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 1 }, .port = 40_000 };
    const edge_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 2 }, .port = 80 };

    const fe_id = try edge.openClient(now_ns);
    var req_buf: [256]u8 = undefined;
    const req = try std.fmt.bufPrint(
        &req_buf,
        "GET /api/item/{d} HTTP/1.1\r\nHost: edge.test\r\nProxy-Authorization: secret\r\nX-Trace-Seed: {d}\r\n\r\n",
        .{ seed, seed },
    );

    // Fragment inbound request into random 1..19 byte chunks via SimNet.
    var off: usize = 0;
    while (off < req.len) {
        const step = @min(req.len - off, 1 + rand.uintLessThan(usize, 19));
        try sim.send(cli_addr, edge_addr, req[off .. off + step]);
        sim.advanceClock(10_000);
        now_ns += 10_000;
        while (sim.recvFor(edge_addr, &wire_buf)) |pkt| {
            _ = try edge.feedClient(fe_id, wire_buf[0..pkt.len], now_ns);
        }
        off += step;
    }

    edge.tick(now_ns);
    const open_ev = edge.pollEvent() orelse return error.ExpectedUpstreamOpen;
    try std.testing.expect(open_ev == .upstream_open);
    const be_id = open_ev.upstream_open.backend_conn_id;

    // Drain rewritten request from EdgeNode backend and feed to real HttpPump upstream.
    const up_id = try upstream.openConn(now_ns);
    _ = upstream.pollEvent(); // .connected
    const up_req_n = edge.drainUpstream(be_id, &wire_buf);
    try std.testing.expect(up_req_n > 0);

    // Fragment outbound request to upstream too.
    var uoff: usize = 0;
    while (uoff < up_req_n) {
        const step = @min(up_req_n - uoff, 1 + rand.uintLessThan(usize, 23));
        _ = try upstream.feedRaw(up_id, wire_buf[uoff .. uoff + step], now_ns);
        uoff += step;
    }

    const up_ev = upstream.pollEvent() orelse return error.ExpectedUpstreamReq;
    const up_raw = upstream.requestBytes(up_ev.http_request) orelse return error.MissingUpstreamReqBytes;
    // Verify hop-by-hop stripping, prefix stripping, and X-Forwarded-* injection.
    try std.testing.expect(std.mem.indexOf(u8, up_raw, "GET /item/") != null);
    try std.testing.expect(std.mem.indexOf(u8, up_raw, "X-Forwarded-For: 203.0.113.42\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, up_raw, "Via: 1.1 sluice\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, up_raw, "Proxy-Authorization") == null);

    // Upstream responds (alternating Content-Length and chunked encoding across seeds).
    var up_resp_buf: [256]u8 = undefined;
    const up_wire = if (seed % 2 == 0)
        try std.fmt.bufPrint(&up_resp_buf, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok", .{})
    else
        try std.fmt.bufPrint(&up_resp_buf, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", .{});

    var roff: usize = 0;
    while (roff < up_wire.len) {
        const step = @min(up_wire.len - roff, 1 + rand.uintLessThan(usize, 17));
        _ = try edge.feedUpstream(be_id, up_wire[roff .. roff + step], now_ns);
        roff += step;
    }
    upstream.closeConn(up_id);

    edge.tick(now_ns);
    while (edge.pollEvent()) |_| {}

    const fe_resp_n = edge.drainClient(fe_id, &resp_acc);
    try std.testing.expect(std.mem.startsWith(u8, resp_acc[0..fe_resp_n], "HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(std.mem.endsWith(u8, resp_acc[0..fe_resp_n], "\r\n\r\nok"));
    edge.closeClient(fe_id);
    edge.tick(now_ns);
    while (edge.pollEvent()) |_| {}

    // --- Phase 2: Deterministic Chaos Fault Injection (5 rotating fault modes) ---
    const fault_mode = rand.uintLessThan(u8, 5);
    switch (fault_mode) {
        0 => {
            // Upstream RST mid-headers -> 502 Bad Gateway.
            const c = try edge.openClient(now_ns);
            _ = try edge.feedClient(c, "GET /api/rst HTTP/1.1\r\nHost: edge.test\r\n\r\n", now_ns);
            edge.tick(now_ns);
            const bid = nextUpstreamOpen(edge) orelse return error.ExpectedOpen;
            _ = try edge.feedUpstream(bid, "HTTP/1.1 200 O", now_ns);
            edge.notifyUpstreamEof(bid, now_ns);
            edge.tick(now_ns);
            while (edge.pollEvent()) |_| {}
            const n = edge.drainClient(c, &resp_acc);
            try std.testing.expect(std.mem.startsWith(u8, resp_acc[0..n], "HTTP/1.1 502 "));
            edge.closeClient(c);
        },
        1 => {
            // Upstream stall -> 504 Gateway Timeout.
            const c = try edge.openClient(now_ns);
            _ = try edge.feedClient(c, "GET /api/slow HTTP/1.1\r\nHost: edge.test\r\n\r\n", now_ns);
            edge.tick(now_ns);
            _ = edge.pollEvent(); // upstream_open
            now_ns += 600_000_000; // > backend 500ms timeout, < frontend 1000ms timeout
            edge.tick(now_ns);
            while (edge.pollEvent()) |_| {}
            const n = edge.drainClient(c, &resp_acc);
            try std.testing.expect(std.mem.startsWith(u8, resp_acc[0..n], "HTTP/1.1 504 "));
            edge.closeClient(c);
        },
        2 => {
            // Mid-flight client disconnect -> backend slot immediately cancelled (zero leaks).
            const c = try edge.openClient(now_ns);
            _ = try edge.feedClient(c, "GET /api/abort HTTP/1.1\r\nHost: edge.test\r\n\r\n", now_ns);
            edge.tick(now_ns);
            _ = edge.pollEvent(); // upstream_open
            try std.testing.expectEqual(@as(u32, 1), edge.activeBindings());
            edge.closeClient(c);
            try std.testing.expectEqual(@as(u32, 0), edge.activeBindings());
            try std.testing.expectEqual(@as(u32, 0), edge.backend.activeCount());
        },
        3 => {
            // Circuit breaker trip (2 failures) -> 503 reject -> cooldown -> half-open recovery.
            for (0..2) |_| {
                const c = try edge.openClient(now_ns);
                _ = try edge.feedClient(c, "GET /api/fail HTTP/1.1\r\nHost: edge.test\r\n\r\n", now_ns);
                edge.tick(now_ns);
                const bid = nextUpstreamOpen(edge) orelse return error.ExpectedOpen;
                edge.notifyUpstreamEof(bid, now_ns);
                edge.tick(now_ns);
                while (edge.pollEvent()) |_| {}
                edge.closeClient(c);
            }
            // 3rd request must be rejected immediately with 503 (circuit open).
            const c_rej = try edge.openClient(now_ns);
            _ = try edge.feedClient(c_rej, "GET /api/blocked HTTP/1.1\r\nHost: edge.test\r\n\r\n", now_ns);
            edge.tick(now_ns);
            const n_rej = edge.drainClient(c_rej, &resp_acc);
            try std.testing.expect(std.mem.startsWith(u8, resp_acc[0..n_rej], "HTTP/1.1 503 "));
            try std.testing.expectEqual(@as(u32, 0), edge.backend.activeCount());
            edge.closeClient(c_rej);

            // Advance past 1s cooldown -> half-open probe succeeds -> breaker closes.
            now_ns += 1_500_000_000;
            const c_rec = try edge.openClient(now_ns);
            _ = try edge.feedClient(c_rec, "GET /api/recover HTTP/1.1\r\nHost: edge.test\r\n\r\n", now_ns);
            edge.tick(now_ns);
            const bid_rec = nextUpstreamOpen(edge) orelse return error.ExpectedOpen;
            _ = try edge.feedUpstream(bid_rec, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nup", now_ns);
            edge.tick(now_ns);
            while (edge.pollEvent()) |_| {}
            const n_rec = edge.drainClient(c_rec, &resp_acc);
            try std.testing.expect(std.mem.startsWith(u8, resp_acc[0..n_rec], "HTTP/1.1 200 "));
            edge.closeClient(c_rec);
        },
        4 => {
            // Unknown route (404) + smuggled CL+TE (400): zero upstream slots opened.
            const c404 = try edge.openClient(now_ns);
            _ = try edge.feedClient(c404, "GET /nope HTTP/1.1\r\nHost: edge.test\r\n\r\n", now_ns);
            edge.tick(now_ns);
            const n404 = edge.drainClient(c404, &resp_acc);
            try std.testing.expect(std.mem.startsWith(u8, resp_acc[0..n404], "HTTP/1.1 404 "));
            edge.closeClient(c404);

            const c400 = try edge.openClient(now_ns);
            _ = try edge.feedClient(c400, "POST /api/smug HTTP/1.1\r\nHost: edge.test\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", now_ns);
            edge.tick(now_ns);
            const n400 = edge.drainClient(c400, &resp_acc);
            try std.testing.expect(std.mem.startsWith(u8, resp_acc[0..n400], "HTTP/1.1 400 "));
            edge.closeClient(c400);
        },
        else => unreachable,
    }

    edge.tick(now_ns);
    while (edge.pollEvent()) |_| {}

    // Strict post-seed zero-leak & conservation invariants.
    edge.assertInvariants();
    try std.testing.expectEqual(@as(u32, 0), edge.activeBindings());
    try std.testing.expectEqual(@as(u32, 0), edge.frontend.activeCount());
    try std.testing.expectEqual(@as(u32, 0), edge.backend.activeCount());
    try std.testing.expectEqual(@as(u32, 0), upstream.activeCount());

    var h = std.hash.Wyhash.init(seed);
    h.update(std.mem.asBytes(&edge.stats));
    return h.final();
}

test "M57 10,000-seed deterministic chaos proxy harness in SimNet" {
    var edge: ChaosEdge = undefined;
    var upstream: ChaosUpstream = undefined;

    var total_requests: u64 = 0;
    var seed0_digest: u64 = 0;
    var seed4242_digest: u64 = 0;

    for (0..10_000) |s| {
        const digest = try runChaosSeed(std.testing.io, s, &edge, &upstream);
        total_requests += edge.stats.requests_received;
        if (s == 0) seed0_digest = digest;
        if (s == 4242) seed4242_digest = digest;
    }

    // Verify bit-for-bit replay determinism on sampled seeds.
    try std.testing.expectEqual(seed0_digest, try runChaosSeed(std.testing.io, 0, &edge, &upstream));
    try std.testing.expectEqual(seed4242_digest, try runChaosSeed(std.testing.io, 4242, &edge, &upstream));
    try std.testing.expect(total_requests >= 20_000);
}

test "M57 end-to-end TLS 1.3 EdgeNode termination and origination in memory" {
    if (comptime !build_options.enable_tls) return;

    var pcfg = proxy.ProxyConfig{};
    try pcfg.addRoute("tls-edge.test", "/svc", "127.0.0.1", 8443, true);

    var edge: edge_node.TlsEdgeNode(2, 8) = undefined;
    try edge.initInPlace(std.testing.io, .{
        .frontend = .{ .enable_h2 = false, .idle_timeout_ns = 5_000_000_000 },
        .backend = .{ .verify_peer = false, .server_name = "localhost", .idle_timeout_ns = 5_000_000_000 },
        .proxy_cfg = pcfg,
        .client_ip = "198.51.100.7",
    });
    defer edge.deinit();

    var upstream: tls_pump.TlsPump(2, 8) = undefined;
    try upstream.initInPlace(std.testing.io, .{ .enable_h2 = false, .idle_timeout_ns = 5_000_000_000 });
    defer upstream.deinit();

    var client_ep: client_pump.TlsClientPump(2, 8) = undefined;
    try client_ep.initInPlace(std.testing.io, .{ .verify_peer = false, .server_name = "localhost", .idle_timeout_ns = 5_000_000_000 });
    defer client_ep.deinit();

    const now_ns: i64 = 1000;
    const cli_id = try client_ep.openConn(now_ns);
    const fe_id = try edge.openClient(now_ns);
    try client_ep.sendRequest(cli_id, "GET /svc/hello HTTP/1.1\r\nHost: tls-edge.test\r\n\r\n", now_ns);

    var tmp: [8192]u8 = undefined;
    var be_id: ?edge_node.ConnId = null;
    var up_id: ?stream_pump.ConnId = null;
    var got_response = false;

    var round: u32 = 0;
    while (round < 64 and !got_response) : (round += 1) {
        // Shuttle Client <-> EdgeNode frontend TLS 1.3 bytes.
        const c2e = client_ep.drainRaw(cli_id, &tmp);
        if (c2e > 0) _ = try edge.feedClient(fe_id, tmp[0..c2e], now_ns);
        const e2c = edge.drainClient(fe_id, &tmp);
        if (e2c > 0) _ = try client_ep.feedRaw(cli_id, tmp[0..e2c], now_ns);

        edge.tick(now_ns);
        while (edge.pollEvent()) |ev| {
            if (ev == .upstream_open and be_id == null) {
                be_id = ev.upstream_open.backend_conn_id;
                up_id = try upstream.openConn(now_ns);
            }
        }

        // Shuttle EdgeNode backend <-> Upstream TLS 1.3 bytes.
        if (be_id) |bid| {
            const uid = up_id.?;
            const e2u = edge.drainUpstream(bid, &tmp);
            if (e2u > 0) _ = try upstream.feedRaw(uid, tmp[0..e2u], now_ns);
            const u2e = upstream.drainRaw(uid, &tmp);
            if (u2e > 0) _ = try edge.feedUpstream(bid, tmp[0..u2e], now_ns);

            while (upstream.pollEvent()) |uev| {
                if (uev == .http_request) {
                    const up_raw = upstream.requestBytes(uev.http_request).?;
                    try std.testing.expect(std.mem.indexOf(u8, up_raw, "GET /hello HTTP/1.1") != null);
                    try std.testing.expect(std.mem.indexOf(u8, up_raw, "X-Forwarded-For: 198.51.100.7\r\n") != null);
                    var resp = http_server.Response{
                        .status = 200,
                        .content_type = "text/plain",
                        .body = .{ .slice = "tls-edge-ok" },
                    };
                    try upstream.respond(uid, &resp);
                }
            }
        }

        while (client_ep.pollEvent()) |cev| {
            if (cev == .http_response) {
                try std.testing.expectEqual(@as(u16, 200), cev.http_response.status);
                try std.testing.expectEqualStrings("tls-edge-ok", client_ep.responseBodyBytes(cev.http_response).?);
                got_response = true;
            }
        }
    }

    try std.testing.expect(got_response);
    client_ep.closeConn(cli_id);
    edge.closeClient(fe_id);
    if (up_id) |uid| upstream.closeConn(uid);
    edge.tick(now_ns);
    try std.testing.expectEqual(@as(u32, 0), edge.activeBindings());
}
