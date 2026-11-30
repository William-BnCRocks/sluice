//! bench: Zero-allocation ReleaseFast hot-path microbenchmark suite for sluice.
//! Measures throughput (ops/sec) for:
//! 1. HTTP/1.1 parsing + comptime router dispatch + mTLS identity + W3C traceparent + OTel span ring
//! 2. Static path traversal sanitization + fixed-capacity token-bucket rate limiter
//! 3. QUIC-LB short-header CID worker routing (with per-iteration opaque input)

const std = @import("std");
const core_io = @import("core_io");
const tls = @import("tls");
const http_middleware = @import("http_middleware");
const http_server = @import("http_server");

fn benchJobHandler(ctx: *const http_server.RequestContext) http_server.Response {
    const id = ctx.param("id") orelse return .{ .status = 400 };
    return .{ .status = 200, .body = .{ .slice = id } };
}

const BenchServer = http_server.Server(.{
    .routes = &.{
        .{
            .method = .POST,
            .path = "/api/jobs/:id",
            .handler = benchJobHandler,
            .require_client_cert_prefix = "spiffe://prod/",
        },
    },
});

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const iters: u64 = 200_000;

    // 1. HTTP/1.1 + comptime router + mTLS identity check + W3C traceparent.
    var srv = BenchServer{};
    const peer = tls.PeerCert{
        .subject_cn = "worker-1",
        .san_uri = "spiffe://prod/worker-1",
        .serial = 1,
        .sha256 = @splat(0),
        .not_after_epoch = 9999999999,
    };
    const raw_req =
        "POST /api/jobs/88421?fast=1 HTTP/1.1\r\n" ++
        "Host: edge.sluice.dev\r\n" ++
        "traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n\r\n";

    var t0 = std.Io.Clock.awake.now(io);
    var acc: u64 = 0;
    for (0..iters) |i| {
        const res = srv.dispatchRaw(raw_req, &peer, @intCast(i));
        acc +%= res.status;
    }
    var t1 = std.Io.Clock.awake.now(io);
    const http_ns: u64 = @intCast(@max(1, t0.durationTo(t1).nanoseconds));
    const http_ops: u64 = (iters * 1_000_000_000) / http_ns;

    // 2. Middleware: static path sanitizer + token-bucket rate limiter.
    var rl = http_middleware.TokenBucketTable(64).init(100_000, 100_000);
    var path_buf: [256]u8 = undefined;
    t0 = std.Io.Clock.awake.now(io);
    for (0..iters) |i| {
        const clean = http_middleware.sanitizeStaticPath("/static//js/./bundle.js?v=9", &path_buf) catch unreachable;
        const ok = rl.allow(i & 63, @intCast(i * 100));
        acc +%= clean.len + @intFromBool(ok);
    }
    t1 = std.Io.Clock.awake.now(io);
    const mw_ns: u64 = @intCast(@max(1, t0.durationTo(t1).nanoseconds));
    const mw_ops: u64 = (iters * 1_000_000_000) / mw_ns;

    // 3. QUIC-LB short-header CID worker routing (preventing loop hoisting).
    const router = core_io.udp_offload.QuicCidRouter.init(16, .{ 0x5A, 0xC3 });
    var quic_pkts: [16][32]u8 = undefined;
    for (0..16) |w| {
        quic_pkts[w] = @splat(0);
        quic_pkts[w][0] = 0x43;
        var cid: [8]u8 = undefined;
        router.encodeCid(@intCast(w), .{ @intCast(w), 2, 3, 4, 5 }, &cid);
        @memcpy(quic_pkts[w][1..9], &cid);
    }

    t0 = std.Io.Clock.awake.now(io);
    for (0..iters) |i| {
        var pkt_ptr: *const [32]u8 = &quic_pkts[i & 15];
        std.mem.doNotOptimizeAway(&pkt_ptr);
        acc +%= router.routeShortHeaderPacket(pkt_ptr) orelse 0;
    }
    t1 = std.Io.Clock.awake.now(io);
    const cid_ns: u64 = @intCast(@max(1, t0.durationTo(t1).nanoseconds));
    const cid_ops: u64 = (iters * 1_000_000_000) / cid_ns;

    std.debug.print(
        "sluice bench ({d} iters, acc={d}):\n" ++
            "  http1+comptime_router+mTLS+OTel : {d} ops/sec\n" ++
            "  middleware_path+token_bucket    : {d} ops/sec\n" ++
            "  quic_cid_short_header_routing   : {d} ops/sec\n",
        .{ iters, acc, http_ops, mw_ops, cid_ops },
    );
}
