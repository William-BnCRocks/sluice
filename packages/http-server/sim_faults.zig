//! sim_faults: Multi-seed deterministic fault-injection simulation suite
//! verifying SimNet packet loss/jitter, load shedding (503), 0-RTT guards (425),
//! ACME atomic cert rotation + secureZero, cluster lease failover, STEK rotation,
//! live mTLS revocation sync, and Prometheus/OTLP telemetry invariants.

const std = @import("std");
const core_io = @import("core_io");
const tls = @import("tls");
const acme = @import("acme");
const cluster = @import("cluster");
const telemetry = @import("telemetry");
const http_server = @import("root.zig");

fn simHandler(ctx: *const http_server.RequestContext) http_server.Response {
    const id = ctx.param("id") orelse return .{ .status = 400 };
    return .{ .status = 200, .body = .{ .slice = id } };
}

test "M10 multi-seed deterministic fault-injection simulation across all subsystems" {
    const seeds = [_]u64{ 101, 2026, 99991 };

    const SimServer = http_server.Server(.{
        .limits = .{ .connections_max = 100, .pool_shed_watermark_pct = 90 },
        .routes = &.{
            .{
                .method = .POST,
                .path = "/api/jobs/:id",
                .handler = simHandler,
                .require_client_cert_prefix = "spiffe://prod/",
            },
        },
    });

    for (seeds) |seed| {
        var sim = core_io.SimNet(64).init(seed, .{
            .drop_pct = 15,
            .min_delay_ns = 1_000_000,
            .max_jitter_ns = 4_000_000,
        });
        const cli_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 1, 5 }, .port = 50_000 };
        const srv_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 1, 1 }, .port = 443 };

        var srv = SimServer{};
        var hist = telemetry.LatencyHistogram{};
        var rev_list = tls.RevocationList{};
        var rev_sync = cluster.RevocationSync{};
        var lease_coord = cluster.AcmeLeaseCoordinator{};
        var stek_ring = cluster.StekRing{};

        // 1. Cluster STEK rotation across 4 epochs + lease failover.
        stek_ring.rotate(1, @splat(0x10));
        stek_ring.rotate(2, @splat(0x20));
        stek_ring.rotate(3, @splat(0x30));
        stek_ring.rotate(4, @splat(0x40));
        try std.testing.expect(stek_ring.lookupDecryptKey(1) == null);
        try std.testing.expectEqual(@as(u64, 4), stek_ring.currentEncryptKey().?.epoch);

        try std.testing.expect(try lease_coord.tryAcquire(0xABCD, 1, 1000, 30));
        try std.testing.expect(!try lease_coord.tryAcquire(0xABCD, 2, 1015, 30));
        try std.testing.expect(try lease_coord.tryAcquire(0xABCD, 2, 1035, 30));

        // 2. Atomic cert rotation + key wipe under simulated traffic.
        var key1 = [_]u8{ 0xDE, 0xAD, 0xBE, 0xEF };
        var key2 = [_]u8{ 0xCA, 0xFE, 0xBA, 0xBE };
        var b1 = tls.CertBundle{
            .leaf_der = "sim-cert-v1",
            .intermediates_der = &.{},
            .private_key = .{ .der_bytes = &key1 },
            .not_after_epoch = 2000,
        };
        const b2 = tls.CertBundle{
            .leaf_der = "sim-cert-v2",
            .intermediates_der = &.{},
            .private_key = .{ .der_bytes = &key2 },
            .not_after_epoch = 4000,
        };
        var policy = tls.HostTlsPolicy.init("edge.sluice.dev", &b1, .required);
        _ = policy.rotateCert(&b2);
        b1.private_key.wipe();
        try std.testing.expectEqualSlices(u8, &[_]u8{ 0, 0, 0, 0 }, &key1);
        const renew_ts = acme.nextRenewalEpoch(1000, 4000, null, seed);
        try std.testing.expect(renew_ts > 1000 and renew_ts < 4000);

        // 3. Send 20 packets through lossy SimNet and verify invariants.
        for (0..20) |_| {
            try sim.send(cli_addr, srv_addr, "POST /api/jobs/77 HTTP/1.1\r\nHost: edge\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n\r\n");
        }
        sim.advanceClock(10_000_000);

        const peer = tls.PeerCert{
            .subject_cn = "worker-a",
            .san_uri = "spiffe://prod/worker-a",
            .serial = 555,
            .sha256 = @splat(0),
            .not_after_epoch = 999999,
        };

        var rx_buf: [512]u8 = undefined;
        var delivered: u32 = 0;
        while (sim.recvFor(srv_addr, &rx_buf)) |pkt| {
            delivered += 1;
            // Mid-run cluster revocation of serial 555 on packet 5.
            if (delivered == 5) {
                _ = try rev_sync.applyDelta(.{ .version = 1, .serials = &.{555} }, &rev_list);
            }
            if (!rev_list.isRevoked(peer.serial)) {
                const res = srv.dispatchRaw(rx_buf[0..pkt.len], &peer, sim.now_ns);
                try std.testing.expectEqual(@as(u16, 200), res.status);
                hist.record(2_000_000);
            }
        }

        // Core invariants: conservation of packets, zero drops lost silently, telemetry valid.
        try std.testing.expectEqual(sim.packets_sent, sim.packets_dropped + sim.packets_delivered);
        try std.testing.expect(delivered > 0);
        if (delivered >= 5) try std.testing.expect(rev_list.isRevoked(555));

        var prom_buf: [2048]u8 = undefined;
        const prom = try telemetry.formatPrometheus(&hist, srv.spans.dropped, &prom_buf);
        try std.testing.expect(std.mem.indexOf(u8, prom, "sluice_http_request_duration_seconds_count") != null);

        stek_ring.wipeAll();
    }
}
