//! End-to-end deterministic simulation demo:
//! LocalCa mTLS issuance -> SimNet packet delivery -> comptime Server dispatch -> OTel span capture.

const std = @import("std");
const core_io = @import("core_io");
const tls = @import("tls");
const pki = @import("pki");
const http_wire = @import("http_wire");
const http_server = @import("http_server");

fn jobsHandler(_: *const http_server.RequestContext) http_server.Response {
    return .{ .status = 200, .body = .{ .slice = "{\"queued\":true}" } };
}

const AppServer = http_server.Server(.{
    .limits = .{ .connections_max = 1024, .pool_shed_watermark_pct = 90 },
    .routes = &.{
        .{
            .method = .POST,
            .path = "/api/internal/jobs",
            .handler = jobsHandler,
            .require_client_cert_prefix = "spiffe://myapp/",
        },
    },
});

pub fn main() !void {
    // 1. Issue a short-lived mTLS client identity from a local parent CA.
    const ca_seed: [pki.Ed25519.KeyPair.seed_length]u8 = @splat(0x42);
    var ca = try pki.LocalCa.initDeterministic(ca_seed);
    const client_id = try ca.issueClientIdentity("worker-1", "spiffe://myapp/worker-1", 1000, 3600);
    var revocations = tls.RevocationList{};
    try ca.verifyClientIdentity(&client_id, 1005, &revocations);

    // 2. Deliver an HTTP request over deterministic SimNet with zero real sockets.
    var sim = core_io.SimNet(32).init(1337, .{ .drop_pct = 0, .min_delay_ns = 2_000_000, .max_jitter_ns = 0 });
    const client_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 10 }, .port = 51000 };
    const server_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 1 }, .port = 443 };

    const raw_req =
        "POST /api/internal/jobs HTTP/1.1\r\n" ++
        "Host: mesh.internal\r\n" ++
        "traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n\r\n";
    try sim.send(client_addr, server_addr, raw_req);
    sim.advanceClock(2_000_000);

    var wire_buf: [core_io.datagram_bytes_max]u8 = undefined;
    const pkt = sim.recvFor(server_addr, &wire_buf) orelse return error.PacketNotDelivered;

    // 3. Dispatch through the comptime-compiled server and inspect emitted OTel span.
    var srv = AppServer{};
    const res = srv.dispatchRaw(wire_buf[0..pkt.len], &client_id.peer, sim.now_ns);
    const span = srv.spans.pop() orelse return error.MissingSpan;

    std.debug.print(
        "SimNet demo OK: status={d} body={s} span_status={d} packets_delivered={d}\n",
        .{ res.status, res.body.slice, span.status_code, sim.packets_delivered },
    );
}
