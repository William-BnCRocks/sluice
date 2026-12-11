//! Bounded HTTP listener example for synchronous handlers that block on
//! external I/O (databases, object storage, identity lookups).
//!
//! Demonstrates Sluice's reactor-owned Ticketed Slab (`sluice.BlockingBridge`):
//! - `/livez` and `/readyz` run inline on the reactor thread with zero worker wait.
//! - Blocking routes (`/v1/query`, `/v1/metadata`) collect fixed-length and chunked
//!   request bodies incrementally up to 128 KiB before handing a ticket to a
//!   bounded worker pool.
//! - Responses up to 256 KiB (including >144 KiB metadata payloads) stay pinned
//!   in their slab slot until `StreamPump` flushes the final byte or closes.
//! - Queued jobs expire on the reactor (`504`) without waiting for busy workers,
//!   and saturation sheds excess load immediately (`503`).

const std = @import("std");
const sluice = @import("sluice");

const Bridge = sluice.BlockingBridge(.{
    .max_conns = 32,
    .max_events = 64,
    .max_slots = 16,
    .max_workers = 4,
    .max_req_body_bytes = 128 * 1024,
    .max_resp_bytes = 256 * 1024,
});

fn classifyRoute(_: ?*anyopaque, parsed: *const sluice.http_wire.ParsedRequest) sluice.blocking_bridge.RouteClass {
    if (std.mem.eql(u8, parsed.path, "/livez") or std.mem.eql(u8, parsed.path, "/readyz")) {
        return .inline_fast;
    }
    return .offload;
}

fn handleInline(
    _: ?*anyopaque,
    parsed: *const sluice.http_wire.ParsedRequest,
    is_draining: bool,
    out_buf: []u8,
) []const u8 {
    if (std.mem.eql(u8, parsed.path, "/readyz") and is_draining) {
        const n = sluice.blocking_bridge.formatWireResponse(out_buf, 503, "text/plain", "draining");
        return out_buf[0..n];
    }
    const body = if (std.mem.eql(u8, parsed.path, "/livez")) "ok" else "ready";
    const n = sluice.blocking_bridge.formatWireResponse(out_buf, 200, "text/plain", body);
    return out_buf[0..n];
}

fn handleBlockingWork(
    _: ?*anyopaque,
    req: *const sluice.blocking_bridge.RequestView,
    out_wire_buf: []u8,
) usize {
    if (std.mem.eql(u8, req.parsed.path, "/v1/metadata")) {
        // Large (>144 KiB) metadata payload pinned in the slab slot through final write.
        const payload_len: usize = 160 * 1024;
        var hdr_buf: [256]u8 = undefined;
        const hdr = std.fmt.bufPrint(
            &hdr_buf,
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
            .{payload_len},
        ) catch return 0;
        if (hdr.len + payload_len > out_wire_buf.len) return 0;
        @memcpy(out_wire_buf[0..hdr.len], hdr);
        @memset(out_wire_buf[hdr.len .. hdr.len + payload_len], 'M');
        return hdr.len + payload_len;
    }

    var body_buf: [256]u8 = undefined;
    const body = std.fmt.bufPrint(
        &body_buf,
        "decoded_body_bytes={d}\n",
        .{req.body.len},
    ) catch return 0;
    return sluice.blocking_bridge.formatWireResponse(out_wire_buf, 200, "text/plain", body);
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var listener = try sluice.core_io.os_driver.TcpListener.bind(
        io,
        .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 8080 },
        64,
    );
    defer listener.close(io);

    const bridge = try std.heap.page_allocator.create(Bridge);
    defer std.heap.page_allocator.destroy(bridge);
    bridge.initInPlace(.{
        .worker_count = 4,
        .queue_timeout_ns = 5 * std.time.ns_per_s,
        .drain_grace_ms = 5_000,
    }, classifyRoute, handleInline, handleBlockingWork, null);

    std.debug.print("blocking-handler listening on http://127.0.0.1:{d} (workers=4, slots=16)\n", .{
        listener.boundIp().getPort(),
    });
    try bridge.serveListener(io, &listener);
}
