const std = @import("std");
const core_io = @import("core_io");
const root = @import("root.zig");

test "requestHttp1Loopback rejects port 0 and completes bounded loopback exchange with credential wiping" {
    const io = std.testing.io;
    var wire: [1024]u8 = undefined;
    var resp: [1024]u8 = undefined;
    var reach: root.AbortReach = .after_request_write;
    try std.testing.expectError(error.InvalidPort, root.requestHttp1Loopback(io, 0, .{
        .host = "localhost",
        .path = "/healthz",
        .abort_reach = &reach,
    }, &wire, &resp));
    try std.testing.expectEqual(root.AbortReach.before_request_write, reach);

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 1);
    defer listener.close(io);

    const ServerCtx = struct {
        io: std.Io,
        listener: *core_io.os_driver.TcpListener,
        fn run(ctx: *@This()) void {
            var peer = ctx.listener.accept(ctx.io) catch return;
            defer peer.close(ctx.io);
            var req_buf: [1024]u8 = undefined;
            var total: usize = 0;
            while (total < req_buf.len) {
                const n = peer.read(ctx.io, req_buf[total..]) catch break;
                if (n == 0) break;
                total += n;
                if (std.mem.indexOf(u8, req_buf[0..total], "\r\n\r\n") != null) break;
            }
            const reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Loopback: yes\r\nConnection: close\r\n\r\nok";
            peer.writeAll(ctx.io, reply) catch {};
        }
    };
    var srv_ctx: ServerCtx = .{ .io = io, .listener = &listener };
    const thread = try std.Thread.spawn(.{}, ServerCtx.run, .{&srv_ctx});
    defer thread.join();

    const secret = "loopback-secret-token";
    const result = try root.requestHttp1Loopback(io, listener.bound_addr.port, .{
        .method = .GET,
        .host = "localhost",
        .path = "/ping",
        .headers = &.{.{ .name = "Authorization", .value = "Bearer " ++ secret }},
        .read_timeout_ms = 2_000,
        .write_timeout_ms = 2_000,
        .total_timeout_ms = 4_000,
    }, &wire, &resp);

    try std.testing.expectEqual(@as(u16, 200), result.status);
    try std.testing.expectEqualStrings("ok", result.body);
    try std.testing.expectEqualStrings("yes", result.getHeader("X-Loopback").?);
    try std.testing.expect(std.mem.indexOf(u8, &wire, secret) == null);
}
