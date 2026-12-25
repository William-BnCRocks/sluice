const std = @import("std");
const sluice = @import("sluice");

const capacity = 1024;

fn echo(ctx: *const sluice.RequestContext) sluice.Response {
    return .{ .status = 200, .body = .{ .slice = ctx.param("id").? } };
}

const App = sluice.Server(.{
    .routes = &.{.{ .method = .GET, .path = "/echo/:id", .handler = echo }},
});

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var listener = try sluice.core_io.os_driver.TcpListener.bind(io, .{
        .ip_v4 = .{ 127, 0, 0, 1 },
        .port = 0,
    }, capacity);
    defer listener.close(io);

    var buf: [16]u8 = undefined;
    try std.Io.File.stdout().writeStreamingAll(io, try std.fmt.bufPrint(&buf, "{d}\n", .{listener.boundIp().getPort()}));

    var app: App = .{};
    try sluice.PumpServer(capacity).serveHttpListener(io, App, &app, null, &listener, .{
        .keep_alive = false,
        .max_requests = capacity + 1,
        .read_timeout_ms = 120_000,
        .total_read_timeout_ms = 120_000,
    });
}
