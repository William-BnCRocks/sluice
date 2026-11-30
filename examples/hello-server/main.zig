//! Minimal downstream consumer example importing only `@import("sluice")`.
//! Demonstrates comptime routing, path params, and zero-allocation dispatch.

const std = @import("std");
const sluice = @import("sluice");

const AppState = struct {
    greeting: []const u8 = "hello",
};

fn greetHandler(ctx: *const sluice.RequestContext) sluice.Response {
    const name = ctx.param("name") orelse "world";
    const prefix = if (ctx.appState(AppState)) |st| st.greeting else "hello";
    const body = std.fmt.bufPrint(ctx.scratch, "{s},{s}", .{ prefix, name }) catch name;
    var resp = sluice.Response{
        .status = 200,
        .body = .{ .slice = body },
        .content_type = "text/plain",
    };
    _ = resp.addHeader("X-Sluice-Example", "1");
    return resp;
}

const HelloApp = sluice.Server(.{
    .routes = &.{
        .{ .method = .GET, .path = "/hello/:name", .handler = greetHandler },
    },
});

pub fn main() !void {
    var app: HelloApp = .{};
    var state: AppState = .{};
    var scratch: [256]u8 = undefined;
    const req = "GET /hello/downstream-zig HTTP/1.1\r\nHost: localhost\r\n\r\n";
    const resp = app.dispatchRawWithContext(req, null, 0, &state, &scratch);
    std.debug.print("sluice v{s} hello-server example: HTTP {d} ({s}) body=\"{s}\"\n", .{
        sluice.version,
        resp.status,
        resp.content_type orelse "none",
        resp.body.slice,
    });
}
