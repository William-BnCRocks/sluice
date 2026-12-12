//! Exercise ownership without opening sockets or reserving a TLS pump.
const std = @import("std");
const state = @import("server_state.zig");
const dispatch = @import("dispatch.zig");
const testing = std.testing;

const Owner = struct {
    responses: state.Responses = .{},
    traffic: state.Traffic = .{},
    control: state.Control = .{},

    fn create() !*Owner {
        const owner = try testing.allocator.create(Owner);
        owner.* = .{};
        return owner;
    }

    fn begin(self: *Owner) state.Observation {
        var observation = state.Observation.start(testing.io, &self.traffic, &self.control);
        observation.enterApplication(.GET, "/healthz");
        observation.method = .GET;
        return observation;
    }
};

test "late response release and cancellation stay with the draining server" {
    const a = try Owner.create();
    defer testing.allocator.destroy(a);
    const b = try Owner.create();
    defer testing.allocator.destroy(b);

    const Slot = state.StaticBufSlot;
    while (a.responses.acquire()) |_| {}
    const held = &a.responses.slots[a.responses.slots.len - 1];
    const pending = a.begin();
    const other = b.responses.acquire().?;
    var completed = b.begin();
    completed.status = 200;
    completed.finish(testing.io);

    a.control.draining.store(true, .release);
    for (a.responses.slots[0 .. a.responses.slots.len - 1]) |*slot| Slot.releaseFn(slot);
    try testing.expectEqual(1, a.responses.inUse());
    pending.finish(testing.io);
    Slot.releaseFn(held);
    try testing.expectEqual(0, a.responses.inUse());
    try testing.expectEqual(1, b.responses.inUse());
    try testing.expect(!b.control.draining.load(.acquire));
    try testing.expectEqual(0, a.traffic.hist.total_count);
    try testing.expectEqual(1, a.traffic.meters.locals[@backingInt(state.meters.Local.health)].canceled);
    try testing.expectEqual(1, b.traffic.hist.total_count);
    try testing.expectEqual(1, b.traffic.spans.len());
    Slot.releaseFn(other);
    try testing.expectEqual(0, b.responses.inUse());
}

test "slow scrapes cannot consume another server's quota" {
    const a = try Owner.create();
    defer testing.allocator.destroy(a);
    const b = try Owner.create();
    defer testing.allocator.destroy(b);
    const release = state.meters.Scrape.release;
    const first = try a.traffic.buildMetricsScrape();
    defer release(first);
    const second = try a.traffic.buildMetricsScrape();
    defer release(second);
    try testing.expectError(error.ScrapesBusy, a.traffic.buildMetricsScrape());
    release(try b.traffic.buildMetricsScrape());
    try testing.expectError(error.ScrapesBusy, a.traffic.buildMetricsScrape());
    try testing.expectEqual(0, b.traffic.live_scrapes.load(.acquire));
}

test "HTTP/2 body admission borrows the pump's own live route table" {
    var a: state.Routing = .{};
    var b: state.Routing = .{};
    for ([_]*state.Routing{ &a, &b }) |table|
        try table.proxy_config.addRoute("*", "/", "127.0.0.1", 8080, false);
    const Policy = state.ServerPump.H2BodyPolicy;
    const left = Policy.bind(state.Routing, &a, dispatch.streamH2AtHeaders);
    const right = Policy.bind(state.Routing, &b, dispatch.streamH2AtHeaders);
    a.proxy_config.routes[0].upstream_h2c = true;
    try testing.expect(left.select(left.ctx, "site.test", "/upload"));
    try testing.expect(!right.select(right.ctx, "site.test", "/upload"));
    a.proxy_config.routes[0].upstream_h2c = false;
    b.proxy_config.routes[0].upstream_h2c = true;
    try testing.expect(!left.select(left.ctx, "site.test", "/upload"));
    try testing.expect(right.select(right.ctx, "site.test", "/upload"));
    try testing.expect(!right.select(right.ctx, "site.test", "/admin/health"));
}

test "a cross-thread drain reaches the next HTTP/3 dispatch without a TCP poll" {
    const handlers = @import("admin_handlers.zig");
    const owner = try Owner.create();
    defer testing.allocator.destroy(owner);
    const guard = &owner.control.lifecycle;
    try guard.enter();
    defer guard.leave();
    owner.control.reset();
    var auth: handlers.H3Auth = .{
        .io = testing.io,
        .token = null,
        .require_client_cert = false,
        .cors_origin = null,
        .control = &owner.control,
        .traffic = &owner.traffic,
    };
    const tcp_drain = std.atomic.Value(bool).init(false);
    var stop = std.atomic.Value(bool).init(true);
    auth.stop_requested = &stop;
    const options: @import("http_wire").quic_h3.H3ServerOptions = .{
        .draining = &tcp_drain,
        .drain_requested = handlers.H3Auth.drainRequested,
    };
    try testing.expect(options.isDraining(&auth));
    stop.store(false, .release);
    try testing.expect(!options.isDraining(&auth));
    var placeholder: u8 = 0;
    var status: [8]u8 = undefined;
    var body: [128]u8 = undefined;
    for ([_][]const u8{ "200", "503" }) |expected| {
        const response = handlers.h3AppDispatch(&auth, .{
            .method = "GET",
            .path = "/readyz",
            .authorization = null,
            .ssl = &placeholder,
            .fetch_site = null,
            .early_data = false,
            .preflight = false,
            .origin = null,
            .traceparent = null,
        }, &status, &body);
        response.on_handoff.?(&auth, true);
        try testing.expectEqualStrings(expected, status[0..response.status_len]);
        guard.requestDrain();
        try testing.expect(options.isDraining(&auth));
        try testing.expect(!tcp_drain.load(.acquire));
    }
}
