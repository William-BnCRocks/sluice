const std = @import("std");
const client = @import("client");

const NullTransportCtx = struct {
    fn writeAll(_: *anyopaque, _: []const u8) anyerror!void {}

    fn read(_: *anyopaque, buf: []u8) anyerror!usize {
        const resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        if (buf.len < resp.len) return error.BufferTooSmall;
        @memcpy(buf[0..resp.len], resp);
        return resp.len;
    }
};

export fn sluice_mobile_pic_probe(seed: u64) u64 {
    var acc: u64 = seed;

    if (client.isSsrfBlocked(.{ .v4 = .{ 127, 0, 0, 1 } })) acc +%= 1;

    var endpoints = [_]client.Endpoint{
        .{ .ip = .{ .v4 = .{ 93, 184, 216, 34 } }, .port = 443 },
        .{ .ip = .{ .v6 = .{ 0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 1 } }, .port = 443 },
    };
    var ordered: [2]client.Endpoint = undefined;
    acc +%= client.interleaveHappyEyeballs(&endpoints, true, &ordered).len;

    var breaker = client.CircuitBreaker{};
    if (breaker.allowRequest(1_000)) breaker.recordSuccess();

    var pool = client.ConnectionPool(4).init(10_000);
    pool.release(acc, 1, 1_000) catch {};
    if (pool.acquire(acc, 2_000)) |id| acc +%= id;

    var transport_ctx = NullTransportCtx{};
    var wire_buf: [512]u8 = undefined;
    var head_buf: [512]u8 = undefined;
    const transport: client.Transport = .{
        .ctx = @ptrCast(&transport_ctx),
        .writeAllFn = NullTransportCtx.writeAll,
        .readFn = NullTransportCtx.read,
    };
    const resp = client.executeOnTransport(
        transport,
        .{ .host = "example.com", .path = "/health", .max_read_calls = 4 },
        &wire_buf,
        &head_buf,
    ) catch return acc;
    acc +%= resp.status;
    acc +%= resp.body.len;

    return acc;
}

export fn sluice_mobile_pic_request_http1(
    io_ptr: *const anyopaque,
    ip0: u8,
    ip1: u8,
    ip2: u8,
    ip3: u8,
    port: u16,
) u32 {
    const io: *const std.Io = @ptrCast(@alignCast(io_ptr));
    var wire_buf: [512]u8 = undefined;
    var resp_buf: [1024]u8 = undefined;
    const resp = client.requestHttp1(
        io.*,
        .{ .ip_v4 = .{ ip0, ip1, ip2, ip3 }, .port = port },
        .{ .host = "example.com", .path = "/health", .max_read_calls = 4 },
        &wire_buf,
        &resp_buf,
    ) catch return 0;
    return @as(u32, resp.status) +% @as(u32, @truncate(resp.body.len));
}

export fn sluice_mobile_pic_read_response_head(
    io_ptr: *const anyopaque,
    stream_ptr: *anyopaque,
) u32 {
    const io: *const std.Io = @ptrCast(@alignCast(io_ptr));
    var wire_buf: [512]u8 = undefined;
    var head_buf: [1024]u8 = undefined;
    const head = client.readResponseHead(
        io.*,
        @ptrCast(@alignCast(stream_ptr)),
        .{ .host = "example.com", .path = "/health", .max_read_calls = 4 },
        &wire_buf,
        &head_buf,
    ) catch return 0;
    return @as(u32, head.status) +% @as(u32, @truncate(head.initial_body.len));
}

export fn sluice_mobile_pic_fetch(io_ptr: *const anyopaque, gpa_ptr: *const anyopaque) u32 {
    const io: *const std.Io = @ptrCast(@alignCast(io_ptr));
    const gpa: *const std.mem.Allocator = @ptrCast(@alignCast(gpa_ptr));
    var resp_buf: [1024]u8 = undefined;
    const resp = client.fetch(io.*, gpa.*, "https://example.com/health", .{}, &resp_buf) catch return 0;
    return @as(u32, resp.status) +% @as(u32, @truncate(resp.body.len));
}
