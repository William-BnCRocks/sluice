//! A consumer of the public module only. No access to pump slots or private codecs.
const std = @import("std");
const sluice = @import("sluice");
const driver = sluice.core_io.os_driver;
const expect = std.testing.expect;
const expectEqualStrings = std.testing.expectEqualStrings;

const key = "dGhlIHNhbXBsZSBub25jZQ==";
const request = "GET /ws HTTP/1.1\r\nHost: localhost\r\n" ++
    "Upgrade: websocket\r\nConnection: Upgrade\r\n" ++
    "Sec-WebSocket-Key: " ++ key ++ "\r\nSec-WebSocket-Version: 13\r\n\r\n";
const switching = "HTTP/1.1 101 Switching Protocols\r\n" ++
    "Upgrade: websocket\r\nConnection: Upgrade\r\n" ++
    "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";

test "public HttpPump preserves a fragmented WebSocket message across ping and drains close before EOF" {
    const io = std.testing.io;
    var listener = try driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 4);
    defer listener.close(io);
    try expect(listener.setListenerNonBlocking());
    var pump = try sluice.HttpPump(2, 8).init(io, .{});
    defer pump.deinit();
    const start = std.Io.Clock.awake.now(io).nanoseconds;
    const deadline = start + 5 * std.time.ns_per_s;
    var client = try driver.TcpStream.connectBounded(io, listener.bound_addr, deadline, null);
    defer client.close(io);
    try expect(client.setNonBlocking());

    // Independent wire vectors. Wait for the pong before sending the continuation
    // so the server must retain the first fragment across separate poll cycles.
    const exchanges = [_]struct { send: []const u8, receive: []const u8 }{
        .{ .send = request, .receive = switching },
        .{
            .send = "\x01\x81\x01\x02\x03\x04I" ++ "\x89\x81\x05\x06\x07\x08\x24",
            .receive = "\x8a\x01!",
        },
        .{ .send = "\x80\x81\x09\x0a\x0b\x0c\x60", .receive = "\x81\x02Hi" },
        .{ .send = "\x88\x80\x0d\x0e\x0f\x10", .receive = "\x88\x00" },
    };
    var upgraded = false;
    var echoed = false;
    var closed = false;
    var eof = false;
    for (exchanges, 0..) |exchange, index| {
        var sent: usize = 0;
        var received: usize = 0;
        var buf: [256]u8 = undefined;
        const last = index == exchanges.len - 1;
        while (received < exchange.receive.len or (last and (!closed or !eof))) {
            const now = std.Io.Clock.awake.now(io).nanoseconds;
            if (now >= deadline) return error.ExchangeTimeout;
            if (sent < exchange.send.len) {
                switch (client.sendNonBlocking(exchange.send[sent..])) {
                    .bytes => |n| sent += n,
                    .would_block => {},
                    .err => return error.WriteFailed,
                }
            }
            pump.stepPoll(io, &listener, 2, @intCast(now - start));
            while (pump.pollEvent()) |event| switch (event) {
                .connected => {},
                .http_request => |req| {
                    try expect(!upgraded);
                    try expectEqualStrings(request, pump.requestBytes(req) orelse return error.MissingRequest);
                    try pump.upgradeWebSocket(req.conn_id, key);
                    upgraded = true;
                },
                .ws_frame => |frame| {
                    try expect(upgraded and !echoed and frame.opcode == .text and frame.fin);
                    try expectEqualStrings("Hi", frame.slice());
                    try pump.sendWsFrame(frame.conn_id, .text, frame.slice());
                    echoed = true;
                },
                .closed => |event_close| {
                    try expect(last and echoed and !closed and event_close.reason == .ws_closed);
                    closed = true;
                },
            };
            if (eof) continue;
            switch (client.recvNonBlocking(buf[received..])) {
                .bytes => |n| {
                    received += n;
                    try expect(received <= exchange.receive.len);
                    try expectEqualStrings(exchange.receive[0..received], buf[0..received]);
                },
                .would_block => {},
                .eof => {
                    try expect(last and received == exchange.receive.len);
                    eof = true;
                },
                .err => return error.ReadFailed,
            }
        }
        try std.testing.expectEqual(exchange.send.len, sent);
    }
}
