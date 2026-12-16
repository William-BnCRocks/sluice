const std = @import("std");
const client = @import("root.zig");
const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectEqualStrings = std.testing.expectEqualStrings;
const expectError = std.testing.expectError;

const Exchange = struct {
    request: std.Io.Writer,
    response: []const u8,
    reads: usize = 0,
    writes: usize = 0,

    fn transport(self: *Exchange) client.Transport {
        return .{ .ctx = self, .writeAllFn = send, .readFn = receive };
    }

    fn send(ctx: *anyopaque, data: []const u8) !void {
        const self: *Exchange = @ptrCast(@alignCast(ctx));
        self.writes += 1;
        try self.request.writeAll(data);
    }

    fn receive(ctx: *anyopaque, dest: []u8) !usize {
        const self: *Exchange = @ptrCast(@alignCast(ctx));
        self.reads += 1;
        const n = @min(self.response.len, dest.len);
        @memcpy(dest[0..n], self.response[0..n]);
        self.response = self.response[n..];
        return n;
    }
};

test "reader upload preserves signed wire bytes and stops at the declared length" {
    const target = "/key%20%2b%2F?sig=ab%2Fdd&x=1+x";
    const size = 8193;
    const expected_head = "PUT " ++ target ++ " HTTP/1.1\r\nHost: bucket.test\r\nConnection: close\r\nContent-Length: 8193\r\nif-none-match: *\r\nX-Object: Ab/+%2F\r\n\r\n";
    var data: [size + 1]u8 = undefined;
    for (&data, 0..) |*b, i| b.* = @truncate(i);
    var reader: std.Io.Reader = .fixed(&data);
    var capture: [expected_head.len + size]u8 = undefined;
    var exchange: Exchange = .{ .request = .fixed(&capture), .response = "HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n" };
    var wire: [160]u8 = undefined;
    var head_buf: [128]u8 = undefined;
    const head = try client.readResponseHeadOnTransport(exchange.transport(), .{
        .method = .PUT,
        .host = "bucket.test",
        .path = target,
        .headers = &.{ .{ .name = "if-none-match", .value = "*" }, .{ .name = "X-Object", .value = "Ab/+%2F" } },
        .upload = .{ .reader = &reader, .length = size },
    }, &wire, &head_buf);
    try expectEqual(201, head.status);
    try expect(exchange.writes > 2);
    try expectEqualStrings(expected_head, capture[0..expected_head.len]);
    try expectEqualStrings(data[0..size], capture[expected_head.len..]);
    try expectEqual(data[size], try reader.takeByte());
    try expect(std.mem.allEqual(u8, &wire, 0));
}

test "streamed upload validates framing before writing and reports premature EOF" {
    var reader: std.Io.Reader = .fixed("x");
    var capture: [256]u8 = undefined;
    const reply = "HTTP/1.1 204 No Content\r\n\r\n";
    var exchange: Exchange = .{ .request = .fixed(&capture), .response = reply };
    var wire: [128]u8 = undefined;
    var head_buf: [64]u8 = undefined;
    var opts: client.RequestOptions = .{ .upload = .{ .reader = &reader, .length = 0 } };
    opts.body = "ambiguous";
    try expectError(error.ConflictingRequestBody, client.readResponseHeadOnTransport(exchange.transport(), opts, &wire, &head_buf));
    opts.body = "";
    opts.headers = &.{.{ .name = "Content-Length", .value = "0" }};
    try expectError(error.InvalidHeader, client.readResponseHeadOnTransport(exchange.transport(), opts, &wire, &head_buf));
    try expectEqual(0, exchange.writes);
    opts.headers = &.{};
    _ = try client.readResponseHeadOnTransport(exchange.transport(), opts, &wire, &head_buf);
    try expectEqualStrings("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", exchange.request.buffered());

    exchange = .{ .request = .fixed(&capture), .response = reply };
    opts.upload.?.length = 0x1_0000_0001;
    try expectError(error.EndOfStream, client.readResponseHeadOnTransport(exchange.transport(), opts, &wire, &head_buf));
    try expectEqualStrings("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 4294967297\r\n\r\n", exchange.request.buffered());
    try expectEqual(0, exchange.reads);
    try expect(std.mem.allEqual(u8, &wire, 0));
}

test "caller inspects response head before streaming fixed, chunked, and close-delimited bodies" {
    const row = "0123456789abcdef";
    const payload = row ++ row ++ row ++ row;
    const Reply = struct { framing: []const u8, body: []const u8 };
    for ([_]Reply{
        .{ .framing = "Content-Length: 64\r\n", .body = payload },
        .{ .framing = "Transfer-Encoding: chunked\r\n", .body = "40;ext=y\r\n" ++ payload ++ "\r\n0\r\nTag: ok\r\n\r\n" },
        .{ .framing = "", .body = payload },
    }) |reply| {
        var response: [512]u8 = undefined;
        const bytes = try std.fmt.bufPrint(&response, "HTTP/1.1 200 OK\r\nETag: \"abc\"\r\n{s}\r\n{s}", .{ reply.framing, reply.body });
        var request: [64]u8 = undefined;
        var exchange: Exchange = .{ .request = .fixed(&request), .response = bytes };
        var wire: [96]u8 = undefined;
        var head_buf: [91]u8 = undefined;
        var output: [payload.len]u8 = undefined;
        var writer: std.Io.Writer = .fixed(&output);
        var head = try client.readResponseHeadOnTransport(exchange.transport(), .{}, &wire, &head_buf);
        try expectEqual(200, head.status);
        try expectEqualStrings("\"abc\"", head.getHeader("etag").?);
        try expect(head.initial_body.len > 0 and head.initial_body.len < reply.body.len);
        try expectEqual(0, writer.buffered().len);
        try expectEqual(payload.len, try head.writeBodyTo(exchange.transport(), &writer, wire[0..7], payload.len));
        try expectEqualStrings(payload, writer.buffered());
        try expectEqualStrings("\"abc\"", head.getHeader("etag").?);
        try expectError(error.BodyAlreadyRead, head.writeBodyTo(exchange.transport(), &writer, &wire, payload.len));
    }
}

test "SimStream delivers chunked HTTP one byte at a time and reports resets through the last trailer byte" {
    const core_io = @import("core_io");
    const Peer = struct {
        const Stream = core_io.SimStream(.{ .send_buf_bytes = 128, .recv_buf_bytes = 128, .mss_bytes = 128 });
        const a = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 1 }, .port = 5000 };
        const b = core_io.Address{ .ip_v4 = .{ 10, 0, 0, 2 }, .port = 5001 };

        net: core_io.SimNet(4) = .init(1, .{ .min_delay_ns = 0, .max_jitter_ns = 0 }),
        local: Stream = .initEstablished(a, b, 1, .{}),
        remote: Stream = .initEstablished(b, a, 1, .{}),
        remaining: []const u8,

        fn send(ctx: *anyopaque, data: []const u8) !void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            try expectEqual(data.len, try self.local.write(0, data));
            self.local.step(&self.net);
            _ = self.remote.pollNet(&self.net);
            var request: [128]u8 = undefined;
            const n = try self.remote.read(0, &request);
            try expectEqualStrings(data, request[0..n]);
        }

        fn receive(ctx: *anyopaque, dest: []u8) !usize {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.remaining.len == 0) {
                self.remote.reset(&self.net);
            } else {
                try expectEqual(1, try self.remote.write(0, self.remaining[0..1]));
                self.remaining = self.remaining[1..];
                self.remote.step(&self.net);
            }
            _ = self.local.pollNet(&self.net);
            return self.local.read(0, dest);
        }
    };

    const head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    const reply = head ++ "2\r\nhe\r\n3\r\nllo\r\n0\r\nTag: ok\r\n\r\n";
    // Even after the payload is complete, only the final CRLF permits success.
    for (head.len..reply.len + 1) |cut| {
        var peer = Peer{ .remaining = reply[0..cut] };
        var wire: [128]u8 = undefined;
        var buf: [128]u8 = undefined;
        const result = client.executeOnTransport(.{
            .ctx = &peer,
            .writeAllFn = Peer.send,
            .readFn = Peer.receive,
        }, .{ .max_read_calls = reply.len }, &wire, &buf);
        if (cut < reply.len) {
            try expectError(error.ConnectionReset, result);
        } else {
            const response = try result;
            try expectEqual(200, response.status);
            try expectEqualStrings("hello", response.body);
        }
        try expectEqual(0, peer.remaining.len);
    }
}

test "streamed bodies enforce framing, writer limits and read budgets" {
    const Case = struct { wire: []const u8, limit: u64, err: anyerror, cap: u32 = 0 };
    for ([_]Case{
        .{ .wire = "Content-Length: 4\r\n\r\nabc", .limit = 4, .err = error.Incomplete },
        .{ .wire = "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n", .limit = 3, .err = error.Incomplete },
        .{ .wire = "Content-Length: 4\r\n\r\nabcd", .limit = 3, .err = error.PayloadTooLarge },
        .{ .wire = "Transfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n0\r\n\r\n", .limit = 3, .err = error.PayloadTooLarge },
        .{ .wire = "\r\nabcd", .limit = 3, .err = error.PayloadTooLarge },
        .{ .wire = "Content-Length: 8\r\n\r\n12345678", .limit = 8, .err = error.WriteFailed },
        .{ .wire = "Content-Length: 6\r\n\r\n123456", .limit = 6, .cap = 1, .err = error.ReadTimeout },
    }) |case| {
        var response: [128]u8 = undefined;
        const bytes = try std.fmt.bufPrint(&response, "HTTP/1.1 200 OK\r\n{s}", .{case.wire});
        var request: [64]u8 = undefined;
        var exchange: Exchange = .{ .request = .fixed(&request), .response = bytes };
        var wire: [96]u8 = undefined;
        var head_buf: [96]u8 = undefined;
        const head_len = std.mem.indexOf(u8, bytes, "\r\n\r\n").? + 4;
        var head = try client.readResponseHeadOnTransport(exchange.transport(), .{ .max_read_calls = case.cap }, &wire, head_buf[0..head_len]);
        var output: [4]u8 = undefined;
        var writer: std.Io.Writer = .fixed(&output);
        try expectError(case.err, head.writeBodyTo(exchange.transport(), &writer, wire[0..3], case.limit));
        try expect(writer.buffered().len <= case.limit);
    }
}

test "bodyless responses leave the writer and transport untouched" {
    for ([_][]const u8{
        "HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n",
        "HTTP/1.1 204 No Content\r\n\r\n",
        "HTTP/1.1 304 Not Modified\r\nContent-Length: 50\r\n\r\n",
        "HTTP/1.1 101 Switching Protocols\r\n\r\nupgraded bytes",
    }, 0..) |response, i| {
        var request: [64]u8 = undefined;
        var exchange: Exchange = .{ .request = .fixed(&request), .response = response };
        var wire: [96]u8 = undefined;
        var head_buf: [96]u8 = undefined;
        var head = try client.readResponseHeadOnTransport(exchange.transport(), .{ .method = if (i == 0) .HEAD else .GET }, &wire, &head_buf);
        var writer: std.Io.Writer = .fixed(&.{});
        try expectEqual(0, try head.writeBodyTo(exchange.transport(), &writer, &.{}, 0));
        try expectEqual(1, exchange.reads);
        if (head.status == 101) try expectEqualStrings("upgraded bytes", head.initial_body);
    }
}

test "complete exchange selects a writer from the final response head" {
    const Sink = struct {
        writer: std.Io.Writer,
        fn select(ctx: *anyopaque, head: *const client.ResponseHead) !*std.Io.Writer {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (head.status != 200) return error.UnexpectedStatus;
            if (!std.mem.eql(u8, head.getHeader("ETag") orelse "", "ok")) return error.UnexpectedTag;
            return &self.writer;
        }
    };
    var request: [96]u8 = undefined;
    var wire: [96]u8 = undefined;
    var head_buf: [61]u8 = undefined;
    var output: [256]u8 = undefined;
    var sink: Sink = .{ .writer = .fixed(&output) };
    const opts: client.RequestOptions = .{ .response_sink = .{ .ctx = &sink, .selectWriter = Sink.select } };
    var exchange: Exchange = .{ .request = .fixed(&request), .response = "HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\nignore" };
    try expectError(error.UnexpectedStatus, client.executeOnTransport(exchange.transport(), opts, &wire, &head_buf));
    try expectEqual(0, sink.writer.buffered().len);

    const body: [256]u8 = @splat('s');
    exchange = .{ .request = .fixed(&request), .response = "HTTP/1.1 200 OK\r\nETag: ok\r\nContent-Length: 256\r\n\r\n" ++ body };
    const response = try client.executeOnTransport(exchange.transport(), opts, &wire, &head_buf);
    try expectEqualStrings("ok", response.getHeader("etag").?);
    try expectEqual(body.len, response.streamed_bytes.?);
    try expectEqualStrings(&body, sink.writer.buffered());
    try expectEqual(0, response.body.len);
    try expect(std.mem.allEqual(u8, &wire, 0));
}

test "streamed upload handles interim heads and a final rejection before the next block" {
    const Peer = struct {
        writes: usize = 0,
        interim: []const u8 = "HTTP/1.1 100 Continue\r\n\r\n",
        final: []const u8 = "HTTP/1.1 413 Too Large\r\nContent-Length: 3\r\n\r\nbad",
        fn send(ctx: *anyopaque, _: []const u8) !void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.writes += 1;
        }
        fn available(ctx: *anyopaque, buf: []u8) !?usize {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            const bytes = if (self.interim.len > 0) &self.interim else if (self.writes >= 2) &self.final else return null;
            const n = @min(5, bytes.len, buf.len);
            @memcpy(buf[0..n], bytes.*[0..n]);
            bytes.* = bytes.*[n..];
            return n;
        }
        fn receive(ctx: *anyopaque, buf: []u8) !usize {
            return (try available(ctx, buf)) orelse error.UnexpectedRead;
        }
    };
    const body: [512]u8 = @splat('a');
    var reader: std.Io.Reader = .fixed(&body);
    var peer: Peer = .{};
    var wire: [96]u8 = undefined;
    var buf: [96]u8 = undefined;
    const response = try client.executeOnTransport(.{ .ctx = &peer, .writeAllFn = Peer.send, .readFn = Peer.receive, .readAvailableFn = Peer.available }, .{
        .method = .PUT,
        .upload = .{ .reader = &reader, .length = body.len },
    }, &wire, &buf);
    try expectEqual(413, response.status);
    try expectEqualStrings("bad", response.body);
    try expectEqual(2, peer.writes);
    try expectEqual(body.len - wire.len, reader.buffered().len);

    peer = .{ .interim = "", .final = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n" };
    reader = .fixed(&body);
    try expectError(error.IncompleteUpload, client.executeOnTransport(.{ .ctx = &peer, .writeAllFn = Peer.send, .readFn = Peer.receive, .readAvailableFn = Peer.available }, .{
        .method = .PUT,
        .upload = .{ .reader = &reader, .length = body.len },
    }, &wire, &buf));
}

test "failed upload body write returns the waiting rejection or original write error" {
    const Peer = struct {
        exchange: Exchange,
        failed: bool = false,
        fn send(ctx: *anyopaque, _: []const u8) !void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.exchange.writes > 0) {
                self.failed = true;
                return error.WriteFailed;
            }
            self.exchange.writes += 1;
        }
        fn receive(_: *anyopaque, _: []u8) !usize {
            return error.UnexpectedBlockingRead;
        }
        fn available(ctx: *anyopaque, buf: []u8) !?usize {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (!self.failed or self.exchange.response.len == 0) return null;
            return try Exchange.receive(&self.exchange, buf);
        }
    };
    for ([_][]const u8{ "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", "" }) |reply| {
        var peer: Peer = .{ .exchange = .{ .request = .fixed(&.{}), .response = reply } };
        var reader: std.Io.Reader = .fixed("payload");
        var wire: [96]u8 = undefined;
        var buf: [96]u8 = undefined;
        const result = client.executeOnTransport(.{ .ctx = &peer, .writeAllFn = Peer.send, .readFn = Peer.receive, .readAvailableFn = Peer.available }, .{
            .method = .PUT,
            .upload = .{ .reader = &reader, .length = 7 },
        }, &wire, &buf);
        if (reply.len != 0) {
            try expectEqual(403, (try result).status);
        } else {
            try expectError(error.WriteFailed, result);
            try expectEqual(0, peer.exchange.reads);
        }
        try expect(std.mem.allEqual(u8, &wire, 0));
    }
}

test "buffered and streamed responses reject prefetched bytes beyond the message" {
    for ([_][]const u8{
        "Content-Length: 0\r\n\r\nextra",
        "Content-Length: 2\r\n\r\nokextra",
        "Transfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\nextra",
    }) |framed| {
        var raw: [128]u8 = undefined;
        const bytes = try std.fmt.bufPrint(&raw, "HTTP/1.1 200 OK\r\n{s}", .{framed});
        var wire: [96]u8 = undefined;
        var request: [96]u8 = undefined;
        var head_buf: [128]u8 = undefined;
        var exchange: Exchange = .{ .request = .fixed(&request), .response = bytes };
        try expectError(error.UnexpectedResponseBytes, client.executeOnTransport(exchange.transport(), .{}, &wire, &head_buf));
        exchange = .{ .request = .fixed(&request), .response = bytes };
        var head = try client.readResponseHeadOnTransport(exchange.transport(), .{}, &wire, &head_buf);
        var sink_buf: [8]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try expectError(error.UnexpectedResponseBytes, head.writeBodyTo(exchange.transport(), &sink, wire[0..2], 8));
        if (head.parsed.chunked) {
            // Leave the chunk terminator and surplus in a later transport read.
            exchange = .{ .request = .fixed(&request), .response = bytes };
            head = try client.readResponseHeadOnTransport(exchange.transport(), .{}, &wire, head_buf[0..head.parsed.body_offset]);
            try expectError(error.UnexpectedResponseBytes, head.writeBodyTo(exchange.transport(), &sink, &wire, 8));
        }
    }
}

test "streaming rejects overlapping exchange buffers before sending" {
    const reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    var shared: [256]u8 = undefined;
    var request: [128]u8 = undefined;
    var reader: std.Io.Reader = .fixed("");
    var writer: std.Io.Writer = .fixed(&.{});
    const sink = client.ResponseSink{
        .ctx = &writer,
        .selectWriter = struct {
            fn select(ctx: *anyopaque, _: *const client.ResponseHead) !*std.Io.Writer {
                return @ptrCast(@alignCast(ctx));
            }
        }.select,
    };
    var exchange: Exchange = .{ .request = .fixed(&request), .response = reply };
    const upload: client.RequestOptions = .{ .upload = .{ .reader = &reader, .length = 0 } };
    try expectError(error.OverlappingBuffers, client.readResponseHeadOnTransport(exchange.transport(), upload, &shared, &shared));
    try expectError(error.OverlappingBuffers, client.executeOnTransport(exchange.transport(), .{ .response_sink = sink }, shared[32..], shared[0..64]));
    try expectError(error.OverlappingBuffers, client.executeOnTransport(exchange.transport(), .{ .response_sink = sink }, shared[0..64], shared[32..]));
    reader = .fixed(shared[16..32]);
    try expectError(error.OverlappingBuffers, client.readResponseHeadOnTransport(exchange.transport(), upload, shared[0..128], shared[128..]));
    reader = .fixed(shared[192..224]);
    try expectError(error.OverlappingBuffers, client.readResponseHeadOnTransport(exchange.transport(), upload, shared[0..128], shared[128..]));
    try expectEqual(0, exchange.writes);

    reader = .fixed("");
    _ = try client.readResponseHeadOnTransport(exchange.transport(), upload, shared[0..128], shared[128..]);
    exchange = .{ .request = .fixed(&request), .response = reply };
    const response = try client.executeOnTransport(exchange.transport(), .{}, &shared, &shared);
    try expectEqualStrings("ok", response.body);
}
