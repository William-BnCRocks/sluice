//! Loopback tests of content decoding in the HTTP/1.1 client.

const std = @import("std");
const http_wire = @import("http_wire");
const root = @import("root.zig");

const Io = std.Io;
const net = Io.net;
const testing = std.testing;
const Coding = root.content_coding.Coding;

const hello = "hello, hello, hello world\n";
// Output of zlib 1.3, brotli 1.2.0 and zstd 1.5.5 for `hello`.
const hello_gz = @embedFile("testdata/hello.gz");
const hello_zlib = @embedFile("testdata/hello.zlib");
const hello_raw = @embedFile("testdata/hello.raw");
const hello_br = @embedFile("testdata/hello.br");
const hello_zst = @embedFile("testdata/hello.zst");
/// 4 MiB of zeros in 4098 bytes.
const zeros_gz = @embedFile("testdata/zeros.gz");

/// `hello` 40 times, as gzip with 2000 bytes of zero padding, as brotli.
const stacked = @embedFile("testdata/stacked.gz.br");
const stacked_text_bytes = 40 * hello.len;
const stacked_gzip_bytes = 2046;

const Framing = enum { fixed, chunked, close };

/// One-connection server that records the request head and sends fixed bytes.
const Origin = struct {
    server: net.Server,
    task: Io.Future(anyerror!void),
    response: []u8,
    request_buf: [2048]u8,
    request_len: usize,

    fn start(self: *Origin, status: []const u8, headers: []const u8, body: []const u8, framing: Framing) !void {
        const io = testing.io;
        var w: Io.Writer.Allocating = .init(testing.allocator);
        errdefer w.deinit();
        try w.writer.print("HTTP/1.1 {s}\r\n{s}", .{ status, headers });
        switch (framing) {
            .fixed => try w.writer.print("Content-Length: {d}\r\n\r\n{s}", .{ body.len, body }),
            .close => try w.writer.print("\r\n{s}", .{body}),
            .chunked => {
                try w.writer.writeAll("Transfer-Encoding: chunked\r\n\r\n");
                var rest = body;
                while (rest.len != 0) {
                    const part = rest[0..@min(rest.len, 7)];
                    rest = rest[part.len..];
                    try w.writer.print("{x}\r\n{s}\r\n", .{ part.len, part });
                }
                try w.writer.writeAll("0\r\n\r\n");
            },
        }
        self.response = try w.toOwnedSlice();
        errdefer testing.allocator.free(self.response);
        self.request_len = 0;
        const any: net.IpAddress = .{ .ip4 = .loopback(0) };
        self.server = try any.listen(io, .{});
        errdefer self.server.deinit(io);
        self.task = try io.concurrent(serve, .{ self, io });
    }

    fn serve(self: *Origin, io: Io) anyerror!void {
        const stream = try self.server.accept(io);
        defer stream.close(io);
        var reader = stream.reader(io, &.{});
        while (std.mem.indexOf(u8, self.request_buf[0..self.request_len], "\r\n\r\n") == null) {
            var part = [1][]u8{self.request_buf[self.request_len..]};
            self.request_len += try reader.interface.readVec(&part);
        }
        var buf: [1024]u8 = undefined;
        var writer = stream.writer(io, &buf);
        try writer.interface.writeAll(self.response);
        try writer.interface.flush();
    }

    fn finish(self: *Origin) void {
        // The client may never have connected, or have stopped reading early.
        self.task.cancel(testing.io) catch {};
        self.server.deinit(testing.io);
        testing.allocator.free(self.response);
    }

    /// Value of a request header, once.
    fn requestHeader(self: *const Origin, name: []const u8) !?[]const u8 {
        var found: ?[]const u8 = null;
        var lines = std.mem.splitSequence(u8, self.request_buf[0..self.request_len], "\r\n");
        _ = lines.next();
        while (lines.next()) |line| {
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            if (!std.ascii.eqlIgnoreCase(line[0..colon], name)) continue;
            try testing.expect(found == null);
            found = std.mem.trim(u8, line[colon + 1 ..], " ");
        }
        return found;
    }

    fn fetch(self: *Origin, options: root.FetchOptions, response_buf: []u8) anyerror!root.ClientResponse {
        return self.fetchWith(testing.io, options, response_buf);
    }

    fn fetchWith(self: *Origin, io: Io, options: root.FetchOptions, response_buf: []u8) anyerror!root.ClientResponse {
        var url_buf: [64]u8 = undefined;
        const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/", .{self.server.socket.address.getPort()});
        var with = options;
        with.ssrf_policy.allow_loopback = true;
        return root.fetch(io, testing.allocator, url, with, response_buf);
    }
};

/// Collects a streamed body and what the client said about it beforehand.
const Sink = struct {
    writer: Io.Writer.Allocating,
    codings: ?root.content_coding.Codings = null,

    fn sink(self: *Sink) root.ResponseSink {
        return .{ .ctx = self, .selectWriter = select };
    }

    fn select(ctx: *anyopaque, head: *const root.ResponseHead) anyerror!*Io.Writer {
        const self: *Sink = @ptrCast(@alignCast(ctx));
        self.codings = head.decodes;
        return &self.writer.writer;
    }
};

const Case = struct { []const u8, []const Coding, []const u8 };
const cases = [_]Case{
    .{ "gzip", &.{.gzip}, hello_gz },
    .{ "X-Gzip", &.{.gzip}, hello_gz },
    .{ "deflate", &.{.deflate}, hello_zlib },
    .{ "deflate", &.{.deflate}, hello_raw },
    .{ "br", &.{.br}, hello_br },
    .{ "zstd", &.{.zstd}, hello_zst },
};

test "fetch decodes every coding with every framing, buffered and streamed" {
    for (cases) |case| for (std.enums.values(Framing)) |framing| for ([_]bool{ false, true }) |streamed| {
        var headers_buf: [64]u8 = undefined;
        const headers = try std.fmt.bufPrint(&headers_buf, "Content-Encoding: {s}\r\n", .{case[0]});
        var origin: Origin = undefined;
        try origin.start("200 OK", headers, case[2], framing);
        defer origin.finish();
        var sink: Sink = .{ .writer = .init(testing.allocator) };
        defer sink.writer.deinit();
        var response_buf: [1024]u8 = undefined;
        const response = try origin.fetch(.{
            .content_decoding = .{},
            .response_sink = if (streamed) sink.sink() else null,
        }, &response_buf);
        if (streamed) {
            try testing.expectEqualStrings(hello, sink.writer.written());
            try testing.expectEqual(hello.len, response.streamed_bytes.?);
            try testing.expectEqualSlices(Coding, case[1], sink.codings.?.slice());
        } else {
            try testing.expectEqualStrings(hello, response.body);
        }
        // The headers describe the body as it was sent.
        try testing.expectEqualStrings(case[0], response.getHeader("content-encoding").?);
        if (framing == .fixed) try testing.expectEqual(case[2].len, response.parsed.content_length.?);
        try testing.expectEqualSlices(Coding, case[1], response.decoded.?.codings.slice());
        try testing.expectEqual(case[2].len, response.decoded.?.wire_bytes);
        try testing.expectEqualStrings("gzip, deflate, br, zstd", (try origin.requestHeader("accept-encoding")).?);
    };
}

test "nothing is offered or decoded unless the caller asks for it" {
    for ([_]Framing{ .fixed, .chunked }) |framing| {
        var origin: Origin = undefined;
        try origin.start("200 OK", "Content-Encoding: gzip\r\n", hello_gz, framing);
        defer origin.finish();
        var response_buf: [1024]u8 = undefined;
        const response = try origin.fetch(.{}, &response_buf);
        try testing.expectEqualSlices(u8, hello_gz, response.body);
        try testing.expect(response.decoded == null);
        try testing.expectEqual(null, try origin.requestHeader("accept-encoding"));
    }
}

test "the caller's Accept-Encoding is kept and a range asks for identity" {
    for ([_]struct { http_wire.Header, []const u8 }{
        .{ .{ .name = "accept-encoding", .value = "br;q=0.5" }, "br;q=0.5" },
        .{ .{ .name = "Range", .value = "bytes=0-9" }, "identity" },
    }) |case| {
        var origin: Origin = undefined;
        try origin.start("200 OK", "Content-Encoding: br\r\n", hello_br, .fixed);
        defer origin.finish();
        var response_buf: [1024]u8 = undefined;
        const response = try origin.fetch(.{ .content_decoding = .{}, .headers = &.{case[0]} }, &response_buf);
        try testing.expectEqualStrings(hello, response.body);
        try testing.expectEqualStrings(case[1], (try origin.requestHeader("accept-encoding")).?);
    }
}

test "several codings are removed in reverse order" {
    for ([_][]const u8{
        "Content-Encoding: gzip, identity, br\r\n",
        "Content-Encoding: gzip\r\ncontent-encoding: br\r\n",
    }) |headers| {
        var origin: Origin = undefined;
        // `hello.gz` in a stored brotli meta-block with an empty last one.
        const len = hello_gz.len - 1;
        const wrapped = [_]u8{ @truncate(len << 4), @truncate(len >> 4), @as(u8, @truncate(len >> 12)) | 1 << 4 } ++ hello_gz ++ [_]u8{3};
        try origin.start("200 OK", headers, wrapped, .fixed);
        defer origin.finish();
        var response_buf: [1024]u8 = undefined;
        const response = try origin.fetch(.{ .content_decoding = .{} }, &response_buf);
        try testing.expectEqualStrings(hello, response.body);
        try testing.expectEqualSlices(Coding, &.{ .gzip, .br }, response.decoded.?.codings.slice());
    }
}

test "bodies that cannot be decoded arrive as sent" {
    for ([_]struct { []const u8, []const u8 }{
        .{ "200 OK", "Content-Encoding: compress\r\n" },
        .{ "200 OK", "Content-Encoding: gzip, aes128gcm\r\n" },
        // Whatever the number of codings and the place of the unknown one.
        .{ "200 OK", "Content-Encoding: gzip, gzip, gzip, gzip, custom\r\n" },
        .{ "200 OK", "Content-Encoding: custom, gzip, gzip, gzip, gzip\r\n" },
        .{ "200 OK", "Content-Encoding: gzip, br, gzip, br\r\nContent-Encoding: custom\r\n" },
        .{ "200 OK", "Content-Encoding: gzip, gzip\r\nContent-Encoding: gzip, gzip, gzip\r\nContent-Encoding: gzip, custom, gzip\r\n" },
        .{ "200 OK", "Content-Encoding: identity\r\n" },
        .{ "200 OK", "" },
        .{ "206 Partial Content", "Content-Encoding: gzip\r\nContent-Range: bytes 0-35/36\r\n" },
    }) |case| {
        var origin: Origin = undefined;
        try origin.start(case[0], case[1], hello_gz, .fixed);
        defer origin.finish();
        var response_buf: [1024]u8 = undefined;
        const response = try origin.fetch(.{ .content_decoding = .{} }, &response_buf);
        try testing.expectEqualSlices(u8, hello_gz, response.body);
        try testing.expect(response.decoded == null);
    }
}

test "responses without a body are not decoded" {
    for ([_]struct { http_wire.Method, []const u8, []const u8 }{
        .{ .HEAD, "200 OK", "Content-Length: 36\r\n\r\n" },
        .{ .GET, "204 No Content", "\r\n" },
        .{ .GET, "304 Not Modified", "Content-Length: 36\r\n\r\n" },
    }) |case| for ([_]bool{ false, true }) |streamed| {
        var headers_buf: [128]u8 = undefined;
        var origin: Origin = undefined;
        // `.close` with a body that is the rest of the head.
        const head = try std.fmt.bufPrint(&headers_buf, "Content-Encoding: gzip\r\n{s}", .{case[2][0 .. case[2].len - 2]});
        try origin.start(case[1], head, "", .close);
        defer origin.finish();
        var sink: Sink = .{ .writer = .init(testing.allocator) };
        defer sink.writer.deinit();
        var response_buf: [1024]u8 = undefined;
        const response = try origin.fetch(.{
            .method = case[0],
            .content_decoding = .{},
            .response_sink = if (streamed) sink.sink() else null,
        }, &response_buf);
        try testing.expectEqual(0, response.body.len);
        try testing.expect(response.decoded == null);
        try testing.expectEqualStrings("gzip", response.getHeader("content-encoding").?);
    };
}

test "an empty body with a coding is empty" {
    for (std.enums.values(Framing)) |framing| {
        var origin: Origin = undefined;
        try origin.start("200 OK", "Content-Encoding: gzip\r\n", "", framing);
        defer origin.finish();
        var response_buf: [1024]u8 = undefined;
        const response = try origin.fetch(.{ .content_decoding = .{} }, &response_buf);
        try testing.expectEqual(0, response.body.len);
        try testing.expectEqual(0, response.decoded.?.wire_bytes);
    }
}

test "body limits apply before and after decoding" {
    for ([_]struct { root.FetchOptions, usize, anyerror }{
        // The decoded body is one byte too long, for the limit and the buffer.
        .{ .{ .max_body_bytes = 4 << 20 }, 256 * 1024, error.PayloadTooLarge },
        .{ .{ .max_body_bytes = (4 << 20) - 1, .content_decoding = .{ .max_expansion = 0 } }, 5 << 20, error.PayloadTooLarge },
        .{ .{ .content_decoding = .{ .max_output_bytes = (4 << 20) - 1, .max_expansion = 0 } }, 5 << 20, error.PayloadTooLarge },
        // The body as sent is one byte too long.
        .{ .{ .max_body_bytes = zeros_gz.len - 1 }, 5 << 20, error.PayloadTooLarge },
        .{ .{}, 5 << 20, error.ContentExpansionTooLarge },
    }) |case| for ([_]Framing{ .fixed, .chunked }) |framing| {
        var origin: Origin = undefined;
        try origin.start("200 OK", "Content-Encoding: gzip\r\n", zeros_gz, framing);
        defer origin.finish();
        const response_buf = try testing.allocator.alloc(u8, case[1]);
        defer testing.allocator.free(response_buf);
        var options = case[0];
        if (options.content_decoding == null) options.content_decoding = .{};
        try testing.expectError(case[2], origin.fetch(options, response_buf));
    };
    var origin: Origin = undefined;
    try origin.start("200 OK", "Content-Encoding: gzip\r\n", zeros_gz, .chunked);
    defer origin.finish();
    const response_buf = try testing.allocator.alloc(u8, (4 << 20) + 256);
    defer testing.allocator.free(response_buf);
    const response = try origin.fetch(.{ .max_body_bytes = 4 << 20, .content_decoding = .{ .max_expansion = 0 } }, response_buf);
    try testing.expectEqual(4 << 20, response.body.len);
    try testing.expect(std.mem.allEqual(u8, response.body, 0));
}

test "the received size is limited even when the decoded body is smaller" {
    for ([_]Framing{ .fixed, .chunked, .close }) |framing| for ([_]usize{ hello_gz.len - 1, hello_gz.len }) |limit| {
        comptime std.debug.assert(hello.len < hello_gz.len - 1);
        var origin: Origin = undefined;
        try origin.start("200 OK", "Content-Encoding: gzip\r\n", hello_gz, framing);
        defer origin.finish();
        var response_buf: [1024]u8 = undefined;
        const result = origin.fetch(.{ .max_body_bytes = limit, .content_decoding = .{} }, &response_buf);
        if (limit < hello_gz.len) try testing.expectError(error.PayloadTooLarge, result) else try testing.expectEqualStrings(hello, (try result).body);
    };
}

test "the body limit applies to the text and not between stacked codings" {
    comptime std.debug.assert(stacked.len < stacked_text_bytes - 1 and stacked_text_bytes < stacked_gzip_bytes);
    const repeated: [40][hello.len]u8 = @splat(hello.*);
    const text: []const u8 = @ptrCast(&repeated);
    const Limits = struct { body: u64 = 64 * 1024, buffer: usize = 64 * 1024, coding: u64 = 64 * 1024, fits: bool };
    for ([_]Limits{
        .{ .body = text.len, .fits = true },
        .{ .body = text.len - 1, .fits = false },
        .{ .buffer = text.len, .fits = true },
        .{ .buffer = text.len - 1, .fits = false },
        // The gzip data between the codings has its own limit.
        .{ .coding = stacked_gzip_bytes, .fits = true },
        .{ .coding = stacked_gzip_bytes - 1, .fits = false },
        .{ .body = text.len, .coding = stacked_gzip_bytes - 1, .fits = false },
    }) |limits| for (std.enums.values(Framing)) |framing| for ([_]bool{ false, true }) |streamed| {
        if (streamed and limits.buffer == text.len - 1) continue;
        var origin: Origin = undefined;
        try origin.start("200 OK", "Content-Encoding: gzip, br\r\n", stacked, framing);
        defer origin.finish();
        var sink: Sink = .{ .writer = .init(testing.allocator) };
        defer sink.writer.deinit();
        const head_bytes = std.mem.indexOf(u8, origin.response, "\r\n\r\n").? + 4;
        const response_buf = try testing.allocator.alloc(u8, head_bytes + limits.buffer);
        defer testing.allocator.free(response_buf);
        const result = origin.fetch(.{
            .max_body_bytes = limits.body,
            .content_decoding = .{ .max_output_bytes = limits.coding },
            .response_sink = if (streamed) sink.sink() else null,
        }, response_buf);
        if (limits.fits) {
            const response = try result;
            try testing.expectEqualStrings(text, if (streamed) sink.writer.written() else response.body);
            try testing.expectEqualSlices(Coding, &.{ .gzip, .br }, response.decoded.?.codings.slice());
            try testing.expectEqual(stacked.len, response.decoded.?.wire_bytes);
        } else {
            try testing.expectError(error.PayloadTooLarge, result);
            // The sink gets the text up to the limit and nothing after it.
            if (streamed and limits.coding > stacked_gzip_bytes) try testing.expectEqualStrings(text[0..@intCast(limits.body)], sink.writer.written());
        }
    };
}

test "a text that ends at the limit is still verified" {
    var wrong_crc = hello_gz.*;
    wrong_crc[wrong_crc.len - 8] ^= 1;
    const head = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n";
    for ([_]struct { []const u8, anyerror }{
        .{ &wrong_crc, error.ContentChecksumMismatch },
        .{ hello_gz[0 .. hello_gz.len - 1], error.ContentTruncated },
        .{ hello_gz ++ "x", error.ContentTrailingData },
    }) |case| {
        var message_buf: [128]u8 = undefined;
        var script: Script = .{ .data = try std.fmt.bufPrint(&message_buf, "{s}{s}", .{ head, case[0] }), .size = 4096 };
        var scratch: [1024]u8 = undefined;
        var response_buf: [head.len + hello.len]u8 = undefined;
        try testing.expectError(case[1], root.executeOnTransport(script.transport(), .{ .content_decoding = .{ .gpa = testing.allocator } }, &scratch, &response_buf));
    }
}

test "a body limit of zero permits an empty text only" {
    // An empty stored deflate block, and one with a byte.
    for ([_]struct { []const u8, bool }{ .{ "\x01\x00\x00\xff\xff", true }, .{ "\x01\x01\x00\xfe\xffA", false } }) |case| {
        const head = "HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nConnection: close\r\n\r\n";
        var message_buf: [128]u8 = undefined;
        var script: Script = .{ .data = try std.fmt.bufPrint(&message_buf, "{s}{s}", .{ head, case[0] }), .size = 4096 };
        var scratch: [1024]u8 = undefined;
        var response_buf: [head.len]u8 = undefined;
        const result = root.executeOnTransport(script.transport(), .{ .content_decoding = .{ .gpa = testing.allocator } }, &scratch, &response_buf);
        if (case[1]) try testing.expectEqual(0, (try result).body.len) else try testing.expectError(error.PayloadTooLarge, result);
    }
}

test "damaged bodies fail with the cause" {
    var wrong_crc = hello_gz.*;
    wrong_crc[wrong_crc.len - 8] ^= 1;
    var wrong_type = hello_gz.*;
    wrong_type[10] |= 6;
    for ([_]struct { []const u8, []const u8, anyerror }{
        .{ "gzip", hello_gz[0..30], error.ContentTruncated },
        .{ "gzip", &wrong_crc, error.ContentChecksumMismatch },
        .{ "gzip", &wrong_type, error.ContentCorrupt },
        .{ "gzip", hello, error.ContentCorrupt },
        .{ "br", hello_br ++ "x", error.ContentTrailingData },
        .{ "zstd", @embedFile("testdata/wide.zst"), error.ContentWindowTooLarge },
        .{ "gzip, gzip, gzip, gzip", hello_gz, error.TooManyContentEncodings },
        .{ "gzip, br\r\nContent-Encoding: gzip, br, br", hello_gz, error.TooManyContentEncodings },
    }) |case| for ([_]Framing{ .fixed, .chunked }) |framing| for ([_]bool{ false, true }) |streamed| {
        var headers_buf: [64]u8 = undefined;
        const headers = try std.fmt.bufPrint(&headers_buf, "Content-Encoding: {s}\r\n", .{case[0]});
        var origin: Origin = undefined;
        try origin.start("200 OK", headers, case[1], framing);
        defer origin.finish();
        var sink: Sink = .{ .writer = .init(testing.allocator) };
        defer sink.writer.deinit();
        var response_buf: [1024]u8 = undefined;
        try testing.expectError(case[2], origin.fetch(.{
            .content_decoding = .{},
            .response_sink = if (streamed) sink.sink() else null,
        }, &response_buf));
    };
}

test "trailing data can be skipped" {
    var origin: Origin = undefined;
    try origin.start("200 OK", "Content-Encoding: gzip\r\n", hello_gz ++ "garbage", .chunked);
    defer origin.finish();
    var response_buf: [1024]u8 = undefined;
    const response = try origin.fetch(.{ .content_decoding = .{ .trailing_data = .ignore } }, &response_buf);
    try testing.expectEqualStrings(hello, response.body);
    try testing.expectEqual(hello_gz.len + 7, response.decoded.?.wire_bytes);
}

/// In-memory transport that returns `size` bytes per read.
const Script = struct {
    data: []const u8,
    size: usize,
    /// Cancels the exchange when a read has returned the end of the stream.
    cancel_at_end: bool = false,
    ended: bool = false,
    checks: usize = 0,

    fn transport(self: *Script) root.Transport {
        return .{ .ctx = self, .writeAllFn = write, .readFn = read, .checkActiveFn = checkActive };
    }

    fn checkActive(ctx: *anyopaque) anyerror!void {
        const self: *Script = @ptrCast(@alignCast(ctx));
        self.checks += 1;
        if (self.cancel_at_end and self.ended) return error.Canceled;
    }

    fn write(_: *anyopaque, _: []const u8) anyerror!void {}

    fn read(ctx: *anyopaque, buf: []u8) anyerror!usize {
        const self: *Script = @ptrCast(@alignCast(ctx));
        const n = @min(buf.len, self.size, self.data.len);
        @memcpy(buf[0..n], self.data[0..n]);
        self.data = self.data[n..];
        if (n == 0) self.ended = true;
        return n;
    }
};

test "a cancellation after the last output is reported" {
    // The read that finds the end of the stream follows the gzip footer. After
    // that of an empty body the decoder has no more work, and no more checks.
    const head = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n";
    for ([_][2][]const u8{ .{ head ++ hello_gz, hello }, .{ head, "" } }) |case| for ([_]bool{ false, true }) |cancel| {
        var script: Script = .{ .data = case[0], .size = 4096, .cancel_at_end = cancel };
        var scratch: [1024]u8 = undefined;
        var response_buf: [1024]u8 = undefined;
        const result = root.executeOnTransport(script.transport(), .{ .content_decoding = .{ .gpa = testing.allocator } }, &scratch, &response_buf);
        if (cancel) try testing.expectError(error.Canceled, result) else try testing.expectEqualStrings(case[1], (try result).body);
        try testing.expect(script.ended);
    };
}

test "activity is checked while received data gives no output" {
    // An empty gzip member and 8 MiB of zero padding, in 128 KiB runs of zstd.
    const runs = 64;
    const member = [_]u8{ 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255, 3, 0 } ++ @as([8]u8, @splat(0));
    const run = [_]u8{ 0x02, 0x00, 0x10, 0 };
    const body = "\x28\xb5\x2f\xfd\x00\x38" ++ [_]u8{ member.len << 3, 0, 0 } ++ member ++ @as([4 * runs]u8, @bitCast(@as([runs][4]u8, @splat(run)))) ++ "\x01\x00\x00";
    const message = std.fmt.comptimePrint("HTTP/1.1 200 OK\r\nContent-Encoding: gzip, zstd\r\nContent-Length: {d}\r\n\r\n", .{body.len}) ++ body;
    var script: Script = .{ .data = message, .size = 4096 };
    var scratch: [1024]u8 = undefined;
    var response_buf: [1024]u8 = undefined;
    const response = try root.executeOnTransport(script.transport(), .{
        .content_decoding = .{ .gpa = testing.allocator, .options = .{ .max_expansion = 0 } },
    }, &scratch, &response_buf);
    try testing.expectEqual(0, response.body.len);
    try testing.expectEqual(body.len, response.decoded.?.wire_bytes);
    try testing.expect(script.checks > runs);
}

/// `testing.io` with a clock that a test can move forward.
const Clock = struct {
    var vtable: Io.VTable = undefined;
    var ahead_ns: std.atomic.Value(i64) = .init(0);

    fn init() Io {
        vtable = testing.io.vtable.*;
        vtable.now = now;
        ahead_ns.store(0, .monotonic);
        return .{ .userdata = testing.io.userdata, .vtable = &vtable };
    }

    fn now(userdata: ?*anyopaque, clock: Io.Clock) Io.Timestamp {
        const real = testing.io.vtable.now(userdata, clock);
        return .{ .nanoseconds = real.nanoseconds + ahead_ns.load(.monotonic) };
    }
};

/// Writer that holds the first piece of a body until the exchange has to end,
/// as slow decoding of received data would.
const Holding = struct {
    writer: Io.Writer,
    until: enum { canceled, clock },
    entered: Io.Event = .unset,
    /// The exchange had to end while the writer held the piece.
    due: bool = false,
    written: usize = 0,

    /// Ends a test that would otherwise wait forever.
    const patience: Io.Clock.Duration = .{ .raw = .fromSeconds(60), .clock = .awake };

    fn init(until: @FieldType(Holding, "until")) Holding {
        return .{ .writer = .{ .buffer = &.{}, .vtable = &.{ .drain = drain } }, .until = until };
    }

    fn sink(self: *Holding) root.ResponseSink {
        return .{ .ctx = self, .selectWriter = select };
    }

    fn select(ctx: *anyopaque, _: *const root.ResponseHead) anyerror!*Io.Writer {
        const self: *Holding = @ptrCast(@alignCast(ctx));
        return &self.writer;
    }

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const self: *Holding = @alignCast(@fieldParentPtr("writer", w));
        const io = testing.io;
        const n = Io.Writer.countSplat(data, splat);
        const first = self.written == 0;
        self.written += n;
        if (!first) return n;
        self.entered.set(io);
        switch (self.until) {
            // Leaves the request pending for the client to notice.
            .canceled => {
                const start = Io.Clock.awake.now(io);
                while (start.durationTo(Io.Clock.awake.now(io)).nanoseconds < patience.raw.nanoseconds) {
                    io.checkCancel() catch {
                        io.recancel();
                        self.due = true;
                        break;
                    };
                    std.atomic.spinLoopHint();
                }
            },
            // Only the clock tells: the caller of the exchange still waits.
            .clock => {
                Clock.ahead_ns.store(2 * std.time.ns_per_hour, .monotonic);
                self.due = true;
            },
        }
        return n;
    }

    /// Nothing was decoded after the exchange had to end.
    fn expectStopped(self: *const Holding) !void {
        try testing.expect(self.entered.isSet());
        try testing.expect(self.due);
        try testing.expectEqual(1, self.written);
    }
};

test "fetch ends at the total timeout while it decodes received data" {
    for ([_]struct { Holding, u32 }{
        // Ample time to reach the sink, which then waits for the real timeout.
        .{ .init(.canceled), 3_000 },
        .{ .init(.clock), std.time.ms_per_hour },
    }) |case| {
        var holding = case[0];
        var origin: Origin = undefined;
        try origin.start("200 OK", "Content-Encoding: gzip\r\n", hello_gz, .fixed);
        defer origin.finish();
        var response_buf: [1024]u8 = undefined;
        const result = origin.fetchWith(Clock.init(), .{
            .content_decoding = .{},
            .response_sink = holding.sink(),
            .total_timeout_ms = case[1],
        }, &response_buf);
        try holding.expectStopped();
        try testing.expectError(error.TotalTimeout, result);
    }
}

test "canceling the caller ends a fetch that decodes received data" {
    const io = testing.io;
    var holding: Holding = .init(.canceled);
    var origin: Origin = undefined;
    try origin.start("200 OK", "Content-Encoding: gzip\r\n", hello_gz, .fixed);
    defer origin.finish();
    var response_buf: [1024]u8 = undefined;
    var task = try io.concurrent(Origin.fetch, .{ &origin, root.FetchOptions{
        .content_decoding = .{},
        .response_sink = holding.sink(),
        .total_timeout_ms = 0,
        .read_timeout_ms = 0,
    }, &response_buf });
    const entered = holding.entered.waitTimeout(io, .{ .duration = Holding.patience });
    const result = task.cancel(io);
    try entered;
    try holding.expectStopped();
    try testing.expectError(error.Canceled, result);
}

test "an origin that nobody connects to can be finished" {
    var origin: Origin = undefined;
    try origin.start("200 OK", "", "", .fixed);
    origin.finish();
}

test "a connection that ends early is incomplete and not a coding error" {
    const head = std.fmt.comptimePrint("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {d}\r\n\r\n", .{hello_gz.len});
    for (0..hello_gz.len) |sent| for ([_]usize{ 1, 4096 }) |size| {
        var script: Script = .{ .data = (head ++ hello_gz)[0 .. head.len + sent], .size = size };
        var scratch: [1024]u8 = undefined;
        var response_buf: [1024]u8 = undefined;
        try testing.expectError(error.Incomplete, root.executeOnTransport(script.transport(), .{
            .content_decoding = .{ .gpa = testing.allocator },
        }, &scratch, &response_buf));
    };
}

test "a response head can be decoded later" {
    const message = std.fmt.comptimePrint("HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\nContent-Length: {d}\r\n\r\n", .{hello_zst.len}) ++ hello_zst;
    for ([_]usize{ 1, 90, 4096 }) |size| {
        var script: Script = .{ .data = message, .size = size };
        const decoding: root.ContentDecoding = .{ .gpa = testing.allocator };
        var scratch: [1024]u8 = undefined;
        var head_buf: [1024]u8 = undefined;
        var head = try root.readResponseHeadOnTransport(script.transport(), .{ .content_decoding = decoding }, &scratch, &head_buf);
        var body_buf: [64]u8 = undefined;
        var writer: Io.Writer = .fixed(&body_buf);
        const body = try head.writeDecodedBodyTo(script.transport(), &writer, &scratch, 64, decoding);
        try testing.expectEqualStrings(hello, writer.buffered());
        try testing.expectEqual(hello.len, body.written);
        try testing.expectEqual(hello_zst.len, body.decoded.?.wire_bytes);
        try testing.expectError(error.BodyAlreadyRead, head.writeDecodedBodyTo(script.transport(), &writer, &scratch, 64, decoding));
    }
}

fn exchange(gpa: std.mem.Allocator) !void {
    const message = std.fmt.comptimePrint("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {d}\r\n\r\n", .{hello_gz.len}) ++ hello_gz;
    var script: Script = .{ .data = message, .size = 4096 };
    var scratch: [1024]u8 = undefined;
    var response_buf: [1024]u8 = undefined;
    const response = try root.executeOnTransport(script.transport(), .{ .content_decoding = .{ .gpa = gpa } }, &scratch, &response_buf);
    try testing.expectEqualStrings(hello, response.body);
}

test "allocation failures are reported and leak nothing" {
    try testing.checkAllAllocationFailures(testing.allocator, exchange, .{});
}
