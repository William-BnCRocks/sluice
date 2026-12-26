const std = @import("std");
const frame = @import("h3_frame.zig");
const h3 = @import("h3_session.zig");
const qpack = @import("qpack.zig");
const testing = std.testing;
const gpa = testing.allocator;
const Connection = h3.Connection;
const ErrorCode = h3.ErrorCode;
const Field = h3.Field;

/// Client control stream and first request stream, then the server's.
const client_control = 2;
const client_encoder = 6;
const client_decoder = 10;
const server_control = 3;
const server_encoder = 7;
const server_decoder = 11;

const get_fields = [_]Field{
    .{ .name = ":method", .value = "GET" },
    .{ .name = ":scheme", .value = "https" },
    .{ .name = ":authority", .value = "example.com" },
    .{ .name = ":path", .value = "/a" },
};
const ok_fields = [_]Field{.{ .name = ":status", .value = "200" }};

/// Octets of one stream under construction.
const Wire = struct {
    storage: [96 * 1024]u8 = undefined,
    len: usize = 0,

    fn bytes(wire: *const Wire) []const u8 {
        return wire.storage[0..wire.len];
    }

    fn raw(wire: *Wire, octets: []const u8) *Wire {
        @memcpy(wire.storage[wire.len..][0..octets.len], octets);
        wire.len += octets.len;
        return wire;
    }

    fn varint(wire: *Wire, value: u62) *Wire {
        wire.len += frame.encodeVarint(value, wire.storage[wire.len..]);
        return wire;
    }

    fn head(wire: *Wire, frame_type: u62, len: usize) *Wire {
        return wire.varint(frame_type).varint(@intCast(len));
    }

    fn frameOf(wire: *Wire, frame_type: u62, payload: []const u8) *Wire {
        return wire.head(frame_type, payload.len).raw(payload);
    }

    fn data(wire: *Wire, payload: []const u8) *Wire {
        return wire.frameOf(0x00, payload);
    }

    fn headers(wire: *Wire, fields: []const Field) *Wire {
        var section: [80 * 1024]u8 = undefined;
        section[0..2].* = qpack.section_prefix;
        var len: usize = 2;
        for (fields) |field| len += qpack.encodeField(field, section[len..]);
        return wire.frameOf(0x01, section[0..len]);
    }
};

/// Everything that a connection reported, as text. Neighbouring body pieces are
/// joined, and a body that proves too long is left out, so the log does not
/// depend on how the input was cut.
const Log = struct {
    text: std.ArrayList(u8) = .empty,
    in_body: bool = false,
    body_start: usize = 0,

    fn deinit(log: *Log) void {
        log.text.deinit(gpa);
    }

    fn print(log: *Log, comptime format: []const u8, args: anytype) !void {
        if (log.in_body) try log.text.append(gpa, '\n');
        log.in_body = false;
        try log.text.print(gpa, format ++ "\n", args);
    }

    fn add(log: *Log, event: h3.Event) !void {
        switch (event) {
            .field => |field| try log.print("{d} {t} {s}: {s}", .{ field.stream, field.section, field.name, field.value }),
            .section_end => |end| try log.print("{d} {t} end{s}", .{ end.stream, end.section, if (end.informational) " 1xx" else "" }),
            .data => |data| {
                if (!log.in_body) {
                    log.body_start = log.text.items.len;
                    try log.text.print(gpa, "{d} data ", .{data.stream});
                }
                log.in_body = true;
                try log.text.appendSlice(gpa, data.bytes);
            },
            .end => |end| try log.print("{d} end", .{end.stream}),
            .section_too_large => |refused| try log.print("{d} section too large", .{refused.stream}),
            .stream_error => |failed| {
                if (log.in_body) log.text.shrinkRetainingCapacity(log.body_start);
                log.in_body = false;
                try log.print("{d} error {t}", .{ failed.stream, failed.code });
            },
            .stop_sending => |unwanted| try log.print("{d} stop {t}", .{ unwanted.stream, unwanted.code }),
            .settings => try log.print("settings", .{}),
            .goaway => |goaway| try log.print("goaway {d}", .{goaway.id}),
        }
    }

    /// Passes `bytes` to the connection in pieces of `step` octets. A failed
    /// connection ends the log.
    fn feed(log: *Log, conn: *Connection, stream: h3.StreamId, bytes: []const u8, fin: bool, step: usize) !void {
        var rest = bytes;
        while (true) {
            const piece = rest[0..@min(step, rest.len)];
            rest = rest[piece.len..];
            var incoming = conn.receive(0, stream, piece, fin and rest.len == 0);
            var data_octets: usize = 0;
            while (incoming.next()) |maybe| {
                const event = maybe orelse break;
                if (event == .data) data_octets += event.data.bytes.len;
                try log.add(event);
            } else |_| {
                try log.print("connection error {t}", .{conn.failure.?});
                // The failure is final.
                var after = conn.receive(0, stream, "x", false);
                try testing.expectError(error.ConnectionError, after.next());
                return;
            }
            try testing.expectEqual(data_octets, incoming.data_octets);
            if (rest.len == 0) return;
        }
    }

    fn expect(log: *Log, expected: []const u8) !void {
        if (log.in_body) try log.text.append(gpa, '\n');
        log.in_body = false;
        try testing.expectEqualStrings(expected, log.text.items);
        log.text.clearRetainingCapacity();
    }
};

const Input = struct { stream: h3.StreamId, bytes: []const u8, fin: bool = false };

fn expectLog(role: h3.Role, options: h3.Options, inputs: []const Input, expected: []const u8) !void {
    // Every way to cut the input must give the same events. Long inputs are not
    // worth all the small steps.
    var total: usize = 0;
    for (inputs) |input| total += input.bytes.len;
    const steps: []const usize = if (total > 4096) &.{ 1000, std.math.maxInt(usize) } else &.{ 1, 2, 3, 5, 7, 16, std.math.maxInt(usize) };
    for (steps) |step| {
        const conn = try Connection.create(gpa, role, options);
        defer conn.destroy();
        conn.bind(if (role == .server) 3 else 2, if (role == .server) 7 else 6, if (role == .server) 11 else 10);
        if (role == .client) try conn.sendRequest(0, &get_fields, true);
        var log: Log = .{};
        defer log.deinit();
        for (inputs) |input| {
            try log.feed(conn, input.stream, input.bytes, input.fin, step);
            if (conn.failure != null) break;
        }
        try log.expect(expected);
    }
}

fn expectRequest(bytes: []const u8, expected: []const u8) !void {
    try expectLog(.server, .{}, &.{.{ .stream = 0, .bytes = bytes, .fin = true }}, expected);
}

fn expectFailure(role: h3.Role, stream: h3.StreamId, bytes: []const u8, fin: bool, code: ErrorCode) !void {
    for ([_]usize{ 1, 3, std.math.maxInt(usize) }) |step| {
        const conn = try Connection.create(gpa, role, .{});
        defer conn.destroy();
        if (role == .client) {
            conn.bind(client_control, client_encoder, client_decoder);
            try conn.sendRequest(0, &get_fields, true);
        }
        var log: Log = .{};
        defer log.deinit();
        try log.feed(conn, stream, bytes, fin, step);
        testing.expectEqual(code, conn.failure orelse return error.TestExpectedError) catch |err| {
            std.debug.print("input {x}\n", .{bytes[0..@min(bytes.len, 64)]});
            return err;
        };
    }
}

test "a request without a body" {
    var wire: Wire = .{};
    try expectRequest(wire.headers(&get_fields).bytes(),
        \\0 head :method: GET
        \\0 head :scheme: https
        \\0 head :authority: example.com
        \\0 head :path: /a
        \\0 head end
        \\0 end
        \\
    );
}

test "a request with a body, trailers and unknown frames in between" {
    var wire: Wire = .{};
    _ = wire.frameOf(0x21, "grease").headers(&[_]Field{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "example.com" },
        .{ .name = ":path", .value = "/b" },
        .{ .name = "content-length", .value = "11" },
        .{ .name = "x-note", .value = "a longer value, which is Huffman coded" },
    });
    _ = wire.data("hello").frameOf(0x1f * 1000 + 0x21, "").data("").data(" world");
    _ = wire.frameOf(0x40, "more").headers(&.{.{ .name = "x-sum", .value = "7" }}).frameOf(0x21, "end");
    try expectRequest(wire.bytes(),
        \\0 head :method: POST
        \\0 head :scheme: https
        \\0 head :authority: example.com
        \\0 head :path: /b
        \\0 head content-length: 11
        \\0 head x-note: a longer value, which is Huffman coded
        \\0 head end
        \\0 data hello world
        \\0 trailers x-sum: 7
        \\0 trailers end
        \\0 end
        \\
    );
}

test "a response after informational ones" {
    var wire: Wire = .{};
    _ = wire.headers(&.{ .{ .name = ":status", .value = "103" }, .{ .name = "link", .value = "</a>" } });
    _ = wire.headers(&.{.{ .name = ":status", .value = "100" }});
    _ = wire.headers(&.{ .{ .name = ":status", .value = "200" }, .{ .name = "content-length", .value = "2" } });
    _ = wire.data("ok");
    try expectLog(.client, .{}, &.{.{ .stream = 0, .bytes = wire.bytes(), .fin = true }},
        \\0 head :status: 103
        \\0 head link: </a>
        \\0 head end 1xx
        \\0 head :status: 100
        \\0 head end 1xx
        \\0 head :status: 200
        \\0 head content-length: 2
        \\0 head end
        \\0 data ok
        \\0 end
        \\
    );
}

test "a HEAD response announces a length without a body" {
    const conn = try Connection.create(gpa, .client, .{});
    defer conn.destroy();
    var fields = get_fields;
    fields[0].value = "HEAD";
    try conn.sendRequest(0, &fields, true);
    var log: Log = .{};
    defer log.deinit();
    var wire: Wire = .{};
    try log.feed(conn, 0, wire.headers(&.{ .{ .name = ":status", .value = "200" }, .{ .name = "content-length", .value = "9" } }).bytes(), true, 4);
    try log.expect("0 head :status: 200\n0 head content-length: 9\n0 head end\n0 end\n");
}

test "frames that break the connection on a request stream" {
    var get: Wire = .{};
    _ = get.headers(&get_fields);
    var trailers: Wire = .{};
    _ = trailers.raw(get.bytes()).headers(&.{.{ .name = "a", .value = "b" }});
    const Case = struct { []const u8, []const u8, bool, ErrorCode };
    for ([_]Case{
        // Out of order (RFC 9114 Section 4.1).
        .{ "", "\x00\x01x", false, .frame_unexpected },
        .{ "", "\x00\x00", false, .frame_unexpected },
        .{ trailers.bytes(), "\x00\x01x", false, .frame_unexpected },
        .{ trailers.bytes(), "\x01\x02\x00\x00", false, .frame_unexpected },
        // Control stream frames and HTTP/2 frames.
        .{ "", "\x03\x01\x00", false, .frame_unexpected },
        .{ "", "\x04\x00", false, .frame_unexpected },
        .{ "", "\x07\x01\x00", false, .frame_unexpected },
        .{ "", "\x0d\x01\x00", false, .frame_unexpected },
        .{ "", "\x80\x0f\x07\x00\x01\x00", false, .frame_unexpected },
        .{ "", "\x80\x0f\x07\x01\x01\x00", false, .frame_unexpected },
        .{ get.bytes(), "\x02\x00", false, .frame_unexpected },
        .{ get.bytes(), "\x06\x00", false, .frame_unexpected },
        .{ get.bytes(), "\x08\x00", false, .frame_unexpected },
        .{ get.bytes(), "\x09\x00", false, .frame_unexpected },
        // Only a server may promise.
        .{ get.bytes(), "\x05\x03\x00\x00\x00", false, .frame_unexpected },
        // The stream ends inside a frame (Section 7.1).
        .{ "", "\x01", true, .frame_error },
        .{ "", "\x41", true, .frame_error },
        .{ "", "\x01\x40", true, .frame_error },
        .{ "", "\x01\x03", true, .frame_error },
        .{ "", "\x01\x03\x00", true, .frame_error },
        .{ "", "\x01\x03\x00\x00", true, .frame_error },
        .{ "", "\x01\x05\x00\x00\x51", true, .frame_error },
        .{ "", "\x21\x02x", true, .frame_error },
        .{ get.bytes(), "\x00\x02x", true, .frame_error },
        // Field sections that cannot be decoded.
        .{ "", "\x01\x00", false, .qpack_decompression_failed },
        .{ "", "\x01\x01\x00", false, .qpack_decompression_failed },
        .{ "", "\x01\x03\x02\x00\x80", false, .qpack_decompression_failed },
        .{ "", "\x01\x03\x00\x00\x80", false, .qpack_decompression_failed },
        .{ "", "\x01\x03\x00\x00\x10", false, .qpack_decompression_failed },
        .{ "", "\x01\x04\x00\x00\x40\x00", false, .qpack_decompression_failed },
        .{ "", "\x01\x04\x00\x00\x00\x00", false, .qpack_decompression_failed },
        .{ "", "\x01\x03\x00\x80\xd1", false, .qpack_decompression_failed },
        .{ "", "\x01\x04\x00\x00\xff\x24", false, .qpack_decompression_failed },
        .{ "", "\x01\x03\x00\x00\x51", false, .qpack_decompression_failed },
        .{ "", "\x01\x06\x00\x00\x51\x04ab", false, .qpack_decompression_failed },
        .{ "", "\x01\x06\x00\x00\x51\x82\x1f\xff", false, .qpack_decompression_failed },
        .{ get.bytes(), "\x01\x00", false, .qpack_decompression_failed },
    }) |case| {
        var wire: Wire = .{};
        try expectFailure(.server, 0, wire.raw(case[0]).raw(case[1]).bytes(), case[2], case[3]);
    }
    // A client never allowed a push.
    try expectFailure(.client, 0, "\x05\x03\x00\x00\x00", false, .id_error);
}

test "malformed messages cost only their stream" {
    const base = get_fields;
    const Case = struct { fields: []const Field, body: []const u8 = "", trailers: []const Field = &.{}, code: ErrorCode = .message_error };
    for ([_]Case{
        .{ .fields = base[0..3] },
        .{ .fields = &(base ++ .{Field{ .name = ":path", .value = "/b" }}) },
        .{ .fields = &(base ++ .{Field{ .name = ":status", .value = "200" }}) },
        .{ .fields = &(base ++ .{Field{ .name = ":unknown", .value = "1" }}) },
        .{ .fields = &(base ++ .{Field{ .name = "Upper", .value = "1" }}) },
        .{ .fields = &(base ++ .{Field{ .name = "connection", .value = "close" }}) },
        .{ .fields = &(base ++ .{Field{ .name = "transfer-encoding", .value = "chunked" }}) },
        .{ .fields = &(base ++ .{Field{ .name = "te", .value = "gzip" }}) },
        .{ .fields = &(base ++ .{Field{ .name = "a", .value = "b\nc" }}) },
        .{ .fields = &(base[0..3].* ++ .{Field{ .name = "a", .value = "b" }} ++ base[3..4].*) },
        .{ .fields = &(base ++ .{Field{ .name = "content-length", .value = "3" }}), .body = "ab" },
        .{ .fields = &(base ++ .{Field{ .name = "content-length", .value = "3" }}), .body = "abcd" },
        .{ .fields = &(base ++ .{Field{ .name = "content-length", .value = "3" }}) },
        .{ .fields = &(base ++ .{Field{ .name = "content-length", .value = "+3" }}), .body = "abc" },
        .{ .fields = &base, .trailers = &.{.{ .name = ":path", .value = "/" }} },
        .{ .fields = &base, .trailers = &.{.{ .name = "Upper", .value = "/" }} },
        // The stream ends without a request.
        .{ .fields = &.{}, .code = .request_incomplete },
    }) |case| {
        var wire: Wire = .{};
        _ = wire.frameOf(0x21, "");
        if (case.fields.len > 0) _ = wire.headers(case.fields);
        if (case.body.len > 0) _ = wire.data(case.body);
        if (case.trailers.len > 0) _ = wire.headers(case.trailers);
        for ([_]usize{ 1, 4, 10_000 }) |step| {
            const conn = try Connection.create(gpa, .server, .{ .request_streams_max = 2 });
            defer conn.destroy();
            var log: Log = .{};
            defer log.deinit();
            try log.feed(conn, 0, wire.bytes(), true, step);
            var last: [64]u8 = undefined;
            const line = try std.fmt.bufPrint(&last, "0 error {t}\n", .{case.code});
            try testing.expect(std.mem.endsWith(u8, log.text.items, line));
            // Nothing else is reported for it, whatever follows.
            log.text.clearRetainingCapacity();
            try log.feed(conn, 0, "\x05\x00\x00", true, step);
            try log.expect("");
            try testing.expectError(error.StreamClosed, conn.sendResponse(0, &ok_fields, true));
            // Another request is served as usual.
            var good: Wire = .{};
            try log.feed(conn, 4, good.headers(&base).bytes(), true, step);
            try testing.expect(std.mem.endsWith(u8, log.text.items, "4 end\n"));
        }
    }
}

test "a response that ends without a head is malformed" {
    try expectLog(.client, .{}, &.{.{ .stream = 0, .bytes = "", .fin = true }}, "0 error message_error\n");
}

test "after CONNECT only DATA may follow" {
    const fields = [_]Field{ .{ .name = ":method", .value = "CONNECT" }, .{ .name = ":authority", .value = "example.com:443" } };
    var wire: Wire = .{};
    _ = wire.headers(&fields).data("x").headers(&.{.{ .name = "a", .value = "b" }});
    try expectFailure(.server, 0, wire.bytes(), false, .frame_unexpected);
}

test "streams that a peer may not open" {
    // A server-initiated bidirectional stream, and streams of our own kind.
    try expectFailure(.client, 1, "\x00", false, .stream_creation_error);
    try expectFailure(.server, 1, "\x00", false, .stream_creation_error);
    try expectFailure(.server, 3, "\x00", false, .stream_creation_error);
    try expectFailure(.client, 2, "\x00", false, .stream_creation_error);
    // Push streams.
    try expectFailure(.server, 2, "\x01\x00", false, .stream_creation_error);
    try expectFailure(.client, 3, "\x01\x00", false, .id_error);
}

test "the control stream" {
    const settings = "\x00\x04\x00";
    const Case = struct { h3.Role, []const u8, bool, ErrorCode };
    for ([_]Case{
        // Any frame before SETTINGS (RFC 9114 Section 6.2.1), even one to ignore.
        .{ .server, "\x00\x07\x01\x00", false, .missing_settings },
        .{ .server, "\x00\x21\x00", false, .missing_settings },
        .{ .server, "\x00\x00\x00", false, .missing_settings },
        .{ .server, settings ++ "\x04\x00", false, .frame_unexpected },
        // Request stream frames and HTTP/2 frames.
        .{ .server, settings ++ "\x00\x00", false, .frame_unexpected },
        .{ .server, settings ++ "\x01\x00", false, .frame_unexpected },
        .{ .client, settings ++ "\x05\x00", false, .frame_unexpected },
        .{ .server, settings ++ "\x02\x00", false, .frame_unexpected },
        .{ .server, settings ++ "\x06\x00", false, .frame_unexpected },
        .{ .server, settings ++ "\x08\x00", false, .frame_unexpected },
        .{ .server, settings ++ "\x09\x00", false, .frame_unexpected },
        // SETTINGS contents.
        .{ .server, "\x00\x04\x01\x06", false, .frame_error },
        .{ .server, "\x00\x04\x02\x06\x40", false, .frame_error },
        .{ .server, "\x00\x04\x01\x40", false, .frame_error },
        .{ .server, "\x00\x04\x02\x00\x00", false, .settings_error },
        .{ .server, "\x00\x04\x02\x02\x00", false, .settings_error },
        .{ .server, "\x00\x04\x02\x03\x01", false, .settings_error },
        .{ .server, "\x00\x04\x02\x04\x01", false, .settings_error },
        .{ .server, "\x00\x04\x02\x05\x01", false, .settings_error },
        .{ .server, "\x00\x04\x04\x06\x01\x06\x01", false, .settings_error },
        .{ .server, "\x00\x04\x06\x40\x40\x00\x40\x40\x00", false, .settings_error },
        .{ .server, "\x00\x04\x02\x08\x02", false, .settings_error },
        .{ .server, "\x00\x04\x02\x33\x02", false, .settings_error },
        // GOAWAY: no ID, extra octets, a growing ID, not a request ID.
        .{ .server, settings ++ "\x07\x00", false, .frame_error },
        .{ .server, settings ++ "\x07\x02\x00\x00", false, .frame_error },
        .{ .server, settings ++ "\x07\x01\x40", false, .frame_error },
        .{ .server, settings ++ "\x07\x09", false, .frame_error },
        .{ .server, settings ++ "\x07\x44\x00", false, .frame_error },
        .{ .server, settings ++ "\x07\x44\x01", false, .excessive_load },
        .{ .server, settings ++ "\x07\x01\x04\x07\x01\x08", false, .id_error },
        .{ .client, settings ++ "\x07\x01\x04\x07\x01\x08", false, .id_error },
        .{ .client, settings ++ "\x07\x01\x05", false, .id_error },
        // MAX_PUSH_ID may not shrink and comes from clients only.
        .{ .server, settings ++ "\x0d\x01\x05\x0d\x01\x04", false, .id_error },
        .{ .server, settings ++ "\x0d\x00", false, .frame_error },
        .{ .client, settings ++ "\x0d\x01\x05", false, .frame_unexpected },
        // There is no push to cancel or to prioritize.
        .{ .server, settings ++ "\x03\x01\x00", false, .id_error },
        .{ .client, settings ++ "\x03\x01\x00", false, .id_error },
        .{ .server, settings ++ "\x80\x0f\x07\x01\x01\x00", false, .id_error },
        .{ .client, settings ++ "\x80\x0f\x07\x01\x01\x00", false, .frame_unexpected },
        .{ .client, settings ++ "\x80\x0f\x07\x00\x01\x00", false, .frame_unexpected },
        // PRIORITY_UPDATE names a request.
        .{ .server, settings ++ "\x80\x0f\x07\x00\x00", false, .frame_error },
        .{ .server, settings ++ "\x80\x0f\x07\x00\x01\x40", false, .frame_error },
        .{ .server, settings ++ "\x80\x0f\x07\x00\x01\x02", false, .id_error },
        .{ .server, settings ++ "\x80\x0f\x07\x00\x04\x01u=1", false, .id_error },
        // The stream must stay open.
        .{ .server, "\x00", true, .closed_critical_stream },
        .{ .server, settings, true, .closed_critical_stream },
        .{ .client, settings, true, .closed_critical_stream },
        .{ .server, "\x02", true, .closed_critical_stream },
        .{ .server, "\x03", true, .closed_critical_stream },
        // QPACK streams.
        .{ .server, "\x02\x21", false, .qpack_encoder_stream_error },
        // An instruction that is cut but already refers to too much.
        .{ .server, "\x02\x3f", true, .closed_critical_stream },
        .{ .server, "\x02\x3f\xe1\x1f", false, .qpack_encoder_stream_error },
        .{ .server, "\x02\xc0\x00", false, .qpack_encoder_stream_error },
        .{ .client, "\x02\x00", false, .qpack_encoder_stream_error },
        .{ .server, "\x03\x80", false, .qpack_decoder_stream_error },
        .{ .client, "\x03\x01", false, .qpack_decoder_stream_error },
        .{ .client, "\x03\x7f\xc1\xff\xff\xff\xff\xff\xff\xff\x3f", false, .qpack_decoder_stream_error },
    }) |case| try expectFailure(case[0], if (case[0] == .server) 2 else 3, case[1], case[2], case[3]);
}

test "settings are kept and unknown ones ignored" {
    const conn = try Connection.create(gpa, .server, .{});
    defer conn.destroy();
    var log: Log = .{};
    defer log.deinit();
    var payload: Wire = .{};
    _ = payload.varint(0x06).varint(1024).varint(0x01).varint(4096).varint(0x07).varint(16).varint(0x33).varint(1);
    _ = payload.varint(0x1f * 9 + 0x21).varint(frame.varint_max);
    var wire: Wire = .{};
    try log.feed(conn, 2, wire.varint(0).frameOf(0x04, payload.bytes()).bytes(), false, 1);
    try log.expect("settings\n");
    try testing.expectEqual(h3.PeerSettings{
        .max_field_section_size = 1024,
        .qpack_max_table_capacity = 4096,
        .qpack_blocked_streams = 16,
        .h3_datagram = 1,
    }, conn.peer_settings);
    // We never use the peer's table, whatever its size: the first request octets
    // after our own SETTINGS refer to nothing dynamic. Its other frames pass.
    var rest: Wire = .{};
    _ = rest.frameOf(0x07, "\x40\x64").frameOf(0x07, "\x08").frameOf(0x0d, "\x05").frameOf(0x0d, "\x05");
    _ = rest.frameOf(0xf0700, "\x00u=1").frameOf(0xf0700, "\x04").frameOf(0x40, "unknown").frameOf(0x21, "");
    try log.feed(conn, 2, rest.bytes(), false, 2);
    try log.expect("goaway 100\ngoaway 8\n");
}

test "unidirectional streams of unknown types are ignored" {
    try expectLog(.server, .{}, &.{
        .{ .stream = 2, .bytes = "\x21anything" },
        .{ .stream = 6, .bytes = "\x40\x54\x00\x01\x02" },
        .{ .stream = 6, .bytes = "", .fin = true },
        .{ .stream = 2, .bytes = "more", .fin = true },
        // Ended before the type was complete.
        .{ .stream = 14, .bytes = "", .fin = true },
        .{ .stream = 18, .bytes = "\x80\x00", .fin = true },
        .{ .stream = 10, .bytes = "\x00\x04\x00" },
    },
        \\2 stop stream_creation_error
        \\6 stop stream_creation_error
        \\settings
        \\
    );
}

test "critical streams may not repeat or close" {
    inline for (.{ "\x00\x04\x00", "\x02", "\x03" }) |start| {
        const conn = try Connection.create(gpa, .server, .{});
        defer conn.destroy();
        conn.bind(server_control, server_encoder, server_decoder);
        var log: Log = .{};
        defer log.deinit();
        try log.feed(conn, 2, start, false, 1);
        try testing.expectEqual(null, conn.failure);
        try log.feed(conn, 6, start, false, 1);
        try testing.expectEqual(.stream_creation_error, conn.failure);
    }
    for ([_]h3.StreamId{ 2, server_control, server_encoder, server_decoder }) |stream| {
        for (0..3) |how| {
            const conn = try Connection.create(gpa, .server, .{});
            defer conn.destroy();
            conn.bind(server_control, server_encoder, server_decoder);
            var log: Log = .{};
            defer log.deinit();
            try log.feed(conn, 2, "\x00\x04\x00", false, 8);
            switch (how) {
                0 => try testing.expectError(error.ConnectionError, conn.peerReset(stream)),
                1 => try testing.expectError(error.ConnectionError, conn.streamClosed(stream)),
                else => try testing.expectError(error.ConnectionError, conn.writeShut(stream)),
            }
            try testing.expectEqual(.closed_critical_stream, conn.failure);
        }
    }
    // Ignored streams may.
    const conn = try Connection.create(gpa, .server, .{});
    defer conn.destroy();
    var log: Log = .{};
    defer log.deinit();
    try log.feed(conn, 2, "\x21", false, 1);
    try testing.expect(!try conn.peerReset(2));
    try conn.streamClosed(2);
}

test "a reset cuts only a message that is still arriving" {
    var wire: Wire = .{};
    _ = wire.headers(&get_fields);
    for ([_]bool{ false, true }) |fin| {
        const conn = try Connection.create(gpa, .server, .{});
        defer conn.destroy();
        var log: Log = .{};
        defer log.deinit();
        try testing.expect(!try conn.peerReset(0));
        try log.feed(conn, 0, wire.bytes(), fin, 100);
        try testing.expectEqual(!fin, try conn.peerReset(0));
        try testing.expect(!try conn.peerReset(0));
        // The answer to a complete request may still go out.
        try conn.sendResponse(0, &ok_fields, true);
        try conn.streamClosed(0);
        try testing.expectError(error.StreamClosed, conn.sendResponse(0, &ok_fields, true));
    }
}

// Limits.

test "field sections over a limit are refused, and can be answered" {
    const pad: [20_000]u8 = @splat('v');
    const long_name: [300]u8 = @splat('n');
    const options: h3.Options = .{ .section_bytes_max = 4096, .fields_max = 8, .field_bytes_max = 1024, .name_bytes_max = 32 };
    const extra = struct {
        fn fields(comptime count: usize, value: []const u8) [4 + count]Field {
            return get_fields ++ @as([count]Field, @splat(.{ .name = "a", .value = value }));
        }
    }.fields;
    const Case = struct { []const Field, bool };
    for ([_]Case{
        // Field count.
        .{ &extra(4, "b"), true },
        .{ &extra(5, "b"), false },
        // One field, by value and by name.
        .{ &extra(1, pad[0..1023]), true },
        .{ &extra(1, pad[0..1024]), false },
        .{ &extra(1, pad[0..3000]), false },
        .{ &(get_fields ++ .{Field{ .name = long_name[0..32], .value = "" }}), true },
        .{ &(get_fields ++ .{Field{ .name = long_name[0..33], .value = "" }}), false },
        .{ &(get_fields ++ .{Field{ .name = &long_name, .value = "" }}), false },
        // Decoded size, counted with the overhead of each field: 42 + 44 + 53 + 39
        // for the request, 33 for each other field.
        .{ &extra(4, pad[0..946]), true },
        .{ &extra(4, pad[0..947]), false },
        // Encoded size.
        .{ &extra(4, pad[0..1023]), false },
        .{ &extra(1, &pad), false },
    }, 0..) |case, index| {
        var wire: Wire = .{};
        _ = wire.headers(case[0]);
        for ([_]usize{ 1, 1000, 1 << 20 }) |step| {
            const conn = try Connection.create(gpa, .server, options);
            defer conn.destroy();
            conn.bind(server_control, server_encoder, server_decoder);
            var log: Log = .{};
            defer log.deinit();
            try log.feed(conn, 0, wire.bytes(), true, step);
            testing.expect(std.mem.endsWith(u8, log.text.items, if (case[1]) "0 head end\n0 end\n" else "0 section too large\n")) catch |err| {
                std.debug.print("case {d}: {s}\n", .{ index, log.text.items[log.text.items.len -| 60..] });
                return err;
            };
            try conn.sendResponse(0, &.{.{ .name = ":status", .value = "431" }}, true);
        }
    }
    // A client gives up on such a response.
    var wire: Wire = .{};
    _ = wire.headers(&.{ ok_fields[0], .{ .name = "a", .value = pad[0..2000] } });
    try expectLog(.client, options, &.{.{ .stream = 0, .bytes = wire.bytes(), .fin = true }}, "0 head :status: 200\n0 error excessive_load\n");
}

test "a section over the limit is refused before it arrives" {
    try expectLog(.server, .{}, &.{.{ .stream = 0, .bytes = "\x01\x80\x01\x00\x01" }}, "0 section too large\n");
    // Even the largest announced length does nothing but that.
    try expectLog(.server, .{}, &.{.{ .stream = 0, .bytes = "\x01\xff\xff\xff\xff\xff\xff\xff\xff" }}, "0 section too large\n");
}

test "SETTINGS over the limits" {
    // Up to 64 settings in up to 1024 octets.
    for ([_]usize{ 64, 65 }) |count| {
        var payload: Wire = .{};
        for (0..count) |index| _ = payload.varint(@intCast(0x1f * (index + 40) + 0x21)).varint(1 << 30);
        var wire: Wire = .{};
        _ = wire.varint(0).frameOf(0x04, payload.bytes());
        if (count == 64) {
            try expectLog(.server, .{}, &.{.{ .stream = 2, .bytes = wire.bytes() }}, "settings\n");
        } else try expectFailure(.server, 2, wire.bytes(), false, .excessive_load);
    }
    try expectFailure(.server, 2, "\x00\x04\x44\x01", false, .excessive_load);
}

test "floods of input without progress end the connection" {
    var get: Wire = .{};
    _ = get.headers(&get_fields);
    var early: Wire = .{};
    _ = early.headers(&.{.{ .name = ":status", .value = "103" }});
    const Case = struct { h3.Role, h3.StreamId, []const u8, []const u8, usize };
    for ([_]Case{
        // Unknown and empty frames on a request stream.
        .{ .server, 0, "", "\x21\x00", 1 },
        .{ .server, 0, get.bytes(), "\x00\x00", 1 },
        .{ .client, 0, "", early.bytes(), 1 },
        // Control stream.
        .{ .server, 2, "\x00\x04\x00", "\x21\x00", 1 },
        .{ .server, 2, "\x00\x04\x00\x0d\x01\x05", "\x0d\x01\x05", 1 },
        .{ .server, 2, "\x00\x04\x00\x07\x01\x00", "\x07\x01\x00", 1 },
        .{ .server, 2, "\x00\x04\x00", "\x80\x0f\x07\x00\x01\x00", 1 },
        // QPACK streams.
        .{ .server, 2, "\x02", "\x20", 1 },
        .{ .server, 2, "\x03", "\x40", 1 },
    }) |case| {
        const conn = try Connection.create(gpa, case[0], .{ .idle_input = .{ .burst = 50, .per_second = 10 } });
        defer conn.destroy();
        if (case[0] == .client) try conn.sendRequest(0, &get_fields, true);
        var log: Log = .{};
        defer log.deinit();
        try log.feed(conn, case[1], case[2], false, 1 << 20);
        for (0..50) |_| try log.feed(conn, case[1], case[3], false, 1 << 20);
        try testing.expectEqual(null, conn.failure);
        // A second lets ten more pass. Time that runs backwards does no harm.
        for ([_]u64{ std.time.ns_per_s, 0 }) |now| {
            var incoming = conn.receive(now, case[1], "", false);
            try testing.expectEqual(null, try incoming.next());
        }
        for (0..10) |_| try log.feed(conn, case[1], case[3], false, 1 << 20);
        try testing.expectEqual(null, conn.failure);
        try log.feed(conn, case[1], case[3], false, 1 << 20);
        try testing.expectEqual(.excessive_load, conn.failure);
    }
}

test "discarded octets count, however they are cut" {
    const zeros: [1024]u8 = @splat(0);
    inline for (.{ .{ 0, "\x21\xbf\xff\xff\xff" }, .{ 2, "\x00\x04\x00\x21\xbf\xff\xff\xff" }, .{ 2, "\x21" } }) |case| {
        const conn = try Connection.create(gpa, .server, .{ .idle_input = .{ .burst = 3, .per_second = 0 } });
        defer conn.destroy();
        var log: Log = .{};
        defer log.deinit();
        try log.feed(conn, case[0], case[1], false, 100);
        // The frame or stream itself took one token, which leaves 2 * 4096 octets
        // and those that do not fill another charge.
        for (0..11) |_| try log.feed(conn, case[0], &zeros, false, 100);
        try testing.expectEqual(null, conn.failure);
        try log.feed(conn, case[0], &zeros, false, 100);
        try testing.expectEqual(.excessive_load, conn.failure);
    }
}

test "ordinary traffic is not charged" {
    const conn = try Connection.create(gpa, .server, .{ .idle_input = .{ .burst = 1, .per_second = 0 } });
    defer conn.destroy();
    conn.bind(server_control, server_encoder, server_decoder);
    var log: Log = .{};
    defer log.deinit();
    try log.feed(conn, 2, "\x00\x04\x00\x07\x01\x00\x0d\x01\x00", false, 1);
    for (0..100) |index| {
        var wire: Wire = .{};
        const stream: h3.StreamId = @intCast(4 * index);
        try log.feed(conn, stream, wire.headers(&get_fields).data("x").data("y").bytes(), true, 1);
        try conn.sendResponse(stream, &ok_fields, true);
        try conn.streamClosed(stream);
    }
    try testing.expectEqual(null, conn.failure);
}

test "unidirectional streams are limited, and closing one frees it" {
    const conn = try Connection.create(gpa, .server, .{ .peer_uni_streams_max = 4 });
    defer conn.destroy();
    var log: Log = .{};
    defer log.deinit();
    for (0..40) |index| {
        const stream: h3.StreamId = @intCast(2 + 4 * index);
        try log.feed(conn, stream, "\x21", false, 1);
        if (index >= 3) try conn.streamClosed(stream - 12);
    }
    // Three are open. A stream that has not said its type also counts.
    try log.feed(conn, 1002, "\x40", false, 1);
    try testing.expectEqual(null, conn.failure);
    try log.feed(conn, 1006, "\x40", false, 1);
    try testing.expectEqual(.excessive_load, conn.failure);
}

test "requests over the stream limit are rejected and can be retried" {
    const conn = try Connection.create(gpa, .server, .{ .request_streams_max = 2 });
    defer conn.destroy();
    var wire: Wire = .{};
    _ = wire.headers(&get_fields);
    var log: Log = .{};
    defer log.deinit();
    for ([_]h3.StreamId{ 0, 4 }) |stream| try log.feed(conn, stream, wire.bytes(), true, 100);
    log.text.clearRetainingCapacity();
    try log.feed(conn, 8, wire.bytes(), true, 100);
    try log.expect("8 error request_rejected\n");
    try conn.streamClosed(0);
    try log.feed(conn, 12, wire.bytes(), true, 100);
    try testing.expect(std.mem.endsWith(u8, log.text.items, "12 end\n"));
}

test "receiving allocates nothing, so a stalled frame holds no memory" {
    var failing = testing.FailingAllocator.init(gpa, .{});
    const conn = try Connection.create(failing.allocator(), .server, .{});
    defer conn.destroy();
    failing.fail_index = failing.alloc_index;
    var wire: Wire = .{};
    const value: [10_000]u8 = @splat('~');
    _ = wire.headers(&(get_fields ++ .{Field{ .name = "a", .value = &value }})).data(&value).frameOf(0x21, &value);
    var log: Log = .{};
    defer log.deinit();
    try log.feed(conn, 0, wire.bytes(), false, 700);
    // Each of these stops in the middle of a frame.
    try log.feed(conn, 0, "\x00\xbf\xff\xff\xffstart", false, 1);
    try log.feed(conn, 2, "\x00\x04\x43\xff\x06", false, 1);
    try testing.expectEqual(null, conn.failure);
    try testing.expectEqual(failing.alloc_index, failing.fail_index);
}

test "creation frees everything when memory runs out" {
    try testing.checkAllAllocationFailures(gpa, struct {
        fn run(allocator: std.mem.Allocator) !void {
            const conn = try Connection.create(allocator, .server, .{});
            defer conn.destroy();
            var wire: Wire = .{};
            var incoming = conn.receive(0, 0, wire.headers(&get_fields).bytes(), true);
            while (try incoming.next()) |_| {}
            try conn.sendResponse(0, &ok_fields, false);
            try conn.sendBody(0, "x", false);
            try conn.sendTrailers(0, &.{.{ .name = "a", .value = "b" }});
        }
    }.run, .{});
}

// Sending.

/// Takes up to `max` octets of the next write, as a transport would.
fn take(conn: *Connection, out: []u8, max: usize, vectors_max: usize) ?struct { stream: h3.StreamId, bytes: []const u8, fin: bool } {
    var vectors: [8][]const u8 = undefined;
    const write = conn.nextWrite(vectors[0..vectors_max]) orelse return null;
    var len: usize = 0;
    var offered: usize = 0;
    for (vectors[0..write.count]) |vector| {
        offered += vector.len;
        const count = @min(vector.len, max - len);
        @memcpy(out[len..][0..count], vector[0..count]);
        len += count;
    }
    conn.wrote(write.stream, len);
    return .{ .stream = write.stream, .bytes = out[0..len], .fin = write.fin and len == offered };
}

test "the first octets of each side" {
    const conn = try Connection.create(gpa, .server, .{});
    defer conn.destroy();
    var out: [256]u8 = undefined;
    try testing.expectEqual(null, take(conn, &out, 256, 8));
    conn.bind(server_control, server_encoder, server_decoder);
    // SETTINGS_MAX_FIELD_SECTION_SIZE = 65536. The QPACK defaults are zero.
    const control = take(conn, &out, 256, 8).?;
    try testing.expectEqual(server_control, control.stream);
    try testing.expectEqualSlices(u8, "\x00\x04\x05\x06\x80\x01\x00\x00", control.bytes);
    const decoder = take(conn, &out, 256, 8).?;
    try testing.expectEqual(server_decoder, decoder.stream);
    try testing.expectEqualSlices(u8, "\x03", decoder.bytes);
    const encoder = take(conn, &out, 256, 8).?;
    try testing.expectEqual(server_encoder, encoder.stream);
    try testing.expectEqualSlices(u8, "\x02", encoder.bytes);
    try testing.expect(!control.fin and !decoder.fin and !encoder.fin);
    try testing.expectEqual(null, take(conn, &out, 256, 8));
}

/// A connected client and server, with everything before the first request
/// already delivered.
const Pair = struct {
    client: *Connection,
    server: *Connection,

    fn init(options: h3.Options) !Pair {
        const client = try Connection.create(gpa, .client, options);
        errdefer client.destroy();
        const server = try Connection.create(gpa, .server, options);
        client.bind(client_control, client_encoder, client_decoder);
        server.bind(server_control, server_encoder, server_decoder);
        var pair: Pair = .{ .client = client, .server = server };
        errdefer pair.deinit();
        var log: Log = .{};
        defer log.deinit();
        try pair.move(client, server, &log);
        try pair.move(server, client, &log);
        try log.expect("settings\nsettings\n");
        return pair;
    }

    fn deinit(pair: *Pair) void {
        pair.client.destroy();
        pair.server.destroy();
    }

    fn move(_: *Pair, from: *Connection, to: *Connection, log: *Log) !void {
        var out: [2000]u8 = undefined;
        while (take(from, &out, out.len, 4)) |write| {
            try log.feed(to, write.stream, write.bytes, write.fin, write.bytes.len);
            _ = from.acknowledged(write.stream, write.bytes.len);
        }
    }
};

test "writes resume where the transport stopped, and FIN goes out once" {
    for ([_]usize{ 1, 2, 7, 100 }) |max| {
        for ([_]usize{ 1, 2, 8 }) |vectors_max| {
            var pair: Pair = try .init(.{});
            defer pair.deinit();
            const server = pair.server;
            var wire: Wire = .{};
            var log: Log = .{};
            defer log.deinit();
            try log.feed(server, 0, wire.headers(&get_fields).bytes(), true, 100);
            try server.sendResponse(0, &ok_fields, false);
            try server.sendBody(0, "first ", false);
            try server.sendBody(0, "", false);
            try server.sendBody(0, "second", true);
            try testing.expectError(error.StreamClosed, server.sendBody(0, "third", true));

            var sent: Wire = .{};
            var fins: usize = 0;
            var out: [128]u8 = undefined;
            while (take(server, &out, max, vectors_max)) |write| {
                try testing.expectEqual(0, fins);
                _ = sent.raw(write.bytes);
                if (write.fin) fins += 1;
            }
            try testing.expectEqual(1, fins);
            try testing.expectEqualSlices(u8, "\x01\x03\x00\x00\xd9" ++ "\x00\x06first " ++ "\x00\x06second", sent.bytes());
        }
    }
}

test "an empty body ends the stream without a DATA frame" {
    var pair: Pair = try .init(.{});
    defer pair.deinit();
    var wire: Wire = .{};
    var log: Log = .{};
    defer log.deinit();
    try log.feed(pair.server, 0, wire.headers(&get_fields).bytes(), true, 100);
    try pair.server.sendResponse(0, &ok_fields, false);
    var out: [128]u8 = undefined;
    const head = take(pair.server, &out, 128, 8).?;
    try testing.expect(!head.fin);
    // The FIN alone is a write without octets.
    try pair.server.sendBody(0, "", true);
    const end = take(pair.server, &out, 128, 8).?;
    try testing.expect(end.fin and end.bytes.len == 0);
    try testing.expectEqual(null, take(pair.server, &out, 128, 8));
}

test "bodies stay borrowed until they are acknowledged" {
    var pair: Pair = try .init(.{});
    defer pair.deinit();
    const server = pair.server;
    var wire: Wire = .{};
    var log: Log = .{};
    defer log.deinit();
    try log.feed(server, 0, wire.headers(&get_fields).bytes(), true, 100);
    try server.sendResponse(0, &ok_fields, false);
    for (0..7) |_| try server.sendBody(0, "0123456789", false);
    // The ring is full until the peer has the first pieces.
    try testing.expectError(error.WouldBlock, server.sendBody(0, "x", false));
    try testing.expectError(error.WouldBlock, server.sendTrailers(0, &.{.{ .name = "a", .value = "b" }}));
    var out: [256]u8 = undefined;
    try testing.expectEqual(5 + 7 * 12, take(server, &out, 256, 8).?.bytes.len + take(server, &out, 256, 8).?.bytes.len);
    try testing.expectError(error.WouldBlock, server.sendBody(0, "x", false));
    // Head, frame header and all but one octet of the first body.
    try testing.expectEqual(0, server.acknowledged(0, 5));
    try testing.expectEqual(0, server.acknowledged(0, 11));
    try testing.expectEqual(10, server.acknowledged(0, 1));
    try testing.expectEqual(20, server.acknowledged(0, 30));
    try server.sendBody(0, "x", true);
    try testing.expectEqualSlices(u8, "\x00\x01x", take(server, &out, 256, 8).?.bytes);
    try testing.expectEqual(41, server.acknowledged(0, 5 + 7 * 12 + 3 - 47));
    // Streams that are gone owe nothing.
    try testing.expectEqual(0, server.acknowledged(4, 100));
}

test "a blocked stream waits, and the others go on" {
    var pair: Pair = try .init(.{ .request_streams_max = 2 });
    defer pair.deinit();
    const server = pair.server;
    var wire: Wire = .{};
    _ = wire.headers(&get_fields);
    var log: Log = .{};
    defer log.deinit();
    for ([_]h3.StreamId{ 0, 4 }) |stream| {
        try log.feed(server, stream, wire.bytes(), true, 100);
        try server.sendResponse(stream, &ok_fields, true);
    }
    var vectors: [4][]const u8 = undefined;
    const first = server.nextWrite(&vectors).?.stream;
    server.blocked(first);
    const second = server.nextWrite(&vectors).?;
    try testing.expectEqual(4 - first, second.stream);
    server.wrote(second.stream, 5);
    try testing.expectEqual(null, server.nextWrite(&vectors));
    server.unblocked(first);
    try testing.expectEqual(first, server.nextWrite(&vectors).?.stream);
    try server.writeShut(first);
    try testing.expectEqual(null, server.nextWrite(&vectors));
    server.blocked(server_control);
    try server.sendGoaway(8);
    try testing.expectEqual(null, server.nextWrite(&vectors));
    server.unblocked(server_control);
    try testing.expectEqual(server_control, server.nextWrite(&vectors).?.stream);
}

test "streams take turns" {
    var pair: Pair = try .init(.{ .request_streams_max = 3 });
    defer pair.deinit();
    const server = pair.server;
    var wire: Wire = .{};
    _ = wire.headers(&get_fields);
    var log: Log = .{};
    defer log.deinit();
    const body: [100]u8 = @splat('b');
    for ([_]h3.StreamId{ 0, 4, 8 }) |stream| {
        try log.feed(server, stream, wire.bytes(), true, 100);
        try server.sendResponse(stream, &ok_fields, false);
        try server.sendBody(stream, &body, true);
    }
    var order: [6]h3.StreamId = undefined;
    var out: [16]u8 = undefined;
    for (&order) |*stream| stream.* = take(server, &out, 10, 4).?.stream;
    try testing.expectEqualSlices(h3.StreamId, order[0..3], order[3..6]);
    try testing.expect(order[0] != order[1] and order[1] != order[2] and order[0] != order[2]);
}

test "only valid fields are sent, and no more than the peer accepts" {
    var pair: Pair = try .init(.{});
    defer pair.deinit();
    const server = pair.server;
    var log: Log = .{};
    defer log.deinit();
    var wire: Wire = .{};
    try log.feed(server, 0, wire.headers(&get_fields).bytes(), true, 100);
    for ([_]Field{
        .{ .name = "Upper", .value = "a" },
        .{ .name = "", .value = "a" },
        .{ .name = "a b", .value = "a" },
        .{ .name = "a", .value = "b\r\nc" },
        .{ .name = "connection", .value = "close" },
        .{ .name = "transfer-encoding", .value = "chunked" },
    }) |field| try testing.expectError(error.InvalidField, server.sendResponse(0, &.{ ok_fields[0], field }, true));
    try testing.expectError(error.InvalidField, server.sendTrailers(0, &ok_fields));
    server.peer_settings.max_field_section_size = 41;
    try testing.expectError(error.FieldSectionTooLarge, server.sendResponse(0, &ok_fields, true));
    server.peer_settings.max_field_section_size = 42;
    try server.sendResponse(0, &ok_fields, true);
}

test "credentials are sent as literals that are never indexed" {
    var pair: Pair = try .init(.{});
    defer pair.deinit();
    try pair.client.sendRequest(0, &(get_fields ++ .{Field{ .name = "authorization", .value = "" }}), true);
    var out: [128]u8 = undefined;
    const bytes = take(pair.client, &out, 128, 8).?.bytes;
    // Static entry 84 with the N bit, not an indexed field line.
    try testing.expectEqualSlices(u8, "\x7f\x45\x00", bytes[bytes.len - 3 ..]);
}

test "GOAWAY from a server" {
    var pair: Pair = try .init(.{ .request_streams_max = 4 });
    defer pair.deinit();
    var log: Log = .{};
    defer log.deinit();
    try pair.client.sendRequest(0, &get_fields, true);
    try pair.move(pair.client, pair.server, &log);
    // First announce the end, then name the last request.
    try pair.server.sendGoaway(frame.varint_max - 3);
    try pair.server.sendGoaway(pair.server.next_request);
    try testing.expect(!pair.server.drained());
    log.text.clearRetainingCapacity();
    try pair.move(pair.server, pair.client, &log);
    try log.expect("goaway 4611686018427387900\ngoaway 4\n");
    try testing.expectError(error.ConnectionClosing, pair.client.sendRequest(4, &get_fields, true));
    // A request that crossed the GOAWAY was not processed and may be retried.
    var wire: Wire = .{};
    try log.feed(pair.server, 4, wire.headers(&get_fields).bytes(), true, 100);
    try log.expect("4 error request_rejected\n");
    // The first one is still answered.
    try pair.server.sendResponse(0, &ok_fields, true);
    try pair.move(pair.server, pair.client, &log);
    try log.expect("0 head :status: 200\n0 head end\n0 end\n");
    try testing.expect(!pair.server.drained());
    try pair.server.streamClosed(0);
    try testing.expect(pair.server.drained());
}

test "a failed connection sends nothing more" {
    var pair: Pair = try .init(.{});
    defer pair.deinit();
    var log: Log = .{};
    defer log.deinit();
    try pair.client.sendRequest(0, &get_fields, true);
    try log.feed(pair.client, 3, "\x01\x00", false, 10);
    try log.expect("connection error frame_unexpected\n");
    var out: [16]u8 = undefined;
    try testing.expectEqual(null, take(pair.client, &out, 16, 4));
    try testing.expectError(error.StreamClosed, pair.client.sendBody(0, "x", true));
}

test "large bodies cross in both directions through a random transport" {
    var prng = std.Random.DefaultPrng.init(0x9114);
    const random = prng.random();
    var body: [70_000]u8 = undefined;
    random.bytes(&body);
    for (0..60) |round| {
        var pair: Pair = try .init(.{});
        defer pair.deinit();
        const request_len = random.uintAtMost(usize, body.len);
        const response_len = if (round % 5 == 0) 0 else random.uintAtMost(usize, body.len);
        try pair.client.sendRequest(0, &get_fields, false);
        try pair.client.sendBody(0, body[0 .. request_len / 2], false);
        try pair.client.sendBody(0, body[request_len / 2 .. request_len], false);
        try pair.client.sendTrailers(0, &.{.{ .name = "x-sum", .value = "1" }});
        for ([_][2]*Connection{ .{ pair.client, pair.server }, .{ pair.server, pair.client } }, [_]usize{ request_len, response_len }) |way, len| {
            if (way[0] == pair.server) {
                try way[0].sendResponse(0, &ok_fields, false);
                try way[0].sendBody(0, body[0..len], true);
            }
            var received: usize = 0;
            var ended = false;
            var unacknowledged: u64 = 0;
            var out: [3000]u8 = undefined;
            while (take(way[0], &out, 1 + random.uintLessThan(usize, out.len), 1 + random.uintLessThan(usize, 5))) |write| {
                unacknowledged += write.bytes.len;
                var incoming = way[1].receive(0, write.stream, write.bytes, write.fin);
                while (try incoming.next()) |event| switch (event) {
                    .data => |data| {
                        try testing.expectEqualSlices(u8, body[received..][0..data.bytes.len], data.bytes);
                        received += data.bytes.len;
                    },
                    .end => ended = true,
                    .field, .section_end => {},
                    else => return error.TestUnexpectedResult,
                };
                const count = random.uintAtMost(u64, unacknowledged);
                _ = way[0].acknowledged(0, count);
                unacknowledged -= count;
            }
            try testing.expectEqual(len, received);
            try testing.expect(ended);
        }
    }
}

// Hostile input.

/// Mostly sensible stream octets, so that random changes reach deep.
fn randomStream(random: std.Random, wire: *Wire, stream: h3.StreamId) void {
    const is_request = stream % 4 == 0;
    const is_control = !is_request and (stream < 4) != (random.uintLessThan(u8, 30) == 0);
    if (is_control) {
        _ = wire.varint(0).raw(if (random.uintLessThan(u8, 20) > 0) "\x04\x02\x06\x20" else "");
    } else if (!is_request) {
        const starts = [_][]const u8{ "\x02\x20\x20", "\x03\x40\x7f\x03", "\x21", "\x40\x54" };
        _ = wire.raw(starts[random.uintLessThan(usize, starts.len)]);
        if (random.uintLessThan(u8, 10) == 0) _ = wire.raw(&.{random.int(u8)});
        return;
    }
    for (0..1 + random.uintLessThan(usize, 5)) |index| {
        const values = [_][]const u8{ "", "1", "/x", "some longer value", "GET", "200" };
        const names = [_][]const u8{ "a", "x-long-custom-name", "cookie", "accept", "date", "etag", "via", "content-length", ":path", "Bad" };
        switch (if (is_control) 25 + random.uintLessThan(u8, 15) else if (index == 0) 0 else random.uintLessThan(u8, 40)) {
            0...9 => {
                var fields: [8]Field = undefined;
                const head_len: usize = if (index == 0 or random.uintLessThan(u8, 8) == 0) 4 else 0;
                fields[0..4].* = get_fields;
                const count = head_len + random.uintLessThan(usize, 5);
                for (fields[head_len..@max(count, head_len)]) |*field| field.* = .{
                    .name = names[random.uintLessThan(usize, names.len)],
                    .value = values[random.uintLessThan(usize, values.len)],
                };
                _ = wire.headers(fields[0..count]);
            },
            10...24 => _ = wire.data(values[random.uintLessThan(usize, values.len)]),
            25 => _ = wire.frameOf(random.uintLessThan(u62, 40), values[random.uintLessThan(usize, values.len)]),
            26...35 => _ = wire.frameOf(0x21, "ignored"),
            36 => _ = wire.frameOf(0x07, &.{random.uintLessThan(u8, 64)}),
            else => _ = wire.varint(random.int(u62)),
        }
    }
    if (random.uintLessThan(u8, 5) == 0 and wire.len > 0) for (0..1 + random.uintLessThan(usize, 3)) |_| {
        const octet = &wire.storage[random.uintLessThan(usize, wire.len)];
        octet.* = if (random.boolean()) random.int(u8) else octet.* ^ @as(u8, 1) << random.int(u3);
    };
    if (random.uintLessThan(u8, 12) == 0) wire.len = random.uintAtMost(usize, wire.len);
}

test "mutated streams give the same events however they are cut, in every mode" {
    var prng = std.Random.DefaultPrng.init(0x91149204);
    const random = prng.random();
    var hash = std.hash.Wyhash.init(0);
    var outcomes: std.EnumArray(enum { ended, stream_error, connection_error }, usize) = .initFill(0);
    for (0..6000) |round| {
        const role: h3.Role = if (round % 3 == 2) .client else .server;
        const peer_uni: h3.StreamId = if (role == .server) 2 else 3;
        var inputs: [3]Input = undefined;
        var wires: [3]Wire = undefined;
        for (&inputs, &wires, [_]h3.StreamId{ 0, peer_uni, peer_uni + 4 }) |*input, *wire, stream| {
            wire.len = 0;
            randomStream(random, wire, stream);
            input.* = .{ .stream = stream, .bytes = wire.bytes(), .fin = stream == 0 and random.uintLessThan(u8, 4) > 0 };
        }
        var logs: [3]Log = @splat(.{});
        defer for (&logs) |*log| log.deinit();
        for (&logs, [_]usize{ 1, 1 + random.uintLessThan(usize, 40), std.math.maxInt(usize) }) |*log, step| {
            const conn = try Connection.create(gpa, role, .{});
            defer conn.destroy();
            if (role == .client) try conn.sendRequest(0, &get_fields, true);
            for (inputs) |input| {
                try log.feed(conn, input.stream, input.bytes, input.fin, step);
                if (conn.failure != null) break;
            }
        }
        for (logs[1..]) |log| try testing.expectEqualStrings(logs[0].text.items, log.text.items);
        const text = logs[0].text.items;
        hash.update(text);
        if (std.mem.find(u8, text, "0 end\n") != null) outcomes.getPtr(.ended).* += 1;
        if (std.mem.find(u8, text, "0 error") != null) outcomes.getPtr(.stream_error).* += 1;
        if (std.mem.find(u8, text, "connection error") != null) outcomes.getPtr(.connection_error).* += 1;
    }
    // The generator must keep reaching all of these.
    for (outcomes.values) |count| try testing.expect(count > 300);
    try testing.expectEqual(0xa808cdb19b0174cd, hash.final());
}

test "fuzz: any octets on any stream" {
    const Runner = struct {
        fn run(_: void, smith: *testing.Smith) anyerror!void {
            var input: [512]u8 = undefined;
            const len = smith.slice(&input);
            const bytes = input[0..len];
            if (bytes.len < 2) return;
            const role: h3.Role = if (bytes[0] & 1 == 0) .server else .client;
            const conn = try Connection.create(gpa, role, .{ .request_streams_max = 2, .peer_uni_streams_max = 3 });
            defer conn.destroy();
            if (role == .client) try conn.sendRequest(0, &get_fields, true);
            var rest = bytes[1..];
            while (rest.len > 0) {
                const stream: h3.StreamId = rest[0] & 0x1f;
                const count = @min(rest.len - 1, rest[0] >> 5);
                var incoming = conn.receive(0, stream, rest[1..][0..count], rest[0] == 0xff);
                while (incoming.next() catch return) |_| {}
                rest = rest[1 + count ..];
            }
        }
    };
    try testing.fuzz({}, Runner.run, .{});
}
